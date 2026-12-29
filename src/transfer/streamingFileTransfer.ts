import {
  base64ToBytes,
  bytesToBase64,
  randomBytes,
  toArrayBuffer,
} from '../crypto/encoding';
import {
  BUFFERED_HIGH_WATER_MARK,
  BUFFERED_LOW_THRESHOLD,
} from './chunkProtocol';
import { getIceServers } from './iceServers';
import { getAccountOpfsDirectory } from '../storage/opfsMedia';
import {
  normalizePairingCodeInput,
  SignalingClient,
} from './signalingClient';

export const STREAM_CHUNK_BYTES = 64 * 1024; // 64 KB plaintext slice

export interface StreamOfferMeta {
  messageId: string;
  fileId: string;
  fileName: string;
  mimeType: string;
  sizeBytes: number;
  totalChunks: number;
  keyBase64: string;
  ivPrefixBase64: string;
  fromName: string;
  fromHandle: string;
  fromAvatarColor: string;
  fromFriendCode: string;
  timestamp: number;
}

/**
 * Derives a unique 12-byte AES-GCM IV for each chunk:
 * [8-byte random prefix][4-byte Uint32 Big-Endian chunkIndex].
 */
export function buildChunkIv(ivPrefix: Uint8Array, chunkIndex: number): Uint8Array {
  if (ivPrefix.byteLength !== 8) {
    throw new Error('IV prefix must be exactly 8 bytes.');
  }
  const iv = new Uint8Array(12);
  iv.set(ivPrefix, 0);
  const view = new DataView(iv.buffer);
  view.setUint32(8, chunkIndex, false);
  return iv;
}

export async function generateStreamEncryptionMaterial(): Promise<{
  key: CryptoKey;
  keyBase64: string;
  ivPrefix: Uint8Array;
  ivPrefixBase64: string;
}> {
  const rawKey = randomBytes(32);
  const ivPrefix = randomBytes(8);
  const key = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(rawKey),
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
  return {
    key,
    keyBase64: bytesToBase64(rawKey),
    ivPrefix,
    ivPrefixBase64: bytesToBase64(ivPrefix),
  };
}

export async function importStreamKey(keyBase64: string): Promise<CryptoKey> {
  const raw = base64ToBytes(keyBase64);
  return crypto.subtle.importKey(
    'raw',
    toArrayBuffer(raw),
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Encrypts a single file chunk binding its chunkIndex as AAD so chunks cannot be reordered or swapped.
 */
export async function encryptStreamChunk(
  plainChunk: Uint8Array,
  key: CryptoKey,
  ivPrefix: Uint8Array,
  chunkIndex: number
): Promise<ArrayBuffer> {
  const iv = buildChunkIv(ivPrefix, chunkIndex);
  const aad = new Uint8Array(4);
  new DataView(aad.buffer).setUint32(0, chunkIndex, false);

  const encryptedBuf = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(aad),
    },
    key,
    toArrayBuffer(plainChunk)
  );

  const ct = new Uint8Array(encryptedBuf);
  const frame = new Uint8Array(4 + ct.byteLength);
  new DataView(frame.buffer).setUint32(0, chunkIndex, false);
  frame.set(ct, 4);
  return frame.buffer;
}

/**
 * Decrypts a single wire frame verifying both AES-GCM tag and chunkIndex AAD.
 */
export async function decryptStreamChunk(
  frameBuffer: ArrayBuffer,
  key: CryptoKey,
  ivPrefix: Uint8Array
): Promise<{ chunkIndex: number; plainBytes: Uint8Array }> {
  if (frameBuffer.byteLength < 20) {
    throw new Error('Malformed encrypted stream frame.');
  }
  const view = new DataView(frameBuffer);
  const chunkIndex = view.getUint32(0, false);
  const ct = new Uint8Array(frameBuffer, 4);
  const iv = buildChunkIv(ivPrefix, chunkIndex);
  const aad = new Uint8Array(4);
  new DataView(aad.buffer).setUint32(0, chunkIndex, false);

  const plainBuf = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(aad),
    },
    key,
    toArrayBuffer(ct)
  );

  return { chunkIndex, plainBytes: new Uint8Array(plainBuf) };
}

async function createPeerConnection(usePublicStun: boolean): Promise<RTCPeerConnection> {
  const iceServers = await getIceServers(usePublicStun);
  return new RTCPeerConnection({ iceServers });
}

function waitForBufferedLow(dc: RTCDataChannel): Promise<void> {
  return new Promise((resolve, reject) => {
    if (dc.readyState !== 'open') {
      reject(new Error('DataChannel closed during stream.'));
      return;
    }
    if (dc.bufferedAmount <= BUFFERED_LOW_THRESHOLD) {
      resolve();
      return;
    }
    let done = false;
    const cleanup = () => {
      dc.removeEventListener('bufferedamountlow', onLow);
      dc.removeEventListener('close', onClose);
      clearInterval(poll);
    };
    const onLow = () => {
      if (!done) {
        done = true;
        cleanup();
        resolve();
      }
    };
    const onClose = () => {
      if (!done) {
        done = true;
        cleanup();
        reject(new Error('DataChannel closed while draining buffer.'));
      }
    };
    dc.addEventListener('bufferedamountlow', onLow);
    dc.addEventListener('close', onClose);
    const poll = setInterval(() => {
      if (dc.readyState !== 'open') onClose();
      else if (dc.bufferedAmount <= BUFFERED_LOW_THRESHOLD) onLow();
    }, 50);
  });
}

/**
 * Constant-memory P2P sender: slices `file` 64 KB at a time, encrypts each slice,
 * and streams directly over a WebRTC DataChannel with backpressure.
 */
export async function streamLargeFileOverWebRtc(options: {
  roomCode: string;
  file: File;
  key: CryptoKey;
  ivPrefix: Uint8Array;
  usePublicStun: boolean;
  onProgress?: (sentBytes: number, totalBytes: number) => void;
}): Promise<void> {
  const signaling = new SignalingClient();
  const pc = await createPeerConnection(options.usePublicStun);
  const code = normalizePairingCodeInput(options.roomCode);
  const pendingIce: RTCIceCandidateInit[] = [];
  let remoteDescSet = false;
  let closed = false;
  let joinRetries = 0;
  let joinRetryTimer: ReturnType<typeof setTimeout> | null = null;

  const cleanup = () => {
    closed = true;
    if (joinRetryTimer) {
      clearTimeout(joinRetryTimer);
      joinRetryTimer = null;
    }
    signaling.disconnect();
    try {
      pc.close();
    } catch {
      // ignore
    }
  };

  const dc = pc.createDataChannel('messaging-large-file-stream', { ordered: true });
  dc.binaryType = 'arraybuffer';
  dc.bufferedAmountLowThreshold = BUFFERED_LOW_THRESHOLD;

  pc.onicecandidate = (ev) => {
    if (ev.candidate && signaling.isConnected()) {
      signaling.sendSignal(code, { candidate: ev.candidate.toJSON() });
    }
  };

  await signaling.connect();

  await new Promise<void>((resolve, reject) => {
    let acked = false;
    const handshakeTimer = setTimeout(() => {
      if (dc.readyState !== 'open') {
        cleanup();
        reject(new Error('P2P connection timed out.'));
      }
    }, 25_000);

    dc.onopen = async () => {
      clearTimeout(handshakeTimer);
      try {
        const totalBytes = options.file.size;
        const totalChunks = Math.ceil(totalBytes / STREAM_CHUNK_BYTES);
        let offset = 0;

        for (let i = 0; i < totalChunks; i++) {
          if (closed || dc.readyState !== 'open') {
            throw new Error('DataChannel closed during transfer.');
          }
          if (dc.bufferedAmount > BUFFERED_HIGH_WATER_MARK) {
            await waitForBufferedLow(dc);
          }

          const end = Math.min(offset + STREAM_CHUNK_BYTES, totalBytes);
          const sliceBuf = await options.file.slice(offset, end).arrayBuffer();
          const frame = await encryptStreamChunk(
            new Uint8Array(sliceBuf),
            options.key,
            options.ivPrefix,
            i
          );
          dc.send(frame);
          offset = end;

          if (i % 16 === 0 || i === totalChunks - 1) {
            options.onProgress?.(offset, totalBytes);
          }
        }

        dc.send(JSON.stringify({ type: 'stream-eof', totalChunks }));

        // Wait briefly for receiver EOF ACK so the last frames flush before closing
        const waitAck = setTimeout(() => {
          if (!acked) {
            acked = true;
            cleanup();
            resolve();
          }
        }, 15_000);

        dc.onmessage = (ev) => {
          if (typeof ev.data === 'string' && ev.data.includes('stream-ack') && !acked) {
            acked = true;
            clearTimeout(waitAck);
            setTimeout(cleanup, 300);
            resolve();
          }
        };
      } catch (err) {
        cleanup();
        reject(err);
      }
    };

    dc.onerror = () => {
      clearTimeout(handshakeTimer);
      if (!closed) {
        cleanup();
        reject(new Error('WebRTC DataChannel error.'));
      }
    };

    signaling.onEvent(async (event) => {
      if (closed) return;
      try {
        if (event.type === 'error') {
          if (
            event.message.toLowerCase().includes('no receiving device found') &&
            joinRetries < 8
          ) {
            joinRetries++;
            joinRetryTimer = setTimeout(() => {
              if (!closed && signaling.isConnected()) {
                signaling.joinRoom(code);
              }
            }, 700);
            return;
          }
          throw new Error(event.message);
        }
        if (event.type === 'room-joined') {
          const offer = await pc.createOffer();
          await pc.setLocalDescription(offer);
          signaling.sendSignal(code, { sdp: { type: offer.type, sdp: offer.sdp } });
        } else if (event.type === 'signal') {
          const p = event.payload as {
            sdp?: RTCSessionDescriptionInit;
            candidate?: RTCIceCandidateInit;
          };
          if (p.sdp?.type === 'answer') {
            await pc.setRemoteDescription(p.sdp);
            remoteDescSet = true;
            for (const c of pendingIce.splice(0)) await pc.addIceCandidate(c);
          } else if (p.candidate) {
            if (remoteDescSet) await pc.addIceCandidate(p.candidate);
            else pendingIce.push(p.candidate);
          }
        }
      } catch (err) {
        clearTimeout(handshakeTimer);
        cleanup();
        reject(err);
      }
    });

    // Join room only after signaling event handler is attached
    signaling.joinRoom(code);
  });
}

/**
 * Constant-memory P2P receiver: decrypts each incoming 64 KB frame and streams it
 * straight to OPFS on disk (zero multi-GB RAM spikes), then triggers browser download.
 */
export async function receiveLargeFileOverWebRtc(options: {
  roomCode: string;
  accountId: string;
  meta: StreamOfferMeta;
  usePublicStun: boolean;
  onComplete: (result: { opfsFileName?: string; savedToDisk?: boolean }) => void;
  onError: (err: Error) => void;
}): Promise<void> {
  const signaling = new SignalingClient();
  const pc = await createPeerConnection(options.usePublicStun);
  const code = normalizePairingCodeInput(options.roomCode);
  const pendingIce: RTCIceCandidateInit[] = [];
  let remoteDescSet = false;
  let closed = false;

  const key = await importStreamKey(options.meta.keyBase64);
  const ivPrefix = base64ToBytes(options.meta.ivPrefixBase64);

  // Store directly inside this account's isolated OPFS directory so the user can
  // preview videos/PDFs inline or download on demand anytime (zero RAM bloat).
  let opfsDir: FileSystemDirectoryHandle | null = null;
  const opfsTempName = `media_${options.meta.fileId}`;
  let writable: FileSystemWritableFileStream | null = null;
  const fallbackParts: BlobPart[] = [];

  try {
    opfsDir = await getAccountOpfsDirectory(options.accountId, true);
    if (opfsDir) {
      const handle = await opfsDir.getFileHandle(opfsTempName, { create: true });
      writable = await handle.createWritable();
    }
  } catch {
    opfsDir = null;
    writable = null;
  }

  const cleanupResources = async (removeTemp = true) => {
    closed = true;
    signaling.disconnect();
    try {
      pc.close();
    } catch {
      // ignore
    }
    if (writable) {
      try {
        await writable.abort();
      } catch {
        // ignore
      }
      writable = null;
    }
    if (removeTemp && opfsDir) {
      try {
        await opfsDir.removeEntry(opfsTempName);
      } catch {
        // ignore
      }
    }
  };

  pc.onicecandidate = (ev) => {
    if (ev.candidate && signaling.isConnected()) {
      signaling.sendSignal(code, { candidate: ev.candidate.toJSON() });
    }
  };

  pc.ondatachannel = (ev) => {
    const dc = ev.channel;
    dc.binaryType = 'arraybuffer';
    let expectedIndex = 0;
    let writeChain = Promise.resolve();
    let failed = false;

    dc.onmessage = (msgEv) => {
      if (failed) return;

      if (typeof msgEv.data === 'string') {
        try {
          const ctrl = JSON.parse(msgEv.data) as { type?: string };
          if (ctrl.type === 'stream-eof') {
            writeChain = writeChain.then(async () => {
              if (failed) return;
              if (expectedIndex !== options.meta.totalChunks) {
                throw new Error('Incomplete streamed file received.');
              }

              let storedInOpfs = false;
              if (writable && opfsDir) {
                await writable.close();
                writable = null;
                storedInOpfs = true;
              } else {
                // Fallback for browsers without OPFS: trigger download immediately
                const downloadBlob = new Blob(fallbackParts, {
                  type: options.meta.mimeType || 'application/octet-stream',
                });
                const url = URL.createObjectURL(downloadBlob);
                const a = document.createElement('a');
                a.href = url;
                a.download = options.meta.fileName;
                document.body.appendChild(a);
                a.click();
                a.remove();
                setTimeout(() => URL.revokeObjectURL(url), 30_000);
              }

              try {
                dc.send(JSON.stringify({ type: 'stream-ack' }));
              } catch {
                // ignore
              }

              await cleanupResources(false);
              options.onComplete(
                storedInOpfs
                  ? { opfsFileName: opfsTempName, savedToDisk: false }
                  : { savedToDisk: true }
              );
            });
          }
        } catch (err) {
          failed = true;
          void cleanupResources(true);
          options.onError(err instanceof Error ? err : new Error(String(err)));
        }
        return;
      }

      if (msgEv.data instanceof ArrayBuffer) {
        const frameBuf = msgEv.data;
        writeChain = writeChain
          .then(async () => {
            if (failed) return;
            const { chunkIndex, plainBytes } = await decryptStreamChunk(
              frameBuf,
              key,
              ivPrefix
            );
            if (chunkIndex !== expectedIndex) {
              throw new Error(`Out-of-order stream chunk (expected ${expectedIndex}, got ${chunkIndex}).`);
            }
            expectedIndex++;
            if (writable) {
              await writable.write(toArrayBuffer(plainBytes));
            } else {
              fallbackParts.push(toArrayBuffer(plainBytes));
            }
          })
          .catch((err) => {
            if (!failed) {
              failed = true;
              void cleanupResources(true);
              options.onError(err instanceof Error ? err : new Error(String(err)));
            }
          });
      }
    };
  };

  signaling.onEvent(async (event) => {
    if (closed) return;
    try {
      if (event.type === 'error') throw new Error(event.message);
      if (event.type === 'signal') {
        const p = event.payload as {
          sdp?: RTCSessionDescriptionInit;
          candidate?: RTCIceCandidateInit;
        };
        if (p.sdp?.type === 'offer') {
          await pc.setRemoteDescription(p.sdp);
          remoteDescSet = true;
          for (const c of pendingIce.splice(0)) await pc.addIceCandidate(c);
          const answer = await pc.createAnswer();
          await pc.setLocalDescription(answer);
          signaling.sendSignal(code, { sdp: { type: answer.type, sdp: answer.sdp } });
        } else if (p.candidate) {
          if (remoteDescSet) await pc.addIceCandidate(p.candidate);
          else pendingIce.push(p.candidate);
        }
      }
    } catch (err) {
      void cleanupResources(true);
      options.onError(err instanceof Error ? err : new Error(String(err)));
    }
  });

  await signaling.connect();
  signaling.hostRoom(code);
}
