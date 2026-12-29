import { compressGzip, decompressGzip } from '../crypto/compression';
import {
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToHex,
  bytesToUtf8,
  randomBytes,
  sha256Hex,
  utf8ToBytes,
} from '../crypto/encoding';
import {
  BUFFERED_HIGH_WATER_MARK,
  BUFFERED_LOW_THRESHOLD,
  ChunkReassembler,
  clampChunkSize,
  decodeBinaryChunkFrame,
  DEFAULT_CHUNK_BYTES,
  encodeBinaryChunkFrame,
  splitIntoChunks,
  type TransferControlMessage,
  type TransferMetaMessage,
} from './chunkProtocol';
import { getIceServers } from './iceServers';
import {
  normalizePairingCodeInput,
  SignalingClient,
} from './signalingClient';

export type TransferPhase =
  | 'idle'
  | 'waiting-for-peer'
  | 'negotiating-webrtc'
  | 'channel-open'
  | 'streaming'
  | 'verifying'
  | 'completed'
  | 'error';

export interface TransferProgressSnapshot {
  phase: TransferPhase;
  statusText: string;
  transferredBytes: number;
  totalBytes: number;
  transferredChunks: number;
  totalChunks: number;
  bufferedAmount: number;
  backpressureActive: boolean;
  sha256?: string;
  verified?: boolean;
  error?: string;
}

export interface ReceivedEncryptedArchive {
  encryptedBytes: Uint8Array;
  sha256: string;
  fileName: string;
  totalChunks: number;
}

interface SignalPayload {
  sdp?: RTCSessionDescriptionInit;
  candidate?: RTCIceCandidateInit | null;
}

const MANUAL_SDP_PREFIX = 'MSGSDP1:';

export async function encodeManualSdpToken(
  desc: RTCSessionDescriptionInit
): Promise<string> {
  const json = JSON.stringify({ type: desc.type, sdp: desc.sdp });
  const compressed = await compressGzip(utf8ToBytes(json));
  return `${MANUAL_SDP_PREFIX}${bytesToBase64Url(compressed)}`;
}

export async function decodeManualSdpToken(
  token: string
): Promise<RTCSessionDescriptionInit> {
  const trimmed = token.trim();
  if (!trimmed) {
    throw new Error('SDP token is empty.');
  }

  let jsonStr: string;
  if (trimmed.startsWith(MANUAL_SDP_PREFIX)) {
    const encoded = trimmed.slice(MANUAL_SDP_PREFIX.length);
    const compressed = base64UrlToBytes(encoded);
    const plain = await decompressGzip(compressed);
    jsonStr = bytesToUtf8(plain);
  } else {
    jsonStr = trimmed;
  }

  let parsed: { type?: RTCSdpType; sdp?: string };
  try {
    parsed = JSON.parse(jsonStr) as { type?: RTCSdpType; sdp?: string };
  } catch {
    throw new Error('Invalid SDP token format.');
  }

  if (!parsed.type || !parsed.sdp) {
    throw new Error('SDP token is missing type or sdp payload.');
  }

  return { type: parsed.type, sdp: parsed.sdp };
}

async function createPeerConnection(usePublicStun: boolean): Promise<RTCPeerConnection> {
  if (typeof RTCPeerConnection === 'undefined') {
    throw new Error('WebRTC RTCPeerConnection is not available in this browser.');
  }
  const iceServers = await getIceServers(usePublicStun);
  return new RTCPeerConnection({ iceServers });
}

function waitForIceGatheringComplete(
  pc: RTCPeerConnection,
  timeoutMs = 2800
): Promise<RTCSessionDescriptionInit> {
  return new Promise((resolve, reject) => {
    if (pc.iceGatheringState === 'complete' && pc.localDescription) {
      resolve({
        type: pc.localDescription.type,
        sdp: pc.localDescription.sdp,
      });
      return;
    }

    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      pc.removeEventListener('icegatheringstatechange', onStateChange);
      if (!pc.localDescription) {
        reject(new Error('Failed to gather local WebRTC SDP description.'));
        return;
      }
      resolve({
        type: pc.localDescription.type,
        sdp: pc.localDescription.sdp,
      });
    };

    const onStateChange = () => {
      if (pc.iceGatheringState === 'complete') {
        finish();
      }
    };

    pc.addEventListener('icegatheringstatechange', onStateChange);
    const timer = setTimeout(finish, timeoutMs);
  });
}

function waitForBufferedAmountDrain(dc: RTCDataChannel): Promise<void> {
  return new Promise((resolve, reject) => {
    if (dc.readyState !== 'open') {
      reject(new Error('WebRTC DataChannel closed during transfer.'));
      return;
    }
    if (dc.bufferedAmount <= BUFFERED_LOW_THRESHOLD) {
      resolve();
      return;
    }

    let settled = false;
    const cleanup = () => {
      dc.removeEventListener('bufferedamountlow', onLow);
      dc.removeEventListener('close', onClose);
      dc.removeEventListener('error', onError);
      clearInterval(fallbackPoll);
    };

    const onLow = () => {
      if (!settled) {
        settled = true;
        cleanup();
        resolve();
      }
    };

    const onClose = () => {
      if (!settled) {
        settled = true;
        cleanup();
        reject(new Error('DataChannel closed while draining send buffer.'));
      }
    };

    const onError = () => {
      if (!settled) {
        settled = true;
        cleanup();
        reject(new Error('DataChannel error while draining send buffer.'));
      }
    };

    dc.addEventListener('bufferedamountlow', onLow);
    dc.addEventListener('close', onClose);
    dc.addEventListener('error', onError);

    // Re-check immediately after registering listener to prevent race condition
    if (dc.bufferedAmount <= BUFFERED_LOW_THRESHOLD && !settled) {
      settled = true;
      cleanup();
      resolve();
      return;
    }

    const fallbackPoll = setInterval(() => {
      if (dc.readyState !== 'open') {
        onClose();
      } else if (dc.bufferedAmount <= BUFFERED_LOW_THRESHOLD) {
        onLow();
      }
    }, 50);
  });
}

/**
 * Streams an encrypted .enc backup archive over an open WebRTC DataChannel
 * using 16KB–64KB chunks, bufferedAmount backpressure, and remote SHA-256 ACK verification.
 */
async function streamArchiveOverDataChannel(
  dc: RTCDataChannel,
  encryptedBytes: Uint8Array,
  fileName: string,
  chunkSizeBytes: number,
  onProgress: (snap: TransferProgressSnapshot) => void
): Promise<void> {
  dc.binaryType = 'arraybuffer';
  dc.bufferedAmountLowThreshold = BUFFERED_LOW_THRESHOLD;

  const chunkSize = clampChunkSize(chunkSizeBytes);
  const chunks = splitIntoChunks(encryptedBytes, chunkSize);
  const sha256 = await sha256Hex(encryptedBytes);
  const transferId = `tx_${bytesToHex(randomBytes(6))}`;

  const meta: TransferMetaMessage = {
    type: 'transfer-meta',
    transferId,
    totalBytes: encryptedBytes.byteLength,
    chunkSize,
    totalChunks: chunks.length,
    sha256,
    fileName,
  };

  let readyResolve: (() => void) | null = null;
  let ackResolve: ((verified: boolean, err?: string) => void) | null = null;

  const readyPromise = new Promise<void>((resolve, reject) => {
    readyResolve = resolve;
    setTimeout(() => reject(new Error('Timed out waiting for receiver handshake.')), 15_000);
  });

  const ackPromise = new Promise<{ verified: boolean; error?: string }>((resolve, reject) => {
    ackResolve = (verified, error) => resolve({ verified, error });
    setTimeout(
      () => reject(new Error('Timed out waiting for receiver SHA-256 verification.')),
      30_000
    );
  });

  dc.onmessage = (ev) => {
    if (typeof ev.data !== 'string') return;
    try {
      const msg = JSON.parse(ev.data) as TransferControlMessage;
      if (msg.type === 'transfer-ready' && msg.transferId === transferId) {
        readyResolve?.();
      } else if (msg.type === 'transfer-ack' && msg.transferId === transferId) {
        ackResolve?.(msg.verified, msg.error);
      }
    } catch {
      // ignore
    }
  };

  onProgress({
    phase: 'channel-open',
    statusText: 'DataChannel open — exchanging metadata & SHA-256 digest...',
    transferredBytes: 0,
    totalBytes: encryptedBytes.byteLength,
    transferredChunks: 0,
    totalChunks: chunks.length,
    bufferedAmount: dc.bufferedAmount,
    backpressureActive: false,
    sha256,
  });

  dc.send(JSON.stringify(meta));
  await readyPromise;

  let sentBytes = 0;
  for (let idx = 0; idx < chunks.length; idx++) {
    if (dc.readyState !== 'open') {
      throw new Error('DataChannel closed unexpectedly during chunk transmission.');
    }

    if (dc.bufferedAmount > BUFFERED_HIGH_WATER_MARK) {
      onProgress({
        phase: 'streaming',
        statusText: `Streaming chunks (${idx}/${chunks.length}) — backpressure pause...`,
        transferredBytes: sentBytes,
        totalBytes: encryptedBytes.byteLength,
        transferredChunks: idx,
        totalChunks: chunks.length,
        bufferedAmount: dc.bufferedAmount,
        backpressureActive: true,
        sha256,
      });
      await waitForBufferedAmountDrain(dc);
    }

    const chunk = chunks[idx];
    const frame = encodeBinaryChunkFrame(idx, chunk);
    dc.send(frame);
    sentBytes += chunk.byteLength;

    // Yield periodically so SolidJS UI progress bar renders smoothly even on loopback transfers
    if (idx % 4 === 0 || idx === chunks.length - 1) {
      onProgress({
        phase: 'streaming',
        statusText: `Streaming encrypted chunks (${idx + 1} / ${chunks.length})...`,
        transferredBytes: sentBytes,
        totalBytes: encryptedBytes.byteLength,
        transferredChunks: idx + 1,
        totalChunks: chunks.length,
        bufferedAmount: dc.bufferedAmount,
        backpressureActive: false,
        sha256,
      });
      await new Promise((r) => setTimeout(r, 0));
    }
  }

  onProgress({
    phase: 'verifying',
    statusText: 'All chunks sent — awaiting receiver SHA-256 integrity check...',
    transferredBytes: sentBytes,
    totalBytes: encryptedBytes.byteLength,
    transferredChunks: chunks.length,
    totalChunks: chunks.length,
    bufferedAmount: dc.bufferedAmount,
    backpressureActive: false,
    sha256,
  });

  dc.send(
    JSON.stringify({
      type: 'transfer-eof',
      transferId,
      sha256,
    })
  );

  const ack = await ackPromise;
  if (!ack.verified) {
    throw new Error(ack.error || 'Receiver reported SHA-256 integrity mismatch!');
  }

  onProgress({
    phase: 'completed',
    statusText: 'Transfer complete — Receiver verified SHA-256 integrity!',
    transferredBytes: sentBytes,
    totalBytes: encryptedBytes.byteLength,
    transferredChunks: chunks.length,
    totalChunks: chunks.length,
    bufferedAmount: 0,
    backpressureActive: false,
    sha256,
    verified: true,
  });
}

/**
 * Attaches chunk reassembly and SHA-256 verification handlers to an incoming WebRTC DataChannel.
 */
function receiveArchiveFromDataChannel(
  dc: RTCDataChannel,
  onProgress: (snap: TransferProgressSnapshot) => void,
  onComplete: (archive: ReceivedEncryptedArchive) => void,
  onError: (err: Error) => void
) {
  dc.binaryType = 'arraybuffer';
  let reassembler: ChunkReassembler | null = null;
  let eofReceived = false;
  let finalized = false;

  const tryFinalize = async () => {
    if (finalized || !reassembler || !eofReceived) return;
    finalized = true;

    onProgress({
      phase: 'verifying',
      statusText: 'Reassembling chunks & verifying SHA-256 digest...',
      transferredBytes: reassembler.meta.totalBytes,
      totalBytes: reassembler.meta.totalBytes,
      transferredChunks: reassembler.meta.totalChunks,
      totalChunks: reassembler.meta.totalChunks,
      bufferedAmount: 0,
      backpressureActive: false,
      sha256: reassembler.meta.sha256,
    });

    try {
      const result = await reassembler.reassembleAndVerify();
      if (!result.verified) {
        dc.send(
          JSON.stringify({
            type: 'transfer-ack',
            transferId: reassembler.meta.transferId,
            verified: false,
            error: `SHA-256 mismatch (expected ${result.expectedSha256.slice(0, 10)}, got ${result.computedSha256.slice(0, 10)})`,
          })
        );
        throw new Error('SHA-256 integrity check failed on received backup payload.');
      }

      dc.send(
        JSON.stringify({
          type: 'transfer-ack',
          transferId: reassembler.meta.transferId,
          verified: true,
        })
      );

      onProgress({
        phase: 'completed',
        statusText: 'Encrypted archive received & SHA-256 verified! Enter passphrase to mount.',
        transferredBytes: result.bytes.byteLength,
        totalBytes: result.bytes.byteLength,
        transferredChunks: reassembler.meta.totalChunks,
        totalChunks: reassembler.meta.totalChunks,
        bufferedAmount: 0,
        backpressureActive: false,
        sha256: result.computedSha256,
        verified: true,
      });

      onComplete({
        encryptedBytes: result.bytes,
        sha256: result.computedSha256,
        fileName: reassembler.meta.fileName,
        totalChunks: reassembler.meta.totalChunks,
      });
    } catch (err) {
      const error = err instanceof Error ? err : new Error(String(err));
      onProgress({
        phase: 'error',
        statusText: error.message,
        transferredBytes: 0,
        totalBytes: reassembler?.meta.totalBytes ?? 0,
        transferredChunks: 0,
        totalChunks: reassembler?.meta.totalChunks ?? 0,
        bufferedAmount: 0,
        backpressureActive: false,
        error: error.message,
      });
      onError(error);
    }
  };

  dc.onmessage = (ev) => {
    try {
      if (typeof ev.data === 'string') {
        const msg = JSON.parse(ev.data) as TransferControlMessage;
        if (msg.type === 'transfer-meta') {
          reassembler = new ChunkReassembler(msg);
          onProgress({
            phase: 'streaming',
            statusText: `Receiving ${msg.totalChunks} chunks (${Math.ceil(msg.totalBytes / 1024)} KB)...`,
            transferredBytes: 0,
            totalBytes: msg.totalBytes,
            transferredChunks: 0,
            totalChunks: msg.totalChunks,
            bufferedAmount: 0,
            backpressureActive: false,
            sha256: msg.sha256,
          });
          dc.send(
            JSON.stringify({
              type: 'transfer-ready',
              transferId: msg.transferId,
            })
          );
        } else if (msg.type === 'transfer-eof') {
          eofReceived = true;
          void tryFinalize();
        }
        return;
      }

      if (ev.data instanceof ArrayBuffer) {
        if (!reassembler) {
          throw new Error('Received binary chunk before transfer metadata.');
        }
        const { chunkIndex, chunkData } = decodeBinaryChunkFrame(ev.data);
        const state = reassembler.addChunk(chunkIndex, chunkData);

        onProgress({
          phase: 'streaming',
          statusText: `Receiving encrypted chunks (${state.receivedChunks} / ${state.totalChunks})...`,
          transferredBytes: state.receivedBytes,
          totalBytes: state.totalBytes,
          transferredChunks: state.receivedChunks,
          totalChunks: state.totalChunks,
          bufferedAmount: 0,
          backpressureActive: false,
          sha256: reassembler.meta.sha256,
        });

        if (state.isComplete && eofReceived) {
          void tryFinalize();
        }
      }
    } catch (err) {
      const error = err instanceof Error ? err : new Error(String(err));
      onError(error);
    }
  };
}

export interface TransferSessionController {
  cancel: () => void;
}

/**
 * Starts a WebRTC Receiving session via the local WebSocket signaling server.
 */
export async function startSignaledReceiverSession(options: {
  pairingCode: string;
  customSignalingUrl?: string;
  usePublicStun?: boolean;
  onProgress: (snap: TransferProgressSnapshot) => void;
  onArchiveReceived: (archive: ReceivedEncryptedArchive) => void;
  onError: (err: Error) => void;
}): Promise<TransferSessionController & { signalingUrl: string }> {
  const signaling = new SignalingClient();
  const pc = await createPeerConnection(Boolean(options.usePublicStun));
  const code = normalizePairingCodeInput(options.pairingCode);
  const pendingIce: RTCIceCandidateInit[] = [];
  let remoteDescSet = false;
  let peerJoined = false;
  let cancelled = false;
  let rehostTimer: ReturnType<typeof setTimeout> | null = null;
  let rehostAttempts = 0;

  const wakeRehost = () => {
    if (cancelled || peerJoined) return;
    if (typeof document !== 'undefined' && document.visibilityState !== 'visible') return;
    if (!signaling.isConnected()) {
      void tryRehost();
    }
  };

  const cleanup = () => {
    cancelled = true;
    if (rehostTimer) {
      clearTimeout(rehostTimer);
      rehostTimer = null;
    }
    if (typeof document !== 'undefined') {
      document.removeEventListener('visibilitychange', wakeRehost);
    }
    signaling.disconnect();
    try {
      pc.close();
    } catch {
      // ignore
    }
  };

  const tryRehost = async () => {
    if (cancelled || peerJoined || signaling.isConnected()) return;
    if (rehostAttempts >= 10) return;
    rehostAttempts++;
    options.onProgress({
      phase: 'waiting-for-peer',
      statusText: `Reconnecting to relay for code ${options.pairingCode}...`,
      transferredBytes: 0,
      totalBytes: 0,
      transferredChunks: 0,
      totalChunks: 0,
      bufferedAmount: 0,
      backpressureActive: false,
    });
    try {
      await signaling.connect(options.customSignalingUrl);
      if (cancelled || peerJoined) return;
      rehostAttempts = 0;
      signaling.hostRoom(code);
    } catch {
      if (!cancelled && !peerJoined) {
        rehostTimer = setTimeout(() => void tryRehost(), 2000);
      }
    }
  };

  signaling.onDisconnect(() => {
    if (cancelled || peerJoined) return;
    rehostTimer = setTimeout(() => void tryRehost(), 1500);
  });

  if (typeof document !== 'undefined') {
    document.addEventListener('visibilitychange', wakeRehost);
  }

  pc.onicecandidate = (ev) => {
    if (ev.candidate && signaling.isConnected()) {
      signaling.sendSignal(code, {
        candidate: ev.candidate.toJSON(),
      } satisfies SignalPayload);
    }
  };

  pc.ondatachannel = (ev) => {
    const dc = ev.channel;
    options.onProgress({
      phase: 'channel-open',
      statusText: 'Direct P2P DataChannel connected — awaiting backup stream...',
      transferredBytes: 0,
      totalBytes: 0,
      transferredChunks: 0,
      totalChunks: 0,
      bufferedAmount: 0,
      backpressureActive: false,
    });

    receiveArchiveFromDataChannel(
      dc,
      options.onProgress,
      (archive) => {
        setTimeout(cleanup, 400);
        options.onArchiveReceived(archive);
      },
      (err) => {
        cleanup();
        options.onError(err);
      }
    );
  };

  signaling.onEvent(async (event) => {
    if (cancelled) return;
    try {
      if (event.type === 'error') {
        throw new Error(event.message);
      }
      if (event.type === 'room-hosted') {
        options.onProgress({
          phase: 'waiting-for-peer',
          statusText: `Ready — waiting for sending device on pairing code ${options.pairingCode}...`,
          transferredBytes: 0,
          totalBytes: 0,
          transferredChunks: 0,
          totalChunks: 0,
          bufferedAmount: 0,
          backpressureActive: false,
        });
      }
      if (event.type === 'peer-joined') {
        peerJoined = true;
        options.onProgress({
          phase: 'negotiating-webrtc',
          statusText: 'Sending device joined room — negotiating direct WebRTC link...',
          transferredBytes: 0,
          totalBytes: 0,
          transferredChunks: 0,
          totalChunks: 0,
          bufferedAmount: 0,
          backpressureActive: false,
        });
      }
      if (event.type === 'signal') {
        const payload = event.payload as SignalPayload;
        if (payload.sdp && payload.sdp.type === 'offer') {
          await pc.setRemoteDescription(payload.sdp);
          remoteDescSet = true;
          for (const cand of pendingIce.splice(0)) {
            await pc.addIceCandidate(cand);
          }
          const answer = await pc.createAnswer();
          await pc.setLocalDescription(answer);
          signaling.sendSignal(code, {
            sdp: { type: answer.type, sdp: answer.sdp },
          } satisfies SignalPayload);
        } else if (payload.candidate) {
          if (remoteDescSet) {
            await pc.addIceCandidate(payload.candidate);
          } else {
            pendingIce.push(payload.candidate);
          }
        }
      }
    } catch (err) {
      const error = err instanceof Error ? err : new Error(String(err));
      cleanup();
      options.onProgress({
        phase: 'error',
        statusText: error.message,
        transferredBytes: 0,
        totalBytes: 0,
        transferredChunks: 0,
        totalChunks: 0,
        bufferedAmount: 0,
        backpressureActive: false,
        error: error.message,
      });
      options.onError(error);
    }
  });

  const signalingUrl = await signaling.connect(options.customSignalingUrl);
  signaling.hostRoom(code);

  options.onProgress({
    phase: 'waiting-for-peer',
    statusText: `Waiting for sending device on pairing code ${options.pairingCode}...`,
    transferredBytes: 0,
    totalBytes: 0,
    transferredChunks: 0,
    totalChunks: 0,
    bufferedAmount: 0,
    backpressureActive: false,
  });

  return {
    signalingUrl,
    cancel: cleanup,
  };
}

/**
 * Starts a WebRTC Sending session via the local WebSocket signaling server.
 */
export async function startSignaledSenderSession(options: {
  pairingCode: string;
  encryptedBytes: Uint8Array;
  fileName: string;
  chunkSizeBytes?: number;
  customSignalingUrl?: string;
  usePublicStun?: boolean;
  onProgress: (snap: TransferProgressSnapshot) => void;
}): Promise<TransferSessionController> {
  const signaling = new SignalingClient();
  const pc = await createPeerConnection(Boolean(options.usePublicStun));
  const code = normalizePairingCodeInput(options.pairingCode);
  const pendingIce: RTCIceCandidateInit[] = [];
  let remoteDescSet = false;
  let cancelled = false;
  let joinRetries = 0;
  let joinRetryTimer: ReturnType<typeof setTimeout> | null = null;

  const cleanup = () => {
    cancelled = true;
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

  const dc = pc.createDataChannel('messaging-backup-stream', {
    ordered: true,
  });

  pc.onicecandidate = (ev) => {
    if (ev.candidate && signaling.isConnected()) {
      signaling.sendSignal(code, {
        candidate: ev.candidate.toJSON(),
      } satisfies SignalPayload);
    }
  };

  const completionPromise = new Promise<void>((resolve, reject) => {
    dc.onopen = () => {
      streamArchiveOverDataChannel(
        dc,
        options.encryptedBytes,
        options.fileName,
        options.chunkSizeBytes ?? DEFAULT_CHUNK_BYTES,
        options.onProgress
      )
        .then(() => {
          setTimeout(cleanup, 400);
          resolve();
        })
        .catch((err) => {
          cleanup();
          reject(err);
        });
    };

    dc.onerror = () => {
      if (!cancelled) {
        cleanup();
        reject(new Error('WebRTC DataChannel transport error.'));
      }
    };

    signaling.onEvent(async (event) => {
      if (cancelled) return;
      try {
        if (event.type === 'error') {
          if (
            event.message.toLowerCase().includes('no receiving device found') &&
            joinRetries < 3
          ) {
            joinRetries++;
            options.onProgress({
              phase: 'negotiating-webrtc',
              statusText: `Looking for receiving device on code ${options.pairingCode} (attempt ${joinRetries + 1}/4)...`,
              transferredBytes: 0,
              totalBytes: options.encryptedBytes.byteLength,
              transferredChunks: 0,
              totalChunks: 0,
              bufferedAmount: 0,
              backpressureActive: false,
            });
            joinRetryTimer = setTimeout(() => {
              if (!cancelled && signaling.isConnected()) {
                signaling.joinRoom(code);
              }
            }, 800);
            return;
          }
          if (event.message.toLowerCase().includes('no receiving device found')) {
            throw new Error(
              `${event.message} Make sure the receiving device is open on Transfer → Receive with this code.`
            );
          }
          throw new Error(event.message);
        }
        if (event.type === 'room-joined') {
          options.onProgress({
            phase: 'negotiating-webrtc',
            statusText: 'Paired with receiver — negotiating WebRTC DataChannel...',
            transferredBytes: 0,
            totalBytes: options.encryptedBytes.byteLength,
            transferredChunks: 0,
            totalChunks: 0,
            bufferedAmount: 0,
            backpressureActive: false,
          });

          const offer = await pc.createOffer();
          await pc.setLocalDescription(offer);
          signaling.sendSignal(code, {
            sdp: { type: offer.type, sdp: offer.sdp },
          } satisfies SignalPayload);
        } else if (event.type === 'signal') {
          const payload = event.payload as SignalPayload;
          if (payload.sdp && payload.sdp.type === 'answer') {
            await pc.setRemoteDescription(payload.sdp);
            remoteDescSet = true;
            for (const cand of pendingIce.splice(0)) {
              await pc.addIceCandidate(cand);
            }
          } else if (payload.candidate) {
            if (remoteDescSet) {
              await pc.addIceCandidate(payload.candidate);
            } else {
              pendingIce.push(payload.candidate);
            }
          }
        }
      } catch (err) {
        const error = err instanceof Error ? err : new Error(String(err));
        cleanup();
        options.onProgress({
          phase: 'error',
          statusText: error.message,
          transferredBytes: 0,
          totalBytes: options.encryptedBytes.byteLength,
          transferredChunks: 0,
          totalChunks: 0,
          bufferedAmount: 0,
          backpressureActive: false,
          error: error.message,
        });
        reject(error);
      }
    });
  });

  await signaling.connect(options.customSignalingUrl);
  signaling.joinRoom(code);

  // Run transfer completion handler in background while returning cancel controller
  completionPromise.catch((err) => {
    const msg = err instanceof Error ? err.message : String(err);
    options.onProgress({
      phase: 'error',
      statusText: msg,
      transferredBytes: 0,
      totalBytes: options.encryptedBytes.byteLength,
      transferredChunks: 0,
      totalChunks: 0,
      bufferedAmount: 0,
      backpressureActive: false,
      error: msg,
    });
  });

  return { cancel: cleanup };
}

/**
 * Manual Copy-Paste SDP Fallback (Serverless Two-Tab / Airgapped WebRTC):
 * Step 1 (Sender): Generates a single compressed Offer SDP token containing gathered ICE candidates,
 * then accepts the Receiver's Answer SDP token to open the DataChannel and stream chunks.
 */
export async function createManualSdpSender(options: {
  encryptedBytes: Uint8Array;
  fileName: string;
  chunkSizeBytes?: number;
  usePublicStun?: boolean;
  onProgress: (snap: TransferProgressSnapshot) => void;
}): Promise<{
  offerToken: string;
  acceptAnswerToken: (answerToken: string) => Promise<void>;
  cancel: () => void;
}> {
  const pc = await createPeerConnection(Boolean(options.usePublicStun));
  const dc = pc.createDataChannel('messaging-backup-stream', { ordered: true });

  const cancel = () => {
    try {
      pc.close();
    } catch {
      // ignore
    }
  };

  dc.onopen = () => {
    streamArchiveOverDataChannel(
      dc,
      options.encryptedBytes,
      options.fileName,
      options.chunkSizeBytes ?? DEFAULT_CHUNK_BYTES,
      options.onProgress
    )
      .then(() => {
        setTimeout(cancel, 400);
      })
      .catch((err) => {
        const msg = err instanceof Error ? err.message : String(err);
        options.onProgress({
          phase: 'error',
          statusText: msg,
          transferredBytes: 0,
          totalBytes: options.encryptedBytes.byteLength,
          transferredChunks: 0,
          totalChunks: 0,
          bufferedAmount: 0,
          backpressureActive: false,
          error: msg,
        });
        cancel();
      });
  };

  options.onProgress({
    phase: 'negotiating-webrtc',
    statusText: 'Gathering local ICE candidates for Manual SDP Offer...',
    transferredBytes: 0,
    totalBytes: options.encryptedBytes.byteLength,
    transferredChunks: 0,
    totalChunks: 0,
    bufferedAmount: 0,
    backpressureActive: false,
  });

  const offer = await pc.createOffer();
  await pc.setLocalDescription(offer);
  const fullLocalOffer = await waitForIceGatheringComplete(pc);
  const offerToken = await encodeManualSdpToken(fullLocalOffer);

  options.onProgress({
    phase: 'waiting-for-peer',
    statusText: 'Offer Token ready — copy to Receiving Device and paste back its Answer Token.',
    transferredBytes: 0,
    totalBytes: options.encryptedBytes.byteLength,
    transferredChunks: 0,
    totalChunks: 0,
    bufferedAmount: 0,
    backpressureActive: false,
  });

  const acceptAnswerToken = async (answerToken: string) => {
    const answerDesc = await decodeManualSdpToken(answerToken);
    if (answerDesc.type !== 'answer') {
      throw new Error('Expected an Answer SDP token from the receiving device.');
    }
    options.onProgress({
      phase: 'negotiating-webrtc',
      statusText: 'Answer SDP applied — opening P2P DataChannel...',
      transferredBytes: 0,
      totalBytes: options.encryptedBytes.byteLength,
      transferredChunks: 0,
      totalChunks: 0,
      bufferedAmount: 0,
      backpressureActive: false,
    });
    await pc.setRemoteDescription(answerDesc);
  };

  return {
    offerToken,
    acceptAnswerToken,
    cancel,
  };
}

/**
 * Manual Copy-Paste SDP Fallback (Receiver):
 * Accepts the Sender's Offer SDP token, produces a single compressed Answer SDP token,
 * and waits for the incoming DataChannel chunk stream.
 */
export async function createManualSdpReceiver(options: {
  offerToken: string;
  usePublicStun?: boolean;
  onProgress: (snap: TransferProgressSnapshot) => void;
  onArchiveReceived: (archive: ReceivedEncryptedArchive) => void;
  onError: (err: Error) => void;
}): Promise<{
  answerToken: string;
  cancel: () => void;
}> {
  const offerDesc = await decodeManualSdpToken(options.offerToken);
  if (offerDesc.type !== 'offer') {
    throw new Error('Expected an Offer SDP token from the sending device.');
  }

  const pc = await createPeerConnection(Boolean(options.usePublicStun));
  const cancel = () => {
    try {
      pc.close();
    } catch {
      // ignore
    }
  };

  pc.ondatachannel = (ev) => {
    receiveArchiveFromDataChannel(
      ev.channel,
      options.onProgress,
      (archive) => {
        setTimeout(cancel, 400);
        options.onArchiveReceived(archive);
      },
      (err) => {
        cancel();
        options.onError(err);
      }
    );
  };

  options.onProgress({
    phase: 'negotiating-webrtc',
    statusText: 'Processing Offer & gathering ICE candidates for Answer SDP...',
    transferredBytes: 0,
    totalBytes: 0,
    transferredChunks: 0,
    totalChunks: 0,
    bufferedAmount: 0,
    backpressureActive: false,
  });

  await pc.setRemoteDescription(offerDesc);
  const answer = await pc.createAnswer();
  await pc.setLocalDescription(answer);
  const fullAnswer = await waitForIceGatheringComplete(pc);
  const answerToken = await encodeManualSdpToken(fullAnswer);

  options.onProgress({
    phase: 'waiting-for-peer',
    statusText: 'Answer Token ready — copy and paste it into the Sending Device to start streaming.',
    transferredBytes: 0,
    totalBytes: 0,
    transferredChunks: 0,
    totalChunks: 0,
    bufferedAmount: 0,
    backpressureActive: false,
  });

  return {
    answerToken,
    cancel,
  };
}
