import http from 'node:http';
import crypto from 'node:crypto';
import { WebSocketServer, WebSocket } from 'ws';

/**
 * Local Node.js WebSocket signaling & E2E chat relay (mirrors worker/src/index.ts):
 *  - ECDSA P-256 challenge-response authentication for friend-code ownership
 *  - TOFU key pinning in memory (`codeOwners`) to block friend-code hijacking
 *  - Public-key lookup (`chat-lookup`) enabling first-message E2E encryption
 *  - Offline queue (14-day TTL, 500 msg/code cap) deleted immediately on `chat-ack`
 */

const PORT = Number(process.env.SIGNALING_PORT || 8787);
const ROOM_TTL_MS = 15 * 60 * 1000;
const OFFLINE_TTL_MS = 14 * 24 * 60 * 60 * 1000;
const BLOB_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const BLOB_AUTH_MAX_SKEW_MS = 5 * 60 * 1000;
const MAX_BLOB_BYTES = 15 * 1024 * 1024;
const MAX_QUEUED_PER_CODE = 500;
const MAX_PACKET_BYTES = 64 * 1024;
const RATE_LIMIT_WINDOW_MS = 10_000;
const RATE_LIMIT_MAX_EVENTS = 60;

interface PairingRoom {
  code: string;
  host: WebSocket;
  guest: WebSocket | null;
  createdAt: number;
}

interface QueuedChatItem {
  id: string;
  packet: unknown;
  createdAt: number;
}

interface CodeOwnerRecord {
  thumbprint: string;
  signingPublicJwk: JsonWebKey;
  encryptionPublicJwk: JsonWebKey;
}

interface PendingAuth {
  code: string;
  nonce: string;
  signingPublicJwk: JsonWebKey;
  encryptionPublicJwk: JsonWebKey;
}

interface RateState {
  windowStart: number;
  count: number;
}

type ClientSignalPacket =
  | { type: 'host-room'; code: string }
  | { type: 'join-room'; code: string }
  | { type: 'signal'; code: string; payload: unknown }
  | { type: 'leave-room'; code?: string }
  | { type: 'chat-retire'; code?: string }
  | {
      type: 'chat-auth-request';
      code: string;
      signingPublicJwk: JsonWebKey;
      encryptionPublicJwk: JsonWebKey;
    }
  | { type: 'chat-auth-response'; code: string; signature: string }
  | { type: 'chat-lookup'; code: string }
  | { type: 'chat-unregister'; code?: string }
  | { type: 'chat-ack'; messageId: string }
  | { type: 'chat-send'; toCode: string; packet: unknown }
  | { type: 'chat-self-sync'; payload: unknown }
  | { type: 'call-signal'; toCode: string; payload: unknown }
  | { type: 'file-offer'; toCode: string; roomCode: string; fileMeta: unknown }
  | { type: 'ping' };

function normalizePairingCode(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9]/g, '').toUpperCase();
}

async function computePublicKeyThumbprint(jwk: JsonWebKey): Promise<string> {
  const key = await crypto.webcrypto.subtle.importKey(
    'jwk',
    jwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['verify']
  );
  const spki = await crypto.webcrypto.subtle.exportKey('spki', key);
  const digest = await crypto.webcrypto.subtle.digest('SHA-256', spki);
  return Buffer.from(digest).toString('hex');
}

async function verifyChallengeSignature(
  normalizedCode: string,
  nonce: string,
  signatureBase64: string,
  signingPublicJwk: JsonWebKey
): Promise<boolean> {
  try {
    const publicKey = await crypto.webcrypto.subtle.importKey(
      'jwk',
      signingPublicJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
    const payload = new TextEncoder().encode(`auth:${normalizedCode}:${nonce}`);
    const sigBytes = Buffer.from(signatureBase64, 'base64');
    return await crypto.webcrypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      publicKey,
      sigBytes,
      payload
    );
  } catch {
    return false;
  }
}

async function verifyBlobPutSignature(
  dropId: string,
  timestampRaw: string,
  signatureBase64: string,
  signingPublicJwk: JsonWebKey
): Promise<boolean> {
  const ts = Number(timestampRaw);
  if (!Number.isFinite(ts) || Math.abs(Date.now() - ts) > BLOB_AUTH_MAX_SKEW_MS) {
    return false;
  }
  try {
    const publicKey = await crypto.webcrypto.subtle.importKey(
      'jwk',
      signingPublicJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
    const payload = new TextEncoder().encode(`blob-put:${dropId}:${ts}`);
    const sigBytes = Buffer.from(signatureBase64, 'base64');
    return await crypto.webcrypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      publicKey,
      sigBytes,
      payload
    );
  } catch {
    return false;
  }
}

export function startSignalingServer(port: number = PORT) {
  const rooms = new Map<string, PairingRoom>();
  const socketToRoom = new Map<WebSocket, string>();
  const chatSocketsByCode = new Map<string, Set<WebSocket>>();
  const socketToChatCode = new Map<WebSocket, string>();
  const offlineQueueByCode = new Map<string, QueuedChatItem[]>();
  const codeOwners = new Map<string, CodeOwnerRecord>();
  const retiredCodes = new Set<string>();
  const pendingAuthBySocket = new Map<WebSocket, PendingAuth>();
  const rateStateBySocket = new Map<WebSocket, RateState>();
  const encryptedBlobs = new Map<string, { data: Buffer; createdAt: number }>();

  const CORS_HEADERS = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, PUT, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, X-Auth-Code, X-Auth-Timestamp, X-Auth-Signature',
  };

  const server = http.createServer((req, res) => {
    if (req.method === 'OPTIONS') {
      res.writeHead(204, CORS_HEADERS);
      res.end();
      return;
    }

    if (req.url === '/turn-credentials' && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'application/json', ...CORS_HEADERS });
      res.end(
        JSON.stringify({
          iceServers: [
            { urls: 'stun:stun.cloudflare.com:3478' },
            { urls: 'stun:stun.l.google.com:19302' },
          ],
        })
      );
      return;
    }

    if (req.url === '/health') {
      res.writeHead(200, {
        'Content-Type': 'application/json',
        ...CORS_HEADERS,
      });
      res.end(
        JSON.stringify({
          status: 'ok',
          service: 'messaging-webrtc-signaling',
          activeRooms: rooms.size,
          offlineQueue: true,
          challengeAuth: true,
          encryptedDrops: 'memory',
        })
      );
      return;
    }

    if (req.url && req.url.startsWith('/blob/')) {
      const dropId = req.url.slice('/blob/'.length);
      if (!/^[a-zA-Z0-9_-]{8,80}$/.test(dropId)) {
        res.writeHead(400, CORS_HEADERS);
        res.end('Invalid blob ID');
        return;
      }

      const now = Date.now();
      for (const [k, v] of encryptedBlobs.entries()) {
        if (now - v.createdAt > BLOB_TTL_MS) encryptedBlobs.delete(k);
      }

      if (req.method === 'PUT') {
        const authCode = normalizePairingCode(
          String(req.headers['x-auth-code'] ?? '')
        );
        const authTs = String(req.headers['x-auth-timestamp'] ?? '');
        const authSig = String(req.headers['x-auth-signature'] ?? '');
        const owner = authCode ? codeOwners.get(authCode) : undefined;

        if (!owner || !authTs || !authSig) {
          res.writeHead(401, CORS_HEADERS);
          res.end('Unauthorized blob upload');
          return;
        }

        void verifyBlobPutSignature(
          dropId,
          authTs,
          authSig,
          owner.signingPublicJwk
        ).then((valid) => {
          if (!valid) {
            res.writeHead(401, CORS_HEADERS);
            res.end('Unauthorized blob upload');
            return;
          }

          const chunks: Buffer[] = [];
          let total = 0;
          req.on('data', (chunk: Buffer) => {
            total += chunk.length;
            if (total <= MAX_BLOB_BYTES) {
              chunks.push(chunk);
            }
          });
          req.on('end', () => {
            if (total === 0 || total > MAX_BLOB_BYTES) {
              res.writeHead(413, CORS_HEADERS);
              res.end('Blob exceeds 15 MB limit');
              return;
            }
            encryptedBlobs.set(dropId, {
              data: Buffer.concat(chunks),
              createdAt: Date.now(),
            });
            res.writeHead(200, { 'Content-Type': 'application/json', ...CORS_HEADERS });
            res.end(JSON.stringify({ ok: true, dropId }));
          });
        });
        return;
      }

      if (req.method === 'GET') {
        const entry = encryptedBlobs.get(dropId);
        if (!entry) {
          res.writeHead(404, CORS_HEADERS);
          res.end('Not found');
          return;
        }
        res.writeHead(200, {
          'Content-Type': 'application/octet-stream',
          ...CORS_HEADERS,
        });
        res.end(entry.data);
        return;
      }

      if (req.method === 'DELETE') {
        encryptedBlobs.delete(dropId);
        res.writeHead(200, { 'Content-Type': 'application/json', ...CORS_HEADERS });
        res.end(JSON.stringify({ ok: true }));
        return;
      }

      res.writeHead(405, CORS_HEADERS);
      res.end('Method not allowed');
      return;
    }

    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('Messaging Local WebRTC Signaling Server (Zero Storage)\n');
  });

  const wss = new WebSocketServer({ server, maxPayload: MAX_PACKET_BYTES });

  function sendJson(ws: WebSocket | null, payload: Record<string, unknown>) {
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(payload));
    }
  }

  function checkRateLimit(ws: WebSocket): boolean {
    const now = Date.now();
    const state = rateStateBySocket.get(ws);
    if (!state || now - state.windowStart > RATE_LIMIT_WINDOW_MS) {
      rateStateBySocket.set(ws, { windowStart: now, count: 1 });
      return true;
    }
    state.count++;
    if (state.count > RATE_LIMIT_MAX_EVENTS) {
      sendJson(ws, { type: 'error', message: 'Rate limit exceeded. Slow down.' });
      return false;
    }
    return true;
  }

  function leaveCurrentRoom(ws: WebSocket) {
    const code = socketToRoom.get(ws);
    if (!code) return;
    socketToRoom.delete(ws);

    const room = rooms.get(code);
    if (!room) return;

    if (room.host === ws) {
      if (room.guest) {
        socketToRoom.delete(room.guest);
        sendJson(room.guest, { type: 'peer-left', code });
      }
      rooms.delete(code);
    } else if (room.guest === ws) {
      room.guest = null;
      sendJson(room.host, { type: 'peer-left', code });
    }
  }

  function unregisterChat(ws: WebSocket) {
    pendingAuthBySocket.delete(ws);
    const code = socketToChatCode.get(ws);
    if (!code) return;
    socketToChatCode.delete(ws);
    const set = chatSocketsByCode.get(code);
    if (set) {
      set.delete(ws);
      if (set.size === 0) {
        chatSocketsByCode.delete(code);
      }
    }
  }

  wss.on('connection', (ws) => {
    sendJson(ws, { type: 'welcome', serverTime: Date.now() });

    ws.on('message', async (rawBuf) => {
      if (!checkRateLimit(ws)) return;

      const text = rawBuf.toString();
      if (text.length > MAX_PACKET_BYTES) {
        sendJson(ws, { type: 'error', message: 'Packet exceeds 64 KB limit.' });
        return;
      }

      let msg: ClientSignalPacket;
      try {
        msg = JSON.parse(text) as ClientSignalPacket;
      } catch {
        sendJson(ws, { type: 'error', message: 'Invalid JSON signaling packet.' });
        return;
      }

      if (msg.type === 'ping') {
        sendJson(ws, { type: 'pong' });
        return;
      }

      if (msg.type === 'chat-auth-request') {
        const code = normalizePairingCode(msg.code || '');
        if (
          code.length < 3 ||
          code.length > 24 ||
          !msg.signingPublicJwk ||
          !msg.encryptionPublicJwk
        ) {
          sendJson(ws, { type: 'error', message: 'Invalid auth request payload.' });
          return;
        }
        if (retiredCodes.has(code)) {
          sendJson(ws, {
            type: 'error',
            message: 'This friend code has been permanently retired.',
          });
          return;
        }
        const nonce = crypto.randomBytes(32).toString('hex');
        pendingAuthBySocket.set(ws, {
          code,
          nonce,
          signingPublicJwk: msg.signingPublicJwk,
          encryptionPublicJwk: msg.encryptionPublicJwk,
        });
        sendJson(ws, { type: 'chat-challenge', code, nonce });
        return;
      }

      if (msg.type === 'chat-auth-response') {
        const pending = pendingAuthBySocket.get(ws);
        const code = normalizePairingCode(msg.code || '');
        pendingAuthBySocket.delete(ws);

        if (!pending || pending.code !== code) {
          sendJson(ws, { type: 'error', message: 'No pending authentication challenge.' });
          return;
        }

        const valid = await verifyChallengeSignature(
          code,
          pending.nonce,
          String(msg.signature || ''),
          pending.signingPublicJwk
        );
        if (!valid) {
          sendJson(ws, { type: 'error', message: 'Friend-code authentication failed.' });
          return;
        }

        let thumbprint: string;
        try {
          thumbprint = await computePublicKeyThumbprint(pending.signingPublicJwk);
        } catch {
          sendJson(ws, { type: 'error', message: 'Invalid signing public key.' });
          return;
        }

        if (retiredCodes.has(code)) {
          sendJson(ws, {
            type: 'error',
            message: 'This friend code has been permanently retired.',
          });
          return;
        }

        const existingOwner = codeOwners.get(code);
        if (existingOwner && existingOwner.thumbprint !== thumbprint) {
          sendJson(ws, {
            type: 'error',
            message: 'Friend code is already bound to a different cryptographic key.',
          });
          return;
        }

        codeOwners.set(code, {
          thumbprint,
          signingPublicJwk: pending.signingPublicJwk,
          encryptionPublicJwk: pending.encryptionPublicJwk,
        });

        unregisterChat(ws);
        let set = chatSocketsByCode.get(code);
        if (!set) {
          set = new Set();
          chatSocketsByCode.set(code, set);
        }
        set.add(ws);
        socketToChatCode.set(ws, code);
        sendJson(ws, { type: 'chat-registered', code });

        const queue = offlineQueueByCode.get(code);
        if (queue && queue.length > 0) {
          const cutoff = Date.now() - OFFLINE_TTL_MS;
          const validQueue = queue.filter((q) => q.createdAt >= cutoff);
          offlineQueueByCode.set(code, validQueue);
          for (const item of validQueue) {
            sendJson(ws, { type: 'chat-message', packet: item.packet, offline: true });
          }
        }
        return;
      }

      if (msg.type === 'chat-lookup') {
        const code = normalizePairingCode(msg.code || '');
        if (code && retiredCodes.has(code)) {
          sendJson(ws, {
            type: 'chat-peer-key',
            code,
            online: false,
            retired: true,
            signingPublicJwk: null,
            encryptionPublicJwk: null,
          });
          return;
        }
        const owner = code ? codeOwners.get(code) : undefined;
        const peers = code ? chatSocketsByCode.get(code) : undefined;
        const online = Boolean(peers && [...peers].some((s) => s !== ws && s.readyState === WebSocket.OPEN));
        sendJson(ws, {
          type: 'chat-peer-key',
          code,
          online,
          signingPublicJwk: owner?.signingPublicJwk ?? null,
          encryptionPublicJwk: owner?.encryptionPublicJwk ?? null,
        });
        return;
      }

      if (msg.type === 'chat-self-sync') {
        const ownCode = socketToChatCode.get(ws);
        if (!ownCode) return;
        const recipients = chatSocketsByCode.get(ownCode);
        if (recipients) {
          for (const target of recipients) {
            if (target !== ws && target.readyState === WebSocket.OPEN) {
              sendJson(target, { type: 'chat-self-sync', payload: msg.payload });
            }
          }
        }
        return;
      }

      if (msg.type === 'call-signal') {
        const toCode = normalizePairingCode(msg.toCode || '');
        const fromCode = socketToChatCode.get(ws);
        if (!toCode || !fromCode) return;
        const recipients = chatSocketsByCode.get(toCode);
        let delivered = 0;
        if (recipients) {
          for (const target of recipients) {
            if (target !== ws && target.readyState === WebSocket.OPEN) {
              sendJson(target, {
                type: 'call-signal',
                fromCode,
                payload: msg.payload,
              });
              delivered++;
            }
          }
        }
        const payloadObj = msg.payload as { kind?: string } | undefined;
        if (delivered === 0 && payloadObj?.kind === 'offer') {
          sendJson(ws, { type: 'call-unavailable', toCode });
        }
        return;
      }

      if (msg.type === 'file-offer') {
        const toCode = normalizePairingCode(msg.toCode || '');
        const fromCode = socketToChatCode.get(ws);
        if (!toCode || !fromCode) return;
        const recipients = chatSocketsByCode.get(toCode);
        if (recipients) {
          for (const target of recipients) {
            if (target !== ws && target.readyState === WebSocket.OPEN) {
              sendJson(target, {
                type: 'file-offer',
                fromCode,
                roomCode: msg.roomCode,
                fileMeta: msg.fileMeta,
              });
            }
          }
        }
        return;
      }

      if (msg.type === 'chat-unregister') {
        unregisterChat(ws);
        return;
      }

      if (msg.type === 'chat-retire') {
        const ownCode = socketToChatCode.get(ws);
        const code = normalizePairingCode(msg.code || ownCode || '');
        if (!code || ownCode !== code) {
          sendJson(ws, {
            type: 'error',
            message: 'Only the authenticated owner can retire a friend code.',
          });
          return;
        }
        retiredCodes.add(code);
        codeOwners.delete(code);
        offlineQueueByCode.delete(code);
        const sockets = chatSocketsByCode.get(code);
        if (sockets) {
          for (const sock of [...sockets]) {
            unregisterChat(sock);
          }
        }
        sendJson(ws, { type: 'chat-retired', code });
        return;
      }

      if (msg.type === 'chat-ack') {
        const code = socketToChatCode.get(ws);
        const messageId = String(msg.messageId || '').trim();
        if (code && messageId) {
          const queue = offlineQueueByCode.get(code);
          if (queue) {
            const next = queue.filter((q) => q.id !== messageId);
            if (next.length === 0) offlineQueueByCode.delete(code);
            else offlineQueueByCode.set(code, next);
          }
        }
        return;
      }

      if (msg.type === 'chat-send') {
        const targetCode = normalizePairingCode(msg.toCode || '');
        if (!targetCode) return;

        const pkt = msg.packet as { messageId?: unknown } | undefined;
        const messageId =
          typeof pkt?.messageId === 'string' && pkt.messageId.trim()
            ? pkt.messageId.trim()
            : crypto.randomUUID();

        if (retiredCodes.has(targetCode)) {
          sendJson(ws, {
            type: 'chat-rejected',
            reason: 'retired',
            messageId,
            toCode: targetCode,
            message: `Account #${targetCode} was permanently deleted.`,
          });
          return;
        }

        // Security: never accept or queue messages for unregistered / non-existent friend codes.
        if (!codeOwners.has(targetCode)) {
          sendJson(ws, {
            type: 'chat-rejected',
            reason: 'not-found',
            messageId,
            toCode: targetCode,
            message: `Account #${targetCode} does not exist.`,
          });
          return;
        }

        // Always persist in offline queue until recipient sends `chat-ack`
        const existing = offlineQueueByCode.get(targetCode) ?? [];
        if (!existing.some((q) => q.id === messageId)) {
          existing.push({ id: messageId, packet: msg.packet, createdAt: Date.now() });
          while (existing.length > MAX_QUEUED_PER_CODE) {
            existing.shift();
          }
          offlineQueueByCode.set(targetCode, existing);
        }

        // Confirm persistence to sender immediately
        sendJson(ws, { type: 'chat-accepted', messageId, toCode: targetCode });

        let delivered = 0;
        const recipients = chatSocketsByCode.get(targetCode);
        if (recipients) {
          for (const target of recipients) {
            if (target !== ws && target.readyState === WebSocket.OPEN) {
              sendJson(target, { type: 'chat-message', packet: msg.packet });
              delivered++;
            }
          }
        }
        if (delivered === 0) {
          sendJson(ws, { type: 'chat-queued', messageId, toCode: targetCode });
        }
        return;
      }

      if (msg.type === 'leave-room') {
        leaveCurrentRoom(ws);
        return;
      }

      if (msg.type === 'host-room') {
        const code = normalizePairingCode(msg.code || '');
        if (code.length < 4 || code.length > 24) {
          sendJson(ws, { type: 'error', message: 'Pairing code must be 4-24 characters.' });
          return;
        }

        leaveCurrentRoom(ws);

        const existing = rooms.get(code);
        if (existing && existing.host !== ws && existing.host.readyState === WebSocket.OPEN) {
          sendJson(ws, {
            type: 'error',
            message: 'Pairing code is already in use. Generate a fresh code.',
          });
          return;
        }

        rooms.set(code, {
          code,
          host: ws,
          guest: null,
          createdAt: Date.now(),
        });
        socketToRoom.set(ws, code);
        sendJson(ws, { type: 'room-hosted', code });
        return;
      }

      if (msg.type === 'join-room') {
        const code = normalizePairingCode(msg.code || '');
        const room = rooms.get(code);

        if (!room || room.host.readyState !== WebSocket.OPEN) {
          rooms.delete(code);
          sendJson(ws, {
            type: 'error',
            message: `No receiving device found waiting on code "${msg.code}".`,
          });
          return;
        }

        if (room.host === ws) {
          sendJson(ws, {
            type: 'error',
            message: 'Cannot join your own receiving session from the same tab.',
          });
          return;
        }

        if (room.guest && room.guest.readyState === WebSocket.OPEN) {
          sendJson(ws, {
            type: 'error',
            message: 'That pairing code already has a connected sending device.',
          });
          return;
        }

        leaveCurrentRoom(ws);
        room.guest = ws;
        socketToRoom.set(ws, code);

        sendJson(ws, { type: 'room-joined', code });
        sendJson(room.host, { type: 'peer-joined', code });
        return;
      }

      if (msg.type === 'signal') {
        const code = normalizePairingCode(msg.code || socketToRoom.get(ws) || '');
        const room = rooms.get(code);
        if (!room) {
          sendJson(ws, { type: 'error', message: 'Signaling room no longer exists.' });
          return;
        }

        const target = ws === room.host ? room.guest : ws === room.guest ? room.host : null;
        if (!target || target.readyState !== WebSocket.OPEN) {
          sendJson(ws, { type: 'error', message: 'Peer is not connected yet.' });
          return;
        }

        sendJson(target, {
          type: 'signal',
          code,
          payload: msg.payload,
        });
      }
    });

    ws.on('close', () => {
      leaveCurrentRoom(ws);
      unregisterChat(ws);
      rateStateBySocket.delete(ws);
    });

    ws.on('error', () => {
      leaveCurrentRoom(ws);
      unregisterChat(ws);
      rateStateBySocket.delete(ws);
    });
  });

  const cleanupInterval = setInterval(() => {
    const now = Date.now();
    for (const [code, room] of rooms.entries()) {
      if (now - room.createdAt > ROOM_TTL_MS || room.host.readyState !== WebSocket.OPEN) {
        sendJson(room.host, { type: 'error', message: 'Pairing code expired.' });
        sendJson(room.guest, { type: 'error', message: 'Pairing room expired.' });
        if (room.guest) socketToRoom.delete(room.guest);
        socketToRoom.delete(room.host);
        rooms.delete(code);
      }
    }
  }, 60_000);

  server.listen(port, '0.0.0.0', () => {
    console.log(
      `WebRTC Signaling Server listening on ws://localhost:${port} (LAN-accessible on 0.0.0.0:${port})`
    );
  });

  return {
    server,
    wss,
    close: () => {
      clearInterval(cleanupInterval);
      wss.close();
      server.close();
    },
  };
}

const isDirectExecution =
  typeof process !== 'undefined' &&
  Array.isArray(process.argv) &&
  process.argv[1] &&
  process.argv[1].replace(/\\/g, '/').endsWith('server/signaling.ts');

if (isDirectExecution) {
  startSignalingServer(PORT);
}
