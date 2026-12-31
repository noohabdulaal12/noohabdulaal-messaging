/**
 * Cloudflare Worker + Durable Objects (WebSocket Hibernation API + SQLite) + Optional R2
 * Hardened signaling, live E2E chat relay, and blind encrypted file drop for messaging.noohabdulaal.com.
 */

export interface Env {
  RELAY_ROOM: DurableObjectNamespace;
  /** Optional Cloudflare R2 bucket for larger offline encrypted file drops (up to 15 MB+). */
  MEDIA_BUCKET?: R2Bucket;
  /** Optional Cloudflare Realtime TURN credentials (set via `wrangler secret put`). */
  TURN_KEY_ID?: string;
  TURN_KEY_API_TOKEN?: string;
}

const DEFAULT_STUN_SERVERS = [
  { urls: 'stun:stun.cloudflare.com:3478' },
  { urls: 'stun:stun.l.google.com:19302' },
];

const MAX_PACKET_BYTES = 64 * 1024;
const OFFLINE_TTL_MS = 14 * 24 * 60 * 60 * 1000;
const BLOB_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7-day auto-expiry for blind encrypted drops
const MAX_SQLITE_BLOB_BYTES = 1_500_000; // ~1.5 MB ciphertext cap when R2 is not bound
const MAX_R2_BLOB_BYTES = 15 * 1024 * 1024; // 15 MB ciphertext cap when R2 is bound
const MAX_QUEUED_PER_CODE = 500;
const MAX_SQLITE_BLOBS = 200; // Hard cap on DO SQLite encrypted_blobs rows to prevent storage exhaustion
const MAX_REGISTRATIONS_PER_IP_HOUR = 15;
const MAX_TURN_MINTS_PER_IP_HOUR = 30;
const IP_LIMIT_WINDOW_MS = 60 * 60 * 1000;
const RATE_LIMIT_WINDOW_MS = 10_000;
const RATE_LIMIT_MAX_EVENTS = 60;

const CORS_HEADERS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, PUT, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, X-Auth-Code, X-Auth-Timestamp, X-Auth-Signature',
};

const BLOB_AUTH_MAX_SKEW_MS = 5 * 60 * 1000; // ±5 minutes

async function verifySignedAction(
  messageText: string,
  timestampRaw: string,
  signatureBase64: string,
  signingPublicJwk: JsonWebKey
): Promise<boolean> {
  const ts = Number(timestampRaw);
  if (!Number.isFinite(ts) || Math.abs(Date.now() - ts) > BLOB_AUTH_MAX_SKEW_MS) {
    return false;
  }
  try {
    const publicKey = await crypto.subtle.importKey(
      'jwk',
      signingPublicJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
    const payload = new TextEncoder().encode(messageText);
    const sigBytes = base64ToBytes(signatureBase64);
    return await crypto.subtle.verify(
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
  return verifySignedAction(
    `blob-put:${dropId}:${Number(timestampRaw)}`,
    timestampRaw,
    signatureBase64,
    signingPublicJwk
  );
}

function normalizeCode(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9]/g, '').toUpperCase();
}

function isValidBlobId(id: string): boolean {
  return /^[a-zA-Z0-9_-]{8,80}$/.test(id);
}

function safeSend(ws: WebSocket, payload: Record<string, unknown>) {
  try {
    ws.send(JSON.stringify(payload));
  } catch {
    // Ignore closed sockets
  }
}

function base64ToBytes(base64: string): Uint8Array {
  const binary = atob(base64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

function randomHex(byteLength: number): string {
  const buf = new Uint8Array(byteLength);
  crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

async function computePublicKeyThumbprint(jwk: JsonWebKey): Promise<string> {
  const key = await crypto.subtle.importKey(
    'jwk',
    jwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['verify']
  );
  const spki = await crypto.subtle.exportKey('spki', key);
  const digest = await crypto.subtle.digest('SHA-256', spki);
  return bytesToHex(new Uint8Array(digest));
}

async function verifyChallengeSignature(
  normalizedCode: string,
  nonce: string,
  signatureBase64: string,
  signingPublicJwk: JsonWebKey
): Promise<boolean> {
  try {
    const publicKey = await crypto.subtle.importKey(
      'jwk',
      signingPublicJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
    const payload = new TextEncoder().encode(`auth:${normalizedCode}:${nonce}`);
    const sigBytes = base64ToBytes(signatureBase64);
    return await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      publicKey,
      sigBytes,
      payload
    );
  } catch {
    return false;
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    if (url.pathname === '/health') {
      return new Response(
        JSON.stringify({
          status: 'ok',
          service: 'messaging-relay',
          domain: 'messaging.noohabdulaal.com',
          offlineQueue: true,
          challengeAuth: true,
          encryptedDrops: env.MEDIA_BUCKET ? 'r2' : 'sqlite',
          turnEnabled: Boolean(env.TURN_KEY_ID && env.TURN_KEY_API_TOKEN),
        }),
        {
          headers: {
            'Content-Type': 'application/json',
            ...CORS_HEADERS,
          },
        }
      );
    }

    // --- Ephemeral Cloudflare Realtime TURN Credentials (/turn-credentials) ---
    // Only mints TURN credentials for ECDSA-authenticated accounts (prevents anonymous quota scraping);
    // unauthenticated requests safely receive STUN-only fallback.
    if (url.pathname === '/turn-credentials' && request.method === 'GET') {
      const keyId = env.TURN_KEY_ID?.trim();
      const apiToken = env.TURN_KEY_API_TOKEN?.trim();
      if (keyId && apiToken && request.headers.get('X-Auth-Code')) {
        try {
          const id = env.RELAY_ROOM.idFromName('global-hub');
          const stub = env.RELAY_ROOM.get(id);
          const authCheck = await stub.fetch(
            new Request('https://internal/verify-turn-auth', {
              method: 'POST',
              headers: request.headers,
            })
          );
          if (authCheck.ok) {
            const cfRes = await fetch(
              `https://rtc.live.cloudflare.com/v1/turn/keys/${encodeURIComponent(keyId)}/credentials/generate-ice-servers`,
              {
                method: 'POST',
                headers: {
                  Authorization: `Bearer ${apiToken}`,
                  'Content-Type': 'application/json',
                },
                body: JSON.stringify({ ttl: 3600 }),
                signal: AbortSignal.timeout(3500),
              }
            );
            if (cfRes.ok) {
              const data = (await cfRes.json()) as { iceServers?: unknown };
              const servers = Array.isArray(data.iceServers)
                ? data.iceServers
                : data.iceServers && typeof data.iceServers === 'object'
                  ? [data.iceServers]
                  : null;
              if (servers && servers.length > 0) {
                return new Response(JSON.stringify({ iceServers: servers }), {
                  headers: { 'Content-Type': 'application/json', ...CORS_HEADERS },
                });
              }
            }
          }
        } catch {
          // Fall through gracefully to STUN-only
        }
      }
      return new Response(JSON.stringify({ iceServers: DEFAULT_STUN_SERVERS }), {
        headers: { 'Content-Type': 'application/json', ...CORS_HEADERS },
      });
    }

    // --- Blind Encrypted Temporary File Drop Endpoints (/blob/:id) ---
    if (url.pathname.startsWith('/blob/')) {
      const dropId = url.pathname.slice('/blob/'.length);
      if (!isValidBlobId(dropId)) {
        return new Response('Invalid blob ID', { status: 400, headers: CORS_HEADERS });
      }

      // Prefer Cloudflare R2 if configured
      if (env.MEDIA_BUCKET) {
        if (request.method === 'PUT') {
          const id = env.RELAY_ROOM.idFromName('global-hub');
          const stub = env.RELAY_ROOM.get(id);
          const authCheck = await stub.fetch(
            new Request(`https://internal/verify-blob-auth/${dropId}`, {
              method: 'POST',
              headers: request.headers,
            })
          );
          if (!authCheck.ok) {
            return new Response('Unauthorized blob upload', {
              status: 401,
              headers: CORS_HEADERS,
            });
          }

          const data = await request.arrayBuffer();
          if (data.byteLength <= 0 || data.byteLength > MAX_R2_BLOB_BYTES) {
            return new Response('Encrypted file exceeds 15 MB limit', {
              status: 413,
              headers: CORS_HEADERS,
            });
          }
          await env.MEDIA_BUCKET.put(dropId, data, {
            httpMetadata: { contentType: 'application/octet-stream' },
            customMetadata: { expiresAt: String(Date.now() + BLOB_TTL_MS) },
          });
          return new Response(JSON.stringify({ ok: true, dropId }), {
            headers: { 'Content-Type': 'application/json', ...CORS_HEADERS },
          });
        }

        if (request.method === 'GET') {
          const obj = await env.MEDIA_BUCKET.get(dropId);
          if (!obj) {
            return new Response('Not found', { status: 404, headers: CORS_HEADERS });
          }
          return new Response(obj.body, {
            headers: { 'Content-Type': 'application/octet-stream', ...CORS_HEADERS },
          });
        }

        if (request.method === 'DELETE') {
          await env.MEDIA_BUCKET.delete(dropId);
          return new Response(JSON.stringify({ ok: true }), {
            headers: { 'Content-Type': 'application/json', ...CORS_HEADERS },
          });
        }

        return new Response('Method not allowed', { status: 405, headers: CORS_HEADERS });
      }

      // Fallback: store small blind ciphertext blobs in Durable Object SQLite (zero extra setup)
      const id = env.RELAY_ROOM.idFromName('global-hub');
      const stub = env.RELAY_ROOM.get(id);
      return stub.fetch(request);
    }

    if (request.headers.get('Upgrade')?.toLowerCase() === 'websocket') {
      const id = env.RELAY_ROOM.idFromName('global-hub');
      const stub = env.RELAY_ROOM.get(id);
      return stub.fetch(request);
    }

    return new Response('Messaging WebSocket Relay (messaging.noohabdulaal.com)\n', {
      status: 200,
    });
  },
};

type SocketMeta = {
  roomCode?: string;
  roomRole?: 'host' | 'guest';
  chatCode?: string;
  clientIp?: string;
};

type PendingAuth = {
  code: string;
  nonce: string;
  signingJwk: JsonWebKey;
  encryptionJwk: JsonWebKey;
};

type RateState = {
  windowStart: number;
  count: number;
};

export class RelayRoom implements DurableObject {
  private ctx: DurableObjectState;
  private schemaReady = false;
  private pendingAuthBySocket = new WeakMap<WebSocket, PendingAuth>();
  private rateBySocket = new WeakMap<WebSocket, RateState>();
  private ipRegRate = new Map<string, RateState>();
  private ipTurnRate = new Map<string, RateState>();

  constructor(ctx: DurableObjectState) {
    this.ctx = ctx;
  }

  private ensureSchema() {
    if (this.schemaReady) return;
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS offline_messages (
        id TEXT NOT NULL,
        to_code TEXT NOT NULL,
        packet_json TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        PRIMARY KEY (id, to_code)
      );
      CREATE INDEX IF NOT EXISTS idx_offline_to_code
        ON offline_messages (to_code, created_at);

      CREATE TABLE IF NOT EXISTS code_owners (
        code TEXT PRIMARY KEY,
        thumbprint TEXT NOT NULL,
        signing_jwk TEXT NOT NULL,
        encryption_jwk TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS encrypted_blobs (
        id TEXT PRIMARY KEY,
        data BLOB NOT NULL,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS retired_codes (
        code TEXT PRIMARY KEY,
        retired_at INTEGER NOT NULL
      );
    `);

    // Migrate legacy table where `id` alone was PRIMARY KEY (which dropped group offline copies)
    try {
      const cols = this.ctx.storage.sql
        .exec<{ name: string; pk: number }>(`PRAGMA table_info(offline_messages)`)
        .toArray();
      const pkCols = cols.filter((c) => c.pk > 0).map((c) => c.name);
      if (pkCols.length === 1 && pkCols[0] === 'id') {
        this.ctx.storage.sql.exec(`
          CREATE TABLE offline_messages_v2 (
            id TEXT NOT NULL,
            to_code TEXT NOT NULL,
            packet_json TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            PRIMARY KEY (id, to_code)
          );
          INSERT OR IGNORE INTO offline_messages_v2 (id, to_code, packet_json, created_at)
            SELECT id, to_code, packet_json, created_at FROM offline_messages;
          DROP TABLE offline_messages;
          ALTER TABLE offline_messages_v2 RENAME TO offline_messages;
          CREATE INDEX IF NOT EXISTS idx_offline_to_code
            ON offline_messages (to_code, created_at);
        `);
      }
    } catch {
      // Ignore migration errors on fresh databases
    }
    this.schemaReady = true;
  }

  private pruneExpired() {
    this.ensureSchema();
    const now = Date.now();
    this.ctx.storage.sql.exec(
      `DELETE FROM offline_messages WHERE created_at < ?`,
      now - OFFLINE_TTL_MS
    );
    this.ctx.storage.sql.exec(
      `DELETE FROM encrypted_blobs WHERE created_at < ?`,
      now - BLOB_TTL_MS
    );
  }

  private isCodeRetired(code: string): boolean {
    this.ensureSchema();
    const rows = this.ctx.storage.sql
      .exec<{ code: string }>(`SELECT code FROM retired_codes WHERE code = ?`, code)
      .toArray();
    return rows.length > 0;
  }

  private retireCode(code: string) {
    this.ensureSchema();
    this.ctx.storage.sql.exec(
      `INSERT OR REPLACE INTO retired_codes (code, retired_at) VALUES (?, ?)`,
      code,
      Date.now()
    );
    this.ctx.storage.sql.exec(`DELETE FROM code_owners WHERE code = ?`, code);
    this.ctx.storage.sql.exec(`DELETE FROM offline_messages WHERE to_code = ?`, code);
  }

  private getCodeOwner(code: string): {
    thumbprint: string;
    signingJwk: JsonWebKey;
    encryptionJwk: JsonWebKey;
  } | null {
    this.ensureSchema();
    const rows = this.ctx.storage.sql
      .exec<{
        thumbprint: string;
        signing_jwk: string;
        encryption_jwk: string;
      }>(
        `SELECT thumbprint, signing_jwk, encryption_jwk FROM code_owners WHERE code = ?`,
        code
      )
      .toArray();
    const row = rows[0];
    if (!row) return null;
    try {
      return {
        thumbprint: row.thumbprint,
        signingJwk: JSON.parse(row.signing_jwk) as JsonWebKey,
        encryptionJwk: JSON.parse(row.encryption_jwk) as JsonWebKey,
      };
    } catch {
      return null;
    }
  }

  private saveCodeOwner(
    code: string,
    thumbprint: string,
    signingJwk: JsonWebKey,
    encryptionJwk: JsonWebKey
  ) {
    this.ensureSchema();
    this.ctx.storage.sql.exec(
      `INSERT INTO code_owners (code, thumbprint, signing_jwk, encryption_jwk, updated_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(code) DO UPDATE SET
         encryption_jwk = excluded.encryption_jwk,
         updated_at = excluded.updated_at`,
      code,
      thumbprint,
      JSON.stringify(signingJwk),
      JSON.stringify(encryptionJwk),
      Date.now()
    );
  }

  private queueOfflineMessage(toCode: string, messageId: string, packet: unknown) {
    this.pruneExpired();

    const countRows = this.ctx.storage.sql
      .exec<{ cnt: number }>(
        `SELECT COUNT(*) AS cnt FROM offline_messages WHERE to_code = ?`,
        toCode
      )
      .toArray();
    const currentCount = countRows[0]?.cnt ?? 0;

    if (currentCount >= MAX_QUEUED_PER_CODE) {
      const toDelete = currentCount - MAX_QUEUED_PER_CODE + 1;
      this.ctx.storage.sql.exec(
        `DELETE FROM offline_messages
         WHERE rowid IN (
           SELECT rowid FROM offline_messages
           WHERE to_code = ?
           ORDER BY created_at ASC
           LIMIT ?
         )`,
        toCode,
        toDelete
      );
    }

    this.ctx.storage.sql.exec(
      `INSERT OR IGNORE INTO offline_messages (id, to_code, packet_json, created_at)
       VALUES (?, ?, ?, ?)`,
      messageId,
      toCode,
      JSON.stringify(packet),
      Date.now()
    );
  }

  private flushOfflineMessages(ws: WebSocket, code: string) {
    this.pruneExpired();
    const rows = this.ctx.storage.sql
      .exec<{ id: string; packet_json: string }>(
        `SELECT id, packet_json FROM offline_messages
         WHERE to_code = ?
         ORDER BY created_at ASC`,
        code
      )
      .toArray();

    for (const row of rows) {
      try {
        const packet = JSON.parse(row.packet_json) as unknown;
        safeSend(ws, { type: 'chat-message', packet, offline: true });
      } catch {
        this.ctx.storage.sql.exec(`DELETE FROM offline_messages WHERE id = ?`, row.id);
      }
    }
  }

  private acknowledgeMessage(code: string, messageId: string) {
    this.ensureSchema();
    this.ctx.storage.sql.exec(
      `DELETE FROM offline_messages WHERE id = ? AND to_code = ?`,
      messageId,
      code
    );
  }

  private async verifyBlobAuthFromRequest(
    request: Request,
    dropId: string
  ): Promise<boolean> {
    const code = normalizeCode(request.headers.get('X-Auth-Code') ?? '');
    const ts = request.headers.get('X-Auth-Timestamp') ?? '';
    const sig = request.headers.get('X-Auth-Signature') ?? '';
    if (!code || !ts || !sig) return false;
    const owner = this.getCodeOwner(code);
    if (!owner) return false;
    return verifyBlobPutSignature(dropId, ts, sig, owner.signingJwk);
  }

  private async handleBlobRequest(request: Request, dropId: string): Promise<Response> {
    this.pruneExpired();

    if (request.method === 'PUT') {
      const authorized = await this.verifyBlobAuthFromRequest(request, dropId);
      if (!authorized) {
        return new Response('Unauthorized blob upload', {
          status: 401,
          headers: CORS_HEADERS,
        });
      }

      const data = await request.arrayBuffer();
      if (data.byteLength <= 0 || data.byteLength > MAX_SQLITE_BLOB_BYTES) {
        return new Response(
          'Encrypted drop exceeds 1.5 MB SQLite limit (bind Cloudflare R2 for up to 15 MB).',
          { status: 413, headers: CORS_HEADERS }
        );
      }
      const blobCountRows = this.ctx.storage.sql
        .exec<{ cnt: number }>(`SELECT COUNT(*) AS cnt FROM encrypted_blobs`)
        .toArray();
      const currentBlobs = blobCountRows[0]?.cnt ?? 0;
      if (currentBlobs >= MAX_SQLITE_BLOBS) {
        const toEvict = currentBlobs - MAX_SQLITE_BLOBS + 1;
        this.ctx.storage.sql.exec(
          `DELETE FROM encrypted_blobs
           WHERE id IN (
             SELECT id FROM encrypted_blobs ORDER BY created_at ASC LIMIT ?
           )`,
          toEvict
        );
      }
      this.ctx.storage.sql.exec(
        `INSERT OR REPLACE INTO encrypted_blobs (id, data, created_at) VALUES (?, ?, ?)`,
        dropId,
        new Uint8Array(data),
        Date.now()
      );
      return new Response(JSON.stringify({ ok: true, dropId }), {
        headers: { 'Content-Type': 'application/json', ...CORS_HEADERS },
      });
    }

    if (request.method === 'GET') {
      const rows = this.ctx.storage.sql
        .exec<{ data: ArrayBuffer }>(
          `SELECT data FROM encrypted_blobs WHERE id = ?`,
          dropId
        )
        .toArray();
      if (!rows[0]) {
        return new Response('Not found', { status: 404, headers: CORS_HEADERS });
      }
      return new Response(rows[0].data, {
        headers: { 'Content-Type': 'application/octet-stream', ...CORS_HEADERS },
      });
    }

    if (request.method === 'DELETE') {
      this.ctx.storage.sql.exec(`DELETE FROM encrypted_blobs WHERE id = ?`, dropId);
      return new Response(JSON.stringify({ ok: true }), {
        headers: { 'Content-Type': 'application/json', ...CORS_HEADERS },
      });
    }

    return new Response('Method not allowed', { status: 405, headers: CORS_HEADERS });
  }

  private checkIpBucket(
    map: Map<string, RateState>,
    ip: string,
    maxEvents: number
  ): boolean {
    const key = ip || 'unknown';
    const now = Date.now();
    // Bound in-memory map size under DDoS
    if (map.size > 5000) {
      for (const [k, v] of map.entries()) {
        if (now - v.windowStart > IP_LIMIT_WINDOW_MS) map.delete(k);
      }
    }
    const state = map.get(key);
    if (!state || now - state.windowStart > IP_LIMIT_WINDOW_MS) {
      map.set(key, { windowStart: now, count: 1 });
      return true;
    }
    if (state.count >= maxEvents) return false;
    state.count++;
    return true;
  }

  private async verifyTurnAuthFromRequest(request: Request): Promise<boolean> {
    const ip = request.headers.get('CF-Connecting-IP') ?? 'unknown';
    if (!this.checkIpBucket(this.ipTurnRate, ip, MAX_TURN_MINTS_PER_IP_HOUR)) {
      return false;
    }
    const code = normalizeCode(request.headers.get('X-Auth-Code') ?? '');
    const ts = request.headers.get('X-Auth-Timestamp') ?? '';
    const sig = request.headers.get('X-Auth-Signature') ?? '';
    if (!code || !ts || !sig) return false;
    const owner = this.getCodeOwner(code);
    if (!owner) return false;
    return verifySignedAction(
      `turn-auth:${Number(ts)}`,
      ts,
      sig,
      owner.signingJwk
    );
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === '/verify-turn-auth') {
      const ok = await this.verifyTurnAuthFromRequest(request);
      return new Response(ok ? 'ok' : 'unauthorized', { status: ok ? 200 : 401 });
    }
    if (url.pathname.startsWith('/verify-blob-auth/')) {
      const dropId = url.pathname.slice('/verify-blob-auth/'.length);
      const ok = await this.verifyBlobAuthFromRequest(request, dropId);
      return new Response(ok ? 'ok' : 'unauthorized', { status: ok ? 200 : 401 });
    }
    if (url.pathname.startsWith('/blob/')) {
      const dropId = url.pathname.slice('/blob/'.length);
      return this.handleBlobRequest(request, dropId);
    }

    if (request.headers.get('Upgrade')?.toLowerCase() !== 'websocket') {
      return new Response('Expected WebSocket upgrade', { status: 426 });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);

    const clientIp = request.headers.get('CF-Connecting-IP') ?? undefined;
    this.ctx.acceptWebSocket(server);
    server.serializeAttachment({ clientIp } satisfies SocketMeta);
    safeSend(server, { type: 'welcome', serverTime: Date.now() });

    return new Response(null, { status: 101, webSocket: client });
  }

  private getMeta(ws: WebSocket): SocketMeta {
    return (ws.deserializeAttachment() as SocketMeta | null) ?? {};
  }

  private setMeta(ws: WebSocket, meta: SocketMeta) {
    ws.serializeAttachment(meta);
  }

  private checkRateLimit(ws: WebSocket): boolean {
    const now = Date.now();
    const state = this.rateBySocket.get(ws);
    if (!state || now - state.windowStart > RATE_LIMIT_WINDOW_MS) {
      this.rateBySocket.set(ws, { windowStart: now, count: 1 });
      return true;
    }
    state.count++;
    if (state.count > RATE_LIMIT_MAX_EVENTS) {
      safeSend(ws, { type: 'error', message: 'Rate limit exceeded. Slow down.' });
      return false;
    }
    return true;
  }

  private leaveRoom(ws: WebSocket) {
    const meta = this.getMeta(ws);
    if (!meta.roomCode) return;

    const code = meta.roomCode;
    const role = meta.roomRole;
    this.setMeta(ws, { ...meta, roomCode: undefined, roomRole: undefined });

    for (const peer of this.ctx.getWebSockets()) {
      if (peer === ws) continue;
      const pm = this.getMeta(peer);
      if (pm.roomCode === code) {
        if (role === 'host') {
          this.setMeta(peer, { ...pm, roomCode: undefined, roomRole: undefined });
        }
        safeSend(peer, { type: 'peer-left', code });
      }
    }
  }

  async webSocketMessage(ws: WebSocket, rawMessage: string | ArrayBuffer) {
    if (!this.checkRateLimit(ws)) return;

    const text =
      typeof rawMessage === 'string'
        ? rawMessage
        : new TextDecoder().decode(rawMessage);

    if (text.length > MAX_PACKET_BYTES) {
      safeSend(ws, { type: 'error', message: 'Packet exceeds 64 KB limit.' });
      return;
    }

    let msg: Record<string, unknown>;
    try {
      msg = JSON.parse(text) as Record<string, unknown>;
    } catch {
      safeSend(ws, { type: 'error', message: 'Invalid JSON packet.' });
      return;
    }

    const type = msg.type;

    if (type === 'ping') {
      safeSend(ws, { type: 'pong' });
      return;
    }

    if (type === 'chat-auth-request') {
      const code = normalizeCode(String(msg.code ?? ''));
      const signingPublicJwk = msg.signingPublicJwk as JsonWebKey | undefined;
      const encryptionPublicJwk = msg.encryptionPublicJwk as JsonWebKey | undefined;

      if (code.length < 3 || code.length > 24 || !signingPublicJwk || !encryptionPublicJwk) {
        safeSend(ws, { type: 'error', message: 'Invalid auth request payload.' });
        return;
      }

      if (this.isCodeRetired(code)) {
        safeSend(ws, {
          type: 'error',
          message: 'This friend code has been permanently retired.',
        });
        return;
      }

      const nonce = randomHex(32);
      this.pendingAuthBySocket.set(ws, {
        code,
        nonce,
        signingJwk: signingPublicJwk,
        encryptionJwk: encryptionPublicJwk,
      });

      safeSend(ws, { type: 'chat-challenge', code, nonce });
      return;
    }

    if (type === 'chat-auth-response') {
      const pending = this.pendingAuthBySocket.get(ws);
      this.pendingAuthBySocket.delete(ws);
      const code = normalizeCode(String(msg.code ?? ''));
      const signature = String(msg.signature ?? '');

      if (!pending || pending.code !== code) {
        safeSend(ws, { type: 'error', message: 'No pending authentication challenge.' });
        return;
      }

      const valid = await verifyChallengeSignature(
        code,
        pending.nonce,
        signature,
        pending.signingJwk
      );

      if (!valid) {
        safeSend(ws, { type: 'error', message: 'Friend-code authentication failed.' });
        return;
      }

      let thumbprint: string;
      try {
        thumbprint = await computePublicKeyThumbprint(pending.signingJwk);
      } catch {
        safeSend(ws, { type: 'error', message: 'Invalid signing public key.' });
        return;
      }

      if (this.isCodeRetired(code)) {
        safeSend(ws, {
          type: 'error',
          message: 'This friend code has been permanently retired.',
        });
        return;
      }

      const existingOwner = this.getCodeOwner(code);
      if (existingOwner && existingOwner.thumbprint !== thumbprint) {
        safeSend(ws, {
          type: 'error',
          message: 'Friend code is already bound to a different cryptographic key.',
        });
        return;
      }

      if (!existingOwner) {
        const ip = this.getMeta(ws).clientIp ?? 'unknown';
        if (!this.checkIpBucket(this.ipRegRate, ip, MAX_REGISTRATIONS_PER_IP_HOUR)) {
          safeSend(ws, {
            type: 'error',
            message: 'Too many new account registrations from this IP. Try again later.',
          });
          return;
        }
      }

      this.saveCodeOwner(
        code,
        thumbprint,
        pending.signingJwk,
        pending.encryptionJwk
      );

      const meta = this.getMeta(ws);
      this.setMeta(ws, { ...meta, chatCode: code });

      safeSend(ws, { type: 'chat-registered', code });
      this.flushOfflineMessages(ws, code);
      return;
    }

    if (type === 'chat-lookup') {
      const code = normalizeCode(String(msg.code ?? ''));
      if (code && this.isCodeRetired(code)) {
        safeSend(ws, {
          type: 'chat-peer-key',
          code,
          online: false,
          retired: true,
          signingPublicJwk: null,
          encryptionPublicJwk: null,
        });
        return;
      }
      const owner = code ? this.getCodeOwner(code) : null;
      let online = false;
      if (code) {
        for (const sock of this.ctx.getWebSockets()) {
          if (sock !== ws && this.getMeta(sock).chatCode === code) {
            online = true;
            break;
          }
        }
      }
      safeSend(ws, {
        type: 'chat-peer-key',
        code,
        online,
        signingPublicJwk: owner?.signingJwk ?? null,
        encryptionPublicJwk: owner?.encryptionJwk ?? null,
      });
      return;
    }

    if (type === 'chat-unregister') {
      const meta = this.getMeta(ws);
      this.setMeta(ws, { ...meta, chatCode: undefined });
      return;
    }

    if (type === 'chat-retire') {
      const meta = this.getMeta(ws);
      const code = normalizeCode(String(msg.code ?? meta.chatCode ?? ''));
      if (!code || meta.chatCode !== code) {
        safeSend(ws, {
          type: 'error',
          message: 'Only the authenticated owner can retire a friend code.',
        });
        return;
      }
      this.retireCode(code);
      for (const sock of this.ctx.getWebSockets()) {
        const sm = this.getMeta(sock);
        if (sm.chatCode === code) {
          this.setMeta(sock, { ...sm, chatCode: undefined });
        }
      }
      safeSend(ws, { type: 'chat-retired', code });
      return;
    }

    if (type === 'chat-ack') {
      const meta = this.getMeta(ws);
      const messageId = String(msg.messageId ?? '').trim();
      if (meta.chatCode && messageId) {
        this.acknowledgeMessage(meta.chatCode, messageId);
      }
      return;
    }

    if (type === 'chat-send') {
      const toCode = normalizeCode(String(msg.toCode ?? ''));
      if (!toCode) return;

      const pkt = msg.packet as { messageId?: unknown } | undefined;
      const messageId =
        typeof pkt?.messageId === 'string' && pkt.messageId.trim()
          ? pkt.messageId.trim()
          : crypto.randomUUID();

      if (this.isCodeRetired(toCode)) {
        safeSend(ws, {
          type: 'chat-rejected',
          reason: 'retired',
          messageId,
          toCode,
          message: `Account #${toCode} was permanently deleted.`,
        });
        return;
      }

      // Security: never accept or queue messages for unregistered / non-existent friend codes.
      // Otherwise an attacker could later register that code and read queued messages.
      if (!this.getCodeOwner(toCode)) {
        safeSend(ws, {
          type: 'chat-rejected',
          reason: 'not-found',
          messageId,
          toCode,
          message: `Account #${toCode} does not exist.`,
        });
        return;
      }

      // Always store in offline_messages FIRST until recipient explicitly sends `chat-ack`.
      this.queueOfflineMessage(toCode, messageId, msg.packet);

      // Immediately confirm receipt to sender so sender knows relay persisted it (prevents silent drops on dead sockets)
      safeSend(ws, { type: 'chat-accepted', messageId, toCode });

      let pushedLive = false;
      for (const target of this.ctx.getWebSockets()) {
        if (target === ws) continue;
        const tm = this.getMeta(target);
        if (tm.chatCode === toCode) {
          safeSend(target, { type: 'chat-message', packet: msg.packet });
          pushedLive = true;
        }
      }

      if (!pushedLive) {
        safeSend(ws, { type: 'chat-queued', messageId, toCode });
      }
      return;
    }

    // --- Same-Account Device Sync (strictly between sockets authenticated with the same chatCode) ---
    if (type === 'chat-self-sync') {
      const meta = this.getMeta(ws);
      if (!meta.chatCode) return;
      for (const target of this.ctx.getWebSockets()) {
        if (target === ws) continue;
        if (this.getMeta(target).chatCode === meta.chatCode) {
          safeSend(target, { type: 'chat-self-sync', payload: msg.payload });
        }
      }
      return;
    }

    // --- 1-to-1 Encrypted WebRTC Voice Call Signaling ---
    if (type === 'call-signal') {
      const toCode = normalizeCode(String(msg.toCode ?? ''));
      const meta = this.getMeta(ws);
      if (!toCode || !meta.chatCode) return;

      let delivered = 0;
      for (const target of this.ctx.getWebSockets()) {
        if (target === ws) continue;
        if (this.getMeta(target).chatCode === toCode) {
          safeSend(target, {
            type: 'call-signal',
            fromCode: meta.chatCode,
            payload: msg.payload,
          });
          delivered++;
        }
      }

      const payloadObj = msg.payload as { kind?: string } | undefined;
      if (delivered === 0 && payloadObj?.kind === 'offer') {
        safeSend(ws, { type: 'call-unavailable', toCode });
      }
      return;
    }

    // --- Hybrid Direct File Transfer Offer (triggers P2P WebRTC DataChannel when peer is online) ---
    if (type === 'file-offer') {
      const toCode = normalizeCode(String(msg.toCode ?? ''));
      const meta = this.getMeta(ws);
      if (!toCode || !meta.chatCode) return;

      for (const target of this.ctx.getWebSockets()) {
        if (target === ws) continue;
        if (this.getMeta(target).chatCode === toCode) {
          safeSend(target, {
            type: 'file-offer',
            fromCode: meta.chatCode,
            roomCode: msg.roomCode,
            fileMeta: msg.fileMeta,
          });
        }
      }
      return;
    }

    // --- WebRTC Device & File Transfer Signaling ---
    if (type === 'leave-room') {
      this.leaveRoom(ws);
      return;
    }

    if (type === 'host-room') {
      const code = normalizeCode(String(msg.code ?? ''));
      if (code.length < 4 || code.length > 24) {
        safeSend(ws, { type: 'error', message: 'Pairing code must be 4-24 characters.' });
        return;
      }

      this.leaveRoom(ws);

      for (const existing of this.ctx.getWebSockets()) {
        if (existing === ws) continue;
        const em = this.getMeta(existing);
        if (em.roomCode === code && em.roomRole === 'host') {
          safeSend(ws, {
            type: 'error',
            message: 'Pairing code is already in use. Generate a fresh code.',
          });
          return;
        }
      }

      const meta = this.getMeta(ws);
      this.setMeta(ws, { ...meta, roomCode: code, roomRole: 'host' });
      safeSend(ws, { type: 'room-hosted', code });
      return;
    }

    if (type === 'join-room') {
      const code = normalizeCode(String(msg.code ?? ''));
      let hostWs: WebSocket | null = null;
      let hasGuest = false;

      for (const sock of this.ctx.getWebSockets()) {
        const sm = this.getMeta(sock);
        if (sm.roomCode === code) {
          if (sm.roomRole === 'host') hostWs = sock;
          if (sm.roomRole === 'guest') hasGuest = true;
        }
      }

      if (!hostWs) {
        safeSend(ws, {
          type: 'error',
          message: `No receiving device found waiting on code "${String(msg.code ?? '')}".`,
        });
        return;
      }
      if (hostWs === ws) {
        safeSend(ws, {
          type: 'error',
          message: 'Cannot join your own receiving session from the same tab.',
        });
        return;
      }
      if (hasGuest) {
        safeSend(ws, {
          type: 'error',
          message: 'That pairing code already has a connected sending device.',
        });
        return;
      }

      this.leaveRoom(ws);
      const meta = this.getMeta(ws);
      this.setMeta(ws, { ...meta, roomCode: code, roomRole: 'guest' });

      safeSend(ws, { type: 'room-joined', code });
      safeSend(hostWs, { type: 'peer-joined', code });
      return;
    }

    if (type === 'signal') {
      const meta = this.getMeta(ws);
      const code = normalizeCode(String(msg.code ?? meta.roomCode ?? ''));
      if (!code) return;

      for (const target of this.ctx.getWebSockets()) {
        if (target === ws) continue;
        const tm = this.getMeta(target);
        if (tm.roomCode === code) {
          safeSend(target, { type: 'signal', code, payload: msg.payload });
        }
      }
    }
  }

  async webSocketClose(ws: WebSocket) {
    this.leaveRoom(ws);
    const meta = this.getMeta(ws);
    if (meta.chatCode) {
      this.setMeta(ws, { ...meta, chatCode: undefined });
    }
  }

  async webSocketError(ws: WebSocket) {
    this.leaveRoom(ws);
  }
}
