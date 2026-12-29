import type { EncryptedEnvelope } from '../crypto/cipher';
import { signAuthChallenge } from '../crypto/keys';
import type {
  AccountIdentityProfile,
  ChatAttachment,
  GroupMember,
} from '../storage/types';
import { getCandidateSignalingUrls } from './signalingClient';

export type RelayConnectionStatus = 'connected' | 'connecting' | 'offline';

export interface LiveChatPacket {
  type:
    | 'chat-message'
    | 'group-invite'
    | 'group-message'
    | 'group-update'
    | 'message-delete'
    | 'profile-update'
    | 'code-change';
  messageId: string;
  toFriendCode: string;
  fromFriendCode: string;
  fromName: string;
  fromHandle: string;
  fromAvatarColor: string;
  fromAvatarDataUrl?: string;
  fromBio?: string;
  fromStatusText?: string;
  fromSigningPublicJwk: JsonWebKey;
  fromEncryptionPublicJwk?: JsonWebKey;
  /** Plaintext fallback only if recipient has never registered an ECDH public key on the relay. */
  content?: string;
  /** E2E encrypted payload (ECDH P-256 + AES-256-GCM or Group AES-256-GCM). */
  encryptedPayload?: EncryptedEnvelope;
  /** Optional attachment descriptor (also inside encryptedPayload when E2E encrypted). */
  attachment?: ChatAttachment;
  /** Group metadata for 'group-invite', 'group-message', and 'group-update' packets. */
  groupId?: string;
  groupName?: string;
  groupKeyBase64?: string;
  groupMembers?: GroupMember[];
  groupAdmins?: string[];
  /** Target message ID when type === 'message-delete'. */
  targetMessageId?: string;
  /** Friend code migration fields when type === 'code-change'. */
  oldFriendCode?: string;
  newFriendCode?: string;
  timestamp: number;
  signature: string;
}

export interface IncomingFileOffer {
  fromCode: string;
  roomCode: string;
  fileMeta: {
    mode?: 'stream' | 'buffered';
    messageId: string;
    fileId: string;
    fileName: string;
    mimeType: string;
    sizeBytes: number;
    sha256?: string;
    totalChunks?: number;
    keyBase64: string;
    ivBase64?: string;
    ivPrefixBase64?: string;
    fromName: string;
    fromHandle: string;
    fromAvatarColor: string;
    fromFriendCode: string;
    timestamp: number;
  };
}

export interface SelfSyncEnvelope {
  type: 'self-sync';
  action: 'sync-request' | 'sync-snapshot' | 'sync-message' | 'sync-delete';
  accountCode: string;
  originSessionId: string;
  wantReverseSync?: boolean;
  encryptedPayload?: EncryptedEnvelope;
}

export interface PeerPublicKeys {
  code: string;
  online: boolean;
  retired?: boolean;
  signingPublicJwk: JsonWebKey | null;
  encryptionPublicJwk: JsonWebKey | null;
}

const BROADCAST_CHANNEL_NAME = 'messaging_live_chat_v1';
const MAX_RECONNECT_DELAY_MS = 12_000;
const CONNECT_TIMEOUT_MS = 8_000;
const HEARTBEAT_INTERVAL_MS = 25_000;
const PONG_TIMEOUT_MS = 5_000;
const SEND_CONFIRM_TIMEOUT_MS = 4_000;

export function normalizeFriendCode(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9]/g, '').toUpperCase();
}

/**
 * One-shot unauthenticated lookup against the relay to check if a friend code
 * is already taken or permanently retired (used during new account onboarding).
 */
export async function probeFriendCodeOnRelay(
  rawCode: string,
  timeoutMs = 3500
): Promise<PeerPublicKeys | null> {
  const code = normalizeFriendCode(rawCode);
  if (!code || typeof WebSocket === 'undefined') return null;

  const candidates = getCandidateSignalingUrls();
  for (const url of candidates) {
    const result = await new Promise<PeerPublicKeys | null>((resolve) => {
      let settled = false;
      let ws: WebSocket;
      try {
        ws = new WebSocket(url);
      } catch {
        resolve(null);
        return;
      }

      const finish = (val: PeerPublicKeys | null) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try {
          ws.close();
        } catch {
          // ignore
        }
        resolve(val);
      };

      const timer = setTimeout(() => finish(null), timeoutMs);

      ws.onopen = () => {
        try {
          ws.send(JSON.stringify({ type: 'chat-lookup', code }));
        } catch {
          finish(null);
        }
      };

      ws.onmessage = (ev) => {
        try {
          const data = JSON.parse(String(ev.data)) as Record<string, unknown>;
          if (data.type === 'chat-peer-key' && normalizeFriendCode(String(data.code ?? '')) === code) {
            finish({
              code,
              online: Boolean(data.online),
              retired: Boolean(data.retired),
              signingPublicJwk: (data.signingPublicJwk as JsonWebKey | null) ?? null,
              encryptionPublicJwk: (data.encryptionPublicJwk as JsonWebKey | null) ?? null,
            });
          }
        } catch {
          // ignore
        }
      };

      ws.onerror = () => finish(null);
      ws.onclose = () => finish(null);
    });

    if (result) return result;
  }
  return null;
}

/**
 * Reliable live & offline E2E messenger:
 *  1. Same-origin tab-to-tab via BroadcastChannel.
 *  2. Cross-device via WebSocket relay with ECDSA challenge-response auth.
 *  3. Ping/pong heartbeat detects zombie/sleeping sockets automatically.
 *  4. Outbound `unconfirmedOutbound` map tracks every packet until the relay
 *     replies `chat-accepted`, automatically reconnecting and retrying on silent drops.
 */
export class LiveMessenger {
  private bc: BroadcastChannel | null = null;
  private ws: WebSocket | null = null;
  private activeIdentity: AccountIdentityProfile | null = null;
  private activeFriendCode: string | null = null;
  private readonly sessionId = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
  private seenIds = new Set<string>();
  private pendingLookups = new Map<string, Array<(keys: PeerPublicKeys | null) => void>>();
  private pendingRetireResolver: ((retired: boolean) => void) | null = null;
  private onMessage: (packet: LiveChatPacket) => void | Promise<void>;
  private onFileOffer?: (offer: IncomingFileOffer) => void;
  private onSelfSync?: (env: SelfSyncEnvelope) => void;
  private onStatusChange?: (status: RelayConnectionStatus) => void;
  private onRelayError?: (message: string) => void;
  private onCallSignal?: (fromCode: string, payload: unknown) => void;
  private onCallUnavailable?: (toCode: string) => void;

  private disposed = false;
  private isRegistered = false;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private reconnectAttempt = 0;
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private pongTimeoutTimer: ReturnType<typeof setTimeout> | null = null;
  private wakeHandler: (() => void) | null = null;

  /** Tracks every outgoing packet until the relay confirms `chat-accepted` */
  private unconfirmedOutbound = new Map<
    string,
    {
      toCode: string;
      packet: LiveChatPacket;
      confirmTimer: ReturnType<typeof setTimeout> | null;
    }
  >();

  constructor(
    onMessage: (packet: LiveChatPacket) => void | Promise<void>,
    onFileOffer?: (offer: IncomingFileOffer) => void,
    onSelfSync?: (env: SelfSyncEnvelope) => void,
    onStatusChange?: (status: RelayConnectionStatus) => void,
    onRelayError?: (message: string) => void,
    onCallSignal?: (fromCode: string, payload: unknown) => void,
    onCallUnavailable?: (toCode: string) => void
  ) {
    this.onMessage = onMessage;
    this.onFileOffer = onFileOffer;
    this.onSelfSync = onSelfSync;
    this.onStatusChange = onStatusChange;
    this.onRelayError = onRelayError;
    this.onCallSignal = onCallSignal;
    this.onCallUnavailable = onCallUnavailable;
  }

  public async retireActiveAccount(): Promise<boolean> {
    if (
      !this.activeFriendCode ||
      !this.ws ||
      this.ws.readyState !== WebSocket.OPEN ||
      !this.isRegistered
    ) {
      return false;
    }
    const code = this.activeFriendCode;
    return new Promise((resolve) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          this.pendingRetireResolver = null;
          resolve(false);
        }
      }, 1500);

      this.pendingRetireResolver = (ok) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve(ok);
        }
      };

      try {
        this.ws!.send(JSON.stringify({ type: 'chat-retire', code }));
      } catch {
        clearTimeout(timer);
        this.pendingRetireResolver = null;
        resolve(false);
      }
    });
  }

  public sendCallSignal(toFriendCode: string, payload: unknown): boolean {
    const normalized = normalizeFriendCode(toFriendCode);
    if (!normalized || !this.ws || this.ws.readyState !== WebSocket.OPEN || !this.isRegistered) {
      return false;
    }
    try {
      this.ws.send(
        JSON.stringify({
          type: 'call-signal',
          toCode: normalized,
          payload,
        })
      );
      return true;
    } catch {
      return false;
    }
  }

  private setStatus(status: RelayConnectionStatus) {
    this.onStatusChange?.(status);
  }

  public sendSelfSync(
    action: SelfSyncEnvelope['action'],
    encryptedPayload?: EncryptedEnvelope,
    wantReverseSync?: boolean
  ) {
    if (!this.activeFriendCode) return;
    const envelope: SelfSyncEnvelope = {
      type: 'self-sync',
      action,
      accountCode: this.activeFriendCode,
      originSessionId: this.sessionId,
      wantReverseSync,
      encryptedPayload,
    };

    if (this.bc) {
      try {
        this.bc.postMessage(envelope);
      } catch {
        // ignore
      }
    }

    if (this.ws && this.ws.readyState === WebSocket.OPEN && this.isRegistered) {
      try {
        this.ws.send(JSON.stringify({ type: 'chat-self-sync', payload: envelope }));
      } catch {
        // ignore
      }
    }
  }

  public sendFileOffer(
    toFriendCode: string,
    roomCode: string,
    fileMeta: IncomingFileOffer['fileMeta']
  ): boolean {
    const normalized = normalizeFriendCode(toFriendCode);
    if (!normalized || !this.ws || this.ws.readyState !== WebSocket.OPEN || !this.isRegistered) {
      return false;
    }
    try {
      this.ws.send(
        JSON.stringify({
          type: 'file-offer',
          toCode: normalized,
          roomCode,
          fileMeta,
        })
      );
      return true;
    } catch {
      return false;
    }
  }

  public start(identity: AccountIdentityProfile) {
    this.stop();
    this.disposed = false;
    this.reconnectAttempt = 0;
    this.activeIdentity = identity;
    this.activeFriendCode = normalizeFriendCode(identity.friendCode);
    this.setStatus('connecting');

    if (typeof BroadcastChannel !== 'undefined') {
      try {
        this.bc = new BroadcastChannel(BROADCAST_CHANNEL_NAME);
        this.bc.onmessage = (ev) => {
          void this.handleIncoming(ev.data);
        };
      } catch {
        this.bc = null;
      }
    }

    if (typeof WebSocket !== 'undefined') {
      void this.connectRelay(this.activeFriendCode);
    } else {
      this.setStatus('offline');
    }

    if (typeof window !== 'undefined' && typeof document !== 'undefined') {
      this.wakeHandler = () => {
        if (this.disposed || !this.activeFriendCode) return;
        if (document.visibilityState === 'visible') {
          this.checkConnectionHealth();
        }
      };
      document.addEventListener('visibilitychange', this.wakeHandler);
      window.addEventListener('online', this.wakeHandler);
    }
  }

  public stop() {
    this.disposed = true;
    this.isRegistered = false;
    this.seenIds.clear();
    this.stopHeartbeat();

    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }

    for (const entry of this.unconfirmedOutbound.values()) {
      if (entry.confirmTimer) clearTimeout(entry.confirmTimer);
    }
    this.unconfirmedOutbound.clear();

    if (this.wakeHandler && typeof window !== 'undefined' && typeof document !== 'undefined') {
      document.removeEventListener('visibilitychange', this.wakeHandler);
      window.removeEventListener('online', this.wakeHandler);
      this.wakeHandler = null;
    }

    if (this.pendingRetireResolver) {
      this.pendingRetireResolver(false);
      this.pendingRetireResolver = null;
    }

    for (const resolvers of this.pendingLookups.values()) {
      for (const fn of resolvers) fn(null);
    }
    this.pendingLookups.clear();

    const prevCode = this.activeFriendCode;
    this.activeFriendCode = null;
    this.activeIdentity = null;

    if (this.bc) {
      try {
        this.bc.close();
      } catch {
        // ignore
      }
      this.bc = null;
    }

    if (this.ws) {
      try {
        if (prevCode && this.ws.readyState === WebSocket.OPEN) {
          this.ws.send(JSON.stringify({ type: 'chat-unregister', code: prevCode }));
        }
        this.ws.close();
      } catch {
        // ignore
      }
      this.ws = null;
    }
    this.setStatus('offline');
  }

  private startHeartbeat(ws: WebSocket) {
    this.stopHeartbeat();
    this.heartbeatTimer = setInterval(() => {
      if (this.disposed || this.ws !== ws) {
        this.stopHeartbeat();
        return;
      }
      this.sendPingWithTimeout(ws);
    }, HEARTBEAT_INTERVAL_MS);
  }

  private stopHeartbeat() {
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
    if (this.pongTimeoutTimer) {
      clearTimeout(this.pongTimeoutTimer);
      this.pongTimeoutTimer = null;
    }
  }

  private sendPingWithTimeout(ws: WebSocket) {
    if (ws.readyState !== WebSocket.OPEN) {
      this.forceReconnect();
      return;
    }
    if (this.pongTimeoutTimer) clearTimeout(this.pongTimeoutTimer);
    this.pongTimeoutTimer = setTimeout(() => {
      // No pong arrived within 5s -> zombie TCP socket; force clean reconnect
      if (this.ws === ws) {
        this.forceReconnect();
      }
    }, PONG_TIMEOUT_MS);

    try {
      ws.send(JSON.stringify({ type: 'ping' }));
    } catch {
      this.forceReconnect();
    }
  }

  private checkConnectionHealth() {
    if (this.disposed || !this.activeFriendCode) return;
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN || !this.isRegistered) {
      this.forceReconnect();
      return;
    }
    this.sendPingWithTimeout(this.ws);
  }

  private forceReconnect() {
    if (this.disposed || !this.activeFriendCode) return;
    const code = this.activeFriendCode;
    this.stopHeartbeat();
    this.isRegistered = false;
    this.setStatus('connecting');

    if (this.ws) {
      const stale = this.ws;
      this.ws = null;
      try {
        stale.close();
      } catch {
        // ignore
      }
    }

    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    this.reconnectAttempt = 0;
    void this.connectRelay(code);
  }

  public lookupPeerKeys(friendCode: string, timeoutMs = 1500): Promise<PeerPublicKeys | null> {
    const normalized = normalizeFriendCode(friendCode);
    if (!normalized || !this.ws || this.ws.readyState !== WebSocket.OPEN) {
      return Promise.resolve(null);
    }

    return new Promise((resolve) => {
      let settled = false;
      const done = (result: PeerPublicKeys | null) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(result);
      };

      const timer = setTimeout(() => {
        const list = this.pendingLookups.get(normalized);
        if (list) {
          const next = list.filter((fn) => fn !== done);
          if (next.length === 0) this.pendingLookups.delete(normalized);
          else this.pendingLookups.set(normalized, next);
        }
        done(null);
      }, timeoutMs);

      const list = this.pendingLookups.get(normalized) ?? [];
      list.push(done);
      this.pendingLookups.set(normalized, list);

      try {
        this.ws?.send(JSON.stringify({ type: 'chat-lookup', code: normalized }));
      } catch {
        done(null);
      }
    });
  }

  public send(packet: LiveChatPacket) {
    const normalizedTarget = normalizeFriendCode(packet.toFriendCode);
    if (!normalizedTarget) return;

    const outgoing: LiveChatPacket = {
      ...packet,
      toFriendCode: normalizedTarget,
    };

    if (this.bc) {
      try {
        this.bc.postMessage(outgoing);
      } catch {
        // ignore
      }
    }

    const key = `${outgoing.messageId}:${normalizedTarget}`;
    const existing = this.unconfirmedOutbound.get(key);
    if (existing?.confirmTimer) clearTimeout(existing.confirmTimer);

    if (this.unconfirmedOutbound.size < 200) {
      this.unconfirmedOutbound.set(key, {
        toCode: normalizedTarget,
        packet: outgoing,
        confirmTimer: null,
      });
    }

    if (this.ws && this.ws.readyState === WebSocket.OPEN && this.isRegistered) {
      this.transmitOutboundEntry(key);
    } else if (!this.disposed && this.activeFriendCode) {
      this.scheduleReconnect(this.activeFriendCode);
    }
  }

  private transmitOutboundEntry(key: string) {
    const entry = this.unconfirmedOutbound.get(key);
    if (!entry || !this.ws || this.ws.readyState !== WebSocket.OPEN || !this.isRegistered) {
      return;
    }

    if (entry.confirmTimer) clearTimeout(entry.confirmTimer);
    entry.confirmTimer = setTimeout(() => {
      // Relay did not confirm `chat-accepted` within 4s -> dead socket, force reconnect & retry!
      if (this.unconfirmedOutbound.has(key)) {
        this.forceReconnect();
      }
    }, SEND_CONFIRM_TIMEOUT_MS);

    try {
      this.ws.send(
        JSON.stringify({
          type: 'chat-send',
          toCode: entry.toCode,
          packet: entry.packet,
        })
      );
    } catch {
      this.forceReconnect();
    }
  }

  private flushUnconfirmedOutbound() {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN || !this.isRegistered) return;
    for (const key of this.unconfirmedOutbound.keys()) {
      this.transmitOutboundEntry(key);
    }
  }

  private confirmOutbound(messageId: string, toCode: string) {
    const key = `${messageId}:${normalizeFriendCode(toCode)}`;
    const entry = this.unconfirmedOutbound.get(key);
    if (entry) {
      if (entry.confirmTimer) clearTimeout(entry.confirmTimer);
      this.unconfirmedOutbound.delete(key);
    }
  }

  private scheduleReconnect(friendCode: string) {
    if (this.disposed || this.activeFriendCode !== friendCode) return;
    if (this.reconnectTimer) return;
    this.setStatus('connecting');

    const delay = Math.min(
      MAX_RECONNECT_DELAY_MS,
      1000 * Math.pow(1.6, this.reconnectAttempt)
    );
    this.reconnectAttempt++;

    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (!this.disposed && this.activeFriendCode === friendCode) {
        void this.connectRelay(friendCode);
      }
    }, delay);
  }

  private async connectRelay(friendCode: string) {
    this.setStatus('connecting');
    const candidates = getCandidateSignalingUrls();
    for (const url of candidates) {
      if (this.disposed || this.activeFriendCode !== friendCode) return;
      const connected = await this.tryConnectUrl(url, friendCode);
      if (connected) {
        this.reconnectAttempt = 0;
        return;
      }
    }
    this.setStatus('offline');
    this.scheduleReconnect(friendCode);
  }

  private tryConnectUrl(url: string, friendCode: string): Promise<boolean> {
    return new Promise((resolve) => {
      let settled = false;
      let ws: WebSocket;
      try {
        ws = new WebSocket(url);
      } catch {
        resolve(false);
        return;
      }

      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          try {
            ws.close();
          } catch {
            // ignore
          }
          resolve(false);
        }
      }, CONNECT_TIMEOUT_MS);

      ws.onopen = () => {
        const identity = this.activeIdentity;
        if (this.disposed || this.activeFriendCode !== friendCode || !identity) {
          clearTimeout(timer);
          try {
            ws.close();
          } catch {
            // ignore
          }
          resolve(false);
          return;
        }
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          this.ws = ws;
          this.isRegistered = false;
          ws.send(
            JSON.stringify({
              type: 'chat-auth-request',
              code: friendCode,
              signingPublicJwk: identity.signingPublicJwk,
              encryptionPublicJwk: identity.encryptionPublicJwk,
            })
          );
          resolve(true);
        }
      };

      ws.onmessage = (ev) => {
        try {
          const data = JSON.parse(String(ev.data)) as Record<string, unknown>;

          if (data.type === 'pong') {
            if (this.pongTimeoutTimer) {
              clearTimeout(this.pongTimeoutTimer);
              this.pongTimeoutTimer = null;
            }
            return;
          }

          if (data.type === 'error') {
            if (!this.isRegistered) {
              this.setStatus('offline');
            }
            this.onRelayError?.(String(data.message ?? 'Relay error'));
            return;
          }

          if (data.type === 'chat-challenge') {
            const identity = this.activeIdentity;
            const code = normalizeFriendCode(String(data.code ?? ''));
            const nonce = String(data.nonce ?? '');
            if (identity && code && nonce && ws.readyState === WebSocket.OPEN) {
              void signAuthChallenge(code, nonce, identity.signingPrivateJwk).then(
                (signature) => {
                  if (ws.readyState === WebSocket.OPEN) {
                    ws.send(
                      JSON.stringify({
                        type: 'chat-auth-response',
                        code,
                        signature,
                      })
                    );
                  }
                }
              );
            }
            return;
          }

          if (data.type === 'chat-registered') {
            this.isRegistered = true;
            this.setStatus('connected');
            this.startHeartbeat(ws);
            this.flushUnconfirmedOutbound();
            this.sendSelfSync('sync-request', undefined, true);
            return;
          }

          if (data.type === 'chat-accepted' || data.type === 'chat-queued') {
            this.confirmOutbound(
              String(data.messageId ?? ''),
              String(data.toCode ?? '')
            );
            return;
          }

          if (data.type === 'chat-rejected') {
            this.confirmOutbound(
              String(data.messageId ?? ''),
              String(data.toCode ?? '')
            );
            this.onRelayError?.(
              String(
                data.message ??
                  `Recipient #${String(data.toCode ?? '')} does not exist.`
              )
            );
            return;
          }

          if (data.type === 'chat-retired') {
            if (this.pendingRetireResolver) {
              this.pendingRetireResolver(true);
              this.pendingRetireResolver = null;
            }
            return;
          }

          if (data.type === 'chat-peer-key') {
            const code = normalizeFriendCode(String(data.code ?? ''));
            const resolvers = this.pendingLookups.get(code);
            if (resolvers) {
              this.pendingLookups.delete(code);
              const result: PeerPublicKeys = {
                code,
                online: Boolean(data.online),
                retired: Boolean(data.retired),
                encryptionPublicJwk: (data.encryptionPublicJwk as JsonWebKey | null) ?? null,
                signingPublicJwk: (data.signingPublicJwk as JsonWebKey | null) ?? null,
              };
              for (const fn of resolvers) fn(result);
            }
            return;
          }

          if (data.type === 'call-signal' && data.payload) {
            this.onCallSignal?.(String(data.fromCode ?? ''), data.payload);
            return;
          }

          if (data.type === 'call-unavailable') {
            this.onCallUnavailable?.(String(data.toCode ?? ''));
            return;
          }

          if (data.type === 'file-offer' && data.roomCode && data.fileMeta) {
            this.onFileOffer?.({
              fromCode: String(data.fromCode ?? ''),
              roomCode: String(data.roomCode),
              fileMeta: data.fileMeta as IncomingFileOffer['fileMeta'],
            });
            return;
          }

          if (data.type === 'chat-self-sync' && data.payload) {
            this.handleIncomingSelfSync(data.payload);
            return;
          }

          if (data.type === 'chat-message' && data.packet) {
            const pkt = data.packet as { messageId?: unknown };
            void Promise.resolve(this.handleIncoming(data.packet)).finally(() => {
              if (
                typeof pkt.messageId === 'string' &&
                ws.readyState === WebSocket.OPEN
              ) {
                ws.send(
                  JSON.stringify({ type: 'chat-ack', messageId: pkt.messageId })
                );
              }
            });
          }
        } catch {
          // ignore malformed frames
        }
      };

      ws.onerror = () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          try {
            ws.close();
          } catch {
            // ignore
          }
          resolve(false);
        }
      };

      ws.onclose = () => {
        if (this.ws === ws) {
          this.ws = null;
          this.isRegistered = false;
          this.stopHeartbeat();
          this.setStatus('offline');
          this.scheduleReconnect(friendCode);
        }
      };
    });
  }

  private recordSeen(id: string) {
    this.seenIds.add(id);
    if (this.seenIds.size > 500) {
      const first = this.seenIds.values().next().value;
      if (first) this.seenIds.delete(first);
    }
  }

  private handleIncomingSelfSync(raw: unknown) {
    if (!this.activeFriendCode || typeof raw !== 'object' || raw === null) return;
    const env = raw as Partial<SelfSyncEnvelope>;
    if (
      env.type !== 'self-sync' ||
      !env.action ||
      !env.accountCode ||
      !env.originSessionId
    ) {
      return;
    }
    if (env.originSessionId === this.sessionId) return;
    if (normalizeFriendCode(env.accountCode) !== this.activeFriendCode) return;
    this.onSelfSync?.(env as SelfSyncEnvelope);
  }

  private async handleIncoming(raw: unknown): Promise<void> {
    if (!this.activeFriendCode || typeof raw !== 'object' || raw === null) return;
    const maybeSync = raw as { type?: string };
    if (maybeSync.type === 'self-sync') {
      this.handleIncomingSelfSync(raw);
      return;
    }
    const pkt = raw as Partial<LiveChatPacket>;
    const hasContent = typeof pkt.content === 'string';
    const hasEncrypted =
      typeof pkt.encryptedPayload === 'object' &&
      pkt.encryptedPayload !== null &&
      typeof pkt.encryptedPayload.ivBase64 === 'string' &&
      typeof pkt.encryptedPayload.ciphertextBase64 === 'string';

    const isSupportedType =
      pkt.type === 'chat-message' ||
      pkt.type === 'group-invite' ||
      pkt.type === 'group-message' ||
      pkt.type === 'group-update' ||
      pkt.type === 'message-delete' ||
      pkt.type === 'profile-update' ||
      pkt.type === 'code-change';

    if (
      !isSupportedType ||
      typeof pkt.messageId !== 'string' ||
      typeof pkt.toFriendCode !== 'string' ||
      typeof pkt.fromFriendCode !== 'string' ||
      (!hasContent &&
        !hasEncrypted &&
        pkt.type !== 'group-invite' &&
        pkt.type !== 'group-update' &&
        pkt.type !== 'message-delete' &&
        pkt.type !== 'profile-update' &&
        pkt.type !== 'code-change') ||
      typeof pkt.timestamp !== 'number' ||
      typeof pkt.signature !== 'string' ||
      !pkt.fromSigningPublicJwk
    ) {
      return;
    }

    if (normalizeFriendCode(pkt.toFriendCode) !== this.activeFriendCode) {
      return;
    }

    if (this.seenIds.has(pkt.messageId)) {
      return;
    }
    this.recordSeen(pkt.messageId);

    await this.onMessage(pkt as LiveChatPacket);
  }
}
