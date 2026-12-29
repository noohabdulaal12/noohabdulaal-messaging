import { randomBytes } from '../crypto/encoding';

export type ServerSignalEvent =
  | { type: 'welcome'; serverTime: number }
  | { type: 'room-hosted'; code: string }
  | { type: 'room-joined'; code: string }
  | { type: 'peer-joined'; code: string }
  | { type: 'peer-left'; code: string }
  | { type: 'signal'; code: string; payload: unknown }
  | { type: 'error'; message: string }
  | { type: 'pong' };

export function generateShortPairingCode(): string {
  const bytes = randomBytes(4);
  const view = new DataView(bytes.buffer);
  const num = (view.getUint32(0, false) % 900000) + 100000;
  const str = String(num);
  return `${str.slice(0, 3)}-${str.slice(3, 6)}`;
}

export function normalizePairingCodeInput(code: string): string {
  return code.replace(/[^a-zA-Z0-9]/g, '').toUpperCase();
}

export function getCandidateSignalingUrls(customUrl?: string): string[] {
  if (customUrl && customUrl.trim()) {
    return [customUrl.trim()];
  }

  const envUrl =
    typeof import.meta !== 'undefined' &&
    import.meta.env &&
    typeof import.meta.env.VITE_SIGNALING_URL === 'string'
      ? import.meta.env.VITE_SIGNALING_URL.trim()
      : '';

  if (envUrl) {
    return [envUrl];
  }

  if (typeof window === 'undefined') {
    return ['ws://localhost:8787'];
  }

  const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const host = window.location.host;
  const hostname = window.location.hostname || 'localhost';

  // Production fallback for messaging.noohabdulaal.com if VITE_SIGNALING_URL wasn't set at build time
  if (hostname === 'messaging.noohabdulaal.com') {
    return ['wss://messaging-relay.noohabdulaal.com'];
  }

  const urls = [`${wsProto}//${host}/ws-signaling`];
  if (wsProto === 'ws:') {
    urls.push(`ws://${hostname}:8787`);
  }
  return urls;
}

/**
 * Resolves the HTTP base URL for blind encrypted file drop endpoints (`/blob/:id`).
 * Converts `wss://relay.example.com` -> `https://relay.example.com`,
 * or returns `""` (same-origin) when using `/ws-signaling` proxy.
 */
export function getBlobEndpointUrl(dropId: string): string {
  const envUrl =
    typeof import.meta !== 'undefined' &&
    import.meta.env &&
    typeof import.meta.env.VITE_SIGNALING_URL === 'string'
      ? import.meta.env.VITE_SIGNALING_URL.trim()
      : '';

  if (envUrl) {
    try {
      const parsed = new URL(envUrl);
      const httpProto = parsed.protocol === 'wss:' ? 'https:' : 'http:';
      return `${httpProto}//${parsed.host}/blob/${dropId}`;
    } catch {
      // fall through to same-origin
    }
  }

  if (
    typeof window !== 'undefined' &&
    window.location.hostname === 'messaging.noohabdulaal.com'
  ) {
    return `https://messaging-relay.noohabdulaal.com/blob/${dropId}`;
  }

  return `/blob/${dropId}`;
}

export function getTurnCredentialsUrl(): string {
  const envUrl =
    typeof import.meta !== 'undefined' &&
    import.meta.env &&
    typeof import.meta.env.VITE_SIGNALING_URL === 'string'
      ? import.meta.env.VITE_SIGNALING_URL.trim()
      : '';

  if (envUrl) {
    try {
      const parsed = new URL(envUrl);
      const httpProto = parsed.protocol === 'wss:' ? 'https:' : 'http:';
      return `${httpProto}//${parsed.host}/turn-credentials`;
    } catch {
      // fall through
    }
  }

  if (
    typeof window !== 'undefined' &&
    window.location.hostname === 'messaging.noohabdulaal.com'
  ) {
    return 'https://messaging-relay.noohabdulaal.com/turn-credentials';
  }

  return '/turn-credentials';
}

export class SignalingClient {
  private ws: WebSocket | null = null;
  private listeners = new Set<(event: ServerSignalEvent) => void>();
  private closeListeners = new Set<() => void>();
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  public connectedUrl: string | null = null;

  public async connect(customUrl?: string): Promise<string> {
    this.disconnect();
    const candidates = getCandidateSignalingUrls(customUrl);
    let lastErr: Error | null = null;

    for (const url of candidates) {
      try {
        await this.tryConnectSingle(url);
        this.connectedUrl = url;
        return url;
      } catch (err) {
        lastErr = err instanceof Error ? err : new Error('Signaling connection failed');
      }
    }

    throw (
      lastErr ??
      new Error(
        'Unable to reach local WebSocket signaling server. Use Manual SDP Copy-Paste fallback or run npm run dev.'
      )
    );
  }

  private tryConnectSingle(url: string): Promise<void> {
    return new Promise((resolve, reject) => {
      let settled = false;
      const ws = new WebSocket(url);

      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          try {
            ws.close();
          } catch {
            // ignore
          }
          reject(new Error(`Signaling server timeout (${url})`));
        }
      }, 8000);

      ws.onopen = () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          this.ws = ws;
          this.attachHandlers(ws);
          resolve();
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
          reject(new Error(`Failed to connect to signaling server at ${url}`));
        }
      };
    });
  }

  private stopHeartbeat() {
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }

  private attachHandlers(ws: WebSocket) {
    this.stopHeartbeat();
    this.heartbeatTimer = setInterval(() => {
      if (this.ws === ws && ws.readyState === WebSocket.OPEN) {
        try {
          ws.send(JSON.stringify({ type: 'ping' }));
        } catch {
          // ignore
        }
      } else {
        this.stopHeartbeat();
      }
    }, 20_000);

    ws.onmessage = (ev) => {
      try {
        const parsed = JSON.parse(String(ev.data)) as ServerSignalEvent;
        for (const fn of this.listeners) {
          fn(parsed);
        }
      } catch {
        // Ignore malformed packets
      }
    };

    ws.onclose = () => {
      if (this.ws === ws) {
        this.stopHeartbeat();
        this.ws = null;
        this.connectedUrl = null;
      }
      for (const fn of this.closeListeners) {
        fn();
      }
    };
  }

  public onEvent(listener: (event: ServerSignalEvent) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  public onDisconnect(listener: () => void): () => void {
    this.closeListeners.add(listener);
    return () => this.closeListeners.delete(listener);
  }

  public hostRoom(code: string) {
    this.send({ type: 'host-room', code: normalizePairingCodeInput(code) });
  }

  public joinRoom(code: string) {
    this.send({ type: 'join-room', code: normalizePairingCodeInput(code) });
  }

  public sendSignal(code: string, payload: unknown) {
    this.send({
      type: 'signal',
      code: normalizePairingCodeInput(code),
      payload,
    });
  }

  private send(packet: Record<string, unknown>) {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      throw new Error('Signaling WebSocket is not open.');
    }
    this.ws.send(JSON.stringify(packet));
  }

  public isConnected(): boolean {
    return this.ws !== null && this.ws.readyState === WebSocket.OPEN;
  }

  public disconnect() {
    this.stopHeartbeat();
    if (this.ws) {
      try {
        if (this.ws.readyState === WebSocket.OPEN) {
          this.ws.send(JSON.stringify({ type: 'leave-room' }));
        }
        this.ws.close();
      } catch {
        // ignore
      }
      this.ws = null;
      this.connectedUrl = null;
    }
  }
}
