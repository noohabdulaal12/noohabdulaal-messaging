import { signTurnAuth } from '../crypto/keys';
import { getTurnCredentialsUrl } from './signalingClient';

const FALLBACK_STUN: RTCIceServer[] = [
  { urls: 'stun:stun.cloudflare.com:3478' },
  { urls: 'stun:stun.l.google.com:19302' },
];

const CACHE_TTL_MS = 40 * 60 * 1000; // 40 min (credentials last 60 min)
let cachedServers: RTCIceServer[] | null = null;
let cachedAt = 0;

let activeTurnAuth: { friendCode: string; signingPrivateJwk: JsonWebKey } | null = null;

/**
 * Registers the active unlocked account's ECDSA signing key so `/turn-credentials`
 * requests are cryptographically authenticated (prevents anonymous TURN quota abuse).
 */
export function setIceAuthIdentity(
  auth: { friendCode: string; signingPrivateJwk: JsonWebKey } | null
) {
  activeTurnAuth = auth;
  cachedServers = null;
  cachedAt = 0;
}

/**
 * Fetches ephemeral STUN + Cloudflare Realtime TURN credentials from the relay.
 * Falls back cleanly to free Cloudflare/Google STUN if offline or TURN secrets aren't set.
 */
export async function getIceServers(usePublicNetwork = true): Promise<RTCIceServer[]> {
  if (!usePublicNetwork) {
    return [];
  }

  if (cachedServers && Date.now() - cachedAt < CACHE_TTL_MS) {
    return cachedServers;
  }

  const headers: Record<string, string> = {};
  if (activeTurnAuth) {
    try {
      const ts = Date.now();
      const sig = await signTurnAuth(ts, activeTurnAuth.signingPrivateJwk);
      headers['X-Auth-Code'] = activeTurnAuth.friendCode;
      headers['X-Auth-Timestamp'] = String(ts);
      headers['X-Auth-Signature'] = sig;
    } catch {
      // Proceed unauthenticated (STUN fallback)
    }
  }

  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = setTimeout(() => controller?.abort(), 3000);

  try {
    const res = await fetch(getTurnCredentialsUrl(), {
      headers,
      signal: controller?.signal,
    });
    if (res.ok) {
      const data = (await res.json()) as { iceServers?: RTCIceServer | RTCIceServer[] };
      const list = Array.isArray(data.iceServers)
        ? data.iceServers
        : data.iceServers && typeof data.iceServers === 'object'
          ? [data.iceServers]
          : null;
      if (list && list.length > 0) {
        cachedServers = list;
        cachedAt = Date.now();
        return cachedServers;
      }
    }
  } catch {
    // Fall back to STUN
  } finally {
    clearTimeout(timer);
  }

  return FALLBACK_STUN;
}
