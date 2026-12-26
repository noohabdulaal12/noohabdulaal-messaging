import { getTurnCredentialsUrl } from './signalingClient';

const FALLBACK_STUN: RTCIceServer[] = [
  { urls: 'stun:stun.cloudflare.com:3478' },
  { urls: 'stun:stun.l.google.com:19302' },
];

const CACHE_TTL_MS = 40 * 60 * 1000; // 40 min (credentials last 60 min)
let cachedServers: RTCIceServer[] | null = null;
let cachedAt = 0;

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

  try {
    const res = await fetch(getTurnCredentialsUrl());
    if (res.ok) {
      const data = (await res.json()) as { iceServers?: RTCIceServer[] };
      if (Array.isArray(data.iceServers) && data.iceServers.length > 0) {
        cachedServers = data.iceServers;
        cachedAt = Date.now();
        return cachedServers;
      }
    }
  } catch {
    // Fall back to STUN
  }

  return FALLBACK_STUN;
}
