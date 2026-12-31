import {
  bytesToBase64,
  base64ToBytes,
  bytesToHex,
  randomBytes,
  sha256Bytes,
  toArrayBuffer,
  utf8ToBytes,
} from './encoding';

export interface GeneratedIdentityMaterial {
  accountId: string;
  friendCode: string;
  publicKeyFingerprint: string;
  signingPublicJwk: JsonWebKey;
  signingPrivateJwk: JsonWebKey;
  encryptionPublicJwk: JsonWebKey;
  encryptionPrivateJwk: JsonWebKey;
}

const FRIEND_CODE_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ'; // Unambiguous 32-char alphabet (no 0/O/1/I)

/**
 * Derives a collision-resistant 12-character friend code (e.g. "K7M4-P9X2-B6TQ",
 * 32^12 ≈ 1.15 × 10^18 possibilities) from the SHA-256 digest of the SPKI public key.
 */
function deriveFriendCodeFromHash(spkiHash: Uint8Array): string {
  const chars: string[] = [];
  for (let i = 0; i < 12; i++) {
    chars.push(FRIEND_CODE_ALPHABET[spkiHash[i] % FRIEND_CODE_ALPHABET.length]);
  }
  return `${chars.slice(0, 4).join('')}-${chars.slice(4, 8).join('')}-${chars.slice(8, 12).join('')}`;
}

/**
 * Generates a fresh random 12-character unambiguous friend code (e.g. "K7M4-P9X2-B6TQ").
 */
export function generateRandomFriendCode(): string {
  return deriveFriendCodeFromHash(randomBytes(12));
}
/**
 * Generates local ECDSA (P-256) signing and ECDH (P-256) key-agreement keypairs
 * using exclusively the native Web Crypto API. Zero phone number or email required.
 */
export async function generateAccountIdentity(): Promise<GeneratedIdentityMaterial> {
  const [signingPair, encryptionPair] = await Promise.all([
    crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    ),
    crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-256' },
      true,
      ['deriveKey', 'deriveBits']
    ),
  ]);

  const [
    signingPublicJwk,
    signingPrivateJwk,
    encryptionPublicJwk,
    encryptionPrivateJwk,
    signingSpkiBuf,
  ] = await Promise.all([
    crypto.subtle.exportKey('jwk', signingPair.publicKey),
    crypto.subtle.exportKey('jwk', signingPair.privateKey),
    crypto.subtle.exportKey('jwk', encryptionPair.publicKey),
    crypto.subtle.exportKey('jwk', encryptionPair.privateKey),
    crypto.subtle.exportKey('spki', signingPair.publicKey),
  ]);

  const spkiHash = await sha256Bytes(new Uint8Array(signingSpkiBuf));
  const hexHash = bytesToHex(spkiHash).toUpperCase();

  // Short readable fingerprint: e.g. "4A9F:8C21:E03B:77D4"
  const publicKeyFingerprint = [
    hexHash.slice(0, 4),
    hexHash.slice(4, 8),
    hexHash.slice(8, 12),
    hexHash.slice(12, 16),
  ].join(':');

  // Derive deterministic 12-char collision-resistant friend code like "K7M4-P9X2-B6TQ"
  const friendCode = deriveFriendCodeFromHash(spkiHash);

  // Account ID: 12-hex local identifier derived from random + key hash
  const idBytes = randomBytes(6);
  const accountId = `${hexHash.slice(0, 4).toLowerCase()}${bytesToHex(idBytes)}`;

  return {
    accountId,
    friendCode,
    publicKeyFingerprint,
    signingPublicJwk,
    signingPrivateJwk,
    encryptionPublicJwk,
    encryptionPrivateJwk,
  };
}

export async function signMessageContent(
  content: string,
  timestamp: number,
  signingPrivateJwk: JsonWebKey
): Promise<string> {
  const privateKey = await crypto.subtle.importKey(
    'jwk',
    signingPrivateJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );
  const payload = utf8ToBytes(`${timestamp}:${content}`);
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    toArrayBuffer(payload)
  );
  return bytesToBase64(new Uint8Array(signature));
}

export async function verifyMessageSignature(
  content: string,
  timestamp: number,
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
    const payload = utf8ToBytes(`${timestamp}:${content}`);
    const sigBytes = base64ToBytes(signatureBase64);
    return await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      publicKey,
      toArrayBuffer(sigBytes),
      toArrayBuffer(payload)
    );
  } catch {
    return false;
  }
}

export async function signAuthChallenge(
  normalizedCode: string,
  nonce: string,
  signingPrivateJwk: JsonWebKey
): Promise<string> {
  const privateKey = await crypto.subtle.importKey(
    'jwk',
    signingPrivateJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );
  const payload = utf8ToBytes(`auth:${normalizedCode}:${nonce}`);
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    toArrayBuffer(payload)
  );
  return bytesToBase64(new Uint8Array(signature));
}

export async function signBlobUpload(
  dropId: string,
  timestamp: number,
  signingPrivateJwk: JsonWebKey
): Promise<string> {
  const privateKey = await crypto.subtle.importKey(
    'jwk',
    signingPrivateJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );
  const payload = utf8ToBytes(`blob-put:${dropId}:${timestamp}`);
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    toArrayBuffer(payload)
  );
  return bytesToBase64(new Uint8Array(signature));
}

export async function signTurnAuth(
  timestamp: number,
  signingPrivateJwk: JsonWebKey
): Promise<string> {
  const privateKey = await crypto.subtle.importKey(
    'jwk',
    signingPrivateJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );
  const payload = utf8ToBytes(`turn-auth:${timestamp}`);
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    toArrayBuffer(payload)
  );
  return bytesToBase64(new Uint8Array(signature));
}

export async function derivePeerSharedKey(
  ownEncryptionPrivateJwk: JsonWebKey,
  peerEncryptionPublicJwk: JsonWebKey
): Promise<CryptoKey> {
  const [privateKey, publicKey] = await Promise.all([
    crypto.subtle.importKey(
      'jwk',
      ownEncryptionPrivateJwk,
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      ['deriveKey']
    ),
    crypto.subtle.importKey(
      'jwk',
      peerEncryptionPublicJwk,
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      []
    ),
  ]);

  return crypto.subtle.deriveKey(
    { name: 'ECDH', public: publicKey },
    privateKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}
