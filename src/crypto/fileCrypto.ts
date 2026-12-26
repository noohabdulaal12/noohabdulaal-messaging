import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  randomBytes,
  sha256Hex,
  toArrayBuffer,
} from './encoding';

export interface EncryptedFileResult {
  ciphertext: Uint8Array;
  fileId: string;
  keyBase64: string;
  ivBase64: string;
  sha256: string;
}

/**
 * Encrypts raw file bytes client-side using a fresh random 256-bit AES-GCM key and 12-byte IV.
 * Computes a SHA-256 integrity digest over the plaintext bytes.
 */
export async function encryptFileBytes(plainBytes: Uint8Array): Promise<EncryptedFileResult> {
  const rawKey = randomBytes(32);
  const iv = randomBytes(12);
  const key = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(rawKey),
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );

  const encryptedBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(iv) },
    key,
    toArrayBuffer(plainBytes)
  );

  const sha256 = await sha256Hex(plainBytes);
  const fileId = `file_${bytesToHex(randomBytes(8))}`;

  return {
    ciphertext: new Uint8Array(encryptedBuf),
    fileId,
    keyBase64: bytesToBase64(rawKey),
    ivBase64: bytesToBase64(iv),
    sha256,
  };
}

/**
 * Decrypts ciphertext bytes locally and verifies the plaintext SHA-256 digest.
 */
export async function decryptFileBytes(
  ciphertext: Uint8Array,
  keyBase64: string,
  ivBase64: string,
  expectedSha256?: string
): Promise<Uint8Array> {
  const rawKey = base64ToBytes(keyBase64);
  const iv = base64ToBytes(ivBase64);

  const key = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(rawKey),
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );

  const plainBuf = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(iv) },
    key,
    toArrayBuffer(ciphertext)
  );

  const plainBytes = new Uint8Array(plainBuf);
  if (expectedSha256) {
    const actual = await sha256Hex(plainBytes);
    if (actual.toLowerCase() !== expectedSha256.trim().toLowerCase()) {
      throw new Error('File integrity check failed (SHA-256 mismatch).');
    }
  }
  return plainBytes;
}
