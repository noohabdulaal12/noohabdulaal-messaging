import {
  base64ToBytes,
  bytesToBase64,
  bytesToUtf8,
  randomBytes,
  toArrayBuffer,
  utf8ToBytes,
} from './encoding';

export const PIN_PBKDF2_ITERATIONS = 210_000;

export interface WrappedVaultKeyRecord {
  saltBase64: string;
  ivBase64: string;
  ciphertextBase64: string;
  iterations: number;
}

export interface EncryptedEnvelope {
  ivBase64: string;
  ciphertextBase64: string;
}

export class InvalidPinError extends Error {
  constructor(message = 'Incorrect Profile PIN. Unable to unlock local vault.') {
    super(message);
    this.name = 'InvalidPinError';
  }
}

/**
 * Derives an AES-256-GCM CryptoKey from a user secret (PIN or passphrase) using PBKDF2-HMAC-SHA256.
 */
export async function deriveAesGcmKeyFromSecret(
  secret: string,
  salt: Uint8Array,
  iterations: number
): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(utf8ToBytes(secret)),
    'PBKDF2',
    false,
    ['deriveKey']
  );

  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: toArrayBuffer(salt),
      iterations,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Generates a fresh 256-bit raw vault key and returns both raw bytes (for wrapping) and CryptoKey.
 */
export async function createVaultKey(): Promise<{
  rawBytes: Uint8Array;
  cryptoKey: CryptoKey;
}> {
  const rawBytes = randomBytes(32);
  const cryptoKey = await importVaultKey(rawBytes);
  return { rawBytes, cryptoKey };
}

export async function importVaultKey(rawBytes: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'raw',
    toArrayBuffer(rawBytes),
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Wraps a 32-byte Account Vault Key using an AES-256-GCM key derived from the user's Profile PIN.
 */
export async function wrapVaultKeyWithPin(
  rawVaultKey: Uint8Array,
  pin: string,
  iterations: number = PIN_PBKDF2_ITERATIONS
): Promise<WrappedVaultKeyRecord> {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const pinKey = await deriveAesGcmKeyFromSecret(pin, salt, iterations);

  const encrypted = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(utf8ToBytes('messaging-pin-vault-v1')),
    },
    pinKey,
    toArrayBuffer(rawVaultKey)
  );

  return {
    saltBase64: bytesToBase64(salt),
    ivBase64: bytesToBase64(iv),
    ciphertextBase64: bytesToBase64(new Uint8Array(encrypted)),
    iterations,
  };
}

/**
 * Unwraps the Account Vault Key using the Profile PIN. Throws InvalidPinError if authentication fails.
 */
export async function unwrapVaultKeyWithPin(
  wrapped: WrappedVaultKeyRecord,
  pin: string
): Promise<{ rawBytes: Uint8Array; cryptoKey: CryptoKey }> {
  try {
    const salt = base64ToBytes(wrapped.saltBase64);
    const iv = base64ToBytes(wrapped.ivBase64);
    const ciphertext = base64ToBytes(wrapped.ciphertextBase64);

    const pinKey = await deriveAesGcmKeyFromSecret(
      pin,
      salt,
      wrapped.iterations || PIN_PBKDF2_ITERATIONS
    );

    const plainBuf = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(utf8ToBytes('messaging-pin-vault-v1')),
      },
      pinKey,
      toArrayBuffer(ciphertext)
    );

    const rawBytes = new Uint8Array(plainBuf);
    const cryptoKey = await importVaultKey(rawBytes);
    return { rawBytes, cryptoKey };
  } catch {
    throw new InvalidPinError();
  }
}

export async function encryptJsonWithVaultKey<T>(
  value: T,
  vaultKey: CryptoKey
): Promise<EncryptedEnvelope> {
  const iv = randomBytes(12);
  const plainBytes = utf8ToBytes(JSON.stringify(value));
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(iv) },
    vaultKey,
    toArrayBuffer(plainBytes)
  );
  return {
    ivBase64: bytesToBase64(iv),
    ciphertextBase64: bytesToBase64(new Uint8Array(encrypted)),
  };
}

export async function decryptJsonWithVaultKey<T>(
  envelope: EncryptedEnvelope,
  vaultKey: CryptoKey
): Promise<T> {
  const iv = base64ToBytes(envelope.ivBase64);
  const ciphertext = base64ToBytes(envelope.ciphertextBase64);
  const plainBuf = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(iv) },
    vaultKey,
    toArrayBuffer(ciphertext)
  );
  const json = bytesToUtf8(new Uint8Array(plainBuf));
  return JSON.parse(json) as T;
}
