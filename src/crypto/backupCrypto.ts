import { deriveAesGcmKeyFromSecret } from './cipher';
import { compressGzip, decompressGzip } from './compression';
import {
  bytesToUtf8,
  randomBytes,
  sha256Hex,
  toArrayBuffer,
  utf8ToBytes,
} from './encoding';

/**
 * Binary .enc file layout (42-byte authenticated header + AES-GCM ciphertext):
 * [0..7]   Magic ASCII: "MSGBKP01" (8 bytes)
 * [8]      Format Version: 0x01 (1 byte)
 * [9]      Flags: 0x01 = gzip compressed (1 byte)
 * [10..13] PBKDF2 Iterations: Uint32 Big-Endian (4 bytes)
 * [14..29] PBKDF2 Random Salt (16 bytes)
 * [30..41] AES-GCM Random IV (12 bytes)
 * [42..N]  AES-GCM Ciphertext + 16-byte Auth Tag (with header [0..41] bound as AAD)
 */
const MAGIC_ASCII = 'MSGBKP01';
const FORMAT_VERSION = 1;
const FLAG_GZIP = 0x01;
const HEADER_LENGTH = 8 + 1 + 1 + 4 + 16 + 12; // 42 bytes
export const DEFAULT_BACKUP_PBKDF2_ITERATIONS = 250_000;

export class InvalidBackupFileError extends Error {
  constructor(message = 'Invalid or corrupted .enc backup file.') {
    super(message);
    this.name = 'InvalidBackupFileError';
  }
}

export class WrongBackupPassphraseError extends Error {
  constructor(message = 'Incorrect passphrase — unable to decrypt backup file.') {
    super(message);
    this.name = 'WrongBackupPassphraseError';
  }
}

export interface EncryptedBackupResult {
  encryptedBytes: Uint8Array;
  rawByteLength: number;
  compressedByteLength: number;
  sha256: string;
}

export interface DecryptedBackupResult {
  jsonString: string;
  rawByteLength: number;
  compressedByteLength: number;
  sha256: string;
}

export async function encryptAccountBackupJson(
  jsonString: string,
  passphrase: string,
  iterations: number = DEFAULT_BACKUP_PBKDF2_ITERATIONS
): Promise<EncryptedBackupResult> {
  if (!passphrase || passphrase.length < 1) {
    throw new Error('A backup passphrase is required to encrypt the archive.');
  }

  const rawBytes = utf8ToBytes(jsonString);
  const compressedBytes = await compressGzip(rawBytes);

  const salt = randomBytes(16);
  const iv = randomBytes(12);

  const header = new Uint8Array(HEADER_LENGTH);
  const magicBytes = utf8ToBytes(MAGIC_ASCII);
  header.set(magicBytes, 0);
  header[8] = FORMAT_VERSION;
  header[9] = FLAG_GZIP;

  const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
  view.setUint32(10, iterations, false);
  header.set(salt, 14);
  header.set(iv, 30);

  const key = await deriveAesGcmKeyFromSecret(passphrase, salt, iterations);

  const ciphertextBuf = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(header),
    },
    key,
    toArrayBuffer(compressedBytes)
  );

  const ciphertextBytes = new Uint8Array(ciphertextBuf);
  const encryptedBytes = new Uint8Array(HEADER_LENGTH + ciphertextBytes.length);
  encryptedBytes.set(header, 0);
  encryptedBytes.set(ciphertextBytes, HEADER_LENGTH);

  const sha256 = await sha256Hex(encryptedBytes);

  return {
    encryptedBytes,
    rawByteLength: rawBytes.byteLength,
    compressedByteLength: compressedBytes.byteLength,
    sha256,
  };
}

export async function decryptAccountBackupBytes(
  encryptedBytes: Uint8Array,
  passphrase: string
): Promise<DecryptedBackupResult> {
  if (!passphrase || passphrase.length < 1) {
    throw new WrongBackupPassphraseError('Please enter the backup passphrase.');
  }

  // Minimum length: 42-byte header + 16-byte GCM tag + at least 1 byte payload
  if (encryptedBytes.byteLength < HEADER_LENGTH + 17) {
    throw new InvalidBackupFileError(
      'File is too small to be a valid Messaging .enc backup.'
    );
  }

  const magic = bytesToUtf8(encryptedBytes.subarray(0, 8));
  if (magic !== MAGIC_ASCII) {
    throw new InvalidBackupFileError(
      'Unrecognized file header. Please select a valid Messaging .enc backup archive.'
    );
  }

  const version = encryptedBytes[8];
  if (version !== FORMAT_VERSION) {
    throw new InvalidBackupFileError(
      `Unsupported backup format version (${version}).`
    );
  }

  const flags = encryptedBytes[9];
  const view = new DataView(
    encryptedBytes.buffer,
    encryptedBytes.byteOffset,
    encryptedBytes.byteLength
  );
  const iterations = view.getUint32(10, false);
  if (iterations < 1000 || iterations > 5_000_000) {
    throw new InvalidBackupFileError('Invalid key derivation parameters in backup header.');
  }

  const header = encryptedBytes.subarray(0, HEADER_LENGTH);
  const salt = encryptedBytes.subarray(14, 30);
  const iv = encryptedBytes.subarray(30, 42);
  const ciphertext = encryptedBytes.subarray(HEADER_LENGTH);

  const key = await deriveAesGcmKeyFromSecret(passphrase, salt, iterations);

  let decryptedBuf: ArrayBuffer;
  try {
    decryptedBuf = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(header),
      },
      key,
      toArrayBuffer(ciphertext)
    );
  } catch {
    throw new WrongBackupPassphraseError(
      'Incorrect passphrase — decryption failed (AES-GCM authentication mismatch).'
    );
  }

  const compressedBytes = new Uint8Array(decryptedBuf);
  const isGzip = (flags & FLAG_GZIP) === FLAG_GZIP;
  let plainBytes: Uint8Array;
  try {
    plainBytes = isGzip ? await decompressGzip(compressedBytes) : compressedBytes;
  } catch {
    throw new InvalidBackupFileError(
      'Backup decrypted, but gzip decompression failed (archive corrupted).'
    );
  }

  const sha256 = await sha256Hex(encryptedBytes);

  return {
    jsonString: bytesToUtf8(plainBytes),
    rawByteLength: plainBytes.byteLength,
    compressedByteLength: compressedBytes.byteLength,
    sha256,
  };
}
