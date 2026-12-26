import {
  decryptAccountBackupBytes,
  encryptAccountBackupJson,
  InvalidBackupFileError,
} from '../crypto/backupCrypto';
import {
  createVaultKey,
  wrapVaultKeyWithPin,
} from '../crypto/cipher';
import { ProfileDbSession } from './profileDb';
import {
  getRegisteredAccount,
  upsertRegisteredAccount,
} from './registryDb';
import type {
  AccountBackupPayload,
  AccountIdentityProfile,
  AccountRegistryEntry,
} from './types';

export interface PreparedBackupArchive {
  encryptedBytes: Uint8Array;
  suggestedFileName: string;
  rawByteLength: number;
  compressedByteLength: number;
  sha256: string;
  chatCount: number;
  messageCount: number;
}

export interface RestoreAccountResult {
  entry: AccountRegistryEntry;
  mode: 'created' | 'updated';
  chatCount: number;
  messageCount: number;
  sha256: string;
}

export async function exportSessionToEncryptedArchive(
  session: ProfileDbSession,
  passphrase: string
): Promise<PreparedBackupArchive> {
  const [identity, chats, messages] = await Promise.all([
    session.getIdentity(),
    session.listChats(),
    session.listAllMessages(),
  ]);

  if (!identity) {
    throw new Error('Active account has no identity record to export.');
  }

  const payload: AccountBackupPayload = {
    schemaVersion: 1,
    exportedAt: new Date().toISOString(),
    identity,
    chats,
    messages,
  };

  const jsonString = JSON.stringify(payload);
  const encrypted = await encryptAccountBackupJson(jsonString, passphrase);

  const cleanHandle = identity.handle.replace(/[^a-zA-Z0-9_-]/g, '') || 'account';
  const datePart = new Date().toISOString().slice(0, 10);
  const suggestedFileName = `messaging-${cleanHandle}-${identity.friendCode}-${datePart}.enc`;

  return {
    encryptedBytes: encrypted.encryptedBytes,
    suggestedFileName,
    rawByteLength: encrypted.rawByteLength,
    compressedByteLength: encrypted.compressedByteLength,
    sha256: encrypted.sha256,
    chatCount: chats.length,
    messageCount: messages.length,
  };
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function validateIdentity(raw: unknown): AccountIdentityProfile {
  if (!isObject(raw)) {
    throw new InvalidBackupFileError('Backup payload is missing account identity.');
  }
  if (
    typeof raw.accountId !== 'string' ||
    !raw.accountId.trim() ||
    typeof raw.displayName !== 'string' ||
    typeof raw.handle !== 'string' ||
    typeof raw.friendCode !== 'string' ||
    !isObject(raw.signingPublicJwk) ||
    !isObject(raw.signingPrivateJwk) ||
    !isObject(raw.encryptionPublicJwk) ||
    !isObject(raw.encryptionPrivateJwk)
  ) {
    throw new InvalidBackupFileError(
      'Backup payload identity is malformed or missing cryptographic keys.'
    );
  }
  return raw as unknown as AccountIdentityProfile;
}

export function parseAndValidateBackupJson(jsonString: string): AccountBackupPayload {
  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonString);
  } catch {
    throw new InvalidBackupFileError('Decrypted backup content is not valid JSON.');
  }

  if (!isObject(parsed) || parsed.schemaVersion !== 1) {
    throw new InvalidBackupFileError('Unsupported or invalid backup schema version.');
  }

  const identity = validateIdentity(parsed.identity);
  if (!Array.isArray(parsed.chats) || !Array.isArray(parsed.messages)) {
    throw new InvalidBackupFileError('Backup payload is missing chats or messages arrays.');
  }

  return {
    schemaVersion: 1,
    exportedAt:
      typeof parsed.exportedAt === 'string'
        ? parsed.exportedAt
        : new Date().toISOString(),
    identity,
    chats: parsed.chats as AccountBackupPayload['chats'],
    messages: parsed.messages as AccountBackupPayload['messages'],
  };
}

/**
 * Decrypts, decompresses, validates, and imports an encrypted .enc backup archive into its own
 * isolated IndexedDB (`app_profile_<accountId>`), creating a new profile or updating a matching one.
 */
export async function restoreAccountFromEncryptedBytes(
  encryptedBytes: Uint8Array,
  passphrase: string,
  options?: {
    newPin?: string;
    beforeOverwriteAccount?: (accountId: string) => void;
  }
): Promise<RestoreAccountResult> {
  const decrypted = await decryptAccountBackupBytes(encryptedBytes, passphrase);
  const payload = parseAndValidateBackupJson(decrypted.jsonString);
  const identity = payload.identity;

  const existing = await getRegisteredAccount(identity.accountId);
  const mode: 'created' | 'updated' = existing ? 'updated' : 'created';

  // Ensure any open connection to the same accountId is closed prior to writing
  options?.beforeOverwriteAccount?.(identity.accountId);

  const pinTrimmed = options?.newPin?.trim() ?? '';
  let vault: { cryptoKey: CryptoKey; rawBytes: Uint8Array } | null = null;
  let wrappedVaultKey = undefined;

  if (pinTrimmed.length > 0) {
    vault = await createVaultKey();
    wrappedVaultKey = await wrapVaultKeyWithPin(vault.rawBytes, pinTrimmed);
  }

  const tempSession = await ProfileDbSession.open(identity.accountId, vault);
  try {
    await tempSession.replaceAllAccountData({
      identity,
      chats: payload.chats,
      messages: payload.messages,
    });
  } finally {
    tempSession.close();
  }

  const entry: AccountRegistryEntry = {
    accountId: identity.accountId,
    displayName: identity.displayName,
    handle: identity.handle,
    friendCode: identity.friendCode,
    avatarColor: identity.avatarColor || '#6366f1',
    avatarDataUrl: identity.avatarDataUrl,
    bio: identity.bio,
    statusText: identity.statusText,
    publicKeyFingerprint: identity.publicKeyFingerprint,
    hasPin: pinTrimmed.length > 0,
    wrappedVaultKey,
    // Keep existing local device WebAuthn passkey binding if updating on the same browser;
    // WebAuthn credentials are hardware/origin-bound and not transferred across devices.
    hasPasskey: existing?.hasPasskey ?? false,
    passkeyBinding: existing?.passkeyBinding,
    createdAt: existing?.createdAt ?? identity.createdAt ?? Date.now(),
    lastActiveAt: Date.now(),
  };

  await upsertRegisteredAccount(entry);

  return {
    entry,
    mode,
    chatCount: payload.chats.length,
    messageCount: payload.messages.length,
    sha256: decrypted.sha256,
  };
}
