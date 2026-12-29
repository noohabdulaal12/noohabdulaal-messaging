import type { WrappedVaultKeyRecord } from '../crypto/cipher';
import type { PasskeyBindingRecord } from '../crypto/webauthn';

export interface AccountRegistryEntry {
  accountId: string;
  displayName: string;
  handle: string;
  friendCode: string;
  avatarColor: string;
  avatarDataUrl?: string;
  bio?: string;
  statusText?: string;
  publicKeyFingerprint: string;
  hasPin: boolean;
  wrappedVaultKey?: WrappedVaultKeyRecord;
  hasPasskey: boolean;
  passkeyBinding?: PasskeyBindingRecord;
  createdAt: number;
  lastActiveAt: number;
}

export interface ContactEntry {
  friendCode: string;
  displayName: string;
  handle?: string;
  avatarColor: string;
  avatarDataUrl?: string;
  bio?: string;
  statusText?: string;
  muted?: boolean;
  addedAt: number;
}

export interface AccountIdentityProfile {
  accountId: string;
  displayName: string;
  handle: string;
  friendCode: string;
  avatarColor: string;
  avatarDataUrl?: string;
  bio?: string;
  statusText?: string;
  contacts?: ContactEntry[];
  blockedCodes?: string[];
  publicKeyFingerprint: string;
  signingPublicJwk: JsonWebKey;
  signingPrivateJwk: JsonWebKey;
  encryptionPublicJwk: JsonWebKey;
  encryptionPrivateJwk: JsonWebKey;
  createdAt: number;
}

export interface GroupMember {
  friendCode: string;
  name: string;
  handle?: string;
  avatarColor?: string;
  avatarDataUrl?: string;
  isAdmin?: boolean;
}

export interface ChatThread {
  id: string;
  peerName: string;
  peerHandle: string;
  peerFriendCode: string;
  peerEncryptionPublicJwk?: JsonWebKey;
  peerAvatarDataUrl?: string;
  peerBio?: string;
  peerStatusText?: string;
  avatarColor: string;
  lastMessagePreview: string;
  createdAt: number;
  updatedAt: number;
  muted?: boolean;
  /** Group chat fields */
  isGroup?: boolean;
  groupId?: string;
  groupKeyBase64?: string;
  groupMembers?: GroupMember[];
  groupAdmins?: string[];
}

export interface ChatAttachment {
  fileId: string;
  fileName: string;
  mimeType: string;
  sizeBytes: number;
  sha256: string;
  transport: 'p2p' | 'encrypted-drop';
  /** Decrypted file bytes encoded as base64 in this account's own isolated IndexedDB (≤ 15 MB) */
  dataBase64?: string;
  /** Filename inside this account's isolated OPFS folder (`app_profile_<accountId>/`) for large files */
  opfsFileName?: string;
  /** True when a large direct P2P file (> 15 MB) fell back to direct browser download (no OPFS) */
  savedToDisk?: boolean;
  /** Blind encrypted drop reference (removed after recipient downloads & ACKs) */
  dropId?: string;
  keyBase64?: string;
  ivBase64?: string;
}

export interface ChatMessage {
  id: string;
  chatId: string;
  sender: 'self' | 'peer';
  senderName?: string;
  senderFriendCode?: string;
  content: string;
  timestamp: number;
  signature?: string;
  signatureVerified?: boolean;
  e2eEncrypted?: boolean;
  deliveryStatus?: 'pending' | 'sent';
  attachment?: ChatAttachment;
}

export interface AccountBackupPayload {
  schemaVersion: 1;
  exportedAt: string;
  identity: AccountIdentityProfile;
  chats: ChatThread[];
  messages: ChatMessage[];
}

export interface StoragePersistenceInfo {
  supported: boolean;
  persisted: boolean;
  usageBytes: number;
  quotaBytes: number;
}
