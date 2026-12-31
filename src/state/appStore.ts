import { batch, createMemo, createSignal } from 'solid-js';
import { createStore } from 'solid-js/store';
import {
  createVaultKey,
  decryptJsonWithVaultKey,
  encryptJsonWithVaultKey,
  importVaultKey,
  unwrapVaultKeyWithPin,
  wrapVaultKeyWithPin,
} from '../crypto/cipher';
import { compressGzip, decompressGzip } from '../crypto/compression';
import {
  base64ToBytes,
  base64UrlToBytes,
  bytesToBase64,
  bytesToBase64Url,
  bytesToHex,
  bytesToUtf8,
  randomBytes,
  toArrayBuffer,
  utf8ToBytes,
} from '../crypto/encoding';
import { decryptFileBytes, encryptFileBytes } from '../crypto/fileCrypto';
import {
  derivePeerSharedKey,
  generateAccountIdentity,
  signBlobUpload,
  signMessageContent,
  verifyMessageSignature,
} from '../crypto/keys';
import {
  LiveMessenger,
  normalizeFriendCode,
  probeFriendCodeOnRelay,
  type IncomingFileOffer,
  type LiveChatPacket,
  type RelayConnectionStatus,
  type SelfSyncEnvelope,
} from '../transfer/liveMessaging';
import {
  startSignaledReceiverSession,
  startSignaledSenderSession,
} from '../transfer/peerTransfer';
import {
  generateStreamEncryptionMaterial,
  receiveLargeFileOverWebRtc,
  STREAM_CHUNK_BYTES,
  streamLargeFileOverWebRtc,
} from '../transfer/streamingFileTransfer';
import { getBlobEndpointUrl } from '../transfer/signalingClient';
import { setIceAuthIdentity } from '../transfer/iceServers';
import {
  VoiceCallManager,
  type CallSignalPayload,
  type VoiceCallSnapshot,
} from '../transfer/voiceCall';
import {
  authenticateLocalPasskey,
  isPlatformAuthenticatorAvailable,
  isWebAuthnSupported,
  registerLocalPasskey,
} from '../crypto/webauthn';
import {
  exportSessionToEncryptedArchive,
  restoreAccountFromEncryptedBytes,
  type PreparedBackupArchive,
  type RestoreAccountResult,
} from '../storage/backupManager';
import {
  getStorageEstimate,
  requestPersistentStorage,
} from '../storage/persistence';
import {
  deleteIsolatedProfileDatabase,
  getProfileDbName,
  ProfileDbSession,
} from '../storage/profileDb';
import {
  deleteAccountOpfsDirectory,
  deleteAccountOpfsFile,
  saveFileToAccountOpfs,
} from '../storage/opfsMedia';
import {
  getLastActiveAccountId,
  getRegisteredAccount,
  listRegisteredAccounts,
  removeRegisteredAccount,
  setLastActiveAccountId,
  upsertRegisteredAccount,
} from '../storage/registryDb';
import { seedSampleChatsForSession } from '../storage/seedData';
import type {
  AccountIdentityProfile,
  AccountRegistryEntry,
  ChatAttachment,
  ChatMessage,
  ChatThread,
  ContactEntry,
  GroupMember,
  StoragePersistenceInfo,
} from '../storage/types';

export type WorkspaceTab = 'chats' | 'backup' | 'transfer' | 'security';

export interface IsolationAuditEvent {
  id: string;
  timestamp: number;
  action: string;
  detail: string;
}

export interface CreateAccountInput {
  displayName: string;
  handle?: string;
  customFriendCode?: string;
  avatarColor: string;
  pin?: string;
  bindPasskey?: boolean;
  seedSampleData?: boolean;
}

const [relayStatus, setRelayStatus] = createSignal<RelayConnectionStatus>('offline');
const [voiceCallState, setVoiceCallState] = createSignal<VoiceCallSnapshot>({
  status: 'idle',
  peerCode: null,
  peerName: null,
  muted: false,
  audioBlocked: false,
  startedAt: null,
});

// Module-scoped non-reactive active IndexedDB connection handle & live messenger
let activeDbSession: ProfileDbSession | null = null;
// Serializes incoming live/offline packets so group-invite ALWAYS commits before queued group-messages
let incomingPacketQueue: Promise<void> = Promise.resolve();
const liveMessenger = new LiveMessenger(
  (packet) => {
    const next = incomingPacketQueue
      .then(() => handleIncomingLiveMessage(packet))
      .catch(() => {
        // Keep queue alive on individual packet errors
      });
    incomingPacketQueue = next;
    return next;
  },
  (offer) => {
    void handleIncomingFileOffer(offer);
  },
  (syncEnv) => {
    void handleIncomingSelfSync(syncEnv);
  },
  (status) => {
    setRelayStatus(status);
  },
  (errMsg) => {
    showToast('error', errMsg);
  },
  (fromCode, payload) => {
    const callPayload = payload as CallSignalPayload;
    if (isCodeBlocked(fromCode)) {
      if (callPayload.kind === 'offer') {
        liveMessenger.sendCallSignal(fromCode, {
          kind: 'reject',
          callId: callPayload.callId,
        });
      }
      return;
    }
    void voiceCallManager.handleSignal(fromCode, callPayload);
  },
  () => {
    voiceCallManager.handleUnavailable();
  }
);

const voiceCallManager = new VoiceCallManager({
  sendSignal: (toCode, payload) => liveMessenger.sendCallSignal(toCode, payload),
  onStateChange: (snap) => setVoiceCallState(snap),
  onNotice: (kind, text) => showToast(kind, text),
});

export async function startVoiceCallAction(peerCode: string, peerName: string) {
  const identity = activeIdentity();
  if (!identity) return;
  if (isCodeBlocked(peerCode)) {
    showToast('error', `Unblock ${peerName} before calling.`);
    return;
  }
  await voiceCallManager.startCall(peerCode, peerName, identity.displayName);
}

export async function acceptVoiceCallAction() {
  await voiceCallManager.acceptIncomingCall();
}

export function rejectVoiceCallAction() {
  voiceCallManager.rejectIncomingCall();
}

export function hangupVoiceCallAction() {
  voiceCallManager.hangup();
}

export function toggleVoiceMuteAction() {
  voiceCallManager.toggleMute();
}

export async function resumeVoiceAudioAction() {
  await voiceCallManager.resumeAudio();
}

const [initialized, setInitialized] = createSignal(false);
const [busy, setBusy] = createSignal(false);
const [accounts, setAccounts] = createSignal<AccountRegistryEntry[]>([]);
const [activeIdentity, setActiveIdentity] = createSignal<AccountIdentityProfile | null>(null);
const [activeRegistryEntry, setActiveRegistryEntry] = createSignal<AccountRegistryEntry | null>(null);
const [pendingUnlockAccount, setPendingUnlockAccount] = createSignal<AccountRegistryEntry | null>(null);

const [activeDbName, setActiveDbName] = createSignal<string | null>(null);
const [isVaultEncryptedAtRest, setIsVaultEncryptedAtRest] = createSignal(false);

const [chats, setChats] = createSignal<ChatThread[]>([]);
const [selectedChatId, setSelectedChatId] = createSignal<string | null>(null);
const [messages, setMessages] = createSignal<ChatMessage[]>([]);

const [activeTab, setActiveTab] = createSignal<WorkspaceTab>('chats');
const [showOnboardingModal, setShowOnboardingModal] = createSignal(false);

const [storageState, setStorageState] = createStore<StoragePersistenceInfo>({
  supported: false,
  persisted: false,
  usageBytes: 0,
  quotaBytes: 0,
});

const [webAuthnInfo, setWebAuthnInfo] = createStore({
  supported: false,
  platformAvailable: false,
});

const [auditLog, setAuditLog] = createSignal<IsolationAuditEvent[]>([]);
const [toastBanner, setToastBanner] = createSignal<{
  kind: 'info' | 'success' | 'error';
  text: string;
} | null>(null);

let toastTimer: ReturnType<typeof setTimeout> | null = null;

export function showToast(kind: 'info' | 'success' | 'error', text: string) {
  if (toastTimer) clearTimeout(toastTimer);
  setToastBanner({ kind, text });
  toastTimer = setTimeout(() => setToastBanner(null), 5000);
}

export function dismissToast() {
  if (toastTimer) clearTimeout(toastTimer);
  setToastBanner(null);
}

function pushAuditEvent(action: string, detail: string) {
  const evt: IsolationAuditEvent = {
    id: bytesToHex(randomBytes(4)),
    timestamp: Date.now(),
    action,
    detail,
  };
  setAuditLog((prev) => [evt, ...prev.slice(0, 39)]);
}

export const selectedChat = createMemo(() => {
  const id = selectedChatId();
  if (!id) return null;
  return chats().find((c) => c.id === id) ?? null;
});

export const contacts = createMemo<ContactEntry[]>(() => {
  const list = activeIdentity()?.contacts ?? [];
  return [...list].sort((a, b) => a.displayName.localeCompare(b.displayName));
});

export const blockedCodes = createMemo<string[]>(() => {
  return (activeIdentity()?.blockedCodes ?? []).map(normalizeFriendCode);
});

export function isCodeBlocked(rawCode: string): boolean {
  const norm = normalizeFriendCode(rawCode);
  if (!norm) return false;
  return blockedCodes().includes(norm);
}

export function isContactSaved(rawCode: string): boolean {
  const norm = normalizeFriendCode(rawCode);
  if (!norm) return false;
  return (activeIdentity()?.contacts ?? []).some(
    (c) => normalizeFriendCode(c.friendCode) === norm
  );
}

function isContactMuted(rawCode: string): boolean {
  const norm = normalizeFriendCode(rawCode);
  if (!norm) return false;
  const contact = (activeIdentity()?.contacts ?? []).find(
    (c) => normalizeFriendCode(c.friendCode) === norm
  );
  return Boolean(contact?.muted);
}

export async function addOrUpdateContactAction(input: {
  friendCode: string;
  displayName: string;
  handle?: string;
  avatarColor?: string;
  avatarDataUrl?: string;
  bio?: string;
  statusText?: string;
}) {
  const session = activeDbSession;
  const identity = activeIdentity();
  if (!session || !identity) return;

  const cleanCode = input.friendCode.trim().toUpperCase();
  const normCode = normalizeFriendCode(cleanCode);
  if (!normCode) {
    throw new Error('Enter a valid friend code.');
  }
  if (normCode === normalizeFriendCode(identity.friendCode)) {
    throw new Error('You cannot add your own friend code as a contact.');
  }

  const name = input.displayName.trim() || cleanCode;
  const palette = ['#6366f1', '#10b981', '#3b82f6', '#f59e0b', '#ec4899', '#14b8a6'];
  const existingList = identity.contacts ?? [];
  const existing = existingList.find(
    (c) => normalizeFriendCode(c.friendCode) === normCode
  );

  // Pull existing chat metadata if we already chatted with this person
  const existingDm = chats().find(
    (c) => !c.isGroup && normalizeFriendCode(c.peerFriendCode) === normCode
  );

  const nextEntry: ContactEntry = {
    friendCode: existing?.friendCode ?? existingDm?.peerFriendCode ?? cleanCode,
    displayName: name,
    handle: input.handle ?? existing?.handle ?? existingDm?.peerHandle,
    avatarColor:
      input.avatarColor ??
      existing?.avatarColor ??
      existingDm?.avatarColor ??
      palette[Math.floor(Math.random() * palette.length)],
    avatarDataUrl:
      input.avatarDataUrl ?? existing?.avatarDataUrl ?? existingDm?.peerAvatarDataUrl,
    bio: input.bio ?? existing?.bio ?? existingDm?.peerBio,
    statusText: input.statusText ?? existing?.statusText ?? existingDm?.peerStatusText,
    muted: existing?.muted ?? existingDm?.muted ?? false,
    addedAt: existing?.addedAt ?? Date.now(),
  };

  const nextContacts = existing
    ? existingList.map((c) =>
        normalizeFriendCode(c.friendCode) === normCode ? nextEntry : c
      )
    : [...existingList, nextEntry];

  const updatedIdentity: AccountIdentityProfile = {
    ...identity,
    contacts: nextContacts,
  };
  await session.saveIdentity(updatedIdentity);
  setActiveIdentity(updatedIdentity);
  mirrorProfileAndContactsToOwnDevices(updatedIdentity);
  showToast('success', existing ? `Updated contact ${name}` : `Saved ${name} to contacts`);
}

export async function removeContactAction(friendCode: string) {
  const session = activeDbSession;
  const identity = activeIdentity();
  if (!session || !identity) return;

  const normCode = normalizeFriendCode(friendCode);
  const existingList = identity.contacts ?? [];
  const target = existingList.find(
    (c) => normalizeFriendCode(c.friendCode) === normCode
  );
  if (!target) return;

  const updatedIdentity: AccountIdentityProfile = {
    ...identity,
    contacts: existingList.filter(
      (c) => normalizeFriendCode(c.friendCode) !== normCode
    ),
  };
  await session.saveIdentity(updatedIdentity);
  setActiveIdentity(updatedIdentity);
  mirrorProfileAndContactsToOwnDevices(updatedIdentity);
  showToast('info', `Removed ${target.displayName} from contacts`);
}

export async function updateContactAction(
  originalFriendCode: string,
  updates: { displayName: string; friendCode: string }
) {
  const session = activeDbSession;
  const identity = activeIdentity();
  if (!session || !identity) return;

  const origNorm = normalizeFriendCode(originalFriendCode);
  const newCode = updates.friendCode.trim().toUpperCase();
  const newNorm = normalizeFriendCode(newCode);
  const newName = updates.displayName.trim();

  if (!newName) throw new Error('Contact name is required.');
  if (newNorm.length < 3) throw new Error('Enter a valid friend code.');
  if (newNorm === normalizeFriendCode(identity.friendCode)) {
    throw new Error('You cannot use your own friend code as a contact.');
  }

  const existingList = identity.contacts ?? [];
  const target = existingList.find(
    (c) => normalizeFriendCode(c.friendCode) === origNorm
  );
  if (!target) throw new Error('Contact not found.');

  if (
    newNorm !== origNorm &&
    existingList.some((c) => normalizeFriendCode(c.friendCode) === newNorm)
  ) {
    throw new Error('Another contact already uses that friend code.');
  }

  const nextContacts = existingList.map((c) =>
    normalizeFriendCode(c.friendCode) === origNorm
      ? { ...c, displayName: newName, friendCode: newCode }
      : c
  );

  // Also migrate blocked state if the contact's friend code changed
  const currentBlocked = (identity.blockedCodes ?? []).map(normalizeFriendCode);
  const nextBlocked =
    newNorm !== origNorm && currentBlocked.includes(origNorm)
      ? currentBlocked.map((b) => (b === origNorm ? newNorm : b))
      : identity.blockedCodes;

  const updatedIdentity: AccountIdentityProfile = {
    ...identity,
    contacts: nextContacts,
    blockedCodes: nextBlocked,
  };
  await session.saveIdentity(updatedIdentity);
  setActiveIdentity(updatedIdentity);

  // Keep matching 1-to-1 chat thread name/code in sync
  const allChats = await session.listChats();
  const dm = allChats.find(
    (c) => !c.isGroup && normalizeFriendCode(c.peerFriendCode) === origNorm
  );
  if (dm) {
    await session.saveChat({
      ...dm,
      peerName: newName,
      peerFriendCode: newCode,
      peerEncryptionPublicJwk:
        newNorm !== origNorm ? undefined : dm.peerEncryptionPublicJwk,
    });
    setChats(await session.listChats());
  }

  showToast('success', `Updated contact ${newName}`);
  mirrorProfileAndContactsToOwnDevices(updatedIdentity);
}

export async function toggleBlockCodeAction(friendCode: string, displayName?: string) {
  const session = activeDbSession;
  const identity = activeIdentity();
  if (!session || !identity) return;

  const normCode = normalizeFriendCode(friendCode);
  if (!normCode) return;
  if (normCode === normalizeFriendCode(identity.friendCode)) return;

  const current = (identity.blockedCodes ?? []).map(normalizeFriendCode);
  const currentlyBlocked = current.includes(normCode);
  const nextBlocked = currentlyBlocked
    ? current.filter((c) => c !== normCode)
    : [...current, normCode];

  const updatedIdentity: AccountIdentityProfile = {
    ...identity,
    blockedCodes: nextBlocked,
  };
  await session.saveIdentity(updatedIdentity);
  setActiveIdentity(updatedIdentity);
  mirrorProfileAndContactsToOwnDevices(updatedIdentity);

  const label = displayName?.trim() || friendCode;
  showToast(
    'info',
    currentlyBlocked ? `Unblocked ${label}` : `Blocked ${label}`
  );
}

export async function toggleMuteChatAction(chatId: string) {
  const session = activeDbSession;
  const identity = activeIdentity();
  if (!session || !identity) return;

  const target = chats().find((c) => c.id === chatId);
  if (!target) return;

  const nextMuted = !target.muted;
  await session.saveChat({ ...target, muted: nextMuted });

  // Keep matching 1-to-1 contact mute state in sync
  if (!target.isGroup) {
    const normCode = normalizeFriendCode(target.peerFriendCode);
    const existingContacts = identity.contacts ?? [];
    if (existingContacts.some((c) => normalizeFriendCode(c.friendCode) === normCode)) {
      const updatedIdentity: AccountIdentityProfile = {
        ...identity,
        contacts: existingContacts.map((c) =>
          normalizeFriendCode(c.friendCode) === normCode
            ? { ...c, muted: nextMuted }
            : c
        ),
      };
      await session.saveIdentity(updatedIdentity);
      setActiveIdentity(updatedIdentity);
    }
  }

  const refreshed = await session.listChats();
  setChats(refreshed);
  showToast(
    'info',
    nextMuted ? `Muted ${target.peerName}` : `Unmuted ${target.peerName}`
  );
}

export async function toggleMuteContactAction(friendCode: string) {
  const session = activeDbSession;
  const identity = activeIdentity();
  if (!session || !identity) return;

  const normCode = normalizeFriendCode(friendCode);
  const existingContacts = identity.contacts ?? [];
  const target = existingContacts.find(
    (c) => normalizeFriendCode(c.friendCode) === normCode
  );
  if (!target) return;

  const nextMuted = !target.muted;
  const updatedIdentity: AccountIdentityProfile = {
    ...identity,
    contacts: existingContacts.map((c) =>
      normalizeFriendCode(c.friendCode) === normCode
        ? { ...c, muted: nextMuted }
        : c
    ),
  };
  await session.saveIdentity(updatedIdentity);
  setActiveIdentity(updatedIdentity);

  // Sync matching DM thread if one exists
  const dm = chats().find(
    (c) => !c.isGroup && normalizeFriendCode(c.peerFriendCode) === normCode
  );
  if (dm) {
    await session.saveChat({ ...dm, muted: nextMuted });
    setChats(await session.listChats());
  }

  showToast(
    'info',
    nextMuted ? `Muted ${target.displayName}` : `Unmuted ${target.displayName}`
  );
}

export function getActiveDbSession(): ProfileDbSession | null {
  return activeDbSession;
}

/**
 * Strictly closes the currently open IndexedDB connection, scrubs PIN vault keys in memory,
 * and clears all SolidJS signals for the previous account.
 */
export function closeAndClearActiveAccount(reason = 'Account switch') {
  voiceCallManager.hangup();
  setIceAuthIdentity(null);
  liveMessenger.stop();
  const closedDb = activeDbSession?.dbName ?? null;
  if (activeDbSession) {
    activeDbSession.close();
    activeDbSession = null;
  }

  batch(() => {
    setActiveIdentity(null);
    setActiveRegistryEntry(null);
    setActiveDbName(null);
    setIsVaultEncryptedAtRest(false);
    setChats([]);
    setSelectedChatId(null);
    setMessages([]);
  });

  if (closedDb) {
    pushAuditEvent(
      'CLOSED_IDB',
      `${reason}: Closed ${closedDb} & scrubbed in-memory signals/keys.`
    );
  }
}

async function refreshStorageEstimate() {
  const est = await getStorageEstimate();
  setStorageState('usageBytes', est.usageBytes);
  setStorageState('quotaBytes', est.quotaBytes);
}

async function refreshRegistryList() {
  const list = await listRegisteredAccounts();
  setAccounts(list);
  return list;
}

async function mountUnlockedSession(
  entry: AccountRegistryEntry,
  session: ProfileDbSession
) {
  const identity = await session.getIdentity();
  if (!identity) {
    session.close();
    throw new Error(`Isolated database ${session.dbName} is missing its identity record.`);
  }

  const loadedChats = await session.listChats();
  const firstChatId = loadedChats[0]?.id ?? null;
  const firstMessages = firstChatId
    ? await session.listMessagesForChat(firstChatId, identity.signingPublicJwk)
    : [];

  const updatedEntry: AccountRegistryEntry = {
    ...entry,
    lastActiveAt: Date.now(),
  };
  await upsertRegisteredAccount(updatedEntry);
  await setLastActiveAccountId(entry.accountId);
  const allAccounts = await listRegisteredAccounts();

  activeDbSession = session;

  batch(() => {
    setAccounts(allAccounts);
    setPendingUnlockAccount(null);
    setActiveRegistryEntry(updatedEntry);
    setActiveIdentity(identity);
    setActiveDbName(session.dbName);
    setIsVaultEncryptedAtRest(session.isEncryptedAtRest());
    setChats(loadedChats);
    setSelectedChatId(firstChatId);
    setMessages(firstMessages);
  });

  pushAuditEvent(
    'MOUNTED_IDB',
    `Opened ${session.dbName} (${session.isEncryptedAtRest() ? 'AES-256-GCM PIN Vault' : 'Isolated Profile DB'})`
  );
  setIceAuthIdentity({
    friendCode: identity.friendCode,
    signingPrivateJwk: identity.signingPrivateJwk,
  });
  liveMessenger.start(identity);
  // Immediately ask any other open tab running the same account to sync via BroadcastChannel
  liveMessenger.sendSelfSync('sync-request');
  await refreshStorageEstimate();
}

export async function initializeApp() {
  if (initialized()) return;
  setBusy(true);
  try {
    // 1. Request persistent browser storage via navigator.storage.persist()
    const persistResult = await requestPersistentStorage();
    setStorageState(persistResult);
    pushAuditEvent(
      'STORAGE_PERSIST',
      persistResult.persisted
        ? 'Persistent browser storage granted via navigator.storage.persist().'
        : 'Browser storage operating in best-effort mode.'
    );

    // 2. Detect WebAuthn / Passkey hardware support
    const supported = isWebAuthnSupported();
    const platformAvailable = supported
      ? await isPlatformAuthenticatorAvailable()
      : false;
    setWebAuthnInfo({ supported, platformAvailable });

    // 3. Load lightweight account registry
    const registered = await refreshRegistryList();

    // Check URL query parameter for ?pair=CODE shortcut
    if (typeof window !== 'undefined') {
      const params = new URLSearchParams(window.location.search);
      if (params.get('pair')) {
        setActiveTab('transfer');
      }
    }

    if (registered.length === 0) {
      setShowOnboardingModal(true);
    } else {
      const lastId = await getLastActiveAccountId();
      const target =
        registered.find((a) => a.accountId === lastId) ?? registered[0];
      await selectOrPromptAccount(target.accountId);
    }
  } finally {
    setInitialized(true);
    setBusy(false);
  }
}

export async function retryPersistentStorageRequest() {
  const res = await requestPersistentStorage();
  setStorageState(res);
  showToast(
    res.persisted ? 'success' : 'info',
    res.persisted
      ? 'Persistent browser storage is active.'
      : 'Browser kept best-effort storage policy (common on non-bookmarked localhost origins).'
  );
}

export async function selectOrPromptAccount(accountId: string) {
  if (activeIdentity()?.accountId === accountId && activeDbSession?.isOpen()) {
    return;
  }

  // Always close active DB connection and wipe signals before mounting/prompting next account
  closeAndClearActiveAccount('Profile switch requested');

  const entry = await getRegisteredAccount(accountId);
  if (!entry) {
    showToast('error', 'Account entry not found in local registry.');
    return;
  }

  if (entry.hasPin || entry.hasPasskey) {
    setPendingUnlockAccount(entry);
    pushAuditEvent(
      'AUTH_REQUIRED',
      `Account ${entry.handle} (${getProfileDbName(entry.accountId)}) is locked (${[
        entry.hasPin ? 'PIN' : '',
        entry.hasPasskey ? 'Passkey' : '',
      ]
        .filter(Boolean)
        .join(' + ')}).`
    );
    return;
  }

  const session = await ProfileDbSession.open(entry.accountId, null);
  await mountUnlockedSession(entry, session);
}

export async function lockCurrentAccount() {
  const current = activeRegistryEntry();
  closeAndClearActiveAccount('Manual lock');
  await setLastActiveAccountId(null);
  if (current) {
    setPendingUnlockAccount(current);
  }
  showToast('info', 'Account locked and IndexedDB connection closed.');
}

export async function unlockPendingAccountAction(pinInput: string) {
  const entry = pendingUnlockAccount();
  if (!entry) return;

  if (entry.hasPasskey && entry.passkeyBinding) {
    await authenticateLocalPasskey(entry.passkeyBinding);
    pushAuditEvent(
      'PASSKEY_VERIFIED',
      `WebAuthn Passkey assertion cryptographically verified for ${entry.handle}.`
    );
  }

  let vault: { cryptoKey: CryptoKey; rawBytes: Uint8Array } | null = null;
  if (entry.hasPin) {
    if (!entry.wrappedVaultKey) {
      throw new Error('Account PIN metadata is missing.');
    }
    vault = await unwrapVaultKeyWithPin(entry.wrappedVaultKey, pinInput);
  }

  const session = await ProfileDbSession.open(entry.accountId, vault);
  await mountUnlockedSession(entry, session);
  showToast('success', `Mounted isolated database ${session.dbName}`);
}

function normalizeHandle(raw: string, fallbackName: string): string {
  const base = (raw.trim() || fallbackName.trim().toLowerCase().replace(/[^a-z0-9_]/g, '')) || 'user';
  const cleaned = base.replace(/^@+/, '').replace(/[^a-zA-Z0-9_.-]/g, '').slice(0, 20) || 'user';
  return `@${cleaned}`;
}

function formatFriendCode(raw: string | undefined, generated: string): string {
  if (!raw || !raw.trim()) return generated;
  const cleaned = raw.trim().replace(/[^a-zA-Z0-9-]/g, '').slice(0, 14);
  return cleaned.length >= 3 ? cleaned : generated;
}

export async function createNewLocalAccount(input: CreateAccountInput) {
  const displayName = input.displayName.trim();
  if (!displayName) {
    throw new Error('Display name is required.');
  }

  // If the user specified a custom friend code, verify it isn't already taken or retired
  // BEFORE closing the current session or creating the local account.
  const customRaw = input.customFriendCode?.trim() ?? '';
  if (customRaw.length > 0) {
    const cleanedCustom = customRaw.toUpperCase().replace(/[^A-Z0-9-]/g, '').slice(0, 20);
    const customNorm = normalizeFriendCode(cleanedCustom);
    if (customNorm.length < 3) {
      throw new Error('Custom friend code must be at least 3 letters or numbers.');
    }

    const existingLocal = accounts().some(
      (a) => normalizeFriendCode(a.friendCode) === customNorm
    );
    if (existingLocal) {
      throw new Error('Another account on this device already uses that friend code.');
    }

    const relayStatusCheck =
      relayStatus() === 'connected'
        ? await liveMessenger.lookupPeerKeys(cleanedCustom)
        : await probeFriendCodeOnRelay(cleanedCustom);

    if (relayStatusCheck?.retired) {
      throw new Error(
        'That friend code was permanently retired. Choose another code or leave it blank to auto-generate one.'
      );
    }
    if (relayStatusCheck?.signingPublicJwk) {
      throw new Error(
        'That friend code is already taken. Choose another code or leave it blank to auto-generate one.'
      );
    }
  }

  // Close current profile DB before creating & mounting the new isolated account
  closeAndClearActiveAccount('Creating new account');

  const keyMaterial = await generateAccountIdentity();
  const handle = normalizeHandle(input.handle ?? '', displayName);
  const friendCode = formatFriendCode(input.customFriendCode, keyMaterial.friendCode);
  const now = Date.now();

  const identity: AccountIdentityProfile = {
    accountId: keyMaterial.accountId,
    displayName,
    handle,
    friendCode,
    avatarColor: input.avatarColor || '#6366f1',
    publicKeyFingerprint: keyMaterial.publicKeyFingerprint,
    signingPublicJwk: keyMaterial.signingPublicJwk,
    signingPrivateJwk: keyMaterial.signingPrivateJwk,
    encryptionPublicJwk: keyMaterial.encryptionPublicJwk,
    encryptionPrivateJwk: keyMaterial.encryptionPrivateJwk,
    createdAt: now,
  };

  const pinTrimmed = input.pin?.trim() ?? '';
  let vault: { cryptoKey: CryptoKey; rawBytes: Uint8Array } | null = null;
  let wrappedVaultKey = undefined;

  if (pinTrimmed.length > 0) {
    vault = await createVaultKey();
    wrappedVaultKey = await wrapVaultKeyWithPin(vault.rawBytes, pinTrimmed);
  }

  let passkeyBinding = undefined;
  if (input.bindPasskey) {
    passkeyBinding = await registerLocalPasskey(
      identity.accountId,
      identity.displayName,
      identity.handle
    );
    pushAuditEvent(
      'PASSKEY_BOUND',
      `Registered WebAuthn Passkey for ${identity.handle}.`
    );
  }

  const entry: AccountRegistryEntry = {
    accountId: identity.accountId,
    displayName: identity.displayName,
    handle: identity.handle,
    friendCode: identity.friendCode,
    avatarColor: identity.avatarColor,
    publicKeyFingerprint: identity.publicKeyFingerprint,
    hasPin: pinTrimmed.length > 0,
    wrappedVaultKey,
    hasPasskey: Boolean(passkeyBinding),
    passkeyBinding,
    createdAt: now,
    lastActiveAt: now,
  };

  const session = await ProfileDbSession.open(identity.accountId, vault);
  await session.saveIdentity(identity);

  if (input.seedSampleData !== false) {
    await seedSampleChatsForSession(session, identity);
  }

  await upsertRegisteredAccount(entry);
  await mountUnlockedSession(entry, session);
  setShowOnboardingModal(false);
  setActiveTab('chats');
  showToast(
    'success',
    `Created isolated identity ${identity.handle} (${identity.friendCode})`
  );
}

export async function selectChatThread(chatId: string) {
  const session = activeDbSession;
  const identity = activeIdentity();
  if (!session || !identity) return;

  setSelectedChatId(chatId);
  const loaded = await session.listMessagesForChat(chatId, identity.signingPublicJwk);
  setMessages(loaded);
}

function resolveKnownMemberInfo(
  code: string,
  identity: AccountIdentityProfile,
  existingChats: ChatThread[]
): GroupMember {
  const norm = normalizeFriendCode(code);
  const contact = (identity.contacts ?? []).find(
    (c) => normalizeFriendCode(c.friendCode) === norm
  );
  const dm = existingChats.find(
    (c) => !c.isGroup && normalizeFriendCode(c.peerFriendCode) === norm
  );
  return {
    friendCode: contact?.friendCode ?? dm?.peerFriendCode ?? code,
    name: contact?.displayName || dm?.peerName || code,
    handle: contact?.handle ?? dm?.peerHandle,
    avatarColor: contact?.avatarColor ?? dm?.avatarColor,
    avatarDataUrl: contact?.avatarDataUrl ?? dm?.peerAvatarDataUrl,
    isAdmin: false,
  };
}

export async function createGroupChatAction(
  groupName: string,
  rawMemberCodes: string
) {
  const session = activeDbSession;
  const identity = activeIdentity();
  if (!session || !identity) throw new Error('No unlocked account mounted.');

  const name = groupName.trim();
  if (!name) throw new Error('Group name is required.');

  const ownNorm = normalizeFriendCode(identity.friendCode);
  const memberCodes = rawMemberCodes
    .split(/[,\s]+/)
    .map((s) => s.trim())
    .filter((s) => s.length >= 4 && normalizeFriendCode(s) !== ownNorm);

  const uniqueCodes: string[] = [];
  const seen = new Set<string>();
  for (const code of memberCodes) {
    const norm = normalizeFriendCode(code);
    if (!seen.has(norm)) {
      seen.add(norm);
      uniqueCodes.push(code.toUpperCase());
    }
  }

  if (uniqueCodes.length === 0) {
    throw new Error('Add at least one member friend code.');
  }

  const existingChatsForLookup = await session.listChats();
  const groupId = `grp_${bytesToHex(randomBytes(6))}`;
  const groupKeyRaw = randomBytes(32);
  const groupKeyBase64 = bytesToBase64(groupKeyRaw);
  const members: GroupMember[] = [
    {
      friendCode: identity.friendCode,
      name: identity.displayName,
      handle: identity.handle,
      avatarColor: identity.avatarColor,
      avatarDataUrl: identity.avatarDataUrl,
      isAdmin: true,
    },
    ...uniqueCodes.map((code) =>
      resolveKnownMemberInfo(code, identity, existingChatsForLookup)
    ),
  ];

  const palette = ['#6366f1', '#10b981', '#3b82f6', '#f59e0b', '#ec4899', '#14b8a6'];
  const color = palette[Math.floor(Math.random() * palette.length)];
  const now = Date.now();

  const groupChat: ChatThread = {
    id: groupId,
    isGroup: true,
    groupId,
    groupKeyBase64,
    groupMembers: members,
    groupAdmins: [ownNorm],
    peerName: name,
    peerHandle: `${members.length} members`,
    peerFriendCode: groupId,
    avatarColor: color,
    lastMessagePreview: `Group created (${members.length} members)`,
    createdAt: now,
    updatedAt: now,
  };

  await session.saveChat(groupChat);
  const updatedChats = await session.listChats();
  batch(() => {
    setChats(updatedChats);
    setSelectedChatId(groupId);
    setMessages([]);
  });

  const inviteSig = await signMessageContent(
    `group-invite:${groupId}`,
    now,
    identity.signingPrivateJwk
  );

  for (const memberCode of uniqueCodes) {
    const lookup = await liveMessenger.lookupPeerKeys(memberCode);
    let encryptedPayload: Awaited<ReturnType<typeof encryptJsonWithVaultKey>> | undefined;
    if (lookup?.encryptionPublicJwk) {
      const sharedKey = await derivePeerSharedKey(
        identity.encryptionPrivateJwk,
        lookup.encryptionPublicJwk
      );
      encryptedPayload = await encryptJsonWithVaultKey(
        {
          groupId,
          groupName: name,
          groupKeyBase64,
          groupMembers: members,
        },
        sharedKey
      );
    }

    liveMessenger.send({
      type: 'group-invite',
      messageId: `ginv_${bytesToHex(randomBytes(6))}`,
      toFriendCode: memberCode,
      fromFriendCode: identity.friendCode,
      fromName: identity.displayName,
      fromHandle: identity.handle,
      fromAvatarColor: identity.avatarColor,
      fromSigningPublicJwk: identity.signingPublicJwk,
      fromEncryptionPublicJwk: identity.encryptionPublicJwk,
      groupId: encryptedPayload ? undefined : groupId,
      groupName: encryptedPayload ? undefined : name,
      groupKeyBase64: encryptedPayload ? undefined : groupKeyBase64,
      groupMembers: encryptedPayload ? undefined : members,
      encryptedPayload,
      timestamp: now,
      signature: inviteSig,
    });
  }

  await refreshStorageEstimate();
  showToast('success', `Created group "${name}" (${members.length} members)`);
}

async function sendGroupUpdateToMembers(
  identity: AccountIdentityProfile,
  groupChat: ChatThread,
  recipients: GroupMember[],
  newGroupKeyBase64: string,
  newMembers: GroupMember[],
  newAdmins: string[],
  now: number
) {
  const groupId = groupChat.groupId ?? groupChat.id;
  const sig = await signMessageContent(
    `group-update:${groupId}`,
    now,
    identity.signingPrivateJwk
  );
  const ownNorm = normalizeFriendCode(identity.friendCode);

  for (const member of recipients) {
    if (normalizeFriendCode(member.friendCode) === ownNorm) continue;
    const lookup = await liveMessenger.lookupPeerKeys(member.friendCode);
    let encryptedPayload: Awaited<ReturnType<typeof encryptJsonWithVaultKey>> | undefined;
    if (lookup?.encryptionPublicJwk) {
      const sharedKey = await derivePeerSharedKey(
        identity.encryptionPrivateJwk,
        lookup.encryptionPublicJwk
      );
      encryptedPayload = await encryptJsonWithVaultKey(
        {
          groupId,
          groupName: groupChat.peerName,
          groupKeyBase64: newGroupKeyBase64,
          groupMembers: newMembers,
          groupAdmins: newAdmins,
        },
        sharedKey
      );
    }

    liveMessenger.send({
      type: 'group-update',
      messageId: `gupd_${bytesToHex(randomBytes(6))}`,
      toFriendCode: member.friendCode,
      fromFriendCode: identity.friendCode,
      fromName: identity.displayName,
      fromHandle: identity.handle,
      fromAvatarColor: identity.avatarColor,
      fromSigningPublicJwk: identity.signingPublicJwk,
      fromEncryptionPublicJwk: identity.encryptionPublicJwk,
      groupId: encryptedPayload ? undefined : groupId,
      groupName: encryptedPayload ? undefined : groupChat.peerName,
      groupKeyBase64: encryptedPayload ? undefined : newGroupKeyBase64,
      groupMembers: encryptedPayload ? undefined : newMembers,
      groupAdmins: encryptedPayload ? undefined : newAdmins,
      encryptedPayload,
      timestamp: now,
      signature: sig,
    });
  }
}

const GROUP_CODE_PREFIX = 'GRP1:';

export async function generateGroupInviteCode(groupId: string): Promise<string> {
  const groupChat = chats().find((c) => c.id === groupId || c.groupId === groupId);
  if (!groupChat || !groupChat.isGroup || !groupChat.groupKeyBase64) {
    throw new Error('Group key is missing.');
  }
  const payload = {
    groupId: groupChat.groupId ?? groupChat.id,
    groupName: groupChat.peerName,
    groupKeyBase64: groupChat.groupKeyBase64,
    groupMembers: groupChat.groupMembers ?? [],
    groupAdmins: groupChat.groupAdmins ?? [],
  };
  const compressed = await compressGzip(utf8ToBytes(JSON.stringify(payload)));
  return `${GROUP_CODE_PREFIX}${bytesToBase64Url(compressed)}`;
}

export async function joinGroupByInviteCodeAction(rawCode: string) {
  const session = activeDbSession;
  const identity = activeIdentity();
  if (!session || !identity) throw new Error('No unlocked account mounted.');

  const trimmed = rawCode.trim();
  if (!trimmed.startsWith(GROUP_CODE_PREFIX)) {
    throw new Error('Invalid group invite code (expected GRP1:...).');
  }

  let parsed: {
    groupId?: string;
    groupName?: string;
    groupKeyBase64?: string;
    groupMembers?: GroupMember[];
    groupAdmins?: string[];
  };
  try {
    const compressed = base64UrlToBytes(trimmed.slice(GROUP_CODE_PREFIX.length));
    const plain = await decompressGzip(compressed);
    parsed = JSON.parse(bytesToUtf8(plain));
  } catch {
    throw new Error('Could not decode group invite code.');
  }

  if (!parsed.groupId || !parsed.groupName || !parsed.groupKeyBase64) {
    throw new Error('Group invite code is incomplete.');
  }

  const ownNorm = normalizeFriendCode(identity.friendCode);
  const existingMembers = Array.isArray(parsed.groupMembers) ? parsed.groupMembers : [];
  const hasSelf = existingMembers.some(
    (m) => normalizeFriendCode(m.friendCode) === ownNorm
  );
  const members: GroupMember[] = hasSelf
    ? existingMembers
    : [
        ...existingMembers,
        {
          friendCode: identity.friendCode,
          name: identity.displayName,
          handle: identity.handle,
          avatarColor: identity.avatarColor,
          isAdmin: false,
        },
      ];
  const admins = Array.isArray(parsed.groupAdmins) ? parsed.groupAdmins : [];
  const now = Date.now();

  const existingChats = await session.listChats();
  const existing = existingChats.find(
    (c) => c.id === parsed.groupId || c.groupId === parsed.groupId
  );

  const palette = ['#6366f1', '#10b981', '#3b82f6', '#f59e0b', '#ec4899', '#14b8a6'];
  const groupThread: ChatThread = existing
    ? {
        ...existing,
        peerName: parsed.groupName,
        groupKeyBase64: parsed.groupKeyBase64,
        groupMembers: members,
        groupAdmins: admins,
        peerHandle: `${members.length} members`,
        updatedAt: now,
      }
    : {
        id: parsed.groupId,
        isGroup: true,
        groupId: parsed.groupId,
        groupKeyBase64: parsed.groupKeyBase64,
        groupMembers: members,
        groupAdmins: admins,
        peerName: parsed.groupName,
        peerHandle: `${members.length} members`,
        peerFriendCode: parsed.groupId,
        avatarColor: palette[Math.floor(Math.random() * palette.length)],
        lastMessagePreview: `Joined group (${members.length} members)`,
        createdAt: now,
        updatedAt: now,
      };

  await session.saveChat(groupThread);
  const updatedChats = await session.listChats();
  const loadedMsgs = await session.listMessagesForChat(
    groupThread.id,
    identity.signingPublicJwk
  );

  batch(() => {
    setChats(updatedChats);
    setSelectedChatId(groupThread.id);
    setMessages(loadedMsgs);
  });

  // Notify existing members that we joined so their member lists update too
  if (!hasSelf && existingMembers.length > 0) {
    await sendGroupUpdateToMembers(
      identity,
      groupThread,
      existingMembers,
      parsed.groupKeyBase64,
      members,
      admins,
      now
    );
  }

  await refreshStorageEstimate();
  showToast('success', `Joined group "${parsed.groupName}"`);
}

export async function resyncGroupAction(groupId: string) {
  const identity = activeIdentity();
  if (!identity) return;
  const groupChat = chats().find((c) => c.id === groupId || c.groupId === groupId);
  if (!groupChat || !groupChat.isGroup || !groupChat.groupKeyBase64) return;
  await sendGroupUpdateToMembers(
    identity,
    groupChat,
    groupChat.groupMembers ?? [],
    groupChat.groupKeyBase64,
    groupChat.groupMembers ?? [],
    groupChat.groupAdmins ?? [normalizeFriendCode(identity.friendCode)],
    Date.now()
  );
  showToast('success', `Re-sent group info to ${(groupChat.groupMembers?.length ?? 1) - 1} member(s)`);
}

export async function addGroupMemberAction(groupId: string, rawCodes: string) {
  const session = activeDbSession;
  const identity = activeIdentity();
  if (!session || !identity) return;

  const groupChat = chats().find((c) => c.id === groupId || c.groupId === groupId);
  if (!groupChat || !groupChat.isGroup || !groupChat.groupKeyBase64) return;

  const ownNorm = normalizeFriendCode(identity.friendCode);
  const admins = (groupChat.groupAdmins ?? []).map(normalizeFriendCode);
  if (admins.length > 0 && !admins.includes(ownNorm)) {
    throw new Error('Only group admins can add members.');
  }

  const existingMembers = groupChat.groupMembers ?? [];
  const existingNorms = new Set(
    existingMembers.map((m) => normalizeFriendCode(m.friendCode))
  );

  const parsedCodes = rawCodes
    .split(/[\s,;]+/)
    .map((s) => s.trim().toUpperCase())
    .filter((s) => normalizeFriendCode(s).length >= 4);

  const uniqueNewCodes: string[] = [];
  const seenNew = new Set<string>();
  for (const code of parsedCodes) {
    const norm = normalizeFriendCode(code);
    if (norm === ownNorm || existingNorms.has(norm) || seenNew.has(norm)) continue;
    seenNew.add(norm);
    uniqueNewCodes.push(code);
  }

  if (uniqueNewCodes.length === 0) {
    throw new Error('Select or enter at least one new member friend code.');
  }

  const now = Date.now();
  const currentChats = chats();
  const resolvedAdded = uniqueNewCodes.map((code) =>
    resolveKnownMemberInfo(code, identity, currentChats)
  );
  const newMembers: GroupMember[] = [...existingMembers, ...resolvedAdded];
  const newAdmins = groupChat.groupAdmins ?? [ownNorm];

  const addedLabel =
    resolvedAdded.length === 1
      ? resolvedAdded[0].name
      : `${resolvedAdded.length} members`;

  const updatedGroup: ChatThread = {
    ...groupChat,
    groupMembers: newMembers,
    groupAdmins: newAdmins,
    peerHandle: `${newMembers.length} members`,
    lastMessagePreview: `Added ${addedLabel}`,
    updatedAt: now,
  };

  await session.saveChat(updatedGroup);
  setChats(await session.listChats());

  // Send encrypted group-invite to every newly added member
  const inviteSig = await signMessageContent(
    `group-invite:${updatedGroup.groupId ?? updatedGroup.id}`,
    now,
    identity.signingPrivateJwk
  );

  for (const added of resolvedAdded) {
    const lookup = await liveMessenger.lookupPeerKeys(added.friendCode);
    let encryptedInvite: Awaited<ReturnType<typeof encryptJsonWithVaultKey>> | undefined;
    if (lookup?.encryptionPublicJwk) {
      const sharedKey = await derivePeerSharedKey(
        identity.encryptionPrivateJwk,
        lookup.encryptionPublicJwk
      );
      encryptedInvite = await encryptJsonWithVaultKey(
        {
          groupId: updatedGroup.groupId ?? updatedGroup.id,
          groupName: updatedGroup.peerName,
          groupKeyBase64: updatedGroup.groupKeyBase64,
          groupMembers: newMembers,
          groupAdmins: newAdmins,
        },
        sharedKey
      );
    }
    liveMessenger.send({
      type: 'group-invite',
      messageId: `ginv_${bytesToHex(randomBytes(6))}`,
      toFriendCode: added.friendCode,
      fromFriendCode: identity.friendCode,
      fromName: identity.displayName,
      fromHandle: identity.handle,
      fromAvatarColor: identity.avatarColor,
      fromSigningPublicJwk: identity.signingPublicJwk,
      fromEncryptionPublicJwk: identity.encryptionPublicJwk,
      groupId: encryptedInvite ? undefined : updatedGroup.groupId ?? updatedGroup.id,
      groupName: encryptedInvite ? undefined : updatedGroup.peerName,
      groupKeyBase64: encryptedInvite ? undefined : updatedGroup.groupKeyBase64,
      groupMembers: encryptedInvite ? undefined : newMembers,
      groupAdmins: encryptedInvite ? undefined : newAdmins,
      encryptedPayload: encryptedInvite,
      timestamp: now,
      signature: inviteSig,
    });
  }

  // Notify existing members of updated member list
  await sendGroupUpdateToMembers(
    identity,
    updatedGroup,
    existingMembers,
    updatedGroup.groupKeyBase64!,
    newMembers,
    newAdmins,
    now
  );
  showToast('success', `Added ${addedLabel} to ${updatedGroup.peerName}`);
}

export async function removeGroupMemberAction(groupId: string, memberCode: string) {
  const session = activeDbSession;
  const identity = activeIdentity();
  if (!session || !identity) return;

  const groupChat = chats().find((c) => c.id === groupId || c.groupId === groupId);
  if (!groupChat || !groupChat.isGroup) return;

  const ownNorm = normalizeFriendCode(identity.friendCode);
  const targetNorm = normalizeFriendCode(memberCode);
  const admins = (groupChat.groupAdmins ?? []).map(normalizeFriendCode);
  if (admins.length > 0 && !admins.includes(ownNorm)) {
    throw new Error('Only group admins can remove members.');
  }
  if (targetNorm === ownNorm) {
    await leaveGroupAction(groupId);
    return;
  }

  const remainingMembers = (groupChat.groupMembers ?? []).filter(
    (m) => normalizeFriendCode(m.friendCode) !== targetNorm
  );
  const remainingAdmins = (groupChat.groupAdmins ?? [ownNorm]).filter(
    (a) => normalizeFriendCode(a) !== targetNorm
  );

  // Rotate the 256-bit group AES-GCM key so the removed member cannot read future messages
  const rotatedKeyBase64 = bytesToBase64(randomBytes(32));
  const now = Date.now();

  const updatedGroup: ChatThread = {
    ...groupChat,
    groupKeyBase64: rotatedKeyBase64,
    groupMembers: remainingMembers,
    groupAdmins: remainingAdmins,
    peerHandle: `${remainingMembers.length} members`,
    lastMessagePreview: `Removed ${memberCode} (key rotated)`,
    updatedAt: now,
  };

  await session.saveChat(updatedGroup);
  setChats(await session.listChats());

  await sendGroupUpdateToMembers(
    identity,
    updatedGroup,
    remainingMembers,
    rotatedKeyBase64,
    remainingMembers,
    remainingAdmins,
    now
  );
  showToast('success', `Removed ${memberCode} & rotated group key`);
}

export async function leaveGroupAction(groupId: string) {
  const session = activeDbSession;
  const identity = activeIdentity();
  if (!session || !identity) return;

  const groupChat = chats().find((c) => c.id === groupId || c.groupId === groupId);
  if (!groupChat || !groupChat.isGroup) return;

  const ownNorm = normalizeFriendCode(identity.friendCode);
  const remainingMembers = (groupChat.groupMembers ?? []).filter(
    (m) => normalizeFriendCode(m.friendCode) !== ownNorm
  );
  let remainingAdmins = (groupChat.groupAdmins ?? []).filter(
    (a) => normalizeFriendCode(a) !== ownNorm
  );
  if (remainingAdmins.length === 0 && remainingMembers.length > 0) {
    remainingAdmins = [normalizeFriendCode(remainingMembers[0].friendCode)];
  }

  if (remainingMembers.length > 0) {
    const rotatedKeyBase64 = bytesToBase64(randomBytes(32));
    await sendGroupUpdateToMembers(
      identity,
      groupChat,
      remainingMembers,
      rotatedKeyBase64,
      remainingMembers,
      remainingAdmins,
      Date.now()
    );
  }

  await deleteChatThreadAction(groupChat.id);
  showToast('info', `Left group "${groupChat.peerName}"`);
}

function mergeGroupMembers(
  existing: GroupMember[],
  incoming: GroupMember[]
): GroupMember[] {
  const byCode = new Map<string, GroupMember>();
  for (const m of existing) {
    byCode.set(normalizeFriendCode(m.friendCode), m);
  }
  for (const m of incoming) {
    const norm = normalizeFriendCode(m.friendCode);
    const prev = byCode.get(norm);
    if (!prev) {
      byCode.set(norm, m);
    } else {
      byCode.set(norm, {
        ...prev,
        name:
          m.name && normalizeFriendCode(m.name) !== norm
            ? m.name
            : prev.name,
        handle: m.handle ?? prev.handle,
        avatarColor: m.avatarColor ?? prev.avatarColor,
        isAdmin: prev.isAdmin || m.isAdmin,
      });
    }
  }
  return Array.from(byCode.values());
}

export async function deleteMessageAction(messageId: string) {
  const session = activeDbSession;
  const identity = activeIdentity();
  const chat = selectedChat();
  if (!session || !identity || !chat) return;

  const target = messages().find((m) => m.id === messageId);
  if (!target) return;

  const remaining = messages().filter((m) => m.id !== messageId);
  const lastMsg = remaining[remaining.length - 1];
  const updatedChat: ChatThread = {
    ...chat,
    lastMessagePreview: lastMsg
      ? lastMsg.attachment
        ? `📎 ${lastMsg.attachment.fileName}`
        : lastMsg.content
      : 'No messages yet',
    updatedAt: Date.now(),
  };

  await session.deleteMessage(messageId, updatedChat);
  if (target.attachment?.opfsFileName) {
    void deleteAccountOpfsFile(identity.accountId, target.attachment.opfsFileName);
  }
  recordTombstones(identity.accountId, [messageId]);
  const updatedChats = await session.listChats();

  batch(() => {
    setMessages(remaining);
    setChats(updatedChats);
  });

  // Mirror deletion tombstone to any other open device running this same account.
  // Message deletion is strictly local ("delete for me") and never deletes messages on other users' devices.
  void deriveSelfSyncKey(identity).then(async (selfKey) => {
    const payload = await encryptJsonWithVaultKey(
      { deletedMessageIds: [messageId] },
      selfKey
    );
    liveMessenger.sendSelfSync('sync-delete', payload);
  });
}

export async function openOrCreateDirectChatAction(peer: {
  friendCode: string;
  name?: string;
  handle?: string;
  avatarColor?: string;
  avatarDataUrl?: string;
}) {
  const session = activeDbSession;
  const identity = activeIdentity();
  if (!session || !identity) return;

  const targetNorm = normalizeFriendCode(peer.friendCode);
  if (!targetNorm || targetNorm === normalizeFriendCode(identity.friendCode)) return;

  const allChats = await session.listChats();
  const existing = allChats.find(
    (c) => !c.isGroup && normalizeFriendCode(c.peerFriendCode) === targetNorm
  );

  if (existing) {
    const loaded = await session.listMessagesForChat(
      existing.id,
      identity.signingPublicJwk
    );
    batch(() => {
      setSelectedChatId(existing.id);
      setMessages(loaded);
    });
    return;
  }

  const palette = ['#10b981', '#3b82f6', '#f59e0b', '#ec4899', '#8b5cf6', '#14b8a6'];
  const color =
    peer.avatarColor || palette[Math.floor(Math.random() * palette.length)];
  const now = Date.now();
  const displayName = peer.name?.trim() || peer.friendCode;

  const newChat: ChatThread = {
    id: `chat_${bytesToHex(randomBytes(6))}`,
    peerName: displayName,
    peerHandle: peer.handle || normalizeHandle('', displayName),
    peerFriendCode: peer.friendCode.trim().toUpperCase(),
    peerAvatarDataUrl: peer.avatarDataUrl,
    avatarColor: color,
    lastMessagePreview: 'No messages yet',
    createdAt: now,
    updatedAt: now,
  };

  await session.saveChat(newChat);
  const updatedChats = await session.listChats();
  batch(() => {
    setChats(updatedChats);
    setSelectedChatId(newChat.id);
    setMessages([]);
  });
  await refreshStorageEstimate();
}

export async function createNewChatThread(
  peerName: string,
  peerFriendCode: string
) {
  const session = activeDbSession;
  const identity = activeIdentity();
  if (!session || !identity) throw new Error('No unlocked account mounted.');

  const name = peerName.trim();
  const code = peerFriendCode.trim().toUpperCase();
  if (!name) throw new Error('Contact display name is required.');
  if (!normalizeFriendCode(code)) {
    throw new Error('A valid friend code is required.');
  }
  if (normalizeFriendCode(code) === normalizeFriendCode(identity.friendCode)) {
    throw new Error('You cannot start a chat with your own friend code.');
  }

  let peerEncKey: JsonWebKey | undefined;
  if (relayStatus() === 'connected') {
    const lookedUp = await liveMessenger.lookupPeerKeys(code);
    if (!lookedUp?.encryptionPublicJwk) {
      throw new Error(
        `No account found for #${code}. Ask them to open the app first or double-check the code.`
      );
    }
    peerEncKey = lookedUp.encryptionPublicJwk;
  }

  const palette = ['#10b981', '#3b82f6', '#f59e0b', '#ec4899', '#8b5cf6', '#14b8a6'];
  const color = palette[Math.floor(Math.random() * palette.length)];
  const now = Date.now();

  const chat: ChatThread = {
    id: `chat_${bytesToHex(randomBytes(6))}`,
    peerName: name,
    peerHandle: normalizeHandle('', name),
    peerFriendCode: code,
    peerEncryptionPublicJwk: peerEncKey,
    avatarColor: color,
    lastMessagePreview: 'No messages yet',
    createdAt: now,
    updatedAt: now,
  };

  await session.saveChat(chat);
  const updatedChats = await session.listChats();
  batch(() => {
    setChats(updatedChats);
    setSelectedChatId(chat.id);
    setMessages([]);
  });
  await refreshStorageEstimate();
}

export async function deleteChatThreadAction(chatId: string) {
  const session = activeDbSession;
  const identity = activeIdentity();
  if (!session || !identity) return;

  const chatMsgs = await session.listMessagesForChat(chatId);
  for (const m of chatMsgs) {
    if (m.attachment?.opfsFileName) {
      void deleteAccountOpfsFile(identity.accountId, m.attachment.opfsFileName);
    }
  }
  await session.deleteChat(chatId);
  const updatedChats = await session.listChats();
  const nextId =
    selectedChatId() === chatId ? (updatedChats[0]?.id ?? null) : selectedChatId();
  const nextMsgs = nextId
    ? await session.listMessagesForChat(nextId, identity.signingPublicJwk)
    : [];

  batch(() => {
    setChats(updatedChats);
    setSelectedChatId(nextId);
    setMessages(nextMsgs);
  });
  await refreshStorageEstimate();
}

async function saveIncomingAttachmentMessage(options: {
  messageId: string;
  fromFriendCode: string;
  fromName: string;
  fromHandle: string;
  fromAvatarColor: string;
  fromAvatarDataUrl?: string;
  fromBio?: string;
  fromStatusText?: string;
  fromEncryptionPublicJwk?: JsonWebKey;
  timestamp: number;
  content: string;
  signature?: string;
  signatureVerified?: boolean;
  e2eEncrypted?: boolean;
  attachment?: ChatAttachment;
}) {
  const session = activeDbSession;
  const identity = activeIdentity();
  if (!session || !identity || !session.isOpen()) return;

  const normalizedSender = normalizeFriendCode(options.fromFriendCode);
  const existingDirectChats = await session.listChats();
  let targetChat = existingDirectChats.find(
    (c) => !c.isGroup && normalizeFriendCode(c.peerFriendCode) === normalizedSender
  );

  const preview = options.attachment
    ? `📎 ${options.attachment.fileName}`
    : options.content;

  if (!targetChat) {
    const palette = ['#10b981', '#3b82f6', '#f59e0b', '#ec4899', '#8b5cf6', '#14b8a6'];
    const color =
      options.fromAvatarColor ||
      palette[Math.floor(Math.random() * palette.length)];
    targetChat = {
      id: `chat_${bytesToHex(randomBytes(6))}`,
      peerName: options.fromName || options.fromHandle || options.fromFriendCode,
      peerHandle: options.fromHandle || `@${options.fromFriendCode}`,
      peerFriendCode: options.fromFriendCode,
      peerEncryptionPublicJwk: options.fromEncryptionPublicJwk,
      peerAvatarDataUrl: options.fromAvatarDataUrl,
      peerBio: options.fromBio,
      peerStatusText: options.fromStatusText,
      avatarColor: color,
      lastMessagePreview: preview,
      createdAt: options.timestamp,
      updatedAt: options.timestamp,
    };
  } else {
    targetChat = {
      ...targetChat,
      peerName: options.fromName || targetChat.peerName,
      peerEncryptionPublicJwk:
        options.fromEncryptionPublicJwk ?? targetChat.peerEncryptionPublicJwk,
      peerAvatarDataUrl: options.fromAvatarDataUrl ?? targetChat.peerAvatarDataUrl,
      peerBio: options.fromBio !== undefined ? options.fromBio : targetChat.peerBio,
      peerStatusText:
        options.fromStatusText !== undefined
          ? options.fromStatusText
          : targetChat.peerStatusText,
      lastMessagePreview: preview,
      updatedAt: Math.max(targetChat.updatedAt, options.timestamp),
    };
  }

  const incomingMsg: ChatMessage = {
    id: options.messageId,
    chatId: targetChat.id,
    sender: 'peer',
    senderName: options.fromName || options.fromHandle || options.fromFriendCode,
    senderFriendCode: options.fromFriendCode,
    content: options.content,
    timestamp: options.timestamp,
    signature: options.signature,
    signatureVerified: options.signatureVerified,
    e2eEncrypted: options.e2eEncrypted,
    attachment: options.attachment,
  };

  await session.saveMessage(incomingMsg, targetChat);
  const updatedChats = await session.listChats();

  batch(() => {
    setChats(updatedChats);
    if (selectedChatId() === targetChat!.id) {
      setMessages((prev) =>
        prev.some((m) => m.id === incomingMsg.id) ? prev : [...prev, incomingMsg]
      );
    } else if (!targetChat!.muted && !isContactMuted(options.fromFriendCode)) {
      showToast(
        'info',
        options.attachment
          ? `${targetChat!.peerName} sent ${options.attachment.fileName}`
          : `New message from ${targetChat!.peerName}`
      );
    }
  });
  await refreshStorageEstimate();
}

async function deriveSelfSyncKey(identity: AccountIdentityProfile): Promise<CryptoKey> {
  return derivePeerSharedKey(
    identity.encryptionPrivateJwk,
    identity.encryptionPublicJwk
  );
}

const MAX_TOMBSTONES = 1000;

function getTombstoneStorageKey(accountId: string): string {
  return `msg_tombstones_${accountId}`;
}

function loadTombstones(accountId: string): Set<string> {
  if (typeof localStorage === 'undefined') return new Set();
  try {
    const raw = localStorage.getItem(getTombstoneStorageKey(accountId));
    if (!raw) return new Set();
    const parsed = JSON.parse(raw) as unknown;
    if (Array.isArray(parsed)) {
      return new Set(parsed.filter((id): id is string => typeof id === 'string'));
    }
  } catch {
    // ignore storage errors
  }
  return new Set();
}

function saveTombstones(accountId: string, set: Set<string>) {
  if (typeof localStorage === 'undefined') return;
  try {
    const arr = Array.from(set);
    const trimmed = arr.length > MAX_TOMBSTONES ? arr.slice(arr.length - MAX_TOMBSTONES) : arr;
    localStorage.setItem(getTombstoneStorageKey(accountId), JSON.stringify(trimmed));
  } catch {
    // ignore quota errors
  }
}

function recordTombstones(accountId: string, ids: string[]): Set<string> {
  const set = loadTombstones(accountId);
  let modified = false;
  for (const id of ids) {
    if (id && !set.has(id)) {
      set.add(id);
      modified = true;
    }
  }
  if (modified) saveTombstones(accountId, set);
  return set;
}

function slimChatForSync(c: ChatThread): ChatThread {
  return {
    ...c,
    peerAvatarDataUrl:
      c.peerAvatarDataUrl && c.peerAvatarDataUrl.length > 8_000
        ? undefined
        : c.peerAvatarDataUrl,
    groupMembers: c.groupMembers?.map((m) =>
      m.avatarDataUrl && m.avatarDataUrl.length > 4_000
        ? { ...m, avatarDataUrl: undefined }
        : m
    ),
  };
}

function slimMessageForSync(m: ChatMessage): ChatMessage {
  return m.attachment?.dataBase64 && m.attachment.dataBase64.length > 12_000
    ? { ...m, attachment: { ...m.attachment, dataBase64: undefined } }
    : m;
}

function slimContactForSync(c: ContactEntry): ContactEntry {
  return c.avatarDataUrl && c.avatarDataUrl.length > 8_000
    ? { ...c, avatarDataUrl: undefined }
    : c;
}

function mirrorProfileAndContactsToOwnDevices(identity: AccountIdentityProfile) {
  void deriveSelfSyncKey(identity).then(async (selfKey) => {
    const encryptedPayload = await encryptJsonWithVaultKey(
      {
        contacts: (identity.contacts ?? []).map(slimContactForSync),
        blockedCodes: identity.blockedCodes ?? [],
        profile: {
          displayName: identity.displayName,
          bio: identity.bio,
          statusText: identity.statusText,
        },
      },
      selfKey
    );
    liveMessenger.sendSelfSync('sync-snapshot', encryptedPayload);
  });
}

async function prepareMessageForLiveSync(
  identity: AccountIdentityProfile,
  m: ChatMessage
): Promise<ChatMessage> {
  if (!m.attachment?.dataBase64 || m.attachment.dataBase64.length <= 12_000) {
    return m;
  }
  try {
    const rawBytes = base64ToBytes(m.attachment.dataBase64);
    const enc = await encryptFileBytes(rawBytes);
    const dropId = `sync_${bytesToHex(randomBytes(8))}`;
    const ts = Date.now();
    const authSig = await signBlobUpload(dropId, ts, identity.signingPrivateJwk);
    const putRes = await fetch(getBlobEndpointUrl(dropId), {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/octet-stream',
        'X-Auth-Code': identity.friendCode,
        'X-Auth-Timestamp': String(ts),
        'X-Auth-Signature': authSig,
      },
      body: toArrayBuffer(enc.ciphertext),
    });
    if (putRes.ok) {
      return {
        ...m,
        attachment: {
          ...m.attachment,
          dataBase64: undefined,
          dropId,
          keyBase64: enc.keyBase64,
          ivBase64: enc.ivBase64,
          sha256: enc.sha256,
        },
      };
    }
  } catch {
    // Fall back to metadata-only sync if offline or blob exceeds limit
  }
  return slimMessageForSync(m);
}

function mirrorMessageToOwnDevices(
  identity: AccountIdentityProfile,
  chat: ChatThread,
  msg: ChatMessage
) {
  void (async () => {
    const [selfKey, preparedMsg] = await Promise.all([
      deriveSelfSyncKey(identity),
      prepareMessageForLiveSync(identity, msg),
    ]);
    const encryptedPayload = await encryptJsonWithVaultKey(
      {
        chats: [slimChatForSync(chat)],
        messages: [preparedMsg],
      },
      selfKey
    );
    liveMessenger.sendSelfSync('sync-message', encryptedPayload);
  })();
}

async function handleIncomingSelfSync(env: SelfSyncEnvelope) {
  const session = activeDbSession;
  const identity = activeIdentity();
  if (!session || !identity || !session.isOpen()) return;

  if (env.action === 'sync-request') {
    const [allChats, allMessages] = await Promise.all([
      session.listChats(),
      session.listAllMessages(),
    ]);
    const deletedMessageIds = Array.from(loadTombstones(identity.accountId));
    const slimChats = allChats.map(slimChatForSync);
    const slimContacts = (identity.contacts ?? []).map(slimContactForSync);
    const blocked = identity.blockedCodes ?? [];

    const selfKey = await deriveSelfSyncKey(identity);

    // Packet 1: Chats, contacts, blocked list, profile & tombstones (keeps well under 64 KB WS cap)
    if (
      slimChats.length > 0 ||
      slimContacts.length > 0 ||
      blocked.length > 0 ||
      deletedMessageIds.length > 0
    ) {
      const metaPayload = await encryptJsonWithVaultKey(
        {
          chats: slimChats,
          contacts: slimContacts,
          blockedCodes: blocked,
          deletedMessageIds,
          profile: {
            displayName: identity.displayName,
            bio: identity.bio,
            statusText: identity.statusText,
          },
        },
        selfKey
      );
      liveMessenger.sendSelfSync('sync-snapshot', metaPayload);
    }

    // Packets 2..N: Messages in small batches of 15 so large histories never exceed 64 KB.
    // For the 5 most recent media attachments, upload a temporary encrypted sync drop so images/voice notes render on the other device too.
    const mediaIndices = new Set<number>();
    for (let i = allMessages.length - 1; i >= 0 && mediaIndices.size < 5; i--) {
      if (allMessages[i].attachment?.dataBase64 && allMessages[i].attachment!.dataBase64!.length > 12_000) {
        mediaIndices.add(i);
      }
    }
    const BATCH_SIZE = 15;
    const preparedMessages = await Promise.all(
      allMessages.map((m, idx) =>
        mediaIndices.has(idx)
          ? prepareMessageForLiveSync(identity, m)
          : Promise.resolve(slimMessageForSync(m))
      )
    );
    for (let i = 0; i < preparedMessages.length; i += BATCH_SIZE) {
      const batchMsgs = preparedMessages.slice(i, i + BATCH_SIZE);
      const msgPayload = await encryptJsonWithVaultKey(
        { messages: batchMsgs },
        selfKey
      );
      liveMessenger.sendSelfSync('sync-snapshot', msgPayload);
    }

    // Trigger one-shot reverse sync so BOTH devices receive each other's offline changes
    if (env.wantReverseSync) {
      liveMessenger.sendSelfSync('sync-request', undefined, false);
    }
    return;
  }

  if (!env.encryptedPayload) return;

  try {
    const selfKey = await deriveSelfSyncKey(identity);
    const data = await decryptJsonWithVaultKey<{
      chats?: ChatThread[];
      messages?: ChatMessage[];
      deletedMessageIds?: string[];
      contacts?: ContactEntry[];
      blockedCodes?: string[];
      profile?: { displayName?: string; bio?: string; statusText?: string };
    }>(env.encryptedPayload, selfKey);

    // Handle live delete mirror or tombstone merge from snapshot
    const incomingDeletes = Array.isArray(data.deletedMessageIds)
      ? data.deletedMessageIds.filter((id): id is string => typeof id === 'string')
      : [];

    const tombstones =
      incomingDeletes.length > 0
        ? recordTombstones(identity.accountId, incomingDeletes)
        : loadTombstones(identity.accountId);

    let changed = false;

    if (incomingDeletes.length > 0) {
      const existingMsgsForDelete = await session.listAllMessages();
      for (const m of existingMsgsForDelete) {
        if (tombstones.has(m.id)) {
          await session.deleteMessage(m.id);
          changed = true;
        }
      }
      if (env.action === 'sync-delete') {
        if (changed) {
          setMessages((prev) => prev.filter((m) => !tombstones.has(m.id)));
        }
        return;
      }
    }

    // Merge contacts, blocked codes, and profile metadata
    let identityChanged = false;
    let nextIdentity = identity;

    if (Array.isArray(data.contacts) && data.contacts.length > 0) {
      const existingContacts = nextIdentity.contacts ?? [];
      const byCode = new Map(
        existingContacts.map((c) => [normalizeFriendCode(c.friendCode), c])
      );
      for (const inc of data.contacts) {
        const norm = normalizeFriendCode(inc.friendCode);
        if (!norm) continue;
        const prev = byCode.get(norm);
        if (!prev) {
          byCode.set(norm, inc);
          identityChanged = true;
        } else if (
          prev.displayName !== inc.displayName ||
          prev.muted !== inc.muted
        ) {
          byCode.set(norm, {
            ...prev,
            displayName: inc.displayName || prev.displayName,
            muted: inc.muted ?? prev.muted,
          });
          identityChanged = true;
        }
      }
      if (identityChanged) {
        nextIdentity = { ...nextIdentity, contacts: Array.from(byCode.values()) };
      }
    }

    if (Array.isArray(data.blockedCodes)) {
      const mergedBlocked = Array.from(
        new Set([
          ...(nextIdentity.blockedCodes ?? []).map(normalizeFriendCode),
          ...data.blockedCodes.map(normalizeFriendCode).filter(Boolean),
        ])
      );
      const prevBlocked = (nextIdentity.blockedCodes ?? []).map(normalizeFriendCode);
      if (mergedBlocked.length !== prevBlocked.length) {
        nextIdentity = { ...nextIdentity, blockedCodes: mergedBlocked };
        identityChanged = true;
      }
    }

    if (data.profile) {
      const nextName = data.profile.displayName || nextIdentity.displayName;
      const nextBio =
        data.profile.bio !== undefined ? data.profile.bio : nextIdentity.bio;
      const nextStatus =
        data.profile.statusText !== undefined
          ? data.profile.statusText
          : nextIdentity.statusText;
      if (
        nextName !== nextIdentity.displayName ||
        nextBio !== nextIdentity.bio ||
        nextStatus !== nextIdentity.statusText
      ) {
        nextIdentity = {
          ...nextIdentity,
          displayName: nextName,
          bio: nextBio,
          statusText: nextStatus,
        };
        identityChanged = true;
      }
    }

    if (identityChanged) {
      await session.saveIdentity(nextIdentity);
      setActiveIdentity(nextIdentity);
    }

    const incomingChats = Array.isArray(data.chats) ? data.chats : [];
    const incomingMessages = Array.isArray(data.messages) ? data.messages : [];
    if (incomingChats.length === 0 && incomingMessages.length === 0 && !changed) return;

    const existingChats = await session.listChats();
    const existingChatMap = new Map(existingChats.map((c) => [c.id, c]));
    const dmByPeerCode = new Map<string, ChatThread>();
    const groupByGroupId = new Map<string, ChatThread>();
    for (const c of existingChats) {
      if (c.isGroup && c.groupId) groupByGroupId.set(c.groupId, c);
      else if (!c.isGroup) dmByPeerCode.set(normalizeFriendCode(c.peerFriendCode), c);
    }

    // Maps incoming chatId -> local canonical chatId (prevents duplicate threads across devices)
    const chatIdRemap = new Map<string, string>();

    for (const c of incomingChats) {
      const local =
        existingChatMap.get(c.id) ??
        (c.isGroup && c.groupId
          ? groupByGroupId.get(c.groupId)
          : dmByPeerCode.get(normalizeFriendCode(c.peerFriendCode)));

      if (!local) {
        await session.saveChat(c);
        existingChatMap.set(c.id, c);
        if (c.isGroup && c.groupId) groupByGroupId.set(c.groupId, c);
        else if (!c.isGroup) dmByPeerCode.set(normalizeFriendCode(c.peerFriendCode), c);
        chatIdRemap.set(c.id, c.id);
        changed = true;
      } else {
        chatIdRemap.set(c.id, local.id);
        if (c.updatedAt > local.updatedAt || c.muted !== local.muted) {
          const updatedLocal: ChatThread = {
            ...local,
            lastMessagePreview:
              c.updatedAt > local.updatedAt
                ? c.lastMessagePreview
                : local.lastMessagePreview,
            updatedAt: Math.max(local.updatedAt, c.updatedAt),
            muted: c.muted ?? local.muted,
            peerEncryptionPublicJwk:
              local.peerEncryptionPublicJwk ?? c.peerEncryptionPublicJwk,
            groupMembers:
              local.isGroup && c.groupMembers
                ? mergeGroupMembers(local.groupMembers ?? [], c.groupMembers)
                : local.groupMembers,
          };
          await session.saveChat(updatedLocal);
          existingChatMap.set(local.id, updatedLocal);
          changed = true;
        }
      }
    }

    const existingMessages = await session.listAllMessages();
    const existingMsgIds = new Set(existingMessages.map((m) => m.id));

    for (const m of incomingMessages) {
      // Never resurrect a message that was tombstoned/deleted on either device
      if (tombstones.has(m.id) || existingMsgIds.has(m.id)) continue;
      const mappedChatId = chatIdRemap.get(m.chatId) ?? m.chatId;
      const parentChat = existingChatMap.get(mappedChatId);
      let hydratedMsg: ChatMessage =
        mappedChatId !== m.chatId ? { ...m, chatId: mappedChatId } : m;

      // If this synced message carries an encrypted media drop from our other device, fetch, decrypt & delete it
      const att = hydratedMsg.attachment;
      if (att && !att.dataBase64 && att.dropId && att.keyBase64 && att.ivBase64) {
        try {
          const dropUrl = getBlobEndpointUrl(att.dropId);
          const res = await fetch(dropUrl);
          if (res.ok) {
            const ciphertext = new Uint8Array(await res.arrayBuffer());
            const plainBytes = await decryptFileBytes(
              ciphertext,
              att.keyBase64,
              att.ivBase64,
              att.sha256
            );
            hydratedMsg = {
              ...hydratedMsg,
              attachment: {
                ...att,
                dataBase64: bytesToBase64(plainBytes),
                dropId: undefined,
                keyBase64: undefined,
                ivBase64: undefined,
              },
            };
            void fetch(dropUrl, { method: 'DELETE' }).catch(() => {});
          }
        } catch {
          // Keep metadata-only attachment if drop expired or failed
        }
      }

      await session.saveMessage(hydratedMsg, parentChat);
      existingMsgIds.add(hydratedMsg.id);
      changed = true;
    }

    if (changed) {
      const refreshedChats = await session.listChats();
      const activeChatId = selectedChatId() ?? refreshedChats[0]?.id ?? null;
      const refreshedMsgs = activeChatId
        ? await session.listMessagesForChat(activeChatId, identity.signingPublicJwk)
        : [];
      batch(() => {
        setChats(refreshedChats);
        setSelectedChatId(activeChatId);
        setMessages(refreshedMsgs);
      });
      await refreshStorageEstimate();
    }
  } catch {
    // Ignore sync payloads that fail self-key decryption
  }
}

const INLINE_FILE_MAX_BYTES = 15 * 1024 * 1024; // 15 MB inline / encrypted drop limit

async function handleIncomingFileOffer(offer: IncomingFileOffer) {
  const session = activeDbSession;
  if (!session || !session.isOpen()) return;
  if (isCodeBlocked(offer.fromCode) || isCodeBlocked(offer.fileMeta.fromFriendCode)) {
    return;
  }

  const meta = offer.fileMeta;
  const useStun = typeof window !== 'undefined' && window.location.protocol === 'https:';

  // Limitless constant-memory streaming mode for large P2P files (> 15 MB)
  if (meta.mode === 'stream' && meta.ivPrefixBase64 && meta.totalChunks) {
    const accountId = session.accountId;
    showToast('info', `Receiving streamed P2P file: ${meta.fileName}...`);
    try {
      await receiveLargeFileOverWebRtc({
        roomCode: offer.roomCode,
        accountId,
        meta: {
          messageId: meta.messageId,
          fileId: meta.fileId,
          fileName: meta.fileName,
          mimeType: meta.mimeType,
          sizeBytes: meta.sizeBytes,
          totalChunks: meta.totalChunks,
          keyBase64: meta.keyBase64,
          ivPrefixBase64: meta.ivPrefixBase64,
          fromName: meta.fromName,
          fromHandle: meta.fromHandle,
          fromAvatarColor: meta.fromAvatarColor,
          fromFriendCode: meta.fromFriendCode,
          timestamp: meta.timestamp,
        },
        usePublicStun: useStun,
        onComplete: (res) => {
          showToast('success', `Received file: ${meta.fileName}`);
          void saveIncomingAttachmentMessage({
            messageId: meta.messageId,
            fromFriendCode: meta.fromFriendCode,
            fromName: meta.fromName,
            fromHandle: meta.fromHandle,
            fromAvatarColor: meta.fromAvatarColor,
            timestamp: meta.timestamp,
            content: '',
            e2eEncrypted: true,
            attachment: {
              fileId: meta.fileId,
              fileName: meta.fileName,
              mimeType: meta.mimeType,
              sizeBytes: meta.sizeBytes,
              sha256: 'stream-aes-gcm',
              transport: 'p2p',
              opfsFileName: res.opfsFileName,
              savedToDisk: res.savedToDisk,
            },
          });
        },
        onError: (err) => {
          showToast('error', `Stream failed: ${err.message}`);
        },
      });
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : 'Stream setup failed.');
    }
    return;
  }

  try {
    await startSignaledReceiverSession({
      pairingCode: offer.roomCode,
      usePublicStun: useStun,
      onProgress: () => {
        // silent background receive inside chat
      },
      onArchiveReceived: async (archive) => {
        try {
          const plainBytes = await decryptFileBytes(
            archive.encryptedBytes,
            meta.keyBase64,
            meta.ivBase64 ?? '',
            meta.sha256
          );
          await saveIncomingAttachmentMessage({
            messageId: meta.messageId,
            fromFriendCode: meta.fromFriendCode,
            fromName: meta.fromName,
            fromHandle: meta.fromHandle,
            fromAvatarColor: meta.fromAvatarColor,
            timestamp: meta.timestamp,
            content: '',
            e2eEncrypted: true,
            attachment: {
              fileId: meta.fileId,
              fileName: meta.fileName,
              mimeType: meta.mimeType,
              sizeBytes: meta.sizeBytes,
              sha256: meta.sha256 ?? '',
              transport: 'p2p',
              dataBase64: bytesToBase64(plainBytes),
            },
          });
        } catch (err) {
          showToast(
            'error',
            err instanceof Error ? err.message : 'Failed to decrypt incoming P2P file.'
          );
        }
      },
      onError: () => {
        // Sender will seamlessly fall back to encrypted-drop if P2P cannot connect
      },
    });
  } catch {
    // ignore; sender handles fallback
  }
}

async function handleIncomingLiveMessage(packet: LiveChatPacket) {
  const session = activeDbSession;
  const identity = activeIdentity();
  if (!session || !identity || !session.isOpen()) return;

  // Drop all incoming traffic from blocked friend codes
  if (isCodeBlocked(packet.fromFriendCode)) {
    return;
  }

  // --- Handle Peer Profile Update (avatar, display name, bio, status) ---
  if (packet.type === 'profile-update') {
    const validSig = await verifyMessageSignature(
      `profile-update:${packet.fromFriendCode}`,
      packet.timestamp,
      packet.signature,
      packet.fromSigningPublicJwk
    );
    if (!validSig) return;

    const fromNorm = normalizeFriendCode(packet.fromFriendCode);
    const allChats = await session.listChats();
    let anyUpdated = false;

    for (const c of allChats) {
      if (!c.isGroup && normalizeFriendCode(c.peerFriendCode) === fromNorm) {
        await session.saveChat({
          ...c,
          peerName: packet.fromName || c.peerName,
          peerHandle: packet.fromHandle || c.peerHandle,
          peerAvatarDataUrl: packet.fromAvatarDataUrl ?? c.peerAvatarDataUrl,
          peerBio: packet.fromBio !== undefined ? packet.fromBio : c.peerBio,
          peerStatusText:
            packet.fromStatusText !== undefined
              ? packet.fromStatusText
              : c.peerStatusText,
        });
        anyUpdated = true;
      } else if (c.isGroup && c.groupMembers) {
        const hasMember = c.groupMembers.some(
          (m) => normalizeFriendCode(m.friendCode) === fromNorm
        );
        if (hasMember) {
          const updatedMembers = c.groupMembers.map((m) =>
            normalizeFriendCode(m.friendCode) === fromNorm
              ? {
                  ...m,
                  name: packet.fromName || m.name,
                  handle: packet.fromHandle || m.handle,
                  avatarDataUrl: packet.fromAvatarDataUrl ?? m.avatarDataUrl,
                }
              : m
          );
          await session.saveChat({ ...c, groupMembers: updatedMembers });
          anyUpdated = true;
        }
      }
    }

    if (anyUpdated) {
      setChats(await session.listChats());
    }

    const existingContacts = identity.contacts ?? [];
    if (existingContacts.some((c) => normalizeFriendCode(c.friendCode) === fromNorm)) {
      const updatedIdentity: AccountIdentityProfile = {
        ...identity,
        contacts: existingContacts.map((c) =>
          normalizeFriendCode(c.friendCode) === fromNorm
            ? {
                ...c,
                displayName: packet.fromName || c.displayName,
                handle: packet.fromHandle || c.handle,
                avatarDataUrl: packet.fromAvatarDataUrl ?? c.avatarDataUrl,
                bio: packet.fromBio !== undefined ? packet.fromBio : c.bio,
                statusText:
                  packet.fromStatusText !== undefined
                    ? packet.fromStatusText
                    : c.statusText,
              }
            : c
        ),
      };
      await session.saveIdentity(updatedIdentity);
      setActiveIdentity(updatedIdentity);
    }
    return;
  }

  // --- Handle Group Member Update / Key Rotation ---
  if (packet.type === 'group-update') {
    let updGroupId = packet.groupId;
    let updGroupName = packet.groupName;
    let updGroupKey = packet.groupKeyBase64;
    let updMembers = packet.groupMembers;
    let updAdmins = packet.groupAdmins;

    if (packet.encryptedPayload && packet.fromEncryptionPublicJwk) {
      try {
        const sharedKey = await derivePeerSharedKey(
          identity.encryptionPrivateJwk,
          packet.fromEncryptionPublicJwk
        );
        const decrypted = await decryptJsonWithVaultKey<{
          groupId: string;
          groupName?: string;
          groupKeyBase64?: string;
          groupMembers?: GroupMember[];
          groupAdmins?: string[];
        }>(packet.encryptedPayload, sharedKey);
        updGroupId = decrypted.groupId;
        updGroupName = decrypted.groupName;
        updGroupKey = decrypted.groupKeyBase64;
        updMembers = decrypted.groupMembers;
        updAdmins = decrypted.groupAdmins;
      } catch {
        return;
      }
    }

    if (!updGroupId) return;
    const validSig = await verifyMessageSignature(
      `group-update:${updGroupId}`,
      packet.timestamp,
      packet.signature,
      packet.fromSigningPublicJwk
    );
    if (!validSig) return;

    const allChatsForUpdate = await session.listChats();
    const existing = allChatsForUpdate.find(
      (c) => c.isGroup && (c.groupId === updGroupId || c.id === updGroupId)
    );
    if (!existing) {
      // Auto-create the group locally if this member missed the original group-invite
      if (!updGroupKey || !updGroupName) return;
      const palette = ['#6366f1', '#10b981', '#3b82f6', '#f59e0b', '#ec4899', '#14b8a6'];
      const color = palette[Math.floor(Math.random() * palette.length)];
      const createdGroup: ChatThread = {
        id: updGroupId,
        isGroup: true,
        groupId: updGroupId,
        groupKeyBase64: updGroupKey,
        groupMembers: updMembers ?? [],
        groupAdmins: updAdmins ?? [normalizeFriendCode(packet.fromFriendCode)],
        peerName: updGroupName,
        peerHandle: `${(updMembers?.length ?? 1)} members`,
        peerFriendCode: updGroupId,
        avatarColor: color,
        lastMessagePreview: `Group updated by ${packet.fromName || packet.fromFriendCode}`,
        createdAt: packet.timestamp,
        updatedAt: packet.timestamp,
      };
      await session.saveChat(createdGroup);
      setChats(await session.listChats());
      showToast('info', `Added to group "${updGroupName}"`);
      return;
    }

    // If the key rotated (member removed/left), replace member list authoritatively;
    // otherwise merge so concurrent joins via GRP1 codes never wipe each other out!
    const keyRotated = Boolean(updGroupKey && updGroupKey !== existing.groupKeyBase64);
    const nextMembers = updMembers
      ? keyRotated
        ? updMembers
        : mergeGroupMembers(existing.groupMembers ?? [], updMembers)
      : existing.groupMembers ?? [];

    const updatedGroup: ChatThread = {
      ...existing,
      peerName: updGroupName ?? existing.peerName,
      groupKeyBase64: updGroupKey ?? existing.groupKeyBase64,
      groupMembers: nextMembers,
      groupAdmins: updAdmins ?? existing.groupAdmins,
      peerHandle: `${nextMembers.length} members`,
      updatedAt: Math.max(existing.updatedAt, packet.timestamp),
    };
    await session.saveChat(updatedGroup);
    setChats(await session.listChats());
    return;
  }

  // Remote message deletion is disabled — users can only delete messages on their own device.
  if (packet.type === 'message-delete') {
    return;
  }

  // --- Handle Peer Friend Code Change ---
  if (packet.type === 'code-change' && packet.oldFriendCode && packet.newFriendCode) {
    const oldNorm = normalizeFriendCode(packet.oldFriendCode);
    const newCode = packet.newFriendCode.trim().toUpperCase();
    const newNorm = normalizeFriendCode(newCode);
    if (!oldNorm || !newNorm || oldNorm === newNorm) return;

    const validSig = await verifyMessageSignature(
      `code-change:${oldNorm}:${newNorm}`,
      packet.timestamp,
      packet.signature,
      packet.fromSigningPublicJwk
    );
    if (!validSig) return;

    // Only apply if we actually have a chat, contact, or group member matching oldNorm
    const allChats = await session.listChats();
    let anyChatUpdated = false;
    let peerMuted = isContactMuted(oldNorm);

    for (const c of allChats) {
      if (!c.isGroup && normalizeFriendCode(c.peerFriendCode) === oldNorm) {
        if (c.muted) peerMuted = true;
        await session.saveChat({
          ...c,
          peerFriendCode: newCode,
          peerName: packet.fromName || c.peerName,
          peerHandle: packet.fromHandle || c.peerHandle,
          peerEncryptionPublicJwk:
            packet.fromEncryptionPublicJwk ?? c.peerEncryptionPublicJwk,
        });
        anyChatUpdated = true;
      } else if (c.isGroup && c.groupMembers) {
        const hasMember = c.groupMembers.some(
          (m) => normalizeFriendCode(m.friendCode) === oldNorm
        );
        if (hasMember) {
          const updatedMembers = c.groupMembers.map((m) =>
            normalizeFriendCode(m.friendCode) === oldNorm
              ? {
                  ...m,
                  friendCode: newCode,
                  name: packet.fromName || m.name,
                  handle: packet.fromHandle || m.handle,
                }
              : m
          );
          const updatedAdmins = (c.groupAdmins ?? []).map((a) =>
            normalizeFriendCode(a) === oldNorm ? newNorm : a
          );
          await session.saveChat({
            ...c,
            groupMembers: updatedMembers,
            groupAdmins: updatedAdmins,
          });
          anyChatUpdated = true;
        }
      }
    }

    const existingContacts = identity.contacts ?? [];
    let contactUpdated = false;
    if (existingContacts.some((c) => normalizeFriendCode(c.friendCode) === oldNorm)) {
      const updatedIdentity: AccountIdentityProfile = {
        ...identity,
        contacts: existingContacts.map((c) =>
          normalizeFriendCode(c.friendCode) === oldNorm
            ? {
                ...c,
                friendCode: newCode,
                displayName: packet.fromName || c.displayName,
                handle: packet.fromHandle || c.handle,
              }
            : c
        ),
      };
      await session.saveIdentity(updatedIdentity);
      setActiveIdentity(updatedIdentity);
      contactUpdated = true;
    }

    if (anyChatUpdated) {
      setChats(await session.listChats());
    }

    if ((anyChatUpdated || contactUpdated) && !peerMuted) {
      showToast(
        'info',
        `${packet.fromName || packet.oldFriendCode} changed their friend code to #${newCode}`
      );
    }
    return;
  }

  // --- Handle Group Invite ---
  if (packet.type === 'group-invite') {
    let inviteGroupId = packet.groupId;
    let inviteGroupName = packet.groupName;
    let inviteGroupKey = packet.groupKeyBase64;
    let inviteMembers = packet.groupMembers;
    let inviteAdmins = packet.groupAdmins;

    if (packet.encryptedPayload && packet.fromEncryptionPublicJwk) {
      try {
        const sharedKey = await derivePeerSharedKey(
          identity.encryptionPrivateJwk,
          packet.fromEncryptionPublicJwk
        );
        const decrypted = await decryptJsonWithVaultKey<{
          groupId: string;
          groupName: string;
          groupKeyBase64: string;
          groupMembers: GroupMember[];
          groupAdmins?: string[];
        }>(packet.encryptedPayload, sharedKey);
        inviteGroupId = decrypted.groupId;
        inviteGroupName = decrypted.groupName;
        inviteGroupKey = decrypted.groupKeyBase64;
        inviteMembers = decrypted.groupMembers;
        inviteAdmins = decrypted.groupAdmins;
      } catch {
        return;
      }
    }

    if (!inviteGroupId || !inviteGroupKey || !inviteGroupName) return;

    const allChatsForInvite = await session.listChats();
    const existing = allChatsForInvite.find(
      (c) => c.groupId === inviteGroupId || c.id === inviteGroupId
    );
    if (!existing) {
      const palette = ['#6366f1', '#10b981', '#3b82f6', '#f59e0b', '#ec4899', '#14b8a6'];
      const color = palette[Math.floor(Math.random() * palette.length)];
      const groupThread: ChatThread = {
        id: inviteGroupId,
        isGroup: true,
        groupId: inviteGroupId,
        groupKeyBase64: inviteGroupKey,
        groupMembers: inviteMembers ?? [],
        groupAdmins: inviteAdmins ?? [normalizeFriendCode(packet.fromFriendCode)],
        peerName: inviteGroupName,
        peerHandle: `${(inviteMembers?.length ?? 1)} members`,
        peerFriendCode: inviteGroupId,
        avatarColor: color,
        lastMessagePreview: `Added by ${packet.fromName || packet.fromFriendCode}`,
        createdAt: packet.timestamp,
        updatedAt: packet.timestamp,
      };
      await session.saveChat(groupThread);
      const updatedChats = await session.listChats();
      setChats(updatedChats);
      showToast('info', `Added to group "${inviteGroupName}"`);
    } else {
      // Heal existing group if re-invited with updated key or member list
      const merged = mergeGroupMembers(
        existing.groupMembers ?? [],
        inviteMembers ?? []
      );
      await session.saveChat({
        ...existing,
        peerName: inviteGroupName,
        groupKeyBase64: inviteGroupKey,
        groupMembers: merged,
        groupAdmins: inviteAdmins ?? existing.groupAdmins,
        peerHandle: `${merged.length} members`,
      });
      setChats(await session.listChats());
    }
    return;
  }

  // --- Handle Group Message ---
  if (packet.type === 'group-message' && packet.groupId) {
    // Always read directly from IndexedDB so queued group-messages see a just-saved group-invite
    const allChatsForMsg = await session.listChats();
    const groupThread = allChatsForMsg.find(
      (c) => c.isGroup && (c.groupId === packet.groupId || c.id === packet.groupId)
    );
    if (!groupThread || !groupThread.groupKeyBase64) return;

    let decodedContent = packet.content ?? '';
    let decodedAttachment = packet.attachment;
    let e2eEncrypted = false;

    if (packet.encryptedPayload) {
      try {
        const groupCryptoKey = await importVaultKey(
          base64ToBytes(groupThread.groupKeyBase64)
        );
        const decrypted = await decryptJsonWithVaultKey<
          string | { content?: string; attachment?: ChatAttachment }
        >(packet.encryptedPayload, groupCryptoKey);
        if (typeof decrypted === 'string') {
          decodedContent = decrypted;
        } else {
          decodedContent = decrypted.content ?? '';
          decodedAttachment = decrypted.attachment ?? decodedAttachment;
        }
        e2eEncrypted = true;
      } catch {
        decodedContent = '[Unable to decrypt group message]';
      }
    }

    // Fetch blind encrypted group attachment (do not delete immediately so other group members can fetch until TTL expires)
    if (
      decodedAttachment &&
      decodedAttachment.transport === 'encrypted-drop' &&
      decodedAttachment.dropId &&
      decodedAttachment.keyBase64 &&
      decodedAttachment.ivBase64 &&
      !decodedAttachment.dataBase64
    ) {
      try {
        const dropUrl = getBlobEndpointUrl(decodedAttachment.dropId);
        const res = await fetch(dropUrl);
        if (res.ok) {
          const ciphertext = new Uint8Array(await res.arrayBuffer());
          const plainBytes = await decryptFileBytes(
            ciphertext,
            decodedAttachment.keyBase64,
            decodedAttachment.ivBase64,
            decodedAttachment.sha256
          );
          decodedAttachment = {
            ...decodedAttachment,
            dataBase64: bytesToBase64(plainBytes),
            dropId: undefined,
            keyBase64: undefined,
            ivBase64: undefined,
          };
        }
      } catch {
        showToast('error', `Could not download group file ${decodedAttachment.fileName}`);
      }
    }

    const isVerified = await verifyMessageSignature(
      decodedContent,
      packet.timestamp,
      packet.signature,
      packet.fromSigningPublicJwk
    );

    // Self-heal group member list on every incoming group message so replies always reach everyone
    const senderMember: GroupMember = {
      friendCode: packet.fromFriendCode,
      name: packet.fromName || packet.fromHandle || packet.fromFriendCode,
      handle: packet.fromHandle,
      avatarColor: packet.fromAvatarColor,
    };
    const healedMembers = mergeGroupMembers(groupThread.groupMembers ?? [], [
      senderMember,
      ...(packet.groupMembers ?? []),
    ]);

    const preview = decodedAttachment
      ? `${packet.fromName}: 📎 ${decodedAttachment.fileName}`
      : `${packet.fromName}: ${decodedContent}`;

    const updatedGroup: ChatThread = {
      ...groupThread,
      groupMembers: healedMembers,
      peerHandle: `${healedMembers.length} members`,
      lastMessagePreview: preview,
      updatedAt: Math.max(groupThread.updatedAt, packet.timestamp),
    };

    const incomingMsg: ChatMessage = {
      id: packet.messageId,
      chatId: groupThread.id,
      sender: 'peer',
      senderName: packet.fromName || packet.fromHandle || packet.fromFriendCode,
      senderFriendCode: packet.fromFriendCode,
      content: decodedContent,
      timestamp: packet.timestamp,
      signature: packet.signature,
      signatureVerified: isVerified,
      e2eEncrypted,
      attachment: decodedAttachment,
    };

    await session.saveMessage(incomingMsg, updatedGroup);
    const updatedChats = await session.listChats();

    batch(() => {
      setChats(updatedChats);
      if (selectedChatId() === groupThread.id) {
        setMessages((prev) =>
          prev.some((m) => m.id === incomingMsg.id) ? prev : [...prev, incomingMsg]
        );
      } else if (!groupThread.muted) {
        showToast('info', `${groupThread.peerName}: ${packet.fromName}`);
      }
    });
    await refreshStorageEstimate();
    return;
  }

  let decodedContent = packet.content ?? '';
  let decodedAttachment = packet.attachment;
  let e2eEncrypted = false;

  if (packet.encryptedPayload && packet.fromEncryptionPublicJwk) {
    try {
      const sharedKey = await derivePeerSharedKey(
        identity.encryptionPrivateJwk,
        packet.fromEncryptionPublicJwk
      );
      const decrypted = await decryptJsonWithVaultKey<
        string | { content?: string; attachment?: ChatAttachment }
      >(packet.encryptedPayload, sharedKey);

      if (typeof decrypted === 'string') {
        decodedContent = decrypted;
      } else {
        decodedContent = decrypted.content ?? '';
        decodedAttachment = decrypted.attachment ?? decodedAttachment;
      }
      e2eEncrypted = true;
    } catch {
      decodedContent = '[Unable to decrypt message]';
    }
  }

  // If this is a blind encrypted-drop attachment, fetch, verify SHA-256, decrypt, and DELETE from relay
  if (
    decodedAttachment &&
    decodedAttachment.transport === 'encrypted-drop' &&
    decodedAttachment.dropId &&
    decodedAttachment.keyBase64 &&
    decodedAttachment.ivBase64 &&
    !decodedAttachment.dataBase64
  ) {
    try {
      const dropUrl = getBlobEndpointUrl(decodedAttachment.dropId);
      const res = await fetch(dropUrl);
      if (res.ok) {
        const ciphertext = new Uint8Array(await res.arrayBuffer());
        const plainBytes = await decryptFileBytes(
          ciphertext,
          decodedAttachment.keyBase64,
          decodedAttachment.ivBase64,
          decodedAttachment.sha256
        );
        decodedAttachment = {
          ...decodedAttachment,
          dataBase64: bytesToBase64(plainBytes),
          dropId: undefined,
          keyBase64: undefined,
          ivBase64: undefined,
        };
        // Immediately delete blind ciphertext blob from server after successful download
        void fetch(dropUrl, { method: 'DELETE' }).catch(() => {});
      }
    } catch {
      showToast('error', `Could not download encrypted file ${decodedAttachment.fileName}`);
    }
  }

  const isVerified = await verifyMessageSignature(
    decodedContent,
    packet.timestamp,
    packet.signature,
    packet.fromSigningPublicJwk
  );

  await saveIncomingAttachmentMessage({
    messageId: packet.messageId,
    fromFriendCode: packet.fromFriendCode,
    fromName: packet.fromName,
    fromHandle: packet.fromHandle,
    fromAvatarColor: packet.fromAvatarColor,
    fromAvatarDataUrl: packet.fromAvatarDataUrl,
    fromBio: packet.fromBio,
    fromStatusText: packet.fromStatusText,
    fromEncryptionPublicJwk: packet.fromEncryptionPublicJwk,
    timestamp: packet.timestamp,
    content: decodedContent,
    signature: packet.signature,
    signatureVerified: isVerified,
    e2eEncrypted,
    attachment: decodedAttachment,
  });
}

/**
 * Hybrid encrypted file sender:
 *  1. Encrypts the file client-side with a fresh random AES-256-GCM key.
 *  2. If recipient is online, attempts direct P2P WebRTC DataChannel streaming first (zero server storage).
 *  3. If offline (or P2P fails), uploads blind ciphertext to `/blob/:dropId` (auto-deleted on download / 7d TTL)
 *     and sends the decryption key inside the E2E-encrypted chat message.
 */
export async function sendFileAttachmentAction(file: File) {
  const session = activeDbSession;
  const identity = activeIdentity();
  const chat = selectedChat();
  if (!session || !identity || !chat) return;

  if (file.size === 0) {
    showToast('error', 'Cannot send an empty file.');
    return;
  }

  const isLargeFile = file.size > INLINE_FILE_MAX_BYTES;
  const isGroup = Boolean(chat.isGroup && chat.groupId && chat.groupKeyBase64);
  if (!isGroup && isCodeBlocked(chat.peerFriendCode)) {
    showToast('error', `Unblock ${chat.peerName} before sending files.`);
    return;
  }
  const lookup = isGroup ? null : await liveMessenger.lookupPeerKeys(chat.peerFriendCode);
  const peerEncKey = isGroup
    ? undefined
    : lookup?.encryptionPublicJwk ?? chat.peerEncryptionPublicJwk ?? undefined;

  if (!isGroup && !peerEncKey) {
    showToast(
      'error',
      `Account #${chat.peerFriendCode} does not exist (or hasn't connected yet). File not sent.`
    );
    return;
  }

  if (isLargeFile && (isGroup || !lookup?.online)) {
    showToast(
      'error',
      'Files over 15 MB require a 1-to-1 recipient to be online for direct P2P streaming.'
    );
    return;
  }

  const now = Date.now();
  const messageId = `msg_${bytesToHex(randomBytes(6))}`;
  const inferMimeFromName = (name: string): string => {
    const ext = name.split('.').pop()?.toLowerCase() ?? '';
    if (ext === 'jpg' || ext === 'jpeg') return 'image/jpeg';
    if (ext === 'png') return 'image/png';
    if (ext === 'webp') return 'image/webp';
    if (ext === 'gif') return 'image/gif';
    if (ext === 'heic' || ext === 'heif') return 'image/heic';
    if (ext === 'mp4') return 'video/mp4';
    if (ext === 'mov') return 'video/quicktime';
    if (ext === 'mkv') return 'video/x-matroska';
    if (ext === 'm4a') return 'audio/mp4';
    if (ext === 'mp3') return 'audio/mpeg';
    if (ext === 'wav') return 'audio/wav';
    if (ext === 'webm') return 'video/webm';
    if (ext === 'pdf') return 'application/pdf';
    return 'application/octet-stream';
  };
  const mimeType = file.type || inferMimeFromName(file.name);

  // Limitless constant-memory streaming path for large online 1-to-1 files (> 15 MB)
  if (isLargeFile && lookup?.online) {
    const fileId = `file_${bytesToHex(randomBytes(8))}`;
    const roomCode = `S${bytesToHex(randomBytes(5)).toUpperCase()}`;
    const totalChunks = Math.ceil(file.size / STREAM_CHUNK_BYTES);
    const mat = await generateStreamEncryptionMaterial();
    const useStun = typeof window !== 'undefined' && window.location.protocol === 'https:';

    const offerSent = liveMessenger.sendFileOffer(chat.peerFriendCode, roomCode, {
      mode: 'stream',
      messageId,
      fileId,
      fileName: file.name,
      mimeType,
      sizeBytes: file.size,
      totalChunks,
      keyBase64: mat.keyBase64,
      ivPrefixBase64: mat.ivPrefixBase64,
      fromName: identity.displayName,
      fromHandle: identity.handle,
      fromAvatarColor: identity.avatarColor,
      fromFriendCode: identity.friendCode,
      timestamp: now,
    });

    if (!offerSent) {
      throw new Error('Could not send P2P stream offer.');
    }

    showToast('info', `Streaming ${file.name} directly P2P...`);
    await streamLargeFileOverWebRtc({
      roomCode,
      file,
      key: mat.key,
      ivPrefix: mat.ivPrefix,
      usePublicStun: useStun,
    });

    // Also store a local copy in sender's isolated OPFS so sender can play/view/download it too
    const storedOpfs = await saveFileToAccountOpfs(
      identity.accountId,
      `media_${fileId}`,
      file
    );

    const localMsg: ChatMessage = {
      id: messageId,
      chatId: chat.id,
      sender: 'self',
      content: '',
      timestamp: now,
      e2eEncrypted: true,
      attachment: {
        fileId,
        fileName: file.name,
        mimeType,
        sizeBytes: file.size,
        sha256: 'stream-aes-gcm',
        transport: 'p2p',
        opfsFileName: storedOpfs ?? undefined,
        savedToDisk: storedOpfs ? false : true,
      },
    };
    const updatedChat: ChatThread = {
      ...chat,
      peerEncryptionPublicJwk: peerEncKey ?? chat.peerEncryptionPublicJwk,
      lastMessagePreview: `📎 ${file.name}`,
      updatedAt: now,
    };
    await session.saveMessage(localMsg, updatedChat);
    const updatedChats = await session.listChats();
    batch(() => {
      setMessages((prev) => [...prev, localMsg]);
      setChats(updatedChats);
    });
    showToast('success', `Streamed ${file.name} directly via P2P`);
    await refreshStorageEstimate();
    return;
  }

  const plainBytes = new Uint8Array(await file.arrayBuffer());
  const encrypted = await encryptFileBytes(plainBytes);

  let transport: 'p2p' | 'encrypted-drop' = 'encrypted-drop';
  let deliveredViaP2p = false;

  // Step 1: Try direct P2P WebRTC DataChannel if 1-to-1 recipient is online
  if (!isGroup && lookup?.online) {
    const roomCode = `F${bytesToHex(randomBytes(5)).toUpperCase()}`;
    const offerSent = liveMessenger.sendFileOffer(chat.peerFriendCode, roomCode, {
      messageId,
      fileId: encrypted.fileId,
      fileName: file.name,
      mimeType,
      sizeBytes: file.size,
      sha256: encrypted.sha256,
      keyBase64: encrypted.keyBase64,
      ivBase64: encrypted.ivBase64,
      fromName: identity.displayName,
      fromHandle: identity.handle,
      fromAvatarColor: identity.avatarColor,
      fromFriendCode: identity.friendCode,
      timestamp: now,
    });

    if (offerSent) {
      showToast('info', `Sending ${file.name} directly P2P...`);
      try {
        const useStun =
          typeof window !== 'undefined' && window.location.protocol === 'https:';
        await new Promise<void>((resolve, reject) => {
          let settled = false;
          const timer = setTimeout(
            () => {
              if (!settled) {
                settled = true;
                reject(new Error('P2P timeout'));
              }
            },
            isLargeFile ? 120_000 : 8_000
          );

          void startSignaledSenderSession({
            pairingCode: roomCode,
            encryptedBytes: encrypted.ciphertext,
            fileName: file.name,
            usePublicStun: useStun,
            onProgress: (snap) => {
              if (snap.phase === 'completed' && !settled) {
                settled = true;
                clearTimeout(timer);
                resolve();
              } else if (snap.phase === 'error' && !settled) {
                settled = true;
                clearTimeout(timer);
                reject(new Error(snap.error || 'P2P transfer failed'));
              }
            },
          }).catch((err) => {
            if (!settled) {
              settled = true;
              clearTimeout(timer);
              reject(err);
            }
          });
        });

        deliveredViaP2p = true;
        transport = 'p2p';
      } catch {
        // Fall through cleanly to blind encrypted drop
        deliveredViaP2p = false;
      }
    }
  }

  // Step 2: Fallback to blind encrypted temporary drop if offline or P2P failed (≤ 15 MB only)
  let remoteAttachment: ChatAttachment | undefined;
  if (!deliveredViaP2p) {
    if (isLargeFile) {
      showToast(
        'error',
        'Direct P2P transfer failed. Files over 15 MB cannot be queued offline.'
      );
      return;
    }
    const dropId = `drop_${bytesToHex(randomBytes(10))}`;
    const authTimestamp = Date.now();
    const authSignature = await signBlobUpload(
      dropId,
      authTimestamp,
      identity.signingPrivateJwk
    );
    const putRes = await fetch(getBlobEndpointUrl(dropId), {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/octet-stream',
        'X-Auth-Code': identity.friendCode,
        'X-Auth-Timestamp': String(authTimestamp),
        'X-Auth-Signature': authSignature,
      },
      body: toArrayBuffer(encrypted.ciphertext),
    });

    if (!putRes.ok) {
      const errText = await putRes.text().catch(() => '');
      throw new Error(
        errText || `Encrypted upload failed (HTTP ${putRes.status}).`
      );
    }

    transport = 'encrypted-drop';
    remoteAttachment = {
      fileId: encrypted.fileId,
      fileName: file.name,
      mimeType,
      sizeBytes: file.size,
      sha256: encrypted.sha256,
      transport: 'encrypted-drop',
      dropId,
      keyBase64: encrypted.keyBase64,
      ivBase64: encrypted.ivBase64,
    };
  }

  const localMsg: ChatMessage = {
    id: messageId,
    chatId: chat.id,
    sender: 'self',
    content: '',
    timestamp: now,
    e2eEncrypted: true,
    attachment: {
      fileId: encrypted.fileId,
      fileName: file.name,
      mimeType,
      sizeBytes: file.size,
      sha256: encrypted.sha256,
      transport,
      dataBase64: isLargeFile ? undefined : bytesToBase64(plainBytes),
      savedToDisk: isLargeFile ? true : undefined,
    },
  };

  const updatedChat: ChatThread = {
    ...chat,
    peerEncryptionPublicJwk: peerEncKey ?? chat.peerEncryptionPublicJwk,
    lastMessagePreview: `📎 ${file.name}`,
    updatedAt: now,
  };

  await session.saveMessage(localMsg, updatedChat);
  const updatedChats = await session.listChats();

  batch(() => {
    setMessages((prev) => [...prev, localMsg]);
    setChats(updatedChats);
  });
  mirrorMessageToOwnDevices(identity, updatedChat, localMsg);

  if (!deliveredViaP2p && remoteAttachment) {
    const signature = await signMessageContent('', now, identity.signingPrivateJwk);
    let encryptedPayload: Awaited<ReturnType<typeof encryptJsonWithVaultKey>> | undefined;

    if (isGroup && chat.groupKeyBase64 && chat.groupId && chat.groupMembers) {
      const groupCryptoKey = await importVaultKey(base64ToBytes(chat.groupKeyBase64));
      encryptedPayload = await encryptJsonWithVaultKey(
        { content: '', attachment: remoteAttachment },
        groupCryptoKey
      );
      const ownNorm = normalizeFriendCode(identity.friendCode);
      for (const member of chat.groupMembers) {
        if (normalizeFriendCode(member.friendCode) === ownNorm) continue;
        liveMessenger.send({
          type: 'group-message',
          messageId,
          groupId: chat.groupId,
          toFriendCode: member.friendCode,
          fromFriendCode: identity.friendCode,
          fromName: identity.displayName,
          fromHandle: identity.handle,
          fromAvatarColor: identity.avatarColor,
          fromSigningPublicJwk: identity.signingPublicJwk,
          fromEncryptionPublicJwk: identity.encryptionPublicJwk,
          encryptedPayload,
          timestamp: now,
          signature,
        });
      }
      showToast('success', `Encrypted & sent ${file.name} to group`);
    } else {
      if (peerEncKey) {
        const sharedKey = await derivePeerSharedKey(
          identity.encryptionPrivateJwk,
          peerEncKey
        );
        encryptedPayload = await encryptJsonWithVaultKey(
          { content: '', attachment: remoteAttachment },
          sharedKey
        );
      }

      liveMessenger.send({
        type: 'chat-message',
        messageId,
        toFriendCode: chat.peerFriendCode,
        fromFriendCode: identity.friendCode,
        fromName: identity.displayName,
        fromHandle: identity.handle,
        fromAvatarColor: identity.avatarColor,
        fromSigningPublicJwk: identity.signingPublicJwk,
        fromEncryptionPublicJwk: identity.encryptionPublicJwk,
        content: encryptedPayload ? undefined : '',
        encryptedPayload,
        attachment: encryptedPayload ? undefined : remoteAttachment,
        timestamp: now,
        signature,
      });
      showToast('success', `Encrypted & queued ${file.name} for delivery`);
    }
  } else {
    showToast('success', `Sent ${file.name} directly via P2P`);
  }

  await refreshStorageEstimate();
}

export async function sendChatMessageAction(
  content: string,
  sender: 'self' | 'peer' = 'self'
) {
  const session = activeDbSession;
  const identity = activeIdentity();
  const chat = selectedChat();
  if (!session || !identity || !chat) return;

  const trimmed = content.trim();
  if (!trimmed) return;

  if (sender === 'self' && !chat.isGroup && isCodeBlocked(chat.peerFriendCode)) {
    showToast('error', `Unblock ${chat.peerName} before sending messages.`);
    return;
  }

  const now = Date.now();
  let signature: string | undefined;
  let encryptedPayload: Awaited<ReturnType<typeof encryptJsonWithVaultKey>> | undefined;
  let e2eEncrypted = false;

  let peerEncKey = chat.peerEncryptionPublicJwk;

  if (sender === 'self') {
    signature = await signMessageContent(trimmed, now, identity.signingPrivateJwk);

    // Group chat: encrypt once with shared Group AES-GCM Key
    if (chat.isGroup && chat.groupKeyBase64) {
      const groupCryptoKey = await importVaultKey(base64ToBytes(chat.groupKeyBase64));
      encryptedPayload = await encryptJsonWithVaultKey(trimmed, groupCryptoKey);
      e2eEncrypted = true;
    } else {
      // Fetch recipient's public ECDH key from the relay before message #1 so it's E2E encrypted immediately
      if (!peerEncKey) {
        const lookedUp = await liveMessenger.lookupPeerKeys(chat.peerFriendCode);
        if (lookedUp?.encryptionPublicJwk) {
          peerEncKey = lookedUp.encryptionPublicJwk;
        }
      }

      if (!peerEncKey) {
        showToast(
          'error',
          `Account #${chat.peerFriendCode} does not exist (or hasn't connected yet). Message not sent.`
        );
        return;
      }

      const sharedKey = await derivePeerSharedKey(
        identity.encryptionPrivateJwk,
        peerEncKey
      );
      encryptedPayload = await encryptJsonWithVaultKey(trimmed, sharedKey);
      e2eEncrypted = true;
    }
  }

  const msg: ChatMessage = {
    id: `msg_${bytesToHex(randomBytes(6))}`,
    chatId: chat.id,
    sender,
    senderName: sender === 'self' ? identity.displayName : undefined,
    senderFriendCode: sender === 'self' ? identity.friendCode : undefined,
    content: trimmed,
    timestamp: now,
    signature,
    signatureVerified: sender === 'self' ? true : undefined,
    e2eEncrypted,
  };

  const updatedChat: ChatThread = {
    ...chat,
    peerEncryptionPublicJwk: peerEncKey ?? chat.peerEncryptionPublicJwk,
    lastMessagePreview: trimmed,
    updatedAt: now,
  };

  await session.saveMessage(msg, updatedChat);
  const updatedChats = await session.listChats();

  batch(() => {
    setMessages((prev) => [...prev, msg]);
    setChats(updatedChats);
  });

  if (sender === 'self' && signature) {
    if (chat.isGroup && chat.groupId && chat.groupMembers) {
      // Read latest groupMembers from IndexedDB so fan-out never uses a stale list
      const freshChats = await session.listChats();
      const freshGroup =
        freshChats.find((c) => c.id === chat.id || c.groupId === chat.groupId) ?? chat;
      const membersToNotify = freshGroup.groupMembers ?? chat.groupMembers;
      const ownNorm = normalizeFriendCode(identity.friendCode);
      for (const member of membersToNotify) {
        if (normalizeFriendCode(member.friendCode) === ownNorm) continue;
        liveMessenger.send({
          type: 'group-message',
          messageId: msg.id,
          groupId: chat.groupId,
          groupMembers: membersToNotify,
          toFriendCode: member.friendCode,
          fromFriendCode: identity.friendCode,
          fromName: identity.displayName,
          fromHandle: identity.handle,
          fromAvatarColor: identity.avatarColor,
          fromAvatarDataUrl: identity.avatarDataUrl,
          fromBio: identity.bio,
          fromStatusText: identity.statusText,
          fromSigningPublicJwk: identity.signingPublicJwk,
          fromEncryptionPublicJwk: identity.encryptionPublicJwk,
          content: encryptedPayload ? undefined : trimmed,
          encryptedPayload,
          timestamp: now,
          signature,
        });
      }
    } else {
      liveMessenger.send({
        type: 'chat-message',
        messageId: msg.id,
        toFriendCode: chat.peerFriendCode,
        fromFriendCode: identity.friendCode,
        fromName: identity.displayName,
        fromHandle: identity.handle,
        fromAvatarColor: identity.avatarColor,
        fromAvatarDataUrl: identity.avatarDataUrl,
        fromBio: identity.bio,
        fromStatusText: identity.statusText,
        fromSigningPublicJwk: identity.signingPublicJwk,
        fromEncryptionPublicJwk: identity.encryptionPublicJwk,
        content: encryptedPayload ? undefined : trimmed,
        encryptedPayload,
        timestamp: now,
        signature,
      });
    }

    // Mirror outgoing message live to any other open device running this same account
    void deriveSelfSyncKey(identity).then(async (selfKey) => {
      const syncPayload = await encryptJsonWithVaultKey(
        { chats: [updatedChat], messages: [msg] },
        selfKey
      );
      liveMessenger.sendSelfSync('sync-message', syncPayload);
    });
  }

  await refreshStorageEstimate();
}

export async function seedSampleChatsAction() {
  const session = activeDbSession;
  const identity = activeIdentity();
  if (!session || !identity) return;

  const result = await seedSampleChatsForSession(session, identity);
  const updatedChats = await session.listChats();
  const targetChatId = selectedChatId() ?? updatedChats[0]?.id ?? null;
  const loadedMsgs = targetChatId
    ? await session.listMessagesForChat(targetChatId, identity.signingPublicJwk)
    : [];

  batch(() => {
    setChats(updatedChats);
    setSelectedChatId(targetChatId);
    setMessages(loadedMsgs);
  });
  await refreshStorageEstimate();
  showToast(
    'success',
    `Seeded ${result.chatsCreated} chats (${result.messagesCreated} messages) into ${session.dbName}.`
  );
}

export async function exportActiveAccountBackupAction(
  passphrase: string
): Promise<PreparedBackupArchive> {
  if (!activeDbSession) {
    throw new Error('Unlock and mount an account before creating a backup.');
  }
  const archive = await exportSessionToEncryptedArchive(activeDbSession, passphrase);
  pushAuditEvent(
    'BACKUP_EXPORT',
    `Exported ${activeDbSession.dbName} (${archive.rawByteLength}B JSON -> ${archive.compressedByteLength}B gzip -> ${archive.encryptedBytes.byteLength}B AES-GCM .enc).`
  );
  return archive;
}

export async function restoreAccountBackupAction(
  encryptedBytes: Uint8Array,
  passphrase: string,
  newPin?: string,
  autoMount = true
): Promise<RestoreAccountResult> {
  const result = await restoreAccountFromEncryptedBytes(encryptedBytes, passphrase, {
    newPin,
    beforeOverwriteAccount: (incomingAccountId) => {
      if (activeDbSession?.accountId === incomingAccountId) {
        closeAndClearActiveAccount('Closing active DB prior to backup update');
      }
    },
  });

  await refreshRegistryList();
  await refreshStorageEstimate();

  pushAuditEvent(
    'BACKUP_RESTORE',
    `${result.mode === 'created' ? 'Created' : 'Updated'} isolated DB ${getProfileDbName(result.entry.accountId)} (${result.chatCount} chats, ${result.messageCount} messages).`
  );

  if (autoMount) {
    if (newPin && newPin.trim().length > 0) {
      // Mount directly using the newly configured PIN so user doesn't have to re-type it right away
      closeAndClearActiveAccount('Mounting restored account');
      const freshEntry = await getRegisteredAccount(result.entry.accountId);
      if (freshEntry && freshEntry.wrappedVaultKey) {
        const vault = await unwrapVaultKeyWithPin(
          freshEntry.wrappedVaultKey,
          newPin.trim()
        );
        const session = await ProfileDbSession.open(freshEntry.accountId, vault);
        await mountUnlockedSession(freshEntry, session);
      }
    } else {
      await selectOrPromptAccount(result.entry.accountId);
    }
  }

  return result;
}

export async function updateActiveProfileAction(updates: {
  displayName?: string;
  bio?: string;
  statusText?: string;
  avatarDataUrl?: string | null;
}) {
  const session = activeDbSession;
  const identity = activeIdentity();
  const entry = activeRegistryEntry();
  if (!session || !identity || !entry) {
    throw new Error('No active unlocked account.');
  }

  const nextName =
    updates.displayName !== undefined && updates.displayName.trim()
      ? updates.displayName.trim().slice(0, 40)
      : identity.displayName;
  const nextBio =
    updates.bio !== undefined ? updates.bio.trim().slice(0, 140) : identity.bio;
  const nextStatus =
    updates.statusText !== undefined
      ? updates.statusText.trim().slice(0, 60)
      : identity.statusText;
  const nextAvatar =
    updates.avatarDataUrl === null
      ? undefined
      : updates.avatarDataUrl !== undefined
        ? updates.avatarDataUrl
        : identity.avatarDataUrl;

  const updatedIdentity: AccountIdentityProfile = {
    ...identity,
    displayName: nextName,
    bio: nextBio,
    statusText: nextStatus,
    avatarDataUrl: nextAvatar,
  };

  const updatedEntry: AccountRegistryEntry = {
    ...entry,
    displayName: nextName,
    bio: nextBio,
    statusText: nextStatus,
    avatarDataUrl: nextAvatar,
  };

  await session.saveIdentity(updatedIdentity);
  await upsertRegisteredAccount(updatedEntry);
  const allAccounts = await listRegisteredAccounts();

  batch(() => {
    setActiveIdentity(updatedIdentity);
    setActiveRegistryEntry(updatedEntry);
    setAccounts(allAccounts);
  });

  // Broadcast signed profile-update to all direct contacts & group members
  const now = Date.now();
  const sig = await signMessageContent(
    `profile-update:${updatedIdentity.friendCode}`,
    now,
    updatedIdentity.signingPrivateJwk
  );

  const ownNorm = normalizeFriendCode(updatedIdentity.friendCode);
  const peerCodes = new Set<string>();
  const allChats = await session.listChats();
  for (const c of allChats) {
    if (c.isGroup && c.groupMembers) {
      for (const m of c.groupMembers) {
        const norm = normalizeFriendCode(m.friendCode);
        if (norm && norm !== ownNorm) peerCodes.add(m.friendCode);
      }
    } else if (!c.isGroup && c.peerFriendCode) {
      const norm = normalizeFriendCode(c.peerFriendCode);
      if (norm && norm !== ownNorm) peerCodes.add(c.peerFriendCode);
    }
  }

  for (const code of peerCodes) {
    liveMessenger.send({
      type: 'profile-update',
      messageId: `prof_${bytesToHex(randomBytes(6))}`,
      toFriendCode: code,
      fromFriendCode: updatedIdentity.friendCode,
      fromName: updatedIdentity.displayName,
      fromHandle: updatedIdentity.handle,
      fromAvatarColor: updatedIdentity.avatarColor,
      fromAvatarDataUrl: updatedIdentity.avatarDataUrl,
      fromBio: updatedIdentity.bio,
      fromStatusText: updatedIdentity.statusText,
      fromSigningPublicJwk: updatedIdentity.signingPublicJwk,
      fromEncryptionPublicJwk: updatedIdentity.encryptionPublicJwk,
      timestamp: now,
      signature: sig,
    });
  }

  await refreshStorageEstimate();
  mirrorProfileAndContactsToOwnDevices(updatedIdentity);
  showToast('success', 'Profile updated');
}

export async function changeFriendCodeAction(
  newRawCode: string,
  shareWithContacts = true
) {
  const session = activeDbSession;
  const identity = activeIdentity();
  const entry = activeRegistryEntry();
  if (!session || !identity || !entry) {
    throw new Error('No active unlocked account.');
  }

  const cleanCode = newRawCode.trim().toUpperCase().replace(/[^A-Z0-9-]/g, '');
  const newNorm = normalizeFriendCode(cleanCode);
  const oldCode = identity.friendCode;
  const oldNorm = normalizeFriendCode(oldCode);

  if (newNorm.length < 4 || newNorm.length > 20) {
    throw new Error('Friend code must be 4–20 letters or numbers.');
  }
  if (newNorm === oldNorm) {
    throw new Error('Enter a different friend code.');
  }

  // Ensure no other local account on this device uses the same code
  const localConflict = accounts().some(
    (a) =>
      a.accountId !== identity.accountId &&
      normalizeFriendCode(a.friendCode) === newNorm
  );
  if (localConflict) {
    throw new Error('Another account on this device already uses that friend code.');
  }

  // Check if the code is retired or already claimed by another keypair on the relay
  const existingOnRelay = await liveMessenger.lookupPeerKeys(cleanCode);
  if (existingOnRelay?.retired) {
    throw new Error('That friend code was permanently retired and cannot be reused.');
  }
  if (
    existingOnRelay?.signingPublicJwk &&
    (existingOnRelay.signingPublicJwk.x !== identity.signingPublicJwk.x ||
      existingOnRelay.signingPublicJwk.y !== identity.signingPublicJwk.y)
  ) {
    throw new Error('That friend code is already taken by another user.');
  }

  const updatedIdentity: AccountIdentityProfile = {
    ...identity,
    friendCode: cleanCode,
  };
  await session.saveIdentity(updatedIdentity);

  const updatedEntry: AccountRegistryEntry = {
    ...entry,
    friendCode: cleanCode,
  };
  await upsertRegisteredAccount(updatedEntry);

  // Update our own friend code inside local group member/admin lists
  const allChats = await session.listChats();
  for (const c of allChats) {
    if (c.isGroup && c.groupMembers) {
      const hasSelf = c.groupMembers.some(
        (m) => normalizeFriendCode(m.friendCode) === oldNorm
      );
      if (hasSelf) {
        await session.saveChat({
          ...c,
          groupMembers: c.groupMembers.map((m) =>
            normalizeFriendCode(m.friendCode) === oldNorm
              ? { ...m, friendCode: cleanCode }
              : m
          ),
          groupAdmins: (c.groupAdmins ?? []).map((a) =>
            normalizeFriendCode(a) === oldNorm ? newNorm : a
          ),
        });
      }
    }
  }

  const refreshedChats = await session.listChats();
  batch(() => {
    setActiveIdentity(updatedIdentity);
    setActiveRegistryEntry(updatedEntry);
    setChats(refreshedChats);
  });
  await refreshRegistryList();

  // Reconnect and pin the new friend code on the relay immediately
  setIceAuthIdentity({
    friendCode: updatedIdentity.friendCode,
    signingPrivateJwk: updatedIdentity.signingPrivateJwk,
  });
  liveMessenger.start(updatedIdentity);

  let notifiedCount = 0;
  if (shareWithContacts) {
    const peerCodes = new Map<string, string>();
    for (const c of updatedIdentity.contacts ?? []) {
      const norm = normalizeFriendCode(c.friendCode);
      if (norm && norm !== oldNorm && norm !== newNorm && !isCodeBlocked(norm)) {
        peerCodes.set(norm, c.friendCode);
      }
    }
    for (const c of refreshedChats) {
      if (!c.isGroup) {
        const norm = normalizeFriendCode(c.peerFriendCode);
        if (norm && norm !== oldNorm && norm !== newNorm && !isCodeBlocked(norm)) {
          peerCodes.set(norm, c.peerFriendCode);
        }
      } else if (c.groupMembers) {
        for (const m of c.groupMembers) {
          const norm = normalizeFriendCode(m.friendCode);
          if (norm && norm !== oldNorm && norm !== newNorm && !isCodeBlocked(norm)) {
            peerCodes.set(norm, m.friendCode);
          }
        }
      }
    }

    if (peerCodes.size > 0) {
      const now = Date.now();
      const sig = await signMessageContent(
        `code-change:${oldNorm}:${newNorm}`,
        now,
        updatedIdentity.signingPrivateJwk
      );
      for (const peerCode of peerCodes.values()) {
        liveMessenger.send({
          type: 'code-change',
          messageId: `code_${bytesToHex(randomBytes(6))}`,
          toFriendCode: peerCode,
          fromFriendCode: cleanCode,
          oldFriendCode: oldCode,
          newFriendCode: cleanCode,
          fromName: updatedIdentity.displayName,
          fromHandle: updatedIdentity.handle,
          fromAvatarColor: updatedIdentity.avatarColor,
          fromSigningPublicJwk: updatedIdentity.signingPublicJwk,
          fromEncryptionPublicJwk: updatedIdentity.encryptionPublicJwk,
          timestamp: now,
          signature: sig,
        });
      }
      notifiedCount = peerCodes.size;
    }
  }

  pushAuditEvent('FRIEND_CODE_CHANGED', `Changed friend code from #${oldCode} to #${cleanCode}.`);
  showToast(
    'success',
    notifiedCount > 0
      ? `Friend code updated to #${cleanCode} — shared with ${notifiedCount} contact(s).`
      : `Friend code updated to #${cleanCode}.`
  );
}

export async function updateActiveAccountPinAction(newPin: string | null) {
  const session = activeDbSession;
  const entry = activeRegistryEntry();
  if (!session || !entry) {
    throw new Error('No active unlocked account.');
  }

  const trimmed = newPin?.trim() ?? '';
  if (trimmed.length === 0) {
    // Remove PIN encryption at rest
    await session.rekeyVaultEncryption(null);
    const updatedEntry: AccountRegistryEntry = {
      ...entry,
      hasPin: false,
      wrappedVaultKey: undefined,
    };
    await upsertRegisteredAccount(updatedEntry);
    setActiveRegistryEntry(updatedEntry);
    setIsVaultEncryptedAtRest(false);
    await refreshRegistryList();
    pushAuditEvent(
      'PIN_REMOVED',
      `Removed Profile PIN encryption on ${session.dbName}.`
    );
    showToast('info', 'Profile PIN removed.');
    return;
  }

  // If already encrypted at rest, we can simply re-wrap the existing 32-byte vault key!
  const existingRawKey = session.getRawVaultKeyCopy();
  if (existingRawKey) {
    const wrappedVaultKey = await wrapVaultKeyWithPin(existingRawKey, trimmed);
    existingRawKey.fill(0);
    const updatedEntry: AccountRegistryEntry = {
      ...entry,
      hasPin: true,
      wrappedVaultKey,
    };
    await upsertRegisteredAccount(updatedEntry);
    setActiveRegistryEntry(updatedEntry);
    await refreshRegistryList();
    pushAuditEvent('PIN_ROTATED', `Re-wrapped Vault Key with new PIN for ${session.dbName}.`);
    showToast('success', 'Profile PIN updated.');
    return;
  }

  // Transition unencrypted isolated DB -> AES-256-GCM PIN-encrypted isolated DB
  const freshVault = await createVaultKey();
  const wrappedVaultKey = await wrapVaultKeyWithPin(freshVault.rawBytes, trimmed);
  await session.rekeyVaultEncryption(freshVault);

  const updatedEntry: AccountRegistryEntry = {
    ...entry,
    hasPin: true,
    wrappedVaultKey,
  };
  await upsertRegisteredAccount(updatedEntry);
  setActiveRegistryEntry(updatedEntry);
  setIsVaultEncryptedAtRest(true);
  await refreshRegistryList();
  pushAuditEvent(
    'PIN_ENABLED',
    `Encrypted all records in ${session.dbName} with PBKDF2 + AES-256-GCM.`
  );
  showToast('success', 'Profile PIN enabled — database encrypted at rest.');
}

export async function bindPasskeyToActiveAccountAction() {
  const entry = activeRegistryEntry();
  if (!entry) throw new Error('No active unlocked account.');

  const binding = await registerLocalPasskey(
    entry.accountId,
    entry.displayName,
    entry.handle
  );

  const updated: AccountRegistryEntry = {
    ...entry,
    hasPasskey: true,
    passkeyBinding: binding,
  };
  await upsertRegisteredAccount(updated);
  setActiveRegistryEntry(updated);
  await refreshRegistryList();
  pushAuditEvent(
    'PASSKEY_BOUND',
    `Bound WebAuthn Passkey to ${entry.handle} (${entry.accountId}).`
  );
  showToast('success', 'WebAuthn Passkey bound to this account!');
}

export async function verifyActiveAccountPasskeyTestAction() {
  const entry = activeRegistryEntry();
  if (!entry?.passkeyBinding) {
    throw new Error('No Passkey is registered on this account.');
  }
  await authenticateLocalPasskey(entry.passkeyBinding);
  pushAuditEvent(
    'PASSKEY_TEST_OK',
    `Verified live WebAuthn Passkey signature for ${entry.handle}.`
  );
  showToast('success', 'WebAuthn Passkey signature verified via Web Crypto API!');
}

export async function removePasskeyFromActiveAccountAction() {
  const entry = activeRegistryEntry();
  if (!entry) return;

  const updated: AccountRegistryEntry = {
    ...entry,
    hasPasskey: false,
    passkeyBinding: undefined,
  };
  await upsertRegisteredAccount(updated);
  setActiveRegistryEntry(updated);
  await refreshRegistryList();
  pushAuditEvent('PASSKEY_REMOVED', `Removed WebAuthn Passkey binding for ${entry.handle}.`);
  showToast('info', 'WebAuthn Passkey binding removed.');
}

export async function deleteAccountPermanentlyAction(accountId: string) {
  if (activeDbSession?.accountId === accountId) {
    // Permanently retire this friend code on the relay and purge queued offline messages
    await liveMessenger.retireActiveAccount();
    closeAndClearActiveAccount('Deleting account database');
  }
  if (pendingUnlockAccount()?.accountId === accountId) {
    setPendingUnlockAccount(null);
  }

  await deleteIsolatedProfileDatabase(accountId);
  await deleteAccountOpfsDirectory(accountId);
  await removeRegisteredAccount(accountId);
  const remaining = await refreshRegistryList();
  await refreshStorageEstimate();

  pushAuditEvent(
    'DELETED_IDB',
    `Deleted isolated IndexedDB ${getProfileDbName(accountId)} and removed registry entry.`
  );
  showToast('info', `Deleted ${getProfileDbName(accountId)}`);

  if (!activeIdentity() && remaining.length > 0) {
    await selectOrPromptAccount(remaining[0].accountId);
  }
}

export {
  accounts,
  activeDbName,
  activeIdentity,
  activeRegistryEntry,
  activeTab,
  auditLog,
  busy,
  chats,
  initialized,
  isVaultEncryptedAtRest,
  messages,
  pendingUnlockAccount,
  relayStatus,
  selectedChatId,
  setActiveTab,
  setPendingUnlockAccount,
  setShowOnboardingModal,
  showOnboardingModal,
  storageState,
  toastBanner,
  voiceCallState,
  webAuthnInfo,
};
