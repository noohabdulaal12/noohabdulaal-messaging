import {
  decryptJsonWithVaultKey,
  encryptJsonWithVaultKey,
  type EncryptedEnvelope,
} from '../crypto/cipher';
import { verifyMessageSignature } from '../crypto/keys';
import type {
  AccountIdentityProfile,
  ChatMessage,
  ChatThread,
} from './types';

const PROFILE_DB_VERSION = 1;
const STORE_IDENTITY = 'identity';
const STORE_CHATS = 'chats';
const STORE_MESSAGES = 'messages';

interface StoredIdentityRow {
  id: 'primary';
  encrypted: boolean;
  data?: AccountIdentityProfile;
  envelope?: EncryptedEnvelope;
}

interface StoredChatRow {
  id: string;
  updatedAt: number;
  encrypted: boolean;
  data?: ChatThread;
  envelope?: EncryptedEnvelope;
}

interface StoredMessageRow {
  id: string;
  chatId: string;
  timestamp: number;
  encrypted: boolean;
  data?: ChatMessage;
  envelope?: EncryptedEnvelope;
}

export function getProfileDbName(accountId: string): string {
  return `app_profile_${accountId}`;
}

function openIsolatedProfileIdb(accountId: string): Promise<IDBDatabase> {
  const dbName = getProfileDbName(accountId);
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(dbName, PROFILE_DB_VERSION);

    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_IDENTITY)) {
        db.createObjectStore(STORE_IDENTITY, { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains(STORE_CHATS)) {
        db.createObjectStore(STORE_CHATS, { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains(STORE_MESSAGES)) {
        const msgStore = db.createObjectStore(STORE_MESSAGES, { keyPath: 'id' });
        msgStore.createIndex('by_chat', 'chatId', { unique: false });
      }
    };

    req.onsuccess = () => resolve(req.result);
    req.onerror = () =>
      reject(req.error ?? new Error(`Failed to open isolated profile database ${dbName}`));
  });
}

export async function deleteIsolatedProfileDatabase(accountId: string): Promise<void> {
  const dbName = getProfileDbName(accountId);
  return new Promise((resolve, reject) => {
    const req = indexedDB.deleteDatabase(dbName);
    req.onsuccess = () => resolve();
    req.onerror = () =>
      reject(req.error ?? new Error(`Failed to delete isolated database ${dbName}`));
    req.onblocked = () => resolve();
  });
}

/**
 * Represents an exclusively mounted connection to a single account's isolated IndexedDB
 * (`app_profile_<accountId>`). Calling `close()` closes the IDBDatabase handle and scrubs
 * any in-memory PIN-derived vault key material.
 */
export class ProfileDbSession {
  public readonly accountId: string;
  public readonly dbName: string;
  private db: IDBDatabase | null;
  private vaultKey: CryptoKey | null;
  private rawVaultKey: Uint8Array | null;

  private constructor(
    accountId: string,
    db: IDBDatabase,
    vaultKey: CryptoKey | null,
    rawVaultKey: Uint8Array | null
  ) {
    this.accountId = accountId;
    this.dbName = getProfileDbName(accountId);
    this.db = db;
    this.vaultKey = vaultKey;
    this.rawVaultKey = rawVaultKey;

    this.db.onversionchange = () => {
      this.close();
    };
  }

  public static async open(
    accountId: string,
    vault?: { cryptoKey: CryptoKey; rawBytes: Uint8Array } | null
  ): Promise<ProfileDbSession> {
    const db = await openIsolatedProfileIdb(accountId);
    return new ProfileDbSession(
      accountId,
      db,
      vault?.cryptoKey ?? null,
      vault?.rawBytes ? new Uint8Array(vault.rawBytes) : null
    );
  }

  public isOpen(): boolean {
    return this.db !== null;
  }

  public isEncryptedAtRest(): boolean {
    return this.vaultKey !== null;
  }

  public getRawVaultKeyCopy(): Uint8Array | null {
    if (!this.rawVaultKey) return null;
    return new Uint8Array(this.rawVaultKey);
  }

  /**
   * Explicitly closes the active IndexedDB connection and zeroes out raw key bytes in memory.
   */
  public close(): void {
    if (this.db) {
      try {
        this.db.close();
      } catch {
        // Ignore already-closed errors
      }
      this.db = null;
    }
    this.vaultKey = null;
    if (this.rawVaultKey) {
      this.rawVaultKey.fill(0);
      this.rawVaultKey = null;
    }
  }

  private ensureDb(): IDBDatabase {
    if (!this.db) {
      throw new Error(`Isolated profile database ${this.dbName} is closed.`);
    }
    return this.db;
  }

  private async encodeIdentityRow(
    identity: AccountIdentityProfile,
    keyOverride?: CryptoKey | null
  ): Promise<StoredIdentityRow> {
    const activeKey = keyOverride !== undefined ? keyOverride : this.vaultKey;
    if (activeKey) {
      return {
        id: 'primary',
        encrypted: true,
        envelope: await encryptJsonWithVaultKey(identity, activeKey),
      };
    }
    return {
      id: 'primary',
      encrypted: false,
      data: identity,
    };
  }

  private async decodeIdentityRow(row: StoredIdentityRow): Promise<AccountIdentityProfile> {
    if (row.encrypted) {
      if (!this.vaultKey || !row.envelope) {
        throw new Error('Account database is encrypted with a Profile PIN.');
      }
      return decryptJsonWithVaultKey<AccountIdentityProfile>(row.envelope, this.vaultKey);
    }
    if (!row.data) {
      throw new Error('Corrupted identity record in profile database.');
    }
    return row.data;
  }

  private async encodeChatRow(
    chat: ChatThread,
    keyOverride?: CryptoKey | null
  ): Promise<StoredChatRow> {
    const activeKey = keyOverride !== undefined ? keyOverride : this.vaultKey;
    if (activeKey) {
      return {
        id: chat.id,
        updatedAt: chat.updatedAt,
        encrypted: true,
        envelope: await encryptJsonWithVaultKey(chat, activeKey),
      };
    }
    return {
      id: chat.id,
      updatedAt: chat.updatedAt,
      encrypted: false,
      data: chat,
    };
  }

  private async decodeChatRow(row: StoredChatRow): Promise<ChatThread> {
    if (row.encrypted) {
      if (!this.vaultKey || !row.envelope) {
        throw new Error('Chat thread is encrypted with a Profile PIN.');
      }
      return decryptJsonWithVaultKey<ChatThread>(row.envelope, this.vaultKey);
    }
    if (!row.data) {
      throw new Error('Corrupted chat record in profile database.');
    }
    return row.data;
  }

  private async encodeMessageRow(
    msg: ChatMessage,
    keyOverride?: CryptoKey | null
  ): Promise<StoredMessageRow> {
    const activeKey = keyOverride !== undefined ? keyOverride : this.vaultKey;
    if (activeKey) {
      return {
        id: msg.id,
        chatId: msg.chatId,
        timestamp: msg.timestamp,
        encrypted: true,
        envelope: await encryptJsonWithVaultKey(msg, activeKey),
      };
    }
    return {
      id: msg.id,
      chatId: msg.chatId,
      timestamp: msg.timestamp,
      encrypted: false,
      data: msg,
    };
  }

  private async decodeMessageRow(row: StoredMessageRow): Promise<ChatMessage> {
    if (row.encrypted) {
      if (!this.vaultKey || !row.envelope) {
        throw new Error('Message is encrypted with a Profile PIN.');
      }
      return decryptJsonWithVaultKey<ChatMessage>(row.envelope, this.vaultKey);
    }
    if (!row.data) {
      throw new Error('Corrupted message record in profile database.');
    }
    return row.data;
  }

  public async saveIdentity(identity: AccountIdentityProfile): Promise<void> {
    const db = this.ensureDb();
    const row = await this.encodeIdentityRow(identity);
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_IDENTITY, 'readwrite');
      tx.objectStore(STORE_IDENTITY).put(row);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  public async getIdentity(): Promise<AccountIdentityProfile | null> {
    const db = this.ensureDb();
    const row = await new Promise<StoredIdentityRow | undefined>((resolve, reject) => {
      const tx = db.transaction(STORE_IDENTITY, 'readonly');
      const req = tx.objectStore(STORE_IDENTITY).get('primary');
      req.onsuccess = () => resolve(req.result as StoredIdentityRow | undefined);
      req.onerror = () => reject(req.error);
    });

    if (!row) return null;
    return this.decodeIdentityRow(row);
  }

  public async listChats(): Promise<ChatThread[]> {
    const db = this.ensureDb();
    const rows = await new Promise<StoredChatRow[]>((resolve, reject) => {
      const tx = db.transaction(STORE_CHATS, 'readonly');
      const req = tx.objectStore(STORE_CHATS).getAll();
      req.onsuccess = () => resolve((req.result as StoredChatRow[]) ?? []);
      req.onerror = () => reject(req.error);
    });

    const decoded = await Promise.all(rows.map((r) => this.decodeChatRow(r)));
    decoded.sort((a, b) => b.updatedAt - a.updatedAt);
    return decoded;
  }

  public async saveChat(chat: ChatThread): Promise<void> {
    const db = this.ensureDb();
    const row = await this.encodeChatRow(chat);
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_CHATS, 'readwrite');
      tx.objectStore(STORE_CHATS).put(row);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  public async deleteChat(chatId: string): Promise<void> {
    const db = this.ensureDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction([STORE_CHATS, STORE_MESSAGES], 'readwrite');
      tx.objectStore(STORE_CHATS).delete(chatId);

      const msgStore = tx.objectStore(STORE_MESSAGES);
      const index = msgStore.index('by_chat');
      const cursorReq = index.openKeyCursor(IDBKeyRange.only(chatId));
      cursorReq.onsuccess = () => {
        const cursor = cursorReq.result;
        if (cursor) {
          msgStore.delete(cursor.primaryKey);
          cursor.continue();
        }
      };

      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  public async deleteMessage(
    messageId: string,
    updatedChat?: ChatThread
  ): Promise<void> {
    const db = this.ensureDb();
    const chatRow = updatedChat ? await this.encodeChatRow(updatedChat) : null;
    await new Promise<void>((resolve, reject) => {
      const stores = chatRow ? [STORE_MESSAGES, STORE_CHATS] : [STORE_MESSAGES];
      const tx = db.transaction(stores, 'readwrite');
      tx.objectStore(STORE_MESSAGES).delete(messageId);
      if (chatRow) {
        tx.objectStore(STORE_CHATS).put(chatRow);
      }
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  public async listMessagesForChat(
    chatId: string,
    signingPublicJwk?: JsonWebKey
  ): Promise<ChatMessage[]> {
    const db = this.ensureDb();
    const rows = await new Promise<StoredMessageRow[]>((resolve, reject) => {
      const tx = db.transaction(STORE_MESSAGES, 'readonly');
      const index = tx.objectStore(STORE_MESSAGES).index('by_chat');
      const req = index.getAll(IDBKeyRange.only(chatId));
      req.onsuccess = () => resolve((req.result as StoredMessageRow[]) ?? []);
      req.onerror = () => reject(req.error);
    });

    const messages = await Promise.all(rows.map((r) => this.decodeMessageRow(r)));
    messages.sort((a, b) => a.timestamp - b.timestamp);

    if (signingPublicJwk) {
      await Promise.all(
        messages.map(async (m) => {
          if (m.sender === 'self' && m.signature) {
            m.signatureVerified = await verifyMessageSignature(
              m.content,
              m.timestamp,
              m.signature,
              signingPublicJwk
            );
          }
        })
      );
    }

    return messages;
  }

  public async listAllMessages(): Promise<ChatMessage[]> {
    const db = this.ensureDb();
    const rows = await new Promise<StoredMessageRow[]>((resolve, reject) => {
      const tx = db.transaction(STORE_MESSAGES, 'readonly');
      const req = tx.objectStore(STORE_MESSAGES).getAll();
      req.onsuccess = () => resolve((req.result as StoredMessageRow[]) ?? []);
      req.onerror = () => reject(req.error);
    });

    const messages = await Promise.all(rows.map((r) => this.decodeMessageRow(r)));
    messages.sort((a, b) => a.timestamp - b.timestamp);
    return messages;
  }

  public async saveMessage(
    message: ChatMessage,
    updatedChat?: ChatThread
  ): Promise<void> {
    const db = this.ensureDb();
    const msgRow = await this.encodeMessageRow(message);
    const chatRow = updatedChat ? await this.encodeChatRow(updatedChat) : null;

    await new Promise<void>((resolve, reject) => {
      const stores = chatRow ? [STORE_MESSAGES, STORE_CHATS] : [STORE_MESSAGES];
      const tx = db.transaction(stores, 'readwrite');
      tx.objectStore(STORE_MESSAGES).put(msgRow);
      if (chatRow) {
        tx.objectStore(STORE_CHATS).put(chatRow);
      }
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  /**
   * Bulk replaces all data in this isolated account database (used during Backup Restore / P2P Transfer).
   */
  public async replaceAllAccountData(payload: {
    identity: AccountIdentityProfile;
    chats: ChatThread[];
    messages: ChatMessage[];
  }): Promise<void> {
    const db = this.ensureDb();
    const identityRow = await this.encodeIdentityRow(payload.identity);
    const chatRows = await Promise.all(payload.chats.map((c) => this.encodeChatRow(c)));
    const msgRows = await Promise.all(payload.messages.map((m) => this.encodeMessageRow(m)));

    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(
        [STORE_IDENTITY, STORE_CHATS, STORE_MESSAGES],
        'readwrite'
      );
      const idStore = tx.objectStore(STORE_IDENTITY);
      const chatStore = tx.objectStore(STORE_CHATS);
      const msgStore = tx.objectStore(STORE_MESSAGES);

      idStore.clear();
      chatStore.clear();
      msgStore.clear();

      idStore.put(identityRow);
      for (const row of chatRows) {
        chatStore.put(row);
      }
      for (const row of msgRows) {
        msgStore.put(row);
      }

      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  /**
   * Migrates encryption-at-rest state in-place when enabling or removing a Profile PIN.
   */
  public async rekeyVaultEncryption(
    newVault: { cryptoKey: CryptoKey; rawBytes: Uint8Array } | null
  ): Promise<void> {
    const identity = await this.getIdentity();
    if (!identity) {
      throw new Error('Cannot rekey profile: missing identity record.');
    }
    const chats = await this.listChats();
    const messages = await this.listAllMessages();

    const targetKey = newVault?.cryptoKey ?? null;
    const identityRow = await this.encodeIdentityRow(identity, targetKey);
    const chatRows = await Promise.all(
      chats.map((c) => this.encodeChatRow(c, targetKey))
    );
    const msgRows = await Promise.all(
      messages.map((m) => this.encodeMessageRow(m, targetKey))
    );

    const db = this.ensureDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(
        [STORE_IDENTITY, STORE_CHATS, STORE_MESSAGES],
        'readwrite'
      );
      tx.objectStore(STORE_IDENTITY).put(identityRow);
      const chatStore = tx.objectStore(STORE_CHATS);
      for (const row of chatRows) {
        chatStore.put(row);
      }
      const msgStore = tx.objectStore(STORE_MESSAGES);
      for (const row of msgRows) {
        msgStore.put(row);
      }
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });

    if (this.rawVaultKey) {
      this.rawVaultKey.fill(0);
    }
    this.vaultKey = targetKey;
    this.rawVaultKey = newVault?.rawBytes ? new Uint8Array(newVault.rawBytes) : null;
  }
}
