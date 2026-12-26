import type { AccountRegistryEntry } from './types';

export const REGISTRY_DB_NAME = 'messaging_account_registry';
const REGISTRY_DB_VERSION = 1;
const ACCOUNTS_STORE = 'accounts';
const META_STORE = 'meta';

function openRegistryDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(REGISTRY_DB_NAME, REGISTRY_DB_VERSION);

    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(ACCOUNTS_STORE)) {
        db.createObjectStore(ACCOUNTS_STORE, { keyPath: 'accountId' });
      }
      if (!db.objectStoreNames.contains(META_STORE)) {
        db.createObjectStore(META_STORE, { keyPath: 'key' });
      }
    };

    request.onsuccess = () => resolve(request.result);
    request.onerror = () =>
      reject(request.error ?? new Error('Failed to open local account registry DB'));
  });
}

export async function listRegisteredAccounts(): Promise<AccountRegistryEntry[]> {
  const db = await openRegistryDatabase();
  try {
    return await new Promise<AccountRegistryEntry[]>((resolve, reject) => {
      const tx = db.transaction(ACCOUNTS_STORE, 'readonly');
      const store = tx.objectStore(ACCOUNTS_STORE);
      const req = store.getAll();
      req.onsuccess = () => {
        const list = (req.result as AccountRegistryEntry[]) ?? [];
        list.sort((a, b) => b.lastActiveAt - a.lastActiveAt);
        resolve(list);
      };
      req.onerror = () => reject(req.error);
    });
  } finally {
    db.close();
  }
}

export async function getRegisteredAccount(
  accountId: string
): Promise<AccountRegistryEntry | null> {
  const db = await openRegistryDatabase();
  try {
    return await new Promise<AccountRegistryEntry | null>((resolve, reject) => {
      const tx = db.transaction(ACCOUNTS_STORE, 'readonly');
      const store = tx.objectStore(ACCOUNTS_STORE);
      const req = store.get(accountId);
      req.onsuccess = () => resolve((req.result as AccountRegistryEntry | undefined) ?? null);
      req.onerror = () => reject(req.error);
    });
  } finally {
    db.close();
  }
}

export async function upsertRegisteredAccount(
  entry: AccountRegistryEntry
): Promise<void> {
  const db = await openRegistryDatabase();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(ACCOUNTS_STORE, 'readwrite');
      tx.objectStore(ACCOUNTS_STORE).put(entry);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}

export async function removeRegisteredAccount(accountId: string): Promise<void> {
  const db = await openRegistryDatabase();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(ACCOUNTS_STORE, 'readwrite');
      tx.objectStore(ACCOUNTS_STORE).delete(accountId);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}

export async function getLastActiveAccountId(): Promise<string | null> {
  const db = await openRegistryDatabase();
  try {
    return await new Promise<string | null>((resolve, reject) => {
      const tx = db.transaction(META_STORE, 'readonly');
      const req = tx.objectStore(META_STORE).get('lastActiveAccountId');
      req.onsuccess = () => {
        const record = req.result as { key: string; value: string | null } | undefined;
        resolve(record?.value ?? null);
      };
      req.onerror = () => reject(req.error);
    });
  } finally {
    db.close();
  }
}

export async function setLastActiveAccountId(accountId: string | null): Promise<void> {
  const db = await openRegistryDatabase();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(META_STORE, 'readwrite');
      tx.objectStore(META_STORE).put({ key: 'lastActiveAccountId', value: accountId });
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}
