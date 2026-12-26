import type { StoragePersistenceInfo } from './types';

/**
 * Requests persistent browser storage via navigator.storage.persist()
 * and queries current storage quota estimation.
 */
export async function requestPersistentStorage(): Promise<StoragePersistenceInfo> {
  if (typeof navigator === 'undefined' || !navigator.storage) {
    return {
      supported: false,
      persisted: false,
      usageBytes: 0,
      quotaBytes: 0,
    };
  }

  let persisted = false;
  try {
    if (typeof navigator.storage.persisted === 'function') {
      persisted = await navigator.storage.persisted();
    }
    if (!persisted && typeof navigator.storage.persist === 'function') {
      persisted = await navigator.storage.persist();
    }
  } catch {
    persisted = false;
  }

  const estimate = await getStorageEstimate();

  return {
    supported: typeof navigator.storage.persist === 'function',
    persisted,
    usageBytes: estimate.usageBytes,
    quotaBytes: estimate.quotaBytes,
  };
}

export async function getStorageEstimate(): Promise<{
  usageBytes: number;
  quotaBytes: number;
}> {
  if (
    typeof navigator === 'undefined' ||
    !navigator.storage ||
    typeof navigator.storage.estimate !== 'function'
  ) {
    return { usageBytes: 0, quotaBytes: 0 };
  }

  try {
    const est = await navigator.storage.estimate();
    return {
      usageBytes: est.usage ?? 0,
      quotaBytes: est.quota ?? 0,
    };
  } catch {
    return { usageBytes: 0, quotaBytes: 0 };
  }
}
