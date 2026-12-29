/**
 * Per-account isolated Origin Private File System (OPFS) media storage.
 * Keeps large received/sent files (> 15 MB) on disk under `app_profile_<accountId>/`
 * with constant memory, so videos, PDFs, audio, images, and files can be viewed
 * inline or downloaded on demand anytime without bloating IndexedDB or RAM.
 */

export function getAccountOpfsDirName(accountId: string): string {
  return `app_profile_${accountId}`;
}

export async function getAccountOpfsDirectory(
  accountId: string,
  create = true
): Promise<FileSystemDirectoryHandle | null> {
  if (typeof navigator === 'undefined' || !navigator.storage?.getDirectory) {
    return null;
  }
  try {
    const root = await navigator.storage.getDirectory();
    return await root.getDirectoryHandle(getAccountOpfsDirName(accountId), {
      create,
    });
  } catch {
    return null;
  }
}

export async function saveFileToAccountOpfs(
  accountId: string,
  opfsFileName: string,
  file: Blob
): Promise<string | null> {
  const dir = await getAccountOpfsDirectory(accountId, true);
  if (!dir) return null;
  try {
    const handle = await dir.getFileHandle(opfsFileName, { create: true });
    const writable = await handle.createWritable();
    await writable.write(file);
    await writable.close();
    return opfsFileName;
  } catch {
    return null;
  }
}

export async function readAccountOpfsFile(
  accountId: string,
  opfsFileName: string
): Promise<File | null> {
  const dir = await getAccountOpfsDirectory(accountId, false);
  if (!dir) return null;
  try {
    const handle = await dir.getFileHandle(opfsFileName);
    return await handle.getFile();
  } catch {
    return null;
  }
}

export async function deleteAccountOpfsFile(
  accountId: string,
  opfsFileName: string
): Promise<void> {
  const dir = await getAccountOpfsDirectory(accountId, false);
  if (!dir) return;
  try {
    await dir.removeEntry(opfsFileName);
  } catch {
    // ignore missing file
  }
}

export async function deleteAccountOpfsDirectory(accountId: string): Promise<void> {
  if (typeof navigator === 'undefined' || !navigator.storage?.getDirectory) {
    return;
  }
  try {
    const root = await navigator.storage.getDirectory();
    await root.removeEntry(getAccountOpfsDirName(accountId), { recursive: true });
  } catch {
    // ignore missing directory
  }
}
