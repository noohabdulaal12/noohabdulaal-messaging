import { createSignal, Show } from 'solid-js';
import { toArrayBuffer } from '../crypto/encoding';
import {
  activeIdentity,
  exportActiveAccountBackupAction,
  restoreAccountBackupAction,
  setActiveTab,
  showToast,
} from '../state/appStore';

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function BackupRestorePanel() {
  // Export state
  const [exportPassphrase, setExportPassphrase] = createSignal('');
  const [exportConfirm, setExportConfirm] = createSignal('');
  const [exporting, setExporting] = createSignal(false);
  const [exportError, setExportError] = createSignal<string | null>(null);
  const [lastExportName, setLastExportName] = createSignal<string | null>(null);

  // Restore state
  const [selectedFile, setSelectedFile] = createSignal<File | null>(null);
  const [isDragOver, setIsDragOver] = createSignal(false);
  const [restorePassphrase, setRestorePassphrase] = createSignal('');
  const [restoreNewPin, setRestoreNewPin] = createSignal('');
  const [restoring, setRestoring] = createSignal(false);
  const [restoreError, setRestoreError] = createSignal<string | null>(null);
  const [restoreDone, setRestoreDone] = createSignal<string | null>(null);

  let fileInputRef: HTMLInputElement | undefined;

  const handleExport = async (e: SubmitEvent) => {
    e.preventDefault();
    setExportError(null);
    setLastExportName(null);

    if (exportPassphrase().length < 4) {
      setExportError('Use at least 4 characters.');
      return;
    }
    if (exportPassphrase() !== exportConfirm()) {
      setExportError('Passphrases do not match.');
      return;
    }

    setExporting(true);
    try {
      const archive = await exportActiveAccountBackupAction(exportPassphrase());

      const blob = new Blob([toArrayBuffer(archive.encryptedBytes)], {
        type: 'application/octet-stream',
      });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = archive.suggestedFileName;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);

      setLastExportName(
        `${archive.suggestedFileName} (${formatBytes(archive.encryptedBytes.byteLength)})`
      );
      setExportPassphrase('');
      setExportConfirm('');
      showToast('success', 'Backup downloaded.');
    } catch (err) {
      setExportError(err instanceof Error ? err.message : String(err));
    } finally {
      setExporting(false);
    }
  };

  const handleFileChosen = (file: File | null) => {
    setRestoreError(null);
    setRestoreDone(null);
    setSelectedFile(file);
  };

  const handleDrop = (e: DragEvent) => {
    e.preventDefault();
    setIsDragOver(false);
    const file = e.dataTransfer?.files?.[0] ?? null;
    if (file) handleFileChosen(file);
  };

  const handleRestore = async (e: SubmitEvent) => {
    e.preventDefault();
    setRestoreError(null);
    setRestoreDone(null);

    const file = selectedFile();
    if (!file) {
      setRestoreError('Choose a .enc backup file.');
      return;
    }
    if (!restorePassphrase()) {
      setRestoreError('Enter the backup passphrase.');
      return;
    }

    setRestoring(true);
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const res = await restoreAccountBackupAction(
        bytes,
        restorePassphrase(),
        restoreNewPin().trim() || undefined,
        true
      );
      setRestoreDone(
        `Restored ${res.entry.displayName} (${res.chatCount} chats, ${res.messageCount} messages).`
      );
      setRestorePassphrase('');
      setRestoreNewPin('');
      showToast('success', `Restored ${res.entry.handle}`);
    } catch (err) {
      setRestoreError(err instanceof Error ? err.message : String(err));
    } finally {
      setRestoring(false);
    }
  };

  return (
    <div class="panel-scroll">
      <div class="panel-narrow-grid">
        <section class="card">
          <div>
            <h2>Back up account</h2>
            <p class="muted">Save an encrypted copy of the active account as a single <code>.enc</code> file.</p>
          </div>

          <Show
            when={activeIdentity()}
            fallback={<p class="muted">Select or unlock an account to back it up.</p>}
          >
            {(identity) => (
              <form class="form-stack" onSubmit={(e) => void handleExport(e)}>
                <div class="inline-identity-note">
                  Backing up <strong>{identity().displayName}</strong> ({identity().handle})
                </div>

                <Show when={exportError()}>
                  <div class="alert alert-error">{exportError()}</div>
                </Show>

                <label class="field">
                  <span>Passphrase</span>
                  <input
                    type="password"
                    placeholder="Choose a passphrase"
                    value={exportPassphrase()}
                    onInput={(e) => setExportPassphrase(e.currentTarget.value)}
                    required
                  />
                </label>

                <label class="field">
                  <span>Confirm passphrase</span>
                  <input
                    type="password"
                    placeholder="Repeat passphrase"
                    value={exportConfirm()}
                    onInput={(e) => setExportConfirm(e.currentTarget.value)}
                    required
                  />
                </label>

                <button type="submit" class="btn btn-primary" disabled={exporting()}>
                  {exporting() ? 'Encrypting...' : 'Download backup'}
                </button>

                <Show when={lastExportName()}>
                  <div class="alert alert-success">Saved {lastExportName()}</div>
                </Show>
              </form>
            )}
          </Show>
        </section>

        <section class="card">
          <div>
            <h2>Restore account</h2>
            <p class="muted">Import a <code>.enc</code> backup file into this browser.</p>
          </div>

          <form class="form-stack" onSubmit={(e) => void handleRestore(e)}>
            <div
              class="dropzone"
              classList={{
                dragover: isDragOver(),
                hasfile: Boolean(selectedFile()),
              }}
              onDragOver={(e) => {
                e.preventDefault();
                setIsDragOver(true);
              }}
              onDragLeave={() => setIsDragOver(false)}
              onDrop={handleDrop}
              onClick={() => fileInputRef?.click()}
            >
              <input
                ref={fileInputRef}
                type="file"
                accept=".enc,application/octet-stream"
                style={{ display: 'none' }}
                onChange={(e) => handleFileChosen(e.currentTarget.files?.[0] ?? null)}
              />
              <Show
                when={selectedFile()}
                fallback={<span>Drop a <code>.enc</code> file or click to browse</span>}
              >
                {(file) => (
                  <span>
                    <strong>{file().name}</strong> · {formatBytes(file().size)}
                  </span>
                )}
              </Show>
            </div>

            <Show when={restoreError()}>
              <div class="alert alert-error">{restoreError()}</div>
            </Show>

            <label class="field">
              <span>Passphrase</span>
              <input
                type="password"
                placeholder="Enter backup passphrase"
                value={restorePassphrase()}
                onInput={(e) => setRestorePassphrase(e.currentTarget.value)}
                required
              />
            </label>

            <details class="more-options">
              <summary>Set a local PIN (optional)</summary>
              <div class="more-options-body">
                <input
                  type="password"
                  placeholder="Optional PIN for this browser"
                  value={restoreNewPin()}
                  onInput={(e) => setRestoreNewPin(e.currentTarget.value)}
                />
              </div>
            </details>

            <button
              type="submit"
              class="btn btn-primary"
              disabled={restoring() || !selectedFile()}
            >
              {restoring() ? 'Restoring...' : 'Restore backup'}
            </button>

            <Show when={restoreDone()}>
              <div class="alert alert-success">
                <span>{restoreDone()}</span>
                <button
                  type="button"
                  class="link-btn"
                  onClick={() => setActiveTab('chats')}
                >
                  Open chats →
                </button>
              </div>
            </Show>
          </form>
        </section>
      </div>
    </div>
  );
}
