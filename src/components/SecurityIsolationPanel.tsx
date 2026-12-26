import { createSignal, For, Show } from 'solid-js';
import { getProfileDbName } from '../storage/profileDb';
import { REGISTRY_DB_NAME } from '../storage/registryDb';
import {
  accounts,
  activeDbName,
  activeIdentity,
  activeRegistryEntry,
  auditLog,
  bindPasskeyToActiveAccountAction,
  deleteAccountPermanentlyAction,
  lockCurrentAccount,
  removePasskeyFromActiveAccountAction,
  retryPersistentStorageRequest,
  showToast,
  storageState,
  updateActiveAccountPinAction,
  verifyActiveAccountPasskeyTestAction,
  webAuthnInfo,
} from '../state/appStore';

function formatBytes(bytes: number): string {
  if (bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function SecurityIsolationPanel() {
  const [newPin, setNewPin] = createSignal('');
  const [pinBusy, setPinBusy] = createSignal(false);
  const [passkeyBusy, setPasskeyBusy] = createSignal(false);
  const [confirmDelete, setConfirmDelete] = createSignal(false);

  const handleSavePin = async (e: SubmitEvent) => {
    e.preventDefault();
    if (newPin().trim().length < 4) {
      showToast('error', 'PIN must be at least 4 characters.');
      return;
    }
    setPinBusy(true);
    try {
      await updateActiveAccountPinAction(newPin().trim());
      setNewPin('');
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : String(err));
    } finally {
      setPinBusy(false);
    }
  };

  const handleRemovePin = async () => {
    setPinBusy(true);
    try {
      await updateActiveAccountPinAction(null);
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : String(err));
    } finally {
      setPinBusy(false);
    }
  };

  const handleBindPasskey = async () => {
    setPasskeyBusy(true);
    try {
      await bindPasskeyToActiveAccountAction();
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : String(err));
    } finally {
      setPasskeyBusy(false);
    }
  };

  const handleTestPasskey = async () => {
    setPasskeyBusy(true);
    try {
      await verifyActiveAccountPasskeyTestAction();
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : String(err));
    } finally {
      setPasskeyBusy(false);
    }
  };

  return (
    <div class="panel-scroll">
      <div class="card panel-single">
        <h2>Settings</h2>

        <Show
          when={activeIdentity()}
          fallback={<p class="muted">Select an account to manage its settings.</p>}
        >
          {(identity) => (
            <div class="settings-sections">
              <section class="settings-group">
                <h3>Account</h3>
                <div class="kv-list">
                  <div class="kv-row">
                    <span class="muted">Name</span>
                    <span>{identity().displayName}</span>
                  </div>
                  <div class="kv-row">
                    <span class="muted">Handle</span>
                    <span>{identity().handle}</span>
                  </div>
                  <div class="kv-row">
                    <span class="muted">Friend code</span>
                    <span class="mono">#{identity().friendCode}</span>
                  </div>
                  <div class="kv-row">
                    <span class="muted">Key fingerprint</span>
                    <span class="mono muted-xs">{identity().publicKeyFingerprint}</span>
                  </div>
                </div>
              </section>

              <section class="settings-group">
                <h3>PIN lock</h3>
                <form class="inline-form" onSubmit={(e) => void handleSavePin(e)}>
                  <input
                    type="password"
                    placeholder={activeRegistryEntry()?.hasPin ? 'New PIN' : 'Set a PIN'}
                    value={newPin()}
                    onInput={(e) => setNewPin(e.currentTarget.value)}
                  />
                  <button
                    type="submit"
                    class="btn btn-primary btn-sm"
                    disabled={pinBusy() || !newPin().trim()}
                  >
                    {activeRegistryEntry()?.hasPin ? 'Update' : 'Enable'}
                  </button>
                  <Show when={activeRegistryEntry()?.hasPin}>
                    <button
                      type="button"
                      class="btn btn-ghost btn-sm"
                      onClick={() => void handleRemovePin()}
                      disabled={pinBusy()}
                    >
                      Remove
                    </button>
                  </Show>
                </form>
              </section>

              <Show when={webAuthnInfo.supported}>
                <section class="settings-group">
                  <h3>Passkey</h3>
                  <div class="row-actions">
                    <Show
                      when={activeRegistryEntry()?.hasPasskey}
                      fallback={
                        <button
                          type="button"
                          class="btn btn-secondary btn-sm"
                          onClick={() => void handleBindPasskey()}
                          disabled={passkeyBusy()}
                        >
                          Add Passkey
                        </button>
                      }
                    >
                      <button
                        type="button"
                        class="btn btn-secondary btn-sm"
                        onClick={() => void handleTestPasskey()}
                        disabled={passkeyBusy()}
                      >
                        Verify Passkey
                      </button>
                      <button
                        type="button"
                        class="btn btn-ghost btn-sm"
                        onClick={() => void removePasskeyFromActiveAccountAction()}
                        disabled={passkeyBusy()}
                      >
                        Remove
                      </button>
                    </Show>
                  </div>
                </section>
              </Show>

              <section class="settings-group">
                <div class="row-actions">
                  <Show
                    when={
                      activeRegistryEntry()?.hasPin || activeRegistryEntry()?.hasPasskey
                    }
                  >
                    <button
                      type="button"
                      class="btn btn-secondary btn-sm"
                      onClick={() => void lockCurrentAccount()}
                    >
                      Lock account
                    </button>
                  </Show>

                  <Show
                    when={confirmDelete()}
                    fallback={
                      <button
                        type="button"
                        class="btn btn-ghost btn-sm text-danger"
                        onClick={() => setConfirmDelete(true)}
                      >
                        Delete account
                      </button>
                    }
                  >
                    <button
                      type="button"
                      class="btn btn-danger btn-sm"
                      onClick={() => {
                        setConfirmDelete(false);
                        void deleteAccountPermanentlyAction(identity().accountId);
                      }}
                    >
                      Confirm delete
                    </button>
                    <button
                      type="button"
                      class="btn btn-ghost btn-sm"
                      onClick={() => setConfirmDelete(false)}
                    >
                      Cancel
                    </button>
                  </Show>
                </div>
              </section>
            </div>
          )}
        </Show>

        <details class="more-options">
          <summary>Storage &amp; diagnostics</summary>
          <div class="more-options-body">
            <div class="kv-row">
              <span class="muted">Persistent storage</span>
              <Show
                when={storageState.persisted}
                fallback={
                  <button
                    type="button"
                    class="link-btn"
                    onClick={() => void retryPersistentStorageRequest()}
                  >
                    Best-effort (request persist)
                  </button>
                }
              >
                <span>Granted</span>
              </Show>
            </div>
            <div class="kv-row">
              <span class="muted">Usage</span>
              <span class="muted-xs">
                {formatBytes(storageState.usageBytes)}
                <Show when={storageState.quotaBytes > 0}>
                  {' / '}{formatBytes(storageState.quotaBytes)}
                </Show>
              </span>
            </div>

            <div class="diag-list">
              <div class="kv-row">
                <code>{REGISTRY_DB_NAME}</code>
                <span class="muted-xs">registry</span>
              </div>
              <For each={accounts()}>
                {(acct) => (
                  <div class="kv-row">
                    <code>{getProfileDbName(acct.accountId)}</code>
                    <span class="muted-xs">
                      {activeDbName() === getProfileDbName(acct.accountId)
                        ? 'open'
                        : 'closed'}
                    </span>
                  </div>
                )}
              </For>
            </div>

            <div class="audit-list">
              <For each={auditLog().slice(0, 12)}>
                {(evt) => (
                  <div class="audit-item">
                    <span class="muted-xs mono">{evt.action}</span>
                    <span class="muted-xs">{evt.detail}</span>
                  </div>
                )}
              </For>
            </div>
          </div>
        </details>
      </div>
    </div>
  );
}
