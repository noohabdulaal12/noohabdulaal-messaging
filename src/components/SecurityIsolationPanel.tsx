import { createEffect, createSignal, For, Show } from 'solid-js';
import { generateRandomFriendCode } from '../crypto/keys';
import { getProfileDbName } from '../storage/profileDb';
import { REGISTRY_DB_NAME } from '../storage/registryDb';
import { resizeImageToAvatarDataUrl } from '../utils/avatar';
import {
  accounts,
  activeDbName,
  activeIdentity,
  activeRegistryEntry,
  auditLog,
  bindPasskeyToActiveAccountAction,
  changeFriendCodeAction,
  deleteAccountPermanentlyAction,
  lockCurrentAccount,
  removePasskeyFromActiveAccountAction,
  retryPersistentStorageRequest,
  showToast,
  storageState,
  updateActiveAccountPinAction,
  updateActiveProfileAction,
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

  // Profile editor fields
  const [editName, setEditName] = createSignal('');
  const [editStatus, setEditStatus] = createSignal('');
  const [editBio, setEditBio] = createSignal('');
  const [profileBusy, setProfileBusy] = createSignal(false);
  let avatarInputRef: HTMLInputElement | undefined;

  // Friend code change fields
  const [newFriendCode, setNewFriendCode] = createSignal('');
  const [shareCodeWithContacts, setShareCodeWithContacts] = createSignal(true);
  const [codeBusy, setCodeBusy] = createSignal(false);

  createEffect(() => {
    const id = activeIdentity();
    if (id) {
      setEditName(id.displayName);
      setEditStatus(id.statusText ?? '');
      setEditBio(id.bio ?? '');
    }
  });

  const handleAvatarSelected = async (e: Event) => {
    const input = e.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    input.value = '';
    if (!file) return;
    setProfileBusy(true);
    try {
      const dataUrl = await resizeImageToAvatarDataUrl(file);
      await updateActiveProfileAction({ avatarDataUrl: dataUrl });
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : String(err));
    } finally {
      setProfileBusy(false);
    }
  };

  const handleSaveProfile = async (e: SubmitEvent) => {
    e.preventDefault();
    setProfileBusy(true);
    try {
      await updateActiveProfileAction({
        displayName: editName(),
        statusText: editStatus(),
        bio: editBio(),
      });
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : String(err));
    } finally {
      setProfileBusy(false);
    }
  };

  const handleChangeFriendCode = async (e: SubmitEvent) => {
    e.preventDefault();
    const candidate = newFriendCode().trim().toUpperCase();
    if (!candidate) return;
    if (
      !window.confirm(
        shareCodeWithContacts()
          ? `Change your friend code to #${candidate} and notify your contacts and chats?`
          : `Change your friend code to #${candidate}?`
      )
    ) {
      return;
    }
    setCodeBusy(true);
    try {
      await changeFriendCodeAction(candidate, shareCodeWithContacts());
      setNewFriendCode('');
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : String(err));
    } finally {
      setCodeBusy(false);
    }
  };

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
    if (!window.confirm('Remove the PIN lock from this account?')) return;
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
              <section class="settings-group" style={{ 'border-top': 'none', 'padding-top': '0' }}>
                <h3>Profile</h3>
                <div class="profile-avatar-row">
                  <div
                    class="avatar avatar-lg"
                    style={{ 'background-color': identity().avatarColor, margin: '0' }}
                  >
                    <Show
                      when={identity().avatarDataUrl}
                      fallback={identity().displayName.slice(0, 2).toUpperCase()}
                    >
                      {(src) => (
                        <img class="avatar-img" src={src()} alt={identity().displayName} />
                      )}
                    </Show>
                  </div>
                  <div class="row-actions">
                    <input
                      ref={avatarInputRef}
                      type="file"
                      accept="image/*"
                      style={{ display: 'none' }}
                      onChange={(e) => void handleAvatarSelected(e)}
                    />
                    <button
                      type="button"
                      class="btn btn-secondary btn-sm"
                      disabled={profileBusy()}
                      onClick={() => avatarInputRef?.click()}
                    >
                      Change photo
                    </button>
                    <Show when={identity().avatarDataUrl}>
                      <button
                        type="button"
                        class="btn btn-ghost btn-sm"
                        disabled={profileBusy()}
                        onClick={() => {
                          if (window.confirm('Remove your profile photo?')) {
                            void updateActiveProfileAction({ avatarDataUrl: null });
                          }
                        }}
                      >
                        Remove
                      </button>
                    </Show>
                  </div>
                </div>

                <form class="form-stack" onSubmit={(e) => void handleSaveProfile(e)}>
                  <div class="form-grid-2">
                    <label class="field">
                      <span>Display name</span>
                      <input
                        type="text"
                        maxLength={40}
                        value={editName()}
                        onInput={(e) => setEditName(e.currentTarget.value)}
                        required
                      />
                    </label>
                    <label class="field">
                      <span>Status</span>
                      <input
                        type="text"
                        maxLength={60}
                        placeholder="e.g. Available, Busy, At work"
                        value={editStatus()}
                        onInput={(e) => setEditStatus(e.currentTarget.value)}
                      />
                    </label>
                  </div>

                  <label class="field">
                    <span>Description / Bio</span>
                    <input
                      type="text"
                      maxLength={140}
                      placeholder="Short description about you"
                      value={editBio()}
                      onInput={(e) => setEditBio(e.currentTarget.value)}
                    />
                  </label>

                  <div>
                    <button
                      type="submit"
                      class="btn btn-primary btn-sm"
                      disabled={profileBusy()}
                    >
                      {profileBusy() ? 'Saving...' : 'Save profile'}
                    </button>
                  </div>
                </form>
              </section>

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
                    <div class="row-actions">
                      <span class="mono">#{identity().friendCode}</span>
                      <button
                        type="button"
                        class="btn btn-ghost btn-xs"
                        onClick={() => {
                          void navigator.clipboard
                            .writeText(identity().friendCode)
                            .then(() =>
                              showToast('success', `Copied #${identity().friendCode}`)
                            )
                            .catch(() =>
                              showToast('info', `Friend code: #${identity().friendCode}`)
                            );
                        }}
                      >
                        Copy
                      </button>
                    </div>
                  </div>
                  <div class="kv-row">
                    <span class="muted">Key fingerprint</span>
                    <span class="mono muted-xs">{identity().publicKeyFingerprint}</span>
                  </div>
                </div>

                <form
                  class="form-stack"
                  style={{ 'margin-top': '10px' }}
                  onSubmit={(e) => void handleChangeFriendCode(e)}
                >
                  <div class="inline-form">
                    <input
                      type="text"
                      placeholder="New friend code (e.g. K7M4-P9X2-B6TQ)"
                      value={newFriendCode()}
                      onInput={(e) => setNewFriendCode(e.currentTarget.value)}
                    />
                    <button
                      type="button"
                      class="btn btn-secondary btn-sm"
                      disabled={codeBusy()}
                      onClick={() => setNewFriendCode(generateRandomFriendCode())}
                    >
                      Generate
                    </button>
                    <button
                      type="submit"
                      class="btn btn-primary btn-sm"
                      disabled={codeBusy() || !newFriendCode().trim()}
                    >
                      {codeBusy() ? 'Updating...' : 'Change'}
                    </button>
                  </div>
                  <label class="check-line">
                    <input
                      type="checkbox"
                      checked={shareCodeWithContacts()}
                      onChange={(e) => setShareCodeWithContacts(e.currentTarget.checked)}
                    />
                    <span>Share new code with my contacts &amp; chats automatically</span>
                  </label>
                </form>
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
                        onClick={() => {
                          if (window.confirm('Remove the Passkey binding from this account?')) {
                            void removePasskeyFromActiveAccountAction();
                          }
                        }}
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
