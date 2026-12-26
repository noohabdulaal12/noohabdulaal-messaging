import { createSignal, For, Show } from 'solid-js';
import {
  createNewLocalAccount,
  setShowOnboardingModal,
  showOnboardingModal,
  webAuthnInfo,
} from '../state/appStore';

const AVATAR_COLORS = [
  '#6366f1',
  '#10b981',
  '#3b82f6',
  '#f59e0b',
  '#ec4899',
  '#14b8a6',
];

export function OnboardingModal() {
  const [displayName, setDisplayName] = createSignal('');
  const [handle, setHandle] = createSignal('');
  const [customFriendCode, setCustomFriendCode] = createSignal('');
  const [avatarColor, setAvatarColor] = createSignal(AVATAR_COLORS[0]);
  const [pin, setPin] = createSignal('');
  const [bindPasskey, setBindPasskey] = createSignal(false);
  const [seedSampleData, setSeedSampleData] = createSignal(true);
  const [submitting, setSubmitting] = createSignal(false);
  const [errorMsg, setErrorMsg] = createSignal<string | null>(null);

  const resetForm = () => {
    setDisplayName('');
    setHandle('');
    setCustomFriendCode('');
    setPin('');
    setBindPasskey(false);
    setSeedSampleData(true);
    setErrorMsg(null);
  };

  const handleClose = () => {
    if (submitting()) return;
    resetForm();
    setShowOnboardingModal(false);
  };

  const handleSubmit = async (e: SubmitEvent) => {
    e.preventDefault();
    setErrorMsg(null);

    if (!displayName().trim()) {
      setErrorMsg('Enter a display name.');
      return;
    }

    if (pin().trim().length > 0 && pin().trim().length < 4) {
      setErrorMsg('PIN must be at least 4 characters.');
      return;
    }

    setSubmitting(true);
    try {
      await createNewLocalAccount({
        displayName: displayName(),
        handle: handle(),
        customFriendCode: customFriendCode(),
        avatarColor: avatarColor(),
        pin: pin().trim() || undefined,
        bindPasskey: bindPasskey(),
        seedSampleData: seedSampleData(),
      });
      resetForm();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Show when={showOnboardingModal()}>
      <div class="modal-backdrop" onClick={handleClose}>
        <div class="modal-card" onClick={(e) => e.stopPropagation()}>
          <div class="modal-header">
            <h2>New account</h2>
            <button
              type="button"
              class="btn-close"
              onClick={handleClose}
              aria-label="Close"
            >
              ✕
            </button>
          </div>

          <form onSubmit={(e) => void handleSubmit(e)} class="form-stack">
            <Show when={errorMsg()}>
              <div class="alert alert-error">{errorMsg()}</div>
            </Show>

            <label class="field">
              <span>Name</span>
              <input
                type="text"
                placeholder="Your name"
                value={displayName()}
                onInput={(e) => setDisplayName(e.currentTarget.value)}
                required
                autofocus
              />
            </label>

            <label class="field">
              <span>PIN (optional)</span>
              <input
                type="password"
                placeholder="Lock this account on this device"
                value={pin()}
                onInput={(e) => setPin(e.currentTarget.value)}
                autocomplete="new-password"
              />
            </label>

            <div class="color-swatch-row">
              <For each={AVATAR_COLORS}>
                {(color) => (
                  <button
                    type="button"
                    class="color-swatch"
                    classList={{ selected: avatarColor() === color }}
                    style={{ 'background-color': color }}
                    onClick={() => setAvatarColor(color)}
                    aria-label={`Select color ${color}`}
                  />
                )}
              </For>
            </div>

            <details class="more-options">
              <summary>More options</summary>
              <div class="more-options-body">
                <div class="form-grid-2">
                  <label class="field">
                    <span>Handle</span>
                    <input
                      type="text"
                      placeholder="@name"
                      value={handle()}
                      onInput={(e) => setHandle(e.currentTarget.value)}
                    />
                  </label>

                  <label class="field">
                    <span>Friend code</span>
                    <input
                      type="text"
                      placeholder="Auto"
                      value={customFriendCode()}
                      onInput={(e) => setCustomFriendCode(e.currentTarget.value)}
                    />
                  </label>
                </div>

                <Show when={webAuthnInfo.supported}>
                  <label class="check-line">
                    <input
                      type="checkbox"
                      checked={bindPasskey()}
                      onChange={(e) => setBindPasskey(e.currentTarget.checked)}
                    />
                    <span>Require Passkey to unlock</span>
                  </label>
                </Show>

                <label class="check-line">
                  <input
                    type="checkbox"
                    checked={seedSampleData()}
                    onChange={(e) => setSeedSampleData(e.currentTarget.checked)}
                  />
                  <span>Add sample chats</span>
                </label>
              </div>
            </details>

            <div class="modal-actions">
              <button
                type="button"
                class="btn btn-ghost"
                onClick={handleClose}
                disabled={submitting()}
              >
                Cancel
              </button>
              <button
                type="submit"
                class="btn btn-primary"
                disabled={submitting()}
              >
                {submitting() ? 'Creating...' : 'Create account'}
              </button>
            </div>
          </form>
        </div>
      </div>
    </Show>
  );
}
