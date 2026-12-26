import { createSignal, Show } from 'solid-js';
import type { AccountRegistryEntry } from '../storage/types';
import {
  setPendingUnlockAccount,
  unlockPendingAccountAction,
} from '../state/appStore';

export interface UnlockScreenProps {
  account: AccountRegistryEntry;
}

export function UnlockScreen(props: UnlockScreenProps) {
  const [pin, setPin] = createSignal('');
  const [unlocking, setUnlocking] = createSignal(false);
  const [errorMsg, setErrorMsg] = createSignal<string | null>(null);

  const handleUnlock = async (e: SubmitEvent) => {
    e.preventDefault();
    setErrorMsg(null);

    if (props.account.hasPin && !pin().trim()) {
      setErrorMsg('Enter your PIN.');
      return;
    }

    setUnlocking(true);
    try {
      await unlockPendingAccountAction(pin().trim());
      setPin('');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setUnlocking(false);
    }
  };

  return (
    <div class="center-stage">
      <div class="unlock-card">
        <div
          class="avatar avatar-lg"
          style={{ 'background-color': props.account.avatarColor }}
        >
          {props.account.displayName.slice(0, 2).toUpperCase()}
        </div>

        <h2>{props.account.displayName}</h2>
        <p class="muted">{props.account.handle}</p>

        <form onSubmit={(e) => void handleUnlock(e)} class="form-stack">
          <Show when={errorMsg()}>
            <div class="alert alert-error">{errorMsg()}</div>
          </Show>

          <Show when={props.account.hasPin}>
            <input
              type="password"
              placeholder="Enter PIN"
              value={pin()}
              onInput={(e) => setPin(e.currentTarget.value)}
              autofocus
            />
          </Show>

          <button
            type="submit"
            class="btn btn-primary btn-full"
            disabled={unlocking()}
          >
            {unlocking()
              ? 'Unlocking...'
              : props.account.hasPasskey && !props.account.hasPin
                ? 'Unlock with Passkey'
                : 'Unlock'}
          </button>

          <button
            type="button"
            class="btn btn-ghost btn-full"
            onClick={() => setPendingUnlockAccount(null)}
            disabled={unlocking()}
          >
            Cancel
          </button>
        </form>
      </div>
    </div>
  );
}
