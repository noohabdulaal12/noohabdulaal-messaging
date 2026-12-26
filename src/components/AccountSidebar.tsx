import { For, Show } from 'solid-js';
import {
  accounts,
  activeIdentity,
  pendingUnlockAccount,
  selectOrPromptAccount,
  setShowOnboardingModal,
} from '../state/appStore';

function getInitials(name: string): string {
  const parts = name.trim().split(/\s+/);
  if (parts.length >= 2) {
    return `${parts[0][0] ?? ''}${parts[1][0] ?? ''}`.toUpperCase();
  }
  return (name.slice(0, 2) || 'MS').toUpperCase();
}

export function AccountSidebar() {
  return (
    <aside class="sidebar">
      <div class="brand-header">
        <div class="brand-mark">M</div>
        <span class="brand-title">Messaging</span>
      </div>

      <div class="sidebar-label">Accounts</div>

      <div class="account-list">
        <Show
          when={accounts().length > 0}
          fallback={
            <div class="empty-accounts">No accounts yet.</div>
          }
        >
          <For each={accounts()}>
            {(acct) => {
              const isMounted = () => activeIdentity()?.accountId === acct.accountId;
              const isPendingUnlock = () =>
                pendingUnlockAccount()?.accountId === acct.accountId;

              return (
                <button
                  type="button"
                  class="account-item"
                  classList={{
                    active: isMounted(),
                    pending: isPendingUnlock() && !isMounted(),
                  }}
                  onClick={() => void selectOrPromptAccount(acct.accountId)}
                >
                  <div
                    class="avatar"
                    style={{ 'background-color': acct.avatarColor }}
                  >
                    {getInitials(acct.displayName)}
                  </div>
                  <div class="account-item-info">
                    <span class="account-item-name">{acct.displayName}</span>
                    <span class="account-item-handle">{acct.handle}</span>
                  </div>
                  <Show when={(acct.hasPin || acct.hasPasskey) && !isMounted()}>
                    <span class="account-lock" title="Locked">●</span>
                  </Show>
                </button>
              );
            }}
          </For>
        </Show>
      </div>

      <button
        type="button"
        class="btn btn-secondary btn-full"
        onClick={() => setShowOnboardingModal(true)}
      >
        + New account
      </button>
    </aside>
  );
}
