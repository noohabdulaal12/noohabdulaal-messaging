import { createSignal, Match, onMount, Show, Switch } from 'solid-js';
import { AccountSidebar } from './components/AccountSidebar';
import { BackupRestorePanel } from './components/BackupRestorePanel';
import { CallBar } from './components/CallBar';
import { ChatWorkspace } from './components/ChatWorkspace';
import { DeviceTransferPanel } from './components/DeviceTransferPanel';
import { OnboardingModal } from './components/OnboardingModal';
import { SecurityIsolationPanel } from './components/SecurityIsolationPanel';
import { UnlockScreen } from './components/UnlockScreen';
import {
  activeIdentity,
  activeRegistryEntry,
  activeTab,
  dismissToast,
  initializeApp,
  lockCurrentAccount,
  pendingUnlockAccount,
  relayStatus,
  setActiveTab,
  setShowOnboardingModal,
  showToast,
  toastBanner,
} from './state/appStore';

function getInitialTheme(): 'dark' | 'light' {
  if (typeof localStorage !== 'undefined') {
    const saved = localStorage.getItem('messaging_theme');
    if (saved === 'light' || saved === 'dark') return saved;
  }
  if (
    typeof window !== 'undefined' &&
    window.matchMedia?.('(prefers-color-scheme: light)').matches
  ) {
    return 'light';
  }
  return 'dark';
}

export function App() {
  const [sidebarOpen, setSidebarOpen] = createSignal(false);
  const [theme, setTheme] = createSignal<'dark' | 'light'>(getInitialTheme());

  const toggleTheme = () => {
    const next = theme() === 'dark' ? 'light' : 'dark';
    setTheme(next);
    document.documentElement.setAttribute('data-theme', next);
    try {
      localStorage.setItem('messaging_theme', next);
    } catch {
      // ignore
    }
  };

  onMount(() => {
    document.documentElement.setAttribute('data-theme', theme());
    void initializeApp();
  });

  const copyCode = async () => {
    const id = activeIdentity();
    if (!id) return;
    try {
      await navigator.clipboard.writeText(id.friendCode);
      showToast('success', `Copied #${id.friendCode}`);
    } catch {
      showToast('info', `Friend code: #${id.friendCode}`);
    }
  };

  return (
    <div class="app-shell">
      <AccountSidebar open={sidebarOpen()} onClose={() => setSidebarOpen(false)} />

      <main class="workspace">
        <header class="topbar">
          <div class="topbar-left">
            <button
              type="button"
              class="btn btn-ghost btn-menu mobile-only"
              onClick={() => setSidebarOpen((v) => !v)}
              aria-label="Toggle accounts menu"
            >
              ☰
            </button>
            <Show
              when={activeIdentity()}
              fallback={<span class="muted">Messaging</span>}
            >
              {(identity) => (
                <div class="topbar-identity">
                  <Show when={identity().avatarDataUrl}>
                    {(src) => (
                      <div class="avatar avatar-xs">
                        <img class="avatar-img" src={src()} alt={identity().displayName} />
                      </div>
                    )}
                  </Show>
                  <span
                    class="relay-dot"
                    classList={{
                      connected: relayStatus() === 'connected',
                      connecting: relayStatus() === 'connecting',
                      offline: relayStatus() === 'offline',
                    }}
                    title={`Relay: ${relayStatus()}`}
                  />
                  <strong>{identity().displayName}</strong>
                  <button
                    type="button"
                    class="code-chip"
                    onClick={() => void copyCode()}
                    title="Click to copy your friend code"
                  >
                    #{identity().friendCode} · Copy
                  </button>
                </div>
              )}
            </Show>
          </div>

          <div class="topbar-right">
            <nav class="nav-tabs">
              <button
                type="button"
                class="nav-tab"
                classList={{ active: activeTab() === 'chats' }}
                onClick={() => setActiveTab('chats')}
              >
                Chats
              </button>
              <button
                type="button"
                class="nav-tab"
                classList={{ active: activeTab() === 'backup' }}
                onClick={() => setActiveTab('backup')}
              >
                Backup
              </button>
              <button
                type="button"
                class="nav-tab"
                classList={{ active: activeTab() === 'transfer' }}
                onClick={() => setActiveTab('transfer')}
              >
                Transfer
              </button>
              <button
                type="button"
                class="nav-tab"
                classList={{ active: activeTab() === 'security' }}
                onClick={() => setActiveTab('security')}
              >
                Settings
              </button>
            </nav>

            <button
              type="button"
              class="btn btn-ghost btn-sm btn-theme"
              onClick={toggleTheme}
              title={theme() === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
              aria-label="Toggle color theme"
            >
              {theme() === 'dark' ? '☀' : '☾'}
            </button>

            <Show
              when={
                activeIdentity() &&
                (activeRegistryEntry()?.hasPin || activeRegistryEntry()?.hasPasskey)
              }
            >
              <button
                type="button"
                class="btn btn-ghost btn-sm"
                onClick={() => void lockCurrentAccount()}
              >
                Lock
              </button>
            </Show>
          </div>
        </header>

        <CallBar />

        <Show when={toastBanner()}>
          {(toast) => (
            <div
              class="toast-banner"
              classList={{
                'toast-info': toast().kind === 'info',
                'toast-success': toast().kind === 'success',
                'toast-error': toast().kind === 'error',
              }}
            >
              <span>{toast().text}</span>
              <button type="button" class="btn-close" onClick={dismissToast}>
                ✕
              </button>
            </div>
          )}
        </Show>

        <div class="stage-body">
          <Switch>
            <Match when={activeTab() === 'backup'}>
              <BackupRestorePanel />
            </Match>

            <Match when={activeTab() === 'transfer'}>
              <DeviceTransferPanel />
            </Match>

            <Match when={activeTab() === 'security'}>
              <SecurityIsolationPanel />
            </Match>

            <Match when={activeTab() === 'chats'}>
              <Show
                when={pendingUnlockAccount() && !activeIdentity()}
                fallback={
                  <Show
                    when={activeIdentity()}
                    fallback={
                      <div class="center-stage">
                        <div class="welcome-card">
                          <h2>Messaging</h2>
                          <p class="muted">
                            Local-first messaging. No phone number, no email, no cloud.
                          </p>
                          <div class="welcome-actions">
                            <button
                              type="button"
                              class="btn btn-primary"
                              onClick={() => setShowOnboardingModal(true)}
                            >
                              Create account
                            </button>
                            <button
                              type="button"
                              class="btn btn-secondary"
                              onClick={() => setActiveTab('backup')}
                            >
                              Restore backup
                            </button>
                            <button
                              type="button"
                              class="btn btn-ghost"
                              onClick={() => setActiveTab('transfer')}
                            >
                              Receive from device
                            </button>
                          </div>
                        </div>
                      </div>
                    }
                  >
                    <ChatWorkspace />
                  </Show>
                }
              >
                <UnlockScreen account={pendingUnlockAccount()!} />
              </Show>
            </Match>
          </Switch>
        </div>
      </main>

      <OnboardingModal />
    </div>
  );
}
