import { createMemo, createSignal, onCleanup, onMount, Show } from 'solid-js';
import { DEFAULT_CHUNK_BYTES } from '../transfer/chunkProtocol';
import {
  createManualSdpReceiver,
  createManualSdpSender,
  startSignaledReceiverSession,
  startSignaledSenderSession,
  type ReceivedEncryptedArchive,
  type TransferProgressSnapshot,
  type TransferSessionController,
} from '../transfer/peerTransfer';
import { renderPairingQrSvg } from '../transfer/qrCode';
import { generateShortPairingCode } from '../transfer/signalingClient';
import {
  activeIdentity,
  exportActiveAccountBackupAction,
  restoreAccountBackupAction,
  setActiveTab,
  showToast,
} from '../state/appStore';

type TransferRole = 'receive' | 'send';
type SignalingMode = 'websocket' | 'manual-sdp';

function formatBytes(bytes: number): string {
  if (bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

const IDLE_PROGRESS: TransferProgressSnapshot = {
  phase: 'idle',
  statusText: '',
  transferredBytes: 0,
  totalBytes: 0,
  transferredChunks: 0,
  totalChunks: 0,
  bufferedAmount: 0,
  backpressureActive: false,
};

export function DeviceTransferPanel() {
  const [role, setRole] = createSignal<TransferRole>('receive');
  const [signalingMode, setSignalingMode] = createSignal<SignalingMode>('websocket');
  const [chunkSize, setChunkSize] = createSignal<number>(DEFAULT_CHUNK_BYTES);
  const [usePublicStun, setUsePublicStun] = createSignal(
    typeof window !== 'undefined' && window.location.protocol === 'https:'
  );

  const [progress, setProgress] = createSignal<TransferProgressSnapshot>(IDLE_PROGRESS);
  const [activeController, setActiveController] =
    createSignal<TransferSessionController | null>(null);

  const [receiverCode, setReceiverCode] = createSignal('');
  const [qrSvg, setQrSvg] = createSignal('');
  const [senderInputCode, setSenderInputCode] = createSignal('');
  const [senderPassphrase, setSenderPassphrase] = createSignal('');

  const [manualOfferOut, setManualOfferOut] = createSignal('');
  const [manualAnswerIn, setManualAnswerIn] = createSignal('');
  const [manualOfferIn, setManualOfferIn] = createSignal('');
  const [manualAnswerOut, setManualAnswerOut] = createSignal('');
  let manualAcceptAnswerFn: ((token: string) => Promise<void>) | null = null;

  const [receivedArchive, setReceivedArchive] =
    createSignal<ReceivedEncryptedArchive | null>(null);
  const [decryptPassphrase, setDecryptPassphrase] = createSignal('');
  const [decrypting, setDecrypting] = createSignal(false);
  const [decryptError, setDecryptError] = createSignal<string | null>(null);

  onMount(() => {
    if (typeof window !== 'undefined') {
      const pairParam = new URLSearchParams(window.location.search).get('pair');
      if (pairParam) {
        setRole('send');
        setSenderInputCode(pairParam);
        return;
      }
    }
    setRole(activeIdentity() ? 'send' : 'receive');
  });

  const stopActiveSession = () => {
    const ctrl = activeController();
    if (ctrl) {
      ctrl.cancel();
      setActiveController(null);
    }
    manualAcceptAnswerFn = null;
  };

  onCleanup(stopActiveSession);

  const resetTransferState = () => {
    stopActiveSession();
    setProgress(IDLE_PROGRESS);
    setManualOfferOut('');
    setManualAnswerIn('');
    setManualOfferIn('');
    setManualAnswerOut('');
    setQrSvg('');
    setReceiverCode('');
  };

  const progressPercent = createMemo(() => {
    const p = progress();
    if (p.phase === 'completed') return 100;
    if (p.totalBytes <= 0) return 0;
    return Math.min(100, Math.round((p.transferredBytes / p.totalBytes) * 100));
  });

  const handleStartWsReceiver = async () => {
    resetTransferState();
    setReceivedArchive(null);
    setDecryptError(null);

    const code = generateShortPairingCode();
    setReceiverCode(code);

    try {
      const origin =
        typeof window !== 'undefined' ? window.location.origin : 'http://localhost:5173';
      setQrSvg(await renderPairingQrSvg(`${origin}/?pair=${code}`));
    } catch {
      setQrSvg('');
    }

    try {
      const session = await startSignaledReceiverSession({
        pairingCode: code,
        usePublicStun: usePublicStun(),
        onProgress: setProgress,
        onArchiveReceived: (archive) => {
          setReceivedArchive(archive);
          setActiveController(null);
          showToast('success', 'Transfer received.');
        },
        onError: (err) => {
          setActiveController(null);
          showToast('error', err.message);
        },
      });
      setActiveController(session);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setProgress({ ...IDLE_PROGRESS, phase: 'error', statusText: msg, error: msg });
    }
  };

  const handleStartWsSender = async (e: SubmitEvent) => {
    e.preventDefault();
    resetTransferState();

    if (!activeIdentity()) {
      showToast('error', 'Select an account to send.');
      return;
    }
    if (senderPassphrase().length < 4) {
      showToast('error', 'Use at least 4 characters for the passphrase.');
      return;
    }

    try {
      setProgress({
        ...IDLE_PROGRESS,
        phase: 'negotiating-webrtc',
        statusText: 'Encrypting account...',
      });
      const archive = await exportActiveAccountBackupAction(senderPassphrase());
      const ctrl = await startSignaledSenderSession({
        pairingCode: senderInputCode().trim(),
        encryptedBytes: archive.encryptedBytes,
        fileName: archive.suggestedFileName,
        chunkSizeBytes: chunkSize(),
        usePublicStun: usePublicStun(),
        onProgress: (snap) => {
          setProgress(snap);
          if (snap.phase === 'completed' || snap.phase === 'error') {
            setActiveController(null);
          }
        },
      });
      setActiveController(ctrl);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setProgress({ ...IDLE_PROGRESS, phase: 'error', statusText: msg, error: msg });
    }
  };

  const handleGenerateManualOffer = async () => {
    resetTransferState();
    if (!activeIdentity() || senderPassphrase().length < 4) {
      showToast('error', 'Select an account and enter a passphrase (min 4 chars).');
      return;
    }

    try {
      setProgress({
        ...IDLE_PROGRESS,
        phase: 'negotiating-webrtc',
        statusText: 'Preparing offer...',
      });
      const archive = await exportActiveAccountBackupAction(senderPassphrase());
      const manual = await createManualSdpSender({
        encryptedBytes: archive.encryptedBytes,
        fileName: archive.suggestedFileName,
        chunkSizeBytes: chunkSize(),
        usePublicStun: usePublicStun(),
        onProgress: (snap) => {
          setProgress(snap);
          if (snap.phase === 'completed' || snap.phase === 'error') {
            setActiveController(null);
          }
        },
      });
      setManualOfferOut(manual.offerToken);
      manualAcceptAnswerFn = manual.acceptAnswerToken;
      setActiveController({ cancel: manual.cancel });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setProgress({ ...IDLE_PROGRESS, phase: 'error', statusText: msg, error: msg });
    }
  };

  const handleApplyManualAnswer = async () => {
    if (!manualAcceptAnswerFn || !manualAnswerIn().trim()) return;
    try {
      await manualAcceptAnswerFn(manualAnswerIn().trim());
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : String(err));
    }
  };

  const handleGenerateManualAnswer = async () => {
    stopActiveSession();
    setReceivedArchive(null);
    setDecryptError(null);
    if (!manualOfferIn().trim()) return;

    try {
      const receiver = await createManualSdpReceiver({
        offerToken: manualOfferIn().trim(),
        usePublicStun: usePublicStun(),
        onProgress: setProgress,
        onArchiveReceived: (archive) => {
          setReceivedArchive(archive);
          setActiveController(null);
        },
        onError: (err) => {
          setActiveController(null);
          showToast('error', err.message);
        },
      });
      setManualAnswerOut(receiver.answerToken);
      setActiveController({ cancel: receiver.cancel });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setProgress({ ...IDLE_PROGRESS, phase: 'error', statusText: msg, error: msg });
    }
  };

  const handleDecryptAndMount = async (e: SubmitEvent) => {
    e.preventDefault();
    const archive = receivedArchive();
    if (!archive) return;

    setDecryptError(null);
    setDecrypting(true);
    try {
      const res = await restoreAccountBackupAction(
        archive.encryptedBytes,
        decryptPassphrase(),
        undefined,
        true
      );
      setReceivedArchive(null);
      setDecryptPassphrase('');
      resetTransferState();
      showToast('success', `Imported ${res.entry.displayName}`);
      setActiveTab('chats');
    } catch (err) {
      setDecryptError(err instanceof Error ? err.message : String(err));
    } finally {
      setDecrypting(false);
    }
  };

  const copyText = async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      showToast('success', `Copied ${label}`);
    } catch {
      showToast('info', text);
    }
  };

  return (
    <div class="panel-scroll">
      <div class="card panel-single">
        <div class="transfer-head">
          <div>
            <h2>Transfer device</h2>
            <p class="muted">Send your account directly to another browser or device.</p>
          </div>
          <div class="segmented-group">
            <button
              type="button"
              class="seg-btn"
              classList={{ active: role() === 'receive' }}
              onClick={() => {
                resetTransferState();
                setRole('receive');
              }}
            >
              Receive
            </button>
            <button
              type="button"
              class="seg-btn"
              classList={{ active: role() === 'send' }}
              onClick={() => {
                resetTransferState();
                setRole('send');
              }}
            >
              Send
            </button>
          </div>
        </div>

        <Show when={progress().phase !== 'idle'}>
          <div class="progress-box">
            <div class="progress-header">
              <span>{progress().statusText}</span>
              <span class="mono">{progressPercent()}%</span>
            </div>
            <div class="progress-track">
              <div
                class="progress-fill"
                classList={{
                  completed: progress().phase === 'completed',
                  error: progress().phase === 'error',
                }}
                style={{ width: `${progressPercent()}%` }}
              />
            </div>
            <Show when={progress().totalBytes > 0}>
              <div class="muted-xs">
                {formatBytes(progress().transferredBytes)} / {formatBytes(progress().totalBytes)}
              </div>
            </Show>
          </div>
        </Show>

        <Show when={receivedArchive()}>
          {(archive) => (
            <form class="form-stack" onSubmit={(e) => void handleDecryptAndMount(e)}>
              <div class="alert alert-success">
                Received {formatBytes(archive().encryptedBytes.byteLength)}. Enter the
                passphrase to finish importing.
              </div>
              <Show when={decryptError()}>
                <div class="alert alert-error">{decryptError()}</div>
              </Show>
              <input
                type="password"
                placeholder="Transfer passphrase"
                value={decryptPassphrase()}
                onInput={(e) => setDecryptPassphrase(e.currentTarget.value)}
                required
                autofocus
              />
              <div class="row-actions">
                <button type="submit" class="btn btn-primary" disabled={decrypting()}>
                  {decrypting() ? 'Importing...' : 'Decrypt & import'}
                </button>
                <button
                  type="button"
                  class="btn btn-ghost"
                  onClick={() => setReceivedArchive(null)}
                >
                  Discard
                </button>
              </div>
            </form>
          )}
        </Show>

        <Show when={role() === 'receive' && !receivedArchive()}>
          <Show
            when={signalingMode() === 'websocket'}
            fallback={
              <div class="form-stack">
                <label class="field">
                  <span>Paste offer token</span>
                  <textarea
                    rows={3}
                    placeholder="MSGSDP1:..."
                    value={manualOfferIn()}
                    onInput={(e) => setManualOfferIn(e.currentTarget.value)}
                  />
                </label>
                <button
                  type="button"
                  class="btn btn-primary"
                  onClick={() => void handleGenerateManualAnswer()}
                >
                  Create answer token
                </button>
                <Show when={manualAnswerOut()}>
                  <textarea rows={3} readOnly value={manualAnswerOut()} />
                  <button
                    type="button"
                    class="btn btn-secondary btn-sm"
                    onClick={() => void copyText(manualAnswerOut(), 'answer token')}
                  >
                    Copy answer token
                  </button>
                </Show>
              </div>
            }
          >
            <div class="receive-center">
              <Show
                when={receiverCode()}
                fallback={
                  <button
                    type="button"
                    class="btn btn-primary"
                    onClick={() => void handleStartWsReceiver()}
                  >
                    Generate pairing code
                  </button>
                }
              >
                <Show when={qrSvg()}>
                  <div class="qr-frame" innerHTML={qrSvg()} />
                </Show>
                <div class="big-code">{receiverCode()}</div>
                <div class="row-actions">
                  <button
                    type="button"
                    class="btn btn-secondary btn-sm"
                    onClick={() => void copyText(receiverCode(), 'code')}
                  >
                    Copy code
                  </button>
                  <button
                    type="button"
                    class="btn btn-ghost btn-sm"
                    onClick={() => void handleStartWsReceiver()}
                  >
                    New code
                  </button>
                </div>
              </Show>
            </div>
          </Show>
        </Show>

        <Show when={role() === 'send'}>
          <Show
            when={activeIdentity()}
            fallback={<p class="muted">Select an account to send.</p>}
          >
            {(identity) => (
              <div class="form-stack">
                <div class="inline-identity-note">
                  Sending <strong>{identity().displayName}</strong> ({identity().handle})
                </div>

                <Show
                  when={signalingMode() === 'websocket'}
                  fallback={
                    <div class="form-stack">
                      <label class="field">
                        <span>Passphrase</span>
                        <input
                          type="password"
                          placeholder="Choose a transfer passphrase"
                          value={senderPassphrase()}
                          onInput={(e) => setSenderPassphrase(e.currentTarget.value)}
                        />
                      </label>
                      <button
                        type="button"
                        class="btn btn-primary"
                        onClick={() => void handleGenerateManualOffer()}
                      >
                        Generate offer token
                      </button>
                      <Show when={manualOfferOut()}>
                        <textarea rows={3} readOnly value={manualOfferOut()} />
                        <button
                          type="button"
                          class="btn btn-secondary btn-sm"
                          onClick={() => void copyText(manualOfferOut(), 'offer token')}
                        >
                          Copy offer token
                        </button>
                        <textarea
                          rows={3}
                          placeholder="Paste answer token"
                          value={manualAnswerIn()}
                          onInput={(e) => setManualAnswerIn(e.currentTarget.value)}
                        />
                        <button
                          type="button"
                          class="btn btn-primary"
                          onClick={() => void handleApplyManualAnswer()}
                          disabled={!manualAnswerIn().trim()}
                        >
                          Connect & send
                        </button>
                      </Show>
                    </div>
                  }
                >
                  <form class="form-stack" onSubmit={(e) => void handleStartWsSender(e)}>
                    <label class="field">
                      <span>Pairing code</span>
                      <input
                        type="text"
                        placeholder="e.g. 739-204"
                        value={senderInputCode()}
                        onInput={(e) => setSenderInputCode(e.currentTarget.value)}
                        required
                      />
                    </label>

                    <label class="field">
                      <span>Passphrase</span>
                      <input
                        type="password"
                        placeholder="Enter on the other device to decrypt"
                        value={senderPassphrase()}
                        onInput={(e) => setSenderPassphrase(e.currentTarget.value)}
                        required
                      />
                    </label>

                    <div class="row-actions">
                      <button
                        type="submit"
                        class="btn btn-primary"
                        disabled={Boolean(activeController())}
                      >
                        Send account
                      </button>
                      <Show when={activeController()}>
                        <button
                          type="button"
                          class="btn btn-ghost"
                          onClick={resetTransferState}
                        >
                          Cancel
                        </button>
                      </Show>
                    </div>
                  </form>
                </Show>
              </div>
            )}
          </Show>
        </Show>

        <details class="more-options">
          <summary>Advanced</summary>
          <div class="more-options-body">
            <div class="row-actions">
              <button
                type="button"
                class="btn btn-xs"
                classList={{
                  'btn-secondary': signalingMode() === 'websocket',
                  'btn-ghost': signalingMode() !== 'websocket',
                }}
                onClick={() => {
                  resetTransferState();
                  setSignalingMode('websocket');
                }}
              >
                Pairing code
              </button>
              <button
                type="button"
                class="btn btn-xs"
                classList={{
                  'btn-secondary': signalingMode() === 'manual-sdp',
                  'btn-ghost': signalingMode() !== 'manual-sdp',
                }}
                onClick={() => {
                  resetTransferState();
                  setSignalingMode('manual-sdp');
                }}
              >
                Manual SDP
              </button>
            </div>

            <div class="row-actions">
              <label class="inline-select">
                <span>Chunk size</span>
                <select
                  value={String(chunkSize())}
                  onChange={(e) => setChunkSize(Number(e.currentTarget.value))}
                >
                  <option value={String(16 * 1024)}>16 KB</option>
                  <option value={String(32 * 1024)}>32 KB</option>
                  <option value={String(64 * 1024)}>64 KB</option>
                </select>
              </label>

              <label class="check-line">
                <input
                  type="checkbox"
                  checked={usePublicStun()}
                  onChange={(e) => setUsePublicStun(e.currentTarget.checked)}
                />
                <span>Use STUN</span>
              </label>
            </div>
          </div>
        </details>
      </div>
    </div>
  );
}
