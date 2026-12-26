import { createEffect, createSignal, onCleanup, Show } from 'solid-js';
import {
  acceptVoiceCallAction,
  hangupVoiceCallAction,
  rejectVoiceCallAction,
  resumeVoiceAudioAction,
  toggleVoiceMuteAction,
  voiceCallState,
} from '../state/appStore';

function formatElapsed(sec: number): string {
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return `${m}:${String(s).padStart(2, '0')}`;
}

export function CallBar() {
  const [elapsed, setElapsed] = createSignal(0);

  createEffect(() => {
    const snap = voiceCallState();
    if (snap.status !== 'connected' || !snap.startedAt) {
      setElapsed(0);
      return;
    }
    const start = snap.startedAt;
    setElapsed(Math.max(0, Math.floor((Date.now() - start) / 1000)));
    const timer = setInterval(() => {
      setElapsed(Math.max(0, Math.floor((Date.now() - start) / 1000)));
    }, 1000);
    onCleanup(() => clearInterval(timer));
  });

  return (
    <Show when={voiceCallState().status !== 'idle'}>
      <div
        class="call-bar"
        classList={{
          ringing: voiceCallState().status === 'ringing',
          connected: voiceCallState().status === 'connected',
        }}
      >
        <div class="call-bar-info">
          <span class="call-pulse" />
          <strong>{voiceCallState().peerName ?? 'Unknown'}</strong>
          <span class="muted-xs">
            {voiceCallState().status === 'ringing'
              ? 'Incoming voice call...'
              : voiceCallState().status === 'calling'
                ? 'Calling...'
                : voiceCallState().status === 'connecting'
                  ? 'Connecting...'
                  : formatElapsed(elapsed())}
          </span>
        </div>

        <div class="row-actions">
          <Show
            when={voiceCallState().status === 'ringing'}
            fallback={
              <>
                <Show when={voiceCallState().audioBlocked}>
                  <button
                    type="button"
                    class="btn btn-accept btn-xs"
                    onClick={() => void resumeVoiceAudioAction()}
                  >
                    Enable audio
                  </button>
                </Show>
                <button
                  type="button"
                  class="btn btn-secondary btn-xs"
                  onClick={toggleVoiceMuteAction}
                >
                  {voiceCallState().muted ? 'Unmute' : 'Mute'}
                </button>
                <button
                  type="button"
                  class="btn btn-danger btn-xs"
                  onClick={hangupVoiceCallAction}
                >
                  Hang up
                </button>
              </>
            }
          >
            <button
              type="button"
              class="btn btn-accept btn-xs"
              onClick={() => void acceptVoiceCallAction()}
            >
              Accept
            </button>
            <button
              type="button"
              class="btn btn-danger btn-xs"
              onClick={rejectVoiceCallAction}
            >
              Decline
            </button>
          </Show>
        </div>
      </div>
    </Show>
  );
}
