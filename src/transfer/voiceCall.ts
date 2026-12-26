import { getIceServers } from './iceServers';

export type VoiceCallStatus =
  | 'idle'
  | 'calling'
  | 'ringing'
  | 'connecting'
  | 'connected';

export interface VoiceCallSnapshot {
  status: VoiceCallStatus;
  peerCode: string | null;
  peerName: string | null;
  muted: boolean;
  audioBlocked: boolean;
  startedAt: number | null;
}

export type CallSignalPayload =
  | {
      kind: 'offer';
      callId: string;
      fromName: string;
      sdp: RTCSessionDescriptionInit;
    }
  | {
      kind: 'answer';
      callId: string;
      sdp: RTCSessionDescriptionInit;
    }
  | {
      kind: 'ice';
      callId: string;
      candidate: RTCIceCandidateInit;
    }
  | {
      kind: 'hangup';
      callId: string;
    }
  | {
      kind: 'reject';
      callId: string;
    };

/**
 * 1-to-1 DTLS-SRTP end-to-end encrypted WebRTC voice call manager.
 * Uses Cloudflare Realtime TURN (when configured on the relay) + STUN fallback.
 */
export class VoiceCallManager {
  private pc: RTCPeerConnection | null = null;
  private localStream: MediaStream | null = null;
  private remoteAudio: HTMLAudioElement | null = null;
  private pendingOffer: {
    callId: string;
    fromCode: string;
    fromName: string;
    sdp: RTCSessionDescriptionInit;
  } | null = null;
  private pendingIce: RTCIceCandidateInit[] = [];
  private activeCallId: string | null = null;
  private disconnectGraceTimer: ReturnType<typeof setTimeout> | null = null;
  private ringTimeoutTimer: ReturnType<typeof setTimeout> | null = null;

  private state: VoiceCallSnapshot = {
    status: 'idle',
    peerCode: null,
    peerName: null,
    muted: false,
    audioBlocked: false,
    startedAt: null,
  };

  private sendSignal: (toCode: string, payload: CallSignalPayload) => boolean;
  private onStateChange: (snapshot: VoiceCallSnapshot) => void;
  private onNotice: (kind: 'info' | 'error', text: string) => void;

  constructor(options: {
    sendSignal: (toCode: string, payload: CallSignalPayload) => boolean;
    onStateChange: (snapshot: VoiceCallSnapshot) => void;
    onNotice: (kind: 'info' | 'error', text: string) => void;
  }) {
    this.sendSignal = options.sendSignal;
    this.onStateChange = options.onStateChange;
    this.onNotice = options.onNotice;
  }

  private emit(patch: Partial<VoiceCallSnapshot>) {
    this.state = { ...this.state, ...patch };
    this.onStateChange({ ...this.state });
  }

  private clearTimers() {
    if (this.disconnectGraceTimer) {
      clearTimeout(this.disconnectGraceTimer);
      this.disconnectGraceTimer = null;
    }
    if (this.ringTimeoutTimer) {
      clearTimeout(this.ringTimeoutTimer);
      this.ringTimeoutTimer = null;
    }
  }

  private ensureAudioElement(): HTMLAudioElement {
    if (!this.remoteAudio) {
      const audio = document.createElement('audio');
      audio.autoplay = true;
      audio.setAttribute('playsinline', 'true');
      audio.style.display = 'none';
      if (typeof document !== 'undefined' && document.body) {
        document.body.appendChild(audio);
      }
      this.remoteAudio = audio;
    }
    return this.remoteAudio;
  }

  /**
   * Unlock/prime audio playback synchronously inside a user click gesture
   * so iOS Safari and mobile Chrome allow remote WebRTC audio when ontrack fires.
   */
  private primeAudioElement() {
    if (typeof document === 'undefined') return;
    const audio = this.ensureAudioElement();
    audio.muted = false;
    void audio.play().catch(() => {
      // Expected before srcObject is attached
    });
  }

  public async resumeAudio() {
    if (!this.remoteAudio) return;
    try {
      this.remoteAudio.muted = false;
      await this.remoteAudio.play();
      this.emit({ audioBlocked: false });
    } catch {
      this.onNotice('error', 'Browser blocked audio playback. Check device volume or permissions.');
    }
  }

  private markConnected() {
    if (this.disconnectGraceTimer) {
      clearTimeout(this.disconnectGraceTimer);
      this.disconnectGraceTimer = null;
    }
    if (this.ringTimeoutTimer) {
      clearTimeout(this.ringTimeoutTimer);
      this.ringTimeoutTimer = null;
    }
    if (this.state.status !== 'connected') {
      this.emit({
        status: 'connected',
        startedAt: this.state.startedAt ?? Date.now(),
      });
    }
  }

  private scheduleDisconnectCheck(pc: RTCPeerConnection) {
    if (this.disconnectGraceTimer) return;
    this.disconnectGraceTimer = setTimeout(() => {
      this.disconnectGraceTimer = null;
      if (this.pc !== pc || this.state.status === 'idle') return;
      if (
        pc.connectionState === 'disconnected' ||
        pc.connectionState === 'failed' ||
        pc.iceConnectionState === 'disconnected' ||
        pc.iceConnectionState === 'failed'
      ) {
        this.onNotice('info', 'Voice call disconnected.');
        this.reset();
      }
    }, 6000);
  }

  private async setupPeerConnection(peerCode: string, callId: string): Promise<RTCPeerConnection> {
    const iceServers = await getIceServers(true);
    const pc = new RTCPeerConnection({ iceServers });

    pc.onicecandidate = (ev) => {
      if (ev.candidate && this.activeCallId === callId) {
        this.sendSignal(peerCode, {
          kind: 'ice',
          callId,
          candidate: ev.candidate.toJSON(),
        });
      }
    };

    pc.ontrack = (ev) => {
      const stream = ev.streams[0] ?? new MediaStream([ev.track]);
      const audio = this.ensureAudioElement();
      audio.srcObject = stream;
      audio.muted = false;
      void audio
        .play()
        .then(() => {
          if (this.state.audioBlocked) {
            this.emit({ audioBlocked: false });
          }
        })
        .catch(() => {
          this.emit({ audioBlocked: true });
          this.onNotice('info', 'Tap "Enable audio" in the call bar to hear the other person.');
        });
    };

    pc.oniceconnectionstatechange = () => {
      if (this.pc !== pc) return;
      const iceState = pc.iceConnectionState;
      if (iceState === 'connected' || iceState === 'completed') {
        this.markConnected();
      } else if (iceState === 'disconnected') {
        this.scheduleDisconnectCheck(pc);
      } else if (iceState === 'failed') {
        if (this.state.status !== 'idle') {
          this.onNotice(
            'error',
            'Call failed to connect (network firewall/NAT blocked P2P — TURN relay may be needed).'
          );
          this.reset();
        }
      }
    };

    pc.onconnectionstatechange = () => {
      if (this.pc !== pc) return;
      if (pc.connectionState === 'connected') {
        this.markConnected();
      } else if (pc.connectionState === 'disconnected') {
        this.scheduleDisconnectCheck(pc);
      } else if (pc.connectionState === 'failed') {
        if (this.state.status !== 'idle') {
          this.onNotice(
            'error',
            'Call failed to connect (network firewall/NAT blocked P2P — TURN relay may be needed).'
          );
          this.reset();
        }
      } else if (pc.connectionState === 'closed') {
        if (this.state.status !== 'idle') {
          this.onNotice('info', 'Voice call ended.');
          this.reset();
        }
      }
    };

    this.pc = pc;
    return pc;
  }

  public async startCall(peerCode: string, peerName: string, ownDisplayName: string) {
    if (this.state.status !== 'idle') {
      this.onNotice('error', 'Already in a call.');
      return;
    }

    if (typeof navigator === 'undefined' || !navigator.mediaDevices?.getUserMedia) {
      this.onNotice('error', 'Microphone access is not available in this browser.');
      return;
    }

    this.primeAudioElement();

    let stream: MediaStream;
    try {
      stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    } catch (err) {
      const e = err as { name?: string; message?: string };
      if (e?.name === 'NotFoundError') {
        this.onNotice('error', 'No microphone found on this device.');
      } else if (e?.name === 'NotReadableError') {
        this.onNotice('error', 'Microphone is busy (in use by another app).');
      } else if (e?.name === 'NotAllowedError' || e?.name === 'PermissionDeniedError') {
        this.onNotice(
          'error',
          'Microphone blocked — allow microphone access in your browser site settings.'
        );
      } else {
        this.onNotice('error', `Microphone error: ${e?.name || e?.message || 'unknown'}`);
      }
      return;
    }

    const callId = `call_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
    this.activeCallId = callId;
    this.localStream = stream;
    this.pendingIce = [];

    this.emit({
      status: 'calling',
      peerCode,
      peerName,
      muted: false,
      startedAt: null,
    });

    try {
      const pc = await this.setupPeerConnection(peerCode, callId);
      for (const track of stream.getTracks()) {
        pc.addTrack(track, stream);
      }

      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);

      const sent = this.sendSignal(peerCode, {
        kind: 'offer',
        callId,
        fromName: ownDisplayName,
        sdp: { type: offer.type, sdp: offer.sdp },
      });

      if (!sent) {
        this.onNotice('error', 'Relay is offline — cannot place call.');
        this.reset();
        return;
      }

      this.ringTimeoutTimer = setTimeout(() => {
        if (this.activeCallId === callId && this.state.status === 'calling') {
          this.onNotice('info', `No answer from ${peerName}.`);
          this.hangup();
        }
      }, 45_000);
    } catch (err) {
      this.onNotice('error', err instanceof Error ? err.message : 'Failed to start call.');
      this.reset();
    }
  }

  public async acceptIncomingCall() {
    if (this.state.status !== 'ringing' || !this.pendingOffer) return;
    const incoming = this.pendingOffer;
    this.pendingOffer = null;

    this.primeAudioElement();

    let stream: MediaStream;
    try {
      stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    } catch (err) {
      const e = err as { name?: string; message?: string };
      const msg =
        e?.name === 'NotAllowedError' || e?.name === 'PermissionDeniedError'
          ? 'Microphone blocked — allow microphone access in your browser site settings.'
          : `Microphone error: ${e?.name || e?.message || 'denied'}`;
      this.onNotice('error', msg);
      this.sendSignal(incoming.fromCode, { kind: 'reject', callId: incoming.callId });
      this.reset();
      return;
    }

    this.activeCallId = incoming.callId;
    this.localStream = stream;
    this.emit({ status: 'connecting', muted: false });

    try {
      const pc = await this.setupPeerConnection(incoming.fromCode, incoming.callId);
      for (const track of stream.getTracks()) {
        pc.addTrack(track, stream);
      }

      await pc.setRemoteDescription(incoming.sdp);
      for (const cand of this.pendingIce.splice(0)) {
        await pc.addIceCandidate(cand);
      }

      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);

      this.sendSignal(incoming.fromCode, {
        kind: 'answer',
        callId: incoming.callId,
        sdp: { type: answer.type, sdp: answer.sdp },
      });
    } catch (err) {
      this.onNotice('error', err instanceof Error ? err.message : 'Failed to answer call.');
      this.reset();
    }
  }

  public rejectIncomingCall() {
    if (this.pendingOffer) {
      this.sendSignal(this.pendingOffer.fromCode, {
        kind: 'reject',
        callId: this.pendingOffer.callId,
      });
    }
    this.reset();
  }

  public hangup() {
    if (this.state.peerCode && this.activeCallId) {
      this.sendSignal(this.state.peerCode, {
        kind: 'hangup',
        callId: this.activeCallId,
      });
    }
    this.reset();
  }

  public toggleMute() {
    if (!this.localStream) return;
    const nextMuted = !this.state.muted;
    for (const track of this.localStream.getAudioTracks()) {
      track.enabled = !nextMuted;
    }
    this.emit({ muted: nextMuted });
  }

  public handleUnavailable() {
    if (this.state.status === 'calling') {
      this.onNotice('info', `${this.state.peerName ?? 'User'} is offline.`);
      this.reset();
    }
  }

  public async handleSignal(fromCode: string, payload: CallSignalPayload) {
    if (payload.kind === 'offer') {
      if (this.state.status !== 'idle') {
        this.sendSignal(fromCode, { kind: 'reject', callId: payload.callId });
        return;
      }
      this.activeCallId = payload.callId;
      this.pendingIce = [];
      this.pendingOffer = {
        callId: payload.callId,
        fromCode,
        fromName: payload.fromName || fromCode,
        sdp: payload.sdp,
      };
      this.emit({
        status: 'ringing',
        peerCode: fromCode,
        peerName: payload.fromName || fromCode,
        muted: false,
        startedAt: null,
      });
      return;
    }

    if (this.activeCallId && payload.callId !== this.activeCallId) {
      return;
    }

    if (payload.kind === 'answer' && this.pc && this.state.status === 'calling') {
      if (this.ringTimeoutTimer) {
        clearTimeout(this.ringTimeoutTimer);
        this.ringTimeoutTimer = null;
      }
      try {
        this.emit({ status: 'connecting' });
        await this.pc.setRemoteDescription(payload.sdp);
        for (const cand of this.pendingIce.splice(0)) {
          await this.pc.addIceCandidate(cand);
        }
      } catch (err) {
        this.onNotice(
          'error',
          err instanceof Error ? `Call setup failed: ${err.message}` : 'Call setup failed.'
        );
        this.reset();
      }
      return;
    }

    if (payload.kind === 'ice') {
      if (this.pc && this.pc.remoteDescription) {
        try {
          await this.pc.addIceCandidate(payload.candidate);
        } catch {
          // ignore
        }
      } else {
        this.pendingIce.push(payload.candidate);
      }
      return;
    }

    if (payload.kind === 'reject') {
      this.onNotice('info', `${this.state.peerName ?? 'User'} declined the call.`);
      this.reset();
      return;
    }

    if (payload.kind === 'hangup') {
      this.onNotice('info', 'Voice call ended.');
      this.reset();
    }
  }

  public reset() {
    this.clearTimers();
    this.activeCallId = null;
    this.pendingOffer = null;
    this.pendingIce = [];

    if (this.pc) {
      try {
        this.pc.close();
      } catch {
        // ignore
      }
      this.pc = null;
    }

    if (this.localStream) {
      for (const track of this.localStream.getTracks()) {
        track.stop();
      }
      this.localStream = null;
    }

    if (this.remoteAudio) {
      this.remoteAudio.pause();
      this.remoteAudio.srcObject = null;
    }

    this.emit({
      status: 'idle',
      peerCode: null,
      peerName: null,
      muted: false,
      audioBlocked: false,
      startedAt: null,
    });
  }
}
