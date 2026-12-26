import { createSignal, For, onCleanup, Show } from 'solid-js';
import { base64ToBytes, toArrayBuffer } from '../crypto/encoding';
import type { ChatAttachment } from '../storage/types';
import {
  activeIdentity,
  addGroupMemberAction,
  chats,
  createGroupChatAction,
  createNewChatThread,
  deleteChatThreadAction,
  deleteMessageAction,
  generateGroupInviteCode,
  joinGroupByInviteCodeAction,
  leaveGroupAction,
  messages,
  openOrCreateDirectChatAction,
  removeGroupMemberAction,
  resyncGroupAction,
  seedSampleChatsAction,
  selectChatThread,
  selectedChat,
  selectedChatId,
  sendChatMessageAction,
  sendFileAttachmentAction,
  showToast,
  startVoiceCallAction,
  voiceCallState,
} from '../state/appStore';

function formatTime(ts: number): string {
  return new Date(ts).toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
  });
}

function formatDuration(seconds: number): string {
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  return `${m}:${String(s).padStart(2, '0')}`;
}

function formatFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function normalizeCode(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9]/g, '').toUpperCase();
}

function isImageAttachment(att: ChatAttachment): boolean {
  return Boolean(att.dataBase64 && att.mimeType.startsWith('image/'));
}

function isAudioAttachment(att: ChatAttachment): boolean {
  return Boolean(att.dataBase64 && att.mimeType.startsWith('audio/'));
}

function triggerAttachmentDownload(att: ChatAttachment) {
  if (!att.dataBase64) return;
  const bytes = base64ToBytes(att.dataBase64);
  const blob = new Blob([toArrayBuffer(bytes)], {
    type: att.mimeType || 'application/octet-stream',
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = att.fileName;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const CANNED_REPLIES = [
  'Got it — verified locally.',
  'Sounds good!',
  'Message received with zero cloud storage.',
  'Nice, try exporting a backup or sending over P2P.',
];

export function ChatWorkspace() {
  const [draft, setDraft] = createSignal('');
  const [sendingFile, setSendingFile] = createSignal(false);
  const [showNewChatForm, setShowNewChatForm] = createSignal(false);
  const [newChatMode, setNewChatMode] = createSignal<'direct' | 'group' | 'join'>('direct');
  const [newPeerName, setNewPeerName] = createSignal('');
  const [newPeerCode, setNewPeerCode] = createSignal('');

  // Mobile chat pane toggle: false = show chat list, true = show open conversation
  const [mobileShowMessages, setMobileShowMessages] = createSignal(false);

  // Group / peer info drawer state
  const [showGroupInfo, setShowGroupInfo] = createSignal(false);
  const [showPeerInfo, setShowPeerInfo] = createSignal(false);
  const [addMemberCode, setAddMemberCode] = createSignal('');
  const [groupBusy, setGroupBusy] = createSignal(false);

  // Voice message recorder state
  const [isRecording, setIsRecording] = createSignal(false);
  const [recordSeconds, setRecordSeconds] = createSignal(0);
  let mediaRecorder: MediaRecorder | null = null;
  let recordingChunks: BlobPart[] = [];
  let recordTimer: ReturnType<typeof setInterval> | null = null;
  let recordStream: MediaStream | null = null;
  let discardOnStop = false;

  let fileInputRef: HTMLInputElement | undefined;

  const stopRecordingResources = () => {
    if (recordTimer) {
      clearInterval(recordTimer);
      recordTimer = null;
    }
    if (recordStream) {
      for (const track of recordStream.getTracks()) {
        track.stop();
      }
      recordStream = null;
    }
    mediaRecorder = null;
    setIsRecording(false);
    setRecordSeconds(0);
  };

  onCleanup(() => {
    discardOnStop = true;
    if (mediaRecorder && mediaRecorder.state !== 'inactive') {
      try {
        mediaRecorder.stop();
      } catch {
        // ignore
      }
    }
    stopRecordingResources();
  });

  const handleStartVoiceRecording = async () => {
    if (typeof navigator === 'undefined' || !navigator.mediaDevices?.getUserMedia) {
      showToast('error', 'Voice recording is not supported in this browser.');
      return;
    }
    if (typeof MediaRecorder === 'undefined') {
      showToast('error', 'MediaRecorder API is not supported in this browser.');
      return;
    }

    let stream: MediaStream;
    try {
      stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    } catch (err) {
      stopRecordingResources();
      const e = err as { name?: string; message?: string };
      if (e?.name === 'NotFoundError') {
        showToast('error', 'No microphone found on this device.');
      } else if (e?.name === 'NotReadableError') {
        showToast('error', 'Microphone is busy (in use by another app).');
      } else if (e?.name === 'NotAllowedError' || e?.name === 'PermissionDeniedError') {
        showToast(
          'error',
          'Microphone blocked — allow microphone in your browser site settings for messaging.noohabdulaal.com.'
        );
      } else {
        showToast('error', `Microphone error: ${e?.name || e?.message || 'unknown'}`);
      }
      return;
    }

    try {
      recordStream = stream;
      recordingChunks = [];
      discardOnStop = false;

      const preferredTypes = [
        'audio/webm;codecs=opus',
        'audio/webm',
        'audio/mp4',
        'audio/aac',
      ];
      let recorder: MediaRecorder | null = null;
      let chosenMime = '';
      for (const candidate of preferredTypes) {
        if (typeof MediaRecorder.isTypeSupported === 'function' && MediaRecorder.isTypeSupported(candidate)) {
          try {
            recorder = new MediaRecorder(stream, { mimeType: candidate });
            chosenMime = candidate;
            break;
          } catch {
            // try next codec
          }
        }
      }
      if (!recorder) {
        recorder = new MediaRecorder(stream);
      }

      mediaRecorder = recorder;

      recorder.ondataavailable = (ev) => {
        if (ev.data && ev.data.size > 0) {
          recordingChunks.push(ev.data);
        }
      };

      recorder.onstop = () => {
        const shouldDiscard = discardOnStop;
        const chunks = recordingChunks;
        const finalMime = recorder!.mimeType || chosenMime || 'audio/webm';
        stopRecordingResources();

        if (shouldDiscard || chunks.length === 0) return;

        const ext = finalMime.includes('mp4') || finalMime.includes('aac') ? 'm4a' : 'webm';
        const blob = new Blob(chunks, { type: finalMime });
        const voiceFile = new File([blob], `voice-${Date.now()}.${ext}`, {
          type: finalMime.split(';')[0] || 'audio/webm',
        });

        setSendingFile(true);
        void sendFileAttachmentAction(voiceFile)
          .catch((err) => {
            showToast('error', err instanceof Error ? err.message : String(err));
          })
          .finally(() => setSendingFile(false));
      };

      recorder.start();
      setIsRecording(true);
      setRecordSeconds(0);
      recordTimer = setInterval(() => {
        setRecordSeconds((s) => s + 1);
      }, 1000);
    } catch (err) {
      stopRecordingResources();
      const e = err as { name?: string; message?: string };
      showToast('error', `Voice recording failed: ${e?.message || e?.name || 'unsupported'}`);
    }
  };

  const handleFinishRecording = (send: boolean) => {
    discardOnStop = !send;
    if (mediaRecorder && mediaRecorder.state !== 'inactive') {
      mediaRecorder.stop();
    } else {
      stopRecordingResources();
    }
  };

  const handleCreateChat = async (e: SubmitEvent) => {
    e.preventDefault();
    try {
      if (newChatMode() === 'join') {
        await joinGroupByInviteCodeAction(newPeerCode());
      } else if (newChatMode() === 'group') {
        await createGroupChatAction(newPeerName(), newPeerCode());
      } else {
        await createNewChatThread(newPeerName(), newPeerCode());
      }
      setNewPeerName('');
      setNewPeerCode('');
      setShowNewChatForm(false);
      setMobileShowMessages(true);
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : String(err));
    }
  };

  const handleCopyGroupInvite = async (groupId: string) => {
    try {
      const code = await generateGroupInviteCode(groupId);
      await navigator.clipboard.writeText(code);
      showToast('success', 'Copied group invite code');
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : String(err));
    }
  };

  const handleSend = async (e: SubmitEvent) => {
    e.preventDefault();
    const text = draft();
    if (!text.trim()) return;
    setDraft('');
    await sendChatMessageAction(text, 'self');
  };

  const handleFilePicked = async (e: Event) => {
    const input = e.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    input.value = '';
    if (!file) return;

    setSendingFile(true);
    try {
      await sendFileAttachmentAction(file);
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : String(err));
    } finally {
      setSendingFile(false);
    }
  };

  const handleSimulateReply = async () => {
    const pick =
      CANNED_REPLIES[Math.floor(Math.random() * CANNED_REPLIES.length)];
    await sendChatMessageAction(pick, 'peer');
  };

  const isCurrentUserGroupAdmin = () => {
    const chat = selectedChat();
    const id = activeIdentity();
    if (!chat?.isGroup || !id) return false;
    const admins = (chat.groupAdmins ?? []).map(normalizeCode);
    if (admins.length === 0) return true;
    return admins.includes(normalizeCode(id.friendCode));
  };

  const handleAddGroupMember = async (e: SubmitEvent) => {
    e.preventDefault();
    const chat = selectedChat();
    if (!chat?.isGroup || !addMemberCode().trim()) return;
    setGroupBusy(true);
    try {
      await addGroupMemberAction(chat.id, addMemberCode());
      setAddMemberCode('');
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : String(err));
    } finally {
      setGroupBusy(false);
    }
  };

  const handleRemoveGroupMember = async (memberCode: string) => {
    const chat = selectedChat();
    if (!chat?.isGroup) return;
    setGroupBusy(true);
    try {
      await removeGroupMemberAction(chat.id, memberCode);
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : String(err));
    } finally {
      setGroupBusy(false);
    }
  };

  return (
    <div
      class="chat-layout"
      classList={{ 'mobile-in-chat': mobileShowMessages() && Boolean(selectedChat()) }}
    >
      <div class="chat-list-pane">
        <div class="pane-header">
          <h3>Chats</h3>
          <button
            type="button"
            class="btn btn-ghost btn-xs"
            onClick={() => setShowNewChatForm((v) => !v)}
          >
            {showNewChatForm() ? 'Close' : '+ New'}
          </button>
        </div>

        <Show when={showNewChatForm()}>
          <form class="inline-new-chat" onSubmit={(e) => void handleCreateChat(e)}>
            <div class="segmented-group full-seg-3">
              <button
                type="button"
                class="seg-btn"
                classList={{ active: newChatMode() === 'direct' }}
                onClick={() => setNewChatMode('direct')}
              >
                Direct
              </button>
              <button
                type="button"
                class="seg-btn"
                classList={{ active: newChatMode() === 'group' }}
                onClick={() => setNewChatMode('group')}
              >
                Group
              </button>
              <button
                type="button"
                class="seg-btn"
                classList={{ active: newChatMode() === 'join' }}
                onClick={() => setNewChatMode('join')}
              >
                Join
              </button>
            </div>
            <Show when={newChatMode() !== 'join'}>
              <input
                type="text"
                placeholder={newChatMode() === 'group' ? 'Group name' : 'Name'}
                value={newPeerName()}
                onInput={(e) => setNewPeerName(e.currentTarget.value)}
                required
              />
            </Show>
            <input
              type="text"
              placeholder={
                newChatMode() === 'join'
                  ? 'Paste GRP1:... invite code'
                  : newChatMode() === 'group'
                    ? 'Member codes (comma-separated)'
                    : 'Friend code (e.g. K7M4-P9X2-B6TQ)'
              }
              value={newPeerCode()}
              onInput={(e) => setNewPeerCode(e.currentTarget.value)}
              required={newChatMode() !== 'direct'}
            />
            <button type="submit" class="btn btn-primary btn-sm">
              {newChatMode() === 'join'
                ? 'Join group'
                : newChatMode() === 'group'
                  ? 'Create group'
                  : 'Start chat'}
            </button>
          </form>
        </Show>

        <div class="thread-list">
          <Show
            when={chats().length > 0}
            fallback={
              <div class="empty-threads">
                <p class="muted">No chats yet</p>
                <button
                  type="button"
                  class="btn btn-secondary btn-sm"
                  onClick={() => void seedSampleChatsAction()}
                >
                  Add sample chats
                </button>
              </div>
            }
          >
            <For each={chats()}>
              {(chat) => (
                <button
                  type="button"
                  class="thread-item"
                  classList={{ active: selectedChatId() === chat.id }}
                  onClick={() => {
                    setShowGroupInfo(false);
                    setShowPeerInfo(false);
                    setMobileShowMessages(true);
                    void selectChatThread(chat.id);
                  }}
                >
                  <div
                    class="avatar avatar-sm"
                    style={{ 'background-color': chat.avatarColor }}
                  >
                    <Show
                      when={!chat.isGroup && chat.peerAvatarDataUrl}
                      fallback={chat.peerName.slice(0, 2).toUpperCase()}
                    >
                      {(src) => (
                        <img class="avatar-img" src={src()} alt={chat.peerName} />
                      )}
                    </Show>
                  </div>
                  <div class="thread-item-body">
                    <div class="thread-item-top">
                      <span class="thread-name">{chat.peerName}</span>
                      <span class="thread-time">{formatTime(chat.updatedAt)}</span>
                    </div>
                    <div class="thread-preview">{chat.lastMessagePreview}</div>
                  </div>
                </button>
              )}
            </For>
          </Show>
        </div>
      </div>

      <div class="chat-messages-pane">
        <Show
          when={selectedChat()}
          fallback={
            <div class="center-stage">
              <p class="muted">Select a chat or start a new conversation.</p>
            </div>
          }
        >
          {(chat) => (
            <>
              <div class="chat-stage-header">
                <div class="chat-peer-summary">
                  <button
                    type="button"
                    class="btn btn-ghost btn-back mobile-only"
                    onClick={() => setMobileShowMessages(false)}
                    aria-label="Back to chats"
                  >
                    ←
                  </button>
                  <div
                    class="avatar avatar-sm"
                    style={{ 'background-color': chat().avatarColor }}
                  >
                    <Show
                      when={!chat().isGroup && chat().peerAvatarDataUrl}
                      fallback={chat().peerName.slice(0, 2).toUpperCase()}
                    >
                      {(src) => (
                        <img class="avatar-img" src={src()} alt={chat().peerName} />
                      )}
                    </Show>
                  </div>
                  <div>
                    <div class="chat-peer-name">{chat().peerName}</div>
                    <div class="muted-xs">
                      <Show
                        when={chat().isGroup}
                        fallback={
                          <button
                            type="button"
                            class="link-btn muted-xs"
                            onClick={() => setShowPeerInfo((v) => !v)}
                          >
                            {chat().peerStatusText
                              ? `${chat().peerStatusText} · #${chat().peerFriendCode}`
                              : `#${chat().peerFriendCode}`}
                          </button>
                        }
                      >
                        <button
                          type="button"
                          class="link-btn muted-xs"
                          onClick={() => setShowGroupInfo((v) => !v)}
                        >
                          {chat().groupMembers?.length ?? 1} members ·{' '}
                          {showGroupInfo() ? 'Hide' : 'Manage'}
                        </button>
                      </Show>
                    </div>
                  </div>
                </div>

                <div class="row-actions">
                  <Show when={!chat().isGroup}>
                    <button
                      type="button"
                      class="btn btn-ghost btn-xs"
                      disabled={voiceCallState().status !== 'idle'}
                      onClick={() =>
                        void startVoiceCallAction(chat().peerFriendCode, chat().peerName)
                      }
                      title="Start encrypted voice call"
                    >
                      📞 Call
                    </button>
                    <button
                      type="button"
                      class="btn btn-ghost btn-xs"
                      onClick={() => void handleSimulateReply()}
                    >
                      Simulate reply
                    </button>
                  </Show>
                  <Show when={chat().isGroup}>
                    <button
                      type="button"
                      class="btn btn-ghost btn-xs"
                      onClick={() => setShowGroupInfo((v) => !v)}
                    >
                      Members
                    </button>
                  </Show>
                  <button
                    type="button"
                    class="btn btn-ghost btn-xs text-danger"
                    onClick={() => {
                      if (chat().isGroup) {
                        void leaveGroupAction(chat().id);
                      } else {
                        void deleteChatThreadAction(chat().id);
                      }
                    }}
                  >
                    {chat().isGroup ? 'Leave' : 'Delete'}
                  </button>
                </div>
              </div>

              <Show when={!chat().isGroup && showPeerInfo()}>
                <div class="group-drawer">
                  <div class="peer-info-row">
                    <div
                      class="avatar"
                      style={{ 'background-color': chat().avatarColor }}
                    >
                      <Show
                        when={chat().peerAvatarDataUrl}
                        fallback={chat().peerName.slice(0, 2).toUpperCase()}
                      >
                        {(src) => (
                          <img class="avatar-img" src={src()} alt={chat().peerName} />
                        )}
                      </Show>
                    </div>
                    <div class="peer-info-meta">
                      <strong>{chat().peerName}</strong>
                      <span class="muted-xs">
                        {chat().peerHandle} · #{chat().peerFriendCode}
                      </span>
                      <Show when={chat().peerStatusText}>
                        <span class="muted-xs">Status: {chat().peerStatusText}</span>
                      </Show>
                      <Show when={chat().peerBio}>
                        <span class="muted">{chat().peerBio}</span>
                      </Show>
                    </div>
                  </div>
                </div>
              </Show>

              <Show when={chat().isGroup && showGroupInfo()}>
                <div class="group-drawer">
                  <div class="group-members-list">
                    <For each={chat().groupMembers ?? []}>
                      {(member) => {
                        const isSelf = () =>
                          normalizeCode(member.friendCode) ===
                          normalizeCode(activeIdentity()?.friendCode ?? '');
                        const isAdmin = () =>
                          (chat().groupAdmins ?? [])
                            .map(normalizeCode)
                            .includes(normalizeCode(member.friendCode)) ||
                          Boolean(member.isAdmin);

                        return (
                          <div class="group-member-row">
                            <div class="group-member-info">
                              <span class="group-member-name">
                                {member.name}
                                {isSelf() ? ' (you)' : ''}
                              </span>
                              <span class="muted-xs mono">{member.friendCode}</span>
                              <Show when={isAdmin()}>
                                <span class="role-chip">Admin</span>
                              </Show>
                            </div>
                            <div class="row-actions">
                              <Show when={!isSelf()}>
                                <button
                                  type="button"
                                  class="btn btn-secondary btn-xs"
                                  onClick={() => {
                                    setShowGroupInfo(false);
                                    setMobileShowMessages(true);
                                    void openOrCreateDirectChatAction({
                                      friendCode: member.friendCode,
                                      name: member.name,
                                      handle: member.handle,
                                      avatarColor: member.avatarColor,
                                      avatarDataUrl: member.avatarDataUrl,
                                    });
                                  }}
                                >
                                  Message
                                </button>
                              </Show>
                              <Show when={isCurrentUserGroupAdmin() && !isSelf()}>
                                <button
                                  type="button"
                                  class="btn btn-ghost btn-xs text-danger"
                                  disabled={groupBusy()}
                                  onClick={() =>
                                    void handleRemoveGroupMember(member.friendCode)
                                  }
                                >
                                  Remove
                                </button>
                              </Show>
                            </div>
                          </div>
                        );
                      }}
                    </For>
                  </div>

                  <Show when={isCurrentUserGroupAdmin()}>
                    <form
                      class="inline-form"
                      onSubmit={(e) => void handleAddGroupMember(e)}
                    >
                      <input
                        type="text"
                        placeholder="Add member friend code..."
                        value={addMemberCode()}
                        onInput={(e) => setAddMemberCode(e.currentTarget.value)}
                      />
                      <button
                        type="submit"
                        class="btn btn-primary btn-xs"
                        disabled={groupBusy() || !addMemberCode().trim()}
                      >
                        Add
                      </button>
                      <button
                        type="button"
                        class="btn btn-secondary btn-xs"
                        disabled={groupBusy()}
                        onClick={() => void handleCopyGroupInvite(chat().id)}
                        title="Copy shareable GRP1 group invite code"
                      >
                        Copy code
                      </button>
                      <button
                        type="button"
                        class="btn btn-secondary btn-xs"
                        disabled={groupBusy()}
                        onClick={() => void resyncGroupAction(chat().id)}
                        title="Re-send group key and member list to everyone"
                      >
                        Resync
                      </button>
                    </form>
                  </Show>
                </div>
              </Show>

              <div class="messages-scroll">
                <For each={messages()}>
                  {(msg) => (
                      <div
                        class="message-row"
                        classList={{
                          outgoing: msg.sender === 'self',
                          incoming: msg.sender === 'peer',
                        }}
                      >
                        <div class="message-bubble">
                          <Show
                            when={chat().isGroup && msg.sender === 'peer' && msg.senderName}
                          >
                            <button
                              type="button"
                              class="group-sender-label group-sender-btn"
                              title="Direct message this person"
                              onClick={() => {
                                if (!msg.senderFriendCode) return;
                                setShowGroupInfo(false);
                                setMobileShowMessages(true);
                                void openOrCreateDirectChatAction({
                                  friendCode: msg.senderFriendCode,
                                  name: msg.senderName,
                                });
                              }}
                            >
                              {msg.senderName}
                            </button>
                          </Show>

                          <Show when={msg.attachment}>
                            {(att) => (
                              <div class="attachment-block">
                                <Show
                                  when={isImageAttachment(att())}
                                  fallback={
                                    <Show
                                      when={isAudioAttachment(att())}
                                      fallback={
                                        <div class="file-card">
                                          <div class="file-card-info">
                                            <span class="file-card-name">
                                              {att().fileName}
                                            </span>
                                            <span class="file-card-size">
                                              {formatFileSize(att().sizeBytes)}
                                            </span>
                                          </div>
                                          <Show
                                            when={att().dataBase64}
                                            fallback={
                                              <Show when={att().savedToDisk}>
                                                <span class="muted-xs">
                                                  {msg.sender === 'self'
                                                    ? 'Sent'
                                                    : 'Saved to downloads'}
                                                </span>
                                              </Show>
                                            }
                                          >
                                            <button
                                              type="button"
                                              class="btn btn-secondary btn-xs"
                                              onClick={() =>
                                                triggerAttachmentDownload(att())
                                              }
                                            >
                                              Download
                                            </button>
                                          </Show>
                                        </div>
                                      }
                                    >
                                      <audio
                                        class="voice-player"
                                        controls
                                        src={`data:${att().mimeType};base64,${att().dataBase64}`}
                                      />
                                    </Show>
                                  }
                                >
                                  <img
                                    class="attachment-image"
                                    src={`data:${att().mimeType};base64,${att().dataBase64}`}
                                    alt={att().fileName}
                                    onClick={() => triggerAttachmentDownload(att())}
                                    title="Click to download"
                                  />
                                </Show>
                              </div>
                            )}
                          </Show>

                          <Show when={msg.content}>
                            <div class="message-text">{msg.content}</div>
                          </Show>

                          <div class="message-meta">
                            <Show when={msg.attachment}>
                              <span>
                                {msg.attachment!.transport === 'p2p' ? 'P2P' : 'encrypted'}
                              </span>
                            </Show>
                            <span>{formatTime(msg.timestamp)}</span>
                            <Show when={msg.signature}>
                              <span
                                title={
                                  msg.signatureVerified !== false
                                    ? 'Verified ECDSA signature'
                                    : 'Signature invalid'
                                }
                              >
                                {msg.signatureVerified !== false ? '✓' : '!'}
                              </span>
                            </Show>
                            <button
                              type="button"
                              class="msg-del-btn"
                              title={
                                msg.sender === 'self'
                                  ? 'Delete for everyone'
                                  : 'Delete for me'
                              }
                              aria-label={
                                msg.sender === 'self'
                                  ? 'Delete for everyone'
                                  : 'Delete for me'
                              }
                              onClick={() => void deleteMessageAction(msg.id)}
                            >
                              ×
                            </button>
                          </div>
                        </div>
                      </div>
                  )}
                </For>
              </div>

              <Show
                when={!isRecording()}
                fallback={
                  <div class="chat-composer recording-bar">
                    <span class="rec-dot" />
                    <span class="rec-time">
                      Recording {formatDuration(recordSeconds())}
                    </span>
                    <div class="row-actions" style={{ 'margin-left': 'auto' }}>
                      <button
                        type="button"
                        class="btn btn-ghost btn-sm"
                        onClick={() => handleFinishRecording(false)}
                      >
                        Cancel
                      </button>
                      <button
                        type="button"
                        class="btn btn-primary btn-sm"
                        onClick={() => handleFinishRecording(true)}
                      >
                        Send voice
                      </button>
                    </div>
                  </div>
                }
              >
                <form class="chat-composer" onSubmit={(e) => void handleSend(e)}>
                  <input
                    ref={fileInputRef}
                    type="file"
                    style={{ display: 'none' }}
                    onChange={(e) => void handleFilePicked(e)}
                  />
                  <button
                    type="button"
                    class="btn btn-ghost btn-attach"
                    onClick={() => fileInputRef?.click()}
                    disabled={sendingFile() || !activeIdentity()}
                    title="Attach file"
                    aria-label="Attach file"
                  >
                    {sendingFile() ? '…' : '📎'}
                  </button>
                  <button
                    type="button"
                    class="btn btn-ghost btn-attach"
                    onClick={() => void handleStartVoiceRecording()}
                    disabled={sendingFile() || !activeIdentity()}
                    title="Record voice message"
                    aria-label="Record voice message"
                  >
                    🎤
                  </button>
                  <input
                    type="text"
                    placeholder={`Message ${chat().peerName}...`}
                    value={draft()}
                    onInput={(e) => setDraft(e.currentTarget.value)}
                  />
                  <button
                    type="submit"
                    class="btn btn-primary"
                    disabled={!draft().trim() || !activeIdentity()}
                  >
                    Send
                  </button>
                </form>
              </Show>
            </>
          )}
        </Show>
      </div>
    </div>
  );
}
