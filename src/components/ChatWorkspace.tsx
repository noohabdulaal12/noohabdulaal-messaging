import { createEffect, createSignal, For, onCleanup, Show } from 'solid-js';
import { base64ToBytes, toArrayBuffer } from '../crypto/encoding';
import { readAccountOpfsFile } from '../storage/opfsMedia';
import type { ChatAttachment } from '../storage/types';
import {
  activeIdentity,
  addGroupMemberAction,
  addOrUpdateContactAction,
  blockedCodes,
  chats,
  contacts,
  createGroupChatAction,
  createNewChatThread,
  deleteChatThreadAction,
  deleteMessageAction,
  generateGroupInviteCode,
  isCodeBlocked,
  isContactSaved,
  joinGroupByInviteCodeAction,
  leaveGroupAction,
  messages,
  openOrCreateDirectChatAction,
  removeContactAction,
  removeGroupMemberAction,
  selectChatThread,
  selectedChat,
  selectedChatId,
  sendChatMessageAction,
  sendFileAttachmentAction,
  showToast,
  startVoiceCallAction,
  toggleBlockCodeAction,
  toggleMuteChatAction,
  toggleMuteContactAction,
  updateContactAction,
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

function hasLocalAttachmentData(att: ChatAttachment): boolean {
  return Boolean(att.dataBase64 || att.opfsFileName);
}

function isImageAttachment(att: ChatAttachment): boolean {
  return hasLocalAttachmentData(att) && att.mimeType.startsWith('image/');
}

function isVideoAttachment(att: ChatAttachment): boolean {
  return (
    hasLocalAttachmentData(att) &&
    (att.mimeType.startsWith('video/') ||
      /\.(mp4|mov|webm|m4v|ogv)$/i.test(att.fileName))
  );
}

function isAudioAttachment(att: ChatAttachment): boolean {
  return hasLocalAttachmentData(att) && att.mimeType.startsWith('audio/');
}

function isPdfAttachment(att: ChatAttachment): boolean {
  return (
    hasLocalAttachmentData(att) &&
    (att.mimeType === 'application/pdf' || /\.pdf$/i.test(att.fileName))
  );
}

async function resolveAttachmentBlob(
  att: ChatAttachment,
  accountId?: string
): Promise<Blob | null> {
  if (att.dataBase64) {
    const bytes = base64ToBytes(att.dataBase64);
    return new Blob([toArrayBuffer(bytes)], {
      type: att.mimeType || 'application/octet-stream',
    });
  }
  if (att.opfsFileName && accountId) {
    const file = await readAccountOpfsFile(accountId, att.opfsFileName);
    if (file) {
      return att.mimeType && file.type !== att.mimeType
        ? new Blob([file], { type: att.mimeType })
        : file;
    }
  }
  return null;
}

async function triggerAttachmentDownload(att: ChatAttachment, accountId?: string) {
  const blob = await resolveAttachmentBlob(att, accountId);
  if (!blob) return;
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = att.fileName;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

async function openAttachmentInBrowser(att: ChatAttachment, accountId?: string) {
  const blob = await resolveAttachmentBlob(att, accountId);
  if (!blob) return;
  const url = URL.createObjectURL(blob);
  window.open(url, '_blank', 'noopener,noreferrer');
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

function AttachmentImage(props: { attachment: ChatAttachment; accountId?: string }) {
  const [blobUrl, setBlobUrl] = createSignal<string | null>(null);
  const [failed, setFailed] = createSignal(false);

  createEffect(() => {
    const att = props.attachment;
    const acctId = props.accountId;
    setFailed(false);
    let cancelled = false;
    let activeUrl: string | null = null;

    void resolveAttachmentBlob(att, acctId).then((blob) => {
      if (cancelled || !blob) {
        if (!cancelled) setBlobUrl(null);
        return;
      }
      activeUrl = URL.createObjectURL(blob);
      setBlobUrl(activeUrl);
    });

    onCleanup(() => {
      cancelled = true;
      if (activeUrl) URL.revokeObjectURL(activeUrl);
    });
  });

  return (
    <Show
      when={!failed() && blobUrl()}
      fallback={
        <div class="file-card">
          <div class="file-card-info">
            <span class="file-card-name">{props.attachment.fileName}</span>
            <span class="file-card-size">{formatFileSize(props.attachment.sizeBytes)}</span>
          </div>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            onClick={() => void triggerAttachmentDownload(props.attachment, props.accountId)}
          >
            Download
          </button>
        </div>
      }
    >
      {(src) => (
        <img
          class="attachment-image"
          src={src()}
          alt={props.attachment.fileName}
          onClick={() => void triggerAttachmentDownload(props.attachment, props.accountId)}
          onError={() => setFailed(true)}
          title="Click to download"
        />
      )}
    </Show>
  );
}

function AttachmentVideo(props: { attachment: ChatAttachment; accountId?: string }) {
  const [blobUrl, setBlobUrl] = createSignal<string | null>(null);
  const [failed, setFailed] = createSignal(false);

  createEffect(() => {
    const att = props.attachment;
    const acctId = props.accountId;
    setFailed(false);
    let cancelled = false;
    let activeUrl: string | null = null;

    void resolveAttachmentBlob(att, acctId).then((blob) => {
      if (cancelled || !blob) {
        if (!cancelled) setBlobUrl(null);
        return;
      }
      activeUrl = URL.createObjectURL(blob);
      setBlobUrl(activeUrl);
    });

    onCleanup(() => {
      cancelled = true;
      if (activeUrl) URL.revokeObjectURL(activeUrl);
    });
  });

  return (
    <Show
      when={!failed() && blobUrl()}
      fallback={
        <div class="file-card">
          <div class="file-card-info">
            <span class="file-card-name">{props.attachment.fileName}</span>
            <span class="file-card-size">{formatFileSize(props.attachment.sizeBytes)}</span>
          </div>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            onClick={() => void triggerAttachmentDownload(props.attachment, props.accountId)}
          >
            Download
          </button>
        </div>
      }
    >
      {(src) => (
        <div class="video-attachment-wrap">
          <video
            class="attachment-video"
            controls
            playsinline
            preload="metadata"
            src={src()}
            onError={() => setFailed(true)}
          />
          <div class="video-attachment-bar">
            <span class="muted-xs">
              {props.attachment.fileName} ({formatFileSize(props.attachment.sizeBytes)})
            </span>
            <button
              type="button"
              class="btn btn-ghost btn-xs"
              onClick={() => void triggerAttachmentDownload(props.attachment, props.accountId)}
            >
              Download
            </button>
          </div>
        </div>
      )}
    </Show>
  );
}

function AttachmentAudio(props: { attachment: ChatAttachment; accountId?: string }) {
  const [blobUrl, setBlobUrl] = createSignal<string | null>(null);

  createEffect(() => {
    const att = props.attachment;
    const acctId = props.accountId;
    let cancelled = false;
    let activeUrl: string | null = null;

    void resolveAttachmentBlob(att, acctId).then((blob) => {
      if (cancelled || !blob) {
        if (!cancelled) setBlobUrl(null);
        return;
      }
      activeUrl = URL.createObjectURL(blob);
      setBlobUrl(activeUrl);
    });

    onCleanup(() => {
      cancelled = true;
      if (activeUrl) URL.revokeObjectURL(activeUrl);
    });
  });

  return (
    <Show when={blobUrl()}>
      {(src) => <audio class="voice-player" controls src={src()} />}
    </Show>
  );
}

export function ChatWorkspace() {
  const [draft, setDraft] = createSignal('');
  const [sendingFile, setSendingFile] = createSignal(false);
  const [listView, setListView] = createSignal<'chats' | 'contacts'>('chats');
  const [showNewChatForm, setShowNewChatForm] = createSignal(false);
  const [newChatMode, setNewChatMode] = createSignal<'direct' | 'group' | 'join'>('direct');
  const [newPeerName, setNewPeerName] = createSignal('');
  const [newPeerCode, setNewPeerCode] = createSignal('');

  // Contact form state
  const [showAddContactForm, setShowAddContactForm] = createSignal(false);
  const [contactName, setContactName] = createSignal('');
  const [contactCode, setContactCode] = createSignal('');
  const [editingContactCode, setEditingContactCode] = createSignal<string | null>(null);
  const [editContactName, setEditContactName] = createSignal('');
  const [editContactCode, setEditContactCode] = createSignal('');
  const [selectedGroupContactCodes, setSelectedGroupContactCodes] = createSignal<string[]>([]);

  // Mobile chat pane toggle: false = show chat list, true = show open conversation
  const [mobileShowMessages, setMobileShowMessages] = createSignal(false);

  // Group / peer info drawer state
  const [showGroupInfo, setShowGroupInfo] = createSignal(false);
  const [showPeerInfo, setShowPeerInfo] = createSignal(false);
  const [addMemberCode, setAddMemberCode] = createSignal('');
  const [selectedAddMemberCodes, setSelectedAddMemberCodes] = createSignal<string[]>([]);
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

  const toggleGroupContact = (friendCode: string) => {
    const norm = normalizeCode(friendCode);
    setSelectedGroupContactCodes((prev) =>
      prev.some((c) => normalizeCode(c) === norm)
        ? prev.filter((c) => normalizeCode(c) !== norm)
        : [...prev, friendCode]
    );
  };

  const availableGroupContacts = () =>
    contacts().filter((c) => !isCodeBlocked(c.friendCode));

  const handleCreateChat = async (e: SubmitEvent) => {
    e.preventDefault();
    try {
      if (newChatMode() === 'join') {
        await joinGroupByInviteCodeAction(newPeerCode());
      } else if (newChatMode() === 'group') {
        const combinedCodes = [
          ...selectedGroupContactCodes(),
          ...newPeerCode()
            .split(/[\s,;]+/)
            .map((s) => s.trim())
            .filter(Boolean),
        ].join(', ');
        await createGroupChatAction(newPeerName(), combinedCodes);
      } else {
        await createNewChatThread(newPeerName(), newPeerCode());
      }
      setNewPeerName('');
      setNewPeerCode('');
      setSelectedGroupContactCodes([]);
      setShowNewChatForm(false);
      setMobileShowMessages(true);
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : String(err));
    }
  };

  const resolveDisplayNameForCode = (code: string, fallbackName: string): string => {
    const norm = normalizeCode(code);
    if (fallbackName && normalizeCode(fallbackName) !== norm) {
      return fallbackName;
    }
    const contact = contacts().find((c) => normalizeCode(c.friendCode) === norm);
    if (contact?.displayName) return contact.displayName;
    const dm = chats().find(
      (c) => !c.isGroup && normalizeCode(c.peerFriendCode) === norm
    );
    return dm?.peerName || fallbackName || code;
  };

  const copyPeerCode = async (code: string, name?: string) => {
    const label = name ? `${name}'s code (#${code})` : `#${code}`;
    try {
      await navigator.clipboard.writeText(code);
      showToast('success', `Copied ${label}`);
    } catch {
      showToast('info', `Friend code: #${code}`);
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

  const handleAddContact = async (e: SubmitEvent) => {
    e.preventDefault();
    try {
      await addOrUpdateContactAction({
        displayName: contactName(),
        friendCode: contactCode(),
      });
      setContactName('');
      setContactCode('');
      setShowAddContactForm(false);
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : String(err));
    }
  };

  const handleSaveEditedContact = async (e: SubmitEvent, origCode: string) => {
    e.preventDefault();
    try {
      await updateContactAction(origCode, {
        displayName: editContactName(),
        friendCode: editContactCode(),
      });
      setEditingContactCode(null);
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : String(err));
    }
  };

  const handleConfirmBlockToggle = async (friendCode: string, displayName: string) => {
    const blocked = isCodeBlocked(friendCode);
    if (
      !blocked &&
      !window.confirm(
        `Block ${displayName}? They won't be able to message or call you on this device.`
      )
    ) {
      return;
    }
    await toggleBlockCodeAction(friendCode, displayName);
  };

  const uncontactedBlockedCodes = () => {
    const savedSet = new Set(contacts().map((c) => normalizeCode(c.friendCode)));
    return blockedCodes().filter((code) => !savedSet.has(normalizeCode(code)));
  };

  const isCurrentUserGroupAdmin = () => {
    const chat = selectedChat();
    const id = activeIdentity();
    if (!chat?.isGroup || !id) return false;
    const admins = (chat.groupAdmins ?? []).map(normalizeCode);
    if (admins.length === 0) return true;
    return admins.includes(normalizeCode(id.friendCode));
  };

  const toggleAddMemberContact = (friendCode: string) => {
    const norm = normalizeCode(friendCode);
    setSelectedAddMemberCodes((prev) =>
      prev.some((c) => normalizeCode(c) === norm)
        ? prev.filter((c) => normalizeCode(c) !== norm)
        : [...prev, friendCode]
    );
  };

  const addableGroupContacts = () => {
    const chat = selectedChat();
    if (!chat?.isGroup) return [];
    const existingNorms = new Set(
      (chat.groupMembers ?? []).map((m) => normalizeCode(m.friendCode))
    );
    return contacts().filter(
      (c) =>
        !isCodeBlocked(c.friendCode) &&
        !existingNorms.has(normalizeCode(c.friendCode))
    );
  };

  const handleAddGroupMember = async (e: SubmitEvent) => {
    e.preventDefault();
    const chat = selectedChat();
    const combined = [
      ...selectedAddMemberCodes(),
      ...addMemberCode()
        .split(/[\s,;]+/)
        .map((s) => s.trim())
        .filter(Boolean),
    ].join(', ');
    if (!chat?.isGroup || !combined) return;
    setGroupBusy(true);
    try {
      await addGroupMemberAction(chat.id, combined);
      setAddMemberCode('');
      setSelectedAddMemberCodes([]);
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : String(err));
    } finally {
      setGroupBusy(false);
    }
  };

  const handleRemoveGroupMember = async (memberCode: string, memberName: string) => {
    const chat = selectedChat();
    if (!chat?.isGroup) return;
    if (!window.confirm(`Remove ${memberName} from "${chat.peerName}"?`)) return;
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
          <div class="segmented-group pane-seg">
            <button
              type="button"
              class="seg-btn"
              classList={{ active: listView() === 'chats' }}
              onClick={() => setListView('chats')}
            >
              Chats
            </button>
            <button
              type="button"
              class="seg-btn"
              classList={{ active: listView() === 'contacts' }}
              onClick={() => setListView('contacts')}
            >
              Contacts
            </button>
          </div>
          <Show
            when={listView() === 'chats'}
            fallback={
              <button
                type="button"
                class="btn btn-ghost btn-xs"
                onClick={() => setShowAddContactForm((v) => !v)}
              >
                {showAddContactForm() ? 'Close' : '+ Add'}
              </button>
            }
          >
            <button
              type="button"
              class="btn btn-ghost btn-xs"
              onClick={() => setShowNewChatForm((v) => !v)}
            >
              {showNewChatForm() ? 'Close' : '+ New'}
            </button>
          </Show>
        </div>

        <Show when={listView() === 'chats' && showNewChatForm()}>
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
            <Show when={newChatMode() === 'group' && availableGroupContacts().length > 0}>
              <div class="contact-picker">
                <div class="muted-xs">Select contacts ({selectedGroupContactCodes().length} selected)</div>
                <div class="contact-picker-list">
                  <For each={availableGroupContacts()}>
                    {(contact) => {
                      const checked = () =>
                        selectedGroupContactCodes().some(
                          (c) => normalizeCode(c) === normalizeCode(contact.friendCode)
                        );
                      return (
                        <label class="contact-pick-item">
                          <input
                            type="checkbox"
                            checked={checked()}
                            onChange={() => toggleGroupContact(contact.friendCode)}
                          />
                          <div class="contact-pick-info">
                            <span class="contact-pick-name">{contact.displayName}</span>
                            <span class="muted-xs mono contact-pick-code">
                              #{contact.friendCode}
                            </span>
                          </div>
                        </label>
                      );
                    }}
                  </For>
                </div>
              </div>
            </Show>
            <input
              type="text"
              placeholder={
                newChatMode() === 'join'
                  ? 'Paste GRP1:... invite code'
                  : newChatMode() === 'group'
                    ? availableGroupContacts().length > 0
                      ? 'Extra codes (optional)'
                      : 'Member friend codes'
                    : 'Friend code (e.g. K7M4-P9X2-B6TQ)'
              }
              value={newPeerCode()}
              onInput={(e) => setNewPeerCode(e.currentTarget.value)}
              required={
                newChatMode() === 'join' ||
                newChatMode() === 'direct' ||
                (newChatMode() === 'group' && selectedGroupContactCodes().length === 0)
              }
            />
            <Show when={newChatMode() === 'group'}>
              <span class="muted-xs">
                Separate multiple codes with commas or spaces.
              </span>
            </Show>
            <button type="submit" class="btn btn-primary btn-sm">
              {newChatMode() === 'join'
                ? 'Join group'
                : newChatMode() === 'group'
                  ? 'Create group'
                  : 'Start chat'}
            </button>
          </form>
        </Show>

        <Show when={listView() === 'contacts' && showAddContactForm()}>
          <form class="inline-new-chat" onSubmit={(e) => void handleAddContact(e)}>
            <input
              type="text"
              placeholder="Contact name"
              value={contactName()}
              onInput={(e) => setContactName(e.currentTarget.value)}
              required
            />
            <input
              type="text"
              placeholder="Friend code (e.g. K7M4-P9X2-B6TQ)"
              value={contactCode()}
              onInput={(e) => setContactCode(e.currentTarget.value)}
              required
            />
            <button type="submit" class="btn btn-primary btn-sm">
              Save contact
            </button>
          </form>
        </Show>

        <Show
          when={listView() === 'chats'}
          fallback={
            <div class="thread-list">
              <Show
                when={contacts().length > 0 || uncontactedBlockedCodes().length > 0}
                fallback={
                  <div class="empty-threads">
                    <p class="muted">No contacts yet</p>
                    <button
                      type="button"
                      class="btn btn-secondary btn-sm"
                      onClick={() => setShowAddContactForm(true)}
                    >
                      + Add contact
                    </button>
                  </div>
                }
              >
                <For each={contacts()}>
                  {(contact) => {
                    const blocked = () => isCodeBlocked(contact.friendCode);
                    const isEditing = () =>
                      editingContactCode() !== null &&
                      normalizeCode(editingContactCode()!) ===
                        normalizeCode(contact.friendCode);
                    return (
                      <div class="contact-card">
                        <Show
                          when={!isEditing()}
                          fallback={
                            <form
                              class="form-stack"
                              onSubmit={(e) =>
                                void handleSaveEditedContact(e, contact.friendCode)
                              }
                            >
                              <input
                                type="text"
                                placeholder="Contact name"
                                value={editContactName()}
                                onInput={(e) => setEditContactName(e.currentTarget.value)}
                                required
                              />
                              <input
                                type="text"
                                placeholder="Friend code"
                                value={editContactCode()}
                                onInput={(e) => setEditContactCode(e.currentTarget.value)}
                                required
                              />
                              <div class="row-actions">
                                <button type="submit" class="btn btn-primary btn-xs">
                                  Save
                                </button>
                                <button
                                  type="button"
                                  class="btn btn-ghost btn-xs"
                                  onClick={() => setEditingContactCode(null)}
                                >
                                  Cancel
                                </button>
                              </div>
                            </form>
                          }
                        >
                          <div class="contact-card-top">
                            <div
                              class="avatar avatar-sm"
                              style={{ 'background-color': contact.avatarColor }}
                            >
                              <Show
                                when={contact.avatarDataUrl}
                                fallback={contact.displayName.slice(0, 2).toUpperCase()}
                              >
                                {(src) => (
                                  <img
                                    class="avatar-img"
                                    src={src()}
                                    alt={contact.displayName}
                                  />
                                )}
                              </Show>
                            </div>
                            <div class="thread-item-body">
                              <div class="thread-item-top">
                                <span class="thread-name">
                                  {contact.displayName}
                                  <Show when={contact.muted}>
                                    <span class="muted-xs" title="Muted"> 🔇</span>
                                  </Show>
                                </span>
                                <Show when={blocked()}>
                                  <span class="status-pill danger">Blocked</span>
                                </Show>
                              </div>
                              <button
                                type="button"
                                class="code-chip"
                                title="Copy friend code"
                                onClick={() =>
                                  void copyPeerCode(
                                    contact.friendCode,
                                    contact.displayName
                                  )
                                }
                              >
                                #{contact.friendCode}
                              </button>
                            </div>
                          </div>
                          <div class="contact-actions">
                            <button
                              type="button"
                              class="btn btn-secondary btn-xs"
                              onClick={() => {
                                setListView('chats');
                                setMobileShowMessages(true);
                                void openOrCreateDirectChatAction({
                                  friendCode: contact.friendCode,
                                  name: contact.displayName,
                                  handle: contact.handle,
                                  avatarColor: contact.avatarColor,
                                  avatarDataUrl: contact.avatarDataUrl,
                                });
                              }}
                            >
                              Chat
                            </button>
                            <button
                              type="button"
                              class="btn btn-ghost btn-xs"
                              onClick={() => {
                                setEditingContactCode(contact.friendCode);
                                setEditContactName(contact.displayName);
                                setEditContactCode(contact.friendCode);
                              }}
                            >
                              Edit
                            </button>
                            <button
                              type="button"
                              class="btn btn-ghost btn-xs"
                              onClick={() =>
                                void copyPeerCode(
                                  contact.friendCode,
                                  contact.displayName
                                )
                              }
                            >
                              Copy
                            </button>
                            <button
                              type="button"
                              class="btn btn-ghost btn-xs"
                              disabled={blocked() || voiceCallState().status !== 'idle'}
                              onClick={() =>
                                void startVoiceCallAction(
                                  contact.friendCode,
                                  contact.displayName
                                )
                              }
                            >
                              Call
                            </button>
                            <button
                              type="button"
                              class="btn btn-ghost btn-xs"
                              onClick={() =>
                                void toggleMuteContactAction(contact.friendCode)
                              }
                            >
                              {contact.muted ? 'Unmute' : 'Mute'}
                            </button>
                            <button
                              type="button"
                              class="btn btn-ghost btn-xs"
                              onClick={() =>
                                void handleConfirmBlockToggle(
                                  contact.friendCode,
                                  contact.displayName
                                )
                              }
                            >
                              {blocked() ? 'Unblock' : 'Block'}
                            </button>
                            <button
                              type="button"
                              class="btn btn-ghost btn-xs text-danger"
                              onClick={() => {
                                if (
                                  window.confirm(
                                    `Remove ${contact.displayName} from your contacts?`
                                  )
                                ) {
                                  void removeContactAction(contact.friendCode);
                                }
                              }}
                            >
                              Remove
                            </button>
                          </div>
                        </Show>
                      </div>
                    );
                  }}
                </For>

                <Show when={uncontactedBlockedCodes().length > 0}>
                  <div class="blocked-section-header muted-xs">Blocked users</div>
                  <For each={uncontactedBlockedCodes()}>
                    {(code) => (
                      <div class="contact-card">
                        <div class="kv-row">
                          <span class="mono muted-xs">#{code}</span>
                          <button
                            type="button"
                            class="btn btn-ghost btn-xs"
                            onClick={() => void toggleBlockCodeAction(code, code)}
                          >
                            Unblock
                          </button>
                        </div>
                      </div>
                    )}
                  </For>
                </Show>
              </Show>
            </div>
          }
        >
          <div class="thread-list">
            <Show
              when={chats().length > 0}
              fallback={
                <div class="empty-threads">
                  <p class="muted">No chats yet</p>
                  <button
                    type="button"
                    class="btn btn-secondary btn-sm"
                    onClick={() => setShowNewChatForm(true)}
                  >
                    + Start a chat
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
                        <span class="thread-name">
                          {chat.peerName}
                          <Show when={chat.muted}>
                            <span class="muted-xs" title="Muted"> 🔇</span>
                          </Show>
                        </span>
                        <Show
                          when={!chat.isGroup && isCodeBlocked(chat.peerFriendCode)}
                          fallback={
                            <span class="thread-time">{formatTime(chat.updatedAt)}</span>
                          }
                        >
                          <span class="status-pill danger">Blocked</span>
                        </Show>
                      </div>
                      <div class="thread-preview">{chat.lastMessagePreview}</div>
                    </div>
                  </button>
                )}
              </For>
            </Show>
          </div>
        </Show>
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
                      disabled={
                        voiceCallState().status !== 'idle' ||
                        isCodeBlocked(chat().peerFriendCode)
                      }
                      onClick={() =>
                        void startVoiceCallAction(chat().peerFriendCode, chat().peerName)
                      }
                      title="Start encrypted voice call"
                    >
                      📞 Call
                    </button>
                  </Show>
                  <button
                    type="button"
                    class="btn btn-ghost btn-xs"
                    onClick={() => void toggleMuteChatAction(chat().id)}
                    title={chat().muted ? 'Unmute notifications' : 'Mute notifications'}
                  >
                    {chat().muted ? 'Unmute' : 'Mute'}
                  </button>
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
                        if (window.confirm(`Leave group "${chat().peerName}"?`)) {
                          void leaveGroupAction(chat().id);
                        }
                      } else {
                        if (
                          window.confirm(
                            `Delete chat with ${chat().peerName} and all its messages on this device?`
                          )
                        ) {
                          void deleteChatThreadAction(chat().id);
                        }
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
                      <div class="row-actions" style={{ 'margin-top': '6px' }}>
                        <button
                          type="button"
                          class="btn btn-secondary btn-xs"
                          onClick={() =>
                            void copyPeerCode(chat().peerFriendCode, chat().peerName)
                          }
                        >
                          Copy code
                        </button>
                        <Show when={!isContactSaved(chat().peerFriendCode)}>
                          <button
                            type="button"
                            class="btn btn-secondary btn-xs"
                            onClick={() =>
                              void addOrUpdateContactAction({
                                friendCode: chat().peerFriendCode,
                                displayName: chat().peerName,
                                handle: chat().peerHandle,
                                avatarColor: chat().avatarColor,
                                avatarDataUrl: chat().peerAvatarDataUrl,
                                bio: chat().peerBio,
                                statusText: chat().peerStatusText,
                              })
                            }
                          >
                            + Save contact
                          </button>
                        </Show>
                        <button
                          type="button"
                          class="btn btn-ghost btn-xs text-danger"
                          onClick={() =>
                            void handleConfirmBlockToggle(
                              chat().peerFriendCode,
                              chat().peerName
                            )
                          }
                        >
                          {isCodeBlocked(chat().peerFriendCode) ? 'Unblock' : 'Block user'}
                        </button>
                      </div>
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

                        const memberDisplayName = () =>
                          resolveDisplayNameForCode(member.friendCode, member.name);

                        return (
                          <div class="group-member-row">
                            <div class="group-member-info">
                              <span class="group-member-name">
                                {memberDisplayName()}
                                {isSelf() ? ' (you)' : ''}
                              </span>
                              <button
                                type="button"
                                class="code-chip"
                                title="Copy friend code"
                                onClick={() =>
                                  void copyPeerCode(member.friendCode, memberDisplayName())
                                }
                              >
                                #{member.friendCode}
                              </button>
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
                                <Show when={!isContactSaved(member.friendCode)}>
                                  <button
                                    type="button"
                                    class="btn btn-ghost btn-xs"
                                    onClick={() =>
                                      void addOrUpdateContactAction({
                                        friendCode: member.friendCode,
                                        displayName: member.name,
                                        handle: member.handle,
                                        avatarColor: member.avatarColor,
                                        avatarDataUrl: member.avatarDataUrl,
                                      })
                                    }
                                  >
                                    Save
                                  </button>
                                </Show>
                                <button
                                  type="button"
                                  class="btn btn-ghost btn-xs"
                                  onClick={() =>
                                    void handleConfirmBlockToggle(
                                      member.friendCode,
                                      member.name
                                    )
                                  }
                                >
                                  {isCodeBlocked(member.friendCode) ? 'Unblock' : 'Block'}
                                </button>
                              </Show>
                              <Show when={isCurrentUserGroupAdmin() && !isSelf()}>
                                <button
                                  type="button"
                                  class="btn btn-ghost btn-xs text-danger"
                                  disabled={groupBusy()}
                                  onClick={() =>
                                    void handleRemoveGroupMember(
                                      member.friendCode,
                                      member.name
                                    )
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
                      class="form-stack"
                      onSubmit={(e) => void handleAddGroupMember(e)}
                    >
                      <Show when={addableGroupContacts().length > 0}>
                        <div class="contact-picker">
                          <div class="muted-xs">
                            Add from contacts ({selectedAddMemberCodes().length} selected)
                          </div>
                          <div class="contact-picker-list">
                            <For each={addableGroupContacts()}>
                              {(contact) => {
                                const checked = () =>
                                  selectedAddMemberCodes().some(
                                    (c) =>
                                      normalizeCode(c) ===
                                      normalizeCode(contact.friendCode)
                                  );
                                return (
                                  <label class="contact-pick-item">
                                    <input
                                      type="checkbox"
                                      checked={checked()}
                                      onChange={() =>
                                        toggleAddMemberContact(contact.friendCode)
                                      }
                                    />
                                    <div class="contact-pick-info">
                                      <span class="contact-pick-name">
                                        {contact.displayName}
                                      </span>
                                      <span class="muted-xs mono contact-pick-code">
                                        #{contact.friendCode}
                                      </span>
                                    </div>
                                  </label>
                                );
                              }}
                            </For>
                          </div>
                        </div>
                      </Show>
                      <div class="inline-form">
                        <input
                          type="text"
                          placeholder={
                            addableGroupContacts().length > 0
                              ? 'Other codes (optional)...'
                              : 'Add friend codes...'
                          }
                          value={addMemberCode()}
                          onInput={(e) => setAddMemberCode(e.currentTarget.value)}
                        />
                        <button
                          type="submit"
                          class="btn btn-primary btn-xs"
                          disabled={
                            groupBusy() ||
                            (!addMemberCode().trim() &&
                              selectedAddMemberCodes().length === 0)
                          }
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
                      </div>
                      <span class="muted-xs">
                        Separate multiple codes with commas or spaces.
                      </span>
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
                                      when={isVideoAttachment(att())}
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
                                                when={hasLocalAttachmentData(att())}
                                                fallback={
                                                  <span class="muted-xs">
                                                    {att().savedToDisk
                                                      ? msg.sender === 'self'
                                                        ? 'Sent'
                                                        : 'Saved to downloads'
                                                      : 'Stored on other device'}
                                                  </span>
                                                }
                                              >
                                                <div class="row-actions">
                                                  <Show when={isPdfAttachment(att())}>
                                                    <button
                                                      type="button"
                                                      class="btn btn-secondary btn-xs"
                                                      onClick={() =>
                                                        void openAttachmentInBrowser(
                                                          att(),
                                                          activeIdentity()?.accountId
                                                        )
                                                      }
                                                    >
                                                      View PDF
                                                    </button>
                                                  </Show>
                                                  <button
                                                    type="button"
                                                    class="btn btn-secondary btn-xs"
                                                    onClick={() =>
                                                      void triggerAttachmentDownload(
                                                        att(),
                                                        activeIdentity()?.accountId
                                                      )
                                                    }
                                                  >
                                                    Download
                                                  </button>
                                                </div>
                                              </Show>
                                            </div>
                                          }
                                        >
                                          <AttachmentAudio
                                            attachment={att()}
                                            accountId={activeIdentity()?.accountId}
                                          />
                                        </Show>
                                      }
                                    >
                                      <AttachmentVideo
                                        attachment={att()}
                                        accountId={activeIdentity()?.accountId}
                                      />
                                    </Show>
                                  }
                                >
                                  <AttachmentImage
                                    attachment={att()}
                                    accountId={activeIdentity()?.accountId}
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
                              title="Delete for me"
                              aria-label="Delete for me"
                              onClick={() => {
                                if (
                                  window.confirm('Delete this message from your device?')
                                ) {
                                  void deleteMessageAction(msg.id);
                                }
                              }}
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
                when={!chat().isGroup && isCodeBlocked(chat().peerFriendCode)}
                fallback={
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
                }
              >
                <div class="chat-composer blocked-banner">
                  <span class="muted">
                    You blocked {chat().peerName}. Unblock to send messages or call.
                  </span>
                  <button
                    type="button"
                    class="btn btn-secondary btn-xs"
                    onClick={() =>
                      void toggleBlockCodeAction(
                        chat().peerFriendCode,
                        chat().peerName
                      )
                    }
                  >
                    Unblock
                  </button>
                </div>
              </Show>
            </>
          )}
        </Show>
      </div>
    </div>
  );
}
