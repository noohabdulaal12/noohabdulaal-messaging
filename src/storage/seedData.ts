import { bytesToHex, randomBytes } from '../crypto/encoding';
import { signMessageContent } from '../crypto/keys';
import { ProfileDbSession } from './profileDb';
import type {
  AccountIdentityProfile,
  ChatMessage,
  ChatThread,
} from './types';

function makeId(prefix: string): string {
  return `${prefix}_${bytesToHex(randomBytes(6))}`;
}

const SAMPLE_PEERS = [
  {
    peerName: 'Aria Vance',
    peerHandle: '@aria',
    peerFriendCode: '319-704',
    avatarColor: '#10b981',
    exchange: [
      {
        sender: 'peer' as const,
        text: 'Hey! Just switched over to this numberless local identity.',
      },
      {
        sender: 'self' as const,
        text: 'Verified your fingerprint offline. Zero phone numbers, zero cloud sync!',
      },
      {
        sender: 'peer' as const,
        text: 'Awesome. Try exporting a .enc backup or streaming over WebRTC DataChannels.',
      },
    ],
  },
  {
    peerName: 'Soren Lindqvist',
    peerHandle: '@soren',
    peerFriendCode: '845-219',
    avatarColor: '#f59e0b',
    exchange: [
      {
        sender: 'self' as const,
        text: 'Testing strict IndexedDB isolation for my profile.',
      },
      {
        sender: 'peer' as const,
        text: 'Each account mounts its own app_profile_<id> database and closes on switch.',
      },
    ],
  },
  {
    peerName: 'Mesh Ops Room',
    peerHandle: '@mesh_ops',
    peerFriendCode: '602-581',
    avatarColor: '#ec4899',
    exchange: [
      {
        sender: 'peer' as const,
        text: 'Reminder: Rotate backup passphrases and store .enc archives offline.',
      },
    ],
  },
];

export async function seedSampleChatsForSession(
  session: ProfileDbSession,
  identity: AccountIdentityProfile
): Promise<{ chatsCreated: number; messagesCreated: number }> {
  const now = Date.now();
  let chatsCreated = 0;
  let messagesCreated = 0;

  for (let i = 0; i < SAMPLE_PEERS.length; i++) {
    const sample = SAMPLE_PEERS[i];
    const chatId = makeId('chat');
    const baseTime = now - (SAMPLE_PEERS.length - i) * 3600_000;

    let lastPreview = '';
    let lastTimestamp = baseTime;

    const chat: ChatThread = {
      id: chatId,
      peerName: sample.peerName,
      peerHandle: sample.peerHandle,
      peerFriendCode: sample.peerFriendCode,
      avatarColor: sample.avatarColor,
      lastMessagePreview: '',
      createdAt: baseTime,
      updatedAt: baseTime,
    };

    await session.saveChat(chat);
    chatsCreated++;

    for (let mIdx = 0; mIdx < sample.exchange.length; mIdx++) {
      const item = sample.exchange[mIdx];
      const msgTime = baseTime + mIdx * 45_000;
      const content =
        mIdx === 1 && i === 0
          ? `${item.text} (Signed by ${identity.handle} [${identity.friendCode}])`
          : item.text;

      let signature: string | undefined;
      if (item.sender === 'self') {
        signature = await signMessageContent(
          content,
          msgTime,
          identity.signingPrivateJwk
        );
      }

      const message: ChatMessage = {
        id: makeId('msg'),
        chatId,
        sender: item.sender,
        content,
        timestamp: msgTime,
        signature,
        signatureVerified: item.sender === 'self' ? true : undefined,
      };

      lastPreview = content;
      lastTimestamp = msgTime;
      chat.lastMessagePreview = lastPreview;
      chat.updatedAt = lastTimestamp;

      await session.saveMessage(message, chat);
      messagesCreated++;
    }
  }

  return { chatsCreated, messagesCreated };
}
