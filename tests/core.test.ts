import 'fake-indexeddb/auto';
import type { AddressInfo } from 'node:net';
import { describe, expect, it } from 'vitest';
import { WebSocket } from 'ws';
import { startSignalingServer } from '../server/signaling';
import {
  decryptAccountBackupBytes,
  encryptAccountBackupJson,
  InvalidBackupFileError,
  WrongBackupPassphraseError,
} from '../src/crypto/backupCrypto';
import {
  createVaultKey,
  InvalidPinError,
  unwrapVaultKeyWithPin,
  wrapVaultKeyWithPin,
} from '../src/crypto/cipher';
import {
  bytesToHex,
  randomBytes,
  sha256Hex,
  toArrayBuffer,
} from '../src/crypto/encoding';
import { decryptFileBytes, encryptFileBytes } from '../src/crypto/fileCrypto';
import {
  derivePeerSharedKey,
  generateAccountIdentity,
  signAuthChallenge,
  signBlobUpload,
  signMessageContent,
  verifyMessageSignature,
} from '../src/crypto/keys';
import {
  exportSessionToEncryptedArchive,
  restoreAccountFromEncryptedBytes,
} from '../src/storage/backupManager';
import {
  deleteIsolatedProfileDatabase,
  getProfileDbName,
  ProfileDbSession,
} from '../src/storage/profileDb';
import { seedSampleChatsForSession } from '../src/storage/seedData';
import type { AccountIdentityProfile } from '../src/storage/types';
import {
  ChunkReassembler,
  decodeBinaryChunkFrame,
  encodeBinaryChunkFrame,
  MIN_CHUNK_BYTES,
  splitIntoChunks,
} from '../src/transfer/chunkProtocol';
import {
  decodeManualSdpToken,
  encodeManualSdpToken,
} from '../src/transfer/peerTransfer';
import {
  decryptStreamChunk,
  encryptStreamChunk,
  generateStreamEncryptionMaterial,
} from '../src/transfer/streamingFileTransfer';

describe('Messaging (messaging.noohabdulaal.com) Core Suite', () => {
  it('generates numberless ECDSA/ECDH identities, signs messages, and derives ECDH shared keys', async () => {
    const alice = await generateAccountIdentity();
    const bob = await generateAccountIdentity();

    expect(alice.friendCode).toMatch(/^[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}$/);
    expect(alice.accountId).not.toBe(bob.accountId);

    const ts = Date.now();
    const msg = 'Hello local-first world!';
    const sig = await signMessageContent(msg, ts, alice.signingPrivateJwk);

    expect(
      await verifyMessageSignature(msg, ts, sig, alice.signingPublicJwk)
    ).toBe(true);
    expect(
      await verifyMessageSignature('Tampered!', ts, sig, alice.signingPublicJwk)
    ).toBe(false);
    expect(
      await verifyMessageSignature(msg, ts, sig, bob.signingPublicJwk)
    ).toBe(false);

    // ECDH key agreement symmetry check
    const aliceShared = await derivePeerSharedKey(
      alice.encryptionPrivateJwk,
      bob.encryptionPublicJwk
    );
    const bobShared = await derivePeerSharedKey(
      bob.encryptionPrivateJwk,
      alice.encryptionPublicJwk
    );

    const iv = toArrayBuffer(randomBytes(12));
    const ct = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      aliceShared,
      new TextEncoder().encode('secret-p2p')
    );
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, bobShared, ct);
    expect(new TextDecoder().decode(pt)).toBe('secret-p2p');
  });

  it('enforces strict per-account IndexedDB isolation and PBKDF2 Profile PIN encryption at rest', async () => {
    const matA = await generateAccountIdentity();
    const matB = await generateAccountIdentity();

    const identityA: AccountIdentityProfile = {
      ...matA,
      displayName: 'Alice',
      handle: '@alice',
      avatarColor: '#6366f1',
      createdAt: Date.now(),
    };

    const identityB: AccountIdentityProfile = {
      ...matB,
      displayName: 'Bob',
      handle: '@bob',
      avatarColor: '#10b981',
      createdAt: Date.now(),
    };

    // Account A uses a Profile PIN ("4321") -> encrypted at rest
    const vaultA = await createVaultKey();
    const wrappedA = await wrapVaultKeyWithPin(vaultA.rawBytes, '4321', 5000);

    await expect(unwrapVaultKeyWithPin(wrappedA, '0000')).rejects.toBeInstanceOf(
      InvalidPinError
    );

    const unwrappedA = await unwrapVaultKeyWithPin(wrappedA, '4321');
    const sessionA = await ProfileDbSession.open(identityA.accountId, unwrappedA);
    expect(sessionA.dbName).toBe(`app_profile_${identityA.accountId}`);

    await sessionA.saveIdentity(identityA);
    await seedSampleChatsForSession(sessionA, identityA);
    const chatsA = await sessionA.listChats();
    expect(chatsA.length).toBe(3);

    // Switch account -> close Account A DB connection
    sessionA.close();
    expect(sessionA.isOpen()).toBe(false);

    // Mount Account B in its own isolated database
    const sessionB = await ProfileDbSession.open(identityB.accountId, null);
    expect(sessionB.dbName).toBe(getProfileDbName(identityB.accountId));
    expect(sessionB.dbName).not.toBe(sessionA.dbName);

    await sessionB.saveIdentity(identityB);
    const chatsB = await sessionB.listChats();
    expect(chatsB.length).toBe(0); // Zero leakage from Account A!
    sessionB.close();

    // Verify raw IndexedDB row in Account A is actually encrypted ciphertext
    const rawCheck = await new Promise<{ encrypted: boolean; data?: unknown }>(
      (resolve, reject) => {
        const req = indexedDB.open(`app_profile_${identityA.accountId}`, 1);
        req.onsuccess = () => {
          const db = req.result;
          const tx = db.transaction('identity', 'readonly');
          const getReq = tx.objectStore('identity').get('primary');
          getReq.onsuccess = () => {
            db.close();
            resolve(getReq.result as { encrypted: boolean; data?: unknown });
          };
          getReq.onerror = () => reject(getReq.error);
        };
        req.onerror = () => reject(req.error);
      }
    );
    expect(rawCheck.encrypted).toBe(true);
    expect(rawCheck.data).toBeUndefined();
  });

  it('compresses, encrypts (.enc), rejects wrong passphrases, and restores into isolated IndexedDB', async () => {
    const mat = await generateAccountIdentity();
    const identity: AccountIdentityProfile = {
      ...mat,
      displayName: 'Nova',
      handle: '@nova',
      avatarColor: '#ec4899',
      createdAt: Date.now(),
    };

    const session = await ProfileDbSession.open(identity.accountId, null);
    await session.saveIdentity(identity);
    await seedSampleChatsForSession(session, identity);

    const archive = await exportSessionToEncryptedArchive(
      session,
      'correct-horse-battery-staple'
    );
    session.close();

    // Check magic header "MSGBKP01"
    const headerAscii = new TextDecoder().decode(
      archive.encryptedBytes.subarray(0, 8)
    );
    expect(headerAscii).toBe('MSGBKP01');

    // Wrong passphrase must fail gracefully with WrongBackupPassphraseError
    await expect(
      decryptAccountBackupBytes(archive.encryptedBytes, 'wrong-passphrase')
    ).rejects.toBeInstanceOf(WrongBackupPassphraseError);

    // Invalid file bytes must fail with InvalidBackupFileError
    await expect(
      decryptAccountBackupBytes(new Uint8Array([1, 2, 3, 4, 5]), 'any')
    ).rejects.toBeInstanceOf(InvalidBackupFileError);

    // Delete original DB completely, then restore from .enc backup archive!
    await deleteIsolatedProfileDatabase(identity.accountId);

    const restored = await restoreAccountFromEncryptedBytes(
      archive.encryptedBytes,
      'correct-horse-battery-staple'
    );
    expect(restored.mode).toBe('created');
    expect(restored.chatCount).toBe(3);
    expect(restored.messageCount).toBeGreaterThan(0);

    const reopened = await ProfileDbSession.open(identity.accountId, null);
    const loadedIdentity = await reopened.getIdentity();
    const loadedChats = await reopened.listChats();
    expect(loadedIdentity?.handle).toBe('@nova');
    expect(loadedChats.length).toBe(3);
    reopened.close();
  });

  it('chunks, frames, reassembles, and verifies SHA-256 for WebRTC DataChannel transfers', async () => {
    // Use high-entropy hex data so gzip output stays > 32KB (spanning multiple 16KB chunks)
    const largeJson = JSON.stringify({
      blob: bytesToHex(randomBytes(40_000)),
    });
    const encrypted = await encryptAccountBackupJson(largeJson, 'transfer-secret', 5000);
    const chunks = splitIntoChunks(encrypted.encryptedBytes, MIN_CHUNK_BYTES);
    expect(chunks.length).toBeGreaterThanOrEqual(2);

    const sha = await sha256Hex(encrypted.encryptedBytes);
    const reassembler = new ChunkReassembler({
      type: 'transfer-meta',
      transferId: 'tx_test',
      totalBytes: encrypted.encryptedBytes.byteLength,
      chunkSize: MIN_CHUNK_BYTES,
      totalChunks: chunks.length,
      sha256: sha,
      fileName: 'test.enc',
    });

    // Feed binary frames out of order to test indexed reassembly
    const order = chunks.map((_, idx) => idx).reverse();
    for (const idx of order) {
      const frame = encodeBinaryChunkFrame(idx, chunks[idx]);
      const decoded = decodeBinaryChunkFrame(frame);
      expect(decoded.chunkIndex).toBe(idx);
      reassembler.addChunk(decoded.chunkIndex, decoded.chunkData);
    }

    const result = await reassembler.reassembleAndVerify();
    expect(result.verified).toBe(true);
    expect(result.bytes.byteLength).toBe(encrypted.encryptedBytes.byteLength);

    // Manual SDP compressed token roundtrip
    const token = await encodeManualSdpToken({
      type: 'offer',
      sdp: 'v=0\r\no=- 12345 2 IN IP4 127.0.0.1\r\ns=-\r\n',
    });
    expect(token.startsWith('MSGSDP1:')).toBe(true);
    const decodedSdp = await decodeManualSdpToken(token);
    expect(decodedSdp.type).toBe('offer');
  });

  it('pairs host and sender rooms and relays WebRTC signals over server/signaling.ts', async () => {
    const instance = startSignalingServer(0);
    try {
      if (!instance.server.listening) {
        await new Promise<void>((res) => instance.server.once('listening', () => res()));
      }
      const port = (instance.server.address() as AddressInfo).port;
      const url = `ws://127.0.0.1:${port}`;

      const hostWs = new WebSocket(url);
      const senderWs = new WebSocket(url);

      await Promise.all([
        new Promise<void>((res) => hostWs.once('open', () => res())),
        new Promise<void>((res) => senderWs.once('open', () => res())),
      ]);

      const hostMessages: Array<Record<string, unknown>> = [];
      const senderMessages: Array<Record<string, unknown>> = [];

      hostWs.on('message', (d) => hostMessages.push(JSON.parse(d.toString())));
      senderWs.on('message', (d) => senderMessages.push(JSON.parse(d.toString())));

      hostWs.send(JSON.stringify({ type: 'host-room', code: '482-910' }));
      await new Promise((r) => setTimeout(r, 60));
      expect(hostMessages.some((m) => m.type === 'room-hosted')).toBe(true);

      senderWs.send(JSON.stringify({ type: 'join-room', code: '482910' }));
      await new Promise((r) => setTimeout(r, 60));
      expect(senderMessages.some((m) => m.type === 'room-joined')).toBe(true);
      expect(hostMessages.some((m) => m.type === 'peer-joined')).toBe(true);

      senderWs.send(
        JSON.stringify({
          type: 'signal',
          code: '482-910',
          payload: { sdp: { type: 'offer', sdp: 'mock-sdp' } },
        })
      );
      await new Promise((r) => setTimeout(r, 60));

      const relayed = hostMessages.find((m) => m.type === 'signal');
      expect(relayed).toBeDefined();

      // Helper: perform ECDSA challenge-response friend-code auth on a WebSocket
      const authClient = async (
        ws: WebSocket,
        inbox: Array<Record<string, unknown>>,
        identity: Awaited<ReturnType<typeof generateAccountIdentity>>
      ) => {
        const normCode = identity.friendCode.replace(/[^a-zA-Z0-9]/g, '').toUpperCase();
        ws.send(
          JSON.stringify({
            type: 'chat-auth-request',
            code: identity.friendCode,
            signingPublicJwk: identity.signingPublicJwk,
            encryptionPublicJwk: identity.encryptionPublicJwk,
          })
        );
        await new Promise((r) => setTimeout(r, 40));
        const challenge = [...inbox].reverse().find((m) => m.type === 'chat-challenge');
        expect(challenge).toBeDefined();
        const sig = await signAuthChallenge(
          normCode,
          String(challenge!.nonce),
          identity.signingPrivateJwk
        );
        ws.send(
          JSON.stringify({
            type: 'chat-auth-response',
            code: identity.friendCode,
            signature: sig,
          })
        );
        await new Promise((r) => setTimeout(r, 50));
      };

      const aliceId = await generateAccountIdentity();
      const bobId = await generateAccountIdentity();

      // Authenticate Alice
      await authClient(hostWs, hostMessages, aliceId);
      expect(hostMessages.some((m) => m.type === 'chat-registered')).toBe(true);

      // Imposter (Bob's keypair) tries to hijack Alice's friend code -> MUST be rejected!
      const imposterWs = new WebSocket(url);
      await new Promise<void>((res) => imposterWs.once('open', () => res()));
      const imposterMsgs: Array<Record<string, unknown>> = [];
      imposterWs.on('message', (d) => imposterMsgs.push(JSON.parse(d.toString())));
      await authClient(imposterWs, imposterMsgs, {
        ...bobId,
        friendCode: aliceId.friendCode,
      });
      expect(
        imposterMsgs.some(
          (m) =>
            m.type === 'error' &&
            String(m.message).includes('different cryptographic key')
        )
      ).toBe(true);
      imposterWs.close();

      // Sender looks up Alice's public ECDH key for first-message E2E encryption
      senderWs.send(
        JSON.stringify({ type: 'chat-lookup', code: aliceId.friendCode })
      );
      await new Promise((r) => setTimeout(r, 40));
      const keyReply = senderMessages.find((m) => m.type === 'chat-peer-key');
      expect(keyReply?.encryptionPublicJwk).toBeDefined();

      // Live message relay to authenticated Alice
      senderWs.send(
        JSON.stringify({
          type: 'chat-send',
          toCode: aliceId.friendCode,
          packet: { messageId: 'm1', content: 'hi from sender' },
        })
      );
      await new Promise((r) => setTimeout(r, 60));
      expect(hostMessages.some((m) => m.type === 'chat-message')).toBe(true);

      // Bob registers once and goes offline so his account exists on the relay
      const bobInitWs = new WebSocket(url);
      await new Promise<void>((res) => bobInitWs.once('open', () => res()));
      const bobInitMsgs: Array<Record<string, unknown>> = [];
      bobInitWs.on('message', (d) => bobInitMsgs.push(JSON.parse(d.toString())));
      await authClient(bobInitWs, bobInitMsgs, bobId);
      bobInitWs.close();
      await new Promise((r) => setTimeout(r, 40));

      // Offline message queue: send to Bob while offline -> deliver on auth reconnect -> delete on ACK
      senderWs.send(
        JSON.stringify({
          type: 'chat-send',
          toCode: bobId.friendCode,
          packet: { messageId: 'offline-1', content: 'queued while offline' },
        })
      );
      await new Promise((r) => setTimeout(r, 50));
      expect(senderMessages.some((m) => m.type === 'chat-queued')).toBe(true);

      const bobWs = new WebSocket(url);
      await new Promise<void>((res) => bobWs.once('open', () => res()));
      const bobMsgs: Array<Record<string, unknown>> = [];
      bobWs.on('message', (d) => bobMsgs.push(JSON.parse(d.toString())));
      await authClient(bobWs, bobMsgs, bobId);
      expect(
        bobMsgs.some((m) => m.type === 'chat-message' && m.offline === true)
      ).toBe(true);
      bobWs.send(JSON.stringify({ type: 'chat-ack', messageId: 'offline-1' }));
      await new Promise((r) => setTimeout(r, 40));
      bobWs.close();

      // Reconnect again -> queued message must be deleted after ACK
      const verifyWs = new WebSocket(url);
      await new Promise<void>((res) => verifyWs.once('open', () => res()));
      const verifyMsgs: Array<Record<string, unknown>> = [];
      verifyWs.on('message', (d) => verifyMsgs.push(JSON.parse(d.toString())));
      await authClient(verifyWs, verifyMsgs, bobId);
      expect(verifyMsgs.some((m) => m.type === 'chat-message')).toBe(false);

      // Verify same-account device sync relays ONLY to another socket authenticated as the same account
      const bobDevice2 = new WebSocket(url);
      await new Promise<void>((res) => bobDevice2.once('open', () => res()));
      const bob2Msgs: Array<Record<string, unknown>> = [];
      bobDevice2.on('message', (d) => bob2Msgs.push(JSON.parse(d.toString())));
      await authClient(bobDevice2, bob2Msgs, bobId);

      verifyWs.send(
        JSON.stringify({
          type: 'chat-self-sync',
          payload: { action: 'sync-request', marker: 'bob-sync-1' },
        })
      );
      await new Promise((r) => setTimeout(r, 50));
      expect(bob2Msgs.some((m) => m.type === 'chat-self-sync')).toBe(true);
      expect(hostMessages.some((m) => m.type === 'chat-self-sync')).toBe(false); // Alice must NOT receive Bob's sync!

      bobDevice2.close();
      verifyWs.close();

      // Regression: same messageId sent to TWO offline group members must queue independently for both
      const carolId = await generateAccountIdentity();
      const daveId = await generateAccountIdentity();
      for (const member of [carolId, daveId]) {
        const initWs = new WebSocket(url);
        await new Promise<void>((res) => initWs.once('open', () => res()));
        const initMsgs: Array<Record<string, unknown>> = [];
        initWs.on('message', (d) => initMsgs.push(JSON.parse(d.toString())));
        await authClient(initWs, initMsgs, member);
        initWs.close();
      }
      await new Promise((r) => setTimeout(r, 40));
      senderWs.send(
        JSON.stringify({
          type: 'chat-send',
          toCode: carolId.friendCode,
          packet: { messageId: 'grp-shared-1', content: 'hello group' },
        })
      );
      senderWs.send(
        JSON.stringify({
          type: 'chat-send',
          toCode: daveId.friendCode,
          packet: { messageId: 'grp-shared-1', content: 'hello group' },
        })
      );
      await new Promise((r) => setTimeout(r, 60));

      const carolWs = new WebSocket(url);
      await new Promise<void>((res) => carolWs.once('open', () => res()));
      const carolMsgs: Array<Record<string, unknown>> = [];
      carolWs.on('message', (d) => carolMsgs.push(JSON.parse(d.toString())));
      await authClient(carolWs, carolMsgs, carolId);
      expect(
        carolMsgs.some(
          (m) =>
            m.type === 'chat-message' &&
            (m.packet as { messageId?: string })?.messageId === 'grp-shared-1'
        )
      ).toBe(true);
      carolWs.send(JSON.stringify({ type: 'chat-ack', messageId: 'grp-shared-1' }));
      carolWs.close();

      const daveWs = new WebSocket(url);
      await new Promise<void>((res) => daveWs.once('open', () => res()));
      const daveMsgs: Array<Record<string, unknown>> = [];
      daveWs.on('message', (d) => daveMsgs.push(JSON.parse(d.toString())));
      await authClient(daveWs, daveMsgs, daveId);
      expect(
        daveMsgs.some(
          (m) =>
            m.type === 'chat-message' &&
            (m.packet as { messageId?: string })?.messageId === 'grp-shared-1'
        )
      ).toBe(true);
      daveWs.send(JSON.stringify({ type: 'chat-ack', messageId: 'grp-shared-1' }));
      daveWs.close();

      hostWs.close();
      senderWs.close();
    } finally {
      instance.close();
    }
  });

  it('encrypts files client-side, verifies SHA-256, and serves blind /blob/:id drop CRUD', async () => {
    const plain = randomBytes(20_000);
    const enc = await encryptFileBytes(plain);
    const dec = await decryptFileBytes(
      enc.ciphertext,
      enc.keyBase64,
      enc.ivBase64,
      enc.sha256
    );
    expect(dec).toEqual(plain);

    // Tampered expected SHA-256 must fail integrity check
    await expect(
      decryptFileBytes(enc.ciphertext, enc.keyBase64, enc.ivBase64, '0'.repeat(64))
    ).rejects.toThrow(/SHA-256/);

    // Verify PUT -> GET -> DELETE on local relay HTTP /blob/:id endpoint
    const instance = startSignalingServer(0);
    try {
      if (!instance.server.listening) {
        await new Promise<void>((res) => instance.server.once('listening', () => res()));
      }
      const port = (instance.server.address() as AddressInfo).port;
      const dropId = 'drop_test_123456';
      const dropUrl = `http://127.0.0.1:${port}/blob/${dropId}`;

      // 1. Unauthenticated PUT must be rejected with 401
      const unauthPut = await fetch(dropUrl, {
        method: 'PUT',
        body: toArrayBuffer(enc.ciphertext),
      });
      expect(unauthPut.status).toBe(401);

      // 2. Register an account via ECDSA challenge-response
      const uploaderId = await generateAccountIdentity();
      const ws = new WebSocket(`ws://127.0.0.1:${port}`);
      await new Promise<void>((res) => ws.once('open', () => res()));
      const wsMsgs: Array<Record<string, unknown>> = [];
      ws.on('message', (d) => wsMsgs.push(JSON.parse(d.toString())));
      ws.send(
        JSON.stringify({
          type: 'chat-auth-request',
          code: uploaderId.friendCode,
          signingPublicJwk: uploaderId.signingPublicJwk,
          encryptionPublicJwk: uploaderId.encryptionPublicJwk,
        })
      );
      await new Promise((r) => setTimeout(r, 40));
      const ch = wsMsgs.find((m) => m.type === 'chat-challenge');
      const normCode = uploaderId.friendCode.replace(/[^a-zA-Z0-9]/g, '').toUpperCase();
      const authSig = await signAuthChallenge(
        normCode,
        String(ch!.nonce),
        uploaderId.signingPrivateJwk
      );
      ws.send(
        JSON.stringify({
          type: 'chat-auth-response',
          code: uploaderId.friendCode,
          signature: authSig,
        })
      );
      await new Promise((r) => setTimeout(r, 40));

      // 3. Authenticated PUT with valid ECDSA signature succeeds
      const ts = Date.now();
      const blobSig = await signBlobUpload(dropId, ts, uploaderId.signingPrivateJwk);
      const putRes = await fetch(dropUrl, {
        method: 'PUT',
        headers: {
          'X-Auth-Code': uploaderId.friendCode,
          'X-Auth-Timestamp': String(ts),
          'X-Auth-Signature': blobSig,
        },
        body: toArrayBuffer(enc.ciphertext),
      });
      expect(putRes.ok).toBe(true);
      ws.close();

      const getRes = await fetch(dropUrl);
      expect(getRes.ok).toBe(true);
      const fetchedBytes = new Uint8Array(await getRes.arrayBuffer());
      const decryptedAfterFetch = await decryptFileBytes(
        fetchedBytes,
        enc.keyBase64,
        enc.ivBase64,
        enc.sha256
      );
      expect(decryptedAfterFetch).toEqual(plain);

      const delRes = await fetch(dropUrl, { method: 'DELETE' });
      expect(delRes.ok).toBe(true);

      const afterDel = await fetch(dropUrl);
      expect(afterDel.status).toBe(404);
    } finally {
      instance.close();
    }
  });

  it('encrypts/decrypts streaming P2P chunks with unique IVs and rejects reordered chunkIndex AAD', async () => {
    const mat = await generateStreamEncryptionMaterial();
    const chunk0 = randomBytes(64 * 1024);
    const chunk1 = randomBytes(1024);

    const frame0 = await encryptStreamChunk(chunk0, mat.key, mat.ivPrefix, 0);
    const frame1 = await encryptStreamChunk(chunk1, mat.key, mat.ivPrefix, 1);

    const dec0 = await decryptStreamChunk(frame0, mat.key, mat.ivPrefix);
    const dec1 = await decryptStreamChunk(frame1, mat.key, mat.ivPrefix);

    expect(dec0.chunkIndex).toBe(0);
    expect(dec0.plainBytes).toEqual(chunk0);
    expect(dec1.chunkIndex).toBe(1);
    expect(dec1.plainBytes).toEqual(chunk1);

    // Tampering with the wire chunkIndex header must fail AES-GCM AAD verification
    const tampered = frame1.slice(0);
    new DataView(tampered).setUint32(0, 99, false);
    await expect(
      decryptStreamChunk(tampered, mat.key, mat.ivPrefix)
    ).rejects.toThrow();
  });

  it('relays 1-to-1 voice call-signal packets and serves /turn-credentials', async () => {
    const instance = startSignalingServer(0);
    try {
      if (!instance.server.listening) {
        await new Promise<void>((res) => instance.server.once('listening', () => res()));
      }
      const port = (instance.server.address() as AddressInfo).port;
      const wsUrl = `ws://127.0.0.1:${port}`;
      const turnRes = await fetch(`http://127.0.0.1:${port}/turn-credentials`);
      expect(turnRes.ok).toBe(true);
      const turnBody = (await turnRes.json()) as { iceServers?: unknown[] };
      expect(Array.isArray(turnBody.iceServers)).toBe(true);
      expect(turnBody.iceServers!.length).toBeGreaterThan(0);

      const alice = await generateAccountIdentity();
      const bob = await generateAccountIdentity();

      const authWs = async (id: typeof alice) => {
        const ws = new WebSocket(wsUrl);
        const inbox: Array<Record<string, unknown>> = [];
        ws.on('message', (d) => inbox.push(JSON.parse(d.toString())));
        await new Promise<void>((res) => ws.once('open', () => res()));
        ws.send(
          JSON.stringify({
            type: 'chat-auth-request',
            code: id.friendCode,
            signingPublicJwk: id.signingPublicJwk,
            encryptionPublicJwk: id.encryptionPublicJwk,
          })
        );
        await new Promise((r) => setTimeout(r, 40));
        const ch = inbox.find((m) => m.type === 'chat-challenge');
        const norm = id.friendCode.replace(/[^a-zA-Z0-9]/g, '').toUpperCase();
        const sig = await signAuthChallenge(norm, String(ch!.nonce), id.signingPrivateJwk);
        ws.send(JSON.stringify({ type: 'chat-auth-response', code: id.friendCode, signature: sig }));
        await new Promise((r) => setTimeout(r, 40));
        expect(inbox.some((m) => m.type === 'chat-registered')).toBe(true);
        return { ws, inbox, norm };
      };

      const a = await authWs(alice);
      const b = await authWs(bob);

      // 1. Alice sends call offer to online Bob
      a.ws.send(
        JSON.stringify({
          type: 'call-signal',
          toCode: bob.friendCode,
          payload: {
            kind: 'offer',
            callId: 'call_test_1',
            fromName: 'Alice',
            sdp: { type: 'offer', sdp: 'v=0\r\n' },
          },
        })
      );
      await new Promise((r) => setTimeout(r, 50));
      const receivedOffer = b.inbox.find(
        (m) => m.type === 'call-signal' && (m.payload as { kind?: string })?.kind === 'offer'
      );
      expect(receivedOffer).toBeDefined();
      expect(receivedOffer?.fromCode).toBe(a.norm);

      // 2. Bob sends answer back to Alice
      b.ws.send(
        JSON.stringify({
          type: 'call-signal',
          toCode: alice.friendCode,
          payload: {
            kind: 'answer',
            callId: 'call_test_1',
            sdp: { type: 'answer', sdp: 'v=0\r\n' },
          },
        })
      );
      await new Promise((r) => setTimeout(r, 50));
      expect(
        a.inbox.some(
          (m) => m.type === 'call-signal' && (m.payload as { kind?: string })?.kind === 'answer'
        )
      ).toBe(true);

      // 3. Calling an offline user returns call-unavailable
      b.ws.close();
      await new Promise((r) => setTimeout(r, 50));
      a.ws.send(
        JSON.stringify({
          type: 'call-signal',
          toCode: bob.friendCode,
          payload: {
            kind: 'offer',
            callId: 'call_test_2',
            fromName: 'Alice',
            sdp: { type: 'offer', sdp: 'v=0\r\n' },
          },
        })
      );
      await new Promise((r) => setTimeout(r, 50));
      expect(a.inbox.some((m) => m.type === 'call-unavailable')).toBe(true);

      // 4. Sending a message to a non-existent friend code must be rejected and NOT queued
      const ghostCode = 'GHOST-9999-XXXX';
      a.ws.send(
        JSON.stringify({
          type: 'chat-send',
          toCode: ghostCode,
          packet: { messageId: 'msg_ghost_1', content: 'secret' },
        })
      );
      await new Promise((r) => setTimeout(r, 50));
      expect(
        a.inbox.some(
          (m) => m.type === 'chat-rejected' && m.reason === 'not-found'
        )
      ).toBe(true);

      // If an attacker later registers ghostCode, they must NOT receive msg_ghost_1
      const attacker = await generateAccountIdentity();
      const attackerWs = new WebSocket(wsUrl);
      const attackerInbox: Array<Record<string, unknown>> = [];
      attackerWs.on('message', (d) => attackerInbox.push(JSON.parse(d.toString())));
      await new Promise<void>((res) => attackerWs.once('open', () => res()));
      attackerWs.send(
        JSON.stringify({
          type: 'chat-auth-request',
          code: ghostCode,
          signingPublicJwk: attacker.signingPublicJwk,
          encryptionPublicJwk: attacker.encryptionPublicJwk,
        })
      );
      await new Promise((r) => setTimeout(r, 40));
      const chAttacker = attackerInbox.find((m) => m.type === 'chat-challenge');
      const normGhost = ghostCode.replace(/[^a-zA-Z0-9]/g, '').toUpperCase();
      const sigAttacker = await signAuthChallenge(
        normGhost,
        String(chAttacker!.nonce),
        attacker.signingPrivateJwk
      );
      attackerWs.send(
        JSON.stringify({
          type: 'chat-auth-response',
          code: ghostCode,
          signature: sigAttacker,
        })
      );
      await new Promise((r) => setTimeout(r, 60));
      expect(attackerInbox.some((m) => m.type === 'chat-registered')).toBe(true);
      expect(attackerInbox.some((m) => m.type === 'chat-message')).toBe(false);

      // 5. Permanently retiring a friend code purges it, blocks future messages, and blocks reuse
      attackerWs.send(JSON.stringify({ type: 'chat-retire', code: ghostCode }));
      await new Promise((r) => setTimeout(r, 50));
      expect(attackerInbox.some((m) => m.type === 'chat-retired')).toBe(true);

      // Lookup now reports retired: true with null keys
      a.ws.send(JSON.stringify({ type: 'chat-lookup', code: ghostCode }));
      await new Promise((r) => setTimeout(r, 40));
      expect(
        a.inbox.some(
          (m) =>
            m.type === 'chat-peer-key' &&
            m.code === normGhost &&
            m.retired === true &&
            m.encryptionPublicJwk === null
        )
      ).toBe(true);

      // Sending a message to a retired code is rejected with reason: 'retired'
      a.ws.send(
        JSON.stringify({
          type: 'chat-send',
          toCode: ghostCode,
          packet: { messageId: 'msg_after_retire', content: 'hello?' },
        })
      );
      await new Promise((r) => setTimeout(r, 40));
      expect(
        a.inbox.some(
          (m) => m.type === 'chat-rejected' && m.reason === 'retired'
        )
      ).toBe(true);

      // Attempting to re-register the retired code is rejected
      const reuser = await generateAccountIdentity();
      const reuserWs = new WebSocket(wsUrl);
      const reuserInbox: Array<Record<string, unknown>> = [];
      reuserWs.on('message', (d) => reuserInbox.push(JSON.parse(d.toString())));
      await new Promise<void>((res) => reuserWs.once('open', () => res()));
      reuserWs.send(
        JSON.stringify({
          type: 'chat-auth-request',
          code: ghostCode,
          signingPublicJwk: reuser.signingPublicJwk,
          encryptionPublicJwk: reuser.encryptionPublicJwk,
        })
      );
      await new Promise((r) => setTimeout(r, 40));
      expect(
        reuserInbox.some(
          (m) =>
            m.type === 'error' &&
            String(m.message).toLowerCase().includes('retired')
        )
      ).toBe(true);

      reuserWs.close();
      attackerWs.close();
      a.ws.close();
    } finally {
      instance.close();
    }
  });
});
