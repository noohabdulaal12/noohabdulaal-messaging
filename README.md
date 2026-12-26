# Quietbox — Local-First Multi-Account Messaging Prototype

A 100% browser-native, local-first messaging prototype built with **SolidJS + TypeScript + Vite**.

- **Zero Cloud Storage & Zero WASM / Tauri Wrappers**
- **Zero Third-Party Crypto Libraries** — strictly uses native browser **Web Crypto API** (`ECDSA P-256`, `ECDH P-256`, `PBKDF2-HMAC-SHA256`, `AES-256-GCM`, `SHA-256`), native `CompressionStream` / `DecompressionStream` (`gzip`), and **WebAuthn / Passkeys** (`navigator.credentials`).
- **Strict Per-Account IndexedDB Isolation** — lightweight header registry (`quietbox_account_registry`) + dedicated database per account (`app_profile_<accountId>`), explicitly closed and scrubbed from memory when switching profiles.
- **Encrypted Single-File Backups (`.enc`)** — gzipped + PBKDF2/AES-GCM authenticated single-file export & drag-and-drop restore.
- **WebRTC P2P Device Transfer** — direct browser-to-browser `RTCDataChannel` streaming (16KB–64KB chunks with `bufferedAmount` backpressure & SHA-256 verification), paired via a zero-storage local WebSocket signaling server (`server/signaling.ts`) **or** a serverless Manual Copy-Paste SDP fallback.

---

## Quick Start

```bash
npm install
npm run dev
```

`npm run dev` starts **both**:
1. **Vite Web App** on `http://localhost:5173` (with `--host` enabled for two-device LAN testing and `/ws-signaling` proxied automatically).
2. **Local WebRTC Signaling Server** (`server/signaling.ts`) on `ws://localhost:8787`.

### Individual Scripts

- `npm run dev` — Run Vite dev server + WebSocket signaling server together
- `npm run dev:web` — Run only the Vite web server (`--host` enabled; Manual SDP P2P still works with zero server!)
- `npm run dev:signal` — Run only the minimal `ws` signaling server (`server/signaling.ts`)
- `npm run typecheck` — Run `tsc --noEmit`
- `npm run build` — Typecheck and build production bundle to `dist/`
- `npm test` — Run automated Vitest suite verifying Web Crypto keys, PIN vault encryption, IndexedDB isolation, `.enc` backup/restore, DataChannel chunking, and WebSocket signaling

---

## Testing Two-Tab & Two-Device Scenarios

### 1. Multi-Account Isolation & Profile PIN / Passkey Lock
1. Create **Account A** with an optional **Profile PIN** (and/or **WebAuthn Passkey**), keeping *Seed sample ECDSA-signed chats* checked.
2. Open **Security & DB Isolation** to confirm `app_profile_<idA>` is `OPEN (ACTIVE)` and encrypted at rest (`AES-256-GCM`).
3. Click **+ New** in the left sidebar to create **Account B**. Notice `app_profile_<idA>` immediately transitions to `CLOSED`, in-memory signals clear, and `app_profile_<idB>` mounts with completely separate chats.
4. Click **Account A** in the sidebar — you are prompted for its Profile PIN / Passkey before `app_profile_<idA>` can mount.

### 2. Encrypted `.enc` Backup & Restore
1. Open **Backup & Restore**, set a passphrase under **Back Up Active Account**, and download the `.enc` file.
2. Drag and drop the `.enc` file into **Restore Account from Backup** (either in an incognito window, a second browser, or after deleting the original account in *Security & DB Isolation*).
3. Test entering a wrong passphrase first to verify clean `AES-GCM` authentication error handling, then enter the right passphrase to restore and mount the isolated `app_profile_<accountId>` database.

### 3. Peer-to-Peer WebRTC Device Transfer
1. Open a **second browser tab** (e.g., an Incognito window or second device on the same Wi-Fi visiting `http://<your-lan-ip>:5173`).
2. On the **Receiving Tab**, go to **Device Transfer (P2P)** → **Receive Account** → click **Generate Pairing Code & Wait** (displays a 6-digit code like `739-204` and QR code).
3. On the **Sending Tab** (with an unlocked account), go to **Device Transfer (P2P)** → **Send Active Account**, enter the pairing code + a transfer encryption passphrase, and click **Pair & Stream Encrypted Backup**.
4. Watch the live chunked progress bar verify the **SHA-256** digest over WebRTC DataChannels, then enter the passphrase on the Receiving Tab to decrypt and mount the account in its own isolated IndexedDB.
5. *(Serverless test)*: Switch the transport toggle to **Manual Copy-Paste SDP (Serverless Fallback)** to transfer directly between two tabs even when `server/signaling.ts` is stopped!

---

## Architecture

- `src/crypto/` — Pure Web Crypto API key generation (`ECDSA`/`ECDH`), PBKDF2 + AES-GCM vault wrapping, native `CompressionStream`/`DecompressionStream` (`gzip`), `.enc` binary container format, and WebAuthn Passkey helper.
- `src/storage/` — Lightweight account registry (`quietbox_account_registry`), isolated per-account IndexedDB session manager (`app_profile_<accountId>`), `navigator.storage.persist()` helper, and backup serializer/validator.
- `src/transfer/` — 16KB–64KB binary chunk encoder/reassembler, `bufferedAmount` backpressure controller, QR SVG generator, WebSocket signaling client, and WebRTC `RTCPeerConnection`/`RTCDataChannel` engine.
- `src/state/` & `src/components/` — Fine-grained SolidJS reactive store and UI views (strictly zero prop destructuring).
- `server/signaling.ts` — Minimal zero-storage Node.js `ws` signaling relay.
