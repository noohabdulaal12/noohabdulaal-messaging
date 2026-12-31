# Messaging

**Live Demo:** **[https://messaging.noohabdulaal.com](https://messaging.noohabdulaal.com)**

> **10-Second Test:** Open the live demo in two browser tabs (or on your phone + desktop) → create a local account in each (no phone/email needed) → click your **`#CODE · Copy`** chip at the top → click **`+ New`** in the other tab and paste the code to send E2E-encrypted messages, files, or start a voice call.

![Messaging Desktop View](./desktop-view.png)

A local-first, web-only messaging app built with **SolidJS + TypeScript + Vite** and deployable on **Cloudflare Workers Static Assets + Durable Objects**.

- **Zero WASM / Zero Desktop Wrappers / Zero Third-Party Crypto Libraries** — strictly native browser **Web Crypto API** (`ECDSA P-256`, `ECDH P-256`, `PBKDF2-HMAC-SHA256`, `AES-256-GCM`, `SHA-256`), `CompressionStream` / `DecompressionStream` (`gzip`), `MediaRecorder`, and **WebAuthn / Passkeys**.
- **No Phone Number, Email, or Central Chat Database** — every account lives in its own isolated IndexedDB (`app_profile_<accountId>`) and OPFS directory, explicitly closed and cleared from memory on switch/lock.
- **Tiny Production Bundle** — **~69 KB gzipped JS** (+ 4.5 KB CSS).

---

## Features

- **Numberless Multi-Account Identity**
  - Generates local `ECDSA` + `ECDH P-256` keypairs and a collision-resistant 12-character Base32 friend code (`XXXX-XXXX-XXXX`, $\approx 1.15 \times 10^{18}$ possibilities).
  - Strict per-account IndexedDB isolation (`messaging_account_registry` + `app_profile_<accountId>`).
  - Optional **Profile PIN** (`PBKDF2-HMAC-SHA256`, 600,000 iterations + unique 16-byte random salt + `AES-256-GCM` encryption at rest) and **WebAuthn Passkeys**.
  - Requests persistent browser storage via `navigator.storage.persist()`.
- **E2E-Encrypted Direct & Group Messaging**
  - Live messaging across same-origin tabs (`BroadcastChannel`) and across devices via an ephemeral WebSocket relay.
  - **ECDSA challenge-response authentication + key pinning + permanent retirement on account deletion** stops friend-code hijacking and squatting; messages to non-existent or retired codes are rejected (no plaintext fallback).
  - **First-message E2E encryption** via `chat-lookup` (`ECDH P-256` + `AES-256-GCM` with fresh 96-bit random IV per message).
  - **Offline delivery queue** (14-day TTL, max 500 messages per code) deleted immediately on `chat-ack`.
  - **Group chats** with shared `AES-256-GCM` group key, admin roles, contact picker, `GRP1:` offline invite codes, and **automatic key rotation** when someone leaves or is removed.
  - **Contacts, blocking, muting, friend-code changes** (with signed automatic contact updates), and **local-only message deletion** ("Delete for me").
- **1-to-1 Encrypted Voice Calls & Hybrid File Sharing**
  - **1-to-1 DTLS-SRTP WebRTC voice calls** with ECDSA-authenticated ephemeral Cloudflare Realtime TURN credentials (1,000 GB/mo free tier) + STUN fallback.
  - Client-side `AES-256-GCM` file encryption (fresh 256-bit key + 96-bit IV per file) with `SHA-256` integrity verification.
  - Streams **directly P2P via WebRTC DataChannels** when the recipient is online — files over **15 MB** use constant-memory **64 KB chunk-by-chunk `AES-256-GCM` streaming** (unique nonce per chunk + chunkIndex AAD) stored in per-account **OPFS** for inline video/PDF viewing and on-demand download.
  - Falls back to a **blind encrypted temporary drop** (`/blob/:dropId`, 7-day TTL, capped at 200 blobs in DO SQLite) with **ECDSA-authenticated `PUT` uploads** (`401` on unauthenticated requests) — up to 1.5 MB out-of-the-box, or optional **Cloudflare R2** up to 15 MB.
  - Built-in **voice messages** via native `MediaRecorder` (`audio/webm` / `audio/mp4` fallback).
- **Live Open-Device Sync**
  - Automatically syncs chats, messages, contacts, blocks, mutes, profile, and recent media bidirectionally whenever two devices/tabs with the same account are open simultaneously, encrypted with the account's own key.
- **Encrypted Single-File Backups (`.enc`) & P2P Device Transfer**
  - Export/restore gzipped, authenticated `.enc` archives (`MSGBKP01`, 600,000 PBKDF2 iterations + unique 16-byte salt + 12-byte IV) with clean wrong-passphrase handling.
  - Direct browser-to-browser **WebRTC DataChannel** account transfer with QR pairing, 16KB–64KB chunked backpressure, `SHA-256` verification, and a serverless **Manual Copy-Paste SDP** fallback.

---

## Security & Privacy Caveats

- **Large OPFS Files (> 15 MB) Are Not PIN-Encrypted at Rest:** IndexedDB records (identity, contacts, chats, messages, and ≤ 15 MB inline attachments) are encrypted with your Profile PIN vault key (`PBKDF2` 600,000 iterations + `AES-256-GCM`). However, large files (> 15 MB) stored in the browser's Origin Private File System (`app_profile_<accountId>/`) are isolated by per-account directory and are **not** encrypted with the Profile PIN.
- **No Forward Secrecy (Static ECDH / Group Keys):** Direct chats derive a static shared `ECDH P-256` key and groups use a shared `AES-256-GCM` key (rotated on member removal/leave). Every message uses a fresh random 96-bit `AES-GCM` IV, but compromising a device's private key can decrypt past recorded ciphertext (unlike Signal's Double Ratchet).
- **TOFU Key Directory:** Clients trust the relay's first-seen public key for a new friend code without an out-of-band safety-number verification UI.
- **Relay Abuse Protections:** The Cloudflare Durable Object enforces per-IP registration limits (15/hr), ECDSA-authenticated TURN minting (30/hr/IP), per-socket rate limits (60 events/10s), max 500 queued offline messages per code (14-day TTL), and max 200 temporary encrypted drops in SQLite (7-day TTL).

---

## Local Development

```bash
npm install
npm run dev
```

Starts both:
1. **Vite Web App** on `http://localhost:5173` (proxying `/ws-signaling` and `/blob` automatically).
2. **Local Node.js Relay** (`server/signaling.ts`) on `ws://localhost:8787`.

### Scripts

- `npm run dev` — Run Vite web app + local relay together
- `npm run dev:web` — Run Vite only
- `npm run dev:signal` — Run local relay (`server/signaling.ts`) only
- `npm run typecheck` — Run `tsc --noEmit`
- `npm run build` — Typecheck and build production bundle to `dist/`
- `npm test` — Run automated Vitest integration suite

---

## Deployment

See **[DEPLOYMENT.md](./DEPLOYMENT.md)** for step-by-step instructions to deploy to **Cloudflare Pages** (`https://messaging.noohabdulaal.com`) and **Cloudflare Workers + Durable Objects** (`wss://messaging-relay.noohabdulaal.com` or same-origin `/ws-signaling`).

---

## Project Structure

- `src/crypto/` — Native Web Crypto API identity keys, challenge/upload signing, PIN vault cipher, gzip compression, `.enc` backup format, file encryption, and WebAuthn Passkeys.
- `src/storage/` — Account registry (`messaging_account_registry`), isolated per-account IndexedDB sessions (`app_profile_<accountId>`), persistent storage helper, and backup manager.
- `src/transfer/` — Live messaging + auto-sync client (`BroadcastChannel` + WebSocket), WebRTC chunked transfer engine, QR SVG generator, and signaling client.
- `src/state/` & `src/components/` — Fine-grained SolidJS reactive store and minimal UI.
- `server/signaling.ts` — Local Node.js relay mirroring the Cloudflare Worker protocol.
- `worker/` — Cloudflare Worker + Durable Object (WebSocket Hibernation API, SQLite offline queue & key pinning, optional R2 binding).
- `public/` — Cloudflare Pages `_headers` and `_redirects`.
- `tests/` — Vitest suite verifying crypto, isolation, backups, WebRTC framing, auth, offline queue, sync isolation, and authenticated `/blob/:id` uploads.
