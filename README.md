# Messaging (`messaging.noohabdulaal.com`)

A local-first, web-only messaging app built with **SolidJS + TypeScript + Vite** and deployable on **Cloudflare Pages + Workers (Durable Objects)**.

- **Zero WASM / Zero Desktop Wrappers / Zero Third-Party Crypto Libraries** — strictly native browser **Web Crypto API** (`ECDSA P-256`, `ECDH P-256`, `PBKDF2-HMAC-SHA256`, `AES-256-GCM`, `SHA-256`), `CompressionStream` / `DecompressionStream` (`gzip`), `MediaRecorder`, and **WebAuthn / Passkeys**.
- **No Phone Number, Email, or Central Chat Database** — every account lives in its own isolated IndexedDB (`app_profile_<accountId>`), explicitly closed and cleared from memory on switch/lock.
- **Tiny Production Bundle** — **~51 KB gzipped JS** (+ 3.5 KB CSS).

---

## Features

- **Numberless Multi-Account Identity**
  - Generates local `ECDSA` + `ECDH P-256` keypairs and a collision-resistant 12-character Base32 friend code (`XXXX-XXXX-XXXX`, $\approx 1.15 \times 10^{18}$ possibilities).
  - Strict per-account IndexedDB isolation (`messaging_account_registry` + `app_profile_<accountId>`).
  - Optional **Profile PIN** (`PBKDF2` + `AES-256-GCM` encryption at rest) and **WebAuthn Passkeys**.
  - Requests persistent browser storage via `navigator.storage.persist()`.
- **E2E-Encrypted Direct & Group Messaging**
  - Live messaging across same-origin tabs (`BroadcastChannel`) and across devices via an ephemeral WebSocket relay.
  - **ECDSA challenge-response authentication + key pinning** stops friend-code hijacking.
  - **First-message E2E encryption** via `chat-lookup` (`ECDH P-256` + `AES-256-GCM`).
  - **Offline delivery queue** (14-day TTL, max 500 messages per code) deleted immediately on `chat-ack`.
  - **Group chats** with shared `AES-256-GCM` group key, admin roles, add/remove/leave, and **automatic key rotation** when someone leaves or is removed.
  - **Sender-only / unsent message deletion** verified by signature and tombstoned across synced devices.
- **Hybrid Encrypted File & Voice Sharing**
  - Client-side `AES-256-GCM` encryption with `SHA-256` integrity verification.
  - Streams **directly P2P via WebRTC DataChannels** when the recipient is online — files over **15 MB** use constant-memory **64 KB chunk-by-chunk `AES-256-GCM` streaming straight to disk (OPFS)** with **no size limit**.
  - Falls back to a **blind encrypted temporary drop** (`/blob/:dropId`, 7-day TTL) with **ECDSA-authenticated `PUT` uploads** (`401` on unauthenticated requests) — Durable Object SQLite up to 1.5 MB out-of-the-box, or optional **Cloudflare R2** up to 15 MB.
  - Built-in **voice messages** via native `MediaRecorder` (`audio/webm` / `audio/mp4` fallback).
- **Live Open-Device Sync**
  - Automatically syncs and merges chats/messages (including delete tombstones) whenever two devices/tabs with the same account are open simultaneously, encrypted with the account's own key.
- **Encrypted Single-File Backups (`.enc`) & P2P Device Transfer**
  - Export/restore gzipped, authenticated `.enc` archives (`MSGBKP01`) with clean wrong-passphrase handling.
  - Direct browser-to-browser **WebRTC DataChannel** account transfer with QR pairing, 16KB–64KB chunked backpressure, `SHA-256` verification, and a serverless **Manual Copy-Paste SDP** fallback.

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

See **[DEPLOYMENT.md](./DEPLOYMENT.md)** for step-by-step instructions to deploy to **Cloudflare Pages** (`https://messaging.noohabdulaal.com`) and **Cloudflare Workers + Durable Objects** (`wss://relay.messaging.noohabdulaal.com` or same-origin `/ws-signaling`).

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
