# Deployment & Testing Guide (`messaging.noohabdulaal.com`)

This guide deploys **Messaging** using a **Cloudflare-only** setup:
- **Frontend:** Cloudflare Pages → `https://messaging.noohabdulaal.com`
- **Relay (WebSocket + WebRTC signaling + encrypted drops):** Cloudflare Worker + Durable Objects (WebSocket Hibernation API + SQLite) → `wss://messaging-relay.noohabdulaal.com`

All user identity keys, chats, groups, voice notes, files, and `.enc` backups live **100% locally in the browser's isolated IndexedDB** (`app_profile_<accountId>`). The relay only holds public keys (`code_owners`), temporary E2E-encrypted offline messages (14-day TTL, deleted on `chat-ack`), and temporary blind ciphertext file drops (7-day TTL).

---

## 1. Prerequisites
- Your domain (`noohabdulaal.com`) added to your **Cloudflare** account (DNS managed by Cloudflare).
- **Node.js 20+** installed locally.
- Wrangler CLI: `npm install -g wrangler` (or run via `npx wrangler`).

---

## 2. Deploy the Relay Worker (`wss://messaging-relay.noohabdulaal.com`)

```bash
cd worker
npx wrangler login
npx wrangler deploy
```

What this does:
- Deploys `worker/src/index.ts` with the `RelayRoom` Durable Object (SQLite-backed, WebSocket Hibernation API enabled).
- Enables **ECDSA challenge-response auth + key pinning**, **offline message queue**, **same-account live sync**, and **ECDSA-authenticated `PUT /blob/:id`** blind encrypted file drops (up to **1.5 MB** in SQLite by default).
- Automatically attaches the custom domain `messaging-relay.noohabdulaal.com` with TLS (`wss://` and `https://`).

> **Note:** On the Cloudflare **Free plan**, Durable Objects with SQLite work immediately (up to 100k requests/day). For higher usage, upgrade to the Workers Paid plan (\$5/mo).

Verify it's live (use `curl.exe` on Windows PowerShell):
```powershell
curl.exe https://messaging-relay.noohabdulaal.com/health
```
Expected response:
```json
{
  "status": "ok",
  "service": "messaging-relay",
  "domain": "messaging.noohabdulaal.com",
  "offlineQueue": true,
  "challengeAuth": true,
  "encryptedDrops": "sqlite"
}
```

### Optional: Same-Origin Route Instead of `relay.` Subdomain
If you prefer `wss://messaging.noohabdulaal.com/ws-signaling` instead of a second subdomain, uncomment **Option B** in `worker/wrangler.toml` (and add a route for `messaging.noohabdulaal.com/blob/*` as well), then leave `VITE_SIGNALING_URL` blank.

### Optional: Enable Cloudflare Realtime TURN (1 TB/mo free) for Voice Calls & Strict Cellular NATs
Voice calls and WebRTC P2P transfers work via free Cloudflare STUN by default, and automatically upgrade to **Cloudflare Realtime TURN** as soon as you set two Worker secrets:
1. In **Cloudflare Dashboard → Calls / Realtime → TURN**, click **Create TURN Key** and copy the **Key ID** and **API Token**.
2. From `worker/`, store both secrets on your relay Worker:
   ```powershell
   cd worker
   npx wrangler secret put TURN_KEY_ID
   npx wrangler secret put TURN_KEY_API_TOKEN
   ```
3. Verify `curl.exe https://messaging-relay.noohabdulaal.com/health` now shows `"turnEnabled": true`.

### Optional: Enable Cloudflare R2 for Larger Offline Files (up to 15 MB)
Without R2, offline blind encrypted file/voice drops are stored in Durable Object SQLite (up to **1.5 MB**). To raise that limit to **15 MB**:
1. Create a bucket: `npx wrangler r2 bucket create noohabdulaal-messaging-media`
2. Uncomment the `[[r2_buckets]]` block in `worker/wrangler.toml` and re-run `npx wrangler deploy`.
3. `/health` will now report `"encryptedDrops": "r2"`.

---

## 3. Deploy the Frontend to Cloudflare Pages (`https://messaging.noohabdulaal.com`)

### Option A — Git Integration (recommended)
1. Push this repo to GitHub/GitLab.
2. In **Cloudflare Dashboard → Workers & Pages → Create → Pages → Connect to Git**.
3. Configure build settings:
   - **Framework preset:** `None` (or `Vite`)
   - **Build command:** `npm run build`
   - **Build output directory:** `dist`
4. Set `VITE_SIGNALING_URL` in **Cloudflare Dashboard → Workers & Pages → your Pages project (`noohabdulaal-messaging`) → Settings → Variables and Secrets** *(older UI: Environment variables)*:
   - Click **+ Add** (under **Production** — and optionally **Preview**).
   - **Variable name:** `VITE_SIGNALING_URL`
   - **Value:** `wss://messaging-relay.noohabdulaal.com`
   - Click **Save** *(Vite bakes `VITE_*` variables into the bundle at **build time**, not runtime)*.
5. Under **Custom domains**, add **`messaging.noohabdulaal.com`** and activate it.
6. If you added `VITE_SIGNALING_URL` *after* the first build, go to **Deployments → (⋮) next to latest deployment → Retry deployment** so the variable gets baked into `dist/`.

### Option B — Direct CLI Upload
```powershell
# From project root (Windows PowerShell)
$env:VITE_SIGNALING_URL = "wss://messaging-relay.noohabdulaal.com"
npm run build
npx wrangler pages deploy dist --project-name=noohabdulaal-messaging
```
Then attach `messaging.noohabdulaal.com` under **Custom domains** in the Pages project dashboard.

Security headers (`public/_headers`) and SPA fallback (`public/_redirects`) are automatically included in `dist/`.

---

## 4. Production Testing Checklist

### A. Local Automated Tests
```bash
npm run build
npm test
```
Runs **6/6** tests verifying:
- `ECDSA`/`ECDH P-256` keys, 12-char Base32 friend codes (`XXXX-XXXX-XXXX`), message signing, and `ECDH` agreement
- Strict per-account IndexedDB isolation and `PBKDF2` + `AES-256-GCM` PIN vault encryption at rest
- Gzipped `.enc` (`MSGBKP01`) backup/restore and wrong-passphrase rejection
- WebRTC chunked framing, out-of-order reassembly, `SHA-256` verification, and `MSGSDP1:` tokens
- WebSocket signaling, ECDSA challenge-response auth, imposter keypair hijack rejection, `chat-lookup`, offline queue + `chat-ack` cleanup, and same-account `chat-self-sync` isolation
- Client-side file encryption/decryption and `/blob/:id` CRUD (`401` on unauthenticated `PUT`, `200` on ECDSA-signed `PUT`)

### B. Live Production Smoke Test (`https://messaging.noohabdulaal.com`)
1. **Account & Isolation:**
   - Open `https://messaging.noohabdulaal.com` on **Device 1 (Desktop)**.
   - Click **Create account**, enter a name and optional PIN, and note your 12-character friend code (e.g., `#K7M4-P9X2-B6TQ`).
   - Open **Settings → Storage & diagnostics** to confirm persistent storage and `messaging_account_registry` / `app_profile_<id>`.
2. **Cross-Device Direct Chat + Offline Queue:**
   - Open `https://messaging.noohabdulaal.com` on **Device 2 (Phone)** (even on cellular data!).
   - Create a second account, click **Chats → + New → Direct**, enter Device 1's name and friend code (`K7M4-P9X2-B6TQ`), and send a message.
   - Verify it arrives live on Device 1 with a `✓` checkmark (encrypted end-to-end via `chat-lookup` from message #1).
   - **Test offline delivery:** Close the tab on Device 2, send a message from Device 1, then reopen Device 2 — confirm the queued message arrives automatically and disappears from the relay on `chat-ack`.
3. **Hybrid Files & Voice Messages:**
   - Attach a small image/file (`📎`) while both devices are open → confirm it sends via `P2P`.
   - Record a short voice note (`🎤`) and send while the other device is closed → confirm it uploads encrypted, plays back inline with `<audio controls>` when reopened, and cleans up from `/blob/:id`.
4. **Group Chats & Key Rotation:**
   - Click **Chats → + New → Group**, add friend codes (comma-separated), and send a message.
   - Click **Members** in the group header to confirm admin controls (add member, remove member + automatic key rotation, or leave group).
5. **Sender-Only Delete & Open-Device Sync:**
   - Confirm the `×` delete button appears **only** on your own messages (or unsent `pending` messages), never on sent peer messages.
   - Open the same account on two tabs/devices (via `.enc` backup or **Transfer**), confirm chat history merges automatically, and confirm deleting a message on one removes it on the other without resurrecting on reconnect.
6. **Encrypted `.enc` Backup & Restore:**
   - Go to **Backup → Back up account**, download `messaging-*.enc`, then test **Restore account** in an Incognito window (wrong passphrase error first, then right passphrase).
7. **WebRTC Device Transfer:**
   - On the receiving device: **Transfer → Receive → Generate pairing code**.
   - On the sending device: **Transfer → Send**, enter the 6-digit code (or scan QR) and a passphrase, and watch the live progress bar complete.
   - On HTTPS, **Use STUN** is enabled automatically (`stun:stun.cloudflare.com:3478`).
8. **Passkey Lock (optional):**
   - In **Settings → Passkey**, click **Add Passkey**, then **Lock account** and unlock with Face ID / Touch ID / Windows Hello.

---

## 5. Notes & Troubleshooting
- **Recommended Cloudflare WAF rule:** If you share the URL publicly, add a simple rate-limit rule in the Cloudflare Dashboard on `/blob/*` to prevent bots from spamming requests.
- **WebRTC across strict cellular NATs:** If two devices on different cellular networks stall during P2P transfer, add a **Cloudflare Realtime TURN** server (free up to 1 TB/mo) or fall back to `.enc` backup file export/import.
- **WebAuthn origin binding:** Passkeys registered on `localhost` do not transfer to `messaging.noohabdulaal.com` — re-register your Passkey after restoring/transferring on the live domain.
- **Offline queue & file limits:** Undelivered offline messages expire after **14 days** (max **500 per friend code**). Blind encrypted `/blob/:id` file drops expire after **7 days** (up to **1.5 MB** in SQLite or **15 MB** with R2). When both users are online in a 1-to-1 chat, files over 15 MB stream **chunk-by-chunk with no size limit** directly P2P over WebRTC straight to disk (OPFS) using constant memory.
- **Safari / iOS storage eviction:** Clearing site data or long inactivity can clear IndexedDB — keep periodic `.enc` backups.
- **Earlier prototype data:** Accounts/backups created under earlier prototype names (`zerocloud_*` / `quietbox_*`) or old 6-digit friend codes are separate — create fresh accounts for production.
