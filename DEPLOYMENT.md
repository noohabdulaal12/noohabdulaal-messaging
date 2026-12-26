# Deployment & Testing Guide (`messaging.noohabdulaal.com`)

This guide deploys **Messaging** using a **Cloudflare-only** setup:
- **Frontend:** Cloudflare Pages → `https://messaging.noohabdulaal.com`
- **Relay (WebSocket + WebRTC signaling):** Cloudflare Worker + Durable Objects (WebSocket Hibernation API) → `wss://relay.messaging.noohabdulaal.com`

All user data (keys, chats, messages, `.enc` backups) stays **100% in the browser's isolated IndexedDB** with zero cloud database.

---

## 1. Prerequisites
- Your domain (`noohabdulaal.com`) added to your **Cloudflare** account (DNS managed by Cloudflare).
- **Node.js 20+** installed locally.
- Wrangler CLI: `npm install -g wrangler` (or run via `npx wrangler`).

---

## 2. Deploy the Relay Worker (`wss://relay.messaging.noohabdulaal.com`)

```bash
cd worker
npx wrangler login
npx wrangler deploy
```

What this does:
- Deploys `worker/src/index.ts` with the `RelayRoom` Durable Object (SQLite-backed, WebSocket Hibernation enabled).
- Automatically attaches the custom domain `relay.messaging.noohabdulaal.com` with TLS (`wss://`).

> **Note:** On the Cloudflare **Free plan**, Durable Objects with SQLite work immediately (up to 100k requests/day). For higher usage, upgrade to the Workers Paid plan (\$5/mo).

Verify it's live:
```bash
curl https://relay.messaging.noohabdulaal.com/health
```
Expected response:
```json
{"status":"ok","service":"messaging-relay","domain":"messaging.noohabdulaal.com"}
```

*(Optional alternative: if you prefer same-origin routing `wss://messaging.noohabdulaal.com/ws-signaling` instead of a second subdomain, uncomment Option B in `worker/wrangler.toml` and leave `VITE_SIGNALING_URL` blank.)*

---

## 3. Deploy the Frontend to Cloudflare Pages (`https://messaging.noohabdulaal.com`)

### Option A — Git Integration (recommended)
1. Push this repo to GitHub/GitLab.
2. In **Cloudflare Dashboard → Workers & Pages → Create → Pages → Connect to Git**.
3. Configure build settings:
   - **Framework preset:** `None` (or `Vite`)
   - **Build command:** `npm run build`
   - **Build output directory:** `dist`
4. Under **Settings → Environment variables**, add:
   - `VITE_SIGNALING_URL` = `wss://relay.messaging.noohabdulaal.com`
5. Under **Custom domains**, add **`messaging.noohabdulaal.com`** and activate it.
6. Trigger a redeploy so the `VITE_SIGNALING_URL` variable is baked into `dist/`.

### Option B — Direct CLI Upload
```bash
# From project root (Windows PowerShell)
$env:VITE_SIGNALING_URL = "wss://relay.messaging.noohabdulaal.com"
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
Verifies ECDSA/ECDH key generation, message signing, PIN vault encryption, isolated IndexedDB sessions, `.enc` backup/restore, chunked WebRTC framing/SHA-256 verification, and WebSocket signaling/chat relay.

### B. Live Production Smoke Test (`https://messaging.noohabdulaal.com`)
1. **Account & Isolation:**
   - Open `https://messaging.noohabdulaal.com` on **Device 1 (Desktop)**.
   - Click **Create account**, enter a name and optional PIN, then note your friend code (e.g., `#482-910`).
   - Open **Settings → Storage & diagnostics** to confirm persistent storage and `messaging_account_registry` / `app_profile_<id>`.
2. **Cross-Device Live Messaging (E2E Encrypted):**
   - Open `https://messaging.noohabdulaal.com` on **Device 2 (Phone)** (even on cellular data!).
   - Create a second account on Device 2.
   - Click **Chats → + New**, enter Device 1's name and friend code (`482-910`), and send a message.
   - Confirm it arrives live on Device 1 with a `✓` checkmark, then reply from Device 1 back to Device 2.
   - Subsequent messages between the two accounts are automatically **E2E encrypted** (`ECDH P-256` + `AES-256-GCM`) so the relay cannot read them.
3. **Encrypted `.enc` Backup & Restore:**
   - Go to **Backup → Back up account**, set a passphrase, and download `messaging-*.enc`.
   - Open an Incognito window at `https://messaging.noohabdulaal.com`, go to **Backup → Restore account**, try a **wrong** passphrase (should show a clean error), then restore with the right passphrase.
4. **WebRTC Device Transfer:**
   - On the receiving device/browser: **Transfer → Receive → Generate pairing code**.
   - On the sending device: **Transfer → Send** (scan the QR code or enter the 6-digit code), set a passphrase, and click **Send account**.
   - On HTTPS, **Use STUN** is enabled automatically (`stun:stun.cloudflare.com:3478`). Watch the progress bar complete and decrypt to mount the account.
5. **Passkey Lock (optional):**
   - In **Settings → Passkey**, click **Add Passkey** (works over HTTPS on `messaging.noohabdulaal.com`), then **Lock account** and unlock with Face ID / Touch ID / Windows Hello.

---

## 5. Notes & Troubleshooting
- **WebRTC across strict cellular NATs:** If two devices on different cellular networks stall during P2P transfer, configure a **Cloudflare Realtime TURN** server (free up to 1 TB/mo) or use the `.enc` backup file export/import.
- **Offline message delivery:** Enabled! When a recipient is offline, the relay temporarily queues the message in Durable Object SQLite (auto-expires after 14 days, max 500 messages per friend code), delivers it as soon as they reconnect, and deletes it immediately upon `chat-ack`.
- **Existing local data:** Because the app is now branded under `messaging_account_registry`, `MSGBKP01`, and `messaging.noohabdulaal.com`, accounts/backups created under earlier prototype names (`zerocloud_*` / `quietbox_*`) are separate — create fresh accounts for production.
- **WebAuthn origin binding:** Passkeys registered on `localhost` will not transfer to `messaging.noohabdulaal.com` (re-register the Passkey after restoring/transferring the account on the live domain).
