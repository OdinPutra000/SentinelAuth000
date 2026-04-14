# 🛡️ SentinelAuth — Three-Device Cybersecurity Demo

> A multi-role, real-time cybersecurity simulation demonstrating OTP authentication, MITM attacks, payload interception, and server-side defense mechanisms — synchronized across **three physical devices** with near-zero latency.

---

## 🚀 Quick Start — Three Physical Devices

### Step 1 — Start the Server (on one machine)

```bash
npm install
npm run dev
# Server starts at http://localhost:3000
```

### Step 2 — Find your Network IP

The server console prints your IP automatically:
```
║  NETWORK: http://192.168.1.x:3000
```

### Step 3 — Open Setup Page on Each Device

On **every device** (phone, tablet, laptop), navigate to:
```
http://192.168.1.x:3000/setup.html
```
This page auto-detects the server and shows you the exact URL for each role — with one-click copy.

### Step 4 — Each Device Picks a Role

| Device | URL to Open | Login | Role |
|--------|-------------|-------|------|
| 📱 Device 1 (Admin) | `http://192.168.x.x:3000/admin.html` | `admin123` | Authenticated User |
| 💻 Device 2 (Attacker) | `http://192.168.x.x:3000/attacker.html` | `hack3r` | MITM Adversary |
| 🖥️ Device 3 (Server) | `http://192.168.x.x:3000/server-control.html` | `server123` | Server Operator |

> **All devices must be on the same Wi-Fi network** as the machine running `node server.js`.

---

## 🎭 Three Roles

| Role | Page | Credential | Description |
|------|------|------------|-------------|
| 🛡️ **Admin** | `admin.html` | `admin` / `admin123` | Authenticated user — requests & submits OTPs |
| 🖥️ **Server** | `server-control.html` | `server` / `server123` | Operator — monitors attacks, controls intercepted packets |
| 💀 **Attacker** | `attacker.html` | `attacker` / `hack3r` | MITM adversary — intercepts packets in passive/tamper/replay modes |

---

## ⚡ How the Three-Device Sync Works

```
Admin Device ──WebSocket──▶ Node.js Server ──WebSocket──▶ Attacker Device
                                   │
                                   └──WebSocket──▶ Server Operator Device
```

- All messages route through the `server.js` WebSocket hub in real time
- **TCP_NODELAY** is enabled (Nagle algorithm disabled) → each message flushes instantly
- Server-side **ping every 15 s** keeps all WebSocket connections alive
- Each client has **exponential backoff reconnect** (500ms → 5000ms)
- **All three devices update simultaneously** — no perceptible lag on a local Wi-Fi

---

## 🖥️ Server Control Panel Features

| Action | Effect |
|--------|--------|
| ↗ **Forward Original** | Forwards the captured packet unchanged to server verification |
| ✏️ **Forward Tampered** | Replaces the OTP with a custom value (tests HMAC detection) |
| 🚫 **Drop Packet** | Destroys the packet — admin must request a new OTP |
| 🔄 **Resend OTP** | Invalidates current session and issues a fresh OTP to admin |

---

## 🔐 Cryptographic Flow

```
OTP Generated (random 6-digit)
  ↓ SHA-256(OTP + Salt)  → stored server-side (never the raw OTP)
  ↓ HMAC-SHA256(OTP + Nonce, SecretKey) → sent with payload
  ↓
Payload sent → [MITM zone] → Server verifies:
  ✓ Nonce not reused     → blocks replay attacks
  ✓ HMAC matches         → blocks tampering
  ✓ SHA-256 hash matches → verifies correct OTP
```

---

## 💻 Single Machine / Tab Mode (fallback)

If you don't have three devices, open all three pages as **browser tabs** in the same window.
The app automatically detects when WebSocket isn't available and falls back to **BroadcastChannel** (same browser, same origin only).

---

---

## 🌐 Deployed on GitHub Pages

The project is now configured for automated deployment to GitHub Pages.

**Repository:** [SentinelAuth000](https://github.com/OdinPutra000/SentinelAuth000)

### How to Activate Deployment:
1. Go to your repository on GitHub.
2. Navigate to **Settings** > **Pages**.
3. Under **Build and deployment** > **Source**, select **GitHub Actions**.
4. The deployment will start automatically!

> **Note:** GitHub Pages uses `BroadcastChannel` for communication. This means all roles (Admin, Server, Attacker) must be open in the same browser (different tabs) on the same device. For a real cross-device demo, run the Node.js server locally.

---

## 🛠️ Troubleshooting
...


| Problem | Fix |
|---------|-----|
| Other devices can't connect | Allow port 3000 in Windows Firewall |
| Connection keeps dropping | Make sure all devices stay on the same Wi-Fi |
| Page shows "offline" | Check that `node server.js` is still running |
| Want to reset state | Restart `node server.js` — all sessions clear |

---

## 📁 File Structure

```
├── index.html           → redirects to login.html
├── login.html           → 3-panel role selector with setup guide link
├── setup.html           → 🆕 Three-device setup guide + live device URLs
├── admin.html           → Admin OTP panel with crypto visualizer
├── server-control.html  → Server Control Panel
├── attacker.html        → Attacker MITM console
├── flowchart.html       → Educational flow diagram
├── server.js            → Node.js WebSocket server (optimized for multi-device)
├── render.yaml          → Render.com deployment config
└── package.json
```
"# SentinelAuth000" 
