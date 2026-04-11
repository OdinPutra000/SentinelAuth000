<h1>🛡️ SentinelAuth — Cybersecurity OTP Authentication Demo</h1>

<p>
  <img src="https://img.shields.io/badge/Node.js-WebSocket-green?logo=nodedotjs" alt="Node.js">
  <img src="https://img.shields.io/badge/Crypto-HMAC--SHA256-blue" alt="Crypto">
  <img src="https://img.shields.io/badge/Multi--Device-Real--Time-orange" alt="Multi-Device">
  <img src="https://img.shields.io/badge/License-MIT-lightgrey" alt="MIT">
</p>

<p>A <strong>real-time, two-user, multi-device</strong> cybersecurity simulation that demonstrates how HMAC-SHA256 based OTP authentication works — and how common Man-in-the-Middle (MITM) attacks like <em>passive sniffing</em>, <em>payload tampering</em>, and <em>session replay</em> are blocked by cryptographic defences.</p>

---

## 🎮 Two-Role System

| Role | Description |
|------|-------------|
| 🛡️ **Admin** | The authenticated user. Requests and submits OTPs. |
| 💀 **Attacker** | The MITM adversary. Intercepts, tampers, replays payloads in real-time. |

Both roles connect to the **same server** over **WebSocket** — works across any two devices on the same network (or globally when deployed to Render.com).

---

## 🔐 Cryptography Used

| Primitive | Purpose |
|-----------|---------|
| **SHA-256** | One-way hash of OTP+Salt stored on server (raw OTP never saved) |
| **Salt** | Random 128-bit padding — defeats rainbow table attacks |
| **HMAC-SHA256** | Message authentication using a secret key — detects tampering |
| **Nonce** | One-time token per session — blocks replay attacks |
| **Expiry** | 30-second session window — limits attack surface |

---

## ⚔️ Attack Simulations

| Attack | Behaviour | Defence |
|--------|-----------|---------|
| 👁️ **Passive Sniff** | Attacker reads OTP in transit | Payload auto-forwarded; education only |
| ✏️ **Tamper** | Attacker modifies OTP before forwarding | ❌ HMAC mismatch → **BLOCKED** |
| 🔁 **Replay** | Attacker replays cached payload, stealing the session | ❌ Nonce already used → **BLOCKED** |
| 🚫 **Block** | Attacker drops the packet entirely | Admin locked out until new OTP |

---

## 🚀 Quick Start (Local Network)

### Prerequisites
- [Node.js](https://nodejs.org/) v18+

### Steps

```bash
# 1. Clone the repository
git clone https://github.com/YOUR_USERNAME/sentinelauth.git
cd sentinelauth

# 2. Install dependencies
npm install

# 3. Start the server
node server.js
```

The server prints its local IP:

```
╔═══════════════════════════════════════════════════╗
║    🛡️   SentinelAuth  — Multi-Device Server       ║
╠═══════════════════════════════════════════════════╣
║  LOCAL:    http://localhost:3000                   ║
║  NETWORK:  http://192.168.1.100:3000  ← Share this ║
╚═══════════════════════════════════════════════════╝
```

4. **Device 1** opens `http://localhost:3000` → logs in as **Admin** (`admin` / `admin123`)
5. **Device 2** opens `http://192.168.1.X:3000` → logs in as **Attacker** (`attacker` / `hack3r`)

---

## 🌐 Live Demo (Render.com Deployment)

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy)

Once deployed, both users access the **same public URL** from any device, anywhere in the world.

---

## 📂 Project Structure

```
sentinelauth/
├── server.js          # Node.js WebSocket + HTTP server (crypto + verification)
├── package.json       # npm dependencies (ws)
├── render.yaml        # Render.com auto-deploy config
├── login.html         # Split-screen dual-role login page
├── admin.html         # Admin OTP panel + live crypto visualizer
├── attacker.html      # Attacker MITM console (intercept/tamper/replay)
├── flowchart.html     # Interactive cryptography flowchart + PPT slides
└── index.html         # Redirect → login.html
```

---

## 🖥️ Screenshots

### Login Page
> Split-screen — choose Admin (🛡️) or Attacker (💀)

### Admin Panel
> Clean OTP flow with live step-by-step cryptography visualizer

### Attacker Console
> Dark hacker terminal — MITM controls, real-time session monitor, payload interceptor

---

## 🛡️ Credentials (Demo Only)

| Role | Username | Password |
|------|----------|----------|
| Admin | `admin` | `admin123` |
| Attacker | `attacker` | `hack3r` |

> **⚠️ Note:** These are hardcoded demo credentials. In a production system, use proper server-side authentication with hashed passwords and session tokens.

---

## 📊 Cryptography Flowchart

Open `/flowchart.html` to view:
- **Sequence Diagram** — full authentication flow with animated arrows
- **8-slide PPT Presentation** — explain HMAC, SHA-256, Nonce, Salt, and attack vectors

---

## 🏗️ Tech Stack

- **Backend:** Node.js with built-in `crypto` module
- **Real-time:** `ws` (WebSocket)
- **Frontend:** Pure HTML5 + CSS3 + Vanilla JS
- **Fonts:** Google Fonts (Poppins, JetBrains Mono)
- **Crypto (client preview):** Displayed from server-computed values

---

## 📄 License

MIT © 2026 — Built for cybersecurity education and demonstrations.
