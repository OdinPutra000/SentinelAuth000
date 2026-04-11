/**
 * SentinelAuth — Multi-Device WebSocket Server
 * Handles real-time relay between Admin (client) and Attacker (MITM)
 * Run: node server.js
 */

const WebSocket = require('ws');
const http      = require('http');
const fs        = require('fs');
const path      = require('path');
const crypto    = require('crypto');
const os        = require('os');

const PORT       = process.env.PORT || 3000;
const SECRET_KEY = 'SentinelServerKey2024';  // Shared HMAC key (demo only — in production, server-side ONLY)

// ─── Crypto Helpers (server-side, Node built-in) ────────────────────────────
function sha256(text)  { return crypto.createHash('sha256').update(text).digest('hex'); }
function hmac(text)    { return crypto.createHmac('sha256', SECRET_KEY).update(text).digest('hex'); }
function randHex(n)    { return crypto.randomBytes(n).toString('hex'); }
function randOtp()     { return Math.floor(Math.random() * 1000000).toString().padStart(6, '0'); }

// ─── HTTP Server — serves static HTML files ──────────────────────────────────
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css':  'text/css',
  '.js':   'application/javascript',
  '.json': 'application/json',
  '.ico':  'image/x-icon',
  '.png':  'image/png',
  '.svg':  'image/svg+xml',
  '.txt':  'text/plain',
};

const httpServer = http.createServer((req, res) => {
  let urlPath = req.url.split('?')[0];
  if (urlPath === '/') urlPath = '/login.html';

  const filePath = path.join(__dirname, urlPath);
  const ext      = path.extname(filePath);
  const mime     = MIME[ext] || 'text/plain';

  fs.readFile(filePath, (err, data) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/html' });
      res.end(`<h2 style="font-family:sans-serif;padding:20px">404 — Not Found: ${urlPath}</h2>`);
      return;
    }
    res.writeHead(200, { 'Content-Type': mime });
    res.end(data);
  });
});

// ─── Shared State ────────────────────────────────────────────────────────────
const state = {
  clients:        { admin: null, attacker: null },
  session:        null,   // { otp, hash, nonce, salt, signature, attempts, expiry }
  usedNonces:     new Set(),
  mitm:           { active: false, mode: 'passive' },
  pendingPayload: null,   // held while attacker decides what to do
};

// ─── Utility Send Functions ──────────────────────────────────────────────────
function sendTo(role, data) {
  const ws = state.clients[role];
  if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(data));
}

function broadcast(data) {
  sendTo('admin', data);
  sendTo('attacker', data);
}

function connectedRoles() {
  return ['admin', 'attacker'].filter(r => {
    const ws = state.clients[r];
    return ws && ws.readyState === WebSocket.OPEN;
  });
}

// ─── Core Verification Logic ─────────────────────────────────────────────────
function verifyPayload(payload, source) {
  const { otp, nonce, salt, hmacSig } = payload;
  const session = state.session;
  let result = { source, otp, nonce, timestamp: Date.now() };

  if (!session) {
    result = { ...result, status: 'blocked',         reason: 'No active session — request a new OTP first',       tag: 'danger'  };
  } else if (Date.now() > session.expiry) {
    state.session = null;
    result = { ...result, status: 'expired',          reason: 'Session timed out (30 seconds elapsed)',             tag: 'warning' };
  } else if (state.usedNonces.has(nonce)) {
    result = { ...result, status: 'replay_blocked',   reason: '🔁 NONCE REUSE — Replay Attack Blocked!',           tag: 'danger'  };
  } else {
    const expectedHmac = hmac(otp + nonce);
    if (expectedHmac !== hmacSig) {
      result = { ...result, status: 'tamper_blocked', reason: '✏️ HMAC MISMATCH — Data Tampering Detected!',       tag: 'danger'  };
    } else {
      const expectedHash = sha256(otp + salt);
      if (expectedHash !== session.hash) {
        session.attempts++;
        const left = 3 - session.attempts;
        if (session.attempts >= 3) state.session = null;
        result = { ...result, status: 'wrong_otp',   reason: `Incorrect OTP. ${left}/3 attempts remaining`,        tag: 'warning', attemptsLeft: left };
      } else {
        // ✅ SUCCESS
        state.usedNonces.add(nonce);
        state.session = null;
        const isReplay = source === 'replay';
        result = {
          ...result,
          status:  isReplay ? 'replay_success' : 'success',
          reason:  isReplay
            ? '🚨 SESSION HIJACKED — Attacker authenticated using replayed payload!'
            : '✅ Authentication Successful! Identity verified.',
          tag:     isReplay ? 'danger' : 'success',
        };
      }
    }
  }

  broadcast({ type: 'verification_result', result });
}

// ─── WebSocket Server ─────────────────────────────────────────────────────────
const wss = new WebSocket.Server({ server: httpServer });

wss.on('connection', (ws) => {
  let role = null;

  ws.on('message', (raw) => {
    let msg;
    try { msg = JSON.parse(raw.toString()); } catch { return; }

    switch (msg.type) {

      // ── Register Role ──────────────────────────────────────────────────────
      case 'register': {
        role = msg.role;
        if (state.clients[role]) { try { state.clients[role].close(); } catch {} }
        state.clients[role] = ws;

        ws.send(JSON.stringify({
          type: 'registered',
          role,
          connectedRoles: connectedRoles(),
          mitm:           state.mitm,
          hasSession:     !!state.session,
        }));

        const other = role === 'admin' ? 'attacker' : 'admin';
        sendTo(other, { type: 'peer_connected', role, connectedRoles: connectedRoles() });
        break;
      }

      // ── Admin: Request OTP ─────────────────────────────────────────────────
      case 'otp_request': {
        const otp       = randOtp();
        const salt      = randHex(8);
        const nonce     = 'NNC-' + randHex(8);
        const otpHash   = sha256(otp + salt);
        const signature = hmac(otp + nonce);

        state.session = { otp, hash: otpHash, nonce, salt, signature, attempts: 0, expiry: Date.now() + 30000 };
        state.pendingPayload = null;

        // → Admin: receives the OTP (like SMS delivery)
        sendTo('admin', {
          type: 'otp_issued',
          otp, nonce, salt, signature,
          expiry: state.session.expiry,
          cryptoFlow: { otp, salt, nonce, otpHash, signature },
        });

        // → Attacker: can see the OTP being issued (simulates delivery channel sniff)
        sendTo('attacker', {
          type: 'session_created',
          otp,         // Attacker sees the OTP in cleartext!
          nonce,
          salt,
          otpHash,
          signature,
          expiry: state.session.expiry,
        });

        broadcast({ type: 'event_log', event: 'OTP_GENERATED', status: 'info',
          message: 'OTP generated · SHA-256 hashed · HMAC-SHA256 signed · Session: 30s' });
        break;
      }

      // ── Admin: Submit OTP ──────────────────────────────────────────────────
      case 'otp_submit': {
        const payload = msg.payload; // { otp, nonce, salt, hmacSig }

        if (state.mitm.active && state.clients['attacker'] &&
            state.clients['attacker'].readyState === WebSocket.OPEN) {

          // Route to attacker for interception
          state.pendingPayload = payload;
          sendTo('attacker', { type: 'payload_intercepted', payload, mode: state.mitm.mode });
          sendTo('admin',    { type: 'payload_intercepted_notice', mode: state.mitm.mode });

          broadcast({ type: 'event_log', event: 'PAYLOAD_INTERCEPTED', status: 'danger',
            message: `🔴 MITM ACTIVE — Payload intercepted in ${state.mitm.mode.toUpperCase()} mode!` });

          // Passive: auto-forward after 2s
          if (state.mitm.mode === 'passive') {
            setTimeout(() => {
              if (state.pendingPayload) {
                sendTo('attacker', { type: 'payload_auto_forwarded' });
                verifyPayload(state.pendingPayload, 'passive');
                state.pendingPayload = null;
              }
            }, 2000);
          }

        } else {
          // Clean path — direct to server
          verifyPayload(payload, 'clean');
        }
        break;
      }

      // ── Attacker: Take Action on Intercepted Payload ───────────────────────
      case 'mitm_action': {
        switch (msg.action) {

          case 'forward': {
            const p = state.pendingPayload;
            state.pendingPayload = null;
            sendTo('attacker', { type: 'action_executed', action: 'forward' });
            broadcast({ type: 'event_log', event: 'MITM_FORWARD', status: 'info',
              message: '↗ Attacker forwarded original payload unmodified' });
            verifyPayload(p, 'forwarded');
            break;
          }

          case 'tamper': {
            const tampered = { ...state.pendingPayload, otp: msg.modifiedOtp };
            state.pendingPayload = null;
            sendTo('attacker', { type: 'action_executed', action: 'tamper', tampered });
            broadcast({ type: 'event_log', event: 'MITM_TAMPER', status: 'danger',
              message: `✏️ Attacker injected fake OTP: ${msg.modifiedOtp} (with original HMAC)` });
            verifyPayload(tampered, 'tamper');
            break;
          }

          case 'replay': {
            const toReplay = msg.payload;
            broadcast({ type: 'event_log', event: 'MITM_REPLAY', status: 'danger',
              message: `🔁 Attacker launched replay with stored payload` });
            verifyPayload(toReplay, 'replay');
            break;
          }

          case 'block': {
            state.pendingPayload = null;
            sendTo('admin', { type: 'payload_blocked_by_attacker' });
            broadcast({ type: 'event_log', event: 'MITM_BLOCK', status: 'danger',
              message: '🚫 Attacker DROPPED the payload — admin submission destroyed!' });
            break;
          }
        }
        break;
      }

      // ── Attacker: Configure MITM ───────────────────────────────────────────
      case 'mitm_config': {
        state.mitm.active = msg.active;
        if (msg.mode) state.mitm.mode = msg.mode;

        sendTo('admin', { type: 'mitm_status_update', mitm: state.mitm });
        broadcast({
          type: 'event_log', event: 'MITM_CONFIG',
          status: msg.active ? 'danger' : 'success',
          message: msg.active
            ? `🔴 MITM ENABLED — Attacking in ${state.mitm.mode.toUpperCase()} mode`
            : '🟢 MITM Disabled — Network restored to clean state',
        });
        break;
      }
    }
  });

  ws.on('close', () => {
    if (role && state.clients[role] === ws) {
      state.clients[role] = null;
      const other = role === 'admin' ? 'attacker' : 'admin';
      sendTo(other, { type: 'peer_disconnected', role });
      if (role === 'admin') state.pendingPayload = null;
      console.log(`[${new Date().toLocaleTimeString()}] ${role.toUpperCase()} disconnected`);
    }
  });

  ws.on('error', (err) => console.error(`WS Error (${role}):`, err.message));
});

// ─── Start Server ────────────────────────────────────────────────────────────
httpServer.listen(PORT, '0.0.0.0', () => {
  const nets     = os.networkInterfaces();
  const localIPs = [];
  Object.values(nets).forEach(ifaces =>
    ifaces.forEach(iface => {
      if (iface.family === 'IPv4' && !iface.internal) localIPs.push(iface.address);
    })
  );

  console.log('\n╔═══════════════════════════════════════════════════╗');
  console.log('║    🛡️   SentinelAuth  — Multi-Device Server       ║');
  console.log('╠═══════════════════════════════════════════════════╣');
  console.log(`║  LOCAL:    http://localhost:${PORT}                   ║`);
  localIPs.forEach(ip => {
    const padded = `http://${ip}:${PORT}`;
    console.log(`║  NETWORK:  ${padded.padEnd(39)} ║`);
  });
  console.log('╠═══════════════════════════════════════════════════╣');
  console.log('║  CREDENTIALS                                      ║');
  console.log('║  Admin    → username: admin     pass: admin123    ║');
  console.log('║  Attacker → username: attacker  pass: hack3r      ║');
  console.log('╠═══════════════════════════════════════════════════╣');
  console.log('║  Share the NETWORK URL with the second device     ║');
  console.log('╚═══════════════════════════════════════════════════╝\n');
});
