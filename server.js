/**
 * SentinelAuth — Multi-Device WebSocket Server
 * Optimized for minimum latency across three physical devices.
 * Run: node server.js
 */

const WebSocket = require('ws');
const http      = require('http');
const fs        = require('fs');
const path      = require('path');
const crypto    = require('crypto');
const os        = require('os');

const PORT       = process.env.PORT || 3000;
const SECRET_KEY = 'SentinelServerKey2024';  // Shared HMAC key (demo only)

// ─── Crypto Helpers ──────────────────────────────────────────────────────────
function sha256(text)  { return crypto.createHash('sha256').update(text).digest('hex'); }
function hmac(text)    { return crypto.createHmac('sha256', SECRET_KEY).update(text).digest('hex'); }
function randHex(n)    { return crypto.randomBytes(n).toString('hex'); }
function randOtp()     { return Math.floor(Math.random() * 1000000).toString().padStart(6, '0'); }

// ─── Collect local IPs ────────────────────────────────────────────────────────
function getLocalIPs() {
  const nets = os.networkInterfaces();
  const ips  = [];
  Object.values(nets).forEach(ifaces =>
    ifaces.forEach(iface => {
      if (iface.family === 'IPv4' && !iface.internal) ips.push(iface.address);
    })
  );
  return ips;
}

// ─── HTTP Server — serves static HTML + /api/info ────────────────────────────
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
  // CORS for cross-origin fetches on same LAN
  res.setHeader('Access-Control-Allow-Origin', '*');

  let urlPath = req.url.split('?')[0];

  // ── API: server info (IPs + port) ──────────────────────────────────────────
  if (urlPath === '/api/info') {
    const info = { port: PORT, ips: getLocalIPs(), connectedRoles: connectedRoles() };
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(info));
    return;
  }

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
  clients:        { admin: null, attacker: null, server: null },
  session:        null,   // { otp, hash, nonce, salt, signature, attempts, expiry }
  usedNonces:     new Set(),
  mitm:           { active: false, mode: 'passive' },
  pendingPayload: null,
};

// ─── Utility Send ─────────────────────────────────────────────────────────────
function sendTo(role, data) {
  const ws = state.clients[role];
  if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(data));
}

function broadcast(data) {
  sendTo('admin', data);
  sendTo('attacker', data);
  sendTo('server', data);
}

function connectedRoles() {
  return ['admin', 'attacker', 'server'].filter(r => {
    const ws = state.clients[r];
    return ws && ws.readyState === WebSocket.OPEN;
  });
}

// ─── Verification Logic ───────────────────────────────────────────────────────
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
const wss = new WebSocket.Server({
  server: httpServer,
  // Low-level optimisation: small send buffer, no backpressure delay
  perMessageDeflate: false,
});

// Server-side keep-alive ping every 15 s to avoid mid-session TCP timeouts
const PING_INTERVAL = 15000;
setInterval(() => {
  wss.clients.forEach(ws => {
    if (ws.readyState === WebSocket.OPEN) ws.ping();
  });
}, PING_INTERVAL);

wss.on('connection', (ws, req) => {
  // Disable Nagle algorithm → flush each message immediately (TCP_NODELAY)
  if (ws._socket) ws._socket.setNoDelay(true);

  let role = null;

  ws.on('pong', () => { ws.isAlive = true; });

  ws.on('message', (raw) => {
    let msg;
    try { msg = JSON.parse(raw.toString()); } catch { return; }

    switch (msg.type) {

      // ── Register Role ────────────────────────────────────────────────────
      case 'register': {
        role = msg.role;
        if (!Object.prototype.hasOwnProperty.call(state.clients, role)) break;
        if (state.clients[role]) { try { state.clients[role].close(); } catch {} }
        state.clients[role] = ws;

        ws.send(JSON.stringify({
          type: 'registered',
          role,
          connectedRoles: connectedRoles(),
          mitm:           state.mitm,
          hasSession:     !!state.session,
          serverTime:     Date.now(),
        }));

        Object.keys(state.clients).filter(r => r !== role)
          .forEach(other => sendTo(other, { type: 'peer_connected', role, connectedRoles: connectedRoles() }));

        console.log(`[${new Date().toLocaleTimeString()}] ${role.toUpperCase()} connected from ${req.socket.remoteAddress}`);
        break;
      }

      // ── Admin: Request OTP ───────────────────────────────────────────────
      case 'otp_request': {
        const otp       = randOtp();
        const salt      = randHex(8);
        const nonce     = 'NNC-' + randHex(8);
        const otpHash   = sha256(otp + salt);
        const signature = hmac(otp + nonce);

        state.session = { otp, hash: otpHash, nonce, salt, signature, attempts: 0, expiry: Date.now() + 30000 };
        state.pendingPayload = null;

        sendTo('admin', {
          type: 'otp_issued',
          otp, nonce, salt, signature,
          expiry: state.session.expiry,
          cryptoFlow: { otp, salt, nonce, otpHash, signature },
        });

        sendTo('attacker', {
          type: 'session_created',
          otp, nonce, salt, otpHash, signature,
          expiry: state.session.expiry,
        });

        sendTo('server', {
          type: 'session_created',
          otp, nonce, salt, otpHash, signature,
          expiry: state.session.expiry,
        });

        broadcast({ type: 'event_log', event: 'OTP_GENERATED', status: 'info',
          message: 'OTP generated · SHA-256 hashed · HMAC-SHA256 signed · Session: 30s' });
        break;
      }

      // ── Admin: Submit OTP ─────────────────────────────────────────────────
      case 'otp_submit': {
        const payload = msg.payload;

        if (state.mitm.active && state.clients['attacker'] &&
            state.clients['attacker'].readyState === WebSocket.OPEN) {

          state.pendingPayload = payload;
          sendTo('attacker', { type: 'payload_intercepted', payload, mode: state.mitm.mode });
          sendTo('server',   { type: 'payload_intercepted', payload, mode: state.mitm.mode });
          sendTo('admin',    { type: 'payload_intercepted_notice', mode: state.mitm.mode });

          broadcast({ type: 'event_log', event: 'PAYLOAD_INTERCEPTED', status: 'danger',
            message: `🔴 MITM ACTIVE — Payload intercepted in ${state.mitm.mode.toUpperCase()} mode!` });

          if (state.mitm.mode === 'passive') {
            setTimeout(() => {
              if (state.pendingPayload) {
                sendTo('attacker', { type: 'payload_auto_forwarded' });
                sendTo('server',   { type: 'payload_auto_forwarded' });
                verifyPayload(state.pendingPayload, 'passive');
                state.pendingPayload = null;
              }
            }, 2000);
          }

        } else {
          verifyPayload(payload, 'clean');
        }
        break;
      }

      // ── Attacker: MITM Actions ────────────────────────────────────────────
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
              message: `✏️ Attacker injected fake OTP: ${msg.modifiedOtp}` });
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

      // ── Server: Actions on Intercepted Payload ────────────────────────────
      case 'server_action': {
        switch (msg.action) {
          case 'drop': {
            state.pendingPayload = null;
            sendTo('admin',  { type: 'payload_blocked_by_attacker' });
            sendTo('server', { type: 'action_executed', action: 'drop' });
            broadcast({ type: 'event_log', event: 'SRV_DROP', status: 'danger',
              message: '🚫 Server DROPPED payload — packet destroyed!' });
            break;
          }
          case 'resend_otp': {
            const otp2 = randOtp(), salt2 = randHex(8), nonce2 = 'NNC-' + randHex(8);
            const hash2 = sha256(otp2 + salt2), sig2 = hmac(otp2 + nonce2);
            state.session = { otp: otp2, hash: hash2, nonce: nonce2, salt: salt2,
              signature: sig2, attempts: 0, expiry: Date.now() + 30000 };
            state.pendingPayload = null;
            // Send new OTP to admin (user sees the new code)
            sendTo('admin', { type: 'otp_issued', otp: otp2, nonce: nonce2, salt: salt2, signature: sig2,
              expiry: state.session.expiry,
              cryptoFlow: { otp: otp2, salt: salt2, nonce: nonce2, otpHash: hash2, signature: sig2 } });
            // Notify attacker of new session
            sendTo('attacker', { type: 'session_created', otp: otp2, nonce: nonce2, salt: salt2,
              otpHash: hash2, signature: sig2, expiry: state.session.expiry });
            // Notify server panel: confirm action + send new session info
            sendTo('server', { type: 'action_executed', action: 'resend_otp' });
            sendTo('server', { type: 'session_created', otp: otp2, nonce: nonce2, salt: salt2,
              otpHash: hash2, signature: sig2, expiry: state.session.expiry });
            broadcast({ type: 'event_log', event: 'SRV_RESEND', status: 'info',
              message: '🔄 Server issued fresh OTP — old session invalidated · New OTP sent to user' });
            break;
          }
        }
        break;
      }

      // ── Attacker: Configure MITM ──────────────────────────────────────────
      case 'mitm_config': {
        state.mitm.active = msg.active;
        if (msg.mode) state.mitm.mode = msg.mode;

        sendTo('admin',  { type: 'mitm_status_update', mitm: state.mitm });
        sendTo('server', { type: 'mitm_status_update', mitm: state.mitm });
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
      Object.keys(state.clients).filter(r => r !== role)
        .forEach(other => sendTo(other, { type: 'peer_disconnected', role }));
      if (role === 'admin') state.pendingPayload = null;
      console.log(`[${new Date().toLocaleTimeString()}] ${role.toUpperCase()} disconnected`);
    }
  });

  ws.on('error', (err) => console.error(`WS Error (${role}):`, err.message));
});

// ─── Start Server ─────────────────────────────────────────────────────────────
httpServer.listen(PORT, '0.0.0.0', () => {
  const localIPs = getLocalIPs();

  console.log('\n╔═══════════════════════════════════════════════════════════════╗');
  console.log('║    🛡️   SentinelAuth — Three-Device Sync Server              ║');
  console.log('╠═══════════════════════════════════════════════════════════════╣');
  console.log(`║  LOCAL:   http://localhost:${PORT}                               ║`);
  localIPs.forEach(ip => {
    const url = `http://${ip}:${PORT}`;
    console.log(`║  NETWORK: ${url.padEnd(52)} ║`);
  });
  console.log('╠═══════════════════════════════════════════════════════════════╣');
  console.log('║  DEVICE SETUP                                                 ║');
  console.log('║  Device 1 (Admin)    → open NETWORK URL → login as admin      ║');
  console.log('║  Device 2 (Attacker) → open NETWORK URL → login as attacker   ║');
  console.log('║  Device 3 (Server)   → open NETWORK URL → login as server     ║');
  console.log('╠═══════════════════════════════════════════════════════════════╣');
  console.log('║  CREDENTIALS                                                  ║');
  console.log('║  Admin    → admin    / admin123                               ║');
  console.log('║  Attacker → attacker / hack3r                                 ║');
  console.log('║  Server   → server   / server123                              ║');
  console.log('╠═══════════════════════════════════════════════════════════════╣');
  console.log('║  📱 Open /setup on any device to see QR+URLs for all devices  ║');
  console.log('╚═══════════════════════════════════════════════════════════════╝\n');
});
