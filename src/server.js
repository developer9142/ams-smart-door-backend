require('dotenv').config();
const http = require('http');
const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const { WebSocketServer } = require('ws');
const { hashSecret, verifySecret, signToken, verifyToken } = require('./security');
const { SmartDoorStore, nowLabel } = require('./store');

const PORT = Number(process.env.PORT || 5000);
const DEVICE_API_KEY = process.env.DEVICE_API_KEY || 'ams-esp32-dev-key';

const app = express();
app.use(helmet());
app.use(cors());
app.use(express.json({ limit: '256kb' }));

const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: '/ws/door' });
const store = new SmartDoorStore();

let unlockTimer = null;
let doorOpenTimer = null;
let lockoutTimer = null;

function uid(prefix = 'id') {
  return `${prefix}-${crypto.randomUUID().slice(0, 8)}`;
}

function broadcastState(extra = {}) {
  const payload = JSON.stringify({
    type: 'STATE_UPDATE',
    locked: store.state.locked,
    doorOpen: store.state.doorOpen,
    unlockRemainingSeconds: store.state.unlockRemainingSeconds,
    doorOpenSeconds: store.state.doorOpenSeconds,
    failedPinAttempts: store.state.failedPinAttempts,
    pinLockoutRemainingSec: store.state.pinLockoutRemainingSec,
    telemetry: store.state.telemetry,
    ...extra
  });
  wss.clients.forEach((client) => {
    if (client.readyState === 1) {
      client.send(payload);
    }
  });
}

function authMiddleware(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (!token) {
    return res.status(401).json({ error: 'Authentication required' });
  }
  try {
    req.user = verifyToken(token);
    return next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

function deviceAuthMiddleware(req, res, next) {
  const key = req.headers['x-device-key'];
  if (key && key === DEVICE_API_KEY) return next();
  return authMiddleware(req, res, next);
}

async function performUnlock(actor, method, durationSec) {
  const duration = Math.max(1, Math.min(30, Number(durationSec || store.state.settings.unlockDurationSec)));
  if (unlockTimer) clearInterval(unlockTimer);

  store.state.locked = false;
  store.state.unlockRemainingSeconds = duration;
  store.state.pendingEspCommand = { command: 'UNLOCK', durationSec: duration, issuedAt: Date.now() };
  store.state.telemetry.lastHeartbeat = nowLabel();

  await store.addHistory({
    id: uid('h'),
    timestamp: nowLabel(),
    actor,
    method,
    action: 'Door Unlocked',
    result: 'GRANTED',
    note: `Relay energized (${duration}s window)`
  });

  await store.addNotification({
    id: uid('n'),
    title: 'Door Unlocked',
    message: `${actor} unlocked AMS Smart Door via ${method} for ${duration}s.`,
    timestamp: nowLabel(),
    severity: 'INFO',
    read: false
  });

  broadcastState({ event: 'UNLOCKED' });

  unlockTimer = setInterval(async () => {
    if (store.state.unlockRemainingSeconds > 0) {
      store.state.unlockRemainingSeconds -= 1;
      broadcastState();
    }
    if (store.state.unlockRemainingSeconds <= 0) {
      clearInterval(unlockTimer);
      unlockTimer = null;
      if (!store.state.doorOpen || !store.state.settings.autoRelockOnClose) {
        await performLock('System', 'Auto-Relock Timer');
      }
    }
  }, 1000);
}

async function performLock(actor, method) {
  if (unlockTimer) {
    clearInterval(unlockTimer);
    unlockTimer = null;
  }
  store.state.locked = true;
  store.state.unlockRemainingSeconds = 0;
  store.state.pendingEspCommand = { command: 'LOCK', durationSec: 0, issuedAt: Date.now() };
  store.state.telemetry.lastHeartbeat = nowLabel();

  await store.addHistory({
    id: uid('h'),
    timestamp: nowLabel(),
    actor,
    method,
    action: 'Door Locked',
    result: 'GRANTED',
    note: '12V Maglock energized'
  });

  broadcastState({ event: 'LOCKED' });
}

async function setDoorPhysicalState(isOpen, source = 'Door Sensor') {
  const changed = store.state.doorOpen !== isOpen;
  store.state.doorOpen = isOpen;
  store.state.telemetry.lastHeartbeat = nowLabel();

  if (doorOpenTimer) {
    clearInterval(doorOpenTimer);
    doorOpenTimer = null;
  }

  if (isOpen) {
    store.state.doorOpenSeconds = 0;
    if (changed) {
      await store.addHistory({
        id: uid('h'),
        timestamp: nowLabel(),
        actor: 'Reed Sensor (GPIO 32)',
        method: source,
        action: 'Door Opened',
        result: 'SENSOR',
        note: 'Physical door leaf opened'
      });
    }
    let alerted = false;
    doorOpenTimer = setInterval(async () => {
      if (!store.state.doorOpen) {
        clearInterval(doorOpenTimer);
        doorOpenTimer = null;
        return;
      }
      store.state.doorOpenSeconds += 1;
      const threshold = store.state.settings.doorOpenAlertSec;
      if (!alerted && store.state.doorOpenSeconds >= threshold) {
        alerted = true;
        await store.addNotification({
          id: uid('n'),
          title: 'Door Left Open Alert',
          message: `Glass door has remained open for over ${threshold}s.`,
          timestamp: nowLabel(),
          severity: 'CRITICAL',
          read: false
        });
        await store.addHistory({
          id: uid('h'),
          timestamp: nowLabel(),
          actor: 'System Monitor',
          method: 'Door Sensor',
          action: 'Door Open Timeout',
          result: 'ALERT',
          note: `Open > ${threshold}s`
        });
      }
      broadcastState();
    }, 1000);
  } else {
    store.state.doorOpenSeconds = 0;
    if (changed) {
      await store.addHistory({
        id: uid('h'),
        timestamp: nowLabel(),
        actor: 'Reed Sensor (GPIO 32)',
        method: source,
        action: 'Door Closed',
        result: 'SENSOR',
        note: 'Physical door leaf closed'
      });
    }
    if (store.state.settings.autoRelockOnClose && !store.state.locked) {
      await performLock('System', 'Door Close Auto-Relock');
      return;
    }
  }
  broadcastState();
}

// --- Health ---
app.get(['/', '/health'], (_req, res) => {
  res.json({
    ok: true,
    service: 'AMS Smart Door API',
    version: '1.0.0',
    database: store.mongoConnected ? 'mongodb' : 'in-memory',
    wsPath: '/ws/door',
    timestamp: nowLabel()
  });
});

// --- Auth ---
app.post('/api/auth/register', async (req, res) => {
  const { name, email, password } = req.body || {};
  if (!name || !email || !password || String(password).length < 6) {
    return res.status(400).json({ error: 'Name, valid email, and 6+ char password required.' });
  }
  const existing = await store.findUserByEmail(String(email).trim());
  if (existing) {
    return res.status(409).json({ error: 'Email already registered.' });
  }
  const user = {
    id: uid('u'),
    name: String(name).trim(),
    email: String(email).trim().toLowerCase(),
    passwordHash: hashSecret(password),
    role: 'MEMBER',
    pinHash: hashSecret('1234'),
    pinLength: 4,
    active: true,
    createdAt: new Date().toISOString().slice(0, 10)
  };
  await store.createUser(user);
  const token = signToken(user);
  return res.status(201).json({
    token,
    user: { _id: user.id, name: user.name, email: user.email, role: user.role }
  });
});

app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password are required.' });
  }
  const user = await store.findUserByEmail(String(email).trim());
  if (!user || !verifySecret(password, user.passwordHash)) {
    return res.status(401).json({ error: 'Invalid credentials.' });
  }
  if (!user.active) {
    return res.status(403).json({ error: 'Account is disabled by Admin.' });
  }
  const token = signToken(user);
  return res.json({
    token,
    user: { _id: user.id, name: user.name, email: user.email, role: user.role }
  });
});

// --- Door Status & Bootstrap ---
app.get('/api/door/status', authMiddleware, (_req, res) => {
  res.json({
    locked: store.state.locked,
    doorOpen: store.state.doorOpen,
    unlockRemainingSeconds: store.state.unlockRemainingSeconds,
    doorOpenSeconds: store.state.doorOpenSeconds,
    failedPinAttempts: store.state.failedPinAttempts,
    pinLockoutRemainingSec: store.state.pinLockoutRemainingSec,
    telemetry: store.state.telemetry,
    settings: store.state.settings,
    wifiConfig: store.state.wifiConfig
  });
});

app.get('/api/door/bootstrap', authMiddleware, async (req, res) => {
  const currentUser = await store.findUserById(req.user.sub);
  res.json({
    locked: store.state.locked,
    doorOpen: store.state.doorOpen,
    unlockRemainingSeconds: store.state.unlockRemainingSeconds,
    doorOpenSeconds: store.state.doorOpenSeconds,
    failedPinAttempts: store.state.failedPinAttempts,
    pinLockoutRemainingSec: store.state.pinLockoutRemainingSec,
    personalPinLength: currentUser?.pinLength || 4,
    telemetry: store.state.telemetry,
    settings: store.state.settings,
    wifiConfig: store.state.wifiConfig,
    users: await store.listUsers(),
    guestPins: await store.listGuestPins(),
    history: await store.listHistory(),
    notifications: await store.listNotifications()
  });
});

// --- Lock / Unlock ---
app.post('/api/door/unlock', authMiddleware, async (req, res) => {
  const durationSec = req.body?.durationSec;
  await performUnlock(req.user.name || 'Authorized User', 'Mobile App', durationSec);
  res.json({ ok: true, locked: store.state.locked, unlockRemainingSeconds: store.state.unlockRemainingSeconds });
});

app.post('/api/door/lock', authMiddleware, async (req, res) => {
  await performLock(req.user.name || 'Authorized User', 'Mobile App');
  res.json({ ok: true, locked: store.state.locked });
});

app.post('/api/door/simulate/door-toggle', authMiddleware, async (_req, res) => {
  await setDoorPhysicalState(!store.state.doorOpen, 'App Simulator');
  res.json({ ok: true, doorOpen: store.state.doorOpen, locked: store.state.locked });
});

app.post('/api/door/simulate/exit', authMiddleware, async (_req, res) => {
  await performUnlock('Inside Egress', 'Touch-to-Exit', store.state.settings.unlockDurationSec);
  res.json({ ok: true, locked: store.state.locked });
});

// --- PIN Management & Verification ---
app.post('/api/pins/update', authMiddleware, async (req, res) => {
  const { currentPin, newPin } = req.body || {};
  const user = await store.findUserById(req.user.sub);
  if (!user) return res.status(404).json({ error: 'User not found' });

  if (!verifySecret(String(currentPin || ''), user.pinHash)) {
    return res.status(400).json({ error: 'Current PIN is incorrect.' });
  }
  const cleanPin = String(newPin || '');
  if (!/^\d{4}$|^\d{6}$/.test(cleanPin)) {
    return res.status(400).json({ error: 'PIN must be 4 or 6 digits.' });
  }

  await store.updateUserPin(user.id, hashSecret(cleanPin), cleanPin.length);
  await store.addHistory({
    id: uid('h'),
    timestamp: nowLabel(),
    actor: user.name,
    method: 'Mobile App',
    action: 'PIN Updated',
    result: 'GRANTED',
    note: `${cleanPin.length}-digit PIN hashed & stored`
  });

  res.json({ ok: true, pinLength: cleanPin.length });
});

async function handlePinVerification(pin, sourceLabel) {
  if (store.state.pinLockoutRemainingSec > 0) {
    return { valid: false, status: 429, error: `Keypad locked out for ${store.state.pinLockoutRemainingSec}s` };
  }
  const cleanPin = String(pin || '');
  const users = await store.listAllUsersWithSecrets();
  const matchedUser = users.find((u) => u.active && verifySecret(cleanPin, u.pinHash));
  if (matchedUser) {
    store.state.failedPinAttempts = 0;
    await performUnlock(matchedUser.name, sourceLabel, store.state.settings.unlockDurationSec);
    return { valid: true, status: 200, actor: matchedUser.name, unlockDurationSec: store.state.settings.unlockDurationSec };
  }

  const guests = await store.listGuestPinsWithSecrets();
  const matchedGuest = guests.find((g) => g.active && g.usedCount < g.maxUses && verifySecret(cleanPin, g.pinHash));
  if (matchedGuest) {
    store.state.failedPinAttempts = 0;
    await store.incrementGuestUse(matchedGuest.id);
    await performUnlock(`Guest (${matchedGuest.guestName})`, 'Guest PIN', store.state.settings.unlockDurationSec);
    return { valid: true, status: 200, actor: matchedGuest.guestName, unlockDurationSec: store.state.settings.unlockDurationSec };
  }

  store.state.failedPinAttempts += 1;
  const maxAttempts = store.state.settings.maxFailedPinAttempts;
  const lockedOut = store.state.failedPinAttempts >= maxAttempts;

  await store.addHistory({
    id: uid('h'),
    timestamp: nowLabel(),
    actor: 'Keypad',
    method: sourceLabel,
    action: lockedOut ? 'Keypad Lockout Triggered' : 'Invalid PIN Attempt',
    result: 'DENIED',
    note: `Attempt ${store.state.failedPinAttempts}/${maxAttempts}`
  });

  if (lockedOut) {
    store.state.failedPinAttempts = 0;
    store.state.pinLockoutRemainingSec = store.state.settings.lockoutCooldownSec;
    await store.addNotification({
      id: uid('n'),
      title: 'Security Alert: Keypad Lockout',
      message: `${maxAttempts} consecutive invalid PIN attempts. Keypad paused for ${store.state.pinLockoutRemainingSec}s.`,
      timestamp: nowLabel(),
      severity: 'CRITICAL',
      read: false
    });
    if (lockoutTimer) clearInterval(lockoutTimer);
    lockoutTimer = setInterval(() => {
      if (store.state.pinLockoutRemainingSec > 0) {
        store.state.pinLockoutRemainingSec -= 1;
        broadcastState();
      } else {
        clearInterval(lockoutTimer);
        lockoutTimer = null;
      }
    }, 1000);
  }
  broadcastState();
  return {
    valid: false,
    status: 401,
    error: lockedOut
      ? `Too many failed attempts! Locked out for ${store.state.pinLockoutRemainingSec}s.`
      : `Invalid PIN (${store.state.failedPinAttempts}/${maxAttempts}).`
  };
}

app.post('/api/pins/verify', authMiddleware, async (req, res) => {
  const result = await handlePinVerification(req.body?.pin, 'Keypad PIN');
  if (result.valid) return res.json(result);
  return res.status(result.status).json({ error: result.error });
});

// --- Authorized Users ---
app.get('/api/users', authMiddleware, async (_req, res) => {
  res.json({ users: await store.listUsers() });
});

app.post('/api/users', authMiddleware, async (req, res) => {
  const { name, email, role, pin } = req.body || {};
  const cleanPin = String(pin || '');
  if (!name || !email || !/^\d{4}$|^\d{6}$/.test(cleanPin)) {
    return res.status(400).json({ error: 'Valid name, email, and 4/6-digit PIN required.' });
  }
  if (await store.findUserByEmail(String(email).trim())) {
    return res.status(409).json({ error: 'User with this email already exists.' });
  }
  const created = await store.createUser({
    id: uid('u'),
    name: String(name).trim(),
    email: String(email).trim().toLowerCase(),
    passwordHash: hashSecret('user1234'),
    role: ['ADMIN', 'MEMBER', 'OPERATOR'].includes(role) ? role : 'MEMBER',
    pinHash: hashSecret(cleanPin),
    pinLength: cleanPin.length,
    active: true,
    createdAt: new Date().toISOString().slice(0, 10)
  });
  res.status(201).json({ user: created });
});

app.patch('/api/users/:id/toggle', authMiddleware, async (req, res) => {
  const active = await store.toggleUserActive(req.params.id);
  if (active === null) return res.status(404).json({ error: 'User not found' });
  res.json({ ok: true, active });
});

app.delete('/api/users/:id', authMiddleware, async (req, res) => {
  const deleted = await store.deleteUser(req.params.id);
  if (!deleted) return res.status(400).json({ error: 'Cannot delete the last user.' });
  res.json({ ok: true });
});

// --- Guest PINs ---
app.get('/api/guest-pins', authMiddleware, async (_req, res) => {
  res.json({ guestPins: await store.listGuestPins() });
});

app.post('/api/guest-pins', authMiddleware, async (req, res) => {
  const { guestName, pin, expiresAtLabel, maxUses } = req.body || {};
  const cleanPin = String(pin || '');
  if (!guestName || !/^\d{4}$|^\d{6}$/.test(cleanPin)) {
    return res.status(400).json({ error: 'Guest name and 4/6-digit PIN required.' });
  }
  const guest = {
    id: uid('g'),
    guestName: String(guestName).trim(),
    pinHash: hashSecret(cleanPin),
    pinLength: cleanPin.length,
    expiresAtLabel: expiresAtLabel || '24 Hours',
    maxUses: Math.max(1, Math.min(50, Number(maxUses || 2))),
    usedCount: 0,
    active: true
  };
  await store.createGuestPin(guest);
  res.status(201).json({
    guestPin: {
      id: guest.id,
      guestName: guest.guestName,
      maskedPin: '•'.repeat(guest.pinLength),
      pinLength: guest.pinLength,
      expiresAtLabel: guest.expiresAtLabel,
      maxUses: guest.maxUses,
      usedCount: 0,
      active: true
    }
  });
});

app.delete('/api/guest-pins/:id', authMiddleware, async (req, res) => {
  await store.deleteGuestPin(req.params.id);
  res.json({ ok: true });
});

// --- History & Notifications ---
app.get('/api/history', authMiddleware, async (_req, res) => {
  res.json({ history: await store.listHistory() });
});

app.get('/api/notifications', authMiddleware, async (_req, res) => {
  res.json({ notifications: await store.listNotifications() });
});

app.post('/api/notifications/read-all', authMiddleware, async (_req, res) => {
  await store.markAllNotificationsRead();
  res.json({ ok: true });
});

app.delete('/api/notifications', authMiddleware, async (_req, res) => {
  await store.clearNotifications();
  res.json({ ok: true });
});

// --- Device Wi-Fi & Settings ---
app.put('/api/device/wifi', authMiddleware, async (req, res) => {
  const { ssid, securityType, staticIpEnabled, staticIp } = req.body || {};
  if (!ssid || !String(ssid).trim()) {
    return res.status(400).json({ error: 'Wi-Fi SSID required.' });
  }
  store.state.wifiConfig = {
    ssid: String(ssid).trim(),
    securityType: securityType || 'WPA2/WPA3-PSK',
    staticIpEnabled: Boolean(staticIpEnabled),
    staticIp: String(staticIp || '').trim(),
    autoReconnectNoUnlock: true,
    lastProvisionedAt: `Updated ${nowLabel()}`
  };
  store.state.telemetry.wifiSsid = store.state.wifiConfig.ssid;
  broadcastState();
  res.json({ ok: true, wifiConfig: store.state.wifiConfig });
});

app.put('/api/device/settings', authMiddleware, (req, res) => {
  const incoming = req.body || {};
  store.state.settings = {
    ...store.state.settings,
    unlockDurationSec: Number(incoming.unlockDurationSec || store.state.settings.unlockDurationSec),
    autoRelockOnClose: incoming.autoRelockOnClose !== undefined ? Boolean(incoming.autoRelockOnClose) : store.state.settings.autoRelockOnClose,
    doorOpenAlertSec: Number(incoming.doorOpenAlertSec || store.state.settings.doorOpenAlertSec),
    maxFailedPinAttempts: Number(incoming.maxFailedPinAttempts || store.state.settings.maxFailedPinAttempts),
    lockoutCooldownSec: Number(incoming.lockoutCooldownSec || store.state.settings.lockoutCooldownSec),
    buzzerEnabled: incoming.buzzerEnabled !== undefined ? Boolean(incoming.buzzerEnabled) : store.state.settings.buzzerEnabled,
    statusLedEnabled: incoming.statusLedEnabled !== undefined ? Boolean(incoming.statusLedEnabled) : store.state.settings.statusLedEnabled,
    failSafeMode: true
  };
  res.json({ ok: true, settings: store.state.settings });
});

// --- ESP32 / Wokwi Device Endpoints ---
app.post('/api/esp32/heartbeat', deviceAuthMiddleware, async (req, res) => {
  const { rssi, ip, doorOpen, firmwareVersion, wifiSsid } = req.body || {};
  if (rssi !== undefined) store.state.telemetry.wifiRssiDbm = Number(rssi);
  if (ip) store.state.telemetry.ipAddress = String(ip);
  if (firmwareVersion) store.state.telemetry.firmwareVersion = String(firmwareVersion);
  if (wifiSsid) store.state.telemetry.wifiSsid = String(wifiSsid);
  store.state.telemetry.wifiConnected = true;
  store.state.telemetry.lastHeartbeat = nowLabel();

  if (typeof doorOpen === 'boolean' && doorOpen !== store.state.doorOpen) {
    await setDoorPhysicalState(doorOpen, 'ESP32 Reed Sensor');
  } else {
    broadcastState();
  }

  const cmd = store.state.pendingEspCommand;
  store.state.pendingEspCommand = null;

  res.json({
    ok: true,
    command: cmd ? cmd.command : 'NONE',
    unlockDurationSec: cmd ? cmd.durationSec : store.state.settings.unlockDurationSec,
    settings: store.state.settings
  });
});

app.post('/api/esp32/verify-pin', deviceAuthMiddleware, async (req, res) => {
  const result = await handlePinVerification(req.body?.pin, 'ESP32 Keypad');
  if (result.valid) {
    return res.json({ valid: true, unlockDurationSec: result.unlockDurationSec, actor: result.actor });
  }
  return res.status(result.status).json({ valid: false, error: result.error });
});

app.post('/api/esp32/event', deviceAuthMiddleware, async (req, res) => {
  const { type } = req.body || {};
  switch (type) {
    case 'DOOR_OPEN':
      await setDoorPhysicalState(true, 'ESP32 Reed Sensor');
      break;
    case 'DOOR_CLOSED':
      await setDoorPhysicalState(false, 'ESP32 Reed Sensor');
      break;
    case 'EXIT_PRESSED':
      await performUnlock('Inside Egress', 'ESP32 Touch-to-Exit', store.state.settings.unlockDurationSec);
      break;
    default:
      break;
  }
  res.json({ ok: true, locked: store.state.locked, doorOpen: store.state.doorOpen });
});

wss.on('connection', (ws) => {
  ws.send(JSON.stringify({
    type: 'STATE_UPDATE',
    locked: store.state.locked,
    doorOpen: store.state.doorOpen,
    unlockRemainingSeconds: store.state.unlockRemainingSeconds,
    doorOpenSeconds: store.state.doorOpenSeconds,
    telemetry: store.state.telemetry
  }));
});

store.init().then(() => {
  server.listen(PORT, '0.0.0.0', () => {
    console.log(`AMS Smart Door Backend running on port ${PORT}`);
  });
});
