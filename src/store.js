const mongoose = require('mongoose');
const { hashSecret, hashPinFast, sha256Hex } = require('./security');

const userSchema = new mongoose.Schema({
  id: { type: String, required: true, unique: true },
  name: String,
  email: { type: String, required: true, unique: true },
  passwordHash: String,
  role: { type: String, default: 'MEMBER' },
  pinHash: String,
  pinDeviceDigest: String,
  pinLength: { type: Number, default: 4 },
  active: { type: Boolean, default: true },
  createdAt: String
});

const guestPinSchema = new mongoose.Schema({
  id: { type: String, required: true, unique: true },
  guestName: String,
  pinHash: String,
  pinDeviceDigest: String,
  pinLength: Number,
  expiresAtLabel: String,
  maxUses: Number,
  usedCount: { type: Number, default: 0 },
  active: { type: Boolean, default: true }
});

const historySchema = new mongoose.Schema({
  id: { type: String, required: true, unique: true },
  timestamp: String,
  actor: String,
  method: String,
  action: String,
  result: String,
  note: String,
  createdAtMs: { type: Number, default: Date.now }
});

const notificationSchema = new mongoose.Schema({
  id: { type: String, required: true, unique: true },
  title: String,
  message: String,
  timestamp: String,
  severity: String,
  read: { type: Boolean, default: false },
  createdAtMs: { type: Number, default: Date.now }
});

const UserModel = mongoose.models.User || mongoose.model('User', userSchema);
const GuestPinModel = mongoose.models.GuestPin || mongoose.model('GuestPin', guestPinSchema);
const HistoryModel = mongoose.models.History || mongoose.model('History', historySchema);
const NotificationModel = mongoose.models.Notification || mongoose.model('Notification', notificationSchema);

function nowLabel() {
  return new Date().toISOString().replace('T', ' ').slice(0, 19);
}

class SmartDoorStore {
  constructor() {
    this.mongoConnected = false;
    this.state = {
      locked: true,
      doorOpen: false,
      unlockRemainingSeconds: 0,
      doorOpenSeconds: 0,
      failedPinAttempts: 0,
      pinLockoutRemainingSec: 0,
      pendingEspCommand: null,
      telemetry: {
        deviceId: 'AMS-DOOR-ESP32-01',
        firmwareVersion: 'v1.1.0',
        wifiConnected: true,
        wifiSsid: 'AMS_Office_WiFi',
        wifiRssiDbm: -54,
        ipAddress: '192.168.1.48',
        upsBatteryPercent: 96,
        onBackupBattery: false,
        exitHardwareReady: true,
        lastHeartbeat: nowLabel()
      },
      settings: {
        unlockDurationSec: 5,
        autoRelockOnClose: true,
        doorOpenAlertSec: 30,
        maxFailedPinAttempts: 5,
        lockoutCooldownSec: 60,
        buzzerEnabled: true,
        statusLedEnabled: true,
        failSafeMode: true
      },
      wifiConfig: {
        ssid: 'AMS_Office_WiFi',
        securityType: 'WPA2/WPA3-PSK',
        staticIpEnabled: false,
        staticIp: '',
        autoReconnectNoUnlock: true,
        lastProvisionedAt: 'Configured on ESP32'
      },
      users: [],
      guestPins: [],
      history: [],
      notifications: []
    };
  }

  async init() {
    const mongoUri = process.env.MONGO_URI;
    if (mongoUri && mongoUri.trim().length > 0) {
      try {
        await mongoose.connect(mongoUri.trim(), { serverSelectionTimeoutMS: 5000 });
        this.mongoConnected = true;
        console.log('[DB] Connected to MongoDB.');
      } catch (err) {
        console.warn('[DB] MongoDB failed, running in fast in-memory mode:', err.message);
        this.mongoConnected = false;
      }
    } else {
      console.log('[DB] MONGO_URI not set — running in sub-ms in-memory mode.');
    }

    await this.seedDefaults();
    await this.warmHotCache();
  }

  async warmHotCache() {
    if (!this.mongoConnected) return;
    this.state.users = await UserModel.find().lean();
    this.state.guestPins = await GuestPinModel.find().lean();
    this.state.history = await HistoryModel.find().sort({ createdAtMs: -1 }).limit(100).lean();
    this.state.notifications = await NotificationModel.find().sort({ createdAtMs: -1 }).limit(100).lean();
  }

  async seedDefaults() {
    if (this.mongoConnected) {
      const count = await UserModel.countDocuments();
      if (count === 0) {
        await UserModel.create([
          {
            id: 'u1',
            name: 'Admin Owner',
            email: 'admin@amssmartdoor.com',
            passwordHash: hashSecret('admin123'),
            role: 'ADMIN',
            pinHash: hashPinFast('1234'),
            pinDeviceDigest: sha256Hex('1234'),
            pinLength: 4,
            active: true,
            createdAt: '2026-12-31'
          },
          {
            id: 'u2',
            name: 'Office Manager',
            email: 'manager@amssmartdoor.com',
            passwordHash: hashSecret('manager123'),
            role: 'MEMBER',
            pinHash: hashPinFast('2580'),
            pinDeviceDigest: sha256Hex('2580'),
            pinLength: 4,
            active: true,
            createdAt: '2026-12-31'
          }
        ]);
        await GuestPinModel.create({
          id: 'g1',
          guestName: 'Courier Delivery',
          pinHash: hashPinFast('4589'),
          pinDeviceDigest: sha256Hex('4589'),
          pinLength: 4,
          expiresAtLabel: '24 Hours',
          maxUses: 2,
          usedCount: 0,
          active: true
        });
      }
      return;
    }

    if (this.state.users.length === 0) {
      this.state.users = [
        {
          id: 'u1',
          name: 'Admin Owner',
          email: 'admin@amssmartdoor.com',
          passwordHash: hashSecret('admin123'),
          role: 'ADMIN',
          pinHash: hashPinFast('1234'),
          pinDeviceDigest: sha256Hex('1234'),
          pinLength: 4,
          active: true,
          createdAt: '2026-12-31'
        },
        {
          id: 'u2',
          name: 'Office Manager',
          email: 'manager@amssmartdoor.com',
          passwordHash: hashSecret('manager123'),
          role: 'MEMBER',
          pinHash: hashPinFast('2580'),
          pinDeviceDigest: sha256Hex('2580'),
          pinLength: 4,
          active: true,
          createdAt: '2026-12-31'
        }
      ];
      this.state.guestPins = [
        {
          id: 'g1',
          guestName: 'Courier Delivery',
          pinHash: hashPinFast('4589'),
          pinDeviceDigest: sha256Hex('4589'),
          pinLength: 4,
          expiresAtLabel: '24 Hours',
          maxUses: 2,
          usedCount: 0,
          active: true
        }
      ];
      this.state.history = [
        {
          id: 'h1',
          timestamp: nowLabel(),
          actor: 'System',
          method: 'Boot',
          action: 'AMS Smart Door Online',
          result: 'GRANTED',
          note: 'Fail-safe 12V maglock armed'
        }
      ];
      this.state.notifications = [
        {
          id: 'n1',
          title: 'System Online',
          message: 'AMS Smart Door backend started in fast cache mode.',
          timestamp: nowLabel(),
          severity: 'INFO',
          read: false
        }
      ];
    }
  }

  findUserByEmail(email) {
    return this.state.users.find((u) => u.email.toLowerCase() === email.toLowerCase()) || null;
  }

  findUserById(id) {
    return this.state.users.find((u) => u.id === id) || null;
  }

  listUsers() {
    return this.state.users.map((u) => ({
      id: u.id,
      name: u.name,
      email: u.email,
      role: u.role,
      hasPinConfigured: Boolean(u.pinHash),
      pinLength: u.pinLength || 4,
      active: u.active,
      createdAt: u.createdAt || '2026-12-31'
    }));
  }

  listAllUsersWithSecrets() {
    return this.state.users;
  }

  getActiveDevicePinDigests() {
    const userDigests = this.state.users
      .filter((u) => u.active && u.pinDeviceDigest)
      .map((u) => u.pinDeviceDigest);
    const guestDigests = this.state.guestPins
      .filter((g) => g.active && g.usedCount < g.maxUses && g.pinDeviceDigest)
      .map((g) => g.pinDeviceDigest);
    return [...new Set([...userDigests, ...guestDigests])];
  }

  createUser(user) {
    this.state.users.unshift(user);
    if (this.mongoConnected) {
      UserModel.create(user).catch((err) => console.error('[DB]', err.message));
    }
    return {
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role,
      hasPinConfigured: Boolean(user.pinHash),
      pinLength: user.pinLength,
      active: user.active,
      createdAt: user.createdAt
    };
  }

  updateUserPin(userId, pinHash, pinDeviceDigest, pinLength) {
    const user = this.state.users.find((u) => u.id === userId);
    if (user) {
      user.pinHash = pinHash;
      user.pinDeviceDigest = pinDeviceDigest;
      user.pinLength = pinLength;
    }
    if (this.mongoConnected) {
      UserModel.updateOne({ id: userId }, { $set: { pinHash, pinDeviceDigest, pinLength } })
        .catch((err) => console.error('[DB]', err.message));
    }
  }

  toggleUserActive(userId) {
    const user = this.state.users.find((u) => u.id === userId);
    if (!user) return null;
    user.active = !user.active;
    if (this.mongoConnected) {
      UserModel.updateOne({ id: userId }, { $set: { active: user.active } })
        .catch((err) => console.error('[DB]', err.message));
    }
    return user.active;
  }

  deleteUser(userId) {
    if (this.state.users.length <= 1) return false;
    this.state.users = this.state.users.filter((u) => u.id !== userId);
    if (this.mongoConnected) {
      UserModel.deleteOne({ id: userId }).catch((err) => console.error('[DB]', err.message));
    }
    return true;
  }

  listGuestPins() {
    return this.state.guestPins.map((g) => ({
      id: g.id,
      guestName: g.guestName,
      maskedPin: '•'.repeat(g.pinLength || 4),
      pinLength: g.pinLength || 4,
      expiresAtLabel: g.expiresAtLabel,
      maxUses: g.maxUses,
      usedCount: g.usedCount,
      active: g.active
    }));
  }

  listGuestPinsWithSecrets() {
    return this.state.guestPins;
  }

  createGuestPin(guest) {
    this.state.guestPins.unshift(guest);
    if (this.mongoConnected) {
      GuestPinModel.create(guest).catch((err) => console.error('[DB]', err.message));
    }
  }

  incrementGuestUse(guestId) {
    const g = this.state.guestPins.find((item) => item.id === guestId);
    if (!g) return;
    g.usedCount += 1;
    if (g.usedCount >= g.maxUses) g.active = false;
    if (this.mongoConnected) {
      GuestPinModel.updateOne({ id: guestId }, { $set: { usedCount: g.usedCount, active: g.active } })
        .catch((err) => console.error('[DB]', err.message));
    }
  }

  deleteGuestPin(guestId) {
    this.state.guestPins = this.state.guestPins.filter((g) => g.id !== guestId);
    if (this.mongoConnected) {
      GuestPinModel.deleteOne({ id: guestId }).catch((err) => console.error('[DB]', err.message));
    }
  }

  addHistory(entry) {
    this.state.history.unshift(entry);
    if (this.state.history.length > 150) this.state.history.pop();
    if (this.mongoConnected) {
      HistoryModel.create({ ...entry, createdAtMs: Date.now() }).catch((err) => console.error('[DB]', err.message));
    }
  }

  listHistory() {
    return this.state.history;
  }

  addNotification(notif) {
    this.state.notifications.unshift(notif);
    if (this.state.notifications.length > 100) this.state.notifications.pop();
    if (this.mongoConnected) {
      NotificationModel.create({ ...notif, createdAtMs: Date.now() }).catch((err) => console.error('[DB]', err.message));
    }
  }

  listNotifications() {
    return this.state.notifications;
  }

  markAllNotificationsRead() {
    this.state.notifications = this.state.notifications.map((n) => ({ ...n, read: true }));
    if (this.mongoConnected) {
      NotificationModel.updateMany({}, { $set: { read: true } }).catch((err) => console.error('[DB]', err.message));
    }
  }

  clearNotifications() {
    this.state.notifications = [];
    if (this.mongoConnected) {
      NotificationModel.deleteMany({}).catch((err) => console.error('[DB]', err.message));
    }
  }
}

module.exports = { SmartDoorStore, nowLabel };
