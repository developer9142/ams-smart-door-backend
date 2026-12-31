const mongoose = require('mongoose');
const { hashSecret } = require('./security');

const userSchema = new mongoose.Schema({
  id: { type: String, required: true, unique: true },
  name: String,
  email: { type: String, required: true, unique: true },
  passwordHash: String,
  role: { type: String, default: 'MEMBER' },
  pinHash: String,
  pinLength: { type: Number, default: 4 },
  active: { type: Boolean, default: true },
  createdAt: String
});

const guestPinSchema = new mongoose.Schema({
  id: { type: String, required: true, unique: true },
  guestName: String,
  pinHash: String,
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
  const d = new Date();
  return d.toISOString().replace('T', ' ').slice(0, 19);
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
        firmwareVersion: 'v1.0.0',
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
        await mongoose.connect(mongoUri.trim(), { serverSelectionTimeoutMS: 6000 });
        this.mongoConnected = true;
        console.log('[DB] Connected to MongoDB.');
      } catch (err) {
        console.warn('[DB] MongoDB connection failed, falling back to in-memory mode:', err.message);
        this.mongoConnected = false;
      }
    } else {
      console.log('[DB] MONGO_URI not set — running in in-memory mode.');
    }

    await this.seedDefaults();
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
            pinHash: hashSecret('1234'),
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
            pinHash: hashSecret('2580'),
            pinLength: 4,
            active: true,
            createdAt: '2026-12-31'
          }
        ]);
        await GuestPinModel.create({
          id: 'g1',
          guestName: 'Courier Delivery',
          pinHash: hashSecret('4589'),
          pinLength: 4,
          expiresAtLabel: '24 Hours',
          maxUses: 2,
          usedCount: 0,
          active: true
        });
        await NotificationModel.create({
          id: 'n1',
          title: 'AMS Smart Door API Ready',
          message: 'Backend connected to MongoDB and listening for ESP32 & app clients.',
          timestamp: nowLabel(),
          severity: 'INFO',
          read: false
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
          pinHash: hashSecret('1234'),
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
          pinHash: hashSecret('2580'),
          pinLength: 4,
          active: true,
          createdAt: '2026-12-31'
        }
      ];
      this.state.guestPins = [
        {
          id: 'g1',
          guestName: 'Courier Delivery',
          pinHash: hashSecret('4589'),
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
          message: 'AMS Smart Door backend started on cloud server.',
          timestamp: nowLabel(),
          severity: 'INFO',
          read: false
        }
      ];
    }
  }

  async findUserByEmail(email) {
    if (this.mongoConnected) {
      return UserModel.findOne({ email: email.toLowerCase() }).lean();
    }
    return this.state.users.find((u) => u.email.toLowerCase() === email.toLowerCase()) || null;
  }

  async findUserById(id) {
    if (this.mongoConnected) {
      return UserModel.findOne({ id }).lean();
    }
    return this.state.users.find((u) => u.id === id) || null;
  }

  async listUsers() {
    const users = this.mongoConnected ? await UserModel.find().lean() : this.state.users;
    return users.map((u) => ({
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

  async listAllUsersWithSecrets() {
    return this.mongoConnected ? UserModel.find().lean() : this.state.users;
  }

  async createUser(user) {
    if (this.mongoConnected) {
      await UserModel.create(user);
    } else {
      this.state.users.unshift(user);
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

  async updateUserPin(userId, pinHash, pinLength) {
    if (this.mongoConnected) {
      await UserModel.updateOne({ id: userId }, { $set: { pinHash, pinLength } });
    } else {
      const user = this.state.users.find((u) => u.id === userId);
      if (user) {
        user.pinHash = pinHash;
        user.pinLength = pinLength;
      }
    }
  }

  async toggleUserActive(userId) {
    if (this.mongoConnected) {
      const user = await UserModel.findOne({ id: userId });
      if (!user) return null;
      user.active = !user.active;
      await user.save();
      return user.active;
    }
    const user = this.state.users.find((u) => u.id === userId);
    if (!user) return null;
    user.active = !user.active;
    return user.active;
  }

  async deleteUser(userId) {
    if (this.mongoConnected) {
      const total = await UserModel.countDocuments();
      if (total <= 1) return false;
      await UserModel.deleteOne({ id: userId });
      return true;
    }
    if (this.state.users.length <= 1) return false;
    this.state.users = this.state.users.filter((u) => u.id !== userId);
    return true;
  }

  async listGuestPins() {
    const list = this.mongoConnected ? await GuestPinModel.find().lean() : this.state.guestPins;
    return list.map((g) => ({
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

  async listGuestPinsWithSecrets() {
    return this.mongoConnected ? GuestPinModel.find().lean() : this.state.guestPins;
  }

  async createGuestPin(guest) {
    if (this.mongoConnected) {
      await GuestPinModel.create(guest);
    } else {
      this.state.guestPins.unshift(guest);
    }
  }

  async incrementGuestUse(guestId) {
    if (this.mongoConnected) {
      const g = await GuestPinModel.findOne({ id: guestId });
      if (!g) return;
      g.usedCount += 1;
      if (g.usedCount >= g.maxUses) g.active = false;
      await g.save();
    } else {
      const g = this.state.guestPins.find((item) => item.id === guestId);
      if (!g) return;
      g.usedCount += 1;
      if (g.usedCount >= g.maxUses) g.active = false;
    }
  }

  async deleteGuestPin(guestId) {
    if (this.mongoConnected) {
      await GuestPinModel.deleteOne({ id: guestId });
    } else {
      this.state.guestPins = this.state.guestPins.filter((g) => g.id !== guestId);
    }
  }

  async addHistory(entry) {
    if (this.mongoConnected) {
      await HistoryModel.create(entry);
    } else {
      this.state.history.unshift(entry);
      if (this.state.history.length > 150) this.state.history.pop();
    }
  }

  async listHistory() {
    if (this.mongoConnected) {
      return HistoryModel.find().sort({ createdAtMs: -1 }).limit(100).lean();
    }
    return this.state.history;
  }

  async addNotification(notif) {
    if (this.mongoConnected) {
      await NotificationModel.create(notif);
    } else {
      this.state.notifications.unshift(notif);
      if (this.state.notifications.length > 100) this.state.notifications.pop();
    }
  }

  async listNotifications() {
    if (this.mongoConnected) {
      return NotificationModel.find().sort({ createdAtMs: -1 }).limit(100).lean();
    }
    return this.state.notifications;
  }

  async markAllNotificationsRead() {
    if (this.mongoConnected) {
      await NotificationModel.updateMany({}, { $set: { read: true } });
    } else {
      this.state.notifications = this.state.notifications.map((n) => ({ ...n, read: true }));
    }
  }

  async clearNotifications() {
    if (this.mongoConnected) {
      await NotificationModel.deleteMany({});
    } else {
      this.state.notifications = [];
    }
  }
}

module.exports = { SmartDoorStore, nowLabel };
