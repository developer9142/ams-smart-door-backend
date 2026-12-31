const crypto = require('crypto');
const jwt = require('jsonwebtoken');

const JWT_SECRET = process.env.JWT_SECRET || 'ams-smart-door-dev-jwt-secret-change-in-prod';
const PIN_PEPPER = process.env.PIN_PEPPER || 'ams-smart-door-pin-pepper-v1';

function hashSecret(secret) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(secret), salt, 32, { N: 1024, r: 8, p: 1 }).toString('hex');
  return `${salt}:${derived}`;
}

function verifySecret(secret, storedHash) {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, originalHex] = storedHash.split(':');
  const derived = crypto.scryptSync(String(secret), salt, 32, { N: 1024, r: 8, p: 1 });
  const original = Buffer.from(originalHex, 'hex');
  if (derived.length !== original.length) return false;
  return crypto.timingSafeEqual(derived, original);
}

// Sub-millisecond keyed digest for 4/6-digit PIN verification
function hashPinFast(pin) {
  return crypto.createHmac('sha256', PIN_PEPPER).update(String(pin)).digest('hex');
}

function verifyPinFast(pin, storedDigest) {
  if (!storedDigest) return false;
  // Backwards-compatible if legacy scrypt salt:hash exists
  if (storedDigest.includes(':')) return verifySecret(pin, storedDigest);
  const actual = Buffer.from(hashPinFast(pin), 'hex');
  const expected = Buffer.from(storedDigest, 'hex');
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

// Device-safe SHA-256 digest for ESP32 1ms local verification (no plaintext PIN sent)
function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

function signToken(user) {
  return jwt.sign(
    { sub: user.id, email: user.email, role: user.role, name: user.name },
    JWT_SECRET,
    { expiresIn: '7d' }
  );
}

function verifyToken(token) {
  return jwt.verify(token, JWT_SECRET);
}

module.exports = {
  hashSecret,
  verifySecret,
  hashPinFast,
  verifyPinFast,
  sha256Hex,
  signToken,
  verifyToken
};
