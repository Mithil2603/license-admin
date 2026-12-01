/**
 * license-admin/auth.js
 * Authentication, role management ('owner' | 'support'), and signed session
 * cookies for the shared License Admin Portal. Uses Node built-ins only.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { KEYS_DIR } = require('./keygen');

const USERS_PATH = path.join(KEYS_DIR, 'portal-users.json');
const SESSION_SECRET_PATH = path.join(KEYS_DIR, 'portal-secret.key');
const COOKIE_NAME = 'lic_portal_session';
const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours

const loginFailures = new Map(); // ip -> { count, resetAt }
const MAX_FAILURES = 10;
const LOCK_WINDOW_MS = 15 * 60 * 1000;

function ensureKeysDir() {
  fs.mkdirSync(KEYS_DIR, { recursive: true });
}

function getSessionSecret() {
  if (process.env.LICENSE_PORTAL_SECRET) {
    return process.env.LICENSE_PORTAL_SECRET;
  }
  ensureKeysDir();
  if (fs.existsSync(SESSION_SECRET_PATH)) {
    return fs.readFileSync(SESSION_SECRET_PATH, 'utf8').trim();
  }
  const secret = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(SESSION_SECRET_PATH, secret, { mode: 0o600 });
  return secret;
}

function readUsersFile() {
  ensureKeysDir();
  if (!fs.existsSync(USERS_PATH)) {
    return { users: [] };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(USERS_PATH, 'utf8'));
    return Array.isArray(parsed.users) ? parsed : { users: [] };
  } catch {
    return { users: [] };
  }
}

function writeUsersFile(store) {
  ensureKeysDir();
  fs.writeFileSync(USERS_PATH, JSON.stringify(store, null, 2), { encoding: 'utf8', mode: 0o600 });
}

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, expectedHex] = storedHash.split(':');
  const actualBuf = crypto.scryptSync(String(password), salt, 64);
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  if (actualBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

function normalizeUsername(username) {
  return String(username || '').trim().toLowerCase();
}

function hasAnyOwner() {
  const { users } = readUsersFile();
  return users.some(u => u.role === 'owner' && u.active !== false);
}

function createUser({ username, password, role = 'support' }) {
  const cleanName = normalizeUsername(username);
  if (!cleanName || !/^[a-z0-9._-]{3,32}$/.test(cleanName)) {
    throw new Error('Username must be 3-32 characters (letters, numbers, dot, underscore, hyphen).');
  }
  if (!password || String(password).length < 6) {
    throw new Error('Password must be at least 6 characters.');
  }
  if (role !== 'owner' && role !== 'support') {
    throw new Error('Role must be "owner" or "support".');
  }

  const store = readUsersFile();
  if (store.users.some(u => u.username === cleanName)) {
    throw new Error(`User "${cleanName}" already exists.`);
  }

  const record = {
    username: cleanName,
    role,
    active: true,
    passwordHash: hashPassword(password),
    createdAt: new Date().toISOString(),
    lastLoginAt: null,
  };
  store.users.push(record);
  writeUsersFile(store);
  return { username: record.username, role: record.role, active: record.active, createdAt: record.createdAt };
}

function listUsers() {
  return readUsersFile().users.map(u => ({
    username: u.username,
    role: u.role,
    active: u.active !== false,
    createdAt: u.createdAt,
    lastLoginAt: u.lastLoginAt || null,
  }));
}

function setUserActive(username, active) {
  const cleanName = normalizeUsername(username);
  const store = readUsersFile();
  const user = store.users.find(u => u.username === cleanName);
  if (!user) throw new Error(`User "${cleanName}" not found.`);
  if (user.role === 'owner' && !active) {
    const otherActiveOwners = store.users.filter(u => u.role === 'owner' && u.active !== false && u.username !== cleanName);
    if (otherActiveOwners.length === 0) {
      throw new Error('Cannot disable the only active owner account.');
    }
  }
  user.active = Boolean(active);
  writeUsersFile(store);
  return { username: user.username, role: user.role, active: user.active };
}

function resetUserPassword(username, newPassword) {
  const cleanName = normalizeUsername(username);
  if (!newPassword || String(newPassword).length < 6) {
    throw new Error('New password must be at least 6 characters.');
  }
  const store = readUsersFile();
  const user = store.users.find(u => u.username === cleanName);
  if (!user) throw new Error(`User "${cleanName}" not found.`);
  user.passwordHash = hashPassword(newPassword);
  writeUsersFile(store);
  return { username: user.username, role: user.role };
}

function checkRateLimit(ip) {
  const entry = loginFailures.get(ip);
  if (!entry) return;
  if (Date.now() > entry.resetAt) {
    loginFailures.delete(ip);
    return;
  }
  if (entry.count >= MAX_FAILURES) {
    throw new Error('Too many failed login attempts. Try again in 15 minutes.');
  }
}

function recordFailure(ip) {
  const now = Date.now();
  const entry = loginFailures.get(ip);
  if (!entry || now > entry.resetAt) {
    loginFailures.set(ip, { count: 1, resetAt: now + LOCK_WINDOW_MS });
  } else {
    entry.count += 1;
  }
}

function verifyCredentials(username, password, clientIp = 'local') {
  checkRateLimit(clientIp);
  const cleanName = normalizeUsername(username);
  const store = readUsersFile();
  const user = store.users.find(u => u.username === cleanName);
  if (!user || user.active === false || !verifyPassword(password, user.passwordHash)) {
    recordFailure(clientIp);
    return null;
  }
  loginFailures.delete(clientIp);
  user.lastLoginAt = new Date().toISOString();
  writeUsersFile(store);
  return { username: user.username, role: user.role };
}

function signToken(payloadObj) {
  const payloadB64 = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', getSessionSecret())
    .update(payloadB64)
    .digest('base64url');
  return `${payloadB64}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const [payloadB64, sig] = token.split('.');
  const expectedSig = crypto
    .createHmac('sha256', getSessionSecret())
    .update(payloadB64)
    .digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    if (!parsed.username || !parsed.exp || Date.now() > parsed.exp) return null;
    // Re-check live account status so disabled users are locked out immediately
    const user = readUsersFile().users.find(u => u.username === parsed.username);
    if (!user || user.active === false) return null;
    return { username: user.username, role: user.role };
  } catch {
    return null;
  }
}

function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  for (const part of String(cookieHeader).split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    out[k] = decodeURIComponent(v);
  }
  return out;
}

function createSessionCookieHeader(user, isHttps = false) {
  const token = signToken({
    username: user.username,
    role: user.role,
    exp: Date.now() + SESSION_TTL_MS,
  });
  const attrs = [
    `${COOKIE_NAME}=${encodeURIComponent(token)}`,
    'HttpOnly',
    'SameSite=Lax',
    'Path=/',
    `Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`,
  ];
  if (isHttps) attrs.push('Secure');
  return attrs.join('; ');
}

function clearSessionCookieHeader() {
  return `${COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`;
}

function getAuthenticatedUser(req) {
  const cookies = parseCookies(req.headers?.cookie);
  return verifyToken(cookies[COOKIE_NAME]);
}

module.exports = {
  COOKIE_NAME,
  USERS_PATH,
  hasAnyOwner,
  createUser,
  listUsers,
  setUserActive,
  resetUserPassword,
  verifyCredentials,
  createSessionCookieHeader,
  clearSessionCookieHeader,
  getAuthenticatedUser,
};
