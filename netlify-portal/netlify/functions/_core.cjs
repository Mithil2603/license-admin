/**
 * license-admin/netlify-portal/netlify/functions/_core.cjs
 * Netlify Functions + Netlify Blobs backend for the shared Owner & Support
 * license key portal. Uses strong consistency so writes are visible immediately.
 */

const crypto = require('crypto');

const STORE_NAME = 'security-agency-license-portal';
const COOKIE_NAME = 'lic_portal_session';
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const LOCKOUT_FAILURES = 5;
const LOCKOUT_MS = 5 * 60 * 1000;

function stableStringify(obj) {
  if (typeof obj !== 'object' || obj === null) return JSON.stringify(obj);
  if (Array.isArray(obj)) return `[${obj.map(stableStringify).join(',')}]`;
  const keys = Object.keys(obj).sort();
  return `{${keys.map(k => `${JSON.stringify(k)}:${stableStringify(obj[k])}`).join(',')}}`;
}

function getPrivateKeyPem() {
  const raw = process.env.LICENSE_PRIVATE_KEY;
  if (!raw || !raw.includes('PRIVATE KEY')) {
    throw new Error('LICENSE_PRIVATE_KEY environment variable is not configured in Netlify.');
  }
  return raw.replace(/\\n/g, '\n').trim();
}

function formatDateIso(date) {
  return date.toISOString().slice(0, 10);
}

function computeExpiryDate({ days, years, expires, fromDate }) {
  if (expires === 'permanent' || expires === 'none') return null;
  if (expires) {
    const d = new Date(`${expires}T00:00:00Z`);
    if (Number.isNaN(d.getTime())) throw new Error(`Invalid expiry date "${expires}". Use YYYY-MM-DD.`);
    return expires;
  }
  const base = fromDate ? new Date(fromDate) : new Date();
  const numYears = Number(years);
  const numDays = Number(days);
  if (years !== undefined && !Number.isNaN(numYears) && numYears > 0) {
    base.setUTCFullYear(base.getUTCFullYear() + numYears);
    return formatDateIso(base);
  }
  const effectiveDays = (!Number.isNaN(numDays) && numDays > 0) ? numDays : 365;
  base.setUTCDate(base.getUTCDate() + effectiveDays);
  return formatDateIso(base);
}

function signPayload(payload, privateKeyPem) {
  const signer = crypto.createSign('SHA256');
  signer.update(stableStringify(payload));
  signer.end();
  const signature = signer.sign({
    key: privateKeyPem,
    padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
    saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST,
  }, 'base64');
  return Buffer.from(JSON.stringify({ payload, signature }), 'utf8').toString('base64');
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

function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  for (const part of String(cookieHeader).split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}

function jsonResponse(status, body, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...extraHeaders,
    },
  });
}

function createHandler({ getStore }) {
  function openStore() {
    return getStore({ name: STORE_NAME, consistency: 'strong' });
  }

  async function getSessionSecret(store) {
    if (process.env.LICENSE_PORTAL_SECRET) {
      return process.env.LICENSE_PORTAL_SECRET;
    }
    const saved = await store.get('portal-secret', { type: 'json' });
    if (saved && saved.secret) return saved.secret;
    const secret = crypto.randomBytes(32).toString('hex');
    await store.setJSON('portal-secret', { secret });
    return secret;
  }

  async function readUsers(store) {
    const data = await store.get('portal-users', { type: 'json' });
    return data && Array.isArray(data.users) ? data : { users: [] };
  }

  async function writeUsers(store, userStore) {
    await store.setJSON('portal-users', userStore);
  }

  async function readLicenses(store) {
    const data = await store.get('issued-keys', { type: 'json' });
    return data && Array.isArray(data.licenses) ? data : { licenses: [] };
  }

  async function writeLicenses(store, licStore) {
    await store.setJSON('issued-keys', licStore);
  }

  function signToken(payloadObj, secret) {
    const payloadB64 = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64url');
    const sig = crypto.createHmac('sha256', secret).update(payloadB64).digest('base64url');
    return `${payloadB64}.${sig}`;
  }

  async function getAuthenticatedUser(req, store) {
    const cookies = parseCookies(req.headers.get('cookie'));
    const token = cookies[COOKIE_NAME];
    if (!token || !token.includes('.')) return null;

    const secret = await getSessionSecret(store);
    const [payloadB64, sig] = token.split('.');
    const expectedSig = crypto.createHmac('sha256', secret).update(payloadB64).digest('base64url');
    const sigBuf = Buffer.from(sig);
    const expBuf = Buffer.from(expectedSig);
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return null;
    }

    try {
      const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
      if (!parsed.username || !parsed.exp || Date.now() > parsed.exp) return null;
      const { users } = await readUsers(store);
      const user = users.find(u => u.username === parsed.username);
      if (!user || user.active === false) return null;
      return { username: user.username, role: user.role };
    } catch {
      return null;
    }
  }

  function makeSessionCookie(user, secret, isHttps) {
    const token = signToken({
      username: user.username,
      role: user.role,
      exp: Date.now() + SESSION_TTL_MS,
    }, secret);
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

  return async function handler(req) {
    try {
      const url = new URL(req.url);
      const path = url.pathname;
      const method = req.method.toUpperCase();
      const isHttps = url.protocol === 'https:' || req.headers.get('x-forwarded-proto') === 'https';
      const store = openStore();

      // Public machine-readable registry for remote auto-renewal & revocation
      if (method === 'GET' && path === '/api/registry') {
        const { licenses } = await readLicenses(store);
        const revoked = licenses.filter(l => l.revoked).map(l => l.licenseId);
        const renewals = {};
        for (const lic of licenses) {
          if (!lic.revoked && lic.key) renewals[lic.licenseId] = lic.key;
        }
        return jsonResponse(200, { generatedAt: new Date().toISOString(), revoked, renewals });
      }

      if (method === 'GET' && path === '/api/auth/me') {
        const { users } = await readUsers(store);
        const needsSetup = !users.some(u => u.role === 'owner' && u.active !== false);
        const user = await getAuthenticatedUser(req, store);
        return jsonResponse(200, { needsSetup, user });
      }

      if (method === 'POST' && path === '/api/auth/setup-owner') {
        const userStore = await readUsers(store);
        if (userStore.users.some(u => u.role === 'owner' && u.active !== false)) {
          return jsonResponse(403, { success: false, error: 'Owner account already exists. Please sign in.' });
        }
        const body = await req.json();
        const username = normalizeUsername(body.username);
        if (!username || !/^[a-z0-9._-]{3,32}$/.test(username)) {
          return jsonResponse(400, { success: false, error: 'Username must be 3-32 characters.' });
        }
        if (!body.password || String(body.password).length < 6) {
          return jsonResponse(400, { success: false, error: 'Password must be at least 6 characters.' });
        }
        const newOwner = {
          username,
          role: 'owner',
          active: true,
          passwordHash: hashPassword(body.password),
          createdAt: new Date().toISOString(),
          lastLoginAt: new Date().toISOString(),
        };
        userStore.users.push(newOwner);
        await writeUsers(store, userStore);
        const secret = await getSessionSecret(store);
        const user = { username: newOwner.username, role: newOwner.role };
        return jsonResponse(200, { success: true, user }, { 'Set-Cookie': makeSessionCookie(user, secret, isHttps) });
      }

      if (method === 'POST' && path === '/api/auth/login') {
        const body = await req.json();
        const username = normalizeUsername(body.username);
        const userStore = await readUsers(store);
        const record = userStore.users.find(u => u.username === username);
        if (record && record.lockedUntil && Date.now() < record.lockedUntil) {
          return jsonResponse(429, { success: false, error: 'Too many failed attempts. Wait 5 minutes and try again.' });
        }
        if (!record || record.active === false || !verifyPassword(body.password, record.passwordHash)) {
          if (record) {
            record.failedAttempts = (record.failedAttempts || 0) + 1;
            if (record.failedAttempts >= LOCKOUT_FAILURES) {
              record.lockedUntil = Date.now() + LOCKOUT_MS;
              record.failedAttempts = 0;
            }
            await writeUsers(store, userStore);
          }
          return jsonResponse(401, { success: false, error: 'Invalid username or password (or account disabled).' });
        }
        record.failedAttempts = 0;
        record.lockedUntil = null;
        record.lastLoginAt = new Date().toISOString();
        await writeUsers(store, userStore);
        const secret = await getSessionSecret(store);
        const user = { username: record.username, role: record.role };
        return jsonResponse(200, { success: true, user }, { 'Set-Cookie': makeSessionCookie(user, secret, isHttps) });
      }

      if (method === 'POST' && path === '/api/auth/logout') {
        const attrs = `${COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${isHttps ? '; Secure' : ''}`;
        return jsonResponse(200, { success: true }, { 'Set-Cookie': attrs });
      }

      const user = await getAuthenticatedUser(req, store);
      if (!user) {
        return jsonResponse(401, { success: false, error: 'Authentication required' });
      }

      if (method === 'GET' && path === '/api/state') {
        const hasKeypair = Boolean(process.env.LICENSE_PRIVATE_KEY && process.env.LICENSE_PRIVATE_KEY.includes('PRIVATE KEY'));
        const { licenses } = await readLicenses(store);
        let safeUsers;
        if (user.role === 'owner') {
          const { users } = await readUsers(store);
          safeUsers = users.map(u => ({
            username: u.username,
            role: u.role,
            active: u.active !== false,
            createdAt: u.createdAt,
            lastLoginAt: u.lastLoginAt || null,
          }));
        }
        return jsonResponse(200, { hasKeypair, canKeygen: false, licenses, users: safeUsers });
      }

      if (method === 'POST' && path === '/api/issue') {
        const body = await req.json();
        if ((body.expires === 'permanent' || body.expires === 'none') && user.role !== 'owner') {
          return jsonResponse(403, { success: false, error: 'Only the Owner can issue permanent keys.' });
        }
        if (!body.company || !String(body.company).trim()) {
          return jsonResponse(400, { success: false, error: 'Company name is required.' });
        }
        const privateKeyPem = getPrivateKeyPem();
        const now = new Date();
        const issuedAt = formatDateIso(now);
        const expiresAt = computeExpiryDate({
          days: body.days,
          years: (body.days || body.expires) ? body.years : (body.years ?? 1),
          expires: body.expires,
        });
        const datePart = issuedAt.replace(/-/g, '');
        const randPart = crypto.randomBytes(3).toString('hex').toUpperCase();
        const payload = {
          licenseId: `LIC-${datePart}-${randPart}`,
          company: String(body.company).trim(),
          hwid: String(body.hwid || '*').trim() || '*',
          maxUsers: Math.max(1, parseInt(body.maxUsers, 10) || 10),
          issuedAt,
          expiresAt,
          plan: String(body.plan || 'annual-saas').trim(),
        };
        if (body.registryUrl && String(body.registryUrl).trim()) {
          payload.registryUrl = String(body.registryUrl).trim();
        }
        const key = signPayload(payload, privateKeyPem);
        const record = {
          ...payload,
          notes: String(body.notes || '').trim(),
          issuedBy: user.username,
          revoked: false,
          revokedAt: null,
          createdAt: now.toISOString(),
          key,
        };
        const licStore = await readLicenses(store);
        licStore.licenses.unshift(record);
        await writeLicenses(store, licStore);
        return jsonResponse(200, { success: true, record });
      }

      if (method === 'POST' && path === '/api/renew') {
        const body = await req.json();
        if ((body.expires === 'permanent' || body.expires === 'none') && user.role !== 'owner') {
          return jsonResponse(403, { success: false, error: 'Only the Owner can issue permanent renewals.' });
        }
        const licStore = await readLicenses(store);
        const existing = licStore.licenses.find(l => l.licenseId === body.licenseId);
        if (!existing) {
          return jsonResponse(404, { success: false, error: `License ID "${body.licenseId}" not found.` });
        }
        const todayMs = Date.now();
        const existingExpMs = existing.expiresAt ? new Date(`${existing.expiresAt}T23:59:59Z`).getTime() : 0;
        const anchorDate = existingExpMs > todayMs ? new Date(`${existing.expiresAt}T00:00:00Z`) : new Date();
        const newExpiresAt = computeExpiryDate({
          days: body.days,
          years: (body.days || body.expires) ? body.years : (body.years ?? 1),
          expires: body.expires,
          fromDate: anchorDate,
        });
        const privateKeyPem = getPrivateKeyPem();
        const payload = {
          licenseId: existing.licenseId,
          company: existing.company,
          hwid: existing.hwid || '*',
          maxUsers: existing.maxUsers || 10,
          issuedAt: formatDateIso(new Date()),
          expiresAt: newExpiresAt,
          plan: existing.plan || 'annual-saas',
        };
        if (existing.registryUrl) payload.registryUrl = existing.registryUrl;
        existing.issuedAt = payload.issuedAt;
        existing.expiresAt = payload.expiresAt;
        existing.revoked = false;
        existing.revokedAt = null;
        existing.key = signPayload(payload, privateKeyPem);
        existing.renewedAt = new Date().toISOString();
        existing.renewedBy = user.username;
        await writeLicenses(store, licStore);
        return jsonResponse(200, { success: true, record: existing });
      }

      if (user.role !== 'owner') {
        return jsonResponse(403, { success: false, error: 'Owner permissions required for this action.' });
      }

      if (method === 'POST' && path === '/api/revoke') {
        const body = await req.json();
        const licStore = await readLicenses(store);
        const existing = licStore.licenses.find(l => l.licenseId === body.licenseId);
        if (!existing) {
          return jsonResponse(404, { success: false, error: `License ID "${body.licenseId}" not found.` });
        }
        existing.revoked = body.revoked !== false;
        existing.revokedAt = existing.revoked ? new Date().toISOString() : null;
        await writeLicenses(store, licStore);
        return jsonResponse(200, { success: true, record: existing });
      }

      if (method === 'POST' && path === '/api/users') {
        const body = await req.json();
        const username = normalizeUsername(body.username);
        const role = body.role === 'owner' ? 'owner' : 'support';
        if (!username || !/^[a-z0-9._-]{3,32}$/.test(username)) {
          return jsonResponse(400, { success: false, error: 'Username must be 3-32 characters.' });
        }
        if (!body.password || String(body.password).length < 6) {
          return jsonResponse(400, { success: false, error: 'Password must be at least 6 characters.' });
        }
        const userStore = await readUsers(store);
        if (userStore.users.some(u => u.username === username)) {
          return jsonResponse(400, { success: false, error: `User "${username}" already exists.` });
        }
        const created = {
          username,
          role,
          active: true,
          passwordHash: hashPassword(body.password),
          createdAt: new Date().toISOString(),
          lastLoginAt: null,
        };
        userStore.users.push(created);
        await writeUsers(store, userStore);
        return jsonResponse(200, { success: true, user: { username, role, active: true } });
      }

      if (method === 'POST' && path === '/api/users/status') {
        const body = await req.json();
        const username = normalizeUsername(body.username);
        const active = Boolean(body.active);
        const userStore = await readUsers(store);
        const target = userStore.users.find(u => u.username === username);
        if (!target) return jsonResponse(404, { success: false, error: `User "${username}" not found.` });
        if (target.role === 'owner' && !active) {
          const others = userStore.users.filter(u => u.role === 'owner' && u.active !== false && u.username !== username);
          if (others.length === 0) {
            return jsonResponse(400, { success: false, error: 'Cannot disable the only active owner account.' });
          }
        }
        target.active = active;
        await writeUsers(store, userStore);
        return jsonResponse(200, { success: true, user: { username: target.username, role: target.role, active } });
      }

      if (method === 'POST' && path === '/api/users/reset-password') {
        const body = await req.json();
        const username = normalizeUsername(body.username);
        if (!body.password || String(body.password).length < 6) {
          return jsonResponse(400, { success: false, error: 'New password must be at least 6 characters.' });
        }
        const userStore = await readUsers(store);
        const target = userStore.users.find(u => u.username === username);
        if (!target) return jsonResponse(404, { success: false, error: `User "${username}" not found.` });
        target.passwordHash = hashPassword(body.password);
        target.failedAttempts = 0;
        target.lockedUntil = null;
        await writeUsers(store, userStore);
        return jsonResponse(200, { success: true, user: { username: target.username, role: target.role } });
      }

      return jsonResponse(404, { success: false, error: 'Not found' });
    } catch (err) {
      return jsonResponse(400, { success: false, error: err.message });
    }
  };
}

module.exports = { createHandler, stableStringify, signPayload };
