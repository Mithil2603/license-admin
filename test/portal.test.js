/**
 * Zero-dependency Node test suite for the standalone License Admin Portal & Netlify Functions core.
 * Run with: npm test (from inside license-admin/)
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');

test('Local Portal Auth: owner setup, support login, signed cookie, and instant lockout', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lic-auth-'));
  process.env.LICENSE_KEYS_DIR = tmpDir;
  try {
    delete require.cache[require.resolve('../keygen')];
    delete require.cache[require.resolve('../auth')];
    const auth = require('../auth');

    assert.equal(auth.hasAnyOwner(), false);
    const owner = auth.createUser({ username: 'Founder', password: 'owner-secret-password', role: 'owner' });
    assert.equal(owner.username, 'founder');
    assert.equal(auth.hasAnyOwner(), true);

    auth.createUser({ username: 'support_amit', password: 'support-password', role: 'support' });
    assert.equal(auth.verifyCredentials('support_amit', 'wrong-pass'), null);

    const ok = auth.verifyCredentials('support_amit', 'support-password');
    assert.deepEqual(ok, { username: 'support_amit', role: 'support' });

    const cookieVal = auth.createSessionCookieHeader(ok, false).split(';')[0];
    assert.deepEqual(auth.getAuthenticatedUser({ headers: { cookie: cookieVal } }), {
      username: 'support_amit',
      role: 'support',
    });
    assert.equal(auth.getAuthenticatedUser({ headers: { cookie: `${cookieVal}tamper` } }), null);

    auth.setUserActive('support_amit', false);
    assert.equal(auth.getAuthenticatedUser({ headers: { cookie: cookieVal } }), null);
    assert.equal(auth.verifyCredentials('support_amit', 'support-password'), null);
  } finally {
    delete process.env.LICENSE_KEYS_DIR;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Netlify Functions + Blobs Core: roles, RSA-PSS key issuing, and /api/registry', async () => {
  const pair = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const origPrivate = process.env.LICENSE_PRIVATE_KEY;
  process.env.LICENSE_PRIVATE_KEY = pair.privateKey;

  try {
    const mem = new Map();
    const getStore = () => ({
      async get(k, opts = {}) {
        if (!mem.has(k)) return null;
        const val = mem.get(k);
        return opts.type === 'json' ? JSON.parse(val) : val;
      },
      async setJSON(k, v) {
        mem.set(k, JSON.stringify(v));
      },
    });
    const makeReq = (urlPath, { method = 'GET', body, cookie = '' } = {}) => ({
      url: `https://portal.netlify.app${urlPath}`,
      method,
      headers: {
        get(n) {
          const k = n.toLowerCase();
          if (k === 'cookie') return cookie;
          if (k === 'x-forwarded-proto') return 'https';
          return null;
        },
      },
      async json() {
        return body;
      },
    });

    const { createHandler, stableStringify } = require('../netlify-portal/netlify/functions/_core.cjs');
    const handler = createHandler({ getStore });

    const setupRes = await handler(makeReq('/api/auth/setup-owner', {
      method: 'POST',
      body: { username: 'owner1', password: 'owner-password-123' },
    }));
    assert.equal(setupRes.status, 200);
    const ownerCookie = setupRes.headers.get('set-cookie').split(';')[0];

    const addRes = await handler(makeReq('/api/users', {
      method: 'POST',
      cookie: ownerCookie,
      body: { username: 'support1', password: 'support-password-123', role: 'support' },
    }));
    assert.equal(addRes.status, 200);

    const loginRes = await handler(makeReq('/api/auth/login', {
      method: 'POST',
      body: { username: 'support1', password: 'support-password-123' },
    }));
    assert.equal(loginRes.status, 200);
    const supportCookie = loginRes.headers.get('set-cookie').split(';')[0];

    const permRes = await handler(makeReq('/api/issue', {
      method: 'POST',
      cookie: supportCookie,
      body: { company: 'Client Co', expires: 'permanent' },
    }));
    assert.equal(permRes.status, 403);

    const issueRes = await handler(makeReq('/api/issue', {
      method: 'POST',
      cookie: supportCookie,
      body: { company: 'Client Co', hwid: 'HWID-1122-3344-5566', years: 1 },
    }));
    assert.equal(issueRes.status, 200);
    const { record } = await issueRes.json();
    assert.equal(record.issuedBy, 'support1');

    // Verify RSA-PSS signature using generated public key
    const decoded = JSON.parse(Buffer.from(record.key, 'base64').toString('utf8'));
    const verifier = crypto.createVerify('SHA256');
    verifier.update(stableStringify(decoded.payload));
    verifier.end();
    const ok = verifier.verify({
      key: pair.publicKey,
      padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
      saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST,
    }, decoded.signature, 'base64');
    assert.equal(ok, true);

    const regRes = await handler(makeReq('/api/registry'));
    assert.equal(regRes.status, 200);
    const reg = await regRes.json();
    assert.equal(reg.renewals[record.licenseId], record.key);
  } finally {
    process.env.LICENSE_PRIVATE_KEY = origPrivate;
  }
});
