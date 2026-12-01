/**
 * license-admin/portal.js
 * Shared Owner + Support License Admin Portal (NEVER packaged into client .exe).
 * Run locally or host on a private/cloud server so both Owner and Support can
 * log in from their browsers to issue & renew keys with a full audit log.
 * Shares the frontend UI from license-admin/netlify-portal/public/index.html.
 *
 * Usage:
 *   npm run license:portal
 *   PORT=4545 node license-admin/portal.js
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const { generateKeyPair, PRIVATE_KEY_PATH } = require('./keygen');
const {
  issueLicense,
  renewLicense,
  revokeLicense,
  listIssued,
  exportRegistry,
} = require('./issue');
const {
  hasAnyOwner,
  createUser,
  listUsers,
  setUserActive,
  resetUserPassword,
  verifyCredentials,
  createSessionCookieHeader,
  clearSessionCookieHeader,
  getAuthenticatedUser,
} = require('./auth');

const PORT = Number(process.env.PORT || process.env.LICENSE_PORTAL_PORT) || 4545;
const HOST = process.env.LICENSE_PORTAL_HOST || '0.0.0.0';
const HTML_PATH = path.join(__dirname, 'netlify-portal', 'public', 'index.html');

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', chunk => {
      raw += chunk;
      if (raw.length > 1_000_000) {
        reject(new Error('Body too large'));
      }
    });
    req.on('end', () => {
      try {
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error('Invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, data, extraHeaders = {}) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(JSON.stringify(data));
}

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim();
  }
  return req.socket?.remoteAddress || 'local';
}

function isHttpsReq(req) {
  return req.headers['x-forwarded-proto'] === 'https' || Boolean(req.socket?.encrypted);
}

const server = http.createServer(async (req, res) => {
  try {
    const reqUrl = (req.url || '/').split('?')[0];

    if (req.method === 'GET' && reqUrl === '/') {
      const html = fs.readFileSync(HTML_PATH, 'utf8');
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(html);
    }

    // Public machine-readable registry (contains only revoked licenseIds and public signed keys)
    if (req.method === 'GET' && reqUrl === '/api/registry') {
      return sendJson(res, 200, exportRegistry());
    }

    if (req.method === 'GET' && reqUrl === '/api/auth/me') {
      const user = getAuthenticatedUser(req);
      return sendJson(res, 200, { needsSetup: !hasAnyOwner(), user });
    }

    if (req.method === 'POST' && reqUrl === '/api/auth/setup-owner') {
      if (hasAnyOwner()) {
        return sendJson(res, 403, { success: false, error: 'Owner account already exists. Please sign in.' });
      }
      const body = await readJsonBody(req);
      const user = createUser({ username: body.username, password: body.password, role: 'owner' });
      const cookie = createSessionCookieHeader(user, isHttpsReq(req));
      return sendJson(res, 200, { success: true, user }, { 'Set-Cookie': cookie });
    }

    if (req.method === 'POST' && reqUrl === '/api/auth/login') {
      const body = await readJsonBody(req);
      const user = verifyCredentials(body.username, body.password, getClientIp(req));
      if (!user) {
        return sendJson(res, 401, { success: false, error: 'Invalid username or password (or account disabled).' });
      }
      const cookie = createSessionCookieHeader(user, isHttpsReq(req));
      return sendJson(res, 200, { success: true, user }, { 'Set-Cookie': cookie });
    }

    if (req.method === 'POST' && reqUrl === '/api/auth/logout') {
      return sendJson(res, 200, { success: true }, { 'Set-Cookie': clearSessionCookieHeader() });
    }

    // Require login for all management endpoints below
    const user = getAuthenticatedUser(req);
    if (!user) {
      return sendJson(res, 401, { success: false, error: 'Authentication required' });
    }

    if (req.method === 'GET' && reqUrl === '/api/state') {
      const hasKeypair = Boolean(process.env.LICENSE_PRIVATE_KEY) || fs.existsSync(PRIVATE_KEY_PATH);
      return sendJson(res, 200, {
        hasKeypair,
        canKeygen: true,
        licenses: listIssued(),
        users: user.role === 'owner' ? listUsers() : undefined,
      });
    }

    if (req.method === 'POST' && reqUrl === '/api/issue') {
      const body = await readJsonBody(req);
      if ((body.expires === 'permanent' || body.expires === 'none') && user.role !== 'owner') {
        return sendJson(res, 403, { success: false, error: 'Only the Owner can issue permanent keys.' });
      }
      const record = issueLicense({ ...body, issuedBy: user.username });
      return sendJson(res, 200, { success: true, record });
    }

    if (req.method === 'POST' && reqUrl === '/api/renew') {
      const body = await readJsonBody(req);
      if ((body.expires === 'permanent' || body.expires === 'none') && user.role !== 'owner') {
        return sendJson(res, 403, { success: false, error: 'Only the Owner can issue permanent renewals.' });
      }
      const record = renewLicense(body.licenseId, { ...body, renewedBy: user.username });
      return sendJson(res, 200, { success: true, record });
    }

    // Owner-only controls below
    if (user.role !== 'owner') {
      return sendJson(res, 403, { success: false, error: 'Owner permissions required for this action.' });
    }

    if (req.method === 'POST' && reqUrl === '/api/keygen') {
      const body = await readJsonBody(req);
      const result = generateKeyPair({ force: Boolean(body.force) });
      return sendJson(res, 200, { success: true, ...result });
    }

    if (req.method === 'POST' && reqUrl === '/api/revoke') {
      const body = await readJsonBody(req);
      const record = revokeLicense(body.licenseId, body.revoked !== false);
      return sendJson(res, 200, { success: true, record });
    }

    if (req.method === 'POST' && reqUrl === '/api/users') {
      const body = await readJsonBody(req);
      const created = createUser({ username: body.username, password: body.password, role: body.role || 'support' });
      return sendJson(res, 200, { success: true, user: created });
    }

    if (req.method === 'POST' && reqUrl === '/api/users/status') {
      const body = await readJsonBody(req);
      const updated = setUserActive(body.username, Boolean(body.active));
      return sendJson(res, 200, { success: true, user: updated });
    }

    if (req.method === 'POST' && reqUrl === '/api/users/reset-password') {
      const body = await readJsonBody(req);
      const updated = resetUserPassword(body.username, body.password);
      return sendJson(res, 200, { success: true, user: updated });
    }

    return sendJson(res, 404, { error: 'Not found' });
  } catch (err) {
    return sendJson(res, 400, { success: false, error: err.message });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`Shared License Admin Portal running at http://${HOST === '0.0.0.0' ? '127.0.0.1' : HOST}:${PORT}`);
  console.log('Owner and Support users can both log in via browser while keeping private keys off client .exe builds.');
});
