/**
 * license-admin/issue.js
 * Owner-only CLI & library to issue, renew, revoke, and list RSA-PSS signed license keys.
 *
 * Examples:
 *   npm run license:issue -- --company "Apex Security Pvt Ltd" --years 1
 *   npm run license:issue -- --company "Apex Security Pvt Ltd" --hwid A1B2C3D4... --days 365 --max-users 10
 *   npm run license:issue -- --renew LIC-20261130-ABCD --years 1
 *   npm run license:issue -- --revoke LIC-20261130-ABCD
 *   npm run license:issue -- --list
 *   npm run license:issue -- --export-registry license-admin/keys/registry.json
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { KEYS_DIR, PRIVATE_KEY_PATH, PUBLIC_KEY_PATH } = require('./keygen');

const ISSUED_LOG_PATH = path.join(KEYS_DIR, 'issued-keys.json');

function stableStringify(obj) {
  if (typeof obj !== 'object' || obj === null) return JSON.stringify(obj);
  if (Array.isArray(obj)) return `[${obj.map(stableStringify).join(',')}]`;
  const keys = Object.keys(obj).sort();
  return `{${keys.map(k => `${JSON.stringify(k)}:${stableStringify(obj[k])}`).join(',')}}`;
}

function getPrivateKeyPem() {
  if (process.env.LICENSE_PRIVATE_KEY) {
    return process.env.LICENSE_PRIVATE_KEY.replace(/\\n/g, '\n');
  }
  if (!fs.existsSync(PRIVATE_KEY_PATH)) {
    throw new Error(`Private key missing at ${PRIVATE_KEY_PATH}. Run "npm run license:keygen" first.`);
  }
  return fs.readFileSync(PRIVATE_KEY_PATH, 'utf8');
}

function getPublicKeyPem() {
  if (!fs.existsSync(PUBLIC_KEY_PATH)) return null;
  return fs.readFileSync(PUBLIC_KEY_PATH, 'utf8');
}

function readStore() {
  fs.mkdirSync(KEYS_DIR, { recursive: true });
  if (!fs.existsSync(ISSUED_LOG_PATH)) {
    return { licenses: [] };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(ISSUED_LOG_PATH, 'utf8'));
    return Array.isArray(parsed.licenses) ? parsed : { licenses: [] };
  } catch {
    return { licenses: [] };
  }
}

function writeStore(store) {
  fs.mkdirSync(KEYS_DIR, { recursive: true });
  fs.writeFileSync(ISSUED_LOG_PATH, JSON.stringify(store, null, 2), 'utf8');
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
  const payloadString = stableStringify(payload);
  const signer = crypto.createSign('SHA256');
  signer.update(payloadString);
  signer.end();

  const signature = signer.sign({
    key: privateKeyPem,
    padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
    saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST,
  }, 'base64');

  return Buffer.from(JSON.stringify({ payload, signature }), 'utf8').toString('base64');
}

function generateLicenseId() {
  const datePart = formatDateIso(new Date()).replace(/-/g, '');
  const randPart = crypto.randomBytes(3).toString('hex').toUpperCase();
  return `LIC-${datePart}-${randPart}`;
}

function issueLicense({
  company,
  hwid = '*',
  maxUsers = 10,
  days,
  years,
  expires,
  plan = 'annual-saas',
  registryUrl = '',
  licenseId,
  notes = '',
  issuedBy = 'owner-cli',
} = {}) {
  if (!company || !String(company).trim()) {
    throw new Error('Company name (--company) is required');
  }

  const privateKeyPem = getPrivateKeyPem();
  const now = new Date();
  const issuedAt = formatDateIso(now);
  const expiresAt = computeExpiryDate({ days, years: (days || expires) ? years : (years ?? 1), expires });

  const payload = {
    licenseId: licenseId || generateLicenseId(),
    company: String(company).trim(),
    hwid: String(hwid || '*').trim() || '*',
    maxUsers: Math.max(1, parseInt(maxUsers, 10) || 10),
    issuedAt,
    expiresAt,
    plan: String(plan || 'annual-saas').trim(),
  };

  if (registryUrl && String(registryUrl).trim()) {
    payload.registryUrl = String(registryUrl).trim();
  }

  const key = signPayload(payload, privateKeyPem);
  const store = readStore();

  const record = {
    ...payload,
    notes: String(notes || '').trim(),
    issuedBy: String(issuedBy || 'owner-cli').trim(),
    revoked: false,
    revokedAt: null,
    createdAt: now.toISOString(),
    key,
  };

  const idx = store.licenses.findIndex(l => l.licenseId === payload.licenseId);
  if (idx >= 0) {
    store.licenses[idx] = record;
  } else {
    store.licenses.unshift(record);
  }
  writeStore(store);

  return record;
}

function renewLicense(licenseId, { days, years, expires, renewedBy = 'owner-cli' } = {}) {
  const store = readStore();
  const existing = store.licenses.find(l => l.licenseId === licenseId);
  if (!existing) {
    throw new Error(`License ID "${licenseId}" not found in ${ISSUED_LOG_PATH}`);
  }

  // Extend from existing expiry if still in the future, otherwise from today
  const todayMs = Date.now();
  const existingExpMs = existing.expiresAt ? new Date(`${existing.expiresAt}T23:59:59Z`).getTime() : 0;
  const anchorDate = existingExpMs > todayMs ? new Date(`${existing.expiresAt}T00:00:00Z`) : new Date();

  const newExpiresAt = computeExpiryDate({
    days,
    years: (days || expires) ? years : (years ?? 1),
    expires,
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
  if (existing.registryUrl) {
    payload.registryUrl = existing.registryUrl;
  }

  const key = signPayload(payload, privateKeyPem);
  existing.issuedAt = payload.issuedAt;
  existing.expiresAt = payload.expiresAt;
  existing.revoked = false;
  existing.revokedAt = null;
  existing.key = key;
  existing.renewedAt = new Date().toISOString();
  existing.renewedBy = String(renewedBy || 'owner-cli').trim();

  writeStore(store);
  return existing;
}

function revokeLicense(licenseId, revoked = true) {
  const store = readStore();
  const existing = store.licenses.find(l => l.licenseId === licenseId);
  if (!existing) {
    throw new Error(`License ID "${licenseId}" not found in ${ISSUED_LOG_PATH}`);
  }
  existing.revoked = Boolean(revoked);
  existing.revokedAt = revoked ? new Date().toISOString() : null;
  writeStore(store);
  return existing;
}

function listIssued() {
  return readStore().licenses;
}

function exportRegistry(outPath) {
  const licenses = listIssued();
  const revoked = licenses.filter(l => l.revoked).map(l => l.licenseId);
  const renewals = {};
  for (const lic of licenses) {
    if (!lic.revoked && lic.key) {
      renewals[lic.licenseId] = lic.key;
    }
  }
  const registry = {
    generatedAt: new Date().toISOString(),
    revoked,
    renewals,
  };
  if (outPath) {
    fs.writeFileSync(outPath, JSON.stringify(registry, null, 2), 'utf8');
  }
  return registry;
}

function parseCliArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (!token.startsWith('--')) continue;
    const key = token.slice(2);
    const next = argv[i + 1];
    if (!next || next.startsWith('--')) {
      args[key] = true;
    } else {
      args[key] = next;
      i++;
    }
  }
  return args;
}

if (require.main === module) {
  const args = parseCliArgs(process.argv.slice(2));
  try {
    if (args.list) {
      const all = listIssued();
      console.table(all.map(l => ({
        licenseId: l.licenseId,
        company: l.company,
        hwid: l.hwid,
        expiresAt: l.expiresAt || 'PERMANENT',
        revoked: l.revoked,
      })));
      process.exit(0);
    }

    if (args['export-registry']) {
      const target = typeof args['export-registry'] === 'string'
        ? path.resolve(args['export-registry'])
        : path.join(KEYS_DIR, 'registry.json');
      exportRegistry(target);
      console.log(`Exported remote registry JSON to: ${target}`);
      process.exit(0);
    }

    if (args.revoke) {
      const rec = revokeLicense(args.revoke, true);
      console.log(`Revoked license ${rec.licenseId} (${rec.company}).`);
      console.log('Export updated registry JSON if using remote registry check.');
      process.exit(0);
    }

    if (args.renew) {
      const rec = renewLicense(args.renew, {
        days: args.days,
        years: args.years,
        expires: args.expires,
      });
      console.log(`Renewed ${rec.licenseId} (${rec.company}) -> new expiry: ${rec.expiresAt || 'PERMANENT'}`);
      console.log('\nRenewal Key:\n' + rec.key);
      process.exit(0);
    }

    const rec = issueLicense({
      company: args.company,
      hwid: args.hwid || '*',
      maxUsers: args['max-users'] || 10,
      days: args.days,
      years: args.years,
      expires: args.expires,
      plan: args.plan || 'annual-saas',
      registryUrl: args['registry-url'] || '',
      notes: args.notes || '',
    });

    console.log('\n=== LICENSE KEY ISSUED ===');
    console.log(`License ID : ${rec.licenseId}`);
    console.log(`Company    : ${rec.company}`);
    console.log(`Hardware ID: ${rec.hwid} ${rec.hwid === '*' ? '(Any PC / Multi-seat SaaS)' : '(Machine-locked)'}`);
    console.log(`Max Users  : ${rec.maxUsers}`);
    console.log(`Issued On  : ${rec.issuedAt}`);
    console.log(`Expires On : ${rec.expiresAt || 'PERMANENT'}`);
    console.log('\nCopy & send this key to the client:\n');
    console.log(rec.key);
    console.log('');
  } catch (err) {
    console.error('Error:', err.message);
    process.exit(1);
  }
}

module.exports = {
  issueLicense,
  renewLicense,
  revokeLicense,
  listIssued,
  exportRegistry,
  getPublicKeyPem,
  signPayload,
};
