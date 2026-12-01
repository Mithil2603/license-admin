/**
 * license-admin/keygen.js
 * Owner-only RSA-2048 keypair generator for Security Agency Management SaaS Licensing.
 *
 * Generates:
 *   - keys/private.pem  (KEEP SECRET — never distribute with client .exe or commit to Git)
 *   - keys/public.pem
 * And automatically updates the embedded PUBLIC_KEY inside security_ferm_SW/src/utils/licenseKeys.js.
 *
 * Usage:
 *   npm run keygen
 *   node keygen.js --force
 *   node keygen.js --target ../security_ferm_SW/src/utils/licenseKeys.js
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const KEYS_DIR = process.env.LICENSE_KEYS_DIR
  ? path.resolve(process.env.LICENSE_KEYS_DIR)
  : path.join(__dirname, 'keys');
const PRIVATE_KEY_PATH = path.join(KEYS_DIR, 'private.pem');
const PUBLIC_KEY_PATH = path.join(KEYS_DIR, 'public.pem');

function resolveVerifierPath(targetOverride) {
  if (targetOverride) return path.resolve(targetOverride);
  if (process.env.LICENSE_VERIFIER_PATH) return path.resolve(process.env.LICENSE_VERIFIER_PATH);

  const candidates = [
    path.join(__dirname, '..', 'src', 'utils', 'licenseKeys.js'),
    path.join(__dirname, '..', 'security_ferm_SW', 'src', 'utils', 'licenseKeys.js'),
  ];
  return candidates.find(p => fs.existsSync(p)) || null;
}

function generateKeyPair({ force = false, targetPath } = {}) {
  fs.mkdirSync(KEYS_DIR, { recursive: true });

  if (!force && fs.existsSync(PRIVATE_KEY_PATH) && fs.existsSync(PUBLIC_KEY_PATH)) {
    const publicKey = fs.readFileSync(PUBLIC_KEY_PATH, 'utf8').trim();
    const embeddedTo = embedPublicKey(publicKey, targetPath);
    return { created: false, privateKeyPath: PRIVATE_KEY_PATH, publicKeyPath: PUBLIC_KEY_PATH, embeddedTo };
  }

  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  fs.writeFileSync(PRIVATE_KEY_PATH, privateKey, { mode: 0o600 });
  fs.writeFileSync(PUBLIC_KEY_PATH, publicKey, 'utf8');

  const embeddedTo = embedPublicKey(publicKey.trim(), targetPath);
  return { created: true, privateKeyPath: PRIVATE_KEY_PATH, publicKeyPath: PUBLIC_KEY_PATH, embeddedTo };
}

function embedPublicKey(publicKeyPem, targetOverride) {
  const verifierPath = resolveVerifierPath(targetOverride);
  if (!verifierPath || !fs.existsSync(verifierPath)) {
    return null;
  }
  const source = fs.readFileSync(verifierPath, 'utf8');
  const startMarker = '// === BEGIN PUBLIC KEY ===';
  const endMarker = '// === END PUBLIC KEY ===';
  const startIdx = source.indexOf(startMarker);
  const endIdx = source.indexOf(endMarker);

  if (startIdx === -1 || endIdx === -1 || endIdx <= startIdx) {
    throw new Error(`Could not locate PUBLIC KEY markers in ${verifierPath}`);
  }

  const replacement = `${startMarker}\nconst PUBLIC_KEY = \`${publicKeyPem.trim()}\`;\n`;
  const updatedSource = source.slice(0, startIdx) + replacement + source.slice(endIdx);
  fs.writeFileSync(verifierPath, updatedSource, 'utf8');
  return verifierPath;
}

if (require.main === module) {
  const force = process.argv.includes('--force');
  const targetIdx = process.argv.indexOf('--target');
  const targetPath = targetIdx !== -1 ? process.argv[targetIdx + 1] : undefined;

  try {
    const res = generateKeyPair({ force, targetPath });
    if (res.created) {
      console.log('Generated new RSA-2048 licensing keypair:');
    } else {
      console.log('Existing keypair found (pass --force to rotate keys):');
    }
    console.log(`  Private key (KEEP SECRET): ${res.privateKeyPath}`);
    console.log(`  Public key               : ${res.publicKeyPath}`);
    if (res.embeddedTo) {
      console.log(`  Embedded in verifier     : ${res.embeddedTo}`);
    } else {
      console.log('  Verifier file not auto-detected. Re-run with --target <path/to/security_ferm_SW/src/utils/licenseKeys.js>.');
    }
    console.log('\nNext steps:');
    console.log('  1. Issue a 1-year key: npm run issue -- --company "Client Name" --years 1');
    console.log('  2. Or open web portal : npm run portal');
    console.log('  3. Rebuild the .exe after rotating keys so the new public key is bundled.');
  } catch (err) {
    console.error('Keygen failed:', err.message);
    process.exit(1);
  }
}

module.exports = { generateKeyPair, embedPublicKey, resolveVerifierPath, KEYS_DIR, PRIVATE_KEY_PATH, PUBLIC_KEY_PATH };
