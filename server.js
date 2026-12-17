const express = require('express');
const crypto = require('crypto');

const FORMAT = 'NextScript-License-Response-v1';
const KEY_ID = process.env.KEY_ID || 'nextscript-p256-700d99dd';
const b64u = (buf) => Buffer.from(buf).toString('base64url');
const sha256Hex = (buf) => crypto.createHash('sha256').update(buf).digest('hex');

function loadKey() {
  const pem = process.env.PRIVATE_KEY_PEM;
  if (pem && pem.trim()) {
    const key = crypto.createPrivateKey(pem.replace(/\\n/g, '\n'));
    if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails.namedCurve !== 'prime256v1')
      throw new Error('PRIVATE_KEY_PEM must be an EC prime256v1 (P-256) key');
    return key;
  }
  console.warn('PRIVATE_KEY_PEM absent: generating an ephemeral key (lost on restart). Set PRIVATE_KEY_PEM for a stable key.');
  return crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey;
}

const privateKey = loadKey();
const publicKey = crypto.createPublicKey(privateKey);
const publicKeyB64u = b64u(publicKey.export({ type: 'spki', format: 'der' }));
const jwk = publicKey.export({ format: 'jwk' });
const publicPointB64u = b64u(Buffer.concat([
  Buffer.from([0x04]), Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url'),
]));

class BadRequest extends Error {}

function decodeBytes(value, enc, name) {
  if (typeof value !== 'string') throw new BadRequest(`${name} (string) required`);
  enc = enc || 'utf8';
  if (enc === 'utf8') return Buffer.from(value, 'utf8');
  if (enc === 'hex') {
    if (value.length % 2 || /[^0-9a-fA-F]/.test(value)) throw new BadRequest(`${name} is not valid hex`);
    return Buffer.from(value, 'hex');
  }
  if (enc === 'base64url') {
    if (/[^A-Za-z0-9_-]/.test(value)) throw new BadRequest(`${name} is not valid base64url`);
    return Buffer.from(value, 'base64url');
  }
  throw new BadRequest(`${name}Encoding must be utf8, hex or base64url`);
}

// Line-based fields must not contain '\n' (would let a caller forge other lines).
function line(value, name) {
  if (typeof value !== 'string') throw new BadRequest(`${name} (string) required`);
  if (/[\r\n]/.test(value)) throw new BadRequest(`${name} must not contain line breaks`);
  return value;
}

function buildMessage(b) {
  const p0 = line(b.p0, 'p0'), p1 = line(b.p1, 'p1');
  const p3 = line(b.p3, 'p3'), p4 = line(b.p4, 'p4');
  const p2 = typeof b.p2 === 'string' && /^-?\d+$/.test(b.p2) ? Number(b.p2) : b.p2;
  if (!Number.isSafeInteger(p2)) throw new BadRequest('p2 (integer) required');
  const p5 = decodeBytes(b.p5, b.p5Encoding, 'p5');
  if (typeof b.p6 !== 'string') throw new BadRequest('p6 (string) required');
  const p7 = decodeBytes(b.p7, b.p7Encoding, 'p7');
  const keyId = line(b.keyId, 'keyId');
  if (keyId !== KEY_ID) throw new BadRequest('unknown keyId');
  const text = [FORMAT, p0, p1, String(p2), p3, p4, sha256Hex(p5), sha256Hex(Buffer.from(b.p6, 'utf8')), keyId].join('\n') + '\n';
  return { head: Buffer.from(text, 'utf8'), p7 };
}

function sign({ head, p7 }) {
  const signer = crypto.createSign('SHA256'); // SHA256withECDSA, DER output
  signer.update(head);
  signer.update(p7);
  return b64u(signer.sign(privateKey));
}

const keyInfo = () => ({ keyId: KEY_ID, publicKey: publicKeyB64u, publicPointB64Url: publicPointB64u });

function isValidLicense(licenseKey) {
  if (process.env.ALLOW_ALL_IN_DEV === 'true') return true;
  const list = (process.env.VALID_LICENSES || '').split(',').map((s) => s.trim()).filter(Boolean);
  return typeof licenseKey === 'string' && list.includes(licenseKey);
}

const app = express();
app.use(express.json({ limit: '1mb' }));

app.get('/health', (_req, res) => res.json({ status: 'ok', ...keyInfo() }));

app.post('/license/sign', (req, res) => {
  const message = buildMessage(req.body || {});
  res.json({ ...keyInfo(), signature: sign(message) });
});

app.post('/license/verify', (req, res) => {
  const b = req.body || {};
  const licenseKey = b.licenseKey ?? b.license ?? b.key;
  if (typeof licenseKey !== 'string' || !licenseKey) throw new BadRequest('licenseKey (string) required');
  const message = buildMessage(b);
  res.json({ valid: isValidLicense(licenseKey), ...keyInfo(), signature: sign(message) });
});

app.use((err, _req, res, _next) => {
  if (err instanceof BadRequest || err.type === 'entity.parse.failed')
    return res.status(400).json({ error: err.message });
  console.error(err);
  res.status(500).json({ error: 'internal error' });
});

module.exports = { app, buildMessage, KEY_ID };
if (require.main === module)
  app.listen(process.env.PORT || 8080, '0.0.0.0', () => console.log('listening'));
