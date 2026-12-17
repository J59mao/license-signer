const express = require('express');
const crypto = require('crypto');

const FORMAT = 'NextScript-License-Response-v1';
const b64u = (buf) => Buffer.from(buf).toString('base64url');

function loadKey() {
  const pem = process.env.PRIVATE_KEY_PEM;
  if (pem && pem.trim()) {
    const key = crypto.createPrivateKey(pem.replace(/\\n/g, '\n'));
    if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails.namedCurve !== 'prime256v1')
      throw new Error('PRIVATE_KEY_PEM must be an EC prime256v1 (P-256) key');
    return key;
  }
  console.warn('PRIVATE_KEY_PEM absent: generating an ephemeral key (lost on restart). Set PRIVATE_KEY_PEM for a stable key.');
  const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return privateKey;
}

const privateKey = loadKey();
const publicKey = crypto.createPublicKey(privateKey);
const publicKeyB64u = b64u(publicKey.export({ type: 'spki', format: 'der' }));

const app = express();
app.use(express.json({ limit: '64kb' }));

app.get('/health', (_req, res) => res.json({ status: 'ok' }));

app.post('/license/sign', (req, res) => {
  const body = req.body;
  if (!body || typeof body !== 'object' || Array.isArray(body))
    return res.status(400).json({ error: 'JSON object body required' });
  const { licenseId, deviceId, nonce } = body;
  for (const [k, v] of Object.entries({ licenseId, deviceId, nonce }))
    if (typeof v !== 'string' || !v) return res.status(400).json({ error: `${k} (string) required` });

  const issuedAt = Math.floor(Date.now() / 1000);
  // Signed message: deterministic, newline-separated
  const message = [FORMAT, licenseId, deviceId, nonce, issuedAt].join('\n');
  const signature = crypto.sign('sha256', Buffer.from(message, 'utf8'), privateKey); // DER, SHA256withECDSA
  res.json({
    format: FORMAT,
    licenseId, deviceId, nonce, issuedAt,
    signedMessage: message,
    signature: b64u(signature),
    algorithm: 'SHA256withECDSA',
    publicKey: publicKeyB64u,
  });
});

app.listen(process.env.PORT || 8080, '0.0.0.0', () => console.log('listening'));
