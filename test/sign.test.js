const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
process.env.VALID_LICENSES = 'GOOD-1, GOOD-2';
const { app, KEY_ID } = require('../server');

let server, base;
test.before(async () => {
  await new Promise((r) => { server = app.listen(0, r); });
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(() => server.close());

const post = (path, body) => fetch(base + path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }).then(async (r) => ({ status: r.status, body: await r.json() }));
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');

const p5 = Buffer.from([1, 2, 3, 255]);
const p7 = Buffer.from([9, 8, 7, 0, 200]);
const req = { p0: 'a', p1: 'b', p2: 42, p3: 'c', p4: 'd', p5: p5.toString('hex'), p5Encoding: 'hex', p6: 'héllo', p7: p7.toString('base64url'), p7Encoding: 'base64url', keyId: KEY_ID };
const expectedHead = ['NextScript-License-Response-v1', 'a', 'b', '42', 'c', 'd', sha(p5), sha(Buffer.from('héllo', 'utf8')), KEY_ID].join('\n') + '\n';
const check = (pubB64, sig, head, tail) => {
  const pub = crypto.createPublicKey({ key: Buffer.from(pubB64, 'base64url'), format: 'der', type: 'spki' });
  const v = crypto.createVerify('SHA256'); v.update(head); v.update(tail);
  return v.verify(pub, Buffer.from(sig, 'base64url'));
};

test('health exposes key info; point is 0x04||X||Y', async () => {
  const h = await (await fetch(base + '/health')).json();
  assert.equal(h.keyId, KEY_ID);
  const pt = Buffer.from(h.publicPointB64Url, 'base64url');
  assert.equal(pt.length, 65); assert.equal(pt[0], 4);
  assert.ok(!/[=+/]/.test(h.publicKey + h.publicPointB64Url));
});

test('signature verifies true on the exact message, false when altered', async () => {
  const r = await post('/license/sign', req);
  assert.equal(r.status, 200);
  assert.ok(!/[=+/]/.test(r.body.signature));
  assert.equal(check(r.body.publicKey, r.body.signature, Buffer.from(expectedHead), p7), true);
  assert.equal(check(r.body.publicKey, r.body.signature, Buffer.from(expectedHead.replace('a\n', 'x\n')), p7), false);
  assert.equal(check(r.body.publicKey, r.body.signature, Buffer.from(expectedHead), Buffer.from([9])), false);
});

test('verify: valid true/false per VALID_LICENSES, both signed', async () => {
  const ok = await post('/license/verify', { ...req, licenseKey: 'GOOD-2' });
  const bad = await post('/license/verify', { ...req, licenseKey: 'NOPE' });
  assert.equal(ok.body.valid, true); assert.equal(bad.body.valid, false);
  for (const r of [ok, bad]) assert.equal(check(r.body.publicKey, r.body.signature, Buffer.from(expectedHead), p7), true);
});

test('rejects wrong keyId, bad p2, newline injection', async () => {
  assert.equal((await post('/license/sign', { ...req, keyId: 'other' })).status, 400);
  assert.equal((await post('/license/sign', { ...req, p2: 1.5 })).status, 400);
  assert.equal((await post('/license/sign', { ...req, p0: 'a\nb' })).status, 400);
  assert.equal((await post('/license/sign', { ...req, p5Encoding: 'hex', p5: 'zz' })).status, 400);
});
