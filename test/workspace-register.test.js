'use strict';
/* Desktop self-registration: the IP admin only names a workspace.
 * Desktop generates the credential locally, sends only its sha256
 * hash, and signs the request with its device key. No operator
 * password is involved on the customer side. */
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { start, req } = require('./helpers');
const {
  generateDeviceKeyPair, generateDeviceSigningKeyPair,
} = require('../src/server');

function registration(overrides = {}) {
  const credential = overrides.credential
    || 'ws_' + crypto.randomBytes(32).toString('base64url');
  const deviceKeys = generateDeviceKeyPair();
  const signingKeys = generateDeviceSigningKeyPair();
  const body = {
    workspaceId: overrides.workspaceId || crypto.randomUUID(),
    name: overrides.name || 'Self Registered Co',
    apiKeyHash: crypto.createHash('sha256').update(credential).digest('hex'),
    device: {
      deviceId: 'dev-desktop-1',
      publicKey: deviceKeys.publicKey,
      signingPublicKey: signingKeys.publicKey,
      developerId: 'senior-1',
    },
  };
  return { credential, deviceKeys, signingKeys, body };
}

test('self-registration creates workspace + ip_admin desktop, hash only', async (t) => {
  const { base, backend } = await start(t, { devMode: true });
  const r = registration();
  const res = await req(base, 'POST', '/api/workspaces/register', {
    body: r.body,
    sign: { deviceId: 'dev-desktop-1', signingPrivateKey: r.signingKeys.privateKey },
  });
  assert.equal(res.status, 201, JSON.stringify(res.data));
  assert.equal(res.data.existing, false);
  assert.equal(res.data.workspace.name, 'Self Registered Co');
  assert.equal(res.data.workspace.demo, false);
  assert.ok(!JSON.stringify(res.data).includes(r.credential),
    'credential is never returned');
  const row = backend.db.prepare(
    'SELECT api_key_hash FROM workspaces WHERE id = ?')
    .get(r.body.workspaceId);
  assert.equal(row.api_key_hash, r.body.apiKeyHash, 'only the hash is stored');
  const device = backend.db.prepare(
    'SELECT role, kind, state FROM devices WHERE workspace_id = ?')
    .get(r.body.workspaceId);
  assert.deepEqual({ ...device },
    { role: 'ip_admin', kind: 'desktop', state: 'paired' });
  /* The Desktop-held credential authenticates workspace calls. */
  const lic = await req(base, 'GET', '/api/licence/state', {
    headers: {
      'x-workspace-id': r.body.workspaceId,
      'x-workspace-key': r.credential,
    },
  });
  assert.equal(lic.status, 200, JSON.stringify(lic.data));
});

test('self-registration is idempotent; different credentials refused', async (t) => {
  const { base } = await start(t, { devMode: true });
  const r = registration();
  const sign = { deviceId: 'dev-desktop-1',
    signingPrivateKey: r.signingKeys.privateKey };
  let res = await req(base, 'POST', '/api/workspaces/register',
    { body: r.body, sign });
  assert.equal(res.status, 201);
  res = await req(base, 'POST', '/api/workspaces/register',
    { body: r.body, sign });
  assert.equal(res.status, 200);
  assert.equal(res.data.existing, true);
  const other = registration({ workspaceId: r.body.workspaceId });
  res = await req(base, 'POST', '/api/workspaces/register', {
    body: other.body,
    sign: { deviceId: 'dev-desktop-1',
      signingPrivateKey: other.signingKeys.privateKey },
  });
  assert.equal(res.status, 409);
});

test('unsigned or wrongly signed registration is refused', async (t) => {
  const { base } = await start(t, { devMode: true });
  const r = registration();
  let res = await req(base, 'POST', '/api/workspaces/register',
    { body: r.body, sign: false });
  assert.ok([401, 403].includes(res.status), 'unsigned refused: ' + res.status);
  const wrong = generateDeviceSigningKeyPair();
  res = await req(base, 'POST', '/api/workspaces/register', {
    body: r.body,
    sign: { deviceId: 'dev-desktop-1', signingPrivateKey: wrong.privateKey },
  });
  assert.equal(res.status, 403);
});
