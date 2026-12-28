'use strict';
/**
 * Attack tests for the pre-deploy audit fixes: fail-closed defaults,
 * TLS/proxy identity, device-bound identity, key rotation + operator
 * audit, retention/IP honesty, idempotency + existence oracle, guard
 * drift, and whole-data-dir encrypted backup/restore.
 */
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const {
  createBackend, generateDeviceKeyPair, generateDeviceSigningKeyPair,
} = require('../src/server');
const {
  ADMIN, start, req, operatorToken, stepUp, createWorkspace,
  addDevice, setupWorkspaceAppDevice, requestToken, registerSigner,
} = require('./helpers');

const execFileAsync = promisify(execFile);
const ROOT = path.join(__dirname, '..');
const sha256hex = (s) => crypto.createHash('sha256').update(s).digest('hex');
const tmpDir = (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'backend-blockers-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
};

test('fail closed: no secrets, known defaults, short signer or reused secrets refuse start; short operator password allowed', async (t) => {
  const dir = tmpDir(t);
  const base = { dbPath: path.join(dir, 'b.db'), dataDir: dir };
  const saved = { ...process.env };
  delete process.env.PANGOLINE_ADMIN_PASSWORD;
  delete process.env.PANGOLINE_SIGNER_PASSPHRASE;
  delete process.env.PANGOLINE_ADMIN_PASSWORD_FILE;
  delete process.env.PANGOLINE_SIGNER_PASSPHRASE_FILE;
  delete process.env.PANGOLINE_DEV_MODE;
  try {
    assert.throws(() => createBackend(base), /refusing to start/);
    assert.throws(() => createBackend({
      ...base, adminPassword: 'change-me-dev', signerPassphrase: 'a-strong-signer-passphrase',
    }), /known default/);
    assert.throws(() => createBackend({
      ...base, adminPassword: 'password', signerPassphrase: 'a-strong-signer-passphrase',
    }), /known default/);
    assert.throws(() => createBackend({
      ...base, adminPassword: 'a-strong-admin-password', signerPassphrase: 'dev-signer-passphrase-change-me',
    }), /known default/);
    // Signer passphrase keeps the 16-character minimum.
    assert.throws(() => createBackend({
      ...base, adminPassword: 'a-strong-admin-password', signerPassphrase: 'short',
    }), /shorter/);
    // Operator password has no length rule: a short unique one starts.
    const shortOp = createBackend({
      dbPath: path.join(dir, 'short-op.db'), dataDir: dir,
      adminPassword: 'short-op-1', signerPassphrase: 'a-strong-signer-passphrase',
    });
    await shortOp.close();
    assert.throws(() => createBackend({
      ...base, adminPassword: 'same-secret-value-123', signerPassphrase: 'same-secret-value-123',
    }), /must be different/);
    assert.throws(() => createBackend({
      ...base, adminPassword: 'a-strong-admin-password',
      signerPassphrase: 'a-strong-signer-passphrase', seedDemo: true,
    }), /SEED_DEMO requires/);
  } finally {
    process.env = saved;
  }
  // Testing-free is opt-in only: default is licence enforcement on.
  const { base: url } = await start(t, { testingFree: undefined });
  const op = await operatorToken(url);
  const { apiKey } = await createWorkspace(url, op);
  const state = await req(url, 'GET', '/api/licence/state', { token: apiKey });
  assert.equal(state.data.testingFree, false);
  assert.equal(state.data.enforcementActive, true);
});

test('dev mode: generated secrets, loopback only, login works', async (t) => {
  const dir = tmpDir(t);
  const backend = createBackend({
    dbPath: path.join(dir, 'b.db'), dataDir: dir, devMode: true, testingFree: true,
  });
  t.after(async () => { await backend.close(); });
  const address = await backend.listen(0, '0.0.0.0');
  assert.equal(address.address, '127.0.0.1', 'dev mode binds loopback only');
  const secretsFile = path.join(dir, 'dev-secrets.json');
  assert.equal(fs.statSync(secretsFile).mode & 0o777, 0o600);
  const secrets = JSON.parse(fs.readFileSync(secretsFile, 'utf8'));
  assert.ok(secrets.adminPassword.length >= 16);
  assert.ok(!['change-me-dev'].includes(secrets.adminPassword));
  const login = await req(`http://127.0.0.1:${address.port}`, 'POST', '/api/admin/login', {
    body: { username: 'operator', password: secrets.adminPassword },
  });
  assert.equal(login.status, 200);
});

test('secrets can come from files (Docker/Kubernetes secret mounts)', async (t) => {
  const dir = tmpDir(t);
  fs.writeFileSync(path.join(dir, 'admin-pw'), 'file-admin-password-123\n', { mode: 0o600 });
  fs.writeFileSync(path.join(dir, 'signer-pw'), 'file-signer-passphrase-123\n', { mode: 0o600 });
  const saved = { ...process.env };
  process.env.PANGOLINE_ADMIN_PASSWORD_FILE = path.join(dir, 'admin-pw');
  process.env.PANGOLINE_SIGNER_PASSPHRASE_FILE = path.join(dir, 'signer-pw');
  delete process.env.PANGOLINE_ADMIN_PASSWORD;
  delete process.env.PANGOLINE_SIGNER_PASSPHRASE;
  try {
    const backend = createBackend({ dbPath: path.join(dir, 'b.db'), dataDir: dir });
    const address = await backend.listen(0);
    t.after(async () => { await backend.close(); });
    const login = await req(`http://127.0.0.1:${address.port}`, 'POST', '/api/admin/login', {
      body: { username: 'operator', password: 'file-admin-password-123' },
    });
    assert.equal(login.status, 200);
  } finally {
    process.env = saved;
  }
});

test('secure headers always; HSTS only via trusted proxy HTTPS; no cookies', async (t) => {
  const proxied = await start(t, { trustProxy: 'loopback' });
  const https = await req(proxied.base, 'GET', '/health', {
    headers: { 'x-forwarded-proto': 'https', 'x-forwarded-for': '203.0.113.9' },
  });
  assert.deepEqual(https.data, { ok: true }, 'health leaks nothing');
  assert.match(https.headers.get('strict-transport-security') || '', /max-age=31536000/);
  assert.equal(https.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(https.headers.get('x-frame-options'), 'DENY');
  assert.equal(https.headers.get('set-cookie'), null, 'bearer auth only, no cookies');

  const direct = await start(t); // no trust proxy configured
  const spoofed = await req(direct.base, 'GET', '/health', {
    headers: { 'x-forwarded-proto': 'https', 'x-forwarded-for': '203.0.113.9' },
  });
  assert.equal(spoofed.headers.get('strict-transport-security'), null,
    'untrusted X-Forwarded-Proto is ignored');
  assert.equal(spoofed.headers.get('x-content-type-options'), 'nosniff');
});

test('canary lock is per real client behind trusted proxy, not shared', async (t) => {
  const { base, backend } = await start(t, { trustProxy: 'loopback' });
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);
  const canary = backend.guard.canary.value;
  const attacker = { 'x-forwarded-for': '203.0.113.66', 'x-forwarded-proto': 'https' };
  const use = await req(base, 'GET', '/api/tokens', { token: canary, headers: attacker });
  assert.equal(use.status, 403);
  assert.equal(use.data.error.code, 'CANARY_TRIGGERED');
  const locked = await req(base, 'GET', '/api/licence/state', { token: apiKey, headers: attacker });
  assert.equal(locked.data.error.code, 'GUARD_LOCKED');
  const otherClient = await req(base, 'GET', '/api/licence/state', {
    token: apiKey, headers: { 'x-forwarded-for': '198.51.100.7', 'x-forwarded-proto': 'https' },
  });
  assert.equal(otherClient.status, 200, 'other clients behind the same proxy are not locked');
  // Spoofed XFF chain: attacker appends a fake first hop; the real
  // client is the first untrusted hop from the right.
  const spoofChain = await req(base, 'GET', '/api/licence/state', {
    token: apiKey,
    headers: { 'x-forwarded-for': '198.51.100.7, 203.0.113.66', 'x-forwarded-proto': 'https' },
  });
  assert.equal(spoofChain.data.error.code, 'GUARD_LOCKED');
  const step = await stepUp(base, op, 'guard.lock.release:ip:203.0.113.66');
  const released = await req(base, 'POST', '/api/guard/locks/release', {
    token: op, stepUp: step, body: { sourceKey: 'ip:203.0.113.66' },
  });
  assert.equal(released.data.released, true);
});

test('device identity: unsigned, forged, replayed, stale, mismatched all refused', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { apiKey, signingKeys } = await setupWorkspaceAppDevice(base, op);
  const submit = { type: 'submit', appId: 'shop', submissionId: 's-id', actorId: 'alice', diffHash: 'd1', baseHash: 'b1' };

  const unsigned = await req(base, 'POST', '/api/signals', { token: apiKey, body: submit, sign: false });
  assert.equal(unsigned.status, 401);
  assert.equal(unsigned.data.error.code, 'DEVICE_SIGNATURE_REQUIRED');

  const stranger = generateDeviceSigningKeyPair();
  const forged = await req(base, 'POST', '/api/signals', {
    token: apiKey, body: submit,
    sign: { deviceId: 'dev-1', signingPrivateKey: stranger.privateKey },
  });
  assert.equal(forged.status, 403);
  assert.equal(forged.data.error.code, 'DEVICE_SIGNATURE_INVALID');

  const nonce = 'fixed-nonce-for-replay-test';
  const first = await req(base, 'POST', '/api/signals', {
    token: apiKey, body: submit,
    sign: { deviceId: 'dev-1', signingPrivateKey: signingKeys.privateKey, nonce },
  });
  assert.equal(first.status, 201, JSON.stringify(first.data));
  assert.equal(first.data.signal.actorId, 'alice');
  assert.equal(first.data.signal.actorDeviceId, 'dev-1');
  const replay = await req(base, 'POST', '/api/signals', {
    token: apiKey, body: { ...submit, submissionId: 's-id-2' },
    sign: { deviceId: 'dev-1', signingPrivateKey: signingKeys.privateKey, nonce },
  });
  assert.equal(replay.status, 403);
  assert.equal(replay.data.error.code, 'DEVICE_NONCE_REPLAY');

  const stale = await req(base, 'POST', '/api/signals', {
    token: apiKey, body: { ...submit, submissionId: 's-id-3' },
    sign: {
      deviceId: 'dev-1', signingPrivateKey: signingKeys.privateKey,
      timestamp: Math.floor(Date.now() / 1000) - 3600,
    },
  });
  assert.equal(stale.data.error.code, 'DEVICE_SIGNATURE_STALE');

  const mismatch = await req(base, 'POST', '/api/signals', {
    token: apiKey, body: { ...submit, submissionId: 's-id-4', actorId: 'mallory' },
  });
  assert.equal(mismatch.status, 403);
  assert.equal(mismatch.data.error.code, 'IDENTITY_MISMATCH');

  // One workspace key can no longer play every role: senior pass signed
  // by the submitter's own device, and by a second device of the same
  // developer, are both self-approval.
  const selfPass = await req(base, 'POST', '/api/signals', {
    token: apiKey,
    body: { type: 'senior_pass', appId: 'shop', submissionId: 's-id', approverId: 'alice', diffHash: 'd1', baseHash: 'b1' },
  });
  assert.equal(selfPass.status, 403);
  assert.equal(selfPass.data.error.code, 'SELF_APPROVAL_FORBIDDEN');
  const alice2 = await addDevice(base, apiKey, 'dev-alice-2', 'alice');
  const sameDevPass = await req(base, 'POST', '/api/signals', {
    token: apiKey,
    body: { type: 'senior_pass', appId: 'shop', submissionId: 's-id', approverId: 'alice', diffHash: 'd1', baseHash: 'b1' },
    sign: { deviceId: 'dev-alice-2', signingPrivateKey: alice2.signingKeys.privateKey },
  });
  assert.equal(sameDevPass.status, 403);
  const realPass = await req(base, 'POST', '/api/signals', {
    token: apiKey,
    body: { type: 'senior_pass', appId: 'shop', submissionId: 's-id', approverId: 'senior-1', diffHash: 'd1', baseHash: 'b1' },
  });
  assert.equal(realPass.status, 201);
  assert.equal(realPass.data.signal.approverId, 'senior-1');
  assert.equal(realPass.data.signal.approverDeviceId, 'dev-senior');
});

test('device upsert cannot replace keys or un-revoke; repair needs operator step-up', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { workspace, apiKey } = await setupWorkspaceAppDevice(base, op);

  const newKeys = generateDeviceKeyPair();
  const newSigning = generateDeviceSigningKeyPair();
  const replace = await req(base, 'POST', '/api/devices/register', {
    token: apiKey,
    body: {
      deviceId: 'dev-1', publicKey: newKeys.publicKey,
      signingPublicKey: newSigning.publicKey, developerId: 'alice',
    },
  });
  assert.equal(replace.status, 409);
  assert.equal(replace.data.error.code, 'DEVICE_REPAIR_REQUIRED');

  await req(base, 'POST', '/api/devices/dev-senior/revoke', { token: apiKey, body: {} });
  const resurrect = await req(base, 'POST', '/api/devices/register', {
    token: apiKey,
    body: {
      deviceId: 'dev-senior', publicKey: newKeys.publicKey,
      signingPublicKey: newSigning.publicKey, developerId: 'senior-1',
    },
  });
  assert.equal(resurrect.status, 409, 'revoked stays revoked via register');

  const repairBody = {
    workspaceId: workspace.id, publicKey: newKeys.publicKey,
    signingPublicKey: newSigning.publicKey, developerId: 'senior-1',
  };
  const noStep = await req(base, 'POST', '/api/devices/dev-senior/repair', {
    token: op, body: repairBody,
  });
  assert.equal(noStep.status, 401);
  const asWorkspace = await req(base, 'POST', '/api/devices/dev-senior/repair', {
    token: apiKey, body: repairBody,
  });
  assert.equal(asWorkspace.status, 401, 'workspace key cannot approve its own re-pair');
  const step = await stepUp(base, op, `device.repair:${workspace.id}:dev-senior`);
  const repaired = await req(base, 'POST', '/api/devices/dev-senior/repair', {
    token: op, stepUp: step, body: repairBody,
  });
  assert.equal(repaired.status, 200, JSON.stringify(repaired.data));
  assert.equal(repaired.data.device.state, 'paired');
  registerSigner(base, apiKey, 'senior-1', {
    deviceId: 'dev-senior', signingPrivateKey: newSigning.privateKey,
  });
  const audit = await req(base, 'GET', '/api/admin/audit', { token: op });
  assert.ok(audit.data.audit.some((a) => a.action === 'device.repair'));
});

test('workspace key rotation (operator and self) and operator audit log', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { workspace, apiKey } = await setupWorkspaceAppDevice(base, op);

  const noStep = await req(base, 'POST', `/api/workspaces/${workspace.id}/rotate-key`, {
    token: op, body: {},
  });
  assert.equal(noStep.status, 401);
  const step = await stepUp(base, op, `workspace.rotate-key:${workspace.id}`);
  const rotated = await req(base, 'POST', `/api/workspaces/${workspace.id}/rotate-key`, {
    token: op, stepUp: step, body: {},
  });
  assert.equal(rotated.status, 200);
  const key2 = rotated.data.apiKey;
  assert.notEqual(key2, apiKey);
  assert.equal((await req(base, 'GET', '/api/licence/state', { token: apiKey })).status, 401,
    'old key revoked immediately');
  assert.equal((await req(base, 'GET', '/api/licence/state', { token: key2 })).status, 200);

  // Self-rotation: current key + device signature. Signers are keyed by
  // apiKey in the helper, so re-register alice under the new key.
  const rotator = await addDevice(base, key2, 'dev-rotator', 'rotator', 'ip_admin');
  const selfRotated = await req(base, 'POST', `/api/workspaces/${workspace.id}/rotate-key`, {
    token: key2, body: {},
    sign: { deviceId: 'dev-rotator', signingPrivateKey: rotator.signingKeys.privateKey },
  });
  assert.equal(selfRotated.status, 200, JSON.stringify(selfRotated.data));
  assert.equal((await req(base, 'GET', '/api/licence/state', { token: key2 })).status, 401);
  assert.equal(
    (await req(base, 'GET', '/api/licence/state', { token: selfRotated.data.apiKey })).status, 200);

  const audit = await req(base, 'GET', '/api/admin/audit', { token: op });
  const actions = audit.data.audit.map((a) => a.action);
  assert.ok(actions.includes('workspace.create'));
  assert.equal(actions.filter((a) => a === 'workspace.rotate_key').length, 2);
  assert.ok(actions.includes('operator.login'));
  const auditAsWorkspace = await req(base, 'GET', '/api/admin/audit', {
    token: selfRotated.data.apiKey,
  });
  assert.equal(auditAsWorkspace.status, 401);


});

test('operator password change revokes existing sessions', async (t) => {
  const dir = tmpDir(t);
  const options = {
    dbPath: path.join(dir, 'b.db'), dataDir: dir,
    adminUser: ADMIN.username, signerPassphrase: 'test-signer-passphrase',
    testingFree: true,
  };
  const first = createBackend({ ...options, adminPassword: ADMIN.password });
  const a1 = await first.listen(0);
  const base1 = `http://127.0.0.1:${a1.port}`;
  const op = await operatorToken(base1);
  assert.equal((await req(base1, 'GET', '/api/workspaces', { token: op })).status, 200);
  await first.close();

  const second = createBackend({ ...options, adminPassword: 'rotated-admin-password-123' });
  const a2 = await second.listen(0);
  t.after(async () => { await second.close(); });
  const base2 = `http://127.0.0.1:${a2.port}`;
  assert.equal((await req(base2, 'GET', '/api/workspaces', { token: op })).status, 401,
    'session from before the password change is revoked');
  const relogin = await req(base2, 'POST', '/api/admin/login', {
    body: { username: ADMIN.username, password: 'rotated-admin-password-123' },
  });
  assert.equal(relogin.status, 200);
});

test('IP honesty: expanded forbidden keys, depth, reason and label limits, hashed area', async (t) => {
  const { base, backend } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);

  for (const key of ['source', 'content', 'payload', 'patch', 'files', 'sourceCode', 'fileContent']) {
    const res = await req(base, 'POST', '/api/signals', {
      token: apiKey,
      body: { type: 'alert', appId: 'shop', actorId: 'alice', nested: { [key]: 'SECRET' } },
    });
    assert.equal(res.status, 400, key);
    assert.equal(res.data.error.code, 'IP_CONTENT_REJECTED', key);
  }
  let deep = { type: 'alert', appId: 'shop', actorId: 'alice' };
  let cursor = deep;
  for (let i = 0; i < 16; i += 1) { cursor.nested = {}; cursor = cursor.nested; }
  const deepRes = await req(base, 'POST', '/api/signals', { token: apiKey, body: deep });
  assert.equal(deepRes.status, 400, 'nesting beyond the limit fails closed');

  for (const reason of ['x'.repeat(141), 'line one\nline two', 'see function() { return 1 }',
    `token ${'A'.repeat(64)}`]) {
    const res = await req(base, 'POST', '/api/emergency-lock', {
      token: apiKey, body: { reason, actorId: 'alice' },
    });
    assert.equal(res.status, 400, JSON.stringify(reason.slice(0, 30)));
  }
  const badLabel = await req(base, 'POST', '/api/apps', {
    token: apiKey, body: { appId: 'evil', label: '<script>alert(1)</script>' },
  });
  assert.equal(badLabel.status, 400);

  const issued = await requestToken(base, apiKey);
  assert.equal(issued.status, 201);
  const tokens = await req(base, 'GET', '/api/tokens', { token: apiKey });
  assert.equal(tokens.data.tokens[0].area, null, 'plain area not stored by default');
  assert.equal(tokens.data.tokens[0].areaHash, sha256hex('checkout'));
  const row = backend.db.prepare('SELECT area, area_hash FROM tokens').get();
  assert.equal(row.area, null);
  assert.equal(row.area_hash, sha256hex('checkout'));
});

test('retention purge deletes old metadata, keeps audit anchors and current emergency', async (t) => {
  const { base, backend } = await start(t, { retentionDays: 30 });
  const op = await operatorToken(base);
  const { workspace, apiKey } = await setupWorkspaceAppDevice(base, op);
  await req(base, 'POST', '/api/signals', {
    token: apiKey,
    body: { type: 'submit', appId: 'shop', submissionId: 'old-1', actorId: 'alice', diffHash: 'd', baseHash: 'b' },
  });
  await requestToken(base, apiKey);
  await req(base, 'POST', '/api/audit/anchor', { token: apiKey, body: { chainHead: 'head-old' } });
  await req(base, 'POST', '/api/emergency-lock', {
    token: apiKey, body: { reason: 'incident', actorId: 'alice', servers: ['srv-1'] },
  });
  const old = new Date(Date.now() - 90 * 86400000).toISOString();
  backend.db.prepare('UPDATE signals SET created_at = ?').run(old);
  backend.db.prepare('UPDATE tokens SET created_at = ?').run(old);
  backend.db.prepare('UPDATE audit_anchors SET created_at = ?').run(old);

  const noStep = await req(base, 'POST', '/api/admin/retention/purge', { token: op, body: {} });
  assert.equal(noStep.status, 401);
  const step = await stepUp(base, op, 'retention.purge');
  const purged = await req(base, 'POST', '/api/admin/retention/purge', {
    token: op, stepUp: step, body: {},
  });
  assert.equal(purged.status, 200, JSON.stringify(purged.data));
  assert.equal(purged.data.retentionDays, 30);
  assert.ok(purged.data.deleted.signals >= 1);
  assert.ok(purged.data.deleted.tokens >= 1);
  const anchors = await req(base, 'GET', '/api/audit/anchors', { token: apiKey });
  assert.equal(anchors.data.anchors.length, 1, 'audit anchors survive purge');
  const emergency = await req(base, 'GET', '/api/emergency-lock', { token: apiKey });
  assert.equal(emergency.data.emergency.locked, true, 'current emergency state survives');
  assert.ok(emergency.data.emergency.signalId, 'its backing signal is kept');
  const audit = await req(base, 'GET', '/api/admin/audit', { token: op });
  assert.ok(audit.data.audit.some((a) => a.action === 'retention.purge'));
  assert.ok(workspace.id);
});

test('idempotency edges: publish key required, conflict 409, emergency retry, concurrent duplicate', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);
  await addDevice(base, apiKey, 'dev-admin', 'ip-admin', 'ip_admin');
  const signal = (body) => req(base, 'POST', '/api/signals', { token: apiKey, body });
  await signal({ type: 'submit', appId: 'shop', submissionId: 'sub-i', actorId: 'alice', diffHash: 'd1', baseHash: 'b1' });
  await signal({ type: 'senior_pass', appId: 'shop', submissionId: 'sub-i', approverId: 'senior-1', diffHash: 'd1', baseHash: 'b1' });

  const noKey = await signal({ type: 'publish', appId: 'shop', submissionId: 'sub-i', actorId: 'ip-admin', diffHash: 'd1', baseHash: 'b1' });
  assert.equal(noKey.status, 400);
  assert.match(noKey.data.error.message, /idempotencyKey is required/);

  const publishBody = {
    type: 'publish', appId: 'shop', submissionId: 'sub-i', actorId: 'ip-admin',
    diffHash: 'd1', baseHash: 'b1', idempotencyKey: 'pub-i',
  };
  const [one, two] = await Promise.all([signal(publishBody), signal(publishBody)]);
  assert.deepEqual([one.status, two.status].sort(), [200, 201],
    'concurrent duplicate returns existing, never 500');
  assert.equal(one.data.signal.id, two.data.signal.id);

  const conflict = await signal({ ...publishBody, diffHash: 'd2' });
  assert.equal(conflict.status, 409);
  assert.equal(conflict.data.error.code, 'IDEMPOTENCY_CONFLICT');

  const lockBody = { reason: 'incident', actorId: 'alice', servers: ['srv-1'], idempotencyKey: 'lock-i' };
  const lock1 = await req(base, 'POST', '/api/emergency-lock', { token: apiKey, body: lockBody });
  const lock2 = await req(base, 'POST', '/api/emergency-lock', { token: apiKey, body: lockBody });
  assert.equal(lock1.status, 201);
  assert.equal(lock2.status, 200);
  assert.equal(lock2.data.idempotent, true);
  const releaseBody = { reason: 'over', actorId: 'alice', idempotencyKey: 'rel-i' };
  const rel1 = await req(base, 'POST', '/api/emergency-lock/release', { token: apiKey, body: releaseBody });
  const rel2 = await req(base, 'POST', '/api/emergency-lock/release', { token: apiKey, body: releaseBody });
  assert.equal(rel1.status, 201);
  assert.equal(rel2.status, 200, 'emergency release retry is idempotent, not 500');
  assert.equal(rel2.data.signal.id, rel1.data.signal.id);
});

test('existence oracle: probes alert once (persisted dedupe), guard alerts not orphaned', async (t) => {
  const { base, backend } = await start(t);
  const op = await operatorToken(base);
  const a = await setupWorkspaceAppDevice(base, op, { name: 'A' });
  const b = await setupWorkspaceAppDevice(base, op, { name: 'B' }, 'dev-b-only');
  for (let i = 0; i < 3; i += 1) {
    const probe = await req(base, 'GET', `/api/licence/state?workspaceId=${b.workspace.id}`,
      { token: a.apiKey });
    assert.equal(probe.status, 404);
  }
  const alerts = await req(base, 'GET', '/api/signals?type=alert', { token: op });
  const idor = alerts.data.signals.filter(
    (s) => s.workspaceId === a.workspace.id && s.reason.includes('guard:scope.idor'));
  assert.equal(idor.length, 1, 'repeated probes dedupe to one alert');
  const dedupeRows = backend.db.prepare('SELECT COUNT(*) AS c FROM guard_alert_dedupe').get();
  assert.ok(Number(dedupeRows.c) >= 1, 'dedupe is persisted, not in-memory only');
  // Guard system alerts belong to a real workspace row, hidden from lists.
  const system = backend.db.prepare(
    "SELECT id FROM workspaces WHERE id = 'pangoline-guard'").get();
  assert.ok(system, 'system workspace row exists');
  const list = await req(base, 'GET', '/api/workspaces', { token: op });
  assert.equal(list.data.workspaces.length, 2, 'system workspace hidden from operator list');
  const status = await req(base, 'GET', '/api/status', { token: op });
  assert.equal(status.data.workspaces, 2);
});

test('guard drift check passes against the Python library', async (t) => {
  try {
    const { stdout } = await execFileAsync('python3',
      [path.join(ROOT, 'scripts', 'check-guard-drift.py')]);
    assert.match(stdout, /no drift/);
  } catch (e) {
    if (e.code === 2) { t.skip('Pangoline library not present next to backend'); return; }
    throw e;
  }
});

test('whole data-dir encrypted backup, restore drill, wrong passphrase refused', async (t) => {
  const { base, backend, dir } = await start(t);
  const op = await operatorToken(base);
  await createWorkspace(base, op, { name: 'Backup workspace' });
  const signerBefore = await req(base, 'GET', '/api/signer/public-key');
  const canaryValue = backend.guard.canary.value;
  const archive = path.join(dir, 'backups', 'whole.tar.gz.enc');
  const env = { ...process.env, PANGOLINE_BACKUP_PASSPHRASE: 'backup-passphrase-123' };
  await execFileAsync(process.execPath,
    ['--experimental-sqlite', path.join(ROOT, 'scripts', 'backup.js'),
      '--data-dir', dir, '--out', archive],
    { env });
  const archiveBytes = fs.readFileSync(archive).toString('latin1');
  assert.ok(!archiveBytes.includes(canaryValue), 'canary value not readable in encrypted archive');
  assert.ok(!archiveBytes.includes('signer-key.json'), 'member names not readable either');

  const restoredDir = path.join(dir, 'restored');
  await assert.rejects(
    execFileAsync(process.execPath,
      ['--experimental-sqlite', path.join(ROOT, 'scripts', 'restore.js'),
        '--archive', archive, '--data-dir', restoredDir],
      { env: { ...process.env, PANGOLINE_BACKUP_PASSPHRASE: 'wrong-passphrase' } }),
    /cannot decrypt/);
  await execFileAsync(process.execPath,
    ['--experimental-sqlite', path.join(ROOT, 'scripts', 'restore.js'),
      '--archive', archive, '--data-dir', restoredDir],
    { env });
  for (const name of ['backend.db', 'signer-key.json', 'guard-config.json', 'canary-key.txt']) {
    assert.ok(fs.existsSync(path.join(restoredDir, name)), `${name} restored`);
    assert.equal(fs.statSync(path.join(restoredDir, name)).mode & 0o777, 0o600);
  }
  await assert.rejects(
    execFileAsync(process.execPath,
      ['--experimental-sqlite', path.join(ROOT, 'scripts', 'restore.js'),
        '--archive', archive, '--data-dir', restoredDir],
      { env }),
    /refusing to overwrite/);

  const restored = createBackend({
    dbPath: path.join(restoredDir, 'backend.db'), dataDir: restoredDir,
    adminUser: ADMIN.username, adminPassword: ADMIN.password,
    signerPassphrase: 'test-signer-passphrase', testingFree: true,
  });
  const address = await restored.listen(0);
  t.after(async () => { await restored.close(); });
  const restoredBase = `http://127.0.0.1:${address.port}`;
  const restoredOp = await operatorToken(restoredBase);
  const list = await req(restoredBase, 'GET', '/api/workspaces', { token: restoredOp });
  assert.equal(list.data.workspaces.length, 1);
  assert.equal(list.data.workspaces[0].name, 'Backup workspace');
  const signerAfter = await req(restoredBase, 'GET', '/api/signer/public-key');
  assert.equal(signerAfter.data.publicKey, signerBefore.data.publicKey,
    'signer key survives backup/restore (pinned keys keep working)');
  assert.equal(restored.guard.canary.value, canaryValue, 'planted canary survives restore');
});

test('deploy artifacts carry no known defaults and bind loopback', async () => {
  const compose = fs.readFileSync(path.join(ROOT, 'docker-compose.yml'), 'utf8');
  assert.match(compose, /127\.0\.0\.1:8787:8787/);
  assert.match(compose, /env_file/);
  assert.ok(!compose.includes('change-me'));
  assert.match(compose, /PANGOLINE_TESTING_FREE: "\$\{PANGOLINE_TESTING_FREE:-0\}"/);
  const nginx = fs.readFileSync(path.join(ROOT, 'deploy', 'nginx.conf.example'), 'utf8');
  assert.match(nginx, /listen 443 ssl/);
  assert.match(nginx, /X-Forwarded-For/);
  assert.match(nginx, /client_max_body_size 64k/);
  assert.match(nginx, /limit_req/);
  const serverSrc = fs.readFileSync(path.join(ROOT, 'src', 'server.js'), 'utf8');
  // The denylist names them to refuse them; they must not be defaults.
  assert.ok(!serverSrc.includes("|| 'change-me-dev'"));
  assert.ok(!serverSrc.includes("|| 'dev-signer-passphrase-change-me'"));
});

test('dev mode restart: same data folder reuses persisted dev secrets', async (t) => {
  const dir = tmpDir(t);
  const opts = { dbPath: path.join(dir, 'b.db'), dataDir: dir, devMode: true, testingFree: true };
  const first = createBackend(opts);
  const a1 = await first.listen(0);
  const secrets1 = JSON.parse(fs.readFileSync(path.join(dir, 'dev-secrets.json'), 'utf8'));
  assert.match(secrets1.note, /DEV ONLY/);
  assert.ok(secrets1.signerPassphrase.length >= 16);
  await first.close();
  // Restart exactly like the user: same folder, no env secrets.
  const second = createBackend(opts);
  t.after(async () => { await second.close(); });
  const a2 = await second.listen(0);
  const secrets2 = JSON.parse(fs.readFileSync(path.join(dir, 'dev-secrets.json'), 'utf8'));
  assert.equal(secrets2.adminPassword, secrets1.adminPassword);
  assert.equal(secrets2.signerPassphrase, secrets1.signerPassphrase);
  assert.equal(second.signer.publicKeyBase64url(), first.signer.publicKeyBase64url());
  const login = await req(`http://127.0.0.1:${a2.port}`, 'POST', '/api/admin/login', {
    body: { username: 'operator', password: secrets1.adminPassword },
  });
  assert.equal(login.status, 200);
  assert.ok(a1.port > 0);
});

test('dev mode legacy data: signer key without saved dev secrets gives plain recovery', async (t) => {
  const dir = tmpDir(t);
  // Simulate an older build: signer key exists, dev-secrets.json does not.
  const legacy = createBackend({
    dbPath: path.join(dir, 'b.db'), dataDir: dir, devMode: true, testingFree: true,
  });
  await legacy.close();
  fs.rmSync(path.join(dir, 'dev-secrets.json'));
  assert.throws(
    () => createBackend({
      dbPath: path.join(dir, 'b.db'), dataDir: dir, devMode: true, testingFree: true,
    }),
    /rename or delete the data folder.*PANGOLINE_SIGNER_PASSPHRASE/s);
  // Recovery path works: fresh folder starts clean.
  const fresh = tmpDir(t);
  const backend = createBackend({
    dbPath: path.join(fresh, 'b.db'), dataDir: fresh, devMode: true, testingFree: true,
  });
  t.after(async () => { await backend.close(); });
  const address = await backend.listen(0);
  assert.equal(address.address, '127.0.0.1');
});

test('production wrong signer passphrase still refused (fail closed)', async (t) => {
  const dir = tmpDir(t);
  const base = {
    dbPath: path.join(dir, 'b.db'), dataDir: dir,
    adminPassword: 'a-strong-admin-password-123',
    signerPassphrase: 'a-strong-signer-passphrase-123',
  };
  const first = createBackend(base);
  await first.close();
  assert.throws(
    () => createBackend({ ...base, signerPassphrase: 'a-different-signer-passphrase-456' }),
    /cannot decrypt signer key/);
});
