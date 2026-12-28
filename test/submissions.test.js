'use strict';
/** Submission relay: encrypted packet upload -> Desktop queue. */
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const {
  start, req, operatorToken, setupWorkspaceAppDevice, addDevice,
  createWorkspace,
} = require('./helpers');

// The contract the CLI encrypts to and Desktop decrypts from:
// key = HKDF-SHA256(ikm = workspace key, salt = workspaceId,
// info = "pangoline-submission-packet-v1", 32 bytes);
// ChaCha20-Poly1305, 12-byte nonce, AAD = submissionId;
// ciphertext field is ciphertext || 16-byte tag, standard base64.
function encryptPacket(workspaceKey, workspaceId, submissionId, plaintext) {
  const key = Buffer.from(crypto.hkdfSync(
    'sha256', Buffer.from(workspaceKey, 'utf8'),
    Buffer.from(workspaceId, 'utf8'),
    Buffer.from('pangoline-submission-packet-v1', 'utf8'), 32));
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('chacha20-poly1305', key, nonce,
    { authTagLength: 16 });
  cipher.setAAD(Buffer.from(submissionId, 'utf8'));
  const ciphertext = Buffer.concat([
    cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  return {
    alg: 'chacha20-poly1305',
    nonce: nonce.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
  };
}
function decryptPacket(workspaceKey, workspaceId, submissionId, packet) {
  const key = Buffer.from(crypto.hkdfSync(
    'sha256', Buffer.from(workspaceKey, 'utf8'),
    Buffer.from(workspaceId, 'utf8'),
    Buffer.from('pangoline-submission-packet-v1', 'utf8'), 32));
  const raw = Buffer.from(packet.ciphertext, 'base64');
  const decipher = crypto.createDecipheriv('chacha20-poly1305', key,
    Buffer.from(packet.nonce, 'base64'), { authTagLength: 16 });
  decipher.setAAD(Buffer.from(submissionId, 'utf8'));
  decipher.setAuthTag(raw.subarray(raw.length - 16));
  return Buffer.concat([
    decipher.update(raw.subarray(0, raw.length - 16)), decipher.final()]);
}

const PLAINTEXT = Buffer.from(
  'PK fake zip: submission.json + SECRET_CODE_MARKER route.ts contents');

async function setup(t) {
  const { backend, base } = await start(t);
  const op = await operatorToken(base);
  const ctx = await setupWorkspaceAppDevice(base, op);
  return { backend, base, op, ...ctx };
}
function uploadBody(ctx, overrides = {}) {
  const submissionId = overrides.submissionId || 'sub-1';
  return {
    submissionId,
    appId: 'shop',
    message: 'edit route',
    areas: ['apps/backend/src/api'],
    diffHash: 'diffhash-1',
    baseHash: 'basehash-1',
    packet: encryptPacket(ctx.apiKey, ctx.workspace.id, submissionId, PLAINTEXT),
    ...overrides,
  };
}
function aliceSign(ctx) {
  return { deviceId: 'dev-1', signingPrivateKey: ctx.signingKeys.privateKey };
}
async function upload(base, ctx, overrides = {}, sign) {
  return req(base, 'POST', '/api/submissions', {
    token: ctx.apiKey, body: uploadBody(ctx, overrides),
    sign: sign === undefined ? aliceSign(ctx) : sign,
  });
}

test('upload stores ciphertext only; Desktop downloads and decrypts', async (t) => {
  const ctx = await setup(t);
  const { base, backend } = ctx;
  const res = await upload(base, ctx);
  assert.equal(res.status, 201, JSON.stringify(res.data));
  assert.equal(res.data.submission.state, 'in_review');
  assert.equal(res.data.submission.submitterDeviceId, 'dev-1');
  assert.equal(res.data.submission.developerId, 'alice');
  assert.deepEqual(res.data.submission.areas, ['apps/backend/src/api']);
  assert.equal(res.data.submission.hasPacket, true);
  assert.equal(res.data.submission.ciphertext, undefined);

  // Database holds ciphertext only: no plaintext, no code marker.
  const row = backend.db.prepare(
    'SELECT * FROM submission_packets WHERE submission_id = ?').get('sub-1');
  assert.ok(row.ciphertext);
  assert.ok(!row.ciphertext.includes('SECRET_CODE_MARKER'));
  assert.ok(!Buffer.from(row.ciphertext, 'base64').includes(PLAINTEXT));
  assert.equal(Buffer.from(row.nonce, 'base64').length, 12);

  // A submit signal was ensured for the senior-pass flow.
  const sig = backend.db.prepare(
    "SELECT * FROM signals WHERE submission_id = ? AND type = 'submit'").get('sub-1');
  assert.equal(sig.state, 'in_review');
  assert.equal(sig.actor_device_id, 'dev-1');

  // List is metadata only, no ciphertext/nonce.
  const list = await req(base, 'GET', '/api/submissions', { token: ctx.apiKey });
  assert.equal(list.status, 200);
  assert.equal(list.data.submissions.length, 1);
  assert.equal(list.data.submissions[0].ciphertext, undefined);
  assert.equal(list.data.submissions[0].nonce, undefined);

  // Desktop (workspace key) downloads the packet and decrypts it
  // with the contract key derivation.
  const dl = await req(base, 'GET', '/api/submissions/sub-1/packet',
    { token: ctx.apiKey });
  assert.equal(dl.status, 200, JSON.stringify(dl.data));
  assert.equal(dl.data.packet.alg, 'chacha20-poly1305');
  const plain = decryptPacket(ctx.apiKey, ctx.workspace.id, 'sub-1', dl.data.packet);
  assert.deepEqual(plain, PLAINTEXT);
});

test('ack deletes ciphertext, state unchanged, second ack is a no-op', async (t) => {
  const ctx = await setup(t);
  const { base, backend } = ctx;
  await upload(base, ctx);
  const ack = await req(base, 'POST', '/api/submissions/sub-1/ack',
    { token: ctx.apiKey, body: {} });
  assert.equal(ack.status, 200, JSON.stringify(ack.data));
  assert.equal(ack.data.submission.hasPacket, false);
  assert.equal(ack.data.submission.state, 'in_review');
  const row = backend.db.prepare(
    'SELECT ciphertext FROM submission_packets WHERE submission_id = ?').get('sub-1');
  assert.equal(row.ciphertext, null);
  const dl = await req(base, 'GET', '/api/submissions/sub-1/packet',
    { token: ctx.apiKey });
  assert.equal(dl.status, 410);
  const ack2 = await req(base, 'POST', '/api/submissions/sub-1/ack',
    { token: ctx.apiKey, body: {} });
  assert.equal(ack2.status, 200);
});

test('idempotent re-upload returns existing; different diffHash is 409', async (t) => {
  const ctx = await setup(t);
  const first = await upload(ctx.base, ctx);
  assert.equal(first.status, 201);
  const again = await upload(ctx.base, ctx);
  assert.equal(again.status, 200);
  assert.equal(again.data.idempotent, true);
  assert.equal(again.data.submission.submissionId, 'sub-1');
  const conflict = await upload(ctx.base, ctx, { diffHash: 'diffhash-2' });
  assert.equal(conflict.status, 409);
  const list = await req(ctx.base, 'GET', '/api/submissions', { token: ctx.apiKey });
  assert.equal(list.data.submissions.length, 1);
});

test('status is own-device only; workspace key reads any', async (t) => {
  const ctx = await setup(t);
  const { base } = ctx;
  await upload(base, ctx);
  const bob = await addDevice(base, ctx.apiKey, 'dev-2', 'bob');

  const own = await req(base, 'GET', '/api/submissions/sub-1/status',
    { token: ctx.apiKey, sign: aliceSign(ctx) });
  assert.equal(own.status, 200, JSON.stringify(own.data));
  assert.deepEqual(Object.keys(own.data).sort(),
    ['publishCommit', 'state', 'submissionId', 'updatedAt']);
  assert.equal(own.data.state, 'in_review');

  // Another developer device, even presenting the workspace key: 404.
  const other = await req(base, 'GET', '/api/submissions/sub-1/status', {
    token: ctx.apiKey,
    sign: { deviceId: 'dev-2', signingPrivateKey: bob.signingKeys.privateKey },
  });
  assert.equal(other.status, 404);
  // Device-signed with no workspace key: own only too.
  const ownNoKey = await req(base, 'GET', '/api/submissions/sub-1/status',
    { sign: aliceSign(ctx) });
  assert.equal(ownNoKey.status, 200);
  const otherNoKey = await req(base, 'GET', '/api/submissions/sub-1/status', {
    sign: { deviceId: 'dev-2', signingPrivateKey: bob.signingKeys.privateKey },
  });
  assert.equal(otherNoKey.status, 404);
  // Workspace key alone (Desktop): allowed.
  const desktop = await req(base, 'GET', '/api/submissions/sub-1/status',
    { token: ctx.apiKey });
  assert.equal(desktop.status, 200);
  // Device-only list shows own submissions only.
  const bobList = await req(base, 'GET', '/api/submissions', {
    sign: { deviceId: 'dev-2', signingPrivateKey: bob.signingKeys.privateKey },
  });
  assert.equal(bobList.status, 200);
  assert.equal(bobList.data.submissions.length, 0);
});

test('senior_pass approves, publish publishes with commit, reject rejects', async (t) => {
  const ctx = await setup(t);
  const { base } = ctx;
  await upload(base, ctx);
  const pass = await req(base, 'POST', '/api/signals', {
    token: ctx.apiKey,
    body: {
      type: 'senior_pass', appId: 'shop', submissionId: 'sub-1',
      diffHash: 'diffhash-1', baseHash: 'basehash-1',
    },
  });
  assert.equal(pass.status, 201, JSON.stringify(pass.data));
  let status = await req(base, 'GET', '/api/submissions/sub-1/status',
    { token: ctx.apiKey, sign: aliceSign(ctx) });
  assert.equal(status.data.state, 'approved');

  // Publish is ip_admin-only; register the Desktop admin device.
  const admin = await addDevice(base, ctx.apiKey, 'dev-admin', 'ip-admin', 'ip_admin');
  const publish = await req(base, 'POST', '/api/signals', {
    sign: { deviceId: 'dev-admin', signingPrivateKey: admin.signingKeys.privateKey },
    token: ctx.apiKey,
    body: {
      type: 'publish', appId: 'shop', submissionId: 'sub-1',
      diffHash: 'diffhash-1', baseHash: 'basehash-1',
      idempotencyKey: 'publish-sub-1', publishCommit: 'abc123def456',
    },
  });
  assert.equal(publish.status, 201, JSON.stringify(publish.data));
  status = await req(base, 'GET', '/api/submissions/sub-1/status',
    { token: ctx.apiKey, sign: aliceSign(ctx) });
  assert.equal(status.data.state, 'published');
  assert.equal(status.data.publishCommit, 'abc123def456');

  await upload(base, ctx, { submissionId: 'sub-2', diffHash: 'diffhash-2' });
  const reject = await req(base, 'POST', '/api/signals', {
    token: ctx.apiKey,
    body: {
      type: 'senior_reject', appId: 'shop', submissionId: 'sub-2',
      diffHash: 'diffhash-2', baseHash: 'basehash-1',
    },
  });
  assert.equal(reject.status, 201, JSON.stringify(reject.data));
  status = await req(base, 'GET', '/api/submissions/sub-2/status',
    { token: ctx.apiKey, sign: aliceSign(ctx) });
  assert.equal(status.data.state, 'rejected');

  // Newest first in the queue list.
  const list = await req(base, 'GET', '/api/submissions', { token: ctx.apiKey });
  assert.deepEqual(list.data.submissions.map((s) => s.submissionId),
    ['sub-2', 'sub-1']);
});

test('ungranted and read-only areas are refused once grants exist', async (t) => {
  const ctx = await setup(t);
  const { base } = ctx;
  for (const [area, access] of [
    ['apps/backend/src/api', 'edit'],
    ['apps/backend/src/lib', 'read-only'],
  ]) {
    const grant = await req(base, 'POST', '/api/grants', {
      token: ctx.apiKey, body: { deviceId: 'dev-1', area, access },
    });
    assert.equal(grant.status, 201, JSON.stringify(grant.data));
  }
  const ungranted = await upload(base, ctx,
    { submissionId: 'sub-x', areas: ['apps/backend/src/admin'] });
  assert.equal(ungranted.status, 403, JSON.stringify(ungranted.data));
  assert.equal(ungranted.data.error.code, 'GRANT_DENIED');
  const readOnly = await upload(base, ctx,
    { submissionId: 'sub-y', areas: ['apps/backend/src/lib'] });
  assert.equal(readOnly.status, 403);
  assert.equal(readOnly.data.error.code, 'GRANT_DENIED');
  const granted = await upload(base, ctx, { submissionId: 'sub-ok' });
  assert.equal(granted.status, 201, JSON.stringify(granted.data));
});

test('unsigned and authenticator uploads are refused', async (t) => {
  const ctx = await setup(t);
  const { base, backend } = ctx;
  const unsigned = await req(base, 'POST', '/api/submissions', {
    token: ctx.apiKey, body: uploadBody(ctx), sign: false,
  });
  assert.equal(unsigned.status, 401);
  backend.db.prepare(
    "UPDATE devices SET kind = 'authenticator' WHERE device_id = 'dev-1'").run();
  const phone = await upload(base, ctx);
  assert.equal(phone.status, 403);
  assert.equal(phone.data.error.code, 'ROLE_DENIED');
  // Authenticator cannot download packets either.
  backend.db.prepare(
    "UPDATE devices SET kind = 'ide' WHERE device_id = 'dev-1'").run();
  await upload(base, ctx);
  backend.db.prepare(
    "UPDATE devices SET kind = 'authenticator' WHERE device_id = 'dev-1'").run();
  const dl = await req(base, 'GET', '/api/submissions/sub-1/packet',
    { token: ctx.apiKey, sign: aliceSign(ctx) });
  assert.equal(dl.status, 403);
});

test('packet shape, size cap, and cross-workspace isolation', async (t) => {
  const ctx = await setup(t);
  const { base } = ctx;
  const badAlg = uploadBody(ctx);
  badAlg.packet = { ...badAlg.packet, alg: 'aes-256-gcm' };
  const r1 = await req(base, 'POST', '/api/submissions',
    { token: ctx.apiKey, body: badAlg, sign: aliceSign(ctx) });
  assert.equal(r1.status, 400);
  const badNonce = uploadBody(ctx);
  badNonce.packet = { ...badNonce.packet, nonce: Buffer.alloc(8).toString('base64') };
  const r2 = await req(base, 'POST', '/api/submissions',
    { token: ctx.apiKey, body: badNonce, sign: aliceSign(ctx) });
  assert.equal(r2.status, 400);
  const tooBig = uploadBody(ctx, { submissionId: 'sub-big' });
  tooBig.packet = {
    alg: 'chacha20-poly1305',
    nonce: crypto.randomBytes(12).toString('base64'),
    ciphertext: Buffer.alloc(10 * 1024 * 1024 + 1, 7).toString('base64'),
  };
  const r3 = await req(base, 'POST', '/api/submissions',
    { token: ctx.apiKey, body: tooBig, sign: aliceSign(ctx) });
  assert.equal(r3.status, 413, JSON.stringify(r3.data).slice(0, 200));

  await upload(base, ctx);
  const other = await createWorkspace(base, ctx.op, { name: 'Other' });
  const cross = await req(base, 'GET', '/api/submissions/sub-1/packet',
    { token: other.apiKey });
  assert.equal(cross.status, 404);
  const crossList = await req(base, 'GET', '/api/submissions',
    { token: other.apiKey });
  assert.equal(crossList.data.submissions.length, 0);
});

test('retention purge deletes old packets with the signals', async (t) => {
  const ctx = await setup(t);
  const { base, backend } = ctx;
  await upload(base, ctx);
  backend.db.prepare(
    "UPDATE submission_packets SET created_at = '2020-01-01T00:00:00.000Z'").run();
  const result = backend.purgeRetention();
  assert.equal(result.deleted.submissionPackets, 1);
  const row = backend.db.prepare(
    'SELECT * FROM submission_packets WHERE submission_id = ?').get('sub-1');
  assert.equal(row, undefined);
});
