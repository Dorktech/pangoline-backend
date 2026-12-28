'use strict';
/**
 * Developer device-code flow: IP admin issues one unified pairing
 * code per developer (phone + IDE), grants are per developer+app
 * and identical on both devices, the phone gets a
 * 30-second app code (one per app per developer, never per folder),
 * the paired IDE spends it, submissions are
 * device-signed with packet v2 sealed to the Desktop key, and every
 * step lands in the hash-only activity log. No workspace key is ever
 * presented by a phone or IDE device in these tests.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const {
  start, req, operatorToken, createWorkspace, addDevice,
} = require('./helpers');
const {
  generateDeviceKeyPair, generateDeviceSigningKeyPair, verifyPacket,
} = require('../src/server');

const sign = (device) => ({
  deviceId: device.deviceId, signingPrivateKey: device.signingKeys.privateKey,
});
const GRANTS = [{ area: 'src/payments/**', access: 'edit' }];

function newDevice(deviceId) {
  return {
    deviceId,
    deviceKeys: generateDeviceKeyPair(),
    signingKeys: generateDeviceSigningKeyPair(),
  };
}
// Desktop fingerprint as the QR carries it (f=<32hex>): SHA-256 of the
// raw 32-byte X25519 key, first 32 hex chars, lowercase. Computed
// independently of the backend helper.
function desktopFingerprint(desktopKeys) {
  const der = Buffer.from(desktopKeys.publicKey, 'base64url');
  const raw = der.subarray(der.length - 32);
  return crypto.createHash('sha256').update(raw).digest('hex').slice(0, 32);
}

async function setup(t) {
  const { base, backend } = await start(t);
  const op = await operatorToken(base);
  const { workspace, apiKey } = await createWorkspace(base, op);
  const app = await req(base, 'POST', '/api/apps', {
    token: apiKey, body: { appId: 'shop', label: 'Shop' },
  });
  assert.equal(app.status, 201, JSON.stringify(app.data));
  const desktopKeys = generateDeviceKeyPair();
  return { base, backend, op, workspace, apiKey, desktopKeys };
}

async function issue(base, apiKey, desktopKeys, overrides = {}) {
  return req(base, 'POST', '/api/pairing-codes', {
    token: apiKey,
    body: {
      ip_name: 'Shop', developer_id: 'alice', developer_name: 'Alice',
      role: 'developer', kind: 'authenticator', grants: GRANTS,
      ttl_minutes: 15, desktop_public_key: desktopKeys.publicKey,
      ...overrides,
    },
  });
}
async function redeem(base, code, device, kind) {
  return req(base, 'POST', '/api/pairing/redeem', {
    body: {
      code, device_id: device.deviceId, device_name: device.deviceId,
      kind,
      x25519_public_key: device.deviceKeys.publicKey,
      ed25519_public_key: device.signingKeys.publicKey,
    },
  });
}
async function pairAndApprove(ctx, device, kind, overrides = {}) {
  const issued = await issue(ctx.base, ctx.apiKey, ctx.desktopKeys,
    { kind, ...overrides });
  assert.equal(issued.status, 201, JSON.stringify(issued.data));
  const redeemed = await redeem(ctx.base, issued.data.code, device, kind);
  assert.equal(redeemed.status, 201, JSON.stringify(redeemed.data));
  assert.equal(redeemed.data.state, 'pending_approval');
  const approved = await req(ctx.base, 'POST',
    `/api/pairing/${issued.data.pairing_id}/approve`,
    { token: ctx.apiKey, body: {} });
  assert.equal(approved.status, 200, JSON.stringify(approved.data));
  assert.equal(approved.data.state, 'active');
  return { issued: issued.data, redeemed: redeemed.data, approved: approved.data };
}
async function pairAlice(ctx) {
  const phone = newDevice('phone-alice');
  const ide = newDevice('ide-alice');
  await pairAndApprove(ctx, phone, 'authenticator');
  await pairAndApprove(ctx, ide, 'ide', { grants: [] });
  return { phone, ide };
}
function phoneCode(ctx, phone, overrides = {}) {
  return req(ctx.base, 'POST', '/api/tokens/request', {
    sign: sign(phone),
    body: {
      app_id: 'shop', action: 'unlock', area: 'src/payments/checkout',
      device_id: phone.deviceId, ttl_sec: 300, ...overrides,
    },
  });
}
async function displayCode(ctx, phone, overrides = {}) {
  const res = await phoneCode(ctx, phone, overrides);
  assert.equal(res.status, 201, JSON.stringify(res.data));
  return {
    res,
    code: verifyPacket(res.data.tokenPacket, phone.deviceKeys.privateKey)
      .claims.displayCode,
  };
}
function verifyCode(ctx, signer, deviceId, code, overrides = {}) {
  return req(ctx.base, 'POST', '/api/tokens/verify-code', {
    sign: sign(signer),
    body: {
      device_id: deviceId, area: 'src/payments/checkout',
      action: 'unlock', code, ...overrides,
    },
  });
}
// Packet v2, exactly as the spec seals it to the Desktop X25519 key.
function sealPacketV2(desktopPublicKey, submissionId, plaintext) {
  const desktopPublic = crypto.createPublicKey({
    key: Buffer.from(desktopPublicKey, 'base64url'), format: 'der', type: 'spki',
  });
  const ephemeral = crypto.generateKeyPairSync('x25519');
  const ephemeralDer = ephemeral.publicKey.export({ type: 'spki', format: 'der' });
  const rawEphemeral = ephemeralDer.subarray(ephemeralDer.length - 32);
  const shared = crypto.diffieHellman({
    privateKey: ephemeral.privateKey, publicKey: desktopPublic,
  });
  const key = Buffer.from(crypto.hkdfSync('sha256', shared, rawEphemeral,
    Buffer.from('pangoline-submission-packet-v2', 'utf8'), 32));
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('chacha20-poly1305', key, nonce,
    { authTagLength: 16 });
  cipher.setAAD(Buffer.from(submissionId, 'utf8'));
  const ciphertext = Buffer.concat([
    cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  return {
    alg: 'x25519-chacha20-poly1305',
    ephemeral_public_key: ephemeralDer.toString('base64url'),
    nonce: nonce.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
  };
}
function openPacketV2(desktopPrivateKey, submissionId, packet) {
  const priv = crypto.createPrivateKey({
    key: Buffer.from(desktopPrivateKey, 'base64url'), format: 'der', type: 'pkcs8',
  });
  const ephemeralDer = Buffer.from(packet.ephemeral_public_key, 'base64url');
  const ephemeralPublic = crypto.createPublicKey({
    key: ephemeralDer, format: 'der', type: 'spki',
  });
  const rawEphemeral = ephemeralDer.subarray(ephemeralDer.length - 32);
  const shared = crypto.diffieHellman({ privateKey: priv, publicKey: ephemeralPublic });
  const key = Buffer.from(crypto.hkdfSync('sha256', shared, rawEphemeral,
    Buffer.from('pangoline-submission-packet-v2', 'utf8'), 32));
  const raw = Buffer.from(packet.ciphertext, 'base64');
  const decipher = crypto.createDecipheriv('chacha20-poly1305', key,
    Buffer.from(packet.nonce, 'base64'), { authTagLength: 16 });
  decipher.setAAD(Buffer.from(submissionId, 'utf8'));
  decipher.setAuthTag(raw.subarray(raw.length - 16));
  return Buffer.concat([
    decipher.update(raw.subarray(0, raw.length - 16)), decipher.final()]);
}
function submitBody(ctx, submissionId = 'sub-ide-1', overrides = {}) {
  return {
    submissionId, appId: 'shop', message: 'edit checkout',
    areas: ['src/payments/checkout'], diffHash: 'diffhash-ide',
    baseHash: 'basehash-ide',
    packet: sealPacketV2(ctx.desktopKeys.publicKey, submissionId,
      Buffer.from('PK fake zip: SECRET_CODE_MARKER checkout.ts')),
    ...overrides,
  };
}

test('unified pairing: one code for phone+ide, grants sync, desktop fingerprint returned', async (t) => {
  const ctx = await setup(t);
  const { base, apiKey, desktopKeys } = ctx;
  const fingerprint = desktopFingerprint(desktopKeys);
  assert.match(fingerprint, /^[0-9a-f]{32}$/);

  // A senior pairing is unified too: senior phone + senior IDE
  // under one code is allowed (no kind selector, no ide refusal).
  const seniorIssued = await issue(base, apiKey, desktopKeys,
    { developer_id: 'sue', developer_name: 'Sue', role: 'senior', kind: undefined });
  assert.equal(seniorIssued.status, 201, JSON.stringify(seniorIssued.data));
  assert.deepEqual(seniorIssued.data.kinds, ['authenticator', 'ide']);

  // One code, no kind at issue: phone and IDE redeem the same
  // code for the same developer/role/grants.
  const phone = newDevice('phone-alice');
  const ide = newDevice('ide-alice');
  const issued = await issue(base, apiKey, desktopKeys, { kind: undefined });
  assert.equal(issued.status, 201, JSON.stringify(issued.data));
  assert.equal(issued.data.kind, null);
  assert.equal(issued.data.desktop_fingerprint, fingerprint);
  const phoneRedeemed = await redeem(base, issued.data.code, phone, 'authenticator');
  assert.equal(phoneRedeemed.status, 201, JSON.stringify(phoneRedeemed.data));
  assert.equal(phoneRedeemed.data.state, 'pending_approval');
  assert.equal(phoneRedeemed.data.kind, 'authenticator');
  assert.equal(phoneRedeemed.data.desktop_fingerprint, fingerprint);
  assert.equal(phoneRedeemed.data.desktop_public_key, desktopKeys.publicKey);
  assert.deepEqual(phoneRedeemed.data.grants, GRANTS);
  assert.deepEqual(phoneRedeemed.data.remaining_kinds, ['ide']);

  const redeemed = await redeem(base, issued.data.code, ide, 'ide');
  assert.equal(redeemed.status, 201, JSON.stringify(redeemed.data));
  assert.equal(redeemed.data.state, 'pending_approval');
  assert.equal(redeemed.data.kind, 'ide');
  assert.equal(redeemed.data.desktop_fingerprint, fingerprint);
  assert.equal(redeemed.data.desktop_public_key, desktopKeys.publicKey);
  assert.deepEqual(redeemed.data.grants, GRANTS);
  assert.deepEqual(redeemed.data.remaining_kinds, []);

  // A second IDE redeem of the same code is a replay.
  const replay = await redeem(base, issued.data.code, newDevice('ide-extra'), 'ide');
  assert.equal(replay.status, 409);
  assert.equal(replay.data.error.code, 'PAIRING_CODE_USED');

  const pendingStatus = await req(base, 'GET',
    `/api/pairing/${issued.data.pairing_id}/status`, { sign: sign(ide) });
  assert.equal(pendingStatus.status, 200, JSON.stringify(pendingStatus.data));
  assert.equal(pendingStatus.data.state, 'pending_approval');
  assert.equal(pendingStatus.data.kind, 'ide');
  assert.equal(pendingStatus.data.desktop_fingerprint, fingerprint);

  // One approval activates both devices with the same grants.
  const approved = await req(base, 'POST',
    `/api/pairing/${issued.data.pairing_id}/approve`,
    { token: apiKey, body: {} });
  assert.equal(approved.status, 200, JSON.stringify(approved.data));
  assert.equal(approved.data.devices.length, 2);
  assert.deepEqual(approved.data.grants, GRANTS);
  assert.deepEqual(approved.data.synced_device_ids.sort(),
    ['ide-alice', 'phone-alice']);

  const ideGrants = await req(base, 'GET', '/api/devices/me/grants',
    { sign: sign(ide) });
  assert.deepEqual(ideGrants.data.grants, GRANTS);
  const phoneGrants = await req(base, 'GET', '/api/devices/me/grants',
    { sign: sign(phone) });
  assert.deepEqual(phoneGrants.data.grants, GRANTS);

  // Grant issue/delete on one device applies to all the developer's.
  const added = await req(base, 'POST', '/api/grants', {
    token: apiKey,
    body: { device_id: ide.deviceId, area: 'src/reports', access: 'read-only' },
  });
  assert.equal(added.status, 201, JSON.stringify(added.data));
  const phoneAfterAdd = await req(base, 'GET', '/api/devices/me/grants',
    { sign: sign(phone) });
  assert.ok(phoneAfterAdd.data.grants.some((g) => g.area === 'src/reports'),
    'grant added via IDE device reaches the phone');
  const removed = await req(base, 'DELETE', '/api/grants', {
    token: apiKey, body: { device_id: phone.deviceId, area: 'src/reports' },
  });
  assert.equal(removed.status, 200, JSON.stringify(removed.data));
  const ideAfterDelete = await req(base, 'GET', '/api/devices/me/grants',
    { sign: sign(ide) });
  assert.deepEqual(ideAfterDelete.data.grants, GRANTS);
});

test('app codes: ide request refused, phone ttl capped at 30, verify IDE-bound', async (t) => {
  const ctx = await setup(t);
  const { base, apiKey } = ctx;
  const { phone, ide } = await pairAlice(ctx);
  const bobPhone = newDevice('phone-bob');
  const bobIde = newDevice('ide-bob');
  const bob = { developer_id: 'bob', developer_name: 'Bob' };
  await pairAndApprove(ctx, bobPhone, 'authenticator', bob);
  await pairAndApprove(ctx, bobIde, 'ide', { ...bob, grants: [] });

  // The PC never gets codes by itself, even with grants.
  const ideRequest = await req(base, 'POST', '/api/tokens/request', {
    sign: sign(ide),
    body: {
      app_id: 'shop', action: 'unlock', area: 'src/payments/checkout',
      device_id: ide.deviceId, ttl_sec: 30,
    },
  });
  assert.equal(ideRequest.status, 403);
  assert.equal(ideRequest.data.error.code, 'ROLE_DENIED');

  // Phone code: ttl_sec 300 is capped to 30.
  const before = Math.floor(Date.now() / 1000);
  const { res, code } = await displayCode(ctx, phone);
  assert.equal(res.data.ttl_sec, 30);
  const claims = verifyPacket(res.data.tokenPacket, phone.deviceKeys.privateKey).claims;
  assert.ok(claims.exp - before <= 30 && claims.exp - before >= 29,
    `app code exp is 30s out, got ${claims.exp - before}`);
  assert.equal(claims.scope, 'app');
  assert.equal(claims.area, '__app__');
  assert.equal(res.data.scope, 'app');

  // Wrong developer's IDE cannot spend Alice's code; Alice's IDE
  // cannot spend Bob's phone code; the phone cannot verify its own.
  const wrongIde = await verifyCode(ctx, bobIde, bobIde.deviceId, code);
  assert.equal(wrongIde.status, 403);
  assert.equal(wrongIde.data.ok, false);
  const bobCode = (await displayCode(ctx, bobPhone)).code;
  const otherPhoneCode = await verifyCode(ctx, ide, ide.deviceId, bobCode);
  assert.equal(otherPhoneCode.status, 403);
  assert.equal(otherPhoneCode.data.ok, false);
  const phoneVerify = await verifyCode(ctx, phone, phone.deviceId, code);
  assert.equal(phoneVerify.status, 403);
  assert.equal(phoneVerify.data.error.code, 'ROLE_DENIED');
  const namedOther = await verifyCode(ctx, ide, bobIde.deviceId, code);
  assert.equal(namedOther.status, 403);

  // Correct IDE + correct phone code opens the granted folder and
  // lists every granted folder for the app.
  const verified = await verifyCode(ctx, ide, ide.deviceId, code);
  assert.equal(verified.status, 200, JSON.stringify(verified.data));
  assert.deepEqual(verified.data, {
    ok: true, scope: 'app', app_id: 'shop', developer_id: 'alice',
    device_id: 'ide-alice', area: 'src/payments/checkout', action: 'unlock',
    granted_folders: [{ area: 'src/payments/**', access: 'edit', app_id: 'shop' }],
  });

  // Ungranted folder at verify time is refused (grant removed after
  // the code was issued), and works again once re-granted.
  const second = (await displayCode(ctx, phone)).code;
  const removed = await req(base, 'DELETE', '/api/grants', {
    token: apiKey,
    body: { device_id: ide.deviceId, area: 'src/payments/**' },
  });
  assert.equal(removed.status, 200);
  const ungranted = await verifyCode(ctx, ide, ide.deviceId, second);
  assert.equal(ungranted.status, 403);
  assert.equal(ungranted.data.error.code, 'GRANT_DENIED');
  const readded = await req(base, 'POST', '/api/grants', {
    token: apiKey,
    body: { device_id: phone.deviceId, area: 'src/payments/**', access: 'edit' },
  });
  assert.equal(readded.status, 201);
  assert.equal((await verifyCode(ctx, ide, ide.deviceId, second)).status, 200);

  // ip_admin desktop device may verify for a named registered IDE
  // device (Desktop preview), but not for a phone.
  const adminKeys = await addDevice(base, apiKey, 'desktop-admin', 'ip-admin', 'ip_admin');
  const admin = {
    deviceId: 'desktop-admin',
    signingKeys: { privateKey: adminKeys.signingKeys.privateKey },
  };
  const third = (await displayCode(ctx, phone)).code;
  const adminForPhone = await verifyCode(ctx, admin, phone.deviceId, third);
  assert.equal(adminForPhone.status, 403);
  const adminForIde = await verifyCode(ctx, admin, ide.deviceId, third);
  assert.equal(adminForIde.status, 200, JSON.stringify(adminForIde.data));
});

test('submissions and signals: device-signed, no workspace key, packet v2, empty grants refused', async (t) => {
  const ctx = await setup(t);
  const { base, apiKey, backend } = ctx;
  const { phone, ide } = await pairAlice(ctx);

  // IDE submits packet v2 with no workspace key at all.
  const submitted = await req(base, 'POST', '/api/submissions', {
    sign: sign(ide), body: submitBody(ctx),
  });
  assert.equal(submitted.status, 201, JSON.stringify(submitted.data));
  assert.equal(submitted.data.submission.state, 'in_review');
  assert.equal(submitted.data.submission.packet_alg, 'x25519-chacha20-poly1305');
  const row = backend.db.prepare(
    'SELECT * FROM submission_packets WHERE submission_id = ?').get('sub-ide-1');
  assert.ok(row.ephemeral_public_key);
  assert.ok(!row.ciphertext.includes('SECRET_CODE_MARKER'));

  // Desktop downloads and opens it with its X25519 private key.
  const dl = await req(base, 'GET', '/api/submissions/sub-ide-1/packet',
    { token: apiKey });
  assert.equal(dl.status, 200, JSON.stringify(dl.data));
  assert.equal(dl.data.packet.alg, 'x25519-chacha20-poly1305');
  assert.equal(dl.data.packet.ephemeral_public_key, row.ephemeral_public_key);
  const plain = openPacketV2(ctx.desktopKeys.privateKey, 'sub-ide-1', dl.data.packet);
  assert.ok(plain.includes('SECRET_CODE_MARKER'));

  // Bad v2 ephemeral key is refused; the authenticator cannot submit.
  const badPacket = submitBody(ctx, 'sub-bad');
  badPacket.packet = { ...badPacket.packet, ephemeral_public_key: 'not-a-key' };
  const bad = await req(base, 'POST', '/api/submissions', {
    sign: sign(ide), body: badPacket,
  });
  assert.equal(bad.status, 400);
  const phoneSubmit = await req(base, 'POST', '/api/submissions', {
    sign: sign(phone), body: submitBody(ctx, 'sub-phone'),
  });
  assert.equal(phoneSubmit.status, 403);
  assert.equal(phoneSubmit.data.error.code, 'ROLE_DENIED');

  // Signals device-signed without the workspace key: fetch is fine
  // for a developer IDE; senior_pass and publish are not.
  const fetchSig = await req(base, 'POST', '/api/signals', {
    sign: sign(ide),
    body: { type: 'fetch_authorisation', appId: 'shop' },
  });
  assert.equal(fetchSig.status, 201, JSON.stringify(fetchSig.data));
  assert.equal(fetchSig.data.signal.state, 'authorised');
  const idePass = await req(base, 'POST', '/api/signals', {
    sign: sign(ide),
    body: { type: 'senior_pass', appId: 'shop', submissionId: 'sub-ide-1' },
  });
  assert.equal(idePass.status, 403);
  const idePublish = await req(base, 'POST', '/api/signals', {
    sign: sign(ide),
    body: {
      type: 'publish', appId: 'shop', submissionId: 'sub-ide-1',
      idempotencyKey: 'publish-ide-1',
    },
  });
  assert.equal(idePublish.status, 403);
  const phoneSignal = await req(base, 'POST', '/api/signals', {
    sign: sign(phone), body: { type: 'alert', appId: 'shop' },
  });
  assert.equal(phoneSignal.status, 403);

  // Empty grants fail closed: Carol's IDE is paired and approved
  // with no grants anywhere, so submit is refused.
  const carolIde = newDevice('ide-carol');
  await pairAndApprove(ctx, carolIde, 'ide', {
    developer_id: 'carol', developer_name: 'Carol', grants: [],
  });
  const carolSubmit = await req(base, 'POST', '/api/submissions', {
    sign: sign(carolIde), body: submitBody(ctx, 'sub-carol'),
  });
  assert.equal(carolSubmit.status, 403);
  assert.equal(carolSubmit.data.error.code, 'GRANT_DENIED');
});

test('heartbeat online, enriched device registry, activity recorded and purged', async (t) => {
  const ctx = await setup(t);
  const { base, apiKey, backend } = ctx;
  const { phone, ide } = await pairAlice(ctx);
  const { code } = await displayCode(ctx, phone);
  assert.equal((await verifyCode(ctx, ide, ide.deviceId, code)).status, 200);
  const submitted = await req(base, 'POST', '/api/submissions', {
    sign: sign(ide), body: submitBody(ctx),
  });
  assert.equal(submitted.status, 201);

  const heartbeat = await req(base, 'POST', '/api/devices/me/heartbeat', {
    sign: sign(ide), body: { state: 'online' },
  });
  assert.equal(heartbeat.status, 200, JSON.stringify(heartbeat.data));
  assert.equal(heartbeat.data.online, true);
  assert.ok(heartbeat.data.server_time);
  assert.deepEqual(heartbeat.data.grants, GRANTS);
  assert.equal(heartbeat.data.device.online, true);
  assert.ok(heartbeat.data.device.last_seen_at);

  // Registry rows carry developer, kind, fingerprint, grants,
  // last seen and online for Desktop.
  const devices = await req(base, 'GET', '/api/devices', { token: apiKey });
  assert.equal(devices.status, 200);
  const ideView = devices.data.devices.find((d) => d.deviceId === ide.deviceId);
  assert.equal(ideView.developer_name, 'Alice');
  assert.equal(ideView.kind, 'ide');
  assert.match(ideView.fingerprint, /^[0-9A-F]{4}(-[0-9A-F]{4}){3}$/);
  assert.deepEqual(ideView.grants, GRANTS);
  assert.ok(ideView.last_seen_at);
  assert.equal(ideView.online, true);
  const phoneView = devices.data.devices.find((d) => d.deviceId === phone.deviceId);
  assert.equal(phoneView.kind, 'authenticator');
  assert.equal(phoneView.developer_name, 'Alice');

  // Activity: backend-recorded, hash-only, newest first, filterable.
  const activity = await req(base, 'GET', '/api/activity', { token: apiKey });
  assert.equal(activity.status, 200, JSON.stringify(activity.data));
  const types = activity.data.activity.map((a) => a.type);
  for (const expected of [
    'pairing_issued', 'pairing_redeemed', 'pairing_approved',
    'code_requested', 'code_verified', 'submission_queued', 'device_online',
  ]) {
    assert.ok(types.includes(expected), `activity includes ${expected}: ${types}`);
  }
  const ids = activity.data.activity.map((a) => a.id);
  assert.deepEqual(ids, [...ids].sort((a, b) => b - a), 'newest first');
  const verifiedRow = activity.data.activity.find((a) => a.type === 'code_verified');
  assert.equal(verifiedRow.developer_id, 'alice');
  assert.equal(verifiedRow.device_id, ide.deviceId);
  assert.equal(verifiedRow.kind, 'ide');
  assert.match(verifiedRow.area_hash, /^[0-9a-f]{64}$/);
  assert.ok(!JSON.stringify(activity.data).includes(code),
    'display code never lands in activity');
  const filtered = await req(base, 'GET',
    '/api/activity?developer_id=alice&type=device_online', { token: apiKey });
  assert.ok(filtered.data.activity.length >= 1);
  assert.ok(filtered.data.activity.every(
    (a) => a.developer_id === 'alice' && a.type === 'device_online'));
  const noKey = await req(base, 'GET', '/api/activity', { sign: sign(ide) });
  assert.equal(noKey.status, 403, 'developer IDE cannot read the activity log');

  // Retention purge removes old activity (incl. heartbeat rows) on
  // the same window as signals/tokens.
  backend.db.prepare(
    "UPDATE activity SET created_at = '2020-01-01T00:00:00.000Z' WHERE type = 'device_online'")
    .run();
  const result = backend.purgeRetention();
  assert.ok(result.deleted.activity >= 1);
  const after = await req(base, 'GET', '/api/activity?type=device_online',
    { token: apiKey });
  assert.deepEqual(after.data.activity, []);
});
