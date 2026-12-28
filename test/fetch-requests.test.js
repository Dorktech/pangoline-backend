'use strict';
/**
 * Fetch-request relay: the developer IDE never reads the repo
 * directly and holds no repo token. After the phone 30-second
 * code verifies on the IDE device, the IDE requests its granted
 * folders, Desktop (workspace key) seals a zip of exactly those
 * folders to that PC's X25519 key and uploads ciphertext only,
 * the IDE downloads its own packet and acks, deleting the
 * ciphertext from the relay.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { start, req, operatorToken, setupWorkspaceAppDevice } = require('./helpers');
const {
  generateDeviceKeyPair, generateDeviceSigningKeyPair,
} = require('../src/server');

const sign = (d) => ({ deviceId: d.deviceId, signingPrivateKey: d.signingKeys.privateKey });
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const GRANTS = [
  { area: 'src/payments/**', access: 'edit' },
  { area: 'src/billing', access: 'edit' },
];

async function pairPhone(base, apiKey) {
  const issued = await req(base, 'POST', '/api/pairing-codes', {
    token: apiKey,
    body: {
      ip_name: 'Shop', app_id: 'shop', developer_id: 'alice',
      developer_name: 'Alice', role: 'developer',
      grants: GRANTS, ttl_minutes: 15,
    },
  });
  assert.equal(issued.status, 201, JSON.stringify(issued.data));
  const phone = {
    deviceId: 'phone-alice',
    deviceKeys: generateDeviceKeyPair(),
    signingKeys: generateDeviceSigningKeyPair(),
  };
  const redeemed = await req(base, 'POST', '/api/pairing/redeem', {
    body: {
      code: issued.data.code, device_id: phone.deviceId,
      device_name: 'Alice phone',
      x25519_public_key: phone.deviceKeys.publicKey,
      ed25519_public_key: phone.signingKeys.publicKey,
    },
  });
  assert.equal(redeemed.status, 201, JSON.stringify(redeemed.data));
  const approved = await req(base, 'POST',
    `/api/pairing/${issued.data.pairing_id}/approve`, { token: apiKey });
  assert.equal(approved.status, 200, JSON.stringify(approved.data));
  return phone;
}

async function addIde(base, apiKey, deviceId, developerId) {
  const deviceKeys = generateDeviceKeyPair();
  const signingKeys = generateDeviceSigningKeyPair();
  const res = await req(base, 'POST', '/api/devices/register', {
    token: apiKey,
    body: {
      deviceId, publicKey: deviceKeys.publicKey,
      signingPublicKey: signingKeys.publicKey,
      developerId, role: 'developer', kind: 'ide',
    },
  });
  assert.equal(res.status, 201, JSON.stringify(res.data));
  return { deviceId, deviceKeys, signingKeys };
}

function desktopPacket(code) {
  const tokenHash = sha('token-' + code);
  return {
    developer_id: 'alice', device_id: 'phone-alice', app_id: 'shop',
    exp: Math.floor(Date.now() / 1000) + 30,
    token_hash: tokenHash, code_hash: sha(tokenHash + ':' + code),
    nonce_hash: sha('nonce-' + code),
    packet: {
      version: 1, algorithm: 'X25519-HKDF-SHA256-AES-256-GCM',
      ephemeralPublicKey: Buffer.alloc(32, 7).toString('base64url'),
      iv: Buffer.alloc(12, 3).toString('base64url'),
      authTag: Buffer.alloc(16, 5).toString('base64url'),
      ciphertext: Buffer.from('ciphertext-only-' + 'x'.repeat(64)).toString('base64url'),
    },
  };
}

async function verifyPhoneCode(base, apiKey, ide, code) {
  const posted = await req(base, 'POST', '/api/codes/desktop', {
    token: apiKey, body: desktopPacket(code),
  });
  assert.equal(posted.status, 201, JSON.stringify(posted.data));
  const verified = await req(base, 'POST', '/api/tokens/verify-code', {
    sign: sign(ide),
    body: {
      device_id: ide.deviceId, app_id: 'shop',
      area: 'src/billing', action: 'unlock', code,
    },
  });
  assert.equal(verified.status, 200, JSON.stringify(verified.data));
  return verified;
}

function fetchRequest(base, ide, folders) {
  return req(base, 'POST', '/api/fetch-requests', {
    sign: sign(ide), body: { app_id: 'shop', folders },
  });
}

test('fetch relay: code-required, grant check, Desktop packet, own-device only, ack deletes ciphertext', async (t) => {
  const { base, backend } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);
  const phone = await pairPhone(base, apiKey);
  const ide = await addIde(base, apiKey, 'ide-alice', 'alice');
  const bobIde = await addIde(base, apiKey, 'ide-bob', 'bob');

  // No phone code verified on this device yet: CODE_REQUIRED,
  // even for a granted folder.
  const noCode = await fetchRequest(base, ide, ['src/billing']);
  assert.equal(noCode.status, 403, JSON.stringify(noCode.data));
  assert.equal(noCode.data.error.code, 'CODE_REQUIRED');

  // The phone itself cannot fetch: IDE devices only.
  const phoneFetch = await req(base, 'POST', '/api/fetch-requests', {
    sign: sign(phone), body: { app_id: 'shop', folders: ['src/billing'] },
  });
  assert.equal(phoneFetch.status, 403, JSON.stringify(phoneFetch.data));
  assert.equal(phoneFetch.data.error.code, 'ROLE_DENIED');

  // Verify the phone code on the IDE (granted folders returned).
  const verified = await verifyPhoneCode(base, apiKey, ide, '483920');
  assert.deepEqual(
    verified.data.granted_folders.map((g) => g.area).sort(),
    ['src/billing', 'src/payments/**']);

  // Every requested folder is grant-checked for this developer/app.
  const ungranted = await fetchRequest(base, ide, ['src/billing', 'src/secret']);
  assert.equal(ungranted.status, 403, JSON.stringify(ungranted.data));
  assert.equal(ungranted.data.error.code, 'GRANT_DENIED');

  // Granted folders (as verify-code returned them, wildcard
  // included) create a pending request.
  const created = await fetchRequest(base, ide, ['src/billing', 'src/payments/**']);
  assert.equal(created.status, 201, JSON.stringify(created.data));
  assert.equal(created.data.state, 'pending');
  assert.deepEqual(created.data.folders, ['src/billing', 'src/payments/**']);
  const id = created.data.id;
  assert.ok(id);
  assert.ok(Date.parse(created.data.expires_at) > Date.now() + 9 * 60 * 1000);
  assert.ok(Date.parse(created.data.expires_at) <= Date.now() + 10 * 60 * 1000);

  // Desktop queue list needs the workspace key and carries the
  // requesting PC's X25519 public key for sealing.
  const unauthList = await req(base, 'GET', '/api/fetch-requests', {});
  assert.equal(unauthList.status, 401);
  const list = await req(base, 'GET', '/api/fetch-requests', { token: apiKey });
  assert.equal(list.status, 200, JSON.stringify(list.data));
  assert.equal(list.data.fetch_requests.length, 1);
  const pending = list.data.fetch_requests[0];
  assert.equal(pending.id, id);
  assert.equal(pending.developer_id, 'alice');
  assert.equal(pending.device_id, 'ide-alice');
  assert.equal(pending.app_id, 'shop');
  assert.deepEqual(pending.folders, ['src/billing', 'src/payments/**']);
  assert.equal(pending.public_key, ide.deviceKeys.publicKey);
  assert.equal(pending.x25519_public_key, ide.deviceKeys.publicKey);

  // Own request is pending with no packet yet; another developer's
  // IDE gets 404 (own-device only, no existence oracle).
  const ownPending = await req(base, 'GET', `/api/fetch-requests/${id}`,
    { sign: sign(ide) });
  assert.equal(ownPending.status, 200, JSON.stringify(ownPending.data));
  assert.equal(ownPending.data.state, 'pending');
  assert.equal(ownPending.data.packet, null);
  const otherGet = await req(base, 'GET', `/api/fetch-requests/${id}`,
    { sign: sign(bobIde) });
  assert.equal(otherGet.status, 404);

  // Packet upload is workspace-auth (Desktop) only: the IDE
  // device alone cannot upload, and a bad alg is refused.
  const ephemeral = generateDeviceKeyPair();
  const packet = {
    alg: 'x25519-chacha20-poly1305',
    ephemeral_public_key: ephemeral.publicKey,
    nonce: Buffer.alloc(12, 9).toString('base64'),
    ciphertext: Buffer.from('sealed-zip-ciphertext-' + 'y'.repeat(64)).toString('base64'),
  };
  const ideUpload = await req(base, 'POST', `/api/fetch-requests/${id}/packet`, {
    sign: sign(ide), body: { packet },
  });
  assert.equal(ideUpload.status, 401, JSON.stringify(ideUpload.data));
  const badAlg = await req(base, 'POST', `/api/fetch-requests/${id}/packet`, {
    token: apiKey, body: { packet: { ...packet, alg: 'chacha20-poly1305' } },
  });
  assert.equal(badAlg.status, 400, JSON.stringify(badAlg.data));
  const uploaded = await req(base, 'POST', `/api/fetch-requests/${id}/packet`, {
    token: apiKey, body: { packet },
  });
  assert.equal(uploaded.status, 200, JSON.stringify(uploaded.data));
  assert.equal(uploaded.data.state, 'ready');
  assert.ok(!JSON.stringify(uploaded.data).includes(packet.ciphertext),
    'packet upload response must not echo ciphertext');

  // No longer pending in the Desktop list.
  const listAfter = await req(base, 'GET', '/api/fetch-requests', { token: apiKey });
  assert.equal(listAfter.data.fetch_requests.length, 0);

  // The owning IDE downloads the packet; the other IDE cannot.
  const ready = await req(base, 'GET', `/api/fetch-requests/${id}`,
    { sign: sign(ide) });
  assert.equal(ready.status, 200, JSON.stringify(ready.data));
  assert.equal(ready.data.state, 'ready');
  assert.deepEqual(ready.data.packet, packet);
  const otherReady = await req(base, 'GET', `/api/fetch-requests/${id}`,
    { sign: sign(bobIde) });
  assert.equal(otherReady.status, 404);
  const otherAck = await req(base, 'POST', `/api/fetch-requests/${id}/ack`,
    { sign: sign(bobIde), body: {} });
  assert.equal(otherAck.status, 404);

  // Ack by the owner deletes the ciphertext and marks delivered;
  // acking again is a no-op success.
  const acked = await req(base, 'POST', `/api/fetch-requests/${id}/ack`,
    { sign: sign(ide), body: {} });
  assert.equal(acked.status, 200, JSON.stringify(acked.data));
  assert.equal(acked.data.state, 'delivered');
  const row = backend.db.prepare(
    'SELECT * FROM fetch_requests WHERE id = ?').get(id);
  assert.equal(row.ciphertext, null);
  assert.equal(row.state, 'delivered');
  const afterAck = await req(base, 'GET', `/api/fetch-requests/${id}`,
    { sign: sign(ide) });
  assert.equal(afterAck.data.state, 'delivered');
  assert.equal(afterAck.data.packet, null);
  const ackAgain = await req(base, 'POST', `/api/fetch-requests/${id}/ack`,
    { sign: sign(ide), body: {} });
  assert.equal(ackAgain.status, 200);

  // Activity log carries fetch_requested / fetch_delivered.
  const types = backend.db.prepare(
    `SELECT type FROM activity WHERE device_id = 'ide-alice' ORDER BY id`,
  ).all().map((r) => r.type);
  assert.ok(types.includes('fetch_requested'), types.join(','));
  assert.ok(types.includes('fetch_delivered'), types.join(','));
});

test('fetch relay: expired request leaves the pending list and refuses a packet', async (t) => {
  const { base, backend } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);
  await pairPhone(base, apiKey);
  const ide = await addIde(base, apiKey, 'ide-alice', 'alice');
  await verifyPhoneCode(base, apiKey, ide, '731204');
  const created = await fetchRequest(base, ide, ['src/billing']);
  assert.equal(created.status, 201, JSON.stringify(created.data));
  const id = created.data.id;

  // 10 minutes pass.
  backend.db.prepare(
    'UPDATE fetch_requests SET expires_at = ? WHERE id = ?')
    .run(new Date(Date.now() - 1000).toISOString(), id);
  const list = await req(base, 'GET', '/api/fetch-requests', { token: apiKey });
  assert.equal(list.data.fetch_requests.length, 0);
  const own = await req(base, 'GET', `/api/fetch-requests/${id}`,
    { sign: sign(ide) });
  assert.equal(own.data.state, 'expired');
  assert.equal(own.data.packet, null);
  const ephemeral = generateDeviceKeyPair();
  const uploaded = await req(base, 'POST', `/api/fetch-requests/${id}/packet`, {
    token: apiKey,
    body: {
      packet: {
        alg: 'x25519-chacha20-poly1305',
        ephemeral_public_key: ephemeral.publicKey,
        nonce: Buffer.alloc(12, 9).toString('base64'),
        ciphertext: Buffer.from('sealed-' + 'z'.repeat(64)).toString('base64'),
      },
    },
  });
  assert.equal(uploaded.status, 410, JSON.stringify(uploaded.data));
  assert.equal(uploaded.data.error.code, 'FETCH_REQUEST_EXPIRED');
});
