'use strict';
/**
 * Authenticator pairing / grant enforcement attacks and flows.
 *
 * The audit findings these close: the phone held the workspace key,
 * developer identity and folder grants were self-typed on the phone,
 * any paired phone could revoke other devices or senior-approve, and
 * the 6 digits were display-only. Every test here drives the public
 * HTTP API; the only direct DB access is expiring a pairing code and
 * scanning stored rows for plaintext secrets.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {
  start, req, operatorToken, createWorkspace, addDevice, setupWorkspaceAppDevice,
} = require('./helpers');
const {
  createBackend, generateDeviceKeyPair, generateDeviceSigningKeyPair,
  verifyPacket, isPrivateIPv4, lanUrls,
} = require('../src/server');

const sign = (device) => ({
  deviceId: device.deviceId, signingPrivateKey: device.signingKeys.privateKey,
});

async function issuePairingCode(base, apiKey, overrides = {}) {
  const res = await req(base, 'POST', '/api/pairing-codes', {
    token: apiKey,
    body: {
      ip_name: 'Shop', developer_id: 'alice', developer_name: 'Alice',
      role: 'developer',
      grants: [
        { area: 'src/payments/**', access: 'edit' },
        { area: 'src/reports', access: 'read-only' },
      ],
      ttl_minutes: 15, ...overrides,
    },
  });
  assert.equal(res.status, 201, JSON.stringify(res.data));
  assert.match(res.data.code, /^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/);
  return res.data;
}

// What the phone screen shows (Rust/Kotlin core): SHA-256 of the raw
// 32-byte Ed25519 key, first 8 bytes, uppercase hex grouped by four.
// Computed here independently of the backend helper.
function phoneFingerprint(phone) {
  const der = Buffer.from(phone.signingKeys.publicKey, 'base64url');
  const raw = der.subarray(der.length - 32);
  const hex = crypto.createHash('sha256').update(raw).digest('hex')
    .slice(0, 16).toUpperCase();
  return hex.match(/.{4}/g).join('-');
}

function newPhone(deviceId) {
  return {
    deviceId,
    deviceKeys: generateDeviceKeyPair(),
    signingKeys: generateDeviceSigningKeyPair(),
  };
}

async function redeem(base, code, phone, overrides = {}) {
  return req(base, 'POST', '/api/pairing/redeem', {
    body: {
      code, device_id: phone.deviceId, device_name: 'Alice phone',
      x25519_public_key: phone.deviceKeys.publicKey,
      ed25519_public_key: phone.signingKeys.publicKey, ...overrides,
    },
  });
}

async function pairAndApprove(base, apiKey, phone, overrides = {}) {
  const issued = await issuePairingCode(base, apiKey, overrides);
  const redeemed = await redeem(base, issued.code, phone);
  assert.equal(redeemed.status, 201, JSON.stringify(redeemed.data));
  assert.equal(redeemed.data.state, 'pending_approval');
  const approved = await req(base, 'POST', `/api/pairing/${issued.pairing_id}/approve`, {
    token: apiKey, body: {},
  });
  assert.equal(approved.status, 200, JSON.stringify(approved.data));
  assert.equal(approved.data.state, 'active');
  return { issued, redeemed: redeemed.data, approved: approved.data };
}

function phoneToken(base, phone, overrides = {}) {
  return req(base, 'POST', '/api/tokens/request', {
    sign: sign(phone),
    body: {
      appId: 'shop', action: 'unlock', area: 'src/payments/checkout',
      deviceId: phone.deviceId, ttlSec: 300, ...overrides,
    },
  });
}

test('pairing: pending until IP-admin approval, grants device-signed with no workspace key', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);
  const phone = newPhone('phone-alice');

  const issued = await issuePairingCode(base, apiKey);
  const redeemed = await redeem(base, issued.code, phone);
  assert.equal(redeemed.status, 201, JSON.stringify(redeemed.data));
  assert.equal(redeemed.data.state, 'pending_approval');
  assert.equal(redeemed.data.developer_id, 'alice');
  assert.equal(redeemed.data.role, 'developer');
  assert.equal(redeemed.data.ip_name, 'Shop');
  // Fingerprint is exactly what the phone shows: SHA-256 of the raw
  // 32-byte Ed25519 key, first 16 hex chars grouped XXXX-XXXX-XXXX-XXXX.
  assert.match(redeemed.data.fingerprint, /^[0-9A-F]{4}(-[0-9A-F]{4}){3}$/);
  assert.equal(redeemed.data.fingerprint, phoneFingerprint(phone));
  assert.ok(redeemed.data.workspace_id);

  // Status is device-signed by the pending phone itself, no workspace key.
  const status = await req(base, 'GET', `/api/pairing/${issued.pairing_id}/status`, { sign: sign(phone) });
  assert.equal(status.status, 200, JSON.stringify(status.data));
  assert.equal(status.data.state, 'pending_approval');
  assert.equal(status.data.fingerprint, phoneFingerprint(phone));

  // A pending device gets no grants and no tokens.
  const pendingGrants = await req(base, 'GET', '/api/devices/me/grants', { sign: sign(phone) });
  assert.equal(pendingGrants.status, 403);
  assert.equal(pendingGrants.data.error.code, 'DEVICE_PENDING_APPROVAL');
  const pendingToken = await phoneToken(base, phone);
  assert.equal(pendingToken.status, 403);
  assert.equal(pendingToken.data.error.code, 'DEVICE_PENDING_APPROVAL');

  const approved = await req(base, 'POST', `/api/pairing/${issued.pairing_id}/approve`, {
    token: apiKey, body: {},
  });
  assert.equal(approved.status, 200, JSON.stringify(approved.data));
  assert.equal(approved.data.state, 'active');
  assert.equal(approved.data.fingerprint, phoneFingerprint(phone));
  assert.deepEqual(approved.data.grants, [
    { area: 'src/payments/**', access: 'edit' },
    { area: 'src/reports', access: 'read-only' },
  ]);

  const activeStatus = await req(base, 'GET', `/api/pairing/${issued.pairing_id}/status`, { sign: sign(phone) });
  assert.equal(activeStatus.data.state, 'active');
  assert.equal(activeStatus.data.fingerprint, phoneFingerprint(phone));

  // The device registry view carries the same fingerprint.
  const devices = await req(base, 'GET', '/api/devices', { token: apiKey });
  const phoneView = devices.data.devices.find((d) => d.deviceId === phone.deviceId);
  assert.equal(phoneView.fingerprint, phoneFingerprint(phone));

  const grants = await req(base, 'GET', '/api/devices/me/grants', { sign: sign(phone) });
  assert.equal(grants.status, 200, JSON.stringify(grants.data));
  assert.equal(grants.data.ip_name, 'Shop');
  assert.equal(grants.data.developer_id, 'alice');
  assert.equal(grants.data.role, 'developer');
  assert.deepEqual(grants.data.grants, approved.data.grants);
  // Phone code card sync: active state + signer key ride along so
  // the 30-second code can appear right after approval.
  assert.equal(grants.data.state, 'active');
  assert.equal(grants.data.pairing_state, 'active');
  assert.ok(grants.data.signer_public_key);
  // Desktop-generated code relay: nothing relayed yet -> code null
  // (phone shows waiting-for-Desktop, never a blank).
  const noCode = await req(base, 'GET', '/api/codes/me', { sign: sign(phone) });
  assert.equal(noCode.status, 200, JSON.stringify(noCode.data));
  assert.equal(noCode.data.code, null);
  // Alerts list, own workspace, device-signed only.
  const alerts = await req(base, 'GET', '/api/signals', { sign: sign(phone) });
  assert.equal(alerts.status, 200);
  assert.ok(alerts.data.signals.every((s) => s.type === 'alert'));
});

test('pairing pending queue: issued and pending_approval listed for IP admin only', async (t) => {
  const { base, backend } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);
  const phone = newPhone('phone-alice');
  const issued = await issuePairingCode(base, apiKey);

  // Issued but not redeemed: listed with state 'issued', no device yet.
  const beforeRedeem = await req(base, 'GET', '/api/pairing/pending', { token: apiKey });
  assert.equal(beforeRedeem.status, 200, JSON.stringify(beforeRedeem.data));
  assert.equal(beforeRedeem.data.pending.length, 1);
  assert.deepEqual(beforeRedeem.data.pending[0], {
    pairing_id: issued.pairing_id, device_id: null, device_name: null,
    ip_name: 'Shop', developer_id: 'alice', developer_name: 'Alice',
    role: 'developer', app_id: null, kind: null,
    kinds: ['authenticator', 'ide'],
    redeemable_kinds: ['authenticator', 'ide'],
    redeemed_kinds: [], remaining_kinds: ['authenticator', 'ide'],
    desktop_fingerprint: null,
    fingerprint: null,
    grants: [
      { area: 'src/payments/**', access: 'edit' },
      { area: 'src/reports', access: 'read-only' },
    ],
    expires_at: issued.expires_at,
    created_at: beforeRedeem.data.pending[0].created_at,
    state: 'issued', can_decide: false,
  });
  assert.ok(beforeRedeem.data.pending[0].created_at);

  // No credentials, and another workspace's key, see nothing.
  assert.equal((await req(base, 'GET', '/api/pairing/pending', {})).status, 401);
  const other = await createWorkspace(base, op);
  const otherPending = await req(base, 'GET', '/api/pairing/pending', { token: other.apiKey });
  assert.equal(otherPending.status, 200);
  assert.deepEqual(otherPending.data.pending, []);

  // After redeem: pending_approval with the phone's fingerprint, so the
  // IP admin can compare it against the phone screen before approving.
  assert.equal((await redeem(base, issued.code, phone)).status, 201);
  const waiting = await req(base, 'GET', '/api/pairing/pending', { token: apiKey });
  assert.equal(waiting.data.pending.length, 1);
  const entry = waiting.data.pending[0];
  assert.equal(entry.state, 'pending_approval');
  assert.equal(entry.device_id, phone.deviceId);
  assert.equal(entry.device_name, 'Alice phone');
  assert.equal(entry.fingerprint, phoneFingerprint(phone));
  assert.equal(entry.can_decide, true);
  assert.equal(entry.developer_name, 'Alice');

  // The pending phone itself cannot list the queue.
  assert.equal((await req(base, 'GET', '/api/pairing/pending', { sign: sign(phone) })).status, 403);

  // An ip_admin device can, with no workspace key.
  const adminKeys = await addDevice(base, apiKey, 'desktop-admin', 'ip-admin', 'ip_admin');
  const adminView = await req(base, 'GET', '/api/pairing/pending', {
    sign: { deviceId: 'desktop-admin', signingPrivateKey: adminKeys.signingKeys.privateKey },
  });
  assert.equal(adminView.status, 200, JSON.stringify(adminView.data));
  assert.equal(adminView.data.pending[0].pairing_id, issued.pairing_id);

  // An expired issued code drops out of the queue.
  const expiring = await issuePairingCode(base, apiKey, { developer_id: 'bob' });
  backend.db.prepare('UPDATE pairing_codes SET expires_at = ? WHERE id = ?')
    .run(new Date(Date.now() - 1000).toISOString(), expiring.pairing_id);
  const afterExpiry = await req(base, 'GET', '/api/pairing/pending', { token: apiKey });
  assert.deepEqual(afterExpiry.data.pending.map((p) => p.pairing_id), [issued.pairing_id]);

  // After approval the phone leaves the queue; the same code's
  // IDE slot is still redeemable until expiry, shown as an
  // 'issued' entry with remaining_kinds ['ide']. The now-active
  // phone still cannot list the queue — even with the workspace key.
  const approved = await req(base, 'POST', `/api/pairing/${issued.pairing_id}/approve`, {
    token: apiKey, body: {},
  });
  assert.equal(approved.status, 200);
  const afterApprove = await req(base, 'GET', '/api/pairing/pending', { token: apiKey });
  assert.equal(afterApprove.data.pending.length, 1);
  assert.equal(afterApprove.data.pending[0].state, 'issued');
  assert.equal(afterApprove.data.pending[0].can_decide, false);
  assert.equal(afterApprove.data.pending[0].fingerprint, null);
  assert.deepEqual(afterApprove.data.pending[0].redeemed_kinds, ['authenticator']);
  assert.deepEqual(afterApprove.data.pending[0].remaining_kinds, ['ide']);
  const phoneList = await req(base, 'GET', '/api/pairing/pending', { sign: sign(phone) });
  assert.equal(phoneList.status, 403);
  assert.equal(phoneList.data.error.code, 'ROLE_DENIED');
  const phoneWithKey = await req(base, 'GET', '/api/pairing/pending', {
    token: apiKey, sign: sign(phone),
  });
  assert.equal(phoneWithKey.status, 403);
  assert.equal(phoneWithKey.data.error.code, 'ROLE_DENIED');
});

test('pairing codes: reuse, expiry, unknown, and self-typed developer all refused', async (t) => {
  const { base, backend } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);

  const unknown = await redeem(base, 'AAAA-AAAA-AAAA', newPhone('phone-x'));
  assert.equal(unknown.status, 404);
  assert.equal(unknown.data.error.code, 'PAIRING_CODE_INVALID');

  // Self-typed developer that disagrees with the pairing record: refused,
  // and the code is not burned by the refused attempt.
  const issued = await issuePairingCode(base, apiKey);
  const phone = newPhone('phone-alice');
  const mismatch = await redeem(base, issued.code, phone, { developer_id: 'mallory' });
  assert.equal(mismatch.status, 403);
  assert.equal(mismatch.data.error.code, 'DEVELOPER_MISMATCH');
  const ok = await redeem(base, issued.code, phone);
  assert.equal(ok.status, 201);
  assert.equal(ok.data.developer_id, 'alice', 'identity comes from the pairing record');

  // Single-use: the same code never redeems twice.
  const reuse = await redeem(base, issued.code, newPhone('phone-other'));
  assert.equal(reuse.status, 409);
  assert.equal(reuse.data.error.code, 'PAIRING_CODE_USED');

  // Expired code: refused 410.
  const expiring = await issuePairingCode(base, apiKey, { ttl_minutes: 1 });
  backend.db.prepare('UPDATE pairing_codes SET expires_at = ? WHERE id = ?')
    .run(new Date(Date.now() - 1000).toISOString(), expiring.pairing_id);
  const expired = await redeem(base, expiring.code, newPhone('phone-late'));
  assert.equal(expired.status, 410);
  assert.equal(expired.data.error.code, 'PAIRING_CODE_EXPIRED');

  // TTL over the 60-minute cap and ip_admin via pairing are refused at issue.
  const longTtl = await req(base, 'POST', '/api/pairing-codes', {
    token: apiKey,
    body: { ip_name: 'Shop', developer_id: 'alice', role: 'developer', grants: [], ttl_minutes: 61 },
  });
  assert.equal(longTtl.status, 400);
  const adminRole = await req(base, 'POST', '/api/pairing-codes', {
    token: apiKey,
    body: { ip_name: 'Shop', developer_id: 'alice', role: 'ip_admin', grants: [], ttl_minutes: 15 },
  });
  assert.equal(adminRole.status, 400);
});

test('pairing reject: device stays inactive, no grants, no tokens', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);
  const phone = newPhone('phone-rejected');
  const issued = await issuePairingCode(base, apiKey);
  assert.equal((await redeem(base, issued.code, phone)).status, 201);

  const rejected = await req(base, 'POST', `/api/pairing/${issued.pairing_id}/reject`, {
    token: apiKey, body: {},
  });
  assert.equal(rejected.status, 200);
  assert.equal(rejected.data.state, 'rejected');

  const status = await req(base, 'GET', `/api/pairing/${issued.pairing_id}/status`, { sign: sign(phone) });
  assert.equal(status.data.state, 'rejected');
  const grants = await req(base, 'GET', '/api/devices/me/grants', { sign: sign(phone) });
  assert.equal(grants.status, 403);
  assert.equal(grants.data.error.code, 'DEVICE_REJECTED');
  assert.equal((await phoneToken(base, phone)).status, 403);

  // Deciding twice is refused.
  const again = await req(base, 'POST', `/api/pairing/${issued.pairing_id}/approve`, {
    token: apiKey, body: {},
  });
  assert.equal(again.status, 409);
});

test('app code issue: folder named at issue is ignored, grant checked at verify', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);
  const phone = newPhone('phone-alice');
  await pairAndApprove(base, apiKey, phone);
  const ideKeys = await addDevice(base, apiKey, 'ide-alice', 'alice');
  const ide = { deviceId: 'ide-alice', signingKeys: ideKeys.signingKeys };
  const verify = (code, area, action = 'unlock') => req(base, 'POST', '/api/tokens/verify-code', {
    sign: sign(ide),
    body: { device_id: ide.deviceId, app_id: 'shop', area, action, code },
  });
  const codeOf = (res) => verifyPacket(
    res.data.tokenPacket, phone.deviceKeys.privateKey).claims.displayCode;

  // Naming an ungranted folder at issue does not refuse or narrow
  // the app code; opening that folder at verify is refused, and
  // the refusal does not burn the code.
  const ungranted = await phoneToken(base, phone, { area: 'src/billing' });
  assert.equal(ungranted.status, 201, JSON.stringify(ungranted.data));
  assert.equal(ungranted.data.scope, 'app');
  assert.equal(ungranted.data.area, '__app__');
  const denied = await verify(codeOf(ungranted), 'src/billing');
  assert.equal(denied.status, 403);
  assert.equal(denied.data.error.code, 'GRANT_DENIED');
  const opened = await verify(codeOf(ungranted), 'src/payments/checkout');
  assert.equal(opened.status, 200, JSON.stringify(opened.data));
  assert.deepEqual(opened.data.granted_folders, [
    { area: 'src/payments/**', access: 'edit', app_id: 'shop' },
    { area: 'src/reports', access: 'read-only', app_id: 'shop' },
  ]);

  // Prefix grant must not match a sibling folder at verify.
  const sibling = await phoneToken(base, phone, { area: 'src/payments-evil' });
  assert.equal(sibling.status, 201, JSON.stringify(sibling.data));
  const siblingDenied = await verify(codeOf(sibling), 'src/payments-evil');
  assert.equal(siblingDenied.status, 403, 'prefix grant must not match a sibling folder');
  assert.equal(siblingDenied.data.error.code, 'GRANT_DENIED');
  assert.equal((await verify(codeOf(sibling), 'src/payments/checkout')).status, 200);

  // Read-only grant: edit refused at verify (not burned), read opens.
  const readOnly = await phoneToken(base, phone, { area: 'src/reports', action: 'edit' });
  assert.equal(readOnly.status, 201, JSON.stringify(readOnly.data));
  const editDenied = await verify(codeOf(readOnly), 'src/reports', 'edit');
  assert.equal(editDenied.status, 403);
  assert.equal(editDenied.data.error.code, 'GRANT_DENIED');
  assert.equal((await verify(codeOf(readOnly), 'src/reports', 'read')).status, 200);

  const editSubfolder = await phoneToken(base, phone, { area: 'src/payments/refunds', action: 'edit' });
  assert.equal(editSubfolder.status, 201, JSON.stringify(editSubfolder.data));
  const packet = verifyPacket(editSubfolder.data.tokenPacket, phone.deviceKeys.privateKey);
  assert.equal(packet.claims.scope, 'app');
  assert.equal(packet.claims.area, '__app__');
  assert.equal(packet.claims.action, 'unlock');
  assert.match(packet.claims.displayCode, /^\d{6}$/);
  assert.equal(editSubfolder.data.displayCode, undefined, 'display code never leaves in plain text');

  // The phone cannot widen its own grants or issue pairing codes.
  const selfGrant = await req(base, 'POST', '/api/grants', {
    sign: sign(phone),
    body: { device_id: phone.deviceId, area: 'src/billing', access: 'edit' },
  });
  assert.equal(selfGrant.status, 403);
  assert.equal(selfGrant.data.error.code, 'ROLE_DENIED');
  const selfPairing = await req(base, 'POST', '/api/pairing-codes', {
    sign: sign(phone),
    body: { ip_name: 'Shop', developer_id: 'mallory', role: 'senior', grants: [], ttl_minutes: 15 },
  });
  assert.equal(selfPairing.status, 403);
  assert.equal(selfPairing.data.error.code, 'ROLE_DENIED');
});

test('grants edit by IP admin only: POST and DELETE change what the app code can open', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);
  const phone = newPhone('phone-alice');
  await pairAndApprove(base, apiKey, phone);
  const ideKeys = await addDevice(base, apiKey, 'ide-alice', 'alice');
  const ide = { deviceId: 'ide-alice', signingKeys: ideKeys.signingKeys };
  const verifyBilling = (code) => req(base, 'POST', '/api/tokens/verify-code', {
    sign: sign(ide),
    body: {
      device_id: ide.deviceId, app_id: 'shop',
      area: 'src/billing', action: 'edit', code,
    },
  });
  const codeOf = (res) => verifyPacket(
    res.data.tokenPacket, phone.deviceKeys.privateKey).claims.displayCode;

  // The app code issues (Alice holds other grants for the app) but
  // cannot open billing until the IP admin grants it; the grant is
  // checked at verify, so the same code opens it once granted.
  const issued = await phoneToken(base, phone, { area: 'src/billing', action: 'edit' });
  assert.equal(issued.status, 201, JSON.stringify(issued.data));
  assert.equal((await verifyBilling(codeOf(issued))).status, 403);
  const added = await req(base, 'POST', '/api/grants', {
    token: apiKey,
    body: { device_id: phone.deviceId, area: 'src/billing', access: 'edit' },
  });
  assert.equal(added.status, 201, JSON.stringify(added.data));
  assert.equal((await verifyBilling(codeOf(issued))).status, 200);

  const removed = await req(base, 'DELETE', '/api/grants', {
    token: apiKey,
    body: { device_id: phone.deviceId, area: 'src/billing' },
  });
  assert.equal(removed.status, 200, JSON.stringify(removed.data));
  assert.equal(removed.data.deleted, true);
  const fresh = await phoneToken(base, phone, { area: 'src/billing', action: 'edit' });
  assert.equal(fresh.status, 201, JSON.stringify(fresh.data));
  const deniedAgain = await verifyBilling(codeOf(fresh));
  assert.equal(deniedAgain.status, 403);
  assert.equal(deniedAgain.data.error.code, 'GRANT_DENIED');
});

test('ip_admin device can issue and approve pairing with no workspace key', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { workspace, apiKey } = await createWorkspace(base, op);
  await req(base, 'POST', '/api/apps', { token: apiKey, body: { appId: 'shop', label: 'Shop' } });
  const adminKeys = await addDevice(base, apiKey, 'desktop-admin', 'ip-admin', 'ip_admin');
  const admin = { deviceId: 'desktop-admin', signingKeys: adminKeys.signingKeys };

  const issued = await req(base, 'POST', '/api/pairing-codes', {
    sign: sign(admin),
    body: {
      ip_name: 'Shop', developer_id: 'alice', role: 'developer',
      grants: [{ area: 'src/**', access: 'edit' }], ttl_minutes: 15,
    },
  });
  assert.equal(issued.status, 201, JSON.stringify(issued.data));
  const phone = newPhone('phone-alice');
  assert.equal((await redeem(base, issued.data.code, phone)).status, 201);
  const approved = await req(base, 'POST', `/api/pairing/${issued.data.pairing_id}/approve`, {
    sign: sign(admin), body: {},
  });
  assert.equal(approved.status, 200, JSON.stringify(approved.data));
  assert.equal(approved.data.state, 'active');
  assert.ok(workspace.id);
});

test('role enforcement: phone revokes only itself; developer cannot senior-approve', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { apiKey, signingKeys } = await setupWorkspaceAppDevice(base, op);
  const phone = newPhone('phone-alice');
  await pairAndApprove(base, apiKey, phone);

  const revokeOther = await req(base, 'POST', '/api/devices/dev-senior/revoke', {
    sign: sign(phone), body: {},
  });
  assert.equal(revokeOther.status, 403);
  assert.equal(revokeOther.data.error.code, 'ROLE_DENIED');

  // Alice submits from her desktop device; neither her phone nor her
  // developer-role desktop may senior-pass it. A different developer's
  // desktop device also may not: senior pass is a role.
  const submit = await req(base, 'POST', '/api/signals', {
    token: apiKey,
    body: { type: 'submit', appId: 'shop', submissionId: 'sub-role', actorId: 'alice', diffHash: 'd1', baseHash: 'b1' },
  });
  assert.equal(submit.status, 201, JSON.stringify(submit.data));
  const bobKeys = await addDevice(base, apiKey, 'dev-bob', 'bob');
  const bobPass = await req(base, 'POST', '/api/signals', {
    token: apiKey,
    sign: { deviceId: 'dev-bob', signingPrivateKey: bobKeys.signingKeys.privateKey },
    body: { type: 'senior_pass', appId: 'shop', submissionId: 'sub-role', approverId: 'bob', diffHash: 'd1', baseHash: 'b1' },
  });
  assert.equal(bobPass.status, 403);
  assert.equal(bobPass.data.error.code, 'ROLE_DENIED');
  const phonePass = await req(base, 'POST', '/api/signals', {
    token: apiKey, sign: sign(phone),
    body: { type: 'senior_pass', appId: 'shop', submissionId: 'sub-role', approverId: 'alice', diffHash: 'd1', baseHash: 'b1' },
  });
  assert.equal(phonePass.status, 403);
  assert.equal(phonePass.data.error.code, 'ROLE_DENIED');

  // The senior desktop device still passes, as before.
  const seniorPass = await req(base, 'POST', '/api/signals', {
    token: apiKey,
    body: { type: 'senior_pass', appId: 'shop', submissionId: 'sub-role', approverId: 'senior-1', diffHash: 'd1', baseHash: 'b1' },
  });
  assert.equal(seniorPass.status, 201, JSON.stringify(seniorPass.data));

  // Self-revoke works device-signed, and then the phone is dead.
  const selfRevoke = await req(base, 'POST', `/api/devices/${phone.deviceId}/revoke`, {
    sign: sign(phone), body: {},
  });
  assert.equal(selfRevoke.status, 200, JSON.stringify(selfRevoke.data));
  assert.equal(selfRevoke.data.device.state, 'revoked');
  assert.equal((await req(base, 'GET', '/api/devices/me/grants', { sign: sign(phone) })).status, 403);
  assert.ok(signingKeys.privateKey);
});

test('6-digit verify-code: app code burns once, replay and ungranted folder refused', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);
  const phone = newPhone('phone-alice');
  await pairAndApprove(base, apiKey, phone);
  // Alice's IDE device: same developer, desktop kind.
  const ideKeys = await addDevice(base, apiKey, 'ide-alice', 'alice');
  const ide = { deviceId: 'ide-alice', signingKeys: ideKeys.signingKeys };

  const issued = await phoneToken(base, phone, { area: 'src/payments/checkout', action: 'unlock' });
  assert.equal(issued.status, 201);
  const { claims } = verifyPacket(issued.data.tokenPacket, phone.deviceKeys.privateKey);
  assert.equal(claims.scope, 'app');
  assert.equal(claims.area, '__app__');
  const code = claims.displayCode;

  // Ungranted folder refused without burning; a different granted
  // folder than the one named at issue then opens on the same code.
  const ungranted = await req(base, 'POST', '/api/tokens/verify-code', {
    sign: sign(ide),
    body: { device_id: 'ide-alice', app_id: 'shop', area: 'src/billing', action: 'unlock', code },
  });
  assert.equal(ungranted.status, 403);
  assert.equal(ungranted.data.ok, false);
  assert.equal(ungranted.data.error.code, 'GRANT_DENIED');

  const verified = await req(base, 'POST', '/api/tokens/verify-code', {
    sign: sign(ide),
    body: { device_id: 'ide-alice', app_id: 'shop', area: 'src/reports', action: 'unlock', code },
  });
  assert.equal(verified.status, 200, JSON.stringify(verified.data));
  assert.deepEqual(verified.data, {
    ok: true, scope: 'app', app_id: 'shop', developer_id: 'alice',
    device_id: 'ide-alice', area: 'src/reports', action: 'unlock',
    granted_folders: [
      { area: 'src/payments/**', access: 'edit', app_id: 'shop' },
      { area: 'src/reports', access: 'read-only', app_id: 'shop' },
    ],
  });

  const replay = await req(base, 'POST', '/api/tokens/verify-code', {
    sign: sign(ide),
    body: { device_id: 'ide-alice', app_id: 'shop', area: 'src/payments/checkout', action: 'unlock', code },
  });
  assert.equal(replay.status, 409);
  assert.equal(replay.data.error.code, 'CODE_REPLAY');

  // Another developer's device cannot spend Alice's code.
  const second = await phoneToken(base, phone, { area: 'src/payments/checkout', action: 'unlock' });
  const code2 = verifyPacket(second.data.tokenPacket, phone.deviceKeys.privateKey).claims.displayCode;
  const bobKeys = await addDevice(base, apiKey, 'ide-bob', 'bob');
  const bobTry = await req(base, 'POST', '/api/tokens/verify-code', {
    sign: { deviceId: 'ide-bob', signingPrivateKey: bobKeys.signingKeys.privateKey },
    body: { device_id: 'ide-bob', app_id: 'shop', area: 'src/payments/checkout', action: 'unlock', code: code2 },
  });
  assert.equal(bobTry.status, 403);
  assert.equal(bobTry.data.ok, false);
});

test('6-digit verify-code: 2 wrong attempts lock verification for 5 minutes, then a new code verifies', async (t) => {
  const { base, backend } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);
  const phone = newPhone('phone-alice');
  await pairAndApprove(base, apiKey, phone);

  const issued = await phoneToken(base, phone);
  const code = verifyPacket(issued.data.tokenPacket, phone.deviceKeys.privateKey).claims.displayCode;
  const wrong = code === '000000' ? '000001' : '000000';
  const verifyWith = (candidate) => req(base, 'POST', '/api/tokens/verify-code', {
    token: apiKey,
    body: { device_id: phone.deviceId, app_id: 'shop', area: 'src/payments/checkout', action: 'unlock', code: candidate },
  });
  // Attempt 1: refused, 1 attempt remaining, no lock yet.
  const first = await verifyWith(wrong);
  assert.equal(first.status, 403, JSON.stringify(first.data));
  assert.equal(first.data.error.code, 'CODE_INVALID');
  assert.equal(first.data.attempts_remaining, 1);
  // Attempt 2: locked for 5 minutes, persisted with locked_until
  // and retry_after_seconds.
  const beforeLock = Date.now();
  const second = await verifyWith(wrong);
  assert.equal(second.status, 403, JSON.stringify(second.data));
  assert.equal(second.data.error.code, 'CODE_LOCKED');
  assert.equal(second.data.attempts_remaining, 0);
  assert.ok(second.data.retry_after_seconds > 290
    && second.data.retry_after_seconds <= 300,
  JSON.stringify(second.data));
  const lockedUntil = Date.parse(second.data.locked_until);
  assert.ok(lockedUntil >= beforeLock + 290 * 1000
    && lockedUntil <= Date.now() + 300 * 1000);
  const lockRow = backend.db.prepare(
    'SELECT * FROM code_locks WHERE developer_id = ?').get('alice');
  assert.equal(lockRow.locked_until, second.data.locked_until);
  // Even the correct code is refused during the lock, with the
  // remaining seconds, and is not burned/counted.
  const correctDuringLock = await verifyWith(code);
  assert.equal(correctDuringLock.status, 403);
  assert.equal(correctDuringLock.data.error.code, 'CODE_LOCKED');
  assert.ok(correctDuringLock.data.retry_after_seconds > 0
    && correctDuringLock.data.retry_after_seconds <= 300);
  assert.equal(correctDuringLock.data.locked_until, second.data.locked_until);
  // After the 5 minutes pass (lock_until moved into the past, as
  // time passing would), a NEW code verifies again.
  backend.db.prepare(
    "UPDATE code_locks SET locked_until = ? WHERE developer_id = 'alice'")
    .run(new Date(Date.now() - 1000).toISOString());
  const reissued = await phoneToken(base, phone);
  const newCode = verifyPacket(
    reissued.data.tokenPacket, phone.deviceKeys.privateKey).claims.displayCode;
  const verified = await verifyWith(newCode);
  assert.equal(verified.status, 200, JSON.stringify(verified.data));
  assert.equal(verified.data.ok, true);
});

test('secrets at rest: pairing code and display code are hash-only in the database', async (t) => {
  const { base, backend } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);
  const phone = newPhone('phone-alice');
  const { issued } = await pairAndApprove(base, apiKey, phone);
  const token = await phoneToken(base, phone);
  assert.equal(token.status, 201);
  const displayCode = verifyPacket(token.data.tokenPacket, phone.deviceKeys.privateKey).claims.displayCode;

  const tables = backend.db.prepare(
    "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").all();
  let dump = '';
  for (const { name } of tables) {
    dump += JSON.stringify(backend.db.prepare(`SELECT * FROM "${name}"`).all());
  }
  assert.ok(!dump.includes(issued.code), 'grouped pairing code must not be stored');
  assert.ok(!dump.includes(issued.code.replace(/-/g, '')), 'raw pairing code must not be stored');
  const pairingRow = backend.db.prepare('SELECT * FROM pairing_codes WHERE id = ?').get(issued.pairing_id);
  assert.match(pairingRow.code_hash, /^[0-9a-f]{64}$/);
  const tokenRow = backend.db.prepare('SELECT * FROM tokens WHERE token_hash = ?').get(token.data.tokenHash);
  assert.match(tokenRow.code_hash, /^[0-9a-f]{64}$/);
  assert.ok(!JSON.stringify(tokenRow).includes(`"${displayCode}"`),
    'display code digits must not be stored on the token row');
});


// ---- DEV LAN: local phone-pairing test on the same Wi-Fi ----
// Default dev stays loopback (a phone cannot reach 127.0.0.1 on the
// PC; that address is the phone itself). DEV LAN is the explicit
// devMode-only opt-in that binds 0.0.0.0 so the phone can pair.

function devBackend(t, options) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'backend-devlan-'));
  const backend = createBackend({
    dbPath: path.join(dir, 'backend.db'), dataDir: dir, testingFree: true,
    adminPassword: 'test-admin-password', signerPassphrase: 'test-signer-passphrase',
    ...options,
  });
  t.after(async () => {
    await backend.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return backend;
}

test('dev LAN without dev mode is refused (options and env), never production', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'backend-devlan-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const strong = {
    dbPath: path.join(dir, 'backend.db'), dataDir: dir,
    adminPassword: 'a-strong-admin-password',
    signerPassphrase: 'a-strong-signer-passphrase',
  };
  // Explicit option, production secrets present: still refused.
  assert.throws(
    () => createBackend({ ...strong, devMode: false, devLan: true }),
    /PANGOLINE_DEV_LAN requires PANGOLINE_DEV_MODE=1.*never public\/production/);
  // Env opt-in without dev mode: refused the same way.
  const savedDevMode = process.env.PANGOLINE_DEV_MODE;
  const savedDevLan = process.env.PANGOLINE_DEV_LAN;
  process.env.PANGOLINE_DEV_LAN = '1';
  delete process.env.PANGOLINE_DEV_MODE;
  try {
    assert.throws(() => createBackend(strong),
      /PANGOLINE_DEV_LAN requires PANGOLINE_DEV_MODE=1/);
    // An explicit devLan:false option overrides the env and starts
    // as ordinary production (loopback default bind).
    const backend = createBackend({ ...strong, devLan: false });
    t.after(async () => { await backend.close(); });
    assert.equal(backend.config.devMode, false);
    assert.equal(backend.config.devLan, false);
    const address = await backend.listen(0);
    assert.equal(address.address, '127.0.0.1');
  } finally {
    if (savedDevMode === undefined) delete process.env.PANGOLINE_DEV_MODE;
    else process.env.PANGOLINE_DEV_MODE = savedDevMode;
    if (savedDevLan === undefined) delete process.env.PANGOLINE_DEV_LAN;
    else process.env.PANGOLINE_DEV_LAN = savedDevLan;
  }
});

test('dev LAN binds 0.0.0.0 and answers pairing routes on the LAN address', async (t) => {
  const backend = devBackend(t, { devMode: true, devLan: true });
  assert.equal(backend.config.devMode, true);
  assert.equal(backend.config.devLan, true);
  // Even a loopback host argument cannot narrow DEV LAN back: the
  // phone needs the LAN bind. Ephemeral port for the test.
  const address = await backend.listen(0, '127.0.0.1');
  assert.equal(address.address, '0.0.0.0', 'devMode + devLan binds all interfaces');

  const loopback = await fetch(`http://127.0.0.1:${address.port}/health`);
  assert.equal(loopback.status, 200);
  assert.deepEqual(await loopback.json(), { ok: true });

  // Fetch through a real private LAN interface address when the
  // machine has one (the phone's view on home Wi-Fi); otherwise the
  // 0.0.0.0 bind assertion above is the proof. Non-private
  // interfaces (VM/NAT/proxy addresses) are not the phone scenario
  // and may not accept self-connections.
  const lanIp = Object.values(os.networkInterfaces()).flat()
    .find((entry) => entry && !entry.internal && entry.family === 'IPv4'
      && isPrivateIPv4(entry.address))?.address;
  if (lanIp) {
    const health = await fetch(`http://${lanIp}:${address.port}/health`);
    assert.equal(health.status, 200, `health via LAN address ${lanIp}`);
    assert.deepEqual(await health.json(), { ok: true });
    // Pairing redeem over the LAN address answers with the plain
    // error code (unknown code here), exactly as on loopback.
    const redeemRes = await fetch(`http://${lanIp}:${address.port}/api/pairing/redeem`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ code: 'AAAA-AAAA-AAAA' }),
    });
    assert.equal(redeemRes.status, 404);
    assert.equal((await redeemRes.json()).error.code, 'PAIRING_CODE_INVALID');
    // The pending queue stays IP-admin-only on the LAN too.
    const pending = await fetch(`http://${lanIp}:${address.port}/api/pairing/pending`);
    assert.equal(pending.status, 401);
  }
});

test('default dev mode stays loopback-only; LAN URLs list private IPv4 only', async (t) => {
  const backend = devBackend(t, { devMode: true });
  assert.equal(backend.config.devLan, false);
  const address = await backend.listen(0, '0.0.0.0');
  assert.equal(address.address, '127.0.0.1',
    'default dev binds loopback whatever host is requested');

  // Printed phone-pairing URLs: private IPv4, external interfaces,
  // deduped, home Wi-Fi first; loopback/public/IPv6/internal excluded.
  assert.equal(isPrivateIPv4('192.168.1.20'), true);
  assert.equal(isPrivateIPv4('10.0.0.5'), true);
  assert.equal(isPrivateIPv4('172.31.0.9'), true);
  assert.equal(isPrivateIPv4('172.32.0.9'), false);
  assert.equal(isPrivateIPv4('127.0.0.1'), false);
  assert.equal(isPrivateIPv4('8.8.8.8'), false);
  const urls = lanUrls(8787, {
    WiFi: [
      { address: '10.0.0.5', family: 'IPv4', internal: false },
      { address: '192.168.1.20', family: 'IPv4', internal: false },
      { address: '192.168.1.20', family: 'IPv4', internal: false },
      { address: 'fe80::1', family: 'IPv6', internal: false },
    ],
    Ethernet: [
      { address: '172.16.0.9', family: 'IPv4', internal: false },
      { address: '172.32.0.9', family: 'IPv4', internal: false },
      { address: '8.8.8.8', family: 'IPv4', internal: false },
      { address: '192.168.99.1', family: 'IPv4', internal: true },
    ],
    lo: [{ address: '127.0.0.1', family: 'IPv4', internal: true }],
  });
  assert.deepEqual(urls, [
    'http://192.168.1.20:8787',
    'http://10.0.0.5:8787',
    'http://172.16.0.9:8787',
  ]);
  assert.deepEqual(lanUrls(8787, {}), []);
});
