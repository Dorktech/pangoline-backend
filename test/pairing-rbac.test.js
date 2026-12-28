'use strict';
/**
 * Unified developer pairing + RBAC matrix.
 *
 * One pairing code (no kind selector at issue) redeems at most
 * one authenticator and one IDE for the same developer, role,
 * grants and app; grants are stored per developer+app and are
 * identical on both devices. Roles: ip_admin issues pairing,
 * edits grants, approves pairing, revokes, publishes and manages
 * the workspace; senior approves/rejects the queue, views
 * devices/activity and submits own, but cannot issue pairing,
 * edit grants, revoke others or publish; developer requests the
 * phone code, verifies it in the IDE, submits own granted work
 * and heartbeats. Security Test: ip_admin and senior run and see
 * all workspace runs, developer runs and sees only own runs,
 * authenticator phones neither run nor read; every run is logged
 * with its actor. A signed
 * device is judged by its own role even with the workspace key;
 * the key alone is the legacy IP-admin Desktop.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const {
  start, req, operatorToken, createWorkspace, addDevice,
} = require('./helpers');
const {
  generateDeviceKeyPair, generateDeviceSigningKeyPair, verifyPacket,
} = require('../src/server');

const sign = (device) => ({
  deviceId: device.deviceId, signingPrivateKey: device.signingKeys.privateKey,
});
function newDevice(deviceId) {
  return {
    deviceId,
    deviceKeys: generateDeviceKeyPair(),
    signingKeys: generateDeviceSigningKeyPair(),
  };
}
async function setup(t) {
  const { base, backend } = await start(t);
  const op = await operatorToken(base);
  const { workspace, apiKey } = await createWorkspace(base, op);
  for (const appId of ['shop', 'other-app']) {
    const app = await req(base, 'POST', '/api/apps', {
      token: apiKey, body: { appId, label: appId },
    });
    assert.equal(app.status, 201, JSON.stringify(app.data));
  }
  const adminKeys = await addDevice(base, apiKey, 'desktop-admin', 'ip-admin', 'ip_admin');
  const admin = { deviceId: 'desktop-admin', signingKeys: adminKeys.signingKeys };
  return { base, backend, op, workspace, apiKey, admin };
}
async function issue(base, apiKey, overrides = {}) {
  const res = await req(base, 'POST', '/api/pairing-codes', {
    token: apiKey,
    body: {
      ip_name: 'Shop', developer_id: 'alice', developer_name: 'Alice',
      role: 'developer', app_id: 'shop',
      grants: [{ area: 'src/payments/**', access: 'edit' }],
      ttl_minutes: 15, ...overrides,
    },
  });
  assert.equal(res.status, 201, JSON.stringify(res.data));
  return res.data;
}
function redeem(base, code, device, kind, overrides = {}) {
  return req(base, 'POST', '/api/pairing/redeem', {
    body: {
      code, device_id: device.deviceId, device_name: device.deviceId, kind,
      x25519_public_key: device.deviceKeys.publicKey,
      ed25519_public_key: device.signingKeys.publicKey, ...overrides,
    },
  });
}
async function approve(base, apiKey, pairingId) {
  const res = await req(base, 'POST', `/api/pairing/${pairingId}/approve`, {
    token: apiKey, body: {},
  });
  assert.equal(res.status, 200, JSON.stringify(res.data));
  return res.data;
}
async function pairUnified(ctx, developerId, role, grants, appId = 'shop') {
  const phone = newDevice(`phone-${developerId}`);
  const ide = newDevice(`ide-${developerId}`);
  const issued = await issue(ctx.base, ctx.apiKey, {
    developer_id: developerId, developer_name: developerId,
    role, app_id: appId, grants,
  });
  assert.equal((await redeem(ctx.base, issued.code, phone, 'authenticator')).status, 201);
  assert.equal((await redeem(ctx.base, issued.code, ide, 'ide')).status, 201);
  await approve(ctx.base, ctx.apiKey, issued.pairing_id);
  return { phone, ide, issued };
}
function phoneCode(ctx, phone, overrides = {}) {
  return req(ctx.base, 'POST', '/api/tokens/request', {
    sign: sign(phone),
    body: {
      app_id: 'shop', action: 'unlock', area: 'src/payments/checkout',
      device_id: phone.deviceId, ttl_sec: 30, ...overrides,
    },
  });
}

test('unified pairing: one code, no kind selector, phone + IDE same developer/role/grants/app', async (t) => {
  const ctx = await setup(t);
  const { base, apiKey, backend } = ctx;
  const issued = await issue(base, apiKey);
  // No kind was sent or required; both kinds are redeemable.
  assert.equal(issued.kind, null);
  assert.deepEqual(issued.kinds, ['authenticator', 'ide']);
  assert.deepEqual(issued.remaining_kinds, ['authenticator', 'ide']);
  assert.equal(issued.app_id, 'shop');
  assert.ok(issued.permissions.includes('code.request'));
  assert.ok(!issued.permissions.includes('publish'));

  const ide = newDevice('ide-alice');
  const phone = newDevice('phone-alice');
  // IDE first, then phone: order does not matter.
  const ideRedeem = await redeem(base, issued.code, ide, 'ide');
  assert.equal(ideRedeem.status, 201, JSON.stringify(ideRedeem.data));
  assert.equal(ideRedeem.data.kind, 'ide');
  assert.equal(ideRedeem.data.developer_id, 'alice');
  assert.deepEqual(ideRedeem.data.remaining_kinds, ['authenticator']);
  const phoneRedeem = await redeem(base, issued.code, phone, 'authenticator');
  assert.equal(phoneRedeem.status, 201, JSON.stringify(phoneRedeem.data));
  assert.equal(phoneRedeem.data.kind, 'authenticator');
  assert.deepEqual(phoneRedeem.data.grants, ideRedeem.data.grants);
  assert.deepEqual(phoneRedeem.data.remaining_kinds, []);

  // Second redeem of either kind is a replay, refused.
  for (const kind of ['ide', 'authenticator']) {
    const replay = await redeem(base, issued.code, newDevice(`extra-${kind}`), kind);
    assert.equal(replay.status, 409, kind);
    assert.equal(replay.data.error.code, 'PAIRING_CODE_USED');
  }

  // One approval activates both waiting devices with the same grants.
  const approved = await approve(base, apiKey, issued.pairing_id);
  assert.equal(approved.devices.length, 2);
  assert.deepEqual(approved.synced_device_ids.sort(), ['ide-alice', 'phone-alice']);
  const phoneGrants = await req(base, 'GET', '/api/devices/me/grants', { sign: sign(phone) });
  const ideGrants = await req(base, 'GET', '/api/devices/me/grants', { sign: sign(ide) });
  assert.deepEqual(phoneGrants.data.grants, [{ area: 'src/payments/**', access: 'edit', app_id: 'shop' }]);
  assert.deepEqual(ideGrants.data.grants, phoneGrants.data.grants);
  assert.equal(phoneGrants.data.role, 'developer');
  assert.equal(ideGrants.data.role, 'developer');

  // Grants are stored per developer+app, not per device.
  const rows = backend.db.prepare(
    'SELECT * FROM developer_grants WHERE developer_id = ?').all('alice');
  assert.equal(rows.length, 1);
  assert.equal(rows[0].app_id, 'shop');
  assert.equal(rows[0].area, 'src/payments/**');

  // Phone 30-second code is the connection; the IDE validates
  // code + developer + grants through the backend and opens.
  const issuedCode = await phoneCode(ctx, phone);
  assert.equal(issuedCode.status, 201, JSON.stringify(issuedCode.data));
  assert.equal(issuedCode.data.ttl_sec, 30);
  const displayCode = verifyPacket(
    issuedCode.data.tokenPacket, phone.deviceKeys.privateKey).claims.displayCode;
  const verified = await req(base, 'POST', '/api/tokens/verify-code', {
    sign: sign(ide),
    body: {
      device_id: ide.deviceId, area: 'src/payments/checkout',
      action: 'unlock', code: displayCode,
    },
  });
  assert.equal(verified.status, 200, JSON.stringify(verified.data));

  // The shop-scoped grant does not open the same folder in another app.
  const otherApp = await phoneCode(ctx, phone, { app_id: 'other-app' });
  assert.equal(otherApp.status, 403);
  assert.equal(otherApp.data.error.code, 'GRANT_DENIED');
});

test('unified pairing: approving one kind does not auto-approve the later kind; reject burns the code', async (t) => {
  const ctx = await setup(t);
  const { base, apiKey } = ctx;
  const issued = await issue(base, apiKey);
  const phone = newDevice('phone-alice');
  assert.equal((await redeem(base, issued.code, phone, 'authenticator')).status, 201);
  await approve(base, apiKey, issued.pairing_id);
  assert.equal((await phoneCode(ctx, phone)).status, 201);

  // IDE redeems the same code afterwards: pending, no grants yet.
  const ide = newDevice('ide-alice');
  const ideRedeem = await redeem(base, issued.code, ide, 'ide');
  assert.equal(ideRedeem.status, 201, JSON.stringify(ideRedeem.data));
  assert.equal(ideRedeem.data.state, 'pending_approval');
  const pendingGrants = await req(base, 'GET', '/api/devices/me/grants', { sign: sign(ide) });
  assert.equal(pendingGrants.status, 403);
  assert.equal(pendingGrants.data.error.code, 'DEVICE_PENDING_APPROVAL');
  const approved = await approve(base, apiKey, issued.pairing_id);
  assert.equal(approved.devices.length, 1);
  assert.equal(approved.device_id, 'ide-alice');
  const ideGrants = await req(base, 'GET', '/api/devices/me/grants', { sign: sign(ide) });
  assert.deepEqual(ideGrants.data.grants,
    [{ area: 'src/payments/**', access: 'edit', app_id: 'shop' }]);

  // Reject with nothing approved burns the remaining slot.
  const bobIssued = await issue(base, apiKey, {
    developer_id: 'bob', developer_name: 'Bob',
  });
  const bobPhone = newDevice('phone-bob');
  assert.equal((await redeem(base, bobIssued.code, bobPhone, 'authenticator')).status, 201);
  const rejected = await req(base, 'POST', `/api/pairing/${bobIssued.pairing_id}/reject`, {
    token: apiKey, body: {},
  });
  assert.equal(rejected.status, 200);
  assert.deepEqual(rejected.data.remaining_kinds, []);
  const bobIde = await redeem(base, bobIssued.code, newDevice('ide-bob'), 'ide');
  assert.equal(bobIde.status, 409);
  assert.equal(bobIde.data.error.code, 'PAIRING_CODE_USED');
});

test('RBAC: senior approves queue and views registry, but cannot pair/grant/revoke/publish; security test is role-scoped', async (t) => {
  const ctx = await setup(t);
  const { base, apiKey, admin } = ctx;
  const alice = await pairUnified(ctx, 'alice', 'developer',
    [{ area: 'src/payments/**', access: 'edit' }]);
  const senior = await pairUnified(ctx, 'sue', 'senior',
    [{ area: 'src/payments/**', access: 'edit' }]);

  // Senior views devices + activity, signed with no workspace key.
  assert.equal((await req(base, 'GET', '/api/devices', { sign: sign(senior.ide) })).status, 200);
  assert.equal((await req(base, 'GET', '/api/activity', { sign: sign(senior.ide) })).status, 200);
  // Developer and phone cannot.
  assert.equal((await req(base, 'GET', '/api/devices', { sign: sign(alice.ide) })).status, 403);
  assert.equal((await req(base, 'GET', '/api/activity', { sign: sign(alice.ide) })).status, 403);
  assert.equal((await req(base, 'GET', '/api/activity', { sign: sign(senior.phone) })).status, 403);

  // Senior cannot issue pairing or edit grants, signed alone or
  // with the workspace key presented alongside the signature.
  for (const extra of [{}, { token: apiKey }]) {
    const pairing = await req(base, 'POST', '/api/pairing-codes', {
      ...extra, sign: sign(senior.ide),
      body: {
        ip_name: 'Shop', developer_id: 'mallory', role: 'developer',
        grants: [], ttl_minutes: 15,
      },
    });
    assert.equal(pairing.status, 403, JSON.stringify(pairing.data));
    assert.equal(pairing.data.error.code, 'ROLE_DENIED');
    const grant = await req(base, 'POST', '/api/grants', {
      ...extra, sign: sign(senior.ide),
      body: { developer_id: 'alice', app_id: 'shop', area: 'src/billing', access: 'edit' },
    });
    assert.equal(grant.status, 403);
    assert.equal(grant.data.error.code, 'ROLE_DENIED');
  }
  // Senior cannot revoke another device. Security Test: senior
  // runs (signed, judged as senior even with the workspace key)
  // and sees workspace runs; developer runs and sees only own;
  // the authenticator phone can neither run nor read.
  const revoke = await req(base, 'POST', `/api/devices/${alice.ide.deviceId}/revoke`, {
    sign: sign(senior.ide), body: {},
  });
  assert.equal(revoke.status, 403);
  assert.equal(revoke.data.error.code, 'ROLE_DENIED');
  const secBody = {
    authorized: true, targetType: 'github', repo: 'owner/name',
    files: [{ path: 'a.js', content: 'const x = 1;' }],
  };
  const secTest = await req(base, 'POST', '/api/security-test/runs', {
    token: apiKey, sign: sign(senior.ide), body: secBody,
  });
  assert.equal(secTest.status, 202, JSON.stringify(secTest.data));
  assert.equal(secTest.data.run.actorId, 'sue');
  assert.equal(secTest.data.run.actorRole, 'senior');
  const aliceSecTest = await req(base, 'POST', '/api/security-test/runs', {
    sign: sign(alice.ide), body: secBody,
  });
  assert.equal(aliceSecTest.status, 202, JSON.stringify(aliceSecTest.data));
  assert.equal(aliceSecTest.data.run.actorId, 'alice');
  assert.equal(aliceSecTest.data.run.actorRole, 'developer');
  const aliceRuns = await req(base, 'GET', '/api/security-test/runs', { sign: sign(alice.ide) });
  assert.deepEqual(aliceRuns.data.runs.map((r) => r.id), [aliceSecTest.data.run.id]);
  const seniorRuns = await req(base, 'GET', '/api/security-test/runs', { sign: sign(senior.ide) });
  assert.equal(seniorRuns.data.runs.length, 2);
  const phoneRun = await req(base, 'POST', '/api/security-test/runs', {
    sign: sign(senior.phone), body: secBody,
  });
  assert.equal(phoneRun.status, 403);
  assert.equal(phoneRun.data.error.code, 'ROLE_DENIED');
  assert.equal((await req(base, 'GET', '/api/security-test/runs',
    { sign: sign(senior.phone) })).status, 403);

  // Alice submits; developer cannot approve, senior can, senior
  // cannot publish, ip_admin publishes.
  const submit = await req(base, 'POST', '/api/signals', {
    sign: sign(alice.ide),
    body: {
      type: 'submit', appId: 'shop', submissionId: 'sub-rbac',
      diffHash: 'd1', baseHash: 'b1',
    },
  });
  assert.equal(submit.status, 201, JSON.stringify(submit.data));
  const devApprove = await req(base, 'POST', '/api/signals', {
    sign: sign(alice.ide),
    body: {
      type: 'senior_pass', appId: 'shop', submissionId: 'sub-rbac',
      diffHash: 'd1', baseHash: 'b1',
    },
  });
  assert.equal(devApprove.status, 403);
  const bob = await pairUnified(ctx, 'bob', 'developer',
    [{ area: 'src/reports', access: 'read-only' }]);
  const bobApprove = await req(base, 'POST', '/api/signals', {
    sign: sign(bob.ide),
    body: {
      type: 'senior_pass', appId: 'shop', submissionId: 'sub-rbac',
      diffHash: 'd1', baseHash: 'b1',
    },
  });
  assert.equal(bobApprove.status, 403);
  assert.equal(bobApprove.data.error.code, 'ROLE_DENIED');
  const seniorPass = await req(base, 'POST', '/api/signals', {
    sign: sign(senior.ide),
    body: {
      type: 'senior_pass', appId: 'shop', submissionId: 'sub-rbac',
      diffHash: 'd1', baseHash: 'b1',
    },
  });
  assert.equal(seniorPass.status, 201, JSON.stringify(seniorPass.data));
  for (const extra of [{}, { token: apiKey }]) {
    const seniorPublish = await req(base, 'POST', '/api/signals', {
      ...extra, sign: sign(senior.ide),
      body: {
        type: 'publish', appId: 'shop', submissionId: 'sub-rbac',
        diffHash: 'd1', baseHash: 'b1', idempotencyKey: 'pub-rbac',
      },
    });
    assert.equal(seniorPublish.status, 403, JSON.stringify(seniorPublish.data));
    assert.equal(seniorPublish.data.error.code, 'ROLE_DENIED');
  }
  const publish = await req(base, 'POST', '/api/signals', {
    sign: sign(admin),
    body: {
      type: 'publish', appId: 'shop', submissionId: 'sub-rbac',
      diffHash: 'd1', baseHash: 'b1', idempotencyKey: 'pub-rbac',
    },
  });
  assert.equal(publish.status, 201, JSON.stringify(publish.data));
  assert.equal(publish.data.signal.state, 'publish_authorised');

  // Senior submits own granted work; ip_admin runs Security Test
  // signed with no workspace key.
  const seniorSubmit = await req(base, 'POST', '/api/submissions', {
    sign: sign(senior.ide),
    body: {
      submissionId: 'sub-senior', appId: 'shop', message: 'senior edit',
      areas: ['src/payments/checkout'], diffHash: 'd2', baseHash: 'b1',
      packet: {
        alg: 'chacha20-poly1305',
        nonce: Buffer.alloc(12, 1).toString('base64'),
        ciphertext: Buffer.alloc(32, 2).toString('base64'),
      },
    },
  });
  assert.equal(seniorSubmit.status, 201, JSON.stringify(seniorSubmit.data));
  const adminSecTest = await req(base, 'POST', '/api/security-test/runs', {
    sign: sign(admin),
    body: {
      authorized: true, targetType: 'github', repo: 'owner/name',
      files: [{ path: 'a.js', content: 'const x = 1;' }],
    },
  });
  assert.equal(adminSecTest.status, 202, JSON.stringify(adminSecTest.data));
});

test('two developers: codes and grants are isolated per developer', async (t) => {
  const ctx = await setup(t);
  const { base } = ctx;
  const alice = await pairUnified(ctx, 'alice', 'developer',
    [{ area: 'src/payments/**', access: 'edit' }]);
  const bob = await pairUnified(ctx, 'bob', 'developer',
    [{ area: 'src/reports', access: 'read-only' }]);

  const aliceGrants = await req(base, 'GET', '/api/devices/me/grants', { sign: sign(alice.ide) });
  const bobGrants = await req(base, 'GET', '/api/devices/me/grants', { sign: sign(bob.ide) });
  assert.deepEqual(aliceGrants.data.grants,
    [{ area: 'src/payments/**', access: 'edit', app_id: 'shop' }]);
  assert.deepEqual(bobGrants.data.grants,
    [{ area: 'src/reports', access: 'read-only', app_id: 'shop' }]);

  // Bob's phone gets his own app code for shop (he holds a grant
  // for the app), but it cannot open Alice's folder -- only his
  // granted folder -- and Bob's IDE cannot spend Alice's code.
  const bobIssued = await phoneCode(ctx, bob.phone);
  assert.equal(bobIssued.status, 201, JSON.stringify(bobIssued.data));
  assert.equal(bobIssued.data.scope, 'app');
  const bobDisplayCode = verifyPacket(
    bobIssued.data.tokenPacket, bob.phone.deviceKeys.privateKey).claims.displayCode;
  const bobWrongFolder = await req(base, 'POST', '/api/tokens/verify-code', {
    sign: sign(bob.ide),
    body: {
      device_id: bob.ide.deviceId, app_id: 'shop',
      area: 'src/payments/checkout', action: 'unlock', code: bobDisplayCode,
    },
  });
  assert.equal(bobWrongFolder.status, 403);
  assert.equal(bobWrongFolder.data.error.code, 'GRANT_DENIED');
  const bobOwnFolder = await req(base, 'POST', '/api/tokens/verify-code', {
    sign: sign(bob.ide),
    body: {
      device_id: bob.ide.deviceId, app_id: 'shop',
      area: 'src/reports', action: 'unlock', code: bobDisplayCode,
    },
  });
  assert.equal(bobOwnFolder.status, 200, JSON.stringify(bobOwnFolder.data));
  assert.deepEqual(bobOwnFolder.data.granted_folders,
    [{ area: 'src/reports', access: 'read-only', app_id: 'shop' }]);
  const aliceIssued = await phoneCode(ctx, alice.phone);
  assert.equal(aliceIssued.status, 201);
  const displayCode = verifyPacket(
    aliceIssued.data.tokenPacket, alice.phone.deviceKeys.privateKey).claims.displayCode;
  const bobVerify = await req(base, 'POST', '/api/tokens/verify-code', {
    sign: sign(bob.ide),
    body: {
      device_id: bob.ide.deviceId, area: 'src/payments/checkout',
      action: 'unlock', code: displayCode,
    },
  });
  assert.equal(bobVerify.status, 403);
  assert.equal(bobVerify.data.ok, false);
  const aliceVerify = await req(base, 'POST', '/api/tokens/verify-code', {
    sign: sign(alice.ide),
    body: {
      device_id: alice.ide.deviceId, area: 'src/payments/checkout',
      action: 'unlock', code: displayCode,
    },
  });
  assert.equal(aliceVerify.status, 200, JSON.stringify(aliceVerify.data));

  // Grant edit by developer+app reaches both of Alice's devices
  // and neither of Bob's.
  const added = await req(base, 'POST', '/api/grants', {
    token: ctx.apiKey,
    body: { developer_id: 'alice', app_id: 'shop', area: 'src/billing', access: 'edit' },
  });
  assert.equal(added.status, 201, JSON.stringify(added.data));
  assert.deepEqual(added.data.synced_device_ids.sort(), ['ide-alice', 'phone-alice']);
  const alicePhoneGrants = await req(base, 'GET', '/api/devices/me/grants', { sign: sign(alice.phone) });
  assert.ok(alicePhoneGrants.data.grants.some((g) => g.area === 'src/billing'));
  const bobAfter = await req(base, 'GET', '/api/devices/me/grants', { sign: sign(bob.phone) });
  assert.ok(!bobAfter.data.grants.some((g) => g.area === 'src/billing'));
});

test('RBAC permissions endpoint: matrix plus caller role, unauthenticated refused', async (t) => {
  const ctx = await setup(t);
  const { base, apiKey, admin } = ctx;
  const alice = await pairUnified(ctx, 'alice', 'developer',
    [{ area: 'src/payments/**', access: 'edit' }]);

  assert.equal((await req(base, 'GET', '/api/rbac/permissions', {})).status, 401);
  const devView = await req(base, 'GET', '/api/rbac/permissions', { sign: sign(alice.ide) });
  assert.equal(devView.status, 200, JSON.stringify(devView.data));
  assert.equal(devView.data.caller_role, 'developer');
  assert.deepEqual(devView.data.caller_permissions,
    ['code.request', 'code.verify', 'submit.own', 'grants.view.own', 'heartbeat',
      'security_test.run', 'security_test.view.own', 'security_test.export.own']);
  assert.ok(devView.data.roles.ip_admin.includes('publish'));
  assert.ok(devView.data.roles.ip_admin.includes('pairing.issue'));
  assert.ok(devView.data.roles.ip_admin.includes('security_test.view.workspace'));
  assert.ok(devView.data.roles.senior.includes('queue.approve'));
  assert.ok(devView.data.roles.senior.includes('security_test.run'));
  assert.ok(devView.data.roles.senior.includes('security_test.view.workspace'));
  assert.ok(devView.data.roles.senior.includes('security_test.export'));
  assert.ok(!devView.data.roles.senior.includes('publish'));
  assert.ok(!devView.data.roles.senior.includes('pairing.issue'));
  assert.ok(!devView.data.roles.developer.includes('queue.approve'));
  assert.ok(!devView.data.roles.developer.includes('security_test.view.workspace'));

  const legacy = await req(base, 'GET', '/api/rbac/permissions', { token: apiKey });
  assert.equal(legacy.data.caller_role, 'ip_admin');
  const adminView = await req(base, 'GET', '/api/rbac/permissions', { sign: sign(admin) });
  assert.equal(adminView.data.caller_role, 'ip_admin');
});
