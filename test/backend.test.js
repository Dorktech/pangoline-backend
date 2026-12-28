'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { createBackend, verifyPacket, generateDeviceKeyPair } = require('../src/server');
const { canonical } = require('../src/crypto');
const {
  ADMIN, start, req, operatorToken, stepUp, createWorkspace,
  addDevice, setupWorkspaceAppDevice, requestToken,
} = require('./helpers');

const execFileAsync = promisify(execFile);

test('health is public and the admin UI serves all nine screens', async (t) => {
  const { base } = await start(t);
  const health = await req(base, 'GET', '/health');
  assert.equal(health.status, 200);
  assert.deepEqual(health.data, { ok: true });
  const html = await (await fetch(base + '/')).text();
  assert.match(html, /<title>Backend Admin<\/title>/);
  for (const screen of ['Overview','Workspaces','Renewals','Tokens','Signals','Alerts','Security Test','Anchors','Settings','Help']) {
    assert.ok(html.includes(screen), `UI missing screen: ${screen}`);
  }
});

test('operator login, wrong password, and step-up binding', async (t) => {
  const { base } = await start(t);
  const bad = await req(base, 'POST', '/api/admin/login', { body: { username: 'operator', password: 'wrong' } });
  assert.equal(bad.status, 401);
  assert.equal(bad.data.error.code, 'INVALID_CREDENTIALS');
  const op = await operatorToken(base);
  const badStep = await req(base, 'POST', '/api/admin/step-up', {
    token: op, body: { password: 'wrong', action: 'workspace.create' },
  });
  assert.equal(badStep.status, 401);
  // Step-up for one action cannot be used for another, and is single-use.
  const step = await stepUp(base, op, 'workspace.create');
  const wrongAction = await req(base, 'POST', '/api/licence/decide', {
    token: op, stepUp: step, body: { id: 'nope', approve: true },
  });
  assert.equal(wrongAction.status, 404); // renewal check happens before step-up is consumed
  const created = await req(base, 'POST', '/api/workspaces', {
    token: op, stepUp: step, body: { name: 'One', licenceDays: 30 },
  });
  assert.equal(created.status, 201);
  const reused = await req(base, 'POST', '/api/workspaces', {
    token: op, stepUp: step, body: { name: 'Two', licenceDays: 30 },
  });
  assert.equal(reused.status, 403);
  assert.equal(reused.data.error.code, 'STEP_UP_INVALID');
  const noStep = await req(base, 'POST', '/api/workspaces', {
    token: op, body: { name: 'Three', licenceDays: 30 },
  });
  assert.equal(noStep.status, 401);
  assert.equal(noStep.data.error.code, 'STEP_UP_REQUIRED');
});

test('workspace creation shows the API key once and licence state is computed', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { workspace, apiKey } = await createWorkspace(base, op, { licenceDays: 10 });
  assert.equal(workspace.licenceState, 'expiring');
  assert.ok(apiKey.startsWith('ws_'));
  const list = await req(base, 'GET', '/api/workspaces', { token: op });
  assert.equal(list.data.workspaces.length, 1);
  assert.ok(!JSON.stringify(list.data).includes(apiKey), 'api key must not be shown again');
  const state = await req(base, 'GET', '/api/licence/state', { token: apiKey });
  assert.equal(state.data.state, 'expiring');
  assert.equal(state.data.testingFree, true);
  assert.equal(state.data.enforcementActive, false);
  const asWorkspace = await req(base, 'GET', '/api/workspaces', { token: apiKey });
  assert.equal(asWorkspace.status, 401);
});

test('licence renewal request, approve extends, reject and double-decide refused', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { workspace, apiKey } = await createWorkspace(base, op, { licenceDays: 30 });
  const before = Date.parse(workspace.licenceExpiresAt);
  const renew = await req(base, 'POST', '/api/licence/renew-request', { token: apiKey, body: { days: 90 } });
  assert.equal(renew.status, 201);
  const renewalId = renew.data.renewal.id;
  const queue = await req(base, 'GET', '/api/licence/renewals', { token: op });
  assert.equal(queue.data.renewals.filter((r) => r.state === 'pending').length, 1);
  const noStep = await req(base, 'POST', '/api/licence/decide', {
    token: op, body: { id: renewalId, approve: true },
  });
  assert.equal(noStep.status, 401);
  const step = await stepUp(base, op, `licence.decide:${renewalId}`);
  const decided = await req(base, 'POST', '/api/licence/decide', {
    token: op, stepUp: step, body: { id: renewalId, approve: true },
  });
  assert.equal(decided.status, 200);
  assert.equal(decided.data.renewal.state, 'approved');
  assert.ok(Date.parse(decided.data.licence.licenceExpiresAt) >= before + 89 * 86400000);
  const step2 = await stepUp(base, op, `licence.decide:${renewalId}`);
  const again = await req(base, 'POST', '/api/licence/decide', {
    token: op, stepUp: step2, body: { id: renewalId, approve: true },
  });
  assert.equal(again.status, 409);
  // Reject path.
  const renew2 = await req(base, 'POST', '/api/licence/renew-request', { token: apiKey, body: { days: 30 } });
  const step3 = await stepUp(base, op, `licence.decide:${renew2.data.renewal.id}`);
  const rejected = await req(base, 'POST', '/api/licence/decide', {
    token: op, stepUp: step3, body: { id: renew2.data.renewal.id, approve: false },
  });
  assert.equal(rejected.data.renewal.state, 'rejected');
});

test('token packet: issue, decrypt on device, verify once, replay refused', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { apiKey, deviceKeys } = await setupWorkspaceAppDevice(base, op);
  const issued = await requestToken(base, apiKey);
  assert.equal(issued.status, 201, JSON.stringify(issued.data));
  const { tokenPacket, tokenHash } = issued.data;
  assert.equal(tokenPacket.alg, 'X25519+HKDF-SHA256+AES-256-GCM');
  assert.ok(tokenPacket.ephemeralPublicKey && tokenPacket.iv && tokenPacket.ciphertext);
  assert.equal(tokenPacket.signature, undefined, 'no plain signature outside the encrypted packet');
  assert.equal(tokenPacket.claimsHash, undefined);
  const decrypted = verifyPacket(tokenPacket, deviceKeys.privateKey);
  assert.equal(decrypted.claims.action, 'publish');
  assert.equal(decrypted.claims.area, 'checkout');
  assert.equal(decrypted.claims.device, 'dev-1');
  assert.ok(decrypted.signature, 'signature travels inside the encrypted packet');
  // A different device key cannot open the packet.
  const other = generateDeviceKeyPair();
  assert.throws(() => verifyPacket(tokenPacket, other.privateKey));
  const verified = await req(base, 'POST', '/api/tokens/verify', {
    token: apiKey, body: { token: decrypted, deviceId: 'dev-1' },
  });
  assert.equal(verified.status, 200, JSON.stringify(verified.data));
  assert.equal(verified.data.valid, true);
  assert.equal(verified.data.tokenHash, tokenHash);
  const replay = await req(base, 'POST', '/api/tokens/verify', {
    token: apiKey, body: { token: decrypted, deviceId: 'dev-1' },
  });
  assert.equal(replay.status, 403);
  assert.equal(replay.data.error.code, 'TOKEN_REPLAY');
  const list = await req(base, 'GET', '/api/tokens', { token: apiKey });
  assert.equal(list.data.tokens[0].state, 'used');
  assert.ok(!JSON.stringify(list.data).includes(decrypted.claims.nonce), 'nonce must not be listed');
});

test('token wrong device, tamper, revoke, and expiry are refused', async (t) => {
  const { base, backend } = await start(t);
  const op = await operatorToken(base);
  const { apiKey, deviceKeys } = await setupWorkspaceAppDevice(base, op);

  const a = await requestToken(base, apiKey);
  const aDec = verifyPacket(a.data.tokenPacket, deviceKeys.privateKey);
  const wrongDevice = await req(base, 'POST', '/api/tokens/verify', {
    token: apiKey, body: { token: aDec, deviceId: 'dev-other' },
  });
  assert.equal(wrongDevice.data.error.code, 'TOKEN_WRONG_DEVICE');
  const tampered = { claims: { ...aDec.claims, area: 'payments' }, signature: aDec.signature };
  const tamperRes = await req(base, 'POST', '/api/tokens/verify', {
    token: apiKey, body: { token: tampered, deviceId: 'dev-1' },
  });
  assert.equal(tamperRes.data.error.code, 'TOKEN_INVALID');

  const b = await requestToken(base, apiKey);
  const bDec = verifyPacket(b.data.tokenPacket, deviceKeys.privateKey);
  const revoked = await req(base, 'POST', `/api/tokens/${b.data.tokenHash}/revoke`, { token: apiKey, body: {} });
  assert.equal(revoked.data.token.state, 'revoked');
  const verifyRevoked = await req(base, 'POST', '/api/tokens/verify', {
    token: apiKey, body: { token: bDec, deviceId: 'dev-1' },
  });
  assert.equal(verifyRevoked.data.error.code, 'TOKEN_REVOKED');

  const c = await requestToken(base, apiKey, { ttlSec: 60 });
  const cDec = verifyPacket(c.data.tokenPacket, deviceKeys.privateKey);
  backend.db.prepare('UPDATE tokens SET expires_at = ? WHERE token_hash = ?')
    .run(new Date(Date.now() - 1000).toISOString(), c.data.tokenHash);
  const expired = await req(base, 'POST', '/api/tokens/verify', {
    token: apiKey, body: { token: cDec, deviceId: 'dev-1' },
  });
  assert.equal(expired.data.error.code, 'TOKEN_EXPIRED');

  const noDevice = await requestToken(base, apiKey, { deviceId: 'ghost' });
  assert.equal(noDevice.status, 404);
  assert.equal(noDevice.data.error.code, 'NOT_FOUND');
  const ttlTooLong = await requestToken(base, apiKey, { ttlSec: 901 });
  assert.equal(ttlTooLong.status, 400);
});

test('fetch authorisation signal is signed and licence-checked', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);
  const res = await req(base, 'POST', '/api/signals', {
    token: apiKey,
    body: { type: 'fetch_authorisation', appId: 'shop', actorId: 'alice', idempotencyKey: 'fetch-1' },
  });
  assert.equal(res.status, 201, JSON.stringify(res.data));
  assert.equal(res.data.signal.state, 'authorised');
  const pub = await req(base, 'GET', '/api/signer/public-key');
  const publicKey = crypto.createPublicKey({
    key: Buffer.from(pub.data.publicKey, 'base64url'), format: 'der', type: 'spki',
  });
  const ok = crypto.verify(null, Buffer.from(canonical(res.data.authorisation.claims)),
    publicKey, Buffer.from(res.data.authorisation.signature, 'base64url'));
  assert.equal(ok, true);
  const unknownApp = await req(base, 'POST', '/api/signals', {
    token: apiKey, body: { type: 'fetch_authorisation', appId: 'nope', actorId: 'alice' },
  });
  assert.equal(unknownApp.status, 404);
});

test('submit, self-approval refused, senior pass, publish idempotent', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);
  await addDevice(base, apiKey, 'dev-admin', 'ip-admin', 'ip_admin');
  const signal = (body) => req(base, 'POST', '/api/signals', { token: apiKey, body });

  const earlyPublish = await signal({ type: 'publish', appId: 'shop', submissionId: 'sub-1', actorId: 'ip-admin', idempotencyKey: 'pub-early-1' });
  assert.equal(earlyPublish.status, 409);

  const submit = await signal({
    type: 'submit', appId: 'shop', submissionId: 'sub-1', actorId: 'alice',
    diffHash: 'dh-1', baseHash: 'base-1', idempotencyKey: 'submit-sub-1',
  });
  assert.equal(submit.status, 201);
  assert.equal(submit.data.signal.state, 'in_review');

  const noPassPublish = await signal({ type: 'publish', appId: 'shop', submissionId: 'sub-1', actorId: 'ip-admin', idempotencyKey: 'pub-nopass-1' });
  assert.equal(noPassPublish.status, 409);
  assert.equal(noPassPublish.data.error.code, 'NO_SENIOR_PASS');

  const selfPass = await signal({
    type: 'senior_pass', appId: 'shop', submissionId: 'sub-1', approverId: 'alice', diffHash: 'dh-1', baseHash: 'base-1',
  });
  assert.equal(selfPass.status, 403);
  assert.equal(selfPass.data.error.code, 'SELF_APPROVAL_FORBIDDEN');

  const pass = await signal({
    type: 'senior_pass', appId: 'shop', submissionId: 'sub-1', approverId: 'senior-1', diffHash: 'dh-1', baseHash: 'base-1',
  });
  assert.equal(pass.status, 201);
  assert.equal(pass.data.signal.state, 'approved');

  // Senior cannot publish; only the ip_admin device can.
  const seniorPublish = await signal({
    type: 'publish', appId: 'shop', submissionId: 'sub-1', actorId: 'senior-1',
    diffHash: 'dh-1', baseHash: 'base-1', idempotencyKey: 'publish-sub-1',
  });
  assert.equal(seniorPublish.status, 403);
  assert.equal(seniorPublish.data.error.code, 'ROLE_DENIED');
  const publishBody = {
    type: 'publish', appId: 'shop', submissionId: 'sub-1', actorId: 'ip-admin',
    diffHash: 'dh-1', baseHash: 'base-1', idempotencyKey: 'publish-sub-1',
  };
  const publish = await signal(publishBody);
  assert.equal(publish.status, 201);
  assert.equal(publish.data.signal.state, 'publish_authorised');
  assert.ok(publish.data.authorisation.signature);
  const retry = await signal(publishBody);
  assert.equal(retry.status, 200);
  assert.equal(retry.data.idempotent, true);
  assert.equal(retry.data.signal.id, publish.data.signal.id);
  const publishes = await req(base, 'GET', '/api/signals?type=publish', { token: apiKey });
  assert.equal(publishes.data.signals.length, 1, 'retry must not double-publish');

  const ack = await req(base, 'POST', `/api/signals/${publish.data.signal.id}/ack`, {
    token: apiKey, body: { serverId: 'srv-1', ackState: 'acknowledged' },
  });
  assert.equal(ack.data.signal.acks[0].ackState, 'acknowledged');
});

test('stale base or moved diff returns the item to review', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);
  await addDevice(base, apiKey, 'dev-admin', 'ip-admin', 'ip_admin');
  const signal = (body) => req(base, 'POST', '/api/signals', { token: apiKey, body });
  await signal({ type: 'submit', appId: 'shop', submissionId: 'sub-2', actorId: 'alice', diffHash: 'dh-2', baseHash: 'base-1' });
  const stalePass = await signal({
    type: 'senior_pass', appId: 'shop', submissionId: 'sub-2', approverId: 'senior-1', diffHash: 'dh-2', baseHash: 'base-2',
  });
  assert.equal(stalePass.data.signal.state, 'returned_to_review');
  const blockedPublish = await signal({ type: 'publish', appId: 'shop', submissionId: 'sub-2', actorId: 'ip-admin', idempotencyKey: 'pub-blocked-2' });
  assert.equal(blockedPublish.status, 409);
  const goodPass = await signal({
    type: 'senior_pass', appId: 'shop', submissionId: 'sub-2', approverId: 'senior-1', diffHash: 'dh-2', baseHash: 'base-1',
  });
  assert.equal(goodPass.data.signal.state, 'approved');
  const stalePublish = await signal({
    type: 'publish', appId: 'shop', submissionId: 'sub-2', actorId: 'ip-admin', diffHash: 'dh-2', baseHash: 'base-9', idempotencyKey: 'pub-stale-2',
  });
  assert.equal(stalePublish.data.signal.state, 'returned_to_review');
});

test('expired licence with enforcement on blocks tokens but never safety actions', async (t) => {
  const { base, backend } = await start(t, { testingFree: false });
  const op = await operatorToken(base);
  const { workspace, apiKey, deviceKeys } = await setupWorkspaceAppDevice(base, op);
  backend.db.prepare('UPDATE workspaces SET licence_expires_at = ? WHERE id = ?')
    .run(new Date(Date.now() - 30 * 86400000).toISOString(), workspace.id);
  const state = await req(base, 'GET', '/api/licence/state', { token: apiKey });
  assert.equal(state.data.state, 'expired');
  assert.equal(state.data.enforcementActive, true);

  const blocked = await requestToken(base, apiKey);
  assert.equal(blocked.status, 403);
  assert.equal(blocked.data.error.code, 'LICENCE_EXPIRED');
  const blockedFetch = await req(base, 'POST', '/api/signals', {
    token: apiKey, body: { type: 'fetch_authorisation', appId: 'shop', actorId: 'alice' },
  });
  assert.equal(blockedFetch.data.error.code, 'LICENCE_EXPIRED');

  // Safety token action still issues.
  const safety = await requestToken(base, apiKey, { action: 'emergency_release' });
  assert.equal(safety.status, 201, JSON.stringify(safety.data));
  assert.ok(verifyPacket(safety.data.tokenPacket, deviceKeys.privateKey));

  // Emergency lock and release still work, with per-server acks.
  const lock = await req(base, 'POST', '/api/emergency-lock', {
    token: apiKey, body: { reason: 'incident', servers: ['srv-1', 'srv-2'], actorId: 'alice' },
  });
  assert.equal(lock.status, 201, JSON.stringify(lock.data));
  assert.equal(lock.data.emergency.locked, true);
  assert.equal(lock.data.emergency.acks.length, 2);
  assert.ok(lock.data.emergency.acks.every((a) => a.ackState === 'pending'));
  const ack = await req(base, 'POST', `/api/signals/${lock.data.signal.id}/ack`, {
    token: apiKey, body: { serverId: 'srv-1', ackState: 'locked' },
  });
  assert.equal(ack.data.signal.acks.find((a) => a.serverId === 'srv-1').ackState, 'locked');
  const noReason = await req(base, 'POST', '/api/emergency-lock/release', { token: apiKey, body: {} });
  assert.equal(noReason.status, 400);
  const release = await req(base, 'POST', '/api/emergency-lock/release', {
    token: apiKey, body: { reason: 'incident over', actorId: 'alice' },
  });
  assert.equal(release.status, 201);
  assert.equal(release.data.emergency.locked, false);
  const emergencyState = await req(base, 'GET', '/api/emergency-lock', { token: apiKey });
  assert.equal(emergencyState.data.emergency.locked, false);

  // Device revoke and audit anchor are safety actions too.
  const revoke = await req(base, 'POST', '/api/devices/dev-1/revoke', { token: apiKey, body: {} });
  assert.equal(revoke.data.device.state, 'revoked');
  const anchor = await req(base, 'POST', '/api/audit/anchor', {
    token: apiKey, body: { chainHead: 'a'.repeat(64) },
  });
  assert.equal(anchor.status, 201);
});

test('testing-free mode does not block token delivery on an expired licence', async (t) => {
  const { base, backend } = await start(t, { testingFree: true });
  const op = await operatorToken(base);
  const { workspace, apiKey } = await setupWorkspaceAppDevice(base, op);
  backend.db.prepare('UPDATE workspaces SET licence_expires_at = ? WHERE id = ?')
    .run(new Date(Date.now() - 30 * 86400000).toISOString(), workspace.id);
  const issued = await requestToken(base, apiKey);
  assert.equal(issued.status, 201);
  const state = await req(base, 'GET', '/api/licence/state', { token: apiKey });
  assert.equal(state.data.state, 'expired');
  assert.equal(state.data.testingFree, true);
});

test('payloads carrying code, diff, tree, or file contents are rejected', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);
  for (const body of [
    { type: 'submit', appId: 'shop', submissionId: 's1', actorId: 'alice', diff: 'SECRET_CODE_STRING' },
    { type: 'submit', appId: 'shop', submissionId: 's1', actorId: 'alice', nested: { fileContents: 'SECRET_CODE_STRING' } },
    { type: 'alert', appId: 'shop', actorId: 'alice', tree: ['SECRET_CODE_STRING'] },
    { type: 'alert', appId: 'shop', actorId: 'alice', file_list: ['SECRET_CODE_STRING'] },
    { appId: 'shop', action: 'publish', area: 'x', subjectId: 'y', deviceId: 'dev-1', code: 'SECRET_CODE_STRING' },
  ]) {
    const url = body.type ? '/api/signals' : '/api/tokens/request';
    const res = await req(base, 'POST', url, { token: apiKey, body });
    assert.equal(res.status, 400, JSON.stringify(body));
    assert.equal(res.data.error.code, 'IP_CONTENT_REJECTED');
  }
  // Hashes are allowed: diffHash / baseHash are routing metadata.
  const ok = await req(base, 'POST', '/api/signals', {
    token: apiKey,
    body: { type: 'submit', appId: 'shop', submissionId: 's-ok', actorId: 'alice', diffHash: 'dh', baseHash: 'bh' },
  });
  assert.equal(ok.status, 201);
});

test('tenant isolation: one workspace key cannot read or act on another', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const a = await setupWorkspaceAppDevice(base, op, { name: 'A' });
  const b = await createWorkspace(base, op, { name: 'B' });
  await req(base, 'POST', '/api/apps', { token: b.apiKey, body: { appId: 'shop' } });
  const { deviceKeys: bKeys } = await addDevice(base, b.apiKey, 'dev-1', 'alice');
  await addDevice(base, b.apiKey, 'dev-senior', 'senior-1');
  const bToken = await requestToken(base, b.apiKey);
  assert.equal(bToken.status, 201);
  const bSignal = await req(base, 'POST', '/api/signals', {
    token: b.apiKey, body: { type: 'alert', appId: 'shop', actorId: 'alice', severity: 'high' },
  });

  const licencePeek = await req(base, 'GET', `/api/licence/state?workspaceId=${b.workspace.id}`, { token: a.apiKey });
  assert.equal(licencePeek.status, 404, 'cross-tenant answers 404, same as absent (no existence oracle)');
  assert.equal(licencePeek.data.error.code, 'NOT_FOUND');
  const signals = await req(base, 'GET', '/api/signals', { token: a.apiKey });
  assert.ok(!signals.data.signals.some((s) => s.id === bSignal.data.signal.id));
  const signalPeek = await req(base, 'GET', `/api/signals/${bSignal.data.signal.id}`, { token: a.apiKey });
  assert.equal(signalPeek.status, 404);
  const absentPeek = await req(base, 'GET', '/api/signals/does-not-exist', { token: a.apiKey });
  assert.deepEqual(signalPeek.data, absentPeek.data, 'cross-tenant and absent are indistinguishable');
  const revokePeek = await req(base, 'POST', `/api/tokens/${bToken.data.tokenHash}/revoke`, { token: a.apiKey, body: {} });
  assert.equal(revokePeek.status, 404);
  const bDec = verifyPacket(bToken.data.tokenPacket, bKeys.privateKey);
  const verifyPeek = await req(base, 'POST', '/api/tokens/verify', {
    token: a.apiKey, body: { token: bDec, deviceId: 'dev-1' },
  });
  assert.equal(verifyPeek.status, 403);
  assert.equal(verifyPeek.data.error.code, 'TOKEN_INVALID');
  const tokensPeek = await req(base, 'GET', `/api/tokens?workspaceId=${b.workspace.id}`, { token: a.apiKey });
  assert.equal(tokensPeek.status, 404);
  const anchorsPeek = await req(base, 'GET', `/api/audit/anchors?workspaceId=${b.workspace.id}`, { token: a.apiKey });
  assert.equal(anchorsPeek.status, 404);
  // Operator can still see counts only via status.
  const status = await req(base, 'GET', '/api/status', { token: op });
  assert.equal(status.data.workspaces, 2);
  const statusAsWorkspace = await req(base, 'GET', '/api/status', { token: a.apiKey });
  assert.equal(statusAsWorkspace.status, 401);
});

test('audit anchors are append-only with monotonic sequence', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);
  const first = await req(base, 'POST', '/api/audit/anchor', { token: apiKey, body: { chainHead: 'head-1' } });
  assert.equal(first.data.anchor.seq, 1);
  const second = await req(base, 'POST', '/api/audit/anchor', { token: apiKey, body: { chainHead: 'head-2', seq: 5 } });
  assert.equal(second.data.anchor.seq, 5);
  const backwards = await req(base, 'POST', '/api/audit/anchor', { token: apiKey, body: { chainHead: 'head-3', seq: 5 } });
  assert.equal(backwards.status, 409);
  assert.equal(backwards.data.error.code, 'ANCHOR_SEQ_NOT_MONOTONIC');
  const list = await req(base, 'GET', '/api/audit/anchors', { token: apiKey });
  assert.equal(list.data.anchors.length, 2);
});

test('developer exit revokes their devices and blocks further token issue', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);
  await addDevice(base, apiKey, 'dev-2', 'alice');
  const exit = await req(base, 'POST', '/api/developers/alice/exit', { token: apiKey, body: {} });
  assert.equal(exit.status, 200);
  assert.equal(exit.data.revokedDevices, 2);
  const blocked = await requestToken(base, apiKey);
  assert.equal(blocked.status, 403);
  assert.equal(blocked.data.error.code, 'DEVICE_IDENTITY_INVALID',
    'a revoked device can no longer sign token requests');
});

test('rate limiting and body size cap', async (t) => {
  const { base } = await start(t, { rateLimitPerMinute: 5, bodyLimitBytes: 1024 });
  let last;
  for (let i = 0; i < 7; i += 1) last = await req(base, 'GET', '/api/signer/public-key');
  assert.equal(last.status, 429);
  assert.equal(last.data.error.code, 'RATE_LIMITED');
  const health = await req(base, 'GET', '/health');
  assert.equal(health.status, 200, 'health stays available under rate limiting');

  const second = await start(t, { bodyLimitBytes: 1024 });
  const big = await req(second.base, 'POST', '/api/admin/login', {
    body: { username: 'operator', password: 'x'.repeat(5000) },
  });
  assert.equal(big.status, 413);
  assert.equal(big.data.error.code, 'BODY_TOO_LARGE');
});

test('database holds no code strings, plain keys, session tokens, or nonces', async (t) => {
  const { base, backend, dir } = await start(t);
  const op = await operatorToken(base);
  const { apiKey, deviceKeys } = await setupWorkspaceAppDevice(base, op);
  await req(base, 'POST', '/api/signals', {
    token: apiKey,
    body: { type: 'submit', appId: 'shop', submissionId: 's1', actorId: 'alice', diff: 'SECRET_CODE_STRING' },
  });
  const issued = await requestToken(base, apiKey);
  const decrypted = verifyPacket(issued.data.tokenPacket, deviceKeys.privateKey);
  backend.db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
  const dbBytes = fs.readFileSync(path.join(dir, 'backend.db')).toString('latin1');
  for (const secret of ['SECRET_CODE_STRING', apiKey, op, decrypted.claims.nonce,
    deviceKeys.privateKey, ADMIN.password, 'test-signer-passphrase']) {
    assert.ok(!dbBytes.includes(secret), `database must not contain: ${secret.slice(0, 24)}…`);
  }
  const signerFile = fs.readFileSync(path.join(dir, 'signer-key.json'), 'utf8');
  assert.ok(!signerFile.includes('PRIVATE KEY'), 'signer private key must be encrypted at rest');
  assert.equal(fs.statSync(path.join(dir, 'signer-key.json')).mode & 0o777, 0o600);
});

test('backup and restore drill', async (t) => {
  const { base, dir } = await start(t);
  const op = await operatorToken(base);
  await createWorkspace(base, op, { name: 'Drill workspace' });
  const dbPath = path.join(dir, 'backend.db');
  const backupPath = path.join(dir, 'backups', 'drill.db');
  const scripts = path.join(__dirname, '..', 'scripts');
  await execFileAsync(process.execPath, ['--experimental-sqlite', path.join(scripts, 'backup.js'), dbPath, backupPath]);
  assert.ok(fs.existsSync(backupPath));
  // Restore refuses to overwrite without --force.
  await assert.rejects(
    execFileAsync(process.execPath, ['--experimental-sqlite', path.join(scripts, 'restore.js'), backupPath, dbPath]));
  const restoredPath = path.join(dir, 'restored.db');
  await execFileAsync(process.execPath,
    ['--experimental-sqlite', path.join(scripts, 'restore.js'), backupPath, restoredPath]);
  const restored = createBackend({
    dbPath: restoredPath, dataDir: dir, adminUser: ADMIN.username,
    adminPassword: ADMIN.password, signerPassphrase: 'test-signer-passphrase', testingFree: true,
  });
  const address = await restored.listen(0);
  t.after(async () => { await restored.close(); });
  const restoredBase = `http://127.0.0.1:${address.port}`;
  const restoredOp = await operatorToken(restoredBase);
  const list = await req(restoredBase, 'GET', '/api/workspaces', { token: restoredOp });
  assert.equal(list.data.workspaces.length, 1);
  assert.equal(list.data.workspaces[0].name, 'Drill workspace');
});

test('operator emergency release requires step-up for that workspace', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { workspace, apiKey } = await setupWorkspaceAppDevice(base, op);
  await req(base, 'POST', '/api/emergency-lock', {
    token: apiKey, body: { reason: 'incident', servers: ['srv-1'] },
  });
  const noStep = await req(base, 'POST', '/api/emergency-lock/release', {
    token: op, body: { workspaceId: workspace.id, reason: 'operator release' },
  });
  assert.equal(noStep.status, 401);
  assert.equal(noStep.data.error.code, 'STEP_UP_REQUIRED');
  const step = await stepUp(base, op, `emergency.release:${workspace.id}`);
  const released = await req(base, 'POST', '/api/emergency-lock/release', {
    token: op, stepUp: step, body: { workspaceId: workspace.id, reason: 'operator release' },
  });
  assert.equal(released.status, 201);
  assert.equal(released.data.emergency.locked, false);
});

test('demo seed is labelled and only present when enabled', async (t) => {
  const plain = await start(t);
  const op1 = await operatorToken(plain.base);
  const empty = await req(plain.base, 'GET', '/api/workspaces', { token: op1 });
  assert.equal(empty.data.workspaces.length, 0);
  const seeded = await start(t, { seedDemo: true, devMode: true });
  const op2 = await operatorToken(seeded.base);
  const list = await req(seeded.base, 'GET', '/api/workspaces', { token: op2 });
  assert.equal(list.data.workspaces.length, 1);
  assert.equal(list.data.workspaces[0].demo, true);
  assert.match(list.data.workspaces[0].name, /demo/i);
});

test('demo workspace can be deleted with step-up; real workspace cannot', async (t) => {
  const seeded = await start(t, { seedDemo: true, devMode: true });
  const op = await operatorToken(seeded.base);
  const list = await req(seeded.base, 'GET', '/api/workspaces', { token: op });
  const demo = list.data.workspaces[0];
  const real = await createWorkspace(seeded.base, op, { name: 'Medusa' });
  // Licence state carries the workspace name so Desktop can sync it.
  const lic = await req(seeded.base, 'GET', '/api/licence/state', { token: real.apiKey });
  assert.equal(lic.data.workspaceName, 'Medusa');
  assert.equal(lic.data.demo, false);
  // Real workspace: delete-demo refused even with step-up.
  let step = await stepUp(seeded.base, op, `workspace.delete-demo:${real.workspace.id}`);
  const refused = await req(seeded.base, 'POST',
    `/api/workspaces/${real.workspace.id}/delete-demo`, { token: op, stepUp: step, body: {} });
  assert.equal(refused.status, 409);
  // Demo workspace: deleted with its demo rows.
  step = await stepUp(seeded.base, op, `workspace.delete-demo:${demo.id}`);
  const deleted = await req(seeded.base, 'POST',
    `/api/workspaces/${demo.id}/delete-demo`, { token: op, stepUp: step, body: {} });
  assert.equal(deleted.status, 200);
  const after = await req(seeded.base, 'GET', '/api/workspaces', { token: op });
  assert.deepEqual(after.data.workspaces.map((w) => w.name), ['Medusa']);
});
