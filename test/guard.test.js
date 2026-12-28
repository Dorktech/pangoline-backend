'use strict';
/**
 * Attacks on the backend itself, blocked by the Pangoline guard.
 * Mirrors library rules: pangoline-agent routes, pangoline canary /
 * code_lock, pangoline-algorithm-packs invariants, pangoline-alert
 * unusual access, pangoline-control-plane emergency, pangoline-crypto
 * signed config. The guard is a JS implementation of those rules
 * (library is Python, backend is Node); the route detector test below
 * runs the actual Python library detector when it is present, and
 * scripts/check-guard-drift.py checks the shared rule vectors.
 */
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { createBackend, verifyPacket } = require('../src/server');
const {
  ROUTE_REGISTRY, RULE_VECTORS, assertRouteCoverage, detectorRouteList,
  validateGuardConfig, DEFAULT_GUARD_CONFIG,
} = require('../src/pangoline-guard');
const {
  ADMIN, start, req, operatorToken, stepUp, createWorkspace,
  addDevice, setupWorkspaceAppDevice, requestToken,
} = require('./helpers');

const execFileAsync = promisify(execFile);

async function guardAlerts(base, opToken) {
  const { status, data } = await req(base, 'GET', '/api/signals?type=alert', { token: opToken });
  assert.equal(status, 200);
  return data.signals.filter((s) => s.actorId === 'pangoline-guard');
}

test('route coverage: every route classified, startup check fails closed on a gap', async (t) => {
  const coverage = assertRouteCoverage(ROUTE_REGISTRY);
  assert.equal(coverage.total, ROUTE_REGISTRY.length);
  for (const entry of ROUTE_REGISTRY) {
    assert.ok(['public', 'operator', 'workspace', 'safety'].includes(entry.classification),
      `${entry.method} ${entry.pattern} classification`);
    if (entry.classification !== 'public') assert.notEqual(entry.auth, 'public');
  }
  // A new sensitive route without a registry entry fails closed.
  assert.throws(
    () => assertRouteCoverage([...ROUTE_REGISTRY, { method: 'POST', pattern: '/api/admin/wipe' }]),
    /no guard registry entry/);
  // A stale registry entry (route removed, entry kept) also fails.
  assert.throws(
    () => assertRouteCoverage(ROUTE_REGISTRY.slice(1)),
    /not served/);
  // Shared rule vectors drive the floors and invariant list.
  assert.equal(RULE_VECTORS.floors.maxTokenTtlSec, 900);
  assert.ok(RULE_VECTORS.invariants.includes('code_lock.no_self_approval'));
  assert.ok(RULE_VECTORS.forbiddenPayloadKeys.includes('sourcecode'));
  // guard-routes.json must match the registry exactly (no drift).
  const onDisk = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'guard-routes.json'), 'utf8'));
  assert.deepEqual(onDisk, detectorRouteList());

  const { base } = await start(t);
  const op = await operatorToken(base);
  const status = await req(base, 'GET', '/api/guard/status', { token: op });
  assert.equal(status.status, 200);
  assert.equal(status.data.guard.routeCoverage.total, ROUTE_REGISTRY.length);
  assert.equal(status.data.guard.hardMode, 'enforce');
  assert.equal(status.data.guard.behaviourMode, 'shadow');
  assert.equal(status.data.guard.canary.seeded, true);
  const { apiKey } = await createWorkspace(base, op);
  assert.equal((await req(base, 'GET', '/api/guard/status', { token: apiKey })).status, 401);
});

test('library route detector (Python pangoline-agent) finds 0 unprotected routes', async (t) => {
  const libraryAgent = path.join(__dirname, '..', '..', 'guardrail-unified-release-v0.4', 'pangoline-agent');
  if (!fs.existsSync(path.join(libraryAgent, 'pangoline_agent', 'routes.py'))) {
    t.skip('Pangoline library not present next to the backend; detector not run');
    return;
  }
  const { stdout } = await execFileAsync('python3',
    ['-m', 'pangoline_agent', 'routes', '--routes-file',
      path.join(__dirname, '..', 'guard-routes.json')],
    { env: { ...process.env, PYTHONPATH: libraryAgent } });
  assert.match(stdout, /0 unprotected/);
});

test('route auth classes are enforced by the guard before handlers', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await createWorkspace(base, op);
  assert.equal((await req(base, 'GET', '/health')).status, 200);
  assert.equal((await req(base, 'GET', '/api/signer/public-key')).status, 200);
  assert.equal((await req(base, 'GET', '/api/workspaces')).status, 401);
  assert.equal((await req(base, 'GET', '/api/status', { token: apiKey })).status, 401);
  // Operator session is not a workspace key.
  assert.equal((await req(base, 'POST', '/api/apps', { token: op, body: { appId: 'x' } })).status, 401);
  assert.equal((await req(base, 'POST', '/api/tokens/request', { body: {} })).status, 401);
});

test('IDOR: cross-workspace access answers 404 (no oracle) and still alerts', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const a = await setupWorkspaceAppDevice(base, op, { name: 'A' });
  const b = await setupWorkspaceAppDevice(base, op, { name: 'B' }, 'dev-b-only');
  const bToken = await requestToken(base, b.apiKey, { deviceId: 'dev-b-only' });
  assert.equal(bToken.status, 201, JSON.stringify(bToken.data));
  const bSignal = await req(base, 'POST', '/api/signals', {
    token: b.apiKey,
    body: { type: 'submit', appId: 'shop', submissionId: 'sub-1', actorId: 'alice', diffHash: 'd1', baseHash: 'base1' },
  });
  assert.equal(bSignal.status, 201);

  const attempts = [
    await req(base, 'GET', `/api/signals/${bSignal.data.signal.id}`, { token: a.apiKey }),
    await req(base, 'POST', `/api/signals/${bSignal.data.signal.id}/ack`,
      { token: a.apiKey, body: { serverId: 'srv-1', ackState: 'acknowledged' } }),
    await req(base, 'POST', `/api/tokens/${bToken.data.tokenHash}/revoke`, { token: a.apiKey, body: {} }),
    await req(base, 'GET', `/api/licence/state?workspaceId=${b.workspace.id}`, { token: a.apiKey }),
    await requestToken(base, a.apiKey, { deviceId: 'dev-b-only' }),
    await req(base, 'POST', '/api/devices/dev-b-only/revoke', { token: a.apiKey, body: {} }),
  ];
  const bDec = verifyPacket(bToken.data.tokenPacket, b.deviceKeys.privateKey);
  const verifyAttempt = await req(base, 'POST', '/api/tokens/verify',
    { token: a.apiKey, body: { token: bDec, deviceId: 'dev-b-only' } });
  // Every cross-tenant lookup answers 404 NOT_FOUND, identical to a
  // truly absent id: no existence oracle. The probe is still alerted.
  for (const attempt of attempts) {
    assert.equal(attempt.status, 404, JSON.stringify(attempt.data));
    assert.equal(attempt.data.error.code, 'NOT_FOUND');
  }
  assert.equal(verifyAttempt.status, 403);
  assert.equal(verifyAttempt.data.error.code, 'TOKEN_INVALID');
  // B's token was not revoked by A and still verifies for B.
  const ok = await req(base, 'POST', '/api/tokens/verify',
    { token: b.apiKey, body: { token: bDec, deviceId: 'dev-b-only' } });
  assert.equal(ok.status, 200, JSON.stringify(ok.data));
  // Alerts recorded and visible to the operator (Alerts & emergency API).
  const alerts = await guardAlerts(base, op);
  assert.ok(alerts.some((s) => s.reason.includes('guard:scope.idor')), JSON.stringify(alerts));
});

test('invariants: ttl cap, one area/action, negative amounts, renewal bounds, emergency reason', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);

  const ttl = await requestToken(base, apiKey, { ttlSec: 901 });
  assert.equal(ttl.status, 400);
  assert.equal(ttl.data.error.rule, 'code_lock.token_ttl_cap');

  const area = await requestToken(base, apiKey, { area: 'checkout,billing' });
  assert.equal(area.status, 400);
  assert.equal(area.data.error.code, 'GUARD_INVARIANT_VIOLATION');
  assert.equal(area.data.error.rule, 'code_lock.one_area_one_action');

  const wildcard = await requestToken(base, apiKey, { action: '*' });
  assert.equal(wildcard.status, 400);
  assert.equal(wildcard.data.error.rule, 'code_lock.one_area_one_action');

  const negative = await requestToken(base, apiKey, { amount: -5 });
  assert.equal(negative.status, 400);
  assert.equal(negative.data.error.rule, 'algorithm_pack.non_negative');

  for (const days of [0, 3651, -3]) {
    const renewal = await req(base, 'POST', '/api/licence/renew-request',
      { token: apiKey, body: { days } });
    assert.equal(renewal.status, 400, `days=${days}: ${JSON.stringify(renewal.data)}`);
  }

  const release = await req(base, 'POST', '/api/emergency-lock/release',
    { token: apiKey, body: {} });
  assert.equal(release.status, 400);
  assert.equal(release.data.error.rule, 'control_plane.emergency_reason');

  const alerts = await guardAlerts(base, op);
  for (const rule of ['code_lock.token_ttl_cap', 'code_lock.one_area_one_action',
    'algorithm_pack.non_negative', 'control_plane.emergency_reason']) {
    assert.ok(alerts.some((s) => s.reason.includes(`guard:${rule}`)), `alert for ${rule}`);
  }
  // Genuine request still passes.
  assert.equal((await requestToken(base, apiKey)).status, 201);
});

test('invariants: self-approval and publish without senior pass blocked; publish idempotent', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);
  await addDevice(base, apiKey, 'dev-admin', 'ip-admin', 'ip_admin');
  const submit = await req(base, 'POST', '/api/signals', {
    token: apiKey,
    body: { type: 'submit', appId: 'shop', submissionId: 'sub-9', actorId: 'alice', diffHash: 'd9', baseHash: 'base9' },
  });
  assert.equal(submit.status, 201);

  const selfApprove = await req(base, 'POST', '/api/signals', {
    token: apiKey,
    body: { type: 'senior_pass', appId: 'shop', submissionId: 'sub-9', approverId: 'alice', diffHash: 'd9', baseHash: 'base9' },
  });
  assert.equal(selfApprove.status, 403);
  assert.equal(selfApprove.data.error.code, 'SELF_APPROVAL_FORBIDDEN');
  assert.equal(selfApprove.data.error.rule, 'code_lock.no_self_approval');

  const earlyPublish = await req(base, 'POST', '/api/signals', {
    token: apiKey,
    body: { type: 'publish', appId: 'shop', submissionId: 'sub-9', actorId: 'ip-admin', diffHash: 'd9', baseHash: 'base9', idempotencyKey: 'pub-9' },
  });
  assert.equal(earlyPublish.status, 409);
  assert.equal(earlyPublish.data.error.code, 'NO_SENIOR_PASS');
  assert.equal(earlyPublish.data.error.rule, 'algorithm_pack.publish_after_pass');

  const pass = await req(base, 'POST', '/api/signals', {
    token: apiKey,
    body: { type: 'senior_pass', appId: 'shop', submissionId: 'sub-9', approverId: 'senior-1', diffHash: 'd9', baseHash: 'base9' },
  });
  assert.equal(pass.status, 201, JSON.stringify(pass.data));
  const publishBody = {
    type: 'publish', appId: 'shop', submissionId: 'sub-9', actorId: 'ip-admin',
    diffHash: 'd9', baseHash: 'base9', idempotencyKey: 'pub-9',
  };
  const first = await req(base, 'POST', '/api/signals', { token: apiKey, body: publishBody });
  const retry = await req(base, 'POST', '/api/signals', { token: apiKey, body: publishBody });
  assert.equal(first.status, 201);
  assert.equal(retry.status, 200);
  assert.equal(retry.data.idempotent, true);
  assert.equal(retry.data.signal.id, first.data.signal.id);

  const alerts = await guardAlerts(base, op);
  assert.ok(alerts.some((s) => s.reason.includes('guard:code_lock.no_self_approval')));
  assert.ok(alerts.some((s) => s.reason.includes('guard:algorithm_pack.publish_after_pass')));
});

test('licence vs delivery invariant, with safety carve-out intact', async (t) => {
  const { base, backend } = await start(t, { testingFree: false });
  const op = await operatorToken(base);
  const { workspace, apiKey } = await setupWorkspaceAppDevice(base, op, { licenceDays: 1 });
  backend.db.prepare('UPDATE workspaces SET licence_expires_at = ? WHERE id = ?')
    .run(new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).toISOString(), workspace.id);

  const blocked = await requestToken(base, apiKey);
  assert.equal(blocked.status, 403);
  assert.equal(blocked.data.error.code, 'LICENCE_EXPIRED');
  assert.equal(blocked.data.error.rule, 'algorithm_pack.licence_vs_delivery');

  // Safety actions are never licence-blocked (locked floor).
  const safetyToken = await requestToken(base, apiKey, { action: 'emergency_release' });
  assert.equal(safetyToken.status, 201, JSON.stringify(safetyToken.data));
  const release = await req(base, 'POST', '/api/emergency-lock/release',
    { token: apiKey, body: { reason: 'incident over' } });
  assert.equal(release.status, 201, JSON.stringify(release.data));
});

test('canary key use: 403, critical alert, source locked until operator release', async (t) => {
  const { base, backend } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);
  const canary = backend.guard.canary.value;
  assert.ok(canary && canary.startsWith('pgl_canary_'));
  // Only the hash is in the database.
  const rows = backend.db.prepare('SELECT token_hash FROM guard_canaries').all();
  assert.equal(rows.length, 1);
  assert.ok(!rows[0].token_hash.includes(canary));

  const use = await req(base, 'GET', '/api/tokens', { token: canary });
  assert.equal(use.status, 403);
  assert.equal(use.data.error.code, 'CANARY_TRIGGERED');
  assert.equal(use.data.error.rule, 'canary.triggered');

  // Source is locked for workspace/anonymous use; operator still works.
  const locked = await req(base, 'GET', '/api/licence/state', { token: apiKey });
  assert.equal(locked.status, 403);
  assert.equal(locked.data.error.code, 'GUARD_LOCKED');
  const alerts = await guardAlerts(base, op);
  assert.ok(alerts.some((s) => s.severity === 'critical'
    && s.reason.includes('guard:canary.triggered')), JSON.stringify(alerts));

  // Operator release needs step-up bound to the exact source.
  const noStep = await req(base, 'POST', '/api/guard/locks/release',
    { token: op, body: { sourceKey: 'ip:127.0.0.1' } });
  assert.equal(noStep.status, 401);
  const step = await stepUp(base, op, 'guard.lock.release:ip:127.0.0.1');
  const released = await req(base, 'POST', '/api/guard/locks/release',
    { token: op, stepUp: step, body: { sourceKey: 'ip:127.0.0.1' } });
  assert.equal(released.status, 200, JSON.stringify(released.data));
  assert.equal(released.data.released, true);
  assert.equal((await req(base, 'GET', '/api/licence/state', { token: apiKey })).status, 200);

  // Canary value smuggled in a request body also triggers.
  const bodyUse = await req(base, 'POST', '/api/signals', {
    token: apiKey, body: { type: 'alert', reason: `found key ${canary} in a dump` },
  });
  assert.equal(bodyUse.status, 403);
  assert.equal(bodyUse.data.error.code, 'CANARY_TRIGGERED');
});

test('auth failure burst: shadow alerts but allows, enforce locks', async (t) => {
  const shadow = await start(t, {
    guardConfig: { authFailureBurst: { threshold: 3, windowSec: 300 } },
  });
  for (let i = 0; i < 3; i += 1) {
    const bad = await req(shadow.base, 'POST', '/api/admin/login',
      { body: { username: 'operator', password: 'wrong' } });
    assert.equal(bad.status, 401);
  }
  const op = await operatorToken(shadow.base); // shadow: not locked out
  const alerts = await guardAlerts(shadow.base, op);
  assert.ok(alerts.some((s) => s.reason.includes('guard:unusual_access.auth_failure_burst')));

  const enforce = await start(t, {
    guardConfig: { behaviourMode: 'enforce', authFailureBurst: { threshold: 3, windowSec: 300 } },
  });
  for (let i = 0; i < 3; i += 1) {
    await req(enforce.base, 'POST', '/api/admin/login',
      { body: { username: 'operator', password: 'wrong' } });
  }
  const lockedOut = await req(enforce.base, 'POST', '/api/admin/login', { body: ADMIN });
  assert.equal(lockedOut.status, 429);
  assert.equal(lockedOut.data.error.code, 'GUARD_UNUSUAL_ACCESS');
});

test('token request burst and odd hours: shadow alerts, enforce quarantines/blocks', async (t) => {
  const shadow = await start(t, {
    guardConfig: { tokenRequestBurst: { threshold: 3, windowSec: 60 } },
  });
  const shadowOp = await operatorToken(shadow.base);
  const shadowWs = await setupWorkspaceAppDevice(shadow.base, shadowOp);
  for (let i = 0; i < 4; i += 1) {
    assert.equal((await requestToken(shadow.base, shadowWs.apiKey)).status, 201);
  }
  const shadowAlerts = await guardAlerts(shadow.base, shadowOp);
  assert.ok(shadowAlerts.some((s) => s.reason.includes('guard:unusual_access.token_request_burst')));

  const enforce = await start(t, {
    guardConfig: { behaviourMode: 'enforce', tokenRequestBurst: { threshold: 2, windowSec: 60 } },
  });
  const enforceOp = await operatorToken(enforce.base);
  const enforceWs = await setupWorkspaceAppDevice(enforce.base, enforceOp);
  for (let i = 0; i < 4; i += 1) {
    assert.equal((await requestToken(enforce.base, enforceWs.apiKey)).status, 201);
  }
  const quarantined = await requestToken(enforce.base, enforceWs.apiKey);
  assert.equal(quarantined.status, 429);
  assert.equal(quarantined.data.error.code, 'GUARD_UNUSUAL_ACCESS');

  const hour = new Date().getUTCHours();
  const odd = await start(t, {
    guardConfig: {
      behaviourMode: 'enforce',
      oddHours: { start: hour, end: (hour + 1) % 24, timezone: 'UTC' },
    },
  });
  const oddOp = await operatorToken(odd.base);
  const oddWs = await setupWorkspaceAppDevice(odd.base, oddOp);
  const oddBlocked = await requestToken(odd.base, oddWs.apiKey);
  assert.equal(oddBlocked.status, 403);
  assert.equal(oddBlocked.data.error.rule, 'unusual_access.odd_hours');
  const oddAlerts = await guardAlerts(odd.base, oddOp);
  assert.ok(oddAlerts.some((s) => s.reason.includes('guard:unusual_access.odd_hours')));
});

test('signed guard config: verified on restart, tamper and floor-lowering fail closed', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'backend-guard-config-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const options = {
    dbPath: path.join(dir, 'backend.db'), dataDir: dir,
    adminUser: ADMIN.username, adminPassword: ADMIN.password,
    signerPassphrase: 'test-signer-passphrase', testingFree: true,
  };
  const first = createBackend(options);
  await first.close();
  const configFile = path.join(dir, 'guard-config.json');
  const signed = JSON.parse(fs.readFileSync(configFile, 'utf8'));
  assert.equal(signed.format, 'pangoline-backend-guard-config/1');
  assert.ok(signed.signature);

  // Restart with the untouched signed config works.
  const second = createBackend(options);
  assert.match(second.guard.configSource, /verified at startup/);
  await second.close();

  // Tampering with a threshold breaks the signature: refuse to start.
  signed.config.tokenRequestBurst.threshold = 100000;
  fs.writeFileSync(configFile, JSON.stringify(signed, null, 2));
  assert.throws(() => createBackend(options), /tampered|signature|fail closed/);

  // Floors cannot be lowered, even by a config the signer would sign.
  assert.throws(
    () => validateGuardConfig({ ...DEFAULT_GUARD_CONFIG, maxTokenTtlSec: 3600 }),
    /locked floor/);
  assert.throws(
    () => validateGuardConfig({ ...DEFAULT_GUARD_CONFIG, hardMode: 'shadow' }),
    /locked floor/);
  assert.throws(
    () => validateGuardConfig({ ...DEFAULT_GUARD_CONFIG, noSelfApproval: false }),
    /locked floor/);
  assert.throws(
    () => validateGuardConfig({ ...DEFAULT_GUARD_CONFIG, safetyCarveOut: false }),
    /locked floor/);
  const floorDir = fs.mkdtempSync(path.join(os.tmpdir(), 'backend-guard-floor-'));
  t.after(() => fs.rmSync(floorDir, { recursive: true, force: true }));
  assert.throws(() => createBackend({
    ...options,
    dbPath: path.join(floorDir, 'backend.db'), dataDir: floorDir,
    guardConfig: { maxTokenTtlSec: 86400 },
  }), /locked floor/);
});

test('rate limit burst is blocked through the guard with an alert', async (t) => {
  const { base } = await start(t, { rateLimitPerMinute: 5 });
  const op = await operatorToken(base);
  const { apiKey } = await createWorkspace(base, op);
  let last;
  for (let i = 0; i < 7; i += 1) {
    last = await req(base, 'GET', '/api/licence/state', { token: apiKey });
  }
  assert.equal(last.status, 429);
  assert.equal(last.data.error.code, 'RATE_LIMITED');
  assert.equal(last.data.error.rule, 'rate_limit.exceeded');
  const alerts = await guardAlerts(base, op);
  assert.ok(alerts.some((s) => s.reason.includes('guard:rate_limit.exceeded')));
});
