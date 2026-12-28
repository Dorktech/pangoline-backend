'use strict';
/** Shared test helpers, including device-signed requests. */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { createBackend, generateDeviceKeyPair, generateDeviceSigningKeyPair } = require('../src/server');
const { signDeviceRequest } = require('../src/crypto');

const ADMIN = { username: 'operator', password: 'test-admin-password' };

// base -> apiKey -> developerId -> { deviceId, signingPrivateKey }
const signersByBase = new Map();
function registerSigner(base, apiKey, developerId, device) {
  if (!signersByBase.has(base)) signersByBase.set(base, new Map());
  const byKey = signersByBase.get(base);
  if (!byKey.has(apiKey)) byKey.set(apiKey, new Map());
  byKey.get(apiKey).set(developerId, device);
}
function pickSigner(base, apiKey, urlPath, body) {
  const byDev = signersByBase.get(base)?.get(apiKey);
  if (!byDev || byDev.size === 0) return null;
  if (urlPath === '/api/tokens/request' && body?.deviceId) {
    for (const device of byDev.values()) {
      if (device.deviceId === body.deviceId) return device;
    }
  }
  const wanted = body?.approverId || body?.actorId || body?.subjectId;
  if (wanted && byDev.has(wanted)) return byDev.get(wanted);
  if (body?.type === 'senior_pass' || body?.type === 'senior_reject') {
    if (byDev.has('senior-1')) return byDev.get('senior-1');
  }
  if (byDev.has('alice')) return byDev.get('alice');
  return [...byDev.values()][0];
}
const SIGNED_PATHS = new Set([
  '/api/signals', '/api/emergency-lock', '/api/emergency-lock/release',
  '/api/tokens/request',
]);
function isSignedPath(urlPath) {
  return SIGNED_PATHS.has(urlPath) || /^\/api\/workspaces\/[^/]+\/rotate-key$/.test(urlPath);
}

async function start(t, options = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'backend-test-'));
  const backend = createBackend({
    dbPath: path.join(dir, 'backend.db'),
    dataDir: dir,
    adminUser: ADMIN.username,
    adminPassword: ADMIN.password,
    signerPassphrase: 'test-signer-passphrase',
    testingFree: true,
    ...options,
  });
  const address = await backend.listen(0);
  const base = `http://127.0.0.1:${address.port}`;
  t.after(async () => {
    await backend.close();
    signersByBase.delete(base);
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return { backend, base, dir };
}

/**
 * HTTP helper. Device-signed routes are signed automatically with the
 * registered signer matching the body's actor/approver/device, unless
 * sign:false (attack tests) or sign:{deviceId, signingPrivateKey,
 * nonce?, timestamp?} is given explicitly.
 */
async function req(base, method, urlPath, { token, stepUp, body, headers = {}, sign } = {}) {
  const rawBody = body === undefined ? undefined : JSON.stringify(body);
  const finalHeaders = {
    'content-type': 'application/json',
    ...(token ? { authorization: `Bearer ${token}` } : {}),
    ...(stepUp ? { 'x-step-up': stepUp } : {}),
    ...headers,
  };
  let signer = null;
  if (sign && typeof sign === 'object') signer = sign;
  else if (sign !== false && method === 'POST' && token && isSignedPath(urlPath)) {
    signer = pickSigner(base, token, urlPath, body || {});
  }
  if (signer) {
    const nonce = signer.nonce || crypto.randomBytes(16).toString('base64url');
    const timestamp = signer.timestamp || Math.floor(Date.now() / 1000);
    finalHeaders['x-pangoline-device-id'] = signer.deviceId;
    finalHeaders['x-pangoline-timestamp'] = String(timestamp);
    finalHeaders['x-pangoline-nonce'] = nonce;
    finalHeaders['x-pangoline-signature'] = signDeviceRequest(signer.signingPrivateKey, {
      method, path: urlPath, rawBody: rawBody || '', nonce, timestamp,
    });
  }
  const res = await fetch(base + urlPath, { method, headers: finalHeaders, body: rawBody });
  const data = await res.json().catch(() => ({}));
  return { status: res.status, data, headers: res.headers };
}

async function operatorToken(base) {
  const { status, data } = await req(base, 'POST', '/api/admin/login', { body: ADMIN });
  if (status !== 200) throw new Error(`operator login failed: ${JSON.stringify(data)}`);
  return data.sessionToken;
}
async function stepUp(base, opToken, action) {
  const { status, data } = await req(base, 'POST', '/api/admin/step-up', {
    token: opToken, body: { password: ADMIN.password, action },
  });
  if (status !== 200) throw new Error(`step-up failed: ${JSON.stringify(data)}`);
  return data.stepUpToken;
}
async function createWorkspace(base, opToken, overrides = {}) {
  const step = await stepUp(base, opToken, 'workspace.create');
  const { status, data } = await req(base, 'POST', '/api/workspaces', {
    token: opToken, stepUp: step,
    body: { name: 'Acme', contactRef: 'ops@acme.example', licenceTier: 'advanced', licenceDays: 365, ...overrides },
  });
  if (status !== 201) throw new Error(`workspace create failed: ${JSON.stringify(data)}`);
  return { workspace: data.workspace, apiKey: data.apiKey };
}
async function addDevice(base, apiKey, deviceId, developerId, role) {
  const deviceKeys = generateDeviceKeyPair();
  const signingKeys = generateDeviceSigningKeyPair();
  // Roles are assigned at registration (workspace-key holder): senior
  // pass now requires a senior/ip_admin device, so the senior fixture
  // registers as senior and everyone else as developer unless told.
  const assignedRole = role || (developerId.startsWith('senior') ? 'senior' : 'developer');
  const dev = await req(base, 'POST', '/api/devices/register', {
    token: apiKey,
    body: {
      deviceId, publicKey: deviceKeys.publicKey,
      signingPublicKey: signingKeys.publicKey, developerId, role: assignedRole,
    },
  });
  if (dev.status !== 201) throw new Error(`device register failed: ${JSON.stringify(dev.data)}`);
  registerSigner(base, apiKey, developerId, {
    deviceId, signingPrivateKey: signingKeys.privateKey,
  });
  return { deviceKeys, signingKeys };
}
async function setupWorkspaceAppDevice(base, opToken, overrides = {}, deviceId = 'dev-1') {
  const { workspace, apiKey } = await createWorkspace(base, opToken, overrides);
  const app = await req(base, 'POST', '/api/apps', {
    token: apiKey, body: { appId: 'shop', label: 'Shop', publishMode: 'connector', connectorRef: 'conn-1' },
  });
  if (app.status !== 201) throw new Error(`app create failed: ${JSON.stringify(app.data)}`);
  const alice = await addDevice(base, apiKey, deviceId, 'alice');
  const senior = await addDevice(base, apiKey, 'dev-senior', 'senior-1');
  return {
    workspace, apiKey,
    deviceKeys: alice.deviceKeys, signingKeys: alice.signingKeys,
    seniorDeviceKeys: senior.deviceKeys, seniorSigningKeys: senior.signingKeys,
  };
}
async function requestToken(base, apiKey, overrides = {}) {
  return req(base, 'POST', '/api/tokens/request', {
    token: apiKey,
    body: {
      appId: 'shop', action: 'publish', area: 'checkout', subjectId: 'alice',
      deviceId: 'dev-1', diffHash: 'diffhash-abc', ttlSec: 300, ...overrides,
    },
  });
}

module.exports = {
  ADMIN, start, req, operatorToken, stepUp, createWorkspace,
  addDevice, setupWorkspaceAppDevice, requestToken, registerSigner,
};
