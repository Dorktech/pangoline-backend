'use strict';
/**
 * Desktop-generated 30-second code relay, app-scoped.
 * Concept: one code per IP/app per developer, never per folder.
 * Admin Desktop Authority generates the code, encrypts it to the
 * paired phone, backend relays only the encrypted packet + hashes,
 * phone displays it, VS Code / CLI submits it with the folder to
 * open and the backend checks that folder against the developer's
 * grants for the app. Changing folder must not reset the code:
 * the folder named (if any) at issue/fetch time is ignored, and a
 * successful verify returns every granted folder for the app.
 * Plain code must never appear in backend responses or storage.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { start, req, operatorToken, setupWorkspaceAppDevice, addDevice } = require('./helpers');
const {
  generateDeviceKeyPair, generateDeviceSigningKeyPair, verifyPacket,
} = require('../src/server');

const sign = (d) => ({ deviceId: d.deviceId, signingPrivateKey: d.signingKeys.privateKey });
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const GRANTS = [
  { area: 'src/payments/**', access: 'edit' },
  { area: 'src/billing', access: 'edit' },
];
const GRANTED_FOLDERS = [
  { area: 'src/billing', access: 'edit', app_id: 'shop' },
  { area: 'src/payments/**', access: 'edit', app_id: 'shop' },
];

async function pairPhone(base, apiKey) {
  const issued = await req(base, 'POST', '/api/pairing-codes', {
    token: apiKey,
    body: {
      ip_name: 'Shop', app_id: 'shop', developer_id: 'alice',
      developer_name: 'Alice', role: 'developer',
      grants: GRANTS,
      ttl_minutes: 15,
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
  const keys = await addDevice(base, apiKey, deviceId, developerId);
  return { deviceId, signingKeys: keys.signingKeys };
}

// New contract: no area, no action -- the code is for the app.
// Legacy overrides may add them; the backend must normalise them away.
function desktopPacket(code, overrides = {}) {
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
    ...overrides,
  };
}

function verify(base, ide, code, overrides = {}) {
  return req(base, 'POST', '/api/tokens/verify-code', {
    sign: sign(ide),
    body: {
      device_id: ide.deviceId, app_id: 'shop',
      area: 'src/payments/checkout', action: 'unlock', code, ...overrides,
    },
  });
}

test('desktop app code: one relay packet serves any granted folder, folder change does not reset', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);
  const phone = await pairPhone(base, apiKey);
  const ide = await addIde(base, apiKey, 'ide-alice', 'alice');

  const code = '483920';
  const posted = await req(base, 'POST', '/api/codes/desktop', {
    token: apiKey, body: desktopPacket(code),
  });
  assert.equal(posted.status, 201, JSON.stringify(posted.data));
  assert.equal(posted.data.state, 'transferring');
  assert.equal(posted.data.scope, 'app');
  assert.equal(posted.data.area, '__app__');
  assert.equal(posted.data.action, 'unlock');
  assert.equal(posted.data.app_id, 'shop');
  assert.ok(!JSON.stringify(posted.data).includes(code), 'plain code leaked in response');

  // Legacy phone query naming a (different, ungranted) folder and a
  // different action still gets the same packet: fetch filters by
  // app only, so changing folder cannot hide or reset the code.
  const fetched = await req(base,
    'GET', '/api/tokens/desktop-relay/latest?appId=shop&area=src%2Fsecret&action=edit',
    { sign: sign(phone) });
  assert.equal(fetched.status, 200, JSON.stringify(fetched.data));
  assert.ok(fetched.data.code, JSON.stringify(fetched.data));
  assert.ok(fetched.data.code.tokenPacket.ciphertext);
  assert.equal(fetched.data.code.scope, 'app');
  assert.equal(fetched.data.code.app_id, 'shop');
  assert.equal(fetched.data.code.receipt.scope, 'app');
  assert.equal(fetched.data.code.receipt.area, '__app__');
  assert.equal(fetched.data.code.receipt.action, 'unlock');
  assert.ok(fetched.data.receipt_signature);
  assert.ok(!JSON.stringify(fetched.data).includes(code), 'plain code leaked to phone fetch');

  // A different app filter does not return this app's packet.
  const otherApp = await req(base,
    'GET', '/api/codes/me?app_id=other-app', { sign: sign(phone) });
  assert.equal(otherApp.status, 200, JSON.stringify(otherApp.data));
  assert.equal(otherApp.data.code, null);

  // Ungranted folder: refused, counted, but NOT burned -- the same
  // code still opens a granted folder afterwards.
  const ungranted = await verify(base, ide, code, { area: 'src/secret' });
  assert.equal(ungranted.status, 403, JSON.stringify(ungranted.data));
  assert.equal(ungranted.data.error.code, 'GRANT_DENIED');
  assert.equal(ungranted.data.attempts_remaining, 1);

  // Granted folder A opens, and the response lists folder B too, so
  // switching to B needs no new code.
  const verified = await verify(base, ide, code);
  assert.equal(verified.status, 200, JSON.stringify(verified.data));
  assert.equal(verified.data.ok, true);
  assert.equal(verified.data.scope, 'app');
  assert.equal(verified.data.app_id, 'shop');
  assert.equal(verified.data.area, 'src/payments/checkout');
  assert.equal(verified.data.action, 'unlock');
  assert.deepEqual(verified.data.granted_folders, GRANTED_FOLDERS);

  // Burned once: replaying the same code, even for granted folder
  // B, is refused.
  const replay = await verify(base, ide, code, { area: 'src/billing' });
  assert.equal(replay.status, 409, JSON.stringify(replay.data));
  assert.equal(replay.data.error.code, 'CODE_REPLAY');
});

test('desktop app code: legacy area/action normalised, wrong developer and wrong app refused without burning', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);
  await pairPhone(base, apiKey);
  const ide = await addIde(base, apiKey, 'ide-alice', 'alice');
  const bobIde = await addIde(base, apiKey, 'ide-bob', 'bob');

  // Legacy Desktop names an ungranted folder and edit: accepted and
  // normalised to app scope, never narrowed to that folder.
  const code = '731204';
  const posted = await req(base, 'POST', '/api/codes/desktop', {
    token: apiKey,
    body: desktopPacket(code, { area: 'src/secret', action: 'edit' }),
  });
  assert.equal(posted.status, 201, JSON.stringify(posted.data));
  assert.equal(posted.data.scope, 'app');
  assert.equal(posted.data.area, '__app__');
  assert.equal(posted.data.action, 'unlock');

  // Another developer's IDE cannot spend Alice's code. That is
  // wrong attempt 1 of 2, so 1 attempt remains and the code is
  // not burned: it still opens a granted folder different from
  // the one named at issue time.
  const wrongDeveloper = await verify(base, bobIde, code);
  assert.equal(wrongDeveloper.status, 403, JSON.stringify(wrongDeveloper.data));
  assert.equal(wrongDeveloper.data.ok, false);
  assert.equal(wrongDeveloper.data.attempts_remaining, 1);
  const verified = await verify(base, ide, code, { area: 'src/billing' });
  assert.equal(verified.status, 200, JSON.stringify(verified.data));
  assert.deepEqual(verified.data.granted_folders, GRANTED_FOLDERS);

  // A fresh code naming the wrong app is refused too (attempt 1
  // of 2), without burning it.
  const code2 = '902104';
  const posted2 = await req(base, 'POST', '/api/codes/desktop', {
    token: apiKey, body: desktopPacket(code2),
  });
  assert.equal(posted2.status, 201, JSON.stringify(posted2.data));
  const wrongApp = await verify(base, ide, code2, { app_id: 'other-app' });
  assert.equal(wrongApp.status, 403, JSON.stringify(wrongApp.data));
  assert.equal(wrongApp.data.error.code, 'APP_MISMATCH');
  assert.equal(wrongApp.data.attempts_remaining, 1);
  const verified2 = await verify(base, ide, code2, { area: 'src/billing' });
  assert.equal(verified2.status, 200, JSON.stringify(verified2.data));
});

test('desktop app code: no grant for the app, long expiry, publish action and other phone refused', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);
  const phone = await pairPhone(base, apiKey);
  const otherApp = await req(base, 'POST', '/api/apps', {
    token: apiKey, body: { appId: 'other-app', label: 'Other' },
  });
  assert.equal(otherApp.status, 201, JSON.stringify(otherApp.data));

  // Alice holds grants for shop only: no code for another app.
  const noGrant = await req(base, 'POST', '/api/codes/desktop', {
    token: apiKey, body: desktopPacket('111111', { app_id: 'other-app' }),
  });
  assert.equal(noGrant.status, 403, JSON.stringify(noGrant.data));
  assert.equal(noGrant.data.error.code, 'GRANT_DENIED');

  const longLived = desktopPacket('222222');
  longLived.exp = Math.floor(Date.now() / 1000) + 600;
  const tooLong = await req(base, 'POST', '/api/codes/desktop', {
    token: apiKey, body: longLived,
  });
  assert.equal(tooLong.status, 400, JSON.stringify(tooLong.data));

  // A display code is never a publish/submit token.
  const publish = await req(base, 'POST', '/api/codes/desktop', {
    token: apiKey, body: desktopPacket('444444', { action: 'publish' }),
  });
  assert.equal(publish.status, 400, JSON.stringify(publish.data));

  const ok = await req(base, 'POST', '/api/codes/desktop', {
    token: apiKey, body: desktopPacket('333333'),
  });
  assert.equal(ok.status, 201, JSON.stringify(ok.data));

  const bobKeys = await addDevice(base, apiKey, 'phone-bob', 'bob');
  const bob = { deviceId: 'phone-bob', signingKeys: bobKeys.signingKeys };
  const bobFetch = await req(base, 'GET', '/api/codes/me', { sign: sign(bob) });
  assert.ok(bobFetch.status === 403 || bobFetch.data.code === null,
    'other phone must not receive the packet: ' + JSON.stringify(bobFetch.data));

  const ownFetch = await req(base, 'GET', '/api/codes/me', { sign: sign(phone) });
  assert.equal(ownFetch.status, 200, JSON.stringify(ownFetch.data));
  assert.ok(ownFetch.data.code);
});

test('phone token request: app-scoped too, area optional and ignored', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const { apiKey } = await setupWorkspaceAppDevice(base, op);
  const phone = await pairPhone(base, apiKey);
  const ide = await addIde(base, apiKey, 'ide-alice', 'alice');

  // No area at all: the phone asks for the app code.
  const issued = await req(base, 'POST', '/api/tokens/request', {
    sign: sign(phone),
    body: { app_id: 'shop', action: 'unlock', device_id: phone.deviceId },
  });
  assert.equal(issued.status, 201, JSON.stringify(issued.data));
  assert.equal(issued.data.scope, 'app');
  assert.equal(issued.data.area, '__app__');
  assert.equal(issued.data.action, 'unlock');
  assert.equal(issued.data.ttl_sec, 30);
  const { claims } = verifyPacket(issued.data.tokenPacket, phone.deviceKeys.privateKey);
  assert.equal(claims.scope, 'app');
  assert.equal(claims.area, '__app__');
  assert.equal(claims.action, 'unlock');
  assert.equal(claims.app, 'shop');

  const verified = await verify(base, ide, claims.displayCode, { area: 'src/billing' });
  assert.equal(verified.status, 200, JSON.stringify(verified.data));
  assert.deepEqual(verified.data.granted_folders, GRANTED_FOLDERS);

  // Legacy phone naming an ungranted folder with edit: normalised,
  // and the code opens a granted folder for edit at verify time.
  const legacy = await req(base, 'POST', '/api/tokens/request', {
    sign: sign(phone),
    body: {
      app_id: 'shop', action: 'edit', area: 'src/secret',
      device_id: phone.deviceId, ttl_sec: 300,
    },
  });
  assert.equal(legacy.status, 201, JSON.stringify(legacy.data));
  assert.equal(legacy.data.scope, 'app');
  assert.equal(legacy.data.area, '__app__');
  assert.equal(legacy.data.ttl_sec, 30);
  const legacyCode = verifyPacket(
    legacy.data.tokenPacket, phone.deviceKeys.privateKey).claims.displayCode;
  const legacyVerified = await verify(base, ide, legacyCode, { action: 'edit' });
  assert.equal(legacyVerified.status, 200, JSON.stringify(legacyVerified.data));
  assert.equal(legacyVerified.data.action, 'edit');
});
