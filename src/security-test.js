'use strict';
/**
 * Pangoline Security Test — deterministic runner. No LLM, no AI
 * service, no API key. Two honest shapes:
 *
 * 1. URL target: real HTTP probes from this backend against the one
 *    authorised target. A generic URL cannot run the library's
 *    464-method catalogue (that needs the app's own deterministic
 *    control endpoint / source). The only profile is
 *    deep-deterministic: baseline checks (transport, headers,
 *    cookies, CORS, methods, exposed paths, error disclosure),
 *    class-level probes (injection/XSS/SSRF/redirect classes on
 *    discovered or synthetic parameters), then a crawl of the authorised
 *    target (katana-style, original implementation), runs
 *    per-parameter injection classes (dalfox-style XSS context
 *    checks, original payloads), auth/session, IDOR/BOLA with up
 *    to two supplied test accounts, business-logic, GraphQL/JWT/
 *    CORS/cache, transport, advanced probes (2FA/OAuth/SAML
 *    discovery and bypass shapes, HTTP smuggling/cache-deception
 *    indicators, OSINT/cloud exposure, stored/DOM XSS, GraphQL
 *    field authorisation, business race/idempotency/step-skip)
 *    and abuse-limit probes, plus
 *    ffuf-style content discovery (small original wordlist),
 *    Nuclei-template-class exposure/misconfig checks (original
 *    checks, not Nuclei templates) and httpx-style tech
 *    fingerprinting. External engines (httpx/katana/ffuf/Nuclei/
 *    dalfox/sqlmap/commix/nikto/ZAP) run as separate processes
 *    when their binaries are operator-configured via env or
 *    auto-detected; Nuclei runs the full http template tree when
 *    one is configured/auto-detected (intrusive/dos/fuzz tags
 *    excluded) and ZAP is driven headless (-cmd -quickurl).
 *    Absent engines are labelled inconclusive, never faked, and
 *    test-account credentials are never passed to an engine.
 *    Method ideas only were taken from sqlmap/commix/nikto (GPL:
 *    no code copied or embedded). See README licence table.
 * 2. GitHub target: static scan of files the Desktop fetched with
 *    its own GitHub connection and POSTed here (or, operator UI
 *    only, files this backend fetched from the named repo —
 *    public unauthenticated, private with a run-only token that
 *    is never stored), plus open-source
 *    code-scanning engines (Semgrep with original Pangoline rules
 *    or an operator-mounted pack, gitleaks, trufflehog with
 *    verification off, trivy deps/IaC/secrets offline, bandit,
 *    ESLint + eslint-plugin-security) run as separate processes
 *    over a private tmp copy. The GitHub token never reaches this
 *    backend, file contents are never stored — only findings
 *    (path + line + rule, never the matched text) are persisted.
 *
 * The 7 manual/external catalogue methods are listed on every run
 * as uncovered (status "manual"), never as passes.
 *
 * SSRF guard: the target hostname is resolved first and every
 * address is checked; private/loopback/link-local/reserved ranges
 * are refused unless the backend is in explicit dev mode
 * (allowLocal). Cloud metadata addresses are refused always.
 * Connections are pinned to a validated address (Host header and
 * TLS servername carry the real hostname, certificates are still
 * verified), so a DNS answer cannot change between check and
 * connect. Redirects are followed only for the base request, at
 * most 3 hops, re-validating every hop. Per-request timeout 5s,
 * concurrency 2, total request cap, response size cap.
 */
const http = require('node:http');
const https = require('node:https');
const dns = require('node:dns');
const net = require('node:net');
const tls = require('node:tls');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { execFile } = require('node:child_process');

const PROFILES = ['deep-deterministic'];
const PROFILE = 'deep-deterministic';
const LIMITS = Object.freeze({
  timeoutMs: 5000,
  concurrency: 2,
  maxRequests: 120,
  maxResponseBytes: 256 * 1024,
  maxRedirects: 3,
  maxFiles: 2000,
  maxFileBytes: 512 * 1024,
  // Lockfiles (yarn.lock / package-lock.json / Cargo.lock ...) are
  // routinely several MB in a monorepo; excluding them made the
  // dependency engines blind, so they get their own larger cap.
  maxLockfileBytes: 8 * 1024 * 1024,
  maxTotalFileBytes: 32 * 1024 * 1024,
  maxPathChars: 512,
  deepMaxRequests: 900,
  deepConcurrency: 3,
  // Soft deadline for the whole deep run: built-in phases plus the
  // external-engine budget (see runExternalEngines) must both
  // fit, so 75 minutes. This is a cap, not the expected duration:
  // at the raised engine rates a responsive target finishes far
  // sooner; the cap only stops a hung/slow target running forever.
  deepDeadlineMs: 75 * 60 * 1000,
  deepMaxPages: 40,
  deepMaxParams: 12,
});

// The catalogue's manual/external methods (pangoline-agent
// auto_pentest/deterministic.py MANUAL). Listed uncovered on
// every run; never counted as blocked/passed.
const MANUAL_CHECKS = Object.freeze([
  ['authenticator-biometric-lockout', 'needs a real phone biometric sensor and platform lockout behaviour'],
  ['mobile-cert-pinning', 'real MITM resistance needs a real device and a proxy; static config pre-check only'],
  ['mobile-biometric-bypass', 'needs a real device biometric sensor'],
  ['mobile-root-jailbreak-tamper', 'needs rooted/jailbroken real devices'],
  ['gap-helpdesk-reset', 'social-engineering test against human helpdesk process'],
  ['gap-token-screen-clipboard', 'screen/clipboard/notification capture on a real device'],
  ['gap-clipboard-autofill-leak', 'browser/device clipboard and autofill behaviour on a real client'],
].map(([id, reason]) => Object.freeze({
  checkId: `manual:${id}`,
  category: 'manual/external',
  title: id,
  status: 'manual',
  severity: 'info',
  level: 'manual',
  evidence: `manual/external, uncovered: ${reason}`,
  remediation: 'Run this as a manual/specialist test; it is not covered by this run.',
  engineStats: null,
})));

class SecurityTestError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

// ---------- SSRF address policy ----------
const METADATA_IPS = new Set(['169.254.169.254', '169.254.170.2', 'fd00:ec2::254', '100.100.100.200']);

function ipv4ToInt(ip) {
  return ip.split('.').reduce((acc, o) => ((acc << 8) | Number(o)) >>> 0, 0);
}
function ipv4In(ip, base, bits) {
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(base) & mask);
}
const BLOCKED_V4 = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24],
  ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16],
  ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24],
  ['224.0.0.0', 4], ['240.0.0.0', 4],
];

/** True when an address must never be probed (metadata always). */
function isBlockedIp(ip, { allowLocal = false } = {}) {
  if (!ip || typeof ip !== 'string') return true;
  const clean = ip.toLowerCase().replace(/^\[|\]$/g, '').split('%')[0];
  if (METADATA_IPS.has(clean)) return true;
  if (clean === '0.0.0.0' || clean === '::') return true;
  if (net.isIPv4(clean)) {
    if (!BLOCKED_V4.some(([base, bits]) => ipv4In(clean, base, bits))) return false;
    return !allowLocal;
  }
  if (net.isIPv6(clean)) {
    // IPv4-mapped / compatible forms are judged by the embedded v4.
    const mapped = clean.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/)
      || clean.match(/^::(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return isBlockedIp(mapped[1], { allowLocal });
    const blocked = clean === '::1'
      || /^fe[89ab]/.test(clean) // fe80::/10 link-local
      || /^f[cd]/.test(clean) // fc00::/7 unique-local
      || clean.startsWith('ff') // multicast
      || clean.startsWith('2001:db8:') || clean === '2001:db8::'; // documentation
    return blocked ? !allowLocal : false;
  }
  return true;
}

function isLocalHostname(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/\.$/, '');
  return h === 'localhost' || h.endsWith('.localhost')
    || h.endsWith('.local') || h.endsWith('.internal') || h.endsWith('.home.arpa');
}

const defaultLookup = (hostname) => dns.promises.lookup(hostname, { all: true, verbatim: true });

/**
 * Parse + resolve + policy-check a target URL. Returns
 * { url, addresses } with addresses safe to pin connections to.
 * Throws SecurityTestError (400) on any refusal.
 */
async function validateTargetUrl(rawUrl, { allowLocal = false, lookup = defaultLookup } = {}) {
  let url;
  try { url = new URL(String(rawUrl || '')); } catch {
    throw new SecurityTestError(400, 'VALIDATION', 'url must be a valid http(s) URL');
  }
  if (!['http:', 'https:'].includes(url.protocol)) {
    throw new SecurityTestError(400, 'VALIDATION', 'url must use http or https');
  }
  if (url.username || url.password) {
    throw new SecurityTestError(400, 'VALIDATION', 'url must not carry credentials');
  }
  if (!url.hostname || String(rawUrl).length > 2048) {
    throw new SecurityTestError(400, 'VALIDATION', 'url must carry a hostname (max 2048 chars)');
  }
  const hostname = url.hostname.replace(/^\[|\]$/g, '');
  if (isLocalHostname(hostname) && !allowLocal) {
    throw new SecurityTestError(400, 'SSRF_BLOCKED',
      'target hostname is local/internal; refused outside explicit dev mode');
  }
  let addresses;
  if (net.isIP(hostname)) {
    addresses = [{ address: hostname, family: net.isIPv6(hostname) ? 6 : 4 }];
  } else {
    try {
      addresses = await lookup(hostname);
    } catch {
      throw new SecurityTestError(400, 'TARGET_UNRESOLVABLE',
        'target hostname could not be resolved');
    }
    if (!Array.isArray(addresses) || addresses.length === 0) {
      throw new SecurityTestError(400, 'TARGET_UNRESOLVABLE',
        'target hostname could not be resolved');
    }
  }
  for (const entry of addresses) {
    if (isBlockedIp(entry.address, { allowLocal })) {
      throw new SecurityTestError(400, 'SSRF_BLOCKED',
        'target resolves to a private, loopback, link-local, reserved or metadata '
        + 'address; refused outside explicit dev mode (metadata always refused)');
    }
  }
  url.hash = '';
  return { url, addresses };
}

// ---------- probe plumbing ----------
const sleep = (ms) => new Promise((resolve) => { setTimeout(resolve, ms); });

function makeProber({ allowLocal, lookup, timeoutMs, maxRequests, maxResponseBytes, pacingMs = 0 }) {
  let requestsMade = 0;
  const addressCache = new Map();

  async function resolve(url) {
    const key = url.hostname;
    if (!addressCache.has(key)) {
      addressCache.set(key, await validateTargetUrl(url.toString(), { allowLocal, lookup }));
    }
    return addressCache.get(key);
  }

  /**
   * One HTTP request, pinned to a validated address. Never follows
   * redirects (the base-request follower re-validates each hop).
   * Returns status/headers/body text (capped); body is used only
   * for marker checks in memory and never stored or reported.
   */
  async function probe(url, { method = 'GET', headers = {}, body = null, binary = false } = {}) {
    if (requestsMade >= maxRequests) {
      return { skipped: true, status: 0, headers: {}, text: '', error: 'request cap reached' };
    }
    let validated;
    try {
      validated = await resolve(url);
    } catch (e) {
      return { blocked: true, status: 0, headers: {}, text: '', error: e.message };
    }
    requestsMade += 1;
    if (pacingMs) await sleep(pacingMs);
    const target = validated.addresses[0];
    const isHttps = url.protocol === 'https:';
    const port = url.port ? Number(url.port) : (isHttps ? 443 : 80);
    const hostHeader = url.port ? `${url.hostname}:${url.port}` : url.hostname;
    const finalHeaders = {
      'user-agent': 'Pangoline-Security-Test/1.0 (authorised deterministic test)',
      accept: '*/*',
      connection: 'close',
      ...headers,
    };
    if (!Object.keys(finalHeaders).some((k) => k.toLowerCase() === 'host')) {
      finalHeaders.host = hostHeader;
    }
    if (body !== null) finalHeaders['content-length'] = Buffer.byteLength(body);
    return new Promise((resolvePromise) => {
      const lib = isHttps ? https : http;
      const req = lib.request({
        protocol: url.protocol,
        hostname: target.address,
        family: target.family,
        port,
        path: `${url.pathname || '/'}${url.search || ''}`,
        method,
        headers: finalHeaders,
        // Certificate is verified against the real hostname even
        // though the socket goes to the pinned address.
        servername: net.isIP(url.hostname.replace(/^\[|\]$/g, '')) ? undefined : url.hostname,
        rejectUnauthorized: true,
        timeout: timeoutMs,
      }, (res) => {
        const chunks = [];
        let size = 0;
        let truncated = false;
        res.on('data', (chunk) => {
          size += chunk.length;
          if (size <= maxResponseBytes) chunks.push(chunk);
          else if (!truncated) {
            truncated = true;
            chunks.push(chunk.subarray(0, Math.max(0, maxResponseBytes - (size - chunk.length))));
            res.destroy();
          }
        });
        const done = () => {
          let tls = null;
          if (isHttps && res.socket && typeof res.socket.getPeerCertificate === 'function') {
            const cert = res.socket.getPeerCertificate() || {};
            tls = {
              protocol: typeof res.socket.getProtocol === 'function' ? res.socket.getProtocol() : null,
              authorized: Boolean(res.socket.authorized),
              validTo: cert.valid_to || null,
              subjectCn: cert.subject && cert.subject.CN ? String(cert.subject.CN) : null,
            };
          }
          const bodyBuffer = Buffer.concat(chunks);
          const result = {
            status: res.statusCode || 0,
            headers: res.headers || {},
            truncated,
            tls,
          };
          // binary: true keeps the raw bytes (image analysis) and skips
          // the utf8 decode; every other caller keeps the text shape.
          if (binary) result.buffer = bodyBuffer;
          else result.text = bodyBuffer.toString('utf8');
          resolvePromise(result);
        };
        res.on('end', done);
        res.on('error', done);
        res.on('close', done);
      });
      let settled = false;
      const fail = (message) => {
        if (settled) return;
        settled = true;
        resolvePromise({ status: 0, headers: {}, text: '', error: message });
      };
      req.on('timeout', () => { req.destroy(); fail(`timeout after ${timeoutMs}ms`); });
      req.on('error', (e) => {
        // Certificate failures are evidence, not a crash.
        if (e && /certificate|self.signed|unable to verify|altname/i.test(e.message || '')) {
          fail(`tls-certificate-error: ${String(e.code || 'CERT').slice(0, 40)}`);
        } else {
          fail(String((e && e.code) || 'request failed').slice(0, 60));
        }
      });
      if (body !== null) req.write(body);
      req.end();
    });
  }

  /**
   * WebSocket handshake probe with an attacker-chosen Origin,
   * pinned to the validated address like every other request. No
   * frames are ever sent: a 101 response is the whole evidence and
   * the socket is destroyed immediately. A normal HTTP response
   * (non-101) means the server refused the upgrade; a dead socket
   * means nothing answered.
   */
  async function wsUpgrade(url, { origin } = {}) {
    if (requestsMade >= maxRequests) {
      return { skipped: true, status: 0, upgraded: false, error: 'request cap reached' };
    }
    let validated;
    try {
      validated = await resolve(url);
    } catch (e) {
      return { blocked: true, status: 0, upgraded: false, error: e.message };
    }
    requestsMade += 1;
    if (pacingMs) await sleep(pacingMs);
    const target = validated.addresses[0];
    const isHttps = url.protocol === 'https:';
    const port = url.port ? Number(url.port) : (isHttps ? 443 : 80);
    const hostHeader = url.port ? `${url.hostname}:${url.port}` : url.hostname;
    return new Promise((resolvePromise) => {
      const lib = isHttps ? https : http;
      const req = lib.request({
        protocol: url.protocol,
        hostname: target.address,
        family: target.family,
        port,
        path: `${url.pathname || '/'}${url.search || ''}`,
        method: 'GET',
        headers: {
          'user-agent': 'Pangoline-Security-Test/1.0 (authorised deterministic test)',
          connection: 'Upgrade',
          upgrade: 'websocket',
          'sec-websocket-version': '13',
          'sec-websocket-key': crypto.randomBytes(16).toString('base64'),
          ...(origin ? { origin } : {}),
          host: hostHeader,
        },
        servername: net.isIP(url.hostname.replace(/^\[|\]$/g, '')) ? undefined : url.hostname,
        rejectUnauthorized: true,
        timeout: timeoutMs,
      });
      let settled = false;
      const settle = (result) => {
        if (settled) return;
        settled = true;
        resolvePromise(result);
      };
      req.on('upgrade', (res, socket) => {
        settle({ status: res.statusCode || 101, headers: res.headers || {}, upgraded: true });
        socket.destroy();
      });
      req.on('response', (res) => {
        settle({ status: res.statusCode || 0, headers: res.headers || {}, upgraded: false });
        res.resume();
        if (res.socket) res.socket.destroy();
      });
      req.on('timeout', () => {
        req.destroy();
        settle({ status: 0, headers: {}, upgraded: false, error: `timeout after ${timeoutMs}ms` });
      });
      req.on('error', (e) => settle({
        status: 0, headers: {}, upgraded: false,
        error: String((e && e.code) || 'request failed').slice(0, 60),
      }));
      req.end();
    });
  }

  /**
   * One raw HTTP request with caller-supplied header lines, pinned
   * to a validated address like probe(). Exists for ambiguous-
   * framing (request-smuggling indicator) probes that the normal
   * HTTP client would normalise away. The caller supplies header
   * lines only; request line, Host and Connection are built here,
   * the socket is closed after one response, and nothing is ever
   * pipelined or left for a following request to inherit.
   */
  async function rawProbe(url, { method = 'POST', path: rawPath = '/', headerLines = [], body = '' } = {}) {
    if (requestsMade >= maxRequests) {
      return { skipped: true, status: 0, headers: {}, text: '', error: 'request cap reached' };
    }
    let validated;
    try {
      validated = await resolve(url);
    } catch (e) {
      return { blocked: true, status: 0, headers: {}, text: '', error: e.message };
    }
    requestsMade += 1;
    if (pacingMs) await sleep(pacingMs);
    const target = validated.addresses[0];
    const isHttps = url.protocol === 'https:';
    const port = url.port ? Number(url.port) : (isHttps ? 443 : 80);
    const hostHeader = url.port ? `${url.hostname}:${url.port}` : url.hostname;
    const requestText = [
      `${method} ${rawPath} HTTP/1.1`,
      `Host: ${hostHeader}`,
      'User-Agent: Pangoline-Security-Test/1.0 (authorised deterministic test)',
      ...headerLines,
      'Connection: close',
      '',
      body,
    ].join('\r\n');
    return new Promise((resolvePromise) => {
      let settled = false;
      const chunks = [];
      let size = 0;
      const settle = (result) => {
        if (settled) return;
        settled = true;
        resolvePromise(result);
      };
      const finish = () => {
        const text = Buffer.concat(chunks).toString('latin1');
        const statusMatch = text.match(/^HTTP\/\d(?:\.\d)?\s+(\d{3})/);
        const headers = {};
        const headEnd = text.indexOf('\r\n\r\n');
        if (headEnd > 0) {
          for (const line of text.slice(0, headEnd).split('\r\n').slice(1)) {
            const colon = line.indexOf(':');
            if (colon > 0) {
              headers[line.slice(0, colon).trim().toLowerCase()] = line.slice(colon + 1).trim();
            }
          }
        }
        settle({
          status: statusMatch ? Number(statusMatch[1]) : 0,
          headers,
          text: headEnd >= 0 ? text.slice(headEnd + 4, headEnd + 4 + maxResponseBytes) : '',
          ...(statusMatch ? {} : { error: 'no HTTP response to raw probe' }),
        });
      };
      const socket = isHttps
        ? tls.connect({
          host: target.address, family: target.family, port,
          servername: net.isIP(url.hostname.replace(/^\[|\]$/g, '')) ? undefined : url.hostname,
          rejectUnauthorized: true, timeout: timeoutMs,
        })
        : net.connect({ host: target.address, family: target.family, port, timeout: timeoutMs });
      socket.on(isHttps ? 'secureConnect' : 'connect', () => {
        socket.write(requestText, 'latin1');
      });
      socket.on('data', (chunk) => {
        size += chunk.length;
        if (size <= maxResponseBytes + 8192) chunks.push(chunk);
        if (size > maxResponseBytes + 8192) socket.destroy();
      });
      socket.on('timeout', () => { socket.destroy(); finish(); });
      socket.on('error', (e) => {
        if (chunks.length) finish();
        else settle({
          status: 0, headers: {}, text: '',
          error: String((e && e.code) || 'raw request failed').slice(0, 60),
        });
      });
      socket.on('close', finish);
    });
  }

  return { probe, wsUpgrade, rawProbe, get requestsMade() { return requestsMade; } };
}

/** Run tasks with bounded concurrency (2), preserving order. */
async function pool(tasks, concurrency, fn) {
  const out = new Array(tasks.length);
  let next = 0;
  async function worker() {
    while (next < tasks.length) {
      const i = next;
      next += 1;
      out[i] = await fn(tasks[i], i);
      await sleep(20); // pacing: never hammer the target
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, tasks.length) }, worker));
  return out;
}

// ---------- check catalogue (URL) ----------
const SENSITIVE_PATHS = [
  '.env', '.env.local', '.git/config', '.git/HEAD', '.svn/entries',
  '.aws/credentials', '.ssh/id_rsa', 'id_rsa', 'wp-config.php',
  'config.php.bak', 'backup.sql', 'database.sql', 'backup.zip',
  '.DS_Store', 'phpinfo.php', 'server-status', 'actuator/env',
  'actuator/heapdump', 'package.json', 'composer.lock', '.npmrc',
  'web.config', 'appsettings.json', 'credentials.json',
  'service-account.json', '.env.production',
  'api-docs', 'swagger-ui.html',
]; // 28 exposed-path probes

const BASELINE_CHECK_COUNT = 5 /* transport */ + 9 /* headers */
  + 3 /* cookies */ + 2 /* cors */ + 2 /* methods */
  + SENSITIVE_PATHS.length + 2 /* robots/security.txt */
  + 3 /* listing/error/soft-404 */;
const FULL_EXTRA_CHECK_COUNT = 12;

function result(checkId, category, title, status, severity, evidence, remediation, level = 'instance') {
  return {
    checkId, category, title, status, severity, level,
    evidence: String(evidence).slice(0, 1200),
    remediation: remediation || '',
    // Only engine summary rows carry stats; every other row
    // (built-in, manual, engine finding) is null here.
    engineStats: null,
  };
}
const header = (res, name) => {
  const v = res && res.headers ? res.headers[name] : undefined;
  return Array.isArray(v) ? v.join(', ') : (v || '');
};

async function runUrlSecurityTest({
  url: rawUrl, profile = PROFILE, allowLocal = false,
  lookup = defaultLookup, onResult = null, onPhase = null,
  testAccounts = [], env = process.env, engineOptions = {}, dnsResolvers = null,
  deadlineMs = LIMITS.deepDeadlineMs,
  timeoutMs = LIMITS.timeoutMs, maxRequests = null,
} = {}) {
  if (profile !== PROFILE) {
    throw new SecurityTestError(400, 'VALIDATION',
      'Security Test runs the Deep deterministic profile only; '
      + 'Safe baseline and Full deterministic were removed.');
  }
  const isDeep = true;
  const { url } = await validateTargetUrl(rawUrl, { allowLocal, lookup });
  const prober = makeProber({
    allowLocal, lookup, timeoutMs,
    maxRequests: maxRequests == null
      ? (isDeep ? LIMITS.deepMaxRequests : LIMITS.maxRequests) : maxRequests,
    maxResponseBytes: LIMITS.maxResponseBytes,
    pacingMs: isDeep ? 10 : 0,
  });
  const concurrency = isDeep ? LIMITS.deepConcurrency : LIMITS.concurrency;
  if (onPhase) onPhase('baseline');
  const results = [];
  const emit = (r) => { results.push(r); if (onResult) onResult(r); };
  const origin = `${url.protocol}//${url.host}`;
  const at = (path) => new URL(path, `${origin}/`);

  // Base request, following at most 3 redirects, re-validating
  // every hop against the SSRF policy before connecting.
  let base = await prober.probe(url);
  let finalUrl = url;
  let redirectHops = 0;
  let redirectBlocked = false;
  while ([301, 302, 303, 307, 308].includes(base.status) && header(base, 'location')
    && redirectHops < LIMITS.maxRedirects) {
    let next;
    try { next = new URL(header(base, 'location'), finalUrl); } catch { break; }
    try {
      await validateTargetUrl(next.toString(), { allowLocal, lookup });
    } catch { redirectBlocked = true; break; }
    finalUrl = next;
    redirectHops += 1;
    base = await prober.probe(finalUrl);
  }
  const baseOk = base.status > 0;
  const baseEvidence = baseOk
    ? `GET ${finalUrl.pathname} -> ${base.status}${redirectHops ? ` after ${redirectHops} redirect(s)` : ''}`
    : `GET ${url.pathname} failed: ${base.error || 'no response'}`;

  // Soft-404 / error fingerprint first, so exposed-path 200s that
  // are really the app's catch-all page are not called findings.
  const randomPath = `/pangoline-not-found-${crypto.randomBytes(6).toString('hex')}`;
  const notFound = await prober.probe(at(randomPath));
  const notFoundHash = crypto.createHash('sha256').update(notFound.text || '').digest('hex');

  // ---- transport ----
  const isHttps = finalUrl.protocol === 'https:';
  emit(result('transport:https', 'transport', 'Served over HTTPS',
    !baseOk ? 'inconclusive' : isHttps ? 'blocked' : 'finding', 'high',
    baseOk ? `${baseEvidence}; final scheme ${finalUrl.protocol.replace(':', '')}`
      : baseEvidence,
    'Serve the app over HTTPS only and redirect HTTP to HTTPS.'));
  if (isHttps) {
    const httpUrl = new URL(finalUrl.toString());
    httpUrl.protocol = 'http:';
    if (httpUrl.port === '443') httpUrl.port = '';
    const httpRes = await prober.probe(httpUrl);
    const loc = header(httpRes, 'location');
    emit(result('transport:http-redirect', 'transport', 'HTTP redirects to HTTPS',
      httpRes.status === 0 ? 'inconclusive'
        : ([301, 302, 307, 308].includes(httpRes.status) && loc.startsWith('https://'))
          ? 'blocked' : 'finding', 'medium',
      `GET http://${httpUrl.host}${httpUrl.pathname} -> ${httpRes.status || httpRes.error}`
        + (loc ? `; Location scheme ${loc.split(':')[0]}` : '; no Location header'),
      'Redirect every HTTP request to the HTTPS origin.'));
  } else {
    emit(result('transport:http-redirect', 'transport', 'HTTP redirects to HTTPS',
      'inconclusive', 'medium',
      'target itself is HTTP, so there is no HTTPS endpoint to redirect to',
      'Serve the app over HTTPS only and redirect HTTP to HTTPS.'));
  }
  const tls = base.tls;
  emit(result('transport:tls-protocol', 'transport', 'TLS protocol version',
    !isHttps || !tls || !tls.protocol ? 'inconclusive'
      : /TLSv1\.[23]/.test(tls.protocol) ? 'blocked' : 'finding', 'medium',
    isHttps ? `negotiated ${tls && tls.protocol ? tls.protocol : 'unknown'}`
      : 'no TLS: target is HTTP',
    'Allow TLS 1.2 and TLS 1.3 only.'));
  let certStatus = 'inconclusive';
  let certEvidence = isHttps ? 'certificate details unavailable' : 'no TLS: target is HTTP';
  if (isHttps && base.error && String(base.error).startsWith('tls-certificate-error')) {
    certStatus = 'finding';
    certEvidence = `certificate verification failed (${base.error})`;
  } else if (isHttps && tls && tls.validTo) {
    const days = Math.floor((Date.parse(tls.validTo) - Date.now()) / 86400000);
    certStatus = tls.authorized && days > 14 ? 'blocked' : 'finding';
    certEvidence = `certificate authorised=${tls.authorized}, expires in ${days} day(s)`
      + (tls.subjectCn ? `, subject CN ${tls.subjectCn}` : '');
  }
  emit(result('transport:tls-certificate', 'transport', 'TLS certificate valid',
    certStatus, 'high', certEvidence,
    'Use a publicly trusted certificate and renew before expiry.'));
  const hsts = header(base, 'strict-transport-security');
  emit(result('transport:hsts', 'transport', 'Strict-Transport-Security header',
    !baseOk ? 'inconclusive' : hsts ? 'blocked' : 'finding', 'medium',
    baseOk ? (hsts ? `present (max-age ${(/max-age=(\d+)/.exec(hsts) || [])[1] || '?'})`
      : 'header absent on the base response') : baseEvidence,
    'Send Strict-Transport-Security with a long max-age on HTTPS responses.'));

  // ---- security headers ----
  const headerChecks = [
    ['headers:csp', 'Content-Security-Policy header', 'content-security-policy', 'high',
      'Send a Content-Security-Policy that restricts script sources.'],
    ['headers:x-content-type-options', 'X-Content-Type-Options: nosniff',
      'x-content-type-options', 'low', 'Send X-Content-Type-Options: nosniff.'],
    ['headers:referrer-policy', 'Referrer-Policy header', 'referrer-policy', 'low',
      'Send a Referrer-Policy such as strict-origin-when-cross-origin or no-referrer.'],
    ['headers:permissions-policy', 'Permissions-Policy header', 'permissions-policy', 'low',
      'Send a Permissions-Policy disabling unused browser features.'],
  ];
  for (const [id, title, name, severity, fix] of headerChecks) {
    const value = header(base, name);
    const okValue = name === 'x-content-type-options'
      ? /nosniff/i.test(value) : Boolean(value);
    emit(result(id, 'headers', title,
      !baseOk ? 'inconclusive' : okValue ? 'blocked' : 'finding', severity,
      baseOk ? (value ? `${name} present` : `${name} absent on the base response`) : baseEvidence,
      fix));
  }
  const csp = header(base, 'content-security-policy');
  emit(result('headers:csp-unsafe', 'headers', 'CSP avoids unsafe-inline/unsafe-eval',
    !baseOk || !csp ? 'inconclusive'
      : /unsafe-inline|unsafe-eval/.test(csp) ? 'finding' : 'blocked', 'medium',
    !csp ? 'no CSP to inspect' : /unsafe-inline|unsafe-eval/.test(csp)
      ? 'CSP allows unsafe-inline and/or unsafe-eval' : 'CSP has no unsafe-inline/unsafe-eval',
    'Remove unsafe-inline/unsafe-eval; use nonces or hashes for inline scripts.'));
  const frameOk = header(base, 'x-frame-options')
    || /frame-ancestors/.test(csp);
  emit(result('headers:frame-protection', 'headers', 'Clickjacking frame protection',
    !baseOk ? 'inconclusive' : frameOk ? 'blocked' : 'finding', 'medium',
    baseOk ? (frameOk ? 'X-Frame-Options or CSP frame-ancestors present'
      : 'neither X-Frame-Options nor CSP frame-ancestors present') : baseEvidence,
    'Send X-Frame-Options: DENY/SAMEORIGIN or CSP frame-ancestors.'));
  for (const [id, title, name] of [
    ['headers:server-disclosure', 'Server header version disclosure', 'server'],
    ['headers:powered-by-disclosure', 'X-Powered-By disclosure', 'x-powered-by'],
  ]) {
    const value = header(base, name);
    emit(result(id, 'headers', title,
      !baseOk ? 'inconclusive' : value ? 'finding' : 'blocked', 'low',
      baseOk ? (value ? `${name} header present (${value.split('/')[0].slice(0, 40)})`
        : `${name} header absent`) : baseEvidence,
      `Remove or genericise the ${name} header.`));
  }
  const cacheControl = header(base, 'cache-control');
  emit(result('headers:cache-control', 'headers', 'Cache-Control on base response',
    !baseOk ? 'inconclusive' : cacheControl ? 'blocked' : 'inconclusive', 'low',
    baseOk ? (cacheControl ? `cache-control: ${cacheControl.slice(0, 80)}`
      : 'no Cache-Control header; sensitivity of this page is unknown to the probe')
      : baseEvidence,
    'Set explicit Cache-Control; no-store for authenticated/sensitive pages.'));

  // ---- cookies ----
  const setCookies = (base.headers && base.headers['set-cookie']) || [];
  const cookieList = Array.isArray(setCookies) ? setCookies : [setCookies];
  for (const [id, title, flag] of [
    ['cookies:secure', 'Cookie Secure flag', /;\s*secure\b/i],
    ['cookies:httponly', 'Cookie HttpOnly flag', /;\s*httponly\b/i],
    ['cookies:samesite', 'Cookie SameSite attribute', /;\s*samesite=/i],
  ]) {
    if (!cookieList.length) {
      emit(result(id, 'cookies', title, 'inconclusive', 'medium',
        'base response set no cookies, so cookie flags were not exercised',
        'Set Secure, HttpOnly and SameSite on session cookies.'));
    } else {
      const missing = cookieList.filter((c) => !flag.test(c)).length;
      emit(result(id, 'cookies', title, missing ? 'finding' : 'blocked', 'medium',
        `${cookieList.length} cookie(s) set, ${missing} missing the flag (names only: ${
          cookieList.map((c) => String(c).split('=')[0].slice(0, 32)).join(', ')})`,
        'Set Secure, HttpOnly and SameSite on session cookies.'));
    }
  }

  // ---- CORS ----
  const corsRes = await prober.probe(finalUrl, {
    headers: { origin: 'https://pangoline-cors-probe.example' },
  });
  const acao = header(corsRes, 'access-control-allow-origin');
  const acac = header(corsRes, 'access-control-allow-credentials');
  emit(result('cors:origin-reflection', 'cors', 'CORS does not reflect arbitrary origins',
    corsRes.status === 0 ? 'inconclusive'
      : (acao === '*' || acao.includes('pangoline-cors-probe.example')) ? 'finding' : 'blocked',
    'high',
    `Origin probe -> ${corsRes.status || corsRes.error}; `
      + (acao ? `Access-Control-Allow-Origin: ${acao === '*' ? '*' : 'reflected/other origin'}`
        : 'no Access-Control-Allow-Origin header'),
    'Allow only named trusted origins; never reflect arbitrary Origin values.'));
  emit(result('cors:credentials-wildcard', 'cors', 'CORS credentials not combined with wildcard',
    corsRes.status === 0 ? 'inconclusive'
      : (acao === '*' && /true/i.test(acac)) ? 'finding'
        : (acao.includes('pangoline-cors-probe.example') && /true/i.test(acac)) ? 'finding'
          : 'blocked', 'high',
    `allow-credentials ${acac ? 'present' : 'absent'} with the origin result above`,
    'Never combine credentialed CORS with wildcard or reflected origins.'));

  // ---- methods ----
  const optionsRes = await prober.probe(finalUrl, { method: 'OPTIONS' });
  const allow = header(optionsRes, 'allow') || header(optionsRes, 'access-control-allow-methods');
  emit(result('methods:options-allow', 'methods', 'OPTIONS does not advertise dangerous methods',
    optionsRes.status === 0 ? 'inconclusive'
      : /\b(TRACE|TRACK|CONNECT)\b/i.test(allow) ? 'finding' : 'blocked', 'low',
    `OPTIONS -> ${optionsRes.status || optionsRes.error}; Allow: ${allow ? allow.slice(0, 80) : '(none)'}`,
    'Disable TRACE/TRACK/CONNECT and advertise only methods the app uses.'));
  const traceRes = await prober.probe(finalUrl, { method: 'TRACE' });
  emit(result('methods:trace', 'methods', 'TRACE method disabled',
    traceRes.status === 0 ? 'inconclusive'
      : traceRes.status === 200 ? 'finding' : 'blocked', 'medium',
    `TRACE -> ${traceRes.status || traceRes.error}`,
    'Disable the TRACE method at the server/proxy.'));

  // ---- exposed paths (concurrency 2) ----
  const pathResults = await pool(SENSITIVE_PATHS, concurrency, async (path) => {
    const res = await prober.probe(at(`/${path}`));
    const id = `exposure:${path.replace(/[^A-Za-z0-9]+/g, '-')}`;
    const title = `Sensitive path not exposed: /${path}`;
    const fix = 'Remove the file from the web root or block the path at the server/proxy.';
    if (res.status === 0) {
      return result(id, 'exposure', title, 'inconclusive', 'high',
        `GET /${path} failed: ${res.error}`, fix);
    }
    const loc = header(res, 'location');
    if ([401, 403, 404, 410].includes(res.status)) {
      return result(id, 'exposure', title, 'blocked', 'high',
        `GET /${path} -> ${res.status}`, fix);
    }
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      return result(id, 'exposure', title,
        /login|signin|auth/i.test(loc) ? 'blocked' : 'inconclusive', 'high',
        `GET /${path} -> ${res.status} redirect (target path not followed)`, fix);
    }
    if (res.status === 200) {
      const hash = crypto.createHash('sha256').update(res.text || '').digest('hex');
      if (notFound.status === 200 && hash === notFoundHash) {
        return result(id, 'exposure', title, 'inconclusive', 'high',
          `GET /${path} -> 200 but byte-identical to the catch-all not-found page; `
          + 'exposure cannot be confirmed or ruled out', fix);
      }
      return result(id, 'exposure', title, 'finding', 'high',
        `GET /${path} -> 200, ${Buffer.byteLength(res.text || '')} byte(s) `
        + '(body not stored)', fix);
    }
    return result(id, 'exposure', title, 'inconclusive', 'high',
      `GET /${path} -> ${res.status}`, fix);
  });
  pathResults.forEach(emit);

  // ---- robots / security.txt / listing / errors ----
  for (const [id, title, path] of [
    ['exposure:robots-txt', 'robots.txt present', '/robots.txt'],
    ['exposure:security-txt', 'security.txt present', '/.well-known/security.txt'],
  ]) {
    const res = await prober.probe(at(path));
    emit(result(id, 'exposure', title,
      res.status === 200 ? 'blocked' : 'inconclusive', 'info',
      `GET ${path} -> ${res.status || res.error}`,
      path.includes('security')
        ? 'Publish /.well-known/security.txt with a contact for vulnerability reports.'
        : 'Publish robots.txt if crawler guidance is wanted (not a security control).'));
  }
  const listingMarkers = /Index of \/|<title>Directory listing|Parent Directory/i;
  const listingRes = await prober.probe(at('/pangoline-listing-probe/'));
  const listingFound = listingMarkers.test(base.text || '') || listingMarkers.test(listingRes.text || '');
  emit(result('exposure:directory-listing', 'exposure', 'Directory listing disabled',
    listingFound ? 'finding'
      : (baseOk || listingRes.status > 0) ? 'blocked' : 'inconclusive', 'medium',
    `base page and /pangoline-listing-probe/ (${listingRes.status || listingRes.error}) `
      + (listingFound ? 'contain a directory-listing marker' : 'show no directory-listing marker'),
    'Disable autoindex/directory listing at the server.'));
  const errorMarkers = [
    [/stack trace|Traceback \(most recent call last\)/i, 'stack trace'],
    [/\bat [\w.$]+\([\w./]+:\d+:\d+\)/, 'JS stack frame'],
    [/SQLSTATE|ORA-\d{5}|PG::|sqlite3\.|MySQL server version/i, 'database error'],
    [/Fatal error:|Warning: .* in .* on line \d+/i, 'PHP error with path'],
    [/\/var\/www\/|\/home\/[\w-]+\/|[A-Z]:\\inetpub\\/i, 'filesystem path'],
  ].filter(([re]) => re.test(notFound.text || '')).map(([, label]) => label);
  emit(result('errors:disclosure', 'errors', 'Error pages disclose no internals',
    notFound.status === 0 ? 'inconclusive' : errorMarkers.length ? 'finding' : 'blocked',
    'medium',
    `GET ${randomPath} -> ${notFound.status || notFound.error}; `
      + (errorMarkers.length ? `markers: ${errorMarkers.join(', ')} (body not stored)`
        : 'no stack-trace/database/path markers in the error page'),
    'Return generic error pages; log details server-side only.'));
  emit(result('errors:not-found-status', 'errors', 'Unknown paths return a real 404',
    notFound.status === 0 ? 'inconclusive'
      : [404, 410].includes(notFound.status) ? 'blocked' : 'finding', 'low',
    `GET ${randomPath} -> ${notFound.status || notFound.error}`,
    'Return 404 for unknown paths instead of a 200 catch-all page.'));

  if (onPhase) onPhase('class-probes');
  await runFullClassProbes({ prober, finalUrl, at, base, emit });
  {
    try {
      await runDeepProbes({
        prober, finalUrl, at, base, emit, onPhase, testAccounts, env,
        concurrency, notFound, notFoundHash, allowLocal, dnsResolvers,
        engineOptions: normalizeEngineOptions(engineOptions),
        deadline: Date.now() + deadlineMs,
      });
    } finally {
      // Credentials live only in job memory for this run.
      for (const account of testAccounts || []) {
        if (account && typeof account === 'object') account.password = '';
      }
    }
  }

  for (const manual of MANUAL_CHECKS) emit({ ...manual });
  return { results, requestsMade: prober.requestsMade, finalUrl: finalUrl.toString() };
}

// ---------- class-level probes (part of Deep) ----------
function discoverParamTargets(baseText, finalUrl) {
  const targets = [];
  const seen = new Set();
  const re = /(?:href|src|action)\s*=\s*["']([^"']+)["']/gi;
  let match;
  while ((match = re.exec(baseText || '')) && targets.length < 24) {
    try {
      const u = new URL(match[1], finalUrl);
      if (u.origin !== finalUrl.origin) continue;
      for (const key of u.searchParams.keys()) {
        const sig = `${u.pathname}?${key}`;
        if (!seen.has(sig)) { seen.add(sig); targets.push({ url: u, param: key }); }
      }
    } catch { /* unparseable link: skip */ }
  }
  return targets;
}

async function runFullClassProbes({ prober, finalUrl, at, base, emit }) {
  const discovered = discoverParamTargets(base.text, finalUrl);
  const synthetic = (param) => {
    const u = new URL(finalUrl.toString());
    u.searchParams.set(param, 'pangoline');
    return { url: u, param };
  };
  // Up to 3 parameter targets per class: discovered first, then a
  // clearly-labelled synthetic parameter on the target path.
  const targetsFor = (preferred) => {
    const picked = discovered.slice(0, 3);
    if (!picked.length) picked.push(synthetic(preferred));
    return { picked, syntheticUsed: !discovered.length };
  };
  const withPayload = (target, payload) => {
    const u = new URL(target.url.toString());
    u.searchParams.set(target.param, payload);
    return u;
  };
  const classResult = (id, title, status, severity, evidence, fix) => emit(result(
    id, 'class-probes', title, status, severity,
    `class-level probe (not catalogue-method coverage): ${evidence}`, fix, 'class'));

  async function probeClass({ id, title, severity, preferred, payloads, detect, fix }) {
    const { picked, syntheticUsed } = targetsFor(preferred);
    let exercised = 0;
    let hit = null;
    for (const target of picked) {
      for (const payload of payloads) {
        const res = await prober.probe(withPayload(target, payload));
        if (res.status === 0) continue;
        exercised += 1;
        const found = detect(res, payload);
        if (found) { hit = `${target.url.pathname}?${target.param}= -> ${res.status}; ${found}`; break; }
      }
      if (hit) break;
    }
    classResult(id, title,
      hit ? 'finding' : exercised ? 'blocked' : 'inconclusive', severity,
      hit || (exercised
        ? `${exercised} payload request(s) on ${picked.length} parameter(s)`
          + `${syntheticUsed ? ' (synthetic parameter; none discovered on the landing page)' : ''}, no marker observed`
        : 'no parameter target answered, class not exercised'),
      fix);
  }

  await probeClass({
    id: 'class:xss-reflection', title: 'Reflected XSS class', severity: 'high',
    preferred: 'q',
    payloads: ['pglxss<>"\''],
    detect: (res) => ((res.text || '').includes('pglxss<>"\'')
      ? 'payload reflected unescaped in the response body' : null),
    fix: 'Context-encode all reflected input; keep a strict CSP as defence in depth.',
  });
  await probeClass({
    id: 'class:sqli-error', title: 'SQL injection error class', severity: 'high',
    preferred: 'id',
    payloads: ["'", "' OR '1'='1"],
    detect: (res) => (/SQLSTATE|ORA-\d{5}|PG::|sqlite3\.|You have an error in your SQL|Unclosed quotation/i
      .test(res.text || '') ? 'database error marker in response (body not stored)' : null),
    fix: 'Use parameterised queries everywhere; never build SQL by concatenation.',
  });
  await probeClass({
    id: 'class:ssti', title: 'Server-side template injection class', severity: 'high',
    preferred: 'q',
    payloads: ['{{1337*1337}}', '${1337*1337}'],
    detect: (res) => ((res.text || '').includes('1787569')
      ? 'template expression evaluated (1337*1337 rendered as its product)' : null),
    fix: 'Never render user input as a template; pass it as data only.',
  });
  await probeClass({
    id: 'class:path-traversal', title: 'Path traversal class', severity: 'high',
    preferred: 'file',
    payloads: ['../../../../etc/passwd', '..%2f..%2f..%2f..%2fetc%2fpasswd'],
    detect: (res) => (/root:x:0:0:/.test(res.text || '')
      ? '/etc/passwd content marker in response (body not stored)' : null),
    fix: 'Resolve paths inside an allow-listed base directory; reject .. segments.',
  });
  await probeClass({
    id: 'class:command-injection', title: 'Command injection class', severity: 'high',
    preferred: 'q',
    payloads: [';expr 1337*1337', '$(expr 1337*1337)'],
    detect: (res) => ((res.text || '').includes('1787569')
      ? 'shell arithmetic evaluated (1337*1337 rendered as its product)' : null),
    fix: 'Never pass user input to a shell; use argument arrays and allow-lists.',
  });

  // Redirect / SSRF classes only make sense on redirect-shaped
  // parameter names; synthetic fallback uses those names.
  const redirectParams = discovered.filter((t) => /^(redirect|next|url|return|callback|continue|dest|target)$/i.test(t.param));
  for (const [id, title, payload, detect, fix] of [
    ['class:open-redirect', 'Open redirect class', 'https://example.com/pangoline-probe',
      (res) => {
        const loc = header(res, 'location');
        return loc.startsWith('https://example.com/') ? 'Location header points at the attacker-supplied external URL' : null;
      },
      'Allow-list redirect destinations to local paths or named hosts.'],
    ['class:ssrf-param', 'SSRF parameter class', 'https://example.com/',
      (res) => (/Example Domain/.test(res.text || '')
        ? 'server fetched the supplied external URL and returned its content marker' : null),
      'Allow-list outbound fetch destinations; block private/metadata ranges server-side.'],
  ]) {
    const picked = redirectParams.length ? redirectParams.slice(0, 3)
      : [synthetic(id === 'class:ssrf-param' ? 'url' : 'redirect')];
    let exercised = 0;
    let hit = null;
    for (const target of picked) {
      const res = await prober.probe(withPayload(target, payload));
      if (res.status === 0) continue;
      exercised += 1;
      const found = detect(res);
      if (found) { hit = `${target.url.pathname}?${target.param}= -> ${res.status}; ${found}`; break; }
    }
    classResult(id, title, hit ? 'finding' : exercised ? 'blocked' : 'inconclusive', 'high',
      hit || (exercised
        ? `${exercised} request(s) on redirect-shaped parameter(s), no marker observed`
        : 'no parameter target answered, class not exercised'),
      fix);
  }

  // Host-header / cache-poisoning / CRLF: header-shaped classes.
  const hostRes = await prober.probe(finalUrl, { headers: { host: 'pgl-evil.example' } });
  const hostReflected = header(hostRes, 'location').includes('pgl-evil.example')
    || (hostRes.text || '').includes('pgl-evil.example');
  classResult('class:host-header', 'Host header injection class',
    hostRes.status === 0 ? 'inconclusive' : hostReflected ? 'finding' : 'blocked', 'medium',
    `GET with Host: pgl-evil.example -> ${hostRes.status || hostRes.error}; `
      + (hostReflected ? 'supplied host reflected in Location/body' : 'supplied host not reflected'),
    'Validate Host against an allow-list; build absolute URLs from configured origin.');
  const cacheRes = await prober.probe(finalUrl, {
    headers: { 'x-forwarded-host': 'pgl-evil.example' },
  });
  const cacheReflected = header(cacheRes, 'location').includes('pgl-evil.example')
    || (cacheRes.text || '').includes('pgl-evil.example');
  classResult('class:cache-poisoning', 'Unkeyed-header cache poisoning class',
    cacheRes.status === 0 ? 'inconclusive' : cacheReflected ? 'finding' : 'blocked', 'medium',
    `GET with X-Forwarded-Host: pgl-evil.example -> ${cacheRes.status || cacheRes.error}; `
      + (cacheReflected ? 'unkeyed header reflected in Location/body' : 'unkeyed header not reflected'),
    'Ignore forwarded-host headers from clients or include them in the cache key.');
  const crlfTarget = synthetic('q');
  const crlfRes = await prober.probe(withPayload(crlfTarget, 'x\r\nX-Pgl-Injected: 1'));
  classResult('class:crlf-injection', 'CRLF / response-splitting class',
    crlfRes.status === 0 ? 'inconclusive'
      : header(crlfRes, 'x-pgl-injected') ? 'finding' : 'blocked', 'medium',
    `CRLF payload in ?q= -> ${crlfRes.status || crlfRes.error}; `
      + (header(crlfRes, 'x-pgl-injected') ? 'injected response header present' : 'no injected response header'),
    'Strip CR/LF from any value placed in response headers or redirects.');

  const gqlRes = await prober.probe(at('/graphql'), {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ query: '{__schema{queryType{name}}}' }),
  });
  const gqlHit = gqlRes.status === 200 && /__schema|queryType/.test(gqlRes.text || '');
  classResult('class:graphql-introspection', 'GraphQL introspection exposure',
    gqlRes.status === 0 ? 'inconclusive' : gqlHit ? 'finding' : 'blocked', 'medium',
    `POST /graphql introspection query -> ${gqlRes.status || gqlRes.error}`
      + (gqlHit ? '; schema marker returned' : ''),
    'Disable GraphQL introspection in production or require authentication.');

  let adminStatus = 'inconclusive';
  let adminEvidence = 'no admin surface answered';
  for (const path of ['/admin', '/administrator', '/wp-admin/']) {
    const res = await prober.probe(at(path));
    if (res.status === 0) continue;
    const loc = header(res, 'location');
    if ([401, 403].includes(res.status)
      || ([301, 302, 303, 307, 308].includes(res.status) && /login|signin|auth/i.test(loc))) {
      adminStatus = 'blocked';
      adminEvidence = `GET ${path} -> ${res.status} (authentication required)`;
      break;
    }
    if (res.status === 200 && /type=["']password["']/i.test(res.text || '')) {
      adminStatus = 'blocked';
      adminEvidence = `GET ${path} -> 200 login form (password field present)`;
      break;
    }
    if (res.status === 200) {
      adminEvidence = `GET ${path} -> 200 without a login form; whether this is an `
        + 'authenticated surface cannot be decided unauthenticated';
    }
  }
  classResult('class:admin-surface', 'Admin surface requires authentication',
    adminStatus, 'high', adminEvidence,
    'Require authentication (and ideally network restriction) on admin surfaces.');
}

// ---------- Deep: deterministic crawl + per-surface probes ----------
// Original implementation. Method/template-class ideas only, with
// attribution: katana (crawl shape), dalfox (XSS payload/context),
// ffuf (content-discovery shape, small original wordlist below),
// Nuclei templates (exposure/misconfig classes, original checks —
// running these is NOT running Nuclei templates), httpx (tech
// fingerprint shape). sqlmap/commix/nikto are GPL: no code copied
// or embedded; boolean/error injection and misconfig method ideas
// reimplemented originally. External engine binaries (incl. full-
// tree Nuclei and headless ZAP) run as separate processes when
// operator-configured/auto-detected (see runExternalEngines).
const DEEP_PHASES = [
  'discovery', 'backdoor-entry', 'injection', 'auth-session', 'access-control',
  'business-logic', 'api-graphql-jwt', 'transport-cache', 'advanced', 'abuse-limits',
];
// [phase, id, category, title, severity, remediation]
const DEEP_CHECKS = [
  ['discovery', 'deep:routes-discovered', 'discovery', 'Routes discovered by crawl', 'info', 'Review the discovered route inventory for unintended public surface.'],
  ['discovery', 'deep:forms-inventory', 'discovery', 'Forms inventory', 'info', 'Review every form for CSRF, validation and authorisation.'],
  ['discovery', 'deep:api-endpoints', 'discovery', 'API endpoints discovered', 'info', 'Review discovered API endpoints for authentication and authorisation.'],
  ['discovery', 'deep:login-surface', 'discovery', 'Login surface located', 'info', 'Protect the login surface with rate limiting and MFA where possible.'],
  ['discovery', 'deep:admin-surface', 'discovery', 'Admin surface requires authentication (deep paths)', 'high', 'Require authentication (and ideally network restriction) on admin surfaces.'],
  ['discovery', 'deep:openapi-swagger', 'discovery', 'OpenAPI/Swagger documentation not public', 'medium', 'Require authentication for API documentation in production.'],
  ['discovery', 'deep:well-known', 'discovery', '.well-known resources', 'info', 'Publish security.txt and only intended .well-known resources.'],
  ['discovery', 'deep:backup-sourcemap', 'discovery', 'Backup / source-map exposure', 'high', 'Remove backups and source maps from the web root.'],
  ['discovery', 'deep:mixed-content', 'discovery', 'No mixed content', 'medium', 'Load every subresource over HTTPS.'],
  ['discovery', 'deep:subresource-integrity', 'discovery', 'External scripts carry Subresource Integrity', 'medium', 'Add integrity hashes to external scripts or self-host them.'],
  ['discovery', 'deep:content-discovery', 'discovery', 'Content discovery (small original wordlist)', 'medium', 'Remove or protect debug/backup/config/internal paths.'],
  ['discovery', 'deep:tech-fingerprint', 'discovery', 'Technology fingerprint / version disclosure', 'low', 'Remove version numbers from headers and generator tags.'],

  ['backdoor-entry', 'deep:backdoor-shell-paths', 'backdoor-entry', 'Exposed webshell / backdoor file paths', 'critical', 'Remove the shell file, rotate every secret, and audit how it arrived.'],
  ['backdoor-entry', 'deep:backdoor-webshell-signature', 'backdoor-entry', 'Webshell signature in responses', 'critical', 'Treat as compromise: isolate, remove shell, rotate secrets, review logs.'],
  ['backdoor-entry', 'deep:backdoor-debug-endpoints', 'backdoor-entry', 'Debug / profiler endpoints not public', 'high', 'Disable debug/profiler endpoints in production or require admin auth + network restriction.'],
  ['backdoor-entry', 'deep:backdoor-install-setup', 'backdoor-entry', 'Install / setup / upgrade endpoints closed', 'critical', 'Remove installer/setup routes after install; block them at the proxy.'],
  ['backdoor-entry', 'deep:backdoor-backup-config-leaks', 'backdoor-entry', 'Backup / config / source leaks (expanded)', 'critical', 'Remove backups, dumps and config copies from the web root; rotate leaked secrets.'],
  ['backdoor-entry', 'deep:backdoor-unauth-admin-api', 'backdoor-entry', 'Admin API requires authentication', 'critical', 'Require authentication and admin authorisation on every /api/admin route.'],
  ['backdoor-entry', 'deep:backdoor-default-creds-surface', 'backdoor-entry', 'Default-credential admin surfaces not public', 'high', 'Remove or network-restrict phpMyAdmin/Adminer/Grafana-style panels; change defaults, enable MFA.'],
  ['backdoor-entry', 'deep:backdoor-cron-unauth', 'backdoor-entry', 'Cron / job trigger endpoints require auth', 'high', 'Require a signed token for cron/job triggers; never expose them unauthenticated.'],
  ['backdoor-entry', 'deep:backdoor-webhook-unauth', 'backdoor-entry', 'Webhook endpoints reject unsigned calls (backdoor shape)', 'high', 'Verify webhook signatures; reject unsigned or replayed calls.'],
  ['backdoor-entry', 'deep:backdoor-upload-execute', 'backdoor-entry', 'Upload cannot become executable / reachable shell', 'critical', 'Allow-list types by content, store outside web root, random names, no execute permission.'],
  ['backdoor-entry', 'deep:backdoor-ssrf-internal', 'backdoor-entry', 'SSRF cannot reach internal / metadata services', 'critical', 'Allow-list outbound destinations; block private/link-local/metadata addresses server-side.'],
  ['backdoor-entry', 'deep:backdoor-deserialization', 'backdoor-entry', 'Unsafe deserialization rejected', 'critical', 'Never deserialize untrusted data; use signed JSON with schema validation.'],
  ['backdoor-entry', 'deep:backdoor-code-exec-param', 'backdoor-entry', 'Code/command execution via parameter rejected', 'critical', 'Never pass user input to eval/shell/template engines.'],
  ['backdoor-entry', 'deep:backdoor-hidden-params', 'backdoor-entry', 'Hidden debug/backdoor parameters do not unlock', 'critical', 'Remove debug/backdoor query switches; gate diagnostics behind admin auth.'],
  ['backdoor-entry', 'deep:backdoor-vcs-deploy-leaks', 'backdoor-entry', 'VCS / deploy artefacts not exposed', 'high', 'Block .git/.svn/deploy scripts and CI artefacts at the proxy.'],
  ['backdoor-entry', 'deep:backdoor-listing-upload-dirs', 'backdoor-entry', 'Upload/public directories do not list or execute', 'high', 'Disable listing and script execution in upload/public directories.'],
  ['injection', 'deep:xss-reflected', 'injection', 'Reflected XSS per parameter', 'high', 'Context-encode all reflected input; keep a strict CSP.'],
  ['injection', 'deep:sqli-error', 'injection', 'SQL injection error per parameter', 'high', 'Use parameterised queries everywhere.'],
  ['injection', 'deep:sqli-boolean', 'injection', 'SQL injection boolean differential per parameter', 'high', 'Use parameterised queries everywhere.'],
  ['injection', 'deep:ssti', 'injection', 'SSTI per parameter', 'high', 'Never render user input as a template.'],
  ['injection', 'deep:path-traversal', 'injection', 'Path traversal per parameter', 'high', 'Resolve paths inside an allow-listed base directory.'],
  ['injection', 'deep:command-injection', 'injection', 'Command injection per parameter', 'high', 'Never pass user input to a shell.'],
  ['injection', 'deep:open-redirect', 'injection', 'Open redirect per redirect-shaped parameter', 'medium', 'Allow-list redirect destinations to local paths.'],
  ['injection', 'deep:ssrf-param', 'injection', 'SSRF per URL-shaped parameter', 'high', 'Allow-list outbound fetch destinations server-side.'],
  ['injection', 'deep:crlf', 'injection', 'CRLF / response splitting per parameter', 'medium', 'Strip CR/LF from values placed in headers/redirects.'],
  ['injection', 'deep:nosql-operator', 'injection', 'NoSQL operator shape per parameter', 'high', 'Cast/validate types; never pass raw query objects to the database.'],
  ['injection', 'deep:ldap-xpath', 'injection', 'LDAP/XPath error shapes per parameter', 'medium', 'Escape LDAP/XPath special characters in user input.'],
  ['injection', 'deep:prototype-pollution', 'injection', 'Prototype pollution parameter shape', 'high', 'Reject __proto__/constructor keys when merging user input.'],
  ['injection', 'deep:mass-assignment', 'injection', 'Mass-assignment extra parameter on forms', 'high', 'Allow-list assignable fields server-side; ignore role/isAdmin from clients.'],
  ['auth-session', 'deep:login-csrf', 'auth-session', 'Login form CSRF token', 'medium', 'Add an anti-CSRF token to the login form.'],
  ['auth-session', 'deep:password-autocomplete', 'auth-session', 'Password field autocomplete', 'low', 'Use autocomplete="current-password" (or off) on password fields.'],
  ['auth-session', 'deep:login-cookie-flags', 'auth-session', 'Session cookie flags on login page', 'medium', 'Set Secure, HttpOnly and SameSite on session cookies.'],
  ['auth-session', 'deep:logout-discovery', 'auth-session', 'Logout endpoint (POST, not GET)', 'medium', 'Make logout a CSRF-protected POST.'],
  ['auth-session', 'deep:password-reset-enumeration', 'auth-session', 'Password-reset user-enumeration shape', 'medium', 'Return a generic reset response whether or not the account exists.'],
  ['auth-session', 'deep:login-rate-limit', 'auth-session', 'Login rate limiting (fake username, 8 attempts)', 'high', 'Rate-limit/lock out repeated failed logins and add CAPTCHA/step-up.'],
  ['auth-session', 'deep:test-account-login', 'auth-session', 'Test account login (supplied accounts)', 'info', 'Check the supplied test accounts and login URL.'],
  ['auth-session', 'deep:session-fixation', 'auth-session', 'Session fixation (cookie rotates on login)', 'high', 'Rotate the session identifier on login.'],
  ['auth-session', 'deep:cookie-scope', 'auth-session', 'Cookie scope/path', 'medium', 'Avoid Domain-scoped cookies; keep Path as narrow as practical.'],
  ['auth-session', 'deep:login-surface-headers', 'auth-session', 'Login page cache/header posture', 'low', 'Send Cache-Control: no-store on login pages.'],
  ['access-control', 'deep:idor-bola', 'access-control', 'IDOR/BOLA across two test accounts', 'high', 'Check object ownership on every object request and mutation server-side, including nested subresources (e.g. comment under article); parent-route check alone is an IDOR hole.'],
  ['access-control', 'deep:unauthenticated-object', 'access-control', 'Object URLs require authentication', 'high', 'Require authentication and ownership checks on object endpoints.'],
  ['business-logic', 'deep:commerce-surface', 'business-logic', 'Cart/checkout/product surface located', 'info', 'Review commerce endpoints for server-side price/quantity validation.'],
  ['business-logic', 'deep:negative-quantity', 'business-logic', 'Negative/zero quantity rejected (cart-level only)', 'high', 'Validate quantity > 0 server-side on every cart mutation.'],
  ['business-logic', 'deep:price-tamper', 'business-logic', 'Client-supplied price/amount/total rejected', 'critical', 'Compute prices server-side; ignore client-supplied amounts.'],
  ['business-logic', 'deep:coupon-tamper', 'business-logic', 'Unknown coupon/discount rejected', 'high', 'Validate coupons server-side against issued codes and limits.'],
  ['business-logic', 'deep:currency-tamper', 'business-logic', 'Currency parameter validated', 'medium', 'Allow-list currencies and recompute totals server-side.'],
  ['business-logic', 'deep:product-id-tamper', 'business-logic', 'Product/object id tamper exposes no draft/private item', 'medium', 'Do not expose draft/private items by sequential id.'],
  ['api-graphql-jwt', 'deep:graphql-depth', 'api-graphql-jwt', 'GraphQL query depth limited', 'medium', 'Enforce GraphQL depth/complexity limits.'],
  ['api-graphql-jwt', 'deep:graphql-alias-batch', 'api-graphql-jwt', 'GraphQL alias/batch amplification limited', 'medium', 'Limit aliases and batched operations per request.'],
  ['api-graphql-jwt', 'deep:graphql-field-suggestion', 'api-graphql-jwt', 'GraphQL field suggestions do not leak schema', 'low', 'Disable field suggestions/introspection in production.'],
  ['api-graphql-jwt', 'deep:jwt-inspection', 'api-graphql-jwt', 'JWT alg/exp/kid inspection', 'medium', 'Use a strong alg, short exp, and a fixed key set (no user-controlled kid).'],
  ['api-graphql-jwt', 'deep:jwt-none-alg', 'api-graphql-jwt', 'JWT alg=none rejected', 'critical', 'Reject unsigned/none-alg tokens; verify signature and alg allow-list.'],
  ['api-graphql-jwt', 'deep:cors-null-origin', 'api-graphql-jwt', 'CORS null origin not trusted', 'high', 'Never reflect Origin: null, especially with credentials.'],
  ['api-graphql-jwt', 'deep:cors-subdomain-preflight', 'api-graphql-jwt', 'CORS subdomain reflection / preflight breadth', 'high', 'Allow only named trusted origins, methods and headers.'],
  ['api-graphql-jwt', 'deep:cache-authenticated', 'api-graphql-jwt', 'Authenticated responses not shared-cacheable', 'high', 'Send Cache-Control: no-store/private on authenticated responses.'],
  ['api-graphql-jwt', 'deep:cache-vary', 'api-graphql-jwt', 'Vary header covers Origin/encoding variance', 'medium', 'Send Vary: Origin (and Accept-Encoding) where responses vary.'],
  ['transport-cache', 'deep:hsts-strength', 'transport-cache', 'HSTS strength (max-age + includeSubDomains)', 'medium', 'Send Strict-Transport-Security: max-age>=15552000; includeSubDomains.'],
  ['transport-cache', 'deep:csp-directives', 'transport-cache', 'CSP directives (object-src/base-uri/form-action/frame-ancestors)', 'medium', "Set object-src 'none', base-uri, form-action and frame-ancestors in CSP."],
  ['transport-cache', 'deep:coop-coep-corp', 'transport-cache', 'COOP/COEP/CORP headers', 'low', 'Send Cross-Origin-Opener/Embedder/Resource-Policy headers.'],
  ['transport-cache', 'deep:x-permitted-cross-domain', 'transport-cache', 'X-Permitted-Cross-Domain-Policies', 'low', 'Send X-Permitted-Cross-Domain-Policies: none.'],
  ['transport-cache', 'deep:cookie-prefixes', 'transport-cache', 'Cookie prefixes __Host-/__Secure- used correctly', 'medium', 'Use __Host- prefix with Secure, Path=/ and no Domain for session cookies.'],
  ['abuse-limits', 'deep:race-condition', 'abuse-limits', 'Race: 10 parallel identical requests (limited)', 'medium', 'Make coupon/cart mutations atomic and idempotent server-side.'],
  ['abuse-limits', 'deep:rate-limit-general', 'abuse-limits', 'General rate limiting (30 rapid requests)', 'low', 'Rate-limit API/base endpoints and return 429 with Retry-After.'],
  ['abuse-limits', 'deep:upload-rejection', 'abuse-limits', 'Upload rejects executable extensions', 'high', 'Allow-list upload types by content, store outside web root, random names.'],
  ['abuse-limits', 'deep:webhook-signature', 'abuse-limits', 'Webhook rejects unsigned requests', 'high', 'Verify webhook signatures and reject unsigned requests.'],
  ['abuse-limits', 'engine:httpx', 'external-engine', 'External engine: httpx (tech fingerprint)', 'info', 'Install httpx or set PANGOLINE_HTTPX_BIN; absent engines are inconclusive, never faked.'],
  ['abuse-limits', 'engine:katana', 'external-engine', 'External engine: katana (crawl)', 'info', 'Install katana or set PANGOLINE_KATANA_BIN.'],
  ['abuse-limits', 'engine:ffuf', 'external-engine', 'External engine: ffuf (content discovery)', 'medium', 'Remove or protect discovered paths; install ffuf or set PANGOLINE_FFUF_BIN.'],
  ['abuse-limits', 'engine:nuclei', 'external-engine', 'External engine: Nuclei (full http template tree)', 'medium', 'Review Nuclei findings; install Nuclei/templates or set PANGOLINE_NUCLEI_BIN/PANGOLINE_NUCLEI_TEMPLATES.'],
  ['abuse-limits', 'engine:dalfox', 'external-engine', 'External engine: dalfox (XSS)', 'high', 'Context-encode reflected input; install dalfox or set PANGOLINE_DALFOX_BIN.'],
  ['abuse-limits', 'engine:sqlmap', 'external-engine', 'External engine: sqlmap (SQL injection, GPL separate process)', 'high', 'Use parameterised queries; install sqlmap or set PANGOLINE_SQLMAP_BIN.'],
  ['abuse-limits', 'engine:commix', 'external-engine', 'External engine: commix (command injection, GPL separate process)', 'high', 'Never pass user input to a shell; install commix or set PANGOLINE_COMMIX_BIN.'],
  ['abuse-limits', 'engine:nikto', 'external-engine', 'External engine: nikto (server misconfig, GPL separate process)', 'medium', 'Fix nikto items; install nikto or set PANGOLINE_NIKTO_BIN.'],
  ['abuse-limits', 'engine:zap', 'external-engine', 'External engine: OWASP ZAP (automation plan, authenticated when test account supplied)', 'medium', 'Review ZAP alerts; install ZAP or set PANGOLINE_ZAP_BIN.'],
  ['abuse-limits', 'engine:nmap', 'external-engine', 'External engine: Nmap (service/version + safe scripts)', 'medium', 'Close or firewall unexpected open ports; install nmap or set PANGOLINE_NMAP_BIN.'],
  ['discovery', 'deep:js-secrets', 'discovery', 'Secrets mined from same-origin JavaScript', 'high', 'Remove secrets from client-side code and rotate them; load secrets server-side only.'],
  ['discovery', 'deep:image-anomaly', 'discovery', 'Image files carry no appended payload (stego/polyglot)', 'medium', 'Strip trailing data from published images and re-encode originals.'],
  ['discovery', 'deep:subdomain-takeover', 'discovery', 'Dangling CNAME subdomain takeover', 'high', 'Remove the dangling DNS record or claim the service; never leave records pointing at unmanaged services.'],
  ['auth-session', 'deep:csrf-enforcement', 'auth-session', 'CSRF token is enforced server-side', 'high', 'Reject state-changing requests whose CSRF token is missing or invalid.'],
  ['access-control', 'deep:rls-id-enumeration', 'access-control', 'Missing row-level security: sequential user/object ID enumeration', 'critical', 'Enable DB row-level security / scope every query by owner+tenant server-side; sequential ids must return 403/404 for other users, never their records.'],
  ['access-control', 'deep:websocket-origin', 'access-control', 'WebSocket rejects foreign Origin (CSWSH)', 'high', 'Validate the Origin header on WebSocket handshakes and require authentication before upgrading.'],
  ['advanced', 'deep:auth-2fa-surface', 'auth-federation', '2FA surface present where login exists (missing-2FA)', 'high', 'Offer and enforce TOTP/WebAuthn second factor, at least for admin/sensitive accounts.'],
  ['advanced', 'deep:auth-2fa-verify-bypass', 'auth-federation', '2FA verify rejects invalid/empty/common codes and throttles', 'critical', 'Reject invalid codes server-side, throttle/lock after few attempts, never accept empty/common codes.'],
  ['advanced', 'deep:oauth-discovery', 'auth-federation', 'OAuth/OIDC discovery advertises no weak grants, PKCE S256 present', 'high', 'Disable implicit and password grants; advertise and require PKCE S256.'],
  ['advanced', 'deep:oauth-redirect-uri', 'auth-federation', 'OAuth redirect_uri strictly allow-listed', 'critical', 'Exact-match redirect URIs against the registered list; never reflect attacker hosts.'],
  ['advanced', 'deep:oauth-state-pkce', 'auth-federation', 'OAuth state and PKCE enforced', 'high', 'Require state and PKCE (S256) on every authorize request.'],
  ['advanced', 'deep:saml-metadata', 'auth-federation', 'SAML metadata requires signed assertions', 'high', 'Set WantAssertionsSigned=true, publish signing certificate, use https ACS.'],
  ['advanced', 'deep:saml-acs-unsigned', 'auth-federation', 'SAML ACS rejects unsigned assertions', 'critical', 'Verify assertion signatures against the IdP certificate; reject unsigned assertions.'],
  ['advanced', 'deep:login-enumeration', 'auth-federation', 'Login does not enumerate accounts', 'medium', 'Return one generic failure for unknown user and wrong password alike.'],
  ['advanced', 'deep:http-smuggling-indicators', 'smuggling-cache', 'Ambiguous HTTP framing rejected (smuggling indicator)', 'high', 'Reject CL+TE, duplicate Content-Length and obfuscated Transfer-Encoding at every proxy hop; normalise framing.'],
  ['advanced', 'deep:cache-deception', 'smuggling-cache', 'Cache deception: private pages not cacheable via static suffix', 'high', 'Cache by content type/route, send no-store on private responses, 404 unknown suffixes.'],
  ['advanced', 'deep:cache-poisoning-unkeyed', 'smuggling-cache', 'Unkeyed headers not reflected into cacheable responses', 'high', 'Ignore client forwarded-host headers or include them in the cache key; do not reflect them.'],
  ['advanced', 'deep:header-override-access', 'smuggling-cache', 'Override/IP headers do not grant admin access', 'critical', 'Strip X-Original-URL/X-Rewrite-URL/X-Forwarded-For from clients; trust them only from your proxy.'],
  ['advanced', 'deep:http-parameter-pollution', 'smuggling-cache', 'Duplicate parameters cannot override validated values', 'high', 'Reject duplicate parameters or validate the exact value the business logic uses.'],
  ['advanced', 'deep:cloud-storage-exposure', 'osint-cloud', 'No cloud-storage bucket references exposed', 'medium', 'Keep buckets private, use signed URLs, verify listing/ACL on every referenced bucket.'],
  ['advanced', 'deep:cloud-metadata-exposure', 'osint-cloud', 'Cloud instance metadata not served through web origin', 'critical', 'Block metadata paths at the proxy; require IMDSv2; never proxy metadata.'],
  ['advanced', 'deep:osint-people-exposure', 'osint-cloud', 'Staff e-mails/phones not harvestable from pages', 'low', 'Publish role contacts or a contact form instead of staff directories.'],
  ['advanced', 'deep:dns-email-auth', 'osint-cloud', 'SPF and DMARC prevent domain spoofing', 'medium', 'Publish SPF ending -all/~all and DMARC p=quarantine/reject.'],
  ['advanced', 'deep:xss-stored', 'xss-advanced', 'Stored XSS marker not served unescaped', 'high', 'Context-encode stored user content on every page that renders it; sanitise rich text.'],
  ['advanced', 'deep:xss-dom-sink', 'xss-advanced', 'DOM XSS source-to-sink shapes absent', 'high', 'Use textContent for URL/referrer data; never write it as HTML or eval it.'],
  ['advanced', 'deep:xss-postmessage', 'xss-advanced', 'postMessage listeners check origin', 'high', 'Validate event.origin against an allow-list before handling message data.'],
  ['advanced', 'deep:graphql-field-authz', 'graphql-advanced', 'GraphQL sensitive fields require authentication', 'critical', 'Authorise every resolver; sensitive fields must reject unauthenticated callers.'],
  ['advanced', 'deep:graphql-get-mutation', 'graphql-advanced', 'GraphQL mutations not executable over GET', 'high', 'Accept mutations over POST only, with CSRF protection.'],
  ['advanced', 'deep:graphql-error-disclosure', 'graphql-advanced', 'GraphQL errors disclose no internals', 'medium', 'Return generic GraphQL errors; log stack/SQL details server-side only.'],
  ['advanced', 'deep:race-coupon-double-apply', 'business-race', 'Coupon cannot double-apply under parallelism', 'high', 'Redeem coupons atomically (single-use claim in one transaction).'],
  ['advanced', 'deep:business-idempotency', 'business-race', 'Idempotency-Key replay creates no duplicate', 'medium', 'Store idempotency keys and return the original result on replay.'],
  ['advanced', 'deep:business-step-skip', 'business-race', 'Checkout success state not reachable by step-skip', 'high', 'Gate success/confirmation states on a completed, paid order server-side.'],
  ['advanced', 'deep:business-amount-boundary', 'business-race', 'Quantity/amount boundary values rejected', 'high', 'Validate integer quantity within bounds and non-negative amounts server-side.'],
].map(([phase, id, category, title, severity, fix]) => Object.freeze({
  phase, id, category, title, severity, fix,
}));
const DEEP_EXTRA_CHECK_COUNT = DEEP_CHECKS.length;
const DEEP_CHECK_BY_ID = new Map(DEEP_CHECKS.map((c) => [c.id, c]));

// ---------- support tables for the JS-secret / image / DNS checks ----------
// Original pattern set for same-origin script secret mining. A
// matched value is never stored: evidence names the pattern and the
// script path only (same policy as the GitHub static scan).
const JS_SECRET_PATTERNS = Object.freeze([
  { id: 'aws-access-key', name: 'AWS access key id', re: /\bAKIA[0-9A-Z]{16}\b/ },
  { id: 'google-api-key', name: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { id: 'private-key', name: 'Private key block', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { id: 'slack-token', name: 'Slack token', re: /\bxox[bpars]-[0-9A-Za-z-]{10,}\b/ },
  { id: 'jwt', name: 'JWT', re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b/ },
]);
const JS_SECRET_ASSIGNMENT_NAME = 'Hard-coded API key/secret assignment';
const JS_SECRET_ASSIGNMENT = /(?:api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token)\s*[:=]\s*['"]([^'"]{12,})['"]/gi;

/** Pattern names matched in script text (never the matched value). */
function scanJsSecrets(text) {
  const hits = new Set();
  const src = String(text || '');
  for (const pattern of JS_SECRET_PATTERNS) {
    if (pattern.re.test(src)) hits.add(pattern.name);
  }
  const re = new RegExp(JS_SECRET_ASSIGNMENT.source, 'gi');
  let match;
  while ((match = re.exec(src))) {
    if (!PLACEHOLDER.test(match[1])) { hits.add(JS_SECRET_ASSIGNMENT_NAME); break; }
  }
  return [...hits];
}

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const IEND_MARKER = Buffer.from('IEND');
const ZIP_SIGNATURES = Object.freeze([
  Buffer.from([0x50, 0x4b, 0x03, 0x04]), // local file header
  Buffer.from([0x50, 0x4b, 0x05, 0x06]), // end of central directory
]);
const IMAGE_ANOMALY_MIN_TRAILING_BYTES = 16;
const IMAGE_ANOMALY_TAIL_BYTES = 200;

/**
 * Analyse image bytes for appended payloads: PNG data after the
 * IEND chunk and a ZIP signature in the tail (polyglot file). The
 * content is never returned, only the anomaly descriptions.
 */
function analyseImageBytes(buffer) {
  const anomalies = [];
  if (!buffer || !buffer.length) return anomalies;
  if (buffer.length >= PNG_SIGNATURE.length
    && buffer.subarray(0, PNG_SIGNATURE.length).equals(PNG_SIGNATURE)) {
    const idx = buffer.lastIndexOf(IEND_MARKER);
    if (idx >= 0) {
      // IEND chunk = marker + 4-byte CRC; anything past that is appended.
      const trailing = buffer.length - (idx + IEND_MARKER.length + 4);
      if (trailing > IMAGE_ANOMALY_MIN_TRAILING_BYTES) {
        anomalies.push(`${trailing} byte(s) after the PNG IEND chunk`);
      }
    }
  }
  const tail = buffer.subarray(Math.max(0, buffer.length - IMAGE_ANOMALY_TAIL_BYTES));
  if (ZIP_SIGNATURES.some((signature) => tail.includes(signature))) {
    anomalies.push('ZIP archive signature in the image tail (polyglot shape)');
  }
  return anomalies;
}

// Subdomain-takeover fingerprints (dangling CNAME to these services).
const TAKEOVER_FINGERPRINTS = Object.freeze({
  'cloudfront.net': 'AWS CloudFront',
  'herokuapp.com': 'Heroku',
  'github.io': 'GitHub Pages',
  'azurewebsites.net': 'Azure App Service',
  's3.amazonaws.com': 'AWS S3',
  'shopify.com': 'Shopify',
  'fastly.net': 'Fastly',
});
const TAKEOVER_LABELS = Object.freeze([
  'www', 'dev', 'staging', 'api', 'app', 'blog', 'admin', 'test', 'mail', 'cdn',
]);
const DNS_LOOKUP_TIMEOUT_MS = 3000;

function withDnsTimeout(promise, ms) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(Object.assign(new Error('dns lookup timeout'), { code: 'ETIMEOUT' })), ms);
    if (timer.unref) timer.unref();
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

/**
 * The domain whose subdomains are checked: the apex-ish parent of a
 * multi-label host (heuristic: last two labels; a leading "www." is
 * dropped first). A single-label or two-label name is used as-is.
 */
function takeoverBaseDomain(hostname) {
  const labels = String(hostname || '').toLowerCase().replace(/\.$/, '').split('.').filter(Boolean);
  if (labels.length <= 2) return labels.join('.');
  if (labels[0] === 'www') return labels.slice(1).join('.');
  return labels.slice(-2).join('.');
}

/**
 * One dangling-CNAME verdict for a fqdn. A CNAME to a known
 * takeover-prone service whose target does not resolve
 * (NXDOMAIN/ENOTFOUND/ENODATA or an empty A answer) is dangling;
 * a resolving target is alive; any other lookup error is
 * undecidable (dangling: false). Returns null when there is no
 * CNAME to a known service. Never throws.
 */
async function detectDanglingCname(fqdn, { resolveCname, resolveA, timeoutMs = DNS_LOOKUP_TIMEOUT_MS } = {}) {
  const cnameLookup = resolveCname || ((host) => dns.promises.resolveCname(host));
  const addressLookup = resolveA || ((host) => dns.promises.resolveA(host));
  let records;
  try {
    records = await withDnsTimeout(Promise.resolve(cnameLookup(fqdn)), timeoutMs);
  } catch { return null; }
  const targets = Array.isArray(records) ? records : [records];
  for (const raw of targets) {
    const target = String(raw || '').toLowerCase().replace(/\.$/, '');
    if (!target) continue;
    const suffix = Object.keys(TAKEOVER_FINGERPRINTS)
      .find((service) => target === service || target.endsWith(`.${service}`));
    if (!suffix) continue;
    const service = TAKEOVER_FINGERPRINTS[suffix];
    try {
      const answers = await withDnsTimeout(Promise.resolve(addressLookup(target)), timeoutMs);
      const alive = Array.isArray(answers) ? answers.length > 0 : Boolean(answers);
      return { fqdn, target, service, dangling: !alive };
    } catch (e) {
      const code = String((e && e.code) || '');
      return { fqdn, target, service, dangling: ['ENOTFOUND', 'ENODATA', 'NXDOMAIN'].includes(code) };
    }
  }
  return null;
}

/** Dangling-CNAME check across the conventional subdomain labels. */
async function checkSubdomainTakeover(baseDomain, options = {}) {
  const verdicts = [];
  for (const label of TAKEOVER_LABELS) {
    const verdict = await detectDanglingCname(`${label}.${baseDomain}`, options);
    if (verdict) verdicts.push(verdict);
  }
  return verdicts;
}

const parseAttrs = (tag) => {
  const attrs = {};
  const re = /([a-zA-Z-]+)\s*=\s*["']([^"']*)["']/g;
  let m;
  while ((m = re.exec(tag))) attrs[m[1].toLowerCase()] = m[2];
  return attrs;
};
const setCookiesOf = (res) => {
  const v = res && res.headers ? res.headers['set-cookie'] : null;
  if (!v) return [];
  return Array.isArray(v) ? v : [v];
};
const cookieJar = (responses) => {
  const jar = new Map();
  for (const res of responses) {
    for (const c of setCookiesOf(res)) {
      const pair = String(c).split(';')[0];
      const eq = pair.indexOf('=');
      if (eq > 0) jar.set(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim());
    }
  }
  return jar;
};
const jarHeader = (jar) => [...jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
const bodyHash = (res) => crypto.createHash('sha256').update(res.text || '').digest('hex');
const isSoft404 = (res, ctx) => res.status === 200 && ctx.notFound.status === 200
  && bodyHash(res) === ctx.notFoundHash;
const pathOf = (u) => { try { return new URL(u).pathname; } catch { return String(u).slice(0, 80); } };

// ---------- false-positive guards (differential evidence) ----------
// A 200, a familiar word, or a login form is not evidence by
// itself: SPA catch-alls answer 200 for every path, homepages
// legitimately mention debug/config/environment, every app has a
// login page, and WAF/rate-limit block pages can contain error
// words. The probes below therefore require differential
// evidence against a baseline and a control request, and treat
// 429/block responses as "not exercised", never as a verdict.
const BLOCK_PAGE_MARKER = /too many requests|rate[ -]?limit|slow down|attention required|checking your browser|just a moment|access denied|request blocked|blocked by|web application firewall|mod_?security|incapsula|sucuri|are you a robot|bot detection|verify you are human/i;
/** True for 429 and WAF/challenge block pages (403/503 shape). */
function isBlockResponse(res) {
  if (!res || !res.status) return false;
  if (res.status === 429) return true;
  if (![403, 503].includes(res.status)) return false;
  return BLOCK_PAGE_MARKER.test(res.text || '')
    || Boolean(header(res, 'retry-after'));
}
/**
 * Body normalised for differential comparison: case/whitespace
 * folded, volatile values (CSRF/nonce tokens, long hex, dates,
 * bare numbers such as counters/timestamps) stripped, so a page
 * that merely re-rendered compares equal to itself.
 */
function normalizeBodyForDiff(text) {
  return String(text || '').toLowerCase()
    .replace(/(csrf|xsrf|nonce|authenticity_token|_token)(["'\s:=]+)[a-z0-9._+/=-]+/g, '$1')
    .replace(/\b[0-9a-f]{16,}\b/g, ' ')
    .replace(/\b\d{4}-\d{2}-\d{2}([t ]\d{2}:\d{2}(:\d{2})?)?\b/g, ' ')
    .replace(/\b\d+\b/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}
const diffTokens = (text) => new Set(
  normalizeBodyForDiff(text).split(/[^a-z0-9]+/).filter((w) => w.length > 1));
/** Jaccard similarity of normalised token sets, 0..1. */
function bodySimilarity(a, b) {
  const ta = diffTokens(a);
  const tb = diffTokens(b);
  if (!ta.size && !tb.size) return 1;
  if (!ta.size || !tb.size) return 0;
  let shared = 0;
  for (const token of ta) if (tb.has(token)) shared += 1;
  return shared / (ta.size + tb.size - shared);
}
// Strong debug-unlock markers only. Bare "debug", "config" or
// "environment" are ordinary page words and never count alone.
const HIDDEN_PARAM_MARKERS = Object.freeze([
  ['stack trace', /stack trace|traceback \(most recent call last\)/i],
  ['phpinfo output', /phpinfo\(\)/i],
  ['debug toolbar/profiler', /debug toolbar|django debug toolbar|laravel ignition|whoops!|symfony profiler|debugbar/i],
  ['environment dump', /environment variables|process\.env|\$_env\b|environment dump/i],
  ['admin dashboard', /admin(?:istration)? dashboard/i],
  ['debug mode enabled', /debug mode (?:is )?(?:enabled|on|true)|"debug"\s*:\s*true|debug\s*[:=]\s*true/i],
  ['query log', /sql quer(?:y|ies) (?:log|executed)|query log/i],
  ['config dump', /"config"\s*:\s*\{|configuration dump|config dump/i],
]);
const hiddenParamMarkers = (text) => HIDDEN_PARAM_MARKERS
  .filter(([, re]) => re.test(text || '')).map(([label]) => label);
/**
 * Differential verdict for one hidden-parameter probe. Candidate
 * only when the probe is a non-block 200 carrying a strong marker
 * that is absent from BOTH the no-parameter baseline and an
 * unknown-parameter control, and its normalised body actually
 * differs from both. The caller still re-probes a candidate and
 * re-checks a fresh control before calling it a finding, so
 * rotating content cannot manufacture an unlock.
 */
function assessHiddenParamProbe({ baseline, control, probe } = {}) {
  const none = (reason, extra = {}) => ({
    candidate: false, markers: [], reason, ...extra,
  });
  if (!probe || !probe.status) return none('no response');
  if (isBlockResponse(probe)) return none(`rate-limit/block response (${probe.status}) ignored`);
  if (probe.status !== 200) return none(`status ${probe.status}, not an unlock`);
  if (!baseline || !baseline.status || !control || !control.status) {
    return none('baseline/control did not answer; differential undecidable',
      { undecidable: true });
  }
  if (isBlockResponse(baseline) || isBlockResponse(control)) {
    return none('baseline/control rate-limited/blocked; differential undecidable',
      { undecidable: true });
  }
  const known = new Set([
    ...hiddenParamMarkers(baseline.text), ...hiddenParamMarkers(control.text),
  ]);
  const markers = hiddenParamMarkers(probe.text).filter((m) => !known.has(m));
  const similarityBaseline = bodySimilarity(probe.text, baseline.text);
  const similarityControl = bodySimilarity(probe.text, control.text);
  const differs = normalizeBodyForDiff(probe.text)
      !== normalizeBodyForDiff(baseline.text)
    && normalizeBodyForDiff(probe.text)
      !== normalizeBodyForDiff(control.text);
  if (!markers.length) {
    return none('no strong debug marker absent from baseline+control',
      { similarityBaseline, similarityControl });
  }
  if (!differs) {
    return none('body identical to baseline/control after normalisation',
      { similarityBaseline, similarityControl });
  }
  return {
    candidate: true, markers, similarityBaseline, similarityControl,
    reason: `new marker(s) ${markers.join(', ')} absent from baseline+control; `
      + `similarity vs baseline ${similarityBaseline.toFixed(2)}, `
      + `vs control ${similarityControl.toFixed(2)}`,
  };
}
// Known default-credential panels, fingerprinted by product name
// in the body. A generic login page (wp-login, /user/login,
// /administrator, an SSO/proxy form at a panel path) is not a
// panel surface and never a finding by itself; no default login
// is attempted, so a finding requires a distinct fingerprinted
// panel surface, and evidence says defaults were not proven.
const PANEL_FINGERPRINTS = Object.freeze([
  ['phpMyAdmin', /phpmyadmin/i],
  ['Adminer', /\badminer\b/i],
  ['Grafana', /\bgrafana\b/i],
  ['Kibana', /\bkibana\b/i],
  ['Jenkins', /\bjenkins\b/i],
  ['Portainer', /\bportainer\b/i],
  ['pgAdmin', /pgadmin/i],
  ['mongo-express', /mongo-express/i],
  ['redis-commander', /redis-commander/i],
]);
const GENERIC_LOGIN_PATHS = new Set(['/wp-login.php', '/user/login', '/administrator']);
const panelFingerprint = (text) => {
  const hit = PANEL_FINGERPRINTS.find(([, re]) => re.test(text || ''));
  return hit ? hit[0] : null;
};
/**
 * Classify one panel-path response. kind: distinct-panel (only
 * finding-grade), generic-login, gated (401/403/login redirect),
 * absent (404/410), ambiguous (200/redirect/other that cannot be
 * distinguished from a catch-all, SPA shell or generic auth
 * page), blocked-response (429/WAF), undecidable (no response).
 * `catchAll` is the random-path response: a fingerprinted body
 * that is materially the catch-all page is ambiguous, not a
 * distinct panel.
 */
function assessPanelSurface({ path: panelPath, res, catchAll } = {}) {
  if (!res || !res.status) return { kind: 'undecidable', panel: null };
  if (isBlockResponse(res)) return { kind: 'blocked-response', panel: null };
  if ([401, 403].includes(res.status)) return { kind: 'gated', panel: null };
  if ([404, 410].includes(res.status)) return { kind: 'absent', panel: null };
  if ([301, 302, 303, 307, 308].includes(res.status)) {
    const loc = header(res, 'location');
    return /(login|signin|sign-in|auth|sso|oauth)/i.test(loc)
      ? { kind: 'gated', panel: null }
      : { kind: 'ambiguous', panel: null };
  }
  if (res.status !== 200) return { kind: 'ambiguous', panel: null };
  const panel = panelFingerprint(res.text);
  if (!panel) {
    return GENERIC_LOGIN_PATHS.has(panelPath)
      ? { kind: 'generic-login', panel: null }
      : { kind: 'ambiguous', panel: null };
  }
  // A product name mentioned in body copy (marketing/docs page
  // that happens to sit at a panel path) is not a panel surface:
  // require panel context — the name in the title, a password
  // field, or the name next to login/sign-in wording.
  const body = res.text || '';
  const panelRe = PANEL_FINGERPRINTS.find(([name]) => name === panel)[1];
  const title = (/<title[^>]*>([^<]*)<\/title>/i.exec(body) || [])[1] || '';
  const strongContext = panelRe.test(title)
    || /type=["']password["']/i.test(body)
    || new RegExp(`${panelRe.source}[^<]{0,80}(login|sign[ -]?in)`, 'i').test(body)
    || new RegExp(`(login|sign[ -]?in)[^<]{0,80}${panelRe.source}`, 'i').test(body);
  if (!strongContext) return { kind: 'ambiguous', panel };
  if (catchAll && catchAll.status === 200) {
    const similarity = bodySimilarity(res.text, catchAll.text);
    if (similarity >= 0.95) return { kind: 'ambiguous', panel, similarity };
    return { kind: 'distinct-panel', panel, similarity };
  }
  return { kind: 'distinct-panel', panel, similarity: null };
}

function extractSurface(html, pageUrl) {
  const links = [];
  const externalScripts = [];
  const resources = [];
  let m;
  const linkRe = /<(a|link|script|img|iframe|form)\b[^>]*>/gi;
  while ((m = linkRe.exec(html || ''))) {
    const attrs = parseAttrs(m[0]);
    const raw = attrs.href || attrs.src || attrs.action;
    if (!raw || raw.startsWith('#') || /^(mailto:|tel:|javascript:|data:)/i.test(raw)) continue;
    let u;
    try { u = new URL(raw, pageUrl); } catch { continue; }
    if (!['http:', 'https:'].includes(u.protocol)) continue;
    resources.push({ tag: m[1].toLowerCase(), url: u, attrs });
    if (m[1].toLowerCase() === 'a') links.push(u);
    if (m[1].toLowerCase() === 'script' && u.origin !== pageUrl.origin) {
      externalScripts.push({ url: u, integrity: attrs.integrity || null });
    }
  }
  const forms = [];
  const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  while ((m = formRe.exec(html || ''))) {
    const attrs = parseAttrs(m[1]);
    let action;
    try { action = new URL(attrs.action || pageUrl.pathname, pageUrl); } catch { continue; }
    const inputs = [];
    const inputRe = /<(input|select|textarea)\b[^>]*>/gi;
    let im;
    while ((im = inputRe.exec(m[2]))) {
      const ia = parseAttrs(im[0]);
      if (ia.name) {
        inputs.push({
          name: ia.name, type: (ia.type || 'text').toLowerCase(),
          value: ia.value || '', autocomplete: ia.autocomplete || null,
        });
      }
    }
    forms.push({
      action, method: (attrs.method || 'get').toLowerCase(),
      enctype: attrs.enctype || '', inputs, page: pageUrl,
    });
  }
  return { links, forms, externalScripts, resources };
}

async function runDeepProbes(ctx) {
  const { prober, finalUrl, at, base, emit, onPhase, concurrency } = ctx;
  const accounts = Array.isArray(ctx.testAccounts) ? ctx.testAccounts : [];
  const surface = {
    pages: new Map(), forms: [], apiEndpoints: new Set(), objectUrls: [],
    externalScripts: [], resources: [], scripts: [], robotsPaths: [],
    loginForm: null, loginPage: null, loginRes: null,
    sessions: [], externalFindings: 0,
  };
  ctx.surface = surface;
  ctx.emittedDeep = [];
  const deep = (id, status, evidence, engineStats = null) => {
    ctx.emittedDeep.push(id);
    const c = DEEP_CHECK_BY_ID.get(id);
    const row = result(c.id, c.category, c.title, status, c.severity,
      `deep deterministic probe: ${evidence}`, c.fix, 'deep');
    if (engineStats) row.engineStats = engineStats;
    emit(row);
  };
  ctx.deep = deep;

  const phases = {
    discovery: () => deepDiscovery(ctx),
    'backdoor-entry': () => deepBackdoor(ctx),
    injection: () => deepInjection(ctx),
    'auth-session': () => deepAuth(ctx),
    'access-control': () => deepAccessControl(ctx),
    'business-logic': () => deepBusinessLogic(ctx),
    'api-graphql-jwt': () => deepApiGraphqlJwt(ctx),
    'transport-cache': () => deepTransport(ctx),
    advanced: () => deepAdvanced(ctx),
    'abuse-limits': () => deepAbuse(ctx),
  };
  for (const phase of DEEP_PHASES) {
    if (onPhase) {
      onPhase(phase, {
        plannedTotal: plannedTotal('url', 'deep-deterministic') + surface.externalFindings,
      });
    }
    if (Date.now() > ctx.deadline) {
      for (const c of DEEP_CHECKS.filter((x) => x.phase === phase)) {
        deep(c.id, 'inconclusive', 'skipped: soft deadline reached before this phase');
      }
      continue;
    }
    try {
      await phases[phase]();
    } catch (e) {
      // A phase failure must not lose the rest of the run: mark any
      // of its checks that never emitted as inconclusive.
      const emitted = new Set(ctx.emittedDeep || []);
      for (const c of DEEP_CHECKS.filter((x) => x.phase === phase && !emitted.has(x.id))) {
        deep(c.id, 'inconclusive', `phase error: ${String((e && e.code) || 'internal').slice(0, 40)}`);
      }
    }
  }
  void accounts;
}

async function deepDiscovery(ctx) {
  const { prober, finalUrl, at, base, concurrency, deep, surface } = ctx;
  // robots.txt + sitemap.xml seeds.
  const robots = await prober.probe(at('/robots.txt'));
  if (robots.status === 200) {
    for (const line of (robots.text || '').split('\n')) {
      const m = line.match(/^\s*(?:Disallow|Allow)\s*:\s*(\/\S*)/i);
      if (m && m[1] !== '/') surface.robotsPaths.push(m[1].split('?')[0]);
    }
  }
  const sitemap = await prober.probe(at('/sitemap.xml'));
  const sitemapPaths = [];
  if (sitemap.status === 200) {
    for (const m of (sitemap.text || '').matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)) {
      try {
        const u = new URL(m[1], finalUrl);
        if (u.origin === finalUrl.origin) sitemapPaths.push(u);
      } catch { /* skip */ }
    }
  }
  // BFS crawl, depth 2, cap pages. Never crawl logout/delete-like
  // links (state-changing), never leave the origin.
  const seen = new Set();
  const queue = [];
  const enqueue = (u, depth) => {
    const clean = new URL(u.toString());
    clean.hash = '';
    const key = clean.toString();
    if (seen.has(key) || depth > 2) return;
    if (/\.(png|jpe?g|gif|svg|ico|css|woff2?|ttf|pdf|zip)$/i.test(clean.pathname)) return;
    if (/(logout|signout|delete|remove|destroy)/i.test(clean.pathname)) return;
    seen.add(key);
    queue.push({ url: clean, depth });
  };
  enqueue(finalUrl, 0);
  surface.pages.set(finalUrl.toString(), { url: finalUrl, res: base });
  for (const u of sitemapPaths.slice(0, 10)) enqueue(u, 1);
  for (const p of surface.robotsPaths.slice(0, 10)) {
    try { enqueue(new URL(p, finalUrl), 1); } catch { /* skip */ }
  }
  while (queue.length && surface.pages.size < LIMITS.deepMaxPages) {
    const batch = queue.splice(0, Math.min(queue.length, LIMITS.deepMaxPages));
    const fetched = await pool(batch, concurrency, async ({ url, depth }) => {
      if (url.toString() === finalUrl.toString()) return { url, depth, res: base };
      const res = await prober.probe(url);
      return { url, depth, res };
    });
    for (const { url, depth, res } of fetched) {
      if (!surface.pages.has(url.toString())) surface.pages.set(url.toString(), { url, res });
      if (res.status !== 200 || !/html/i.test(header(res, 'content-type') || 'text/html')) continue;
      const found = extractSurface(res.text, url);
      surface.forms.push(...found.forms);
      surface.externalScripts.push(...found.externalScripts);
      surface.resources.push(...found.resources);
      for (const link of found.links) {
        if (link.origin === finalUrl.origin) enqueue(link, depth + 1);
      }
      collectApiAndObjects(ctx, res.text, found);
    }
  }
  // Same-origin scripts (cap 8): API paths + source-map references.
  const scriptUrls = [...new Map(surface.resources
    .filter((r) => r.tag === 'script' && r.url.origin === finalUrl.origin)
    .map((r) => [r.url.toString(), r.url])).values()].slice(0, 8);
  for (const scriptUrl of scriptUrls) {
    const res = await prober.probe(scriptUrl);
    surface.scripts.push({ url: scriptUrl, res });
    if (res.status === 200) collectApiAndObjects(ctx, res.text, null);
  }
  surface.objectUrls = [...new Map(surface.objectUrls.map((u) => [u.toString(), u])).values()]
    .slice(0, 6);
  // Login surface from forms/links.
  // Prefer a real login/sign-in form: the first password form on a
  // site is often sign-up/register, and calling that the login form
  // produced false login-CSRF/session findings.
  const passwordForms = surface.forms.filter((f) => f.inputs.some((i) => i.type === 'password'));
  surface.loginForm = passwordForms.find((f) => /(login|signin|sign-in)/i.test(f.action.pathname))
    || passwordForms.find((f) => !/(sign_up|signup|register|forgot|reset)/i.test(f.action.pathname))
    || null;
  const loginLink = [...surface.pages.keys()].find((u) => /(login|signin|sign-in)/i.test(pathOf(u)));
  surface.loginPage = surface.loginForm ? surface.loginForm.page
    : loginLink ? new URL(loginLink) : null;
  if (surface.loginPage && !surface.pages.has(surface.loginPage.toString())) {
    surface.loginRes = await prober.probe(surface.loginPage);
  } else if (surface.loginPage) {
    surface.loginRes = surface.pages.get(surface.loginPage.toString()).res;
  }
  if (!surface.loginForm && surface.loginRes && surface.loginRes.status === 200) {
    const found = extractSurface(surface.loginRes.text, surface.loginPage);
    const foundPw = found.forms.filter((f) => f.inputs.some((i) => i.type === 'password'));
    surface.loginForm = foundPw.find((f) => /(login|signin|sign-in)/i.test(f.action.pathname))
      || foundPw.find((f) => !/(sign_up|signup|register|forgot|reset)/i.test(f.action.pathname)) || null;
    surface.forms.push(...found.forms.filter((f) => !surface.forms.includes(f)));
  }

  const pagePaths = [...surface.pages.values()]
    .map(({ url, res }) => `${url.pathname} -> ${res.status || res.error || 0}`);
  deep('deep:routes-discovered', surface.pages.size ? 'blocked' : 'inconclusive',
    `crawl depth<=2 cap ${LIMITS.deepMaxPages}: ${surface.pages.size} page(s): ${pagePaths.slice(0, 10).join(', ')}`);
  deep('deep:forms-inventory', surface.forms.length ? 'blocked' : 'inconclusive',
    surface.forms.length
      ? `${surface.forms.length} form(s): ${surface.forms.slice(0, 8).map((f) => `${f.method.toUpperCase()} ${f.action.pathname} [${f.inputs.map((i) => i.name).slice(0, 6).join(',')}]`).join('; ')}`
      : 'no forms found in crawled pages');
  const apiList = [...surface.apiEndpoints].slice(0, 12);
  deep('deep:api-endpoints', apiList.length ? 'blocked' : 'inconclusive',
    apiList.length ? `${surface.apiEndpoints.size} API-ish endpoint(s): ${apiList.join(', ')}`
      : 'no /api/ or GraphQL endpoints found in links/scripts');
  deep('deep:login-surface', surface.loginForm || surface.loginPage ? 'blocked' : 'inconclusive',
    surface.loginForm
      ? `login form ${surface.loginForm.method.toUpperCase()} ${surface.loginForm.action.pathname} on ${surface.loginForm.page.pathname}`
      : surface.loginPage ? `login page ${surface.loginPage.pathname} (no password form parsed)`
        : 'no login form or login page discovered');

  // Admin surface, deep paths.
  let adminStatus = 'blocked';
  let adminEvidence = [];
  for (const p of ['/admin', '/administrator', '/wp-admin/', '/admin/login', '/manage', '/dashboard', '/console', '/backoffice', '/api/admin']) {
    const res = await prober.probe(at(p));
    const loc = header(res, 'location');
    adminEvidence.push(`${p} -> ${res.status || res.error}`);
    if (res.status === 200 && !isSoft404(res, ctx)
      && !/type=["']password["']/i.test(res.text || '')
      && /(admin|dashboard|console|manage)/i.test(res.text || '')) {
      adminStatus = 'finding';
      adminEvidence.push(`${p} served an admin-like page without a login form`);
    } else if (res.status === 200 && isSoft404(res, ctx) && adminStatus === 'blocked') {
      adminStatus = 'inconclusive';
    }
    void loc;
  }
  deep('deep:admin-surface', adminStatus, adminEvidence.join('; '));

  // OpenAPI / Swagger.
  let apiDocStatus = 'blocked';
  const apiDocEvidence = [];
  for (const p of ['/openapi.json', '/swagger.json', '/api/openapi.json', '/api/docs', '/v3/api-docs', '/swagger-ui/index.html', '/redoc', '/api/swagger.json']) {
    const res = await prober.probe(at(p));
    apiDocEvidence.push(`${p} -> ${res.status || res.error}`);
    if (res.status === 200 && !isSoft404(res, ctx)
      && /("openapi"|"swagger"|swagger-ui|redoc|api-docs)/i.test(res.text || '')) {
      apiDocStatus = 'finding';
      apiDocEvidence.push(`${p} serves API documentation/schema unauthenticated`);
    }
  }
  deep('deep:openapi-swagger', apiDocStatus, apiDocEvidence.join('; '));

  // .well-known.
  const wkEvidence = [];
  let wkPresent = 0;
  for (const p of ['/.well-known/security.txt', '/.well-known/change-password', '/.well-known/assetlinks.json', '/.well-known/apple-app-site-association', '/.well-known/webfinger']) {
    const res = await prober.probe(at(p));
    wkEvidence.push(`${p} -> ${res.status || res.error}`);
    if (res.status === 200 && !isSoft404(res, ctx)) wkPresent += 1;
  }
  deep('deep:well-known', wkPresent ? 'blocked' : 'inconclusive', wkEvidence.join('; '));

  // Backup / source-map exposure.
  const mapUrls = new Set();
  for (const { url, res } of surface.scripts) {
    const m = (res.text || '').match(/sourceMappingURL=([^\s'"]+\.map)/);
    if (m) { try { mapUrls.add(new URL(m[1], url).toString()); } catch { /* skip */ } }
  }
  for (const r of surface.resources) {
    if (/\.map$/i.test(r.url.pathname) && r.url.origin === finalUrl.origin) mapUrls.add(r.url.toString());
  }
  let backupStatus = 'blocked';
  const backupEvidence = [];
  const backupPaths = [...[...mapUrls].slice(0, 3).map((u) => pathOf(u)),
    '/index.php.bak', '/app.js.map', '/main.js.map', '/.git/logs/HEAD',
    '/wp-config.php.save', '/database.sql.gz', '/backup.tar.gz', '/site.zip'];
  for (const p of [...new Set(backupPaths)]) {
    const res = await prober.probe(at(p));
    backupEvidence.push(`GET ${p} -> ${res.status || res.error}`);
    if (res.status === 200 && !isSoft404(res, ctx)) {
      backupStatus = 'finding';
      backupEvidence.push(`${p} is publicly readable (body not stored)`);
    }
  }
  deep('deep:backup-sourcemap', backupStatus, backupEvidence.join('; '));

  // Mixed content + SRI.
  const mixed = surface.resources.filter((r) => finalUrl.protocol === 'https:'
    && r.url.protocol === 'http:');
  deep('deep:mixed-content',
    finalUrl.protocol !== 'https:' ? 'inconclusive' : mixed.length ? 'finding' : 'blocked',
    finalUrl.protocol !== 'https:'
      ? 'target itself is HTTP, mixed content does not apply'
      : mixed.length ? `${mixed.length} http:// subresource(s) on an https page`
        : 'no http:// subresources in crawled pages');
  const extScripts = [...new Map(surface.externalScripts.map((s) => [s.url.toString(), s])).values()];
  const noSri = extScripts.filter((s) => !s.integrity);
  deep('deep:subresource-integrity',
    !extScripts.length ? 'inconclusive' : noSri.length ? 'finding' : 'blocked',
    extScripts.length
      ? `${extScripts.length} external script(s), ${noSri.length} without integrity`
      : 'no external scripts in crawled pages');

  // Content discovery: small original wordlist (ffuf-style shape).
  const wordlist = ['dashboard', 'account', 'settings', 'users', 'orders', 'products',
    'cart', 'checkout', 'upload', 'webhooks', 'graphql', 'metrics', 'health',
    'debug', 'backup', 'config', 'private', 'internal', 'test', 'dev',
    'staging', 'old', 'adminer', 'phpmyadmin'];
  const sensitive = new Set(['metrics', 'debug', 'backup', 'config', 'private',
    'internal', 'adminer', 'phpmyadmin']);
  const foundPaths = [];
  let contentStatus = 'blocked';
  await pool(wordlist, concurrency, async (word) => {
    const res = await prober.probe(at(`/${word}`));
    if (res.status === 200 && !isSoft404(res, ctx)) {
      foundPaths.push(`/${word} -> 200`);
      if (sensitive.has(word)) contentStatus = 'finding';
    } else if ([401, 403].includes(res.status)) {
      foundPaths.push(`/${word} -> ${res.status} (exists, protected)`);
    }
  });
  deep('deep:content-discovery', contentStatus,
    `original ${wordlist.length}-word list (not a full ffuf wordlist run): `
    + (foundPaths.length ? foundPaths.sort().join(', ') : 'no listed path answered 200/401/403'));

  // Tech fingerprint (httpx-style shape, original checks).
  const tech = [];
  const serverH = header(base, 'server');
  const powered = header(base, 'x-powered-by');
  if (serverH) tech.push(`server header: ${serverH.split('/')[0].slice(0, 40)}`);
  if (powered) tech.push(`x-powered-by: ${powered.split('/')[0].slice(0, 40)}`);
  const allHtml = [...surface.pages.values()].map(({ res }) => res.text || '').join('\n');
  const generator = allHtml.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i);
  if (generator) tech.push(`generator: ${generator[1].slice(0, 60)}`);
  for (const [name, re] of [['WordPress', /wp-content|wp-includes/i], ['React', /react|__NEXT_DATA__/i],
    ['Next.js', /__NEXT_DATA__|\/_next\//i], ['Vue', /vue(\.min)?\.js|__vue__/i],
    ['Angular', /ng-version|angular(\.min)?\.js/i], ['jQuery', /jquery/i],
    ['Laravel', /laravel/i], ['Django', /csrfmiddlewaretoken/i], ['Rails', /authenticity_token/i]]) {
    if (re.test(allHtml)) tech.push(name);
  }
  const versionLeak = /\d+\.\d+/.test(serverH) || /\d+\.\d+/.test(powered)
    || (generator && /\d+\.\d+/.test(generator[1]));
  deep('deep:tech-fingerprint', versionLeak ? 'finding' : 'blocked',
    tech.length ? `fingerprint markers: ${[...new Set(tech)].join(', ')}`
      + (versionLeak ? '; version numbers disclosed' : '; no version numbers')
      : 'no technology markers in headers/crawled pages');

  // JS secret mining: the same-origin scripts already fetched above
  // are scanned in memory. Evidence names the pattern and script
  // path only — a matched secret value is never stored.
  {
    const scripts = surface.scripts.filter(({ res }) => res.status === 200);
    const hits = [];
    for (const { url, res } of scripts) {
      const names = scanJsSecrets(res.text);
      if (names.length) hits.push(`${pathOf(url)} (${names.join(', ')})`);
    }
    deep('deep:js-secrets', hits.length ? 'finding' : scripts.length ? 'blocked' : 'inconclusive',
      scripts.length
        ? (hits.length
          ? `VULNERABILITY: secret pattern(s) in same-origin script(s): ${hits.join('; ')} (matched values not stored)`
          : `${scripts.length} same-origin script(s) mined: no secret pattern matched`)
        : 'no same-origin script was fetched to mine');
  }

  // Image stego / polyglot probe: same-origin <img> resources are
  // fetched as bytes and checked for appended data after the PNG
  // IEND chunk and for a ZIP signature in the tail.
  {
    const imageUrls = [...new Map(surface.resources
      .filter((r) => r.tag === 'img' && r.url.origin === finalUrl.origin)
      .map((r) => [r.url.toString(), r.url])).values()].slice(0, 5);
    const anomalies = [];
    const lines = [];
    let fetched = 0;
    for (const imageUrl of imageUrls) {
      const res = await prober.probe(imageUrl, { binary: true });
      if (res.status !== 200 || !res.buffer) {
        lines.push(`${imageUrl.pathname} -> ${res.status || res.error || 0}`);
        continue;
      }
      fetched += 1;
      const found = analyseImageBytes(res.buffer);
      lines.push(`${imageUrl.pathname} -> 200, ${res.buffer.length} byte(s)`
        + (found.length ? `: ${found.join(', ')}` : ', no anomaly'));
      if (found.length) anomalies.push(`${imageUrl.pathname}: ${found.join(', ')}`);
    }
    deep('deep:image-anomaly', anomalies.length ? 'finding' : fetched ? 'blocked' : 'inconclusive',
      imageUrls.length
        ? (fetched
          ? `${fetched} image(s) analysed: ${lines.join('; ')}`
          : `no image answered 200: ${lines.join('; ')}`)
        : 'no same-origin <img> resource discovered to analyse');
  }

  // Dangling CNAME (subdomain takeover) across conventional labels of
  // the target's parent domain. DNS lookups only, bounded per label;
  // skipped for IP / local / single-label targets.
  {
    const hostname = finalUrl.hostname.replace(/^\[|\]$/g, '');
    const isIp = net.isIP(hostname) !== 0;
    if (isIp || isLocalHostname(hostname) || !hostname.includes('.')) {
      deep('deep:subdomain-takeover', 'inconclusive',
        `target host ${isIp ? 'is an IP address' : 'is a local/single-label name'}; `
        + 'DNS CNAME takeover check not applicable');
    } else {
      const baseDomain = takeoverBaseDomain(hostname);
      const verdicts = await checkSubdomainTakeover(baseDomain, ctx.dnsResolvers || {});
      const dangling = verdicts.filter((v) => v.dangling);
      deep('deep:subdomain-takeover', dangling.length ? 'finding' : verdicts.length ? 'blocked' : 'inconclusive',
        verdicts.length
          ? `${TAKEOVER_LABELS.length} label(s) under ${baseDomain} checked: ${verdicts
            .map((v) => `${v.fqdn} -> ${v.target} (${v.service}) ${v.dangling ? 'DANGLING' : 'alive'}`)
            .join('; ')}`
          : `no CNAME to a known takeover-prone service under ${baseDomain} `
            + `(${TAKEOVER_LABELS.length} label(s) checked, each CNAME+address lookup bounded)`);
    }
  }
}

function collectApiAndObjects(ctx, text, found) {
  const { finalUrl, surface } = ctx;
  const addPath = (raw) => {
    try {
      const u = new URL(raw, finalUrl);
      if (u.origin !== finalUrl.origin) return;
      if (/^\/(api|graphql|webhooks?)(\/|$)/i.test(u.pathname)) {
        surface.apiEndpoints.add(u.pathname);
      }
      if (/\/(?:\d{1,12}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:\/|$)/i.test(u.pathname)
        && !/\.(js|css|png|jpe?g|svg)$/i.test(u.pathname)) {
        surface.objectUrls.push(u);
      }
    } catch { /* skip */ }
  };
  if (found) {
    for (const link of found.links) addPath(link.toString());
    for (const form of found.forms) addPath(form.action.toString());
    for (const r of found.resources) addPath(r.url.toString());
  }
  for (const m of String(text || '').matchAll(/["'`](\/(?:api|graphql|webhooks?)\/[^"'`\s<>\\]*)/gi)) {
    addPath(m[1]);
  }
  for (const m of String(text || '').matchAll(/["'`](\/graphql)["'`]/gi)) addPath(m[1]);
}

function paramTargets(ctx) {
  const { finalUrl, surface } = ctx;
  const targets = [];
  const seen = new Set();
  const add = (url, param, source) => {
    const sig = `${url.pathname}?${param}`;
    if (seen.has(sig) || targets.length >= LIMITS.deepMaxParams) return;
    seen.add(sig);
    targets.push({ url: new URL(url.toString()), param, source });
  };
  for (const { url } of surface.pages.values()) {
    for (const key of url.searchParams.keys()) add(url, key, 'link');
  }
  for (const form of surface.forms) {
    if (form.method !== 'get') continue;
    for (const input of form.inputs) {
      if (['submit', 'button', 'hidden', 'password', 'file'].includes(input.type)) continue;
      const u = new URL(form.action.toString());
      u.searchParams.set(input.name, input.value || 'pangoline');
      add(u, input.name, 'form');
    }
  }
  if (!targets.length) {
    const u = new URL(finalUrl.toString());
    u.searchParams.set('q', 'pangoline');
    targets.push({ url: u, param: 'q', source: 'synthetic' });
  }
  return targets;
}

async function deepBackdoor(ctx) {
  const { prober, at, deep, surface, concurrency, finalUrl } = ctx;
  const shellSig = /(uid=\d+\(|gid=\d+\(|webshell|wso shell|c99shell|r57shell|alfa shell|b374k|filesman|command execution|eval\(.*base64|phpinfo\(\)|system\(.*\$_(GET|POST|REQUEST))/i;
  const probePaths = async (paths) => {
    const hits=[]; const seen=[]; const all=[];
    await pool(paths, concurrency, async (path)=>{
      const res=await prober.probe(at(path));
      seen.push(`${path} -> ${res.status||res.error}`);
      all.push({path,res});
      if(res.status===200 && !isSoft404(res,ctx)) hits.push({path,res});
    });
    return {hits,seen:seen.sort(),all};
  };
  const verdict=(id,hits,seen,what)=>{
    deep(id, hits.length?'finding':'blocked',
      `${what}: ${seen.length} path(s) probed; `+(hits.length?`VULNERABILITY: ${hits.map(h=>`${h.path} -> 200`).join(', ')} (body not stored)`:'none answered 200 unauthenticated'));
  };
  // Shell / backdoor filenames (original wordlist).
  const shellPaths=['/shell.php','/cmd.php','/c99.php','/r57.php','/wso.php','/alfa.php','/b374k.php','/backdoor.php','/shell.aspx','/cmd.aspx','/shell.jsp','/uploads/shell.php','/upload/shell.php','/images/shell.php','/public/shell.php','/tmp/shell.php','/x.php','/1.php','/test.php','/info.php','/eval.php','/exec.php','/console.php','/terminal.php','/filemanager.php','/fm.php'];
  const shell=await probePaths(shellPaths);
  verdict('deep:backdoor-shell-paths',shell.hits,shell.seen,'webshell filename wordlist');
  const sigHits=shell.hits.filter(h=>shellSig.test(h.res.text||''));
  // Also scan crawled pages/scripts for shell signatures.
  const pageSig=[...surface.pages.values()].filter(({res})=>shellSig.test(res.text||'')).map(({url})=>url.pathname);
  deep('deep:backdoor-webshell-signature',(sigHits.length||pageSig.length)?'finding':'blocked',
    sigHits.length||pageSig.length?`VULNERABILITY: webshell signature at ${[...sigHits.map(h=>h.path),...pageSig].join(', ')} (body not stored)`:'no webshell signature in shell-path responses or crawled pages');
  const debug=await probePaths(['/__debug__','/_profiler','/_debugbar','/telescope','/horizon','/actuator','/actuator/env','/actuator/heapdump','/actuator/mappings','/debug/vars','/debug/pprof','/phpinfo.php','/info.php','/server-status','/server-info','/.env','/trace.axd','/elmah.axd','/metrics','/prometheus','/debug','/console','/__webpack_hmr']);
  // .env/phpinfo already baseline; count only non-soft404 200 with marker-ish or any debug path
  verdict('deep:backdoor-debug-endpoints',debug.hits,debug.seen,'debug/profiler endpoints');
  const install=await probePaths(['/install','/install.php','/setup','/setup.php','/wp-admin/install.php','/wp-admin/setup-config.php','/installer','/upgrade','/migrate','/seed','/init','/first-run','/onboarding/admin','/create-admin','/register-admin']);
  verdict('deep:backdoor-install-setup',install.hits.filter(h=>!/type=["']password["']/i.test(h.res.text||'')||/(install|setup|create.*admin)/i.test(h.res.text||'')),install.seen,'install/setup endpoints');
  const leaks=await probePaths(['/.env.bak','/.env.old','/.env.save','/config.php.bak','/config.bak','/wp-config.php.bak','/database.sql','/dump.sql','/backup.sql','/db.sql','/backup.zip','/site.tar.gz','/www.zip','/app.zip','/source.zip','/.git/HEAD','/.git/config','/.svn/entries','/composer.json','/package.json','/yarn.lock','/credentials.json','/service-account.json','/.aws/credentials','/id_rsa','/.ssh/id_rsa','/private.key','/server.key','/docker-compose.yml','/.dockerenv','/appsettings.json','/web.config']);
  verdict('deep:backdoor-backup-config-leaks',leaks.hits,leaks.seen,'backup/config/source leak paths');
  const adminApi=await probePaths(['/api/admin','/api/admin/users','/api/admin/settings','/api/admin/config','/api/users','/api/settings','/admin/api/users','/api/v1/admin/users','/api/internal/users','/internal/api','/api/debug','/api/system','/api/config']);
  const adminData=adminApi.hits.filter(h=>/(\{|\[)/.test(h.res.text||'') && !/login|password/i.test(h.res.text||''));
  verdict('deep:backdoor-unauth-admin-api',adminData,adminApi.seen,'unauthenticated admin API');
  const panels=await probePaths(['/phpmyadmin','/phpmyadmin/','/pma','/adminer.php','/adminer','/grafana','/kibana','/jenkins','/portainer','/pgadmin','/mongo-express','/redis-commander','/wp-login.php','/administrator','/user/login']);
  // Finding only for a distinct, fingerprinted panel surface
  // (assessPanelSurface): a generic login page, an SPA catch-all
  // shell, or an indistinguishable auth page at a panel path is
  // not a default-credential finding, and no default login is
  // attempted or claimed. Ambiguous panel-shaped answers are
  // inconclusive, never silently blocked or finding.
  const panelVerdicts=[];
  for (const {path,res} of panels.all) {
    let verdict=assessPanelSurface({path,res,catchAll:ctx.notFound});
    let label=path;
    // One same-origin redirect hop for panel paths (e.g.
    // /grafana -> /grafana/login): assess the landed surface,
    // not the redirect. Login/SSO redirects stay gated.
    if (verdict.kind==='ambiguous' && [301,302,303,307,308].includes(res.status)
      && !GENERIC_LOGIN_PATHS.has(path)) {
      try {
        const loc=new URL(header(res,'location'), finalUrl);
        if (loc.origin===finalUrl.origin) {
          const landed=await prober.probe(loc);
          verdict=assessPanelSurface({path:loc.pathname,res:landed,catchAll:ctx.notFound});
          label=`${path} -> ${loc.pathname} (${landed.status||landed.error})`;
        }
      } catch { /* unparseable Location: stays ambiguous */ }
    }
    panelVerdicts.push({path,label,res,verdict});
  }
  const distinctPanels=panelVerdicts.filter(v=>v.verdict.kind==='distinct-panel');
  const ambiguousPanels=panelVerdicts.filter(v=>['ambiguous','blocked-response','undecidable'].includes(v.verdict.kind));
  const genericLogins=panelVerdicts.filter(v=>v.verdict.kind==='generic-login');
  const gatedPanels=panelVerdicts.filter(v=>v.verdict.kind==='gated');
  deep('deep:backdoor-default-creds-surface',
    distinctPanels.length?'finding':ambiguousPanels.length?'inconclusive':'blocked',
    `default-credential panel surface (no login attempted, no brute force, default credentials NOT proven): ${panels.seen.length} path(s) probed; `
    +(distinctPanels.length
      ? `VULNERABILITY: distinct fingerprinted panel surface public at ${distinctPanels.slice(0,6).map(v=>`${v.label} (${v.verdict.panel}${v.verdict.similarity==null?', catch-all control not 200':`, similarity vs catch-all ${v.verdict.similarity.toFixed(2)}`})`).join(', ')} — remove/network-restrict it and verify defaults/MFA manually${distinctPanels.length>6?` (+${distinctPanels.length-6} more)`:''}`
      : ambiguousPanels.length
        ? `no distinct panel proven; ambiguous panel-shaped answer(s) at ${ambiguousPanels.slice(0,6).map(v=>`${v.label} -> ${v.res.status||v.res.error} (${v.verdict.kind}${v.verdict.panel?`, mentions ${v.verdict.panel} but indistinguishable from catch-all/auth page`:''})`).join(', ')} — a 200/login form alone is not a finding, surface distinction not established${ambiguousPanels.length>6?` (+${ambiguousPanels.length-6} more)`:''}`
        : 'no distinct panel surface public')
    +(genericLogins.length?`; generic login page(s) at ${genericLogins.map(v=>v.path).join(', ')} observed — a login page alone is not a default-credential finding`:'')
    +(gatedPanels.length?`; auth-gated panel path(s): ${gatedPanels.map(v=>v.path).join(', ')}`:''));
  const cron=await probePaths(['/cron','/cron.php','/wp-cron.php','/api/cron','/jobs/run','/api/jobs/run','/scheduler/run','/tasks/run','/queue/work','/api/queue/process']);
  verdict('deep:backdoor-cron-unauth',cron.hits.filter(h=>/(ran|ok|done|processed|success|\{)/i.test(h.res.text||'')),cron.seen,'cron/job triggers unauthenticated');
  // Webhook unsigned (broader than abuse-limits single check)
  const hooks=['/webhooks/payment','/webhook','/api/webhooks','/api/webhook','/hooks/github','/api/hooks'];
  let hookHit=[]; const hookSeen=[];
  for(const p of hooks){const r=await prober.probe(at(p),{method:'POST',headers:{'content-type':'application/json'},body:'{"pangoline":"unsigned-probe"}'});hookSeen.push(`POST ${p} -> ${r.status||r.error}`);if(r.status>=200&&r.status<300&&!isSoft404(r,ctx))hookHit.push(p);}
  deep('deep:backdoor-webhook-unauth',hookHit.length?'finding':'blocked',`unsigned webhook probe: ${hookSeen.join('; ')}`+(hookHit.length?`; VULNERABILITY: accepted unsigned at ${hookHit.join(', ')}`:'; none accepted unsigned'));
  // Upload-to-execute shape: harmless marker, executable-shaped names.
  const uploadForms=surface.forms.filter(f=>f.inputs.some(i=>i.type==='file'));
  const uploadPaths=[...new Set([...uploadForms.map(f=>f.action.pathname),'/upload','/api/upload','/api/files','/files/upload'])].slice(0,4);
  let upHit=[]; const upSeen=[]; const marker='PGL-UPLOAD-MARKER-'+crypto.randomBytes(4).toString('hex');
  for(const p of uploadPaths){
    for(const name of ['pgl-probe.php.txt','pgl-probe.php','pgl-probe.html']){
      const boundary='----pgl'+crypto.randomBytes(6).toString('hex');
      const body=`--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="${name}"\r\nContent-Type: text/plain\r\n\r\n${marker}\r\n--${boundary}--\r\n`;
      const r=await prober.probe(at(p),{method:'POST',headers:{'content-type':`multipart/form-data; boundary=${boundary}`},body});
      upSeen.push(`POST ${p} ${name} -> ${r.status||r.error}`);
      if(r.status>=200&&r.status<300){
        const urlMatch=(r.text||'').match(/(\/[A-Za-z0-9._/-]*pgl-probe[A-Za-z0-9._/-]*)/);
        if(urlMatch){const g=await prober.probe(at(urlMatch[1]));upSeen.push(`GET ${urlMatch[1]} -> ${g.status}`);if(g.status===200&&(g.text||'').includes(marker))upHit.push(`${p} stored ${name} reachable at ${urlMatch[1]}`);}
        else if(name.endsWith('.php')) upHit.push(`${p} accepted executable-shaped ${name} (2xx, storage URL not disclosed)`);
      }
    }
  }
  deep('deep:backdoor-upload-execute',upHit.length?'finding':'blocked',`upload-to-execute shape (harmless marker only): ${upSeen.slice(0,12).join('; ')}`+(upHit.length?`; VULNERABILITY: ${upHit.join('; ')}`:'; executable-shaped uploads rejected or not reachable'));
  // SSRF internal via URL-shaped params
  const targets=paramTargets(ctx).filter(t=>/(url|uri|fetch|redirect|next|target|callback|image|file|path)/i.test(t.param));
  let ssrfHit=[]; const ssrfSeen=[];
  for(const t of targets.slice(0,4)){
    for(const payload of ['http://169.254.169.254/latest/meta-data/','http://127.0.0.1/admin','http://localhost/admin']){
      const u=new URL(t.url.toString());u.searchParams.set(t.param,payload);
      const r=await prober.probe(u);ssrfSeen.push(`${t.url.pathname}?${t.param}=internal -> ${r.status||r.error}`);
      if(r.status===200&&/(ami-id|instance-id|admin dashboard|root:x:)/i.test(r.text||''))ssrfHit.push(`${t.url.pathname}?${t.param}`);
    }
  }
  deep('deep:backdoor-ssrf-internal',ssrfHit.length?'finding':targets.length?'blocked':'inconclusive',
    targets.length?`internal SSRF probe: ${ssrfSeen.slice(0,8).join('; ')}`+(ssrfHit.length?`; VULNERABILITY: internal content via ${ssrfHit.join(', ')}`:'; no internal content returned'):'no URL-shaped parameter discovered to exercise internal SSRF');
  // Deserialization shapes
  const deserPaths=['/api','/api/data','/api/import','/api/session','/api/cache'];
  let deserHit=[];const deserSeen=[];
  for(const p of deserPaths){
    const r=await prober.probe(at(p),{method:'POST',headers:{'content-type':'application/x-java-serialized-object'},body:'rO0ABXNyABpwYXlscHJvYmU='});
    deserSeen.push(`POST ${p} -> ${r.status||r.error}`);
    if(/(unserializ|deserializ|ObjectInputStream|readObject|pickle|__wakeup|__unserialize|ClassNotFound)/i.test(r.text||''))deserHit.push(p);
  }
  deep('deep:backdoor-deserialization',deserHit.length?'finding':'blocked',`deserialization probe: ${deserSeen.join('; ')}`+(deserHit.length?`; VULNERABILITY: deserializer reached at ${deserHit.join(', ')}`:'; no deserializer error/marker'));
  // Code exec param (marker arithmetic via template/eval shapes)
  let execHit=[];const execSeen=[];
  for(const t of paramTargets(ctx).slice(0,6)){
    const u=new URL(t.url.toString());u.searchParams.set(t.param,'${1337*1337}');
    const r=await prober.probe(u);execSeen.push(`${t.url.pathname}?${t.param} -> ${r.status||r.error}`);
    if((r.text||'').includes('1787569'))execHit.push(`${t.url.pathname}?${t.param}`);
  }
  deep('deep:backdoor-code-exec-param',execHit.length?'finding':execSeen.length?'blocked':'inconclusive',
    execSeen.length?`code/template exec marker probe: ${execSeen.join('; ')}`+(execHit.length?`; VULNERABILITY: marker evaluated via ${execHit.join(', ')}`:'; marker not evaluated'):'no parameter surface discovered');
  // Hidden debug params: differential evidence only. A 200 whose
  // page merely contains debug/config/environment words, or that
  // differs from the homepage by a timestamp/nonce, is not an
  // unlock. Baseline (no parameter) and control (unknown
  // parameter) are fetched first; a candidate must carry a strong
  // marker absent from both, then survive a confirmation re-probe
  // with a fresh control (rotating content cannot fake it).
  const hiddenBaseline=await prober.probe(new URL('/', finalUrl));
  const controlParam=`pgl_control_${crypto.randomBytes(4).toString('hex')}`;
  const hiddenControl=await prober.probe(new URL(`/?${controlParam}=1`, finalUrl));
  let hiddenHit=[];const hiddenSeen=[
    `baseline GET / -> ${hiddenBaseline.status||hiddenBaseline.error}`,
    `control GET /?${controlParam}=1 -> ${hiddenControl.status||hiddenControl.error}`,
  ];
  let hiddenUndecidable=isBlockResponse(hiddenBaseline)||isBlockResponse(hiddenControl)
    ||!hiddenBaseline.status||!hiddenControl.status;
  let hiddenExercised=0;
  for(const q of ['?debug=1','?debug=true','?test=1','?admin=1','?backdoor=1','?pgl_debug=1','?XDEBUG_SESSION_START=1']){
    const r=await prober.probe(new URL('/'+q, finalUrl));
    hiddenSeen.push(`GET /${q} -> ${r.status||r.error}`);
    if(!r.status||isBlockResponse(r)){hiddenUndecidable=true;continue;}
    hiddenExercised+=1;
    if(isSoft404(r,ctx))continue;
    const verdict=assessHiddenParamProbe({baseline:hiddenBaseline,control:hiddenControl,probe:r});
    if(verdict.undecidable)hiddenUndecidable=true;
    if(!verdict.candidate)continue;
    // Confirmation: marker must persist on re-probe and stay
    // absent from a fresh control response.
    const confirm=await prober.probe(new URL('/'+q, finalUrl));
    const freshControl=await prober.probe(new URL(`/?${controlParam}=1`, finalUrl));
    const confirmMarkers=hiddenParamMarkers(confirm.text)
      .filter(m=>verdict.markers.includes(m)
        &&!hiddenParamMarkers(freshControl.text).includes(m)
        &&!hiddenParamMarkers(hiddenBaseline.text).includes(m));
    hiddenSeen.push(`confirm GET /${q} -> ${confirm.status||confirm.error}, fresh control -> ${freshControl.status||freshControl.error}`);
    if(confirm.status===200&&!isBlockResponse(confirm)&&confirmMarkers.length){
      hiddenHit.push(`${q} (${confirmMarkers.join(', ')}; ${verdict.reason}; confirmed on re-probe)`);
    } else {
      hiddenSeen.push(`${q} candidate not confirmed (marker absent on re-probe or present in fresh control); not a finding`);
    }
  }
  deep('deep:backdoor-hidden-params',
    hiddenHit.length?'finding':hiddenExercised&&!hiddenUndecidable?'blocked':'inconclusive',
    `hidden debug parameter differential probe: ${hiddenSeen.join('; ')}`
    +(hiddenHit.length
      ? `; VULNERABILITY: ${hiddenHit.join('; ')} unlocked debug/admin content absent from baseline+control`
      : hiddenExercised
        ? '; no strong debug marker absent from baseline+control (a 200 or debug/config wording alone is not an unlock)'
        : '; no probe exercised (rate-limit/block/no response), unlock undecidable'));
  const vcs=await probePaths(['/.git/HEAD','/.git/config','/.svn/wc.db','/.hg/hgrc','/deploy.sh','/deploy.php','/.github/workflows/deploy.yml','/Jenkinsfile','/.gitlab-ci.yml','/bitbucket-pipelines.yml','/Dockerfile','/docker-compose.yml','/.env.production']);
  verdict('deep:backdoor-vcs-deploy-leaks',vcs.hits,vcs.seen,'VCS/deploy artefacts');
  const dirs=await probePaths(['/uploads/','/upload/','/public/uploads/','/storage/','/files/','/media/','/assets/uploads/']);
  const dirHits=dirs.hits.filter(h=>/(Index of|Parent Directory|Directory listing)/i.test(h.res.text||''));
  deep('deep:backdoor-listing-upload-dirs',dirHits.length?'finding':'blocked',`upload/public directory listing: ${dirs.seen.join('; ')}`+(dirHits.length?`; VULNERABILITY: listing at ${dirHits.map(h=>h.path).join(', ')}`:'; no directory listing'));
}


async function deepInjection(ctx) {
  const { prober, deep, concurrency } = ctx;
  const targets = paramTargets(ctx);
  ctx.paramTargets = targets;
  const benign = 'pangoline-benign-123';
  const withValue = (target, value) => {
    const u = new URL(target.url.toString());
    u.searchParams.set(target.param, value);
    return u;
  };
  // Baseline response per parameter first; every class diffs vs it.
  await pool(targets, concurrency, async (target) => {
    target.baseline = await prober.probe(withValue(target, benign));
  });
  const diffNote = (target, res) => {
    const b = target.baseline || { status: 0, text: '' };
    const lenDiff = Math.abs(Buffer.byteLength(res.text || '') - Buffer.byteLength(b.text || ''));
    return `status ${b.status}->${res.status}, length-diff ${lenDiff}`;
  };
  async function runClass(id, {
    applicable = () => true, payloads, detect, noSurface, ignoreBlocked = false,
  }) {
    const picked = targets.filter(applicable);
    if (!picked.length) {
      deep(id, 'inconclusive', noSurface || 'no applicable parameter discovered');
      return;
    }
    const lines = [];
    let exercised = 0;
    let ignoredBlocked = 0;
    let hit = false;
    await pool(picked, concurrency, async (target) => {
      let line = null;
      // A rate-limited/blocked baseline makes any differential
      // against it meaningless: the class was not exercised on
      // this parameter, whatever the payloads return.
      if (ignoreBlocked && isBlockResponse(target.baseline)) {
        ignoredBlocked += 1;
        lines.push(`GET ${target.url.pathname}?${target.param} -> baseline `
          + `${target.baseline.status} rate-limit/block response ignored, not exercised`);
        return;
      }
      for (const payload of payloads(target)) {
        const req = typeof payload === 'string'
          ? { url: withValue(target, payload) } : payload;
        const res = await prober.probe(req.url, req.options || {});
        if (res.status === 0) continue;
        // 429/WAF block pages are not evidence for or against
        // the class (their bodies can carry error words): ignore
        // them entirely instead of counting a marker or a pass.
        if (ignoreBlocked && isBlockResponse(res)) {
          ignoredBlocked += 1;
          if (!line) {
            line = `GET ${target.url.pathname}?${target.param} -> ${res.status} `
              + 'rate-limit/block response ignored, not evidence';
          }
          continue;
        }
        exercised += 1;
        const marker = detect(res, target, payload);
        if (marker) {
          hit = true;
          line = `GET ${target.url.pathname}?${target.param} -> ${res.status}; ${marker}; ${diffNote(target, res)}`;
          break;
        }
        line = `GET ${target.url.pathname}?${target.param} -> ${res.status}; no marker; ${diffNote(target, res)}`;
      }
      lines.push(line || `GET ${target.url.pathname}?${target.param} -> no response`);
    });
    deep(id, hit ? 'finding' : exercised ? 'blocked' : 'inconclusive',
      `${picked.length} parameter(s)${picked[0].source === 'synthetic' ? ' (synthetic; none discovered)' : ''}: ${lines.sort().join(' | ')}`
      + (ignoredBlocked
        ? `; ${ignoredBlocked} rate-limit/block response(s) ignored (not exercised, not evidence)`
        : ''));
  }
  const sqlError = /SQLSTATE|ORA-\d{5}|PG::|sqlite3\.|You have an error in your SQL|Unclosed quotation|syntax error at or near/i;

  await runClass('deep:xss-reflected', {
    payloads: () => ['pglxss<>"\'', '<svg onload=pglxss>'],
    detect: (res, target, payload) => {
      const text = res.text || '';
      if (text.includes(payload)) {
        const idx = text.indexOf(payload);
        const context = /<[^>]*$/.test(text.slice(Math.max(0, idx - 60), idx))
          ? 'inside a tag/attribute context' : 'in body context';
        return `payload reflected unescaped (${context}, dalfox-style context check)`;
      }
      return null;
    },
  });
  await runClass('deep:sqli-error', {
    payloads: () => ["'", "'\""],
    detect: (res) => (sqlError.test(res.text || '') ? 'database error marker (body not stored)' : null),
  });
  // Boolean differential: true vs false condition vs baseline.
  {
    const lines = [];
    let hit = false;
    let exercised = 0;
    await pool(targets, concurrency, async (target) => {
      const trueRes = await prober.probe(withValue(target, "' OR '1'='1"));
      const falseRes = await prober.probe(withValue(target, "' AND '1'='2"));
      if (!trueRes.status || !falseRes.status) {
        lines.push(`GET ${target.url.pathname}?${target.param} -> no response`);
        return;
      }
      exercised += 1;
      const trueLen = Buffer.byteLength(trueRes.text || '');
      const falseLen = Buffer.byteLength(falseRes.text || '');
      const baseLen = Buffer.byteLength((target.baseline || {}).text || '');
      const differs = Math.abs(trueLen - falseLen) > Math.max(80, falseLen * 0.5)
        && trueRes.status === 200 && falseRes.status === 200;
      if (differs) hit = true;
      lines.push(`GET ${target.url.pathname}?${target.param} -> true-cond ${trueRes.status}/${trueLen}B false-cond ${falseRes.status}/${falseLen}B baseline ${baseLen}B${differs ? '; boolean differential' : ''}`);
    });
    deep('deep:sqli-boolean', hit ? 'finding' : exercised ? 'blocked' : 'inconclusive',
      `${targets.length} parameter(s): ${lines.sort().join(' | ')}`);
  }
  await runClass('deep:ssti', {
    payloads: () => ['{{1337*1337}}', '${1337*1337}'],
    detect: (res) => ((res.text || '').includes('1787569')
      && !(res.text || '').includes('1337*1337') ? 'template expression evaluated' : null),
  });
  await runClass('deep:path-traversal', {
    payloads: () => ['../../../../etc/passwd', '..%2f..%2f..%2f..%2fetc%2fpasswd'],
    detect: (res) => (/root:x:0:0:/.test(res.text || '') ? '/etc/passwd marker (body not stored)' : null),
  });
  await runClass('deep:command-injection', {
    payloads: () => [';expr 1337*1337', '$(expr 1337*1337)'],
    detect: (res) => ((res.text || '').includes('1787569')
      && !(res.text || '').includes('1337*1337') ? 'shell arithmetic evaluated' : null),
  });
  await runClass('deep:open-redirect', {
    applicable: (t) => /^(redirect|next|url|return|callback|continue|dest|target|goto)$/i.test(t.param),
    noSurface: 'no redirect-shaped parameter discovered',
    payloads: () => ['https://example.com/pangoline-probe'],
    detect: (res) => (header(res, 'location').startsWith('https://example.com/')
      ? 'Location points at attacker-supplied external URL' : null),
  });
  await runClass('deep:ssrf-param', {
    applicable: (t) => /^(url|uri|callback|fetch|image|img|proxy|webhook|endpoint|src|href)$/i.test(t.param),
    noSurface: 'no URL-shaped parameter discovered',
    payloads: () => ['https://example.com/'],
    detect: (res) => (/Example Domain/.test(res.text || '')
      ? 'server fetched supplied external URL (example.com marker)' : null),
  });
  await runClass('deep:crlf', {
    payloads: () => ['x\r\nX-Pgl-Injected: 1'],
    detect: (res) => (header(res, 'x-pgl-injected') ? 'injected response header present' : null),
  });
  await runClass('deep:nosql-operator', {
    // 429/WAF block responses are ignored (not exercised, not a
    // marker, not a pass): a block page mentioning Mongo/NoSQL,
    // or a rate limit tripped by earlier probes, must not become
    // a finding or a blocked verdict. All-ignored = inconclusive.
    ignoreBlocked: true,
    payloads: (target) => {
      const u = new URL(target.url.toString());
      u.searchParams.set(`${target.param}[$gt]`, '');
      return [{ url: u }, '{"$gt":""}'];
    },
    detect: (res, target) => (isBlockResponse(res) ? null
      : /MongoError|CastError|BSON|NoSQL/i.test(res.text || '')
        ? 'NoSQL error marker'
        : res.status === 500 && (target.baseline || {}).status === 200
          && !isBlockResponse(target.baseline)
          ? 'operator shape caused a 500 vs 200 baseline' : null),
  });
  await runClass('deep:ldap-xpath', {
    payloads: () => ['*)(uid=*', "' or '1'='1"],
    detect: (res) => (/LDAP|XPath|Invalid DN|unterminated.*xpath/i.test(res.text || '')
      ? 'LDAP/XPath error marker' : null),
  });
  await runClass('deep:prototype-pollution', {
    payloads: (target) => {
      const u = new URL(target.url.toString());
      u.searchParams.set(target.param, 'pangoline');
      u.searchParams.set('__proto__[pglPolluted]', 'pglPollutedValue');
      return [{ url: u }];
    },
    detect: (res) => ((res.text || '').includes('pglPollutedValue')
      ? '__proto__ value reflected/merged in response' : null),
  });
  // Mass assignment: extra role/isAdmin params on GET forms (or
  // parameter targets when no GET form exists).
  {
    const getForms = ctx.surface.forms.filter((f) => f.method === 'get');
    const bases = getForms.length
      ? getForms.slice(0, 4).map((f) => ({ url: f.action, label: `GET form ${f.action.pathname}` }))
      : targets.slice(0, 4).map((t) => ({ url: t.url, label: `GET ${t.url.pathname}?${t.param}` }));
    const lines = [];
    let hit = false;
    let exercised = 0;
    for (const baseReq of bases) {
      const u = new URL(baseReq.url.toString());
      u.searchParams.set('isAdmin', 'true');
      u.searchParams.set('role', 'admin');
      const res = await prober.probe(u);
      if (!res.status) continue;
      exercised += 1;
      const marker = /("isAdmin"\s*:\s*true|role["']?\s*[:=]\s*["']?admin|admin\s*:\s*true)/i
        .test(res.text || '');
      if (marker) hit = true;
      lines.push(`${baseReq.label} +isAdmin/role -> ${res.status}${marker ? '; admin role reflected as accepted' : '; no acceptance marker'}`);
    }
    deep('deep:mass-assignment', hit ? 'finding' : exercised ? 'blocked' : 'inconclusive',
      lines.join(' | ') || 'no GET form or parameter target answered');
  }
}

function formFields(form, overrides = {}) {
  const fields = {};
  for (const input of form.inputs) {
    if (['submit', 'button', 'file', 'image'].includes(input.type)) continue;
    fields[input.name] = input.value || '';
  }
  return { ...fields, ...overrides };
}
async function submitForm(ctx, form, overrides = {}, extraHeaders = {}) {
  const fields = formFields(form, overrides);
  if (form.method === 'get') {
    const u = new URL(form.action.toString());
    for (const [k, v] of Object.entries(fields)) u.searchParams.set(k, v);
    return ctx.prober.probe(u, { headers: extraHeaders });
  }
  return ctx.prober.probe(form.action, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', ...extraHeaders },
    body: new URLSearchParams(fields).toString(),
  });
}

/**
 * Generic login for a supplied test account. Form login (GET page,
 * parse form, POST username/password fields, capture cookies) or
 * JSON POST to loginUrl ({username,password} then {email,password}).
 * Credentials/cookies/tokens stay in memory; evidence uses the
 * account label only.
 */
async function loginAccount(ctx, account, index) {
  const { prober, surface, finalUrl } = ctx;
  const label = account.label || `account-${index + 1}`;
  const loginUrl = account.loginUrl ? new URL(account.loginUrl)
    : surface.loginPage || new URL('/login', finalUrl);
  const before = [];
  let form = null;
  const pageRes = await prober.probe(loginUrl);
  before.push(pageRes);
  if (pageRes.status === 200 && /<form/i.test(pageRes.text || '')) {
    const found = extractSurface(pageRes.text, loginUrl);
    form = found.forms.find((f) => f.inputs.some((i) => i.type === 'password')) || null;
  }
  if (!form && !account.loginUrl && surface.loginForm) form = surface.loginForm;
  let res = null;
  let method = null;
  if (form) {
    const userField = form.inputs.find((i) => /user|email|login|name/i.test(i.name)
      && i.type !== 'password');
    const passField = form.inputs.find((i) => i.type === 'password');
    const jar = cookieJar(before);
    res = await submitForm(ctx, form, {
      [userField ? userField.name : 'username']: account.username,
      [passField ? passField.name : 'password']: account.password,
    }, jar.size ? { cookie: jarHeader(jar) } : {});
    method = `form POST ${form.action.pathname}`;
  } else {
    for (const payload of [
      { username: account.username, password: account.password },
      { email: account.username, password: account.password },
    ]) {
      res = await prober.probe(loginUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload),
      });
      method = `JSON POST ${loginUrl.pathname}`;
      if (res.status && ![400, 401, 403, 422].includes(res.status)) break;
      if (setCookiesOf(res).length) break;
    }
  }
  const jar = cookieJar([...before, res]);
  let bearer = null;
  try {
    const parsed = JSON.parse(res.text || '{}');
    const token = parsed.access_token || parsed.accessToken || parsed.token || parsed.jwt;
    if (typeof token === 'string' && token.length > 10) bearer = token;
  } catch { /* not JSON */ }
  const loc = header(res, 'location');
  const failureMarker = /(invalid|incorrect|wrong|failed|unauthori[sz]ed|bad credentials)/i
    .test(res.text || '');
  const ok = Boolean(res.status) && !failureMarker
    && ([200, 201, 204].includes(res.status)
      || ([301, 302, 303, 307, 308].includes(res.status) && !/(login|signin)/i.test(loc)))
    && (jar.size > 0 || bearer || [200, 201, 204].includes(res.status));
  return {
    label, ok, status: res.status || 0, method, jar, bearer,
    beforeJar: cookieJar(before), loginRes: res, pageRes,
  };
}
const sessionHeaders = (session) => ({
  ...(session && session.jar.size ? { cookie: jarHeader(session.jar) } : {}),
  ...(session && session.bearer ? { authorization: `Bearer ${session.bearer}` } : {}),
});

/**
 * CSRF-enforcement probe helpers.
 *
 * The probe must submit otherwise-VALID form fields. Submitting blank /
 * invalid fields (the old behaviour: only username+password filled, so
 * a sign-up form's e-mail and retype-password stayed empty) makes a
 * host that validates the form schema before CSRF reject BOTH the
 * valid-token and invalid-token attempts with the same 422, and the
 * old verdict logic read that identical pair as "token not enforced"
 * — a false high finding on a correctly protected form.
 *
 * csrfProbeOverrides(form, identity) fills every field with a
 * valid-shaped probe value: e-mail fields get a unique
 * @example.com address, username fields a unique probe username, and
 * every password field (including retype/confirm) the same strong
 * probe password, so schema validation passes and the request
 * actually reaches the CSRF check. On a sign-up-shaped form the
 * two submissions use DIFFERENT identities, so the second is not
 * rejected as a duplicate of the first; the
 * invalid-token submission goes first (distinct identities on
 * sign-up-shaped forms), so if the token is genuinely
 * unenforced both submissions succeed, and if it is enforced the
 * invalid one is rejected before anything is created. Note the
 * honest side effect: on a public sign-up form the valid-token
 * submission creates one clearly-named probe account
 * (pangolineprobe…@example.com) on the authorised target.
 */
const CSRF_PROBE_PASSWORD = 'Pangoline-Probe-9x!Q';
function csrfProbeOverrides(form, identity) {
  const overrides = {};
  for (const input of form.inputs) {
    const name = input.name || '';
    const type = (input.type || 'text').toLowerCase();
    if (['submit', 'button', 'file', 'image', 'hidden'].includes(type)) continue;
    if (/csrf|_token|authenticity|xsrf/i.test(name)) continue;
    if (type === 'password' || /pass(word)?|retype|confirm/i.test(name)) {
      overrides[name] = CSRF_PROBE_PASSWORD;
    } else if (type === 'email' || /e-?mail/i.test(name)) {
      overrides[name] = `pangolineprobe${identity}@example.com`;
    } else if (/user|login|account/i.test(name)) {
      overrides[name] = `pangolineprobe${identity}`;
    } else if (type === 'tel' || /phone|mobile|tel/i.test(name)) {
      overrides[name] = '9000000000';
    } else if (type === 'url' || /url|website/i.test(name)) {
      overrides[name] = 'https://example.com/';
    } else if (type === 'number' || /quantity|qty|price|amount|age|count/i.test(name)) {
      overrides[name] = input.value || '1';
    } else if (type === 'date') {
      overrides[name] = '2000-01-01';
    } else if (type === 'checkbox' || type === 'radio') {
      overrides[name] = input.value || 'on';
    } else if (/name/i.test(name)) {
      overrides[name] = `pangolineprobe${identity}`;
    } else if (!input.value) {
      overrides[name] = 'pangolineprobe';
    }
  }
  return overrides;
}

/**
 * Verdict for the CSRF pair. A 400/422 pair is form-schema validation
 * rejecting both attempts before CSRF was reached: that is
 * inconclusive, NEVER a finding. A finding needs positive proof the
 * bad token was processed: both submissions succeed (2xx/3xx), or the
 * responses are byte-identical outside the validation statuses
 * (e.g. a login form answering the same 401 either way, meaning the
 * credential check ran with a bad token). Blocked needs the invalid
 * token rejected while the form's own token was not rejected the
 * same way (both rejected = stale token, undecidable).
 */
function assessCsrfEnforcement(withToken, invalidToken) {
  const rejected = (res) => [403, 419].includes(res.status)
    || /(csrf|invalid token|token.*(invalid|missing|expired))/i.test(res.text || '');
  const validation = (res) => [400, 422].includes(res.status);
  const success = (res) => res.status >= 200 && res.status < 400;
  const sameResponse = withToken.status === invalidToken.status
    && bodyHash(withToken) === bodyHash(invalidToken);
  if (withToken.status === 429 || invalidToken.status === 429) {
    return { status: 'inconclusive', reason: 'rate limited (429) during probe; CSRF enforcement could not be proved either way' };
  }
  if (rejected(invalidToken) && rejected(withToken)) {
    return { status: 'inconclusive', reason: 'the form token itself was also rejected (stale/rotated token), so enforcement is undecidable from this pair' };
  }
  if (rejected(invalidToken)) {
    return { status: 'blocked', reason: 'the invalid token was rejected, so the token is enforced' };
  }
  if (validation(withToken) && validation(invalidToken)) {
    return { status: 'inconclusive', reason: 'both submissions were rejected by form validation (400/422) before CSRF could be reached, so enforcement is undecidable from this pair — not a finding' };
  }
  const validationPage = (res) => res.status === 200
    && /(invalid|error|required|already (exists|taken|registered)|must be|please (enter|fill|correct))/i.test(res.text || '');
  if (success(withToken) && success(invalidToken)
    && !sameResponse && (validationPage(withToken) || validationPage(invalidToken))) {
    return { status: 'inconclusive', reason: 'both submissions returned a 200 validation/error page with different bodies, so whether CSRF was reached is undecidable from this pair — not a finding' };
  }
  if (success(withToken) && success(invalidToken)) {
    return { status: 'finding', reason: 'VULNERABILITY: the state-changing submission succeeded with an invalid token just as with the form token, so the token is not enforced' };
  }
  if (sameResponse) {
    return { status: 'finding', reason: 'VULNERABILITY: response identical with an invalid token, so the token is not enforced' };
  }
  return { status: 'inconclusive', reason: 'responses differ without a clear CSRF rejection marker' };
}

/**
 * OSINT people-exposure evidence. Counts distinct e-mail addresses on
 * crawled pages (same regex and threshold as before), but now records
 * WHERE each one was seen and a redacted shape — first letter of the
 * local part, its length, and the domain — never the full address, so
 * a finding can be closed (placeholder/template/asset-shaped strings)
 * or fixed (real staff addresses on named pages) on the next run.
 * Filtering is explicit and unchanged: addresses at example.com,
 * example.invalid or example.org, and any address whose domain part
 * contains "pangoline" (the scanner's own probe addresses), are
 * excluded from the count — this includes the alice/bob
 * @example.com test accounts used in local runs. The filtered count
 * is reported so the exclusion is visible, not silent.
 */
const OSINT_EMAIL_RE = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi;
const OSINT_FILTER_RE = /@(example\.(com|invalid|org)|pangoline)/i;
function redactEmailShape(email) {
  const at = email.lastIndexOf('@');
  const local = email.slice(0, at);
  const domain = email.slice(at + 1);
  return `${local.slice(0, 1)}***@${domain} (local part ${local.length} chars)`;
}
function scanOsintPeople(pages) {
  const byEmail = new Map(); // lowercased address -> Set of page paths
  const filtered = new Set();
  const phones = new Set();
  const phonePaths = new Set();
  for (const { path: pagePath, text } of pages) {
    for (const raw of (text || '').match(OSINT_EMAIL_RE) || []) {
      const email = raw.toLowerCase();
      if (OSINT_FILTER_RE.test(email)) { filtered.add(email); continue; }
      if (!byEmail.has(email)) byEmail.set(email, new Set());
      byEmail.get(email).add(pagePath);
    }
    for (const phone of (text || '').match(/(?:\+\d[\d\s-]{7,}\d|\(\d{3}\)\s?\d{3}[- ]\d{4})/g) || []) {
      phones.add(phone);
      phonePaths.add(pagePath);
    }
  }
  const emails = [...byEmail.entries()].map(([email, paths]) => ({
    shape: redactEmailShape(email),
    paths: [...paths].slice(0, 4),
    pathCount: paths.size,
  }));
  const finding = emails.length >= 3 || phones.size >= 2
    || (emails.length >= 2 && phones.size >= 1);
  const listed = emails.slice(0, 12).map((e) =>
    `${e.shape} on ${e.paths.join(', ')}${e.pathCount > e.paths.length ? ` (+${e.pathCount - e.paths.length} more page(s))` : ''}`);
  const evidence = `crawled pages expose ${emails.length} distinct e-mail address(es) `
    + `and ${phones.size} phone-shaped string(s) (full values never stored); `
    + `${filtered.size} distinct address(es) filtered out as test/placeholder `
    + '(example.com/example.invalid/example.org or pangoline probe addresses, '
    + 'including alice/bob @example.com test accounts); '
    + (listed.length
      ? `redacted shapes: ${listed.join('; ')}${emails.length > listed.length ? `; +${emails.length - listed.length} more` : ''}; `
      : 'no unfiltered e-mail shapes; ')
    + (phones.size ? `phone-shaped strings on ${[...phonePaths].slice(0, 4).join(', ')}; ` : '')
    + (finding
      ? 'VULNERABILITY SURFACE: staff contact details harvestable for phishing/credential stuffing — publish role contacts or a form instead'
      : 'below the harvestable-staff-directory threshold');
  return { emails, filteredCount: filtered.size, phoneCount: phones.size, finding, evidence };
}

async function deepAuth(ctx) {
  const { prober, deep, surface, at } = ctx;
  const form = surface.loginForm;
  const loginRes = surface.loginRes;
  // CSRF token on login form.
  if (!form) {
    deep('deep:login-csrf', 'inconclusive', 'no login form discovered');
    deep('deep:password-autocomplete', 'inconclusive', 'no login form discovered');
  } else {
    const csrf = form.inputs.find((i) => /csrf|_token|authenticity|xsrf/i.test(i.name));
    deep('deep:login-csrf',
      form.method !== 'post' ? 'finding' : csrf ? 'blocked' : 'finding',
      `${form.method.toUpperCase()} ${form.action.pathname}; `
      + (csrf ? `hidden token field "${csrf.name}" present` : 'no CSRF token field in the login form'));
    const pw = form.inputs.find((i) => i.type === 'password');
    const ac = pw ? pw.autocomplete : null;
    deep('deep:password-autocomplete',
      ac && /^(current-password|off|new-password)$/i.test(ac) ? 'blocked' : 'finding',
      `password field autocomplete=${ac || '(absent)'}`);
  }
  // Cookie flags on the login page.
  const loginCookies = loginRes ? setCookiesOf(loginRes) : [];
  if (!loginRes || !loginCookies.length) {
    deep('deep:login-cookie-flags', 'inconclusive',
      loginRes ? `GET ${surface.loginPage.pathname} set no cookies`
        : 'no login page discovered');
  } else {
    const missing = loginCookies.filter((c) => !/;\s*secure\b/i.test(c)
      || !/;\s*httponly\b/i.test(c) || !/;\s*samesite=/i.test(c));
    deep('deep:login-cookie-flags', missing.length ? 'finding' : 'blocked',
      `${loginCookies.length} cookie(s) on login page, ${missing.length} missing Secure/HttpOnly/SameSite (names: ${loginCookies.map((c) => String(c).split('=')[0]).join(', ')})`);
  }
  // Logout discovery (never followed during crawl).
  const logoutForm = surface.forms.find((f) => /(logout|signout)/i.test(f.action.pathname));
  const logoutLink = surface.resources.find((r) => r.tag === 'a'
    && /(logout|signout)/i.test(r.url.pathname));
  deep('deep:logout-discovery',
    logoutForm && logoutForm.method === 'post' ? 'blocked'
      : logoutLink || logoutForm ? 'finding' : 'inconclusive',
    logoutForm ? `logout form ${logoutForm.method.toUpperCase()} ${logoutForm.action.pathname}`
      : logoutLink ? `logout is a GET link ${logoutLink.url.pathname} (CSRF-able)`
        : 'no logout link/form in crawled pages (authenticated pages not crawled)');
  // Password reset enumeration shape (clearly fake address only).
  const resetForm = surface.forms.find((f) => /(forgot|reset|recover)/i.test(f.action.pathname)
    || /(forgot|reset|recover)/i.test(f.page.pathname));
  const resetPage = [...surface.pages.keys()].find((u) => /(forgot|reset-password|recover)/i.test(pathOf(u)));
  let reset = resetForm;
  if (!reset && resetPage) {
    const res = await prober.probe(new URL(resetPage));
    if (res.status === 200) {
      const found = extractSurface(res.text, new URL(resetPage));
      reset = found.forms[0] || null;
    }
  }
  if (!reset) {
    deep('deep:password-reset-enumeration', 'inconclusive',
      'no password-reset form discovered; enumeration shape not exercised');
  } else {
    const emailField = reset.inputs.find((i) => /email|user/i.test(i.name)) || reset.inputs[0];
    const res = await submitForm(ctx, reset, {
      [emailField ? emailField.name : 'email']: 'pangoline-probe-nonexistent@example.invalid',
    });
    const generic = /(if (an? )?account exists|if .*registered|check your (email|inbox)|reset link.*sent)/i
      .test(res.text || '');
    const explicit = /(no account|not found|does not exist|no user|unknown email|not registered)/i
      .test(res.text || '');
    deep('deep:password-reset-enumeration',
      explicit ? 'finding' : generic ? 'blocked' : 'inconclusive',
      `${reset.method.toUpperCase()} ${reset.action.pathname} with a clearly fake address -> ${res.status || res.error}; `
      + (explicit ? 'response explicitly says the account does not exist (enumeration)'
        : generic ? 'generic response wording' : 'response wording undecidable (body not stored)'));
  }
  // Login rate limit: 8 rapid bad logins, clearly fake username.
  if (!form && !surface.loginPage) {
    deep('deep:login-rate-limit', 'inconclusive', 'no login surface discovered');
  } else {
    const statuses = [];
    let throttled = false;
    for (let i = 0; i < 8; i += 1) {
      let res;
      if (form) {
        const userField = form.inputs.find((x) => /user|email|login|name/i.test(x.name)
          && x.type !== 'password');
        const passField = form.inputs.find((x) => x.type === 'password');
        res = await submitForm(ctx, form, {
          [userField ? userField.name : 'username']: 'pangoline-probe-nonexistent',
          [passField ? passField.name : 'password']: 'pangoline-probe-wrong-password',
        });
      } else {
        res = await prober.probe(at('/api/login'), {
          method: 'POST', headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            username: 'pangoline-probe-nonexistent',
            password: 'pangoline-probe-wrong-password',
          }),
        });
      }
      statuses.push(res.status || 0);
      if (res.status === 429 || /(too many|rate limit|locked|captcha|try again later)/i.test(res.text || '')) {
        throttled = true;
      }
    }
    deep('deep:login-rate-limit', throttled ? 'blocked' : 'finding',
      `8 rapid bad logins for fake user pangoline-probe-nonexistent -> statuses ${statuses.join(',')}; `
      + (throttled ? 'throttling/lockout/CAPTCHA observed' : 'no 429/lockout/CAPTCHA observed'));
  }
  // Test-account logins (also feeds fixation / IDOR / cache).
  const accounts = Array.isArray(ctx.testAccounts) ? ctx.testAccounts : [];
  surface.sessions = [];
  for (let i = 0; i < accounts.length; i += 1) {
    surface.sessions.push(await loginAccount(ctx, accounts[i], i));
  }
  if (!accounts.length) {
    deep('deep:test-account-login', 'inconclusive',
      'no test accounts supplied; authenticated checks are inconclusive');
    deep('deep:session-fixation', 'inconclusive',
      'no test account supplied; fixation needs a real login');
  } else {
    deep('deep:test-account-login',
      surface.sessions.every((s) => s.ok) ? 'blocked' : 'inconclusive',
      surface.sessions.map((s) => `${s.label}: ${s.method} -> ${s.status}, login ${s.ok ? 'succeeded' : 'FAILED'} (credentials/cookies not stored)`).join('; '));
    const fixation = surface.sessions.filter((s) => s.ok).map((s) => {
      const unchanged = [...s.beforeJar.entries()]
        .filter(([name, value]) => /(sess|sid|auth|token)/i.test(name)
          && s.jar.get(name) === value)
        .map(([name]) => name);
      return { label: s.label, unchanged };
    });
    const fixed = fixation.filter((f) => f.unchanged.length);
    deep('deep:session-fixation',
      !fixation.length ? 'inconclusive' : fixed.length ? 'finding' : 'blocked',
      fixation.length
        ? fixation.map((f) => `${f.label}: ${f.unchanged.length ? `session cookie(s) unchanged across login: ${f.unchanged.join(', ')}` : 'session cookie rotated on login'}`).join('; ')
        : 'no test account login succeeded');
  }
  // Cookie scope/path across base + login + session cookies.
  const allCookies = [
    ...setCookiesOf(ctx.base), ...loginCookies,
    ...surface.sessions.flatMap((s) => setCookiesOf(s.loginRes)),
  ];
  if (!allCookies.length) {
    deep('deep:cookie-scope', 'inconclusive', 'no cookies observed');
  } else {
    const domainScoped = allCookies.filter((c) => /;\s*domain=/i.test(c));
    const paths = [...new Set(allCookies.map((c) => {
      const m = String(c).match(/;\s*path=([^;]+)/i);
      return m ? m[1] : '(default)';
    }))];
    deep('deep:cookie-scope', domainScoped.length ? 'finding' : 'blocked',
      `${allCookies.length} cookie(s) observed; Domain attribute on ${domainScoped.length}; Path values: ${paths.join(', ')}`);
  }
  // Login page cache posture.
  if (!loginRes) {
    deep('deep:login-surface-headers', 'inconclusive', 'no login page discovered');
  } else {
    const cc = header(loginRes, 'cache-control');
    deep('deep:login-surface-headers',
      /no-store|no-cache|private/i.test(cc) ? 'blocked' : 'finding',
      `GET ${surface.loginPage.pathname} -> ${loginRes.status}; cache-control: ${cc || '(absent)'}`);
  }
  // CSRF token enforcement: POST a form that carries a CSRF token
  // field twice with otherwise-valid fields (see csrfProbeOverrides):
  // invalid token first, then the form's own token, each with a
  // distinct probe identity so a sign-up form does not reject the
  // second as a duplicate. Payment/order/delete-shaped actions are
  // never submitted. Verdict rules live in assessCsrfEnforcement; a
  // 400/422 validation pair is inconclusive, never a finding.
  {
    const csrfName = /csrf|_token|authenticity|xsrf/i;
    const csrfForm = surface.forms.find((f) => f.method === 'post'
      && f.inputs.some((i) => csrfName.test(i.name))
      && !/(pay|payment|order|confirm|delete|remove|destroy|logout|signout)/i
        .test(f.action.pathname));
    if (!csrfForm) {
      deep('deep:csrf-enforcement', 'inconclusive',
        'no POST form with a CSRF token field discovered (token absence is covered by deep:login-csrf)');
    } else {
      // Re-fetch the form page and carry its cookies into both POSTs,
      // like a browser: CSRF tokens are commonly bound to the session
      // cookie set with the form, so submitting the crawled token
      // cookieless gets even the form's own token rejected (verified
      // on the local Gitea+Pangoline stack: cookieless valid token
      // 403, with the form page's cookies 303). Fall back to the
      // crawled form if the re-fetch does not yield the same form.
      let probeForm = csrfForm;
      let cookieHeaders = {};
      try {
        const pageRes = await prober.probe(csrfForm.page);
        if (pageRes.status === 200) {
          const fresh = extractSurface(pageRes.text, csrfForm.page).forms
            .find((f) => f.method === 'post'
              && f.action.pathname === csrfForm.action.pathname
              && f.inputs.some((i) => csrfName.test(i.name)));
          if (fresh) {
            probeForm = fresh;
            const jar = cookieJar([pageRes]);
            if (jar.size) cookieHeaders = { cookie: jarHeader(jar) };
          }
        }
      } catch { /* crawled form fallback */ }
      const tokenField = probeForm.inputs.find((i) => csrfName.test(i.name));
      const tokenValue = tokenField.value || '';
      const probeId = crypto.randomBytes(3).toString('hex');
      // Distinct identities only where a duplicate-identity rejection
      // could mask the verdict (sign-up-shaped: e-mail field, retype
      // password, or a register action). Elsewhere the same identity
      // keeps the pair byte-comparable (e.g. login 401 vs 401).
      const signupShaped = /(sign_up|signup|register)/i.test(csrfForm.action.pathname)
        || probeForm.inputs.filter((i) => i.type === 'password').length > 1
        || probeForm.inputs.some((i) => i.type === 'email' || /e-?mail/i.test(i.name));
      const invalidToken = await submitForm(ctx, probeForm,
        { ...csrfProbeOverrides(probeForm, signupShaped ? `${probeId}a` : probeId),
          [tokenField.name]: 'pangoline-invalid-csrf-token' }, cookieHeaders);
      const withToken = await submitForm(ctx, probeForm,
        { ...csrfProbeOverrides(probeForm, signupShaped ? `${probeId}b` : probeId),
          [tokenField.name]: tokenValue }, cookieHeaders);
      const verdict = assessCsrfEnforcement(withToken, invalidToken);
      const weakToken = tokenValue.length < 8 || new Set(tokenValue).size < 4;
      deep('deep:csrf-enforcement', verdict.status,
        `POST ${csrfForm.action.pathname} with token field "${tokenField.name}" `
        + `(${weakToken ? 'low-entropy or short token value' : `token length ${tokenValue.length}`}), `
        + 'otherwise-valid probe fields (pangolineprobe identity' + (signupShaped ? ' per submission' : '') + ', '
        + 'invalid token submitted first, form-page cookies carried): '
        + `invalid token -> ${invalidToken.status || invalidToken.error}, `
        + `form token -> ${withToken.status || withToken.error}; ${verdict.reason}`);
    }
  }
}

async function deepAccessControl(ctx) {
  const { prober, deep, surface, at, finalUrl } = ctx;
  const objects = surface.objectUrls.slice(0, 4);
  const [a, b] = surface.sessions;
  // WebSocket handshake with a foreign Origin (cross-site WebSocket
  // hijacking shape): conventional paths, no frames exchanged. A
  // 101 is the finding; a non-101 HTTP answer means the server
  // refused the upgrade; a dead socket means nothing answered.
  {
    const wsPaths = ['/ws', '/socket', '/websocket', '/live', '/chat'];
    const lines = [];
    let upgraded = null;
    let answered = 0;
    for (const path of wsPaths) {
      const res = await prober.wsUpgrade(at(path), {
        origin: 'https://pangoline-ws-probe.example',
      });
      if (res.upgraded) {
        upgraded = path;
        lines.push(`GET ${path} Upgrade -> ${res.status} (handshake accepted with a foreign Origin)`);
        break;
      }
      if (res.status) answered += 1;
      lines.push(`GET ${path} Upgrade -> ${res.status || res.error || 0}`);
    }
    deep('deep:websocket-origin', upgraded ? 'finding' : answered ? 'blocked' : 'inconclusive',
      upgraded
        ? `VULNERABILITY: WebSocket handshake at ${upgraded} accepted Origin `
          + 'https://pangoline-ws-probe.example (cross-site WebSocket hijacking shape; no frames exchanged)'
        : answered
          ? `WebSocket handshake with a foreign Origin refused: ${lines.join('; ')}`
          : `no WebSocket endpoint answered a handshake: ${lines.join('; ')}`);
  }
  if (!objects.length) {
    deep('deep:idor-bola', 'inconclusive', 'no object URLs with numeric/uuid ids discovered');
    deep('deep:unauthenticated-object', 'inconclusive', 'no object URLs discovered');
    deep('deep:rls-id-enumeration', 'inconclusive', 'no object URLs with numeric ids to enumerate');
    return;
  }
  const lines = [];
  const unauthLines = [];
  let idorFinding = false;
  let idorBlocked = false;
  let unauthFinding = false;
  let unauthBlocked = false;
  for (const objectUrl of objects) {
    const unauth = await prober.probe(objectUrl);
    let aRes = null;
    let bRes = null;
    if (a && a.ok) aRes = await prober.probe(objectUrl, { headers: sessionHeaders(a) });
    if (b && b.ok) bRes = await prober.probe(objectUrl, { headers: sessionHeaders(b) });
    const sameAsA = (res) => res && aRes && res.status === 200 && aRes.status === 200
      && bodyHash(res) === bodyHash(aRes);
    if (a && b && a.ok && b.ok) {
      if (sameAsA(bRes) && !sameAsA(unauth)) idorFinding = true;
      else if (bRes && [401, 403, 404].includes(bRes.status)) idorBlocked = true;
      lines.push(`GET ${objectUrl.pathname} as ${a.label} -> ${aRes.status}, as ${b.label} -> ${bRes.status}${sameAsA(bRes) ? ' (identical body to first account)' : ''}, unauthenticated -> ${unauth.status}`);
    }
    const apiObject = /^\/(api|graphql)/i.test(objectUrl.pathname);
    if (unauth.status === 200 && (sameAsA(unauth) || (apiObject && !isSoft404(unauth, ctx)))) {
      unauthFinding = true;
    } else if ([401, 403, 404].includes(unauth.status)
      || ([301, 302, 303, 307, 308].includes(unauth.status)
        && /(login|signin)/i.test(header(unauth, 'location')))) {
      unauthBlocked = true;
    }
    unauthLines.push(`GET ${objectUrl.pathname} unauthenticated -> ${unauth.status || unauth.error}`);
  }
  if (!a || !b || !a.ok || !b.ok) {
    deep('deep:idor-bola', 'inconclusive',
      `IDOR/BOLA needs 2 successfully logged-in test accounts (supplied: ${surface.sessions.length}, logged in: ${surface.sessions.filter((s) => s.ok).length}); object URLs: ${objects.map((u) => u.pathname).join(', ')}`);
  } else {
    deep('deep:idor-bola', idorFinding ? 'finding' : idorBlocked ? 'blocked' : 'inconclusive',
      lines.join(' | '));
  }
  deep('deep:unauthenticated-object',
    unauthFinding ? 'finding' : unauthBlocked ? 'blocked' : 'inconclusive',
    unauthLines.join(' | '));
  // RLS / ID enumeration: walk neighbouring sequential ids as the
  // second account (and unauthenticated). Distinct 200 records for
  // ids the caller does not own = missing row-level security.
  {
    const numeric = objects.find((u) => /\/(\d+)(\/?)$/.test(u.pathname) || /^\d+$/.test(u.searchParams.get('id') || ''));
    if (!numeric) {
      deep('deep:rls-id-enumeration', 'inconclusive', 'object URLs found but none with a sequential numeric id');
    } else {
      const base = Number((numeric.pathname.match(/\/(\d+)\/?$/) || [])[1] || numeric.searchParams.get('id'));
      const seen = new Set(); const exposed = []; let refused = 0;
      const headers = b && b.ok ? sessionHeaders(b) : {};
      for (const id of [base-2, base-1, base+1, base+2, base+3].filter((n)=>n>0)) {
        const u = new URL(numeric.toString());
        if (/\/\d+\/?$/.test(u.pathname)) u.pathname = u.pathname.replace(/\/\d+(\/?)$/, `/${id}$1`);
        else u.searchParams.set('id', String(id));
        const res = await prober.probe(u, { headers });
        if (res.status === 200 && !isSoft404(res, ctx)) {
          const h = bodyHash(res);
          if (!seen.has(h)) { seen.add(h); exposed.push(id); }
        } else if ([401,403,404].includes(res.status)) refused += 1;
      }
      // One neighbouring public record can be normal (catalogue);
      // 2+ distinct neighbouring records to a non-owner/anon caller
      // is the missing-RLS shape, esp. on user/account/order paths.
      const sensitive = /(user|account|profile|order|invoice|payment|customer|patient|record)/i.test(numeric.pathname);
      const finding = exposed.length >= 2 || (sensitive && exposed.length >= 1 && !(b && b.ok));
      deep('deep:rls-id-enumeration', finding ? 'finding' : refused ? 'blocked' : 'inconclusive',
        `enumerated neighbouring ids around ${base} on ${numeric.pathname} as ${b && b.ok ? b.label : 'unauthenticated'}: distinct 200 records at ids [${exposed.join(',')}], refused ${refused}`
        + (finding ? ' — VULNERABILITY: other users/records reachable by sequential id (missing row-level security)' : ''));
    }
  }
}

async function deepBusinessLogic(ctx) {
  const { prober, deep, surface, at } = ctx;
  const commerceRe = /(cart|checkout|product|shop|coupon|discount|order|basket)/i;
  const commerceForms = surface.forms.filter((f) => commerceRe.test(f.action.pathname)
    || f.inputs.some((i) => /^(quantity|qty|price|amount|total|coupon|discount|promo|currency)$/i.test(i.name)));
  const commercePaths = [...new Set([
    ...[...surface.pages.keys()].map((u) => pathOf(u)).filter((p) => commerceRe.test(p)),
    ...[...surface.apiEndpoints].filter((p) => commerceRe.test(p)),
    ...commerceForms.map((f) => f.action.pathname),
  ])];
  deep('deep:commerce-surface', commercePaths.length ? 'blocked' : 'inconclusive',
    commercePaths.length
      ? `commerce surface: ${commercePaths.slice(0, 10).join(', ')}; cart-level probes only, payment/order-confirm endpoints are never submitted`
      : 'no cart/checkout/product surface discovered');
  const dangerous = /(pay|payment|checkout\/confirm|order.*place|place.*order|confirm)/i;
  const usableForms = commerceForms.filter((f) => !dangerous.test(f.action.pathname));
  const formWith = (re) => usableForms.find((f) => f.inputs.some((i) => re.test(i.name)));
  const rejected = (res) => [400, 403, 409, 422].includes(res.status)
    || /(invalid|error|rejected|not allowed|must be|unknown coupon|not valid)/i.test(res.text || '');
  async function probeForm(id, form, overrides, acceptRe, noSurface) {
    if (!form) {
      deep(id, 'inconclusive', noSurface);
      return;
    }
    const res = await submitForm(ctx, form, overrides);
    const accepted = res.status >= 200 && res.status < 300 && acceptRe.test(res.text || '');
    deep(id, accepted ? 'finding' : rejected(res) ? 'blocked' : 'inconclusive',
      `${form.method.toUpperCase()} ${form.action.pathname} with ${Object.keys(overrides).join(',')} tampered (cart-level only, no order placed) -> ${res.status || res.error}; `
      + (accepted ? 'tampered value accepted (marker in response, body not stored)'
        : rejected(res) ? 'rejected by the server' : 'acceptance undecidable from response markers'));
  }
  const qtyForm = formWith(/^(quantity|qty|count)$/i);
  const qtyField = qtyForm && qtyForm.inputs.find((i) => /^(quantity|qty|count)$/i.test(i.name));
  await probeForm('deep:negative-quantity', qtyForm,
    qtyField ? { [qtyField.name]: '-1' } : {},
    /(total[^0-9-]*-\d|quantity[^0-9-]*-1|added|cart updated)/i,
    'no quantity field on a discovered cart form');
  const priceForm = formWith(/^(price|amount|total)$/i);
  const priceField = priceForm && priceForm.inputs.find((i) => /^(price|amount|total)$/i.test(i.name));
  await probeForm('deep:price-tamper', priceForm,
    priceField ? { [priceField.name]: '0' } : {},
    /(total[^0-9]*0(\.0+)?\b|added|cart updated|price[^0-9]*0\b)/i,
    'no price/amount/total field on a discovered form (server-side pricing cannot be tampered from the client shape)');
  const couponForm = formWith(/^(coupon|discount|promo|voucher)/i);
  const couponField = couponForm && couponForm.inputs.find((i) => /^(coupon|discount|promo|voucher)/i.test(i.name));
  await probeForm('deep:coupon-tamper', couponForm,
    couponField ? { [couponField.name]: 'PANGOLINE-PROBE-100' } : {},
    /(discount applied|coupon applied|100% off|total[^0-9]*0(\.0+)?\b)/i,
    'no coupon/discount field discovered');
  const currencyForm = formWith(/^currency$/i);
  if (currencyForm) {
    await probeForm('deep:currency-tamper', currencyForm, { currency: 'XXX' },
      /(XXX|added|cart updated)/i, '');
  } else {
    const productPage = [...surface.pages.keys()].find((u) => /product/i.test(pathOf(u)));
    if (!productPage) {
      deep('deep:currency-tamper', 'inconclusive', 'no currency field or product page discovered');
    } else {
      const u = new URL(productPage);
      u.searchParams.set('currency', 'XXX');
      const res = await prober.probe(u);
      deep('deep:currency-tamper',
        res.status === 200 && /\bXXX\b/.test(res.text || '') ? 'finding'
          : rejected(res) ? 'blocked' : 'inconclusive',
        `GET ${u.pathname}?currency=XXX -> ${res.status || res.error}; `
        + (/\bXXX\b/.test(res.text || '') ? 'invalid currency reflected/accepted' : 'no acceptance marker'));
    }
  }
  // Product id tamper: sequential id, draft/private marker only.
  const productObject = surface.objectUrls.find((u) => /product/i.test(u.pathname))
    || [...surface.pages.keys()].map((u) => new URL(u))
      .find((u) => /product/i.test(u.pathname) && /^\d+$/.test(u.searchParams.get('id') || ''));
  if (!productObject) {
    deep('deep:product-id-tamper', 'inconclusive', 'no product URL with an id discovered');
  } else {
    const u = new URL(productObject.toString());
    const seg = u.pathname.match(/\/(\d+)(\/?)$/);
    if (seg) u.pathname = u.pathname.replace(/\/\d+(\/?)$/, `/${Number(seg[1]) + 1}$1`);
    else u.searchParams.set('id', String(Number(u.searchParams.get('id')) + 1));
    const res = await prober.probe(u);
    const draft = /(draft|unpublished|private product|not yet released)/i.test(res.text || '');
    deep('deep:product-id-tamper',
      res.status === 200 && draft ? 'finding'
        : [401, 403, 404].includes(res.status) ? 'blocked' : 'inconclusive',
      `GET ${u.pathname}${u.search ? '?id=tampered' : ''} (id+1) -> ${res.status || res.error}; `
      + (draft ? 'draft/private item exposed by sequential id'
        : 'no draft/private marker (a public catalogue item here is normal)'));
  }
  void at;
}

async function deepApiGraphqlJwt(ctx) {
  const { prober, deep, surface, at, finalUrl } = ctx;
  // GraphQL endpoint: discovered or conventional paths.
  let gqlUrl = null;
  for (const p of [...surface.apiEndpoints].filter((x) => /graphql/i.test(x))
    .concat(['/graphql', '/api/graphql'])) {
    const res = await prober.probe(at(p), {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ query: '{__typename}' }),
    });
    if (res.status && res.status !== 404 && !isSoft404(res, ctx)) {
      gqlUrl = at(p);
      surface.graphqlUrl = gqlUrl;
      break;
    }
  }
  const gql = (payload) => prober.probe(gqlUrl, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!gqlUrl) {
    for (const id of ['deep:graphql-depth', 'deep:graphql-alias-batch', 'deep:graphql-field-suggestion']) {
      deep(id, 'inconclusive', 'no GraphQL endpoint answered (discovered or /graphql, /api/graphql)');
    }
  } else {
    const depthQuery = '{__schema{types{fields{type{fields{type{fields{type{name}}}}}}}}}';
    const depthRes = await gql({ query: depthQuery });
    const depthBlocked = /(depth|complexity|too deep|maximum)/i.test(depthRes.text || '')
      || depthRes.status === 400;
    deep('deep:graphql-depth',
      depthRes.status === 200 && /"data"/.test(depthRes.text || '') && !depthBlocked ? 'finding'
        : depthBlocked ? 'blocked' : 'inconclusive',
      `POST ${gqlUrl.pathname} deeply nested query -> ${depthRes.status || depthRes.error}`
      + (depthBlocked ? '; depth/complexity rejection marker' : ''));
    const aliasQuery = `{${Array.from({ length: 20 }, (_, i) => `a${i}:__typename`).join(' ')}}`;
    const aliasRes = await gql({ query: aliasQuery });
    const batchRes = await gql(Array.from({ length: 10 }, () => ({ query: '{__typename}' })));
    const aliasCount = ((aliasRes.text || '').match(/"a\d+"/g) || []).length;
    const batchOk = batchRes.status === 200 && /^\s*\[/.test(batchRes.text || '');
    deep('deep:graphql-alias-batch',
      aliasCount >= 20 || batchOk ? 'finding'
        : [400, 403, 429].includes(aliasRes.status) || [400, 403, 429].includes(batchRes.status)
          ? 'blocked' : 'inconclusive',
      `POST ${gqlUrl.pathname} 20 aliases -> ${aliasRes.status} (${aliasCount} alias results); batch of 10 -> ${batchRes.status}${batchOk ? ' (batch executed)' : ''}`);
    const suggestRes = await gql({ query: '{usr}' });
    deep('deep:graphql-field-suggestion',
      /did you mean/i.test(suggestRes.text || '') ? 'finding'
        : suggestRes.status ? 'blocked' : 'inconclusive',
      `POST ${gqlUrl.pathname} unknown-field query -> ${suggestRes.status || suggestRes.error}`
      + (/did you mean/i.test(suggestRes.text || '') ? '; "Did you mean" schema suggestion leaked' : '; no suggestion leaked'));
  }
  // JWT inspection from cookies/headers/bodies seen so far.
  const jwtRe = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b/;
  let jwt = null;
  let jwtSource = null;
  const scanForJwt = (text, source) => {
    if (jwt || !text) return;
    const m = String(text).match(jwtRe);
    if (m) { jwt = m[0]; jwtSource = source; }
  };
  scanForJwt(JSON.stringify(ctx.base.headers || {}), 'base response headers');
  for (const { url, res } of surface.pages.values()) {
    scanForJwt(JSON.stringify(res.headers || {}), `${url.pathname} headers`);
    scanForJwt(res.text, `${url.pathname} body`);
  }
  for (const s of surface.sessions) {
    scanForJwt(s.bearer, `${s.label} login token`);
    scanForJwt(jarHeader(s.jar), `${s.label} session cookie`);
  }
  let jwtInfo = null;
  if (jwt) {
    try {
      const [h, p] = jwt.split('.');
      const decode = (x) => JSON.parse(Buffer.from(x.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
      jwtInfo = { header: decode(h), payload: decode(p) };
    } catch { jwtInfo = null; }
  }
  if (!jwt || !jwtInfo) {
    deep('deep:jwt-inspection', 'inconclusive', 'no JWT seen in cookies/headers/bodies during the run');
    deep('deep:jwt-none-alg', 'inconclusive', 'no JWT seen; alg=none probe not applicable');
  } else {
    const { header: jh, payload: jp } = jwtInfo;
    const issues = [];
    if (!jh.alg || /^none$/i.test(jh.alg)) issues.push('alg none/missing');
    if (!jp.exp) issues.push('no exp claim');
    if (jh.kid) issues.push('kid header present (key-selection surface)');
    if (jh.jku || jh.x5u) issues.push('jku/x5u header present');
    deep('deep:jwt-inspection', issues.length ? 'finding' : 'blocked',
      `JWT seen in ${jwtSource} (token not stored): alg=${jh.alg || '?'}, exp ${jp.exp ? 'present' : 'absent'}, kid ${jh.kid ? 'present' : 'absent'}`
      + (issues.length ? `; issues: ${issues.join(', ')}` : ''));
    const apiTarget = surface.objectUrls[0]
      || ([...surface.apiEndpoints].find((p) => !/graphql/i.test(p))
        ? at([...surface.apiEndpoints].find((p) => !/graphql/i.test(p))) : null);
    if (!apiTarget) {
      deep('deep:jwt-none-alg', 'inconclusive', 'JWT seen but no API/object endpoint discovered to probe');
    } else {
      const b64 = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
      const noneToken = `${b64({ alg: 'none', typ: 'JWT' })}.${b64(jp)}.`;
      const res = await prober.probe(apiTarget, {
        headers: { authorization: `Bearer ${noneToken}`, cookie: `session=${noneToken}` },
      });
      deep('deep:jwt-none-alg',
        res.status === 200 && !isSoft404(res, ctx) ? 'finding'
          : [401, 403].includes(res.status) ? 'blocked' : 'inconclusive',
        `GET ${apiTarget.pathname} with alg=none token (same claims) -> ${res.status || res.error}`);
    }
  }
  // CORS deep.
  const nullRes = await prober.probe(finalUrl, { headers: { origin: 'null' } });
  const nullAcao = header(nullRes, 'access-control-allow-origin');
  const nullCred = /true/i.test(header(nullRes, 'access-control-allow-credentials'));
  deep('deep:cors-null-origin',
    nullRes.status === 0 ? 'inconclusive'
      : (nullAcao === 'null' || nullAcao === '*') ? 'finding' : 'blocked',
    `Origin: null -> ${nullRes.status || nullRes.error}; Access-Control-Allow-Origin: ${nullAcao || '(none)'}${nullCred ? ' with credentials' : ''}`);
  const subOrigin = `https://pgl-probe.${finalUrl.hostname}`;
  const subRes = await prober.probe(finalUrl, { headers: { origin: subOrigin } });
  const preRes = await prober.probe(finalUrl, {
    method: 'OPTIONS',
    headers: {
      origin: subOrigin,
      'access-control-request-method': 'PUT',
      'access-control-request-headers': 'x-pgl-custom, authorization',
    },
  });
  const subAcao = header(subRes, 'access-control-allow-origin');
  const preMethods = header(preRes, 'access-control-allow-methods');
  const preHeaders = header(preRes, 'access-control-allow-headers');
  const reflected = subAcao === subOrigin || subAcao === '*';
  deep('deep:cors-subdomain-preflight',
    subRes.status === 0 ? 'inconclusive' : reflected ? 'finding' : 'blocked',
    `Origin ${subOrigin} -> ${subRes.status}; ACAO ${subAcao ? (reflected ? 'reflected/wildcard' : 'other origin') : '(none)'}; preflight PUT -> ${preRes.status}, allow-methods: ${preMethods ? preMethods.slice(0, 60) : '(none)'}, allow-headers: ${preHeaders ? preHeaders.slice(0, 60) : '(none)'}`);
  // Cache: authenticated + Vary.
  const session = surface.sessions.find((s) => s.ok);
  const authTarget = surface.objectUrls[0] || finalUrl;
  if (!session) {
    deep('deep:cache-authenticated', 'inconclusive',
      'no logged-in test account; authenticated cache posture not exercised');
  } else {
    const res = await prober.probe(authTarget, { headers: sessionHeaders(session) });
    const cc = header(res, 'cache-control');
    deep('deep:cache-authenticated',
      res.status === 0 ? 'inconclusive'
        : /no-store|private/i.test(cc) ? 'blocked' : 'finding',
      `GET ${authTarget.pathname} as ${session.label} -> ${res.status}; cache-control: ${cc || '(absent)'}`);
  }
  const varyRes = await prober.probe(finalUrl, {
    headers: { origin: 'https://pangoline-cors-probe.example', 'accept-encoding': 'gzip' },
  });
  const vary = header(varyRes, 'vary');
  const varyAcao = header(varyRes, 'access-control-allow-origin');
  deep('deep:cache-vary',
    varyRes.status === 0 ? 'inconclusive'
      : varyAcao && !/origin/i.test(vary) ? 'finding'
        : /origin/i.test(vary) ? 'blocked' : 'inconclusive',
    `GET with Origin -> ${varyRes.status}; Vary: ${vary || '(absent)'}; ACAO ${varyAcao ? 'present' : 'absent'}`);
}

async function deepTransport(ctx) {
  const { deep, base, surface } = ctx;
  const hsts = header(base, 'strict-transport-security');
  const maxAge = Number((hsts.match(/max-age=(\d+)/) || [])[1] || 0);
  deep('deep:hsts-strength',
    hsts && maxAge >= 15552000 && /includeSubDomains/i.test(hsts) ? 'blocked' : 'finding',
    hsts ? `max-age=${maxAge || '?'}, includeSubDomains ${/includeSubDomains/i.test(hsts) ? 'present' : 'absent'}`
      : 'Strict-Transport-Security absent on base response');
  const csp = header(base, 'content-security-policy');
  const directives = ['object-src', 'base-uri', 'form-action', 'frame-ancestors'];
  const missingDirs = directives.filter((d) => !new RegExp(`(^|;)\\s*${d}\\b`).test(csp));
  deep('deep:csp-directives', !csp || missingDirs.length ? 'finding' : 'blocked',
    csp ? `missing directives: ${missingDirs.join(', ') || 'none'}`
      : 'no Content-Security-Policy on base response');
  const coop = header(base, 'cross-origin-opener-policy');
  const coep = header(base, 'cross-origin-embedder-policy');
  const corp = header(base, 'cross-origin-resource-policy');
  deep('deep:coop-coep-corp', coop && coep && corp ? 'blocked' : 'finding',
    `COOP ${coop || '(absent)'}, COEP ${coep || '(absent)'}, CORP ${corp || '(absent)'}`);
  const xp = header(base, 'x-permitted-cross-domain-policies');
  deep('deep:x-permitted-cross-domain', xp ? 'blocked' : 'finding',
    xp ? `X-Permitted-Cross-Domain-Policies: ${xp.slice(0, 40)}` : 'header absent');
  const cookies = [
    ...setCookiesOf(base),
    ...(surface.loginRes ? setCookiesOf(surface.loginRes) : []),
    ...surface.sessions.flatMap((s) => setCookiesOf(s.loginRes)),
  ];
  const prefixed = cookies.filter((c) => /^__(Host|Secure)-/.test(String(c)));
  if (!prefixed.length) {
    deep('deep:cookie-prefixes', cookies.length ? 'inconclusive' : 'inconclusive',
      cookies.length
        ? 'no __Host-/__Secure- prefixed cookies observed (prefix use is recommended, not required)'
        : 'no cookies observed');
  } else {
    const bad = prefixed.filter((c) => {
      const name = String(c).split('=')[0];
      if (!/;\s*secure\b/i.test(c)) return true;
      if (name.startsWith('__Host-')
        && (!/;\s*path=\/(\s*;|\s*$)/i.test(c) || /;\s*domain=/i.test(c))) return true;
      return false;
    });
    deep('deep:cookie-prefixes', bad.length ? 'finding' : 'blocked',
      `${prefixed.length} prefixed cookie(s), ${bad.length} violating prefix rules (names: ${prefixed.map((c) => String(c).split('=')[0]).join(', ')})`);
  }
}

// ---------- Advanced: federation, smuggling/cache, OSINT/cloud,
// stored/DOM XSS, GraphQL authorisation, business race ----------
// Deterministic probes only. Every check states its surface: when
// the surface (OAuth/SAML/2FA/GraphQL/cart/comment form/test
// account/DNS name) is absent the row is inconclusive with the
// reason, never a pass. Evidence is paths, statuses, counts and
// marker names only — e-mail addresses, tokens, codes and bodies
// are never stored. Smuggling/cache rows are indicators (a single
// authorised origin cannot prove front/back-end desync or a shared
// cache serving another user), and say so in their evidence.

/** DOM-XSS source->sink shapes in script text (pattern names only). */
function scanDomXss(text) {
  const src = String(text || '');
  const dom = [];
  const sink = /(innerHTML|outerHTML|document\.write|insertAdjacentHTML|eval\s*\(|setTimeout\s*\(\s*['"])/;
  const source = /(location\.(hash|search|href)|document\.(referrer|URL|documentURI)|window\.name|URLSearchParams)/;
  // Source and sink in the same statement/nearby window.
  for (const stmt of src.split(/[;\n]/)) {
    if (sink.test(stmt) && source.test(stmt)) { dom.push('URL/referrer source written to an HTML/eval sink'); break; }
  }
  if (!dom.length) {
    const sinkAt = src.search(sink);
    const sourceAt = src.search(source);
    if (sinkAt >= 0 && sourceAt >= 0 && Math.abs(sinkAt - sourceAt) < 300) {
      dom.push('URL/referrer source near an HTML/eval sink (same script block)');
    }
  }
  let postMessage = false;
  const listener = /addEventListener\s*\(\s*['"]message['"]|onmessage\s*=/g;
  let m;
  while ((m = listener.exec(src))) {
    const segment = src.slice(m.index, m.index + 500);
    const originChecked = /\.origin\s*(===|!==|==|!=)|\.origin\.endsWith|allowedOrigins|trustedOrigin/.test(segment);
    if (!originChecked && (sink.test(segment) || /\.data\b/.test(segment))) {
      postMessage = true;
      break;
    }
  }
  return { dom, postMessage };
}

/**
 * SPF/DMARC posture from TXT record sets (arrays of strings, as
 * dns.resolveTxt returns chunk arrays already joined by caller).
 * Returns {status, issues, evidence}.
 */
function assessEmailAuth(spfRecords, dmarcRecords) {
  const spf = (spfRecords || []).filter((r) => /^v=spf1\b/i.test(String(r).trim()));
  const dmarc = (dmarcRecords || []).filter((r) => /^v=DMARC1\b/i.test(String(r).trim()));
  const issues = [];
  if (!spf.length) issues.push('no SPF record');
  else if (/(^|\s)\+all\b/.test(spf[0])) issues.push('SPF +all (any sender authorised)');
  else if (/(^|\s)\?all\b/.test(spf[0])) issues.push('SPF ?all (neutral, no protection)');
  else if (!/(^|\s)[~-]all\b/.test(spf[0])) issues.push('SPF without -all/~all');
  if (!dmarc.length) issues.push('no DMARC record');
  else {
    const policy = (dmarc[0].match(/\bp\s*=\s*(none|quarantine|reject)\b/i) || [])[1];
    if (!policy || /^none$/i.test(policy)) issues.push('DMARC p=none (monitor only)');
  }
  return {
    status: issues.length ? 'finding' : 'blocked',
    issues,
    evidence: `SPF ${spf.length ? 'present' : 'absent'}, DMARC ${dmarc.length ? 'present' : 'absent'}`
      + (issues.length ? `; issues: ${issues.join(', ')}` : '; SPF ends -all/~all and DMARC enforces quarantine/reject'),
  };
}

async function deepAdvanced(ctx) {
  const { prober, deep, surface, at, finalUrl } = ctx;
  const pagesText = [...surface.pages.values()].map(({ res }) => res.text || '').join('\n');
  const scriptsText = surface.scripts.filter(({ res }) => res.status === 200)
    .map(({ res }) => res.text || '').join('\n');
  const allText = `${pagesText}\n${scriptsText}`;
  const session = surface.sessions.find((s) => s.ok);
  const rejectedStatus = (s) => [400, 401, 403, 404, 405, 422, 429].includes(s);

  // ---- 2FA surface (missing-2FA) ----
  {
    const marker = /(two[- ]factor|2fa|totp|authenticator app|one[- ]time (code|password)|otp|webauthn|passkey|security key)/i;
    const inCrawl = marker.test(allText)
      || surface.forms.some((f) => f.inputs.some((i) => /otp|totp|2fa|one[- ]?time/i.test(i.name)));
    const lines = [];
    let pageFound = null;
    for (const p of ['/2fa', '/mfa', '/otp', '/verify-otp', '/auth/2fa', '/account/security']) {
      const res = await prober.probe(at(p));
      lines.push(`GET ${p} -> ${res.status || res.error || 0}`);
      if (res.status === 200 && !isSoft404(res, ctx)
        && (marker.test(res.text || '') || /name=["'][^"']*(otp|code|totp)/i.test(res.text || ''))) {
        pageFound = p;
        break;
      }
    }
    const hasLogin = Boolean(surface.loginForm || surface.loginPage);
    deep('deep:auth-2fa-surface',
      inCrawl || pageFound ? 'blocked' : hasLogin ? 'finding' : 'inconclusive',
      inCrawl || pageFound
        ? `2FA surface present (${pageFound ? `page ${pageFound}` : 'marker in crawled pages/scripts/forms'}); ${lines.join('; ')}`
        : hasLogin
          ? `VULNERABILITY: login surface exists but no 2FA/TOTP/WebAuthn surface was discovered in crawl, forms or conventional paths; ${lines.join('; ')} (a post-password step not linked anywhere cannot be ruled out — verify manually)`
          : `no login surface discovered, so missing-2FA cannot be judged; ${lines.join('; ')}`);
  }

  // ---- 2FA verify bypass / throttling ----
  {
    const formAction = surface.forms
      .find((f) => /(2fa|otp|totp|mfa)/i.test(f.action.pathname));
    const candidates = [...new Set([
      ...(formAction ? [formAction.action.pathname] : []),
      '/api/2fa/verify', '/api/auth/2fa/verify', '/2fa/verify', '/auth/otp/verify', '/api/otp/verify',
    ])];
    const codes = ['000000', '123456', '', '000001', '111111', '999999', '123123', '654321'];
    let verdict = null;
    const lines = [];
    for (const path of candidates) {
      let answered = false;
      let throttled = false;
      let accepted = false;
      let sessionRequired = false;
      let attempts = 0;
      for (const code of codes) {
        const res = await prober.probe(at(path), {
          method: 'POST', headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            code, otp: code, token: code, username: 'pangoline-probe-nonexistent',
          }),
        });
        if (res.status === 404 || isSoft404(res, ctx)) break;
        answered = true;
        attempts += 1;
        if (res.status === 429
          || /(too many|rate limit|locked|try again later)/i.test(res.text || '')) {
          throttled = true;
          break;
        }
        if ([401, 403].includes(res.status)
          && /(login|session|unauthori[sz]ed|authentication required)/i.test(res.text || '')
          && !/(invalid|incorrect|wrong).*(code|otp|token)/i.test(res.text || '')) {
          sessionRequired = true;
          break;
        }
        const okMarker = /(verified|success|authenticated|"ok"\s*:\s*true)/i.test(res.text || '');
        const sessionCookie = setCookiesOf(res).some((c) => /(sess|auth|token)/i.test(String(c).split('=')[0]));
        if (res.status >= 200 && res.status < 300 && (okMarker || sessionCookie)) {
          accepted = true;
          break;
        }
      }
      lines.push(`POST ${path} x${attempts} invalid/empty/common codes`);
      if (!answered) continue;
      if (accepted) {
        verdict = ['finding',
          `VULNERABILITY: ${path} accepted an invalid/empty/common 2FA code (success marker or session cookie issued; code value not stored)`];
      } else if (sessionRequired) {
        verdict = ['inconclusive',
          `${path} requires an authenticated session before code verification, so bypass/throttling could not be exercised unauthenticated`];
      } else if (throttled) {
        verdict = ['blocked',
          `${path} rejected invalid codes and throttled/locked within ${attempts} attempt(s)`];
      } else {
        verdict = ['finding',
          `VULNERABILITY: ${path} rejected ${attempts} invalid/empty/common codes with no throttling/lockout observed (online guessing surface)`];
      }
      break;
    }
    deep('deep:auth-2fa-verify-bypass',
      verdict ? verdict[0] : 'inconclusive',
      verdict ? `${verdict[1]}; ${lines.join('; ')}`
        : `no 2FA verify endpoint answered (tried ${candidates.join(', ')})`);
  }

  // ---- OAuth / OIDC discovery + redirect + state/PKCE ----
  let oauthAuthorizePath = null;
  let oauthDiscovered = false;
  {
    const res = await prober.probe(at('/.well-known/openid-configuration'));
    let doc = null;
    if (res.status === 200 && !isSoft404(res, ctx)) {
      try { doc = JSON.parse(res.text || ''); } catch { doc = null; }
    }
    const linkAuthorize = [...surface.pages.keys()]
      .map((u) => new URL(u)).find((u) => /(oauth|authorize)/i.test(u.pathname));
    if (doc && (doc.issuer || doc.authorization_endpoint)) {
      oauthDiscovered = true;
      try {
        const ep = new URL(doc.authorization_endpoint, finalUrl);
        if (ep.origin === finalUrl.origin) oauthAuthorizePath = ep.pathname;
      } catch { /* keep null */ }
      const grants = Array.isArray(doc.grant_types_supported) ? doc.grant_types_supported : [];
      const responses = Array.isArray(doc.response_types_supported) ? doc.response_types_supported : [];
      const pkce = Array.isArray(doc.code_challenge_methods_supported)
        ? doc.code_challenge_methods_supported : [];
      const issues = [];
      if (grants.includes('implicit') || responses.some((r) => /\btoken\b/.test(r))) {
        issues.push('implicit/token response type advertised');
      }
      if (grants.includes('password')) issues.push('resource-owner password grant advertised');
      if (!pkce.includes('S256')) issues.push('PKCE S256 not advertised');
      const endpointFields = ['authorization_endpoint', 'token_endpoint', 'userinfo_endpoint', 'jwks_uri'];
      if (finalUrl.protocol === 'https:'
        && endpointFields.some((f) => typeof doc[f] === 'string' && doc[f].startsWith('http://'))) {
        issues.push('http:// endpoint advertised from an https issuer');
      }
      deep('deep:oauth-discovery', issues.length ? 'finding' : 'blocked',
        `GET /.well-known/openid-configuration -> ${res.status}; grants [${grants.join(',') || 'unlisted'}], `
        + `response types [${responses.join(',') || 'unlisted'}], PKCE [${pkce.join(',') || 'none'}]`
        + (issues.length ? `; VULNERABILITY: ${issues.join('; ')}` : '; no weak grant/PKCE issue advertised'));
    } else if (linkAuthorize) {
      oauthDiscovered = true;
      oauthAuthorizePath = linkAuthorize.pathname;
      deep('deep:oauth-discovery', 'inconclusive',
        `no OIDC discovery document (GET /.well-known/openid-configuration -> ${res.status || res.error || 0}) `
        + `but an authorize-shaped link ${linkAuthorize.pathname} was crawled; grant/PKCE posture judged by the authorize probes`);
    } else {
      deep('deep:oauth-discovery', 'inconclusive',
        `no OIDC discovery document or authorize link discovered (GET /.well-known/openid-configuration -> ${res.status || res.error || 0}); OAuth posture not applicable`);
    }
  }
  {
    if (!oauthDiscovered) {
      deep('deep:oauth-redirect-uri', 'inconclusive', 'no OAuth surface discovered');
      deep('deep:oauth-state-pkce', 'inconclusive', 'no OAuth surface discovered');
    } else {
      const authorizePath = oauthAuthorizePath || '/oauth/authorize';
      const evil = 'https://pgl-evil.example/callback';
      const redirectProbe = new URL(at(authorizePath).toString());
      redirectProbe.searchParams.set('client_id', 'pangoline-probe-client');
      redirectProbe.searchParams.set('redirect_uri', evil);
      redirectProbe.searchParams.set('response_type', 'code');
      redirectProbe.searchParams.set('state', 'pangoline-probe-state');
      const rRes = await prober.probe(redirectProbe);
      const rLoc = header(rRes, 'location');
      const unknownClient = /(unknown|invalid|unrecognised|unrecognized).*(client|application)/i
        .test(rRes.text || '');
      deep('deep:oauth-redirect-uri',
        rLoc.startsWith(evil) ? 'finding'
          : unknownClient ? 'inconclusive'
            : rejectedStatus(rRes.status) || rRes.status === 200 ? 'blocked' : 'inconclusive',
        `GET ${authorizePath} with redirect_uri to an attacker host -> ${rRes.status || rRes.error || 0}; `
        + (rLoc.startsWith(evil)
          ? 'VULNERABILITY: Location redirects to the attacker-supplied redirect_uri (authorization code/token leak shape)'
          : unknownClient
            ? 'probe client_id was rejected as unknown, so redirect_uri validation could not be isolated — retest with a registered client'
            : 'no redirect to the attacker-supplied redirect_uri'));
      // State/PKCE: registered-shape (same-origin) callback, no
      // state and no code_challenge.
      const stateProbe = new URL(at(authorizePath).toString());
      stateProbe.searchParams.set('client_id', 'pangoline-probe-client');
      stateProbe.searchParams.set('redirect_uri', `${finalUrl.origin}/oauth/callback`);
      stateProbe.searchParams.set('response_type', 'code');
      const sRes = await prober.probe(stateProbe);
      const sLoc = header(sRes, 'location');
      const stateRejected = /(state|code_challenge|pkce)/i.test(sRes.text || '')
        && rejectedStatus(sRes.status);
      const accepted = ([301, 302, 303, 307, 308].includes(sRes.status) && /code=/.test(sLoc))
        || (sRes.status === 200 && /(consent|authori[sz]e|allow access)/i.test(sRes.text || ''));
      const linkMissing = [...surface.pages.keys()].map((u) => new URL(u))
        .filter((u) => /(oauth|authorize)/i.test(u.pathname)
          && u.searchParams.has('client_id')
          && (!u.searchParams.has('state') || !u.searchParams.has('code_challenge')));
      deep('deep:oauth-state-pkce',
        accepted || linkMissing.length ? 'finding'
          : stateRejected ? 'blocked'
            : unknownClient ? 'inconclusive' : 'inconclusive',
        `GET ${authorizePath} without state/code_challenge -> ${sRes.status || sRes.error || 0}; `
        + (accepted
          ? 'VULNERABILITY: authorize flow proceeded without state and PKCE (login CSRF / code interception shape)'
          : linkMissing.length
            ? `VULNERABILITY: crawled authorize link(s) ${linkMissing.map((u) => u.pathname).join(', ')} omit state and/or code_challenge`
            : stateRejected
              ? 'authorize request without state/PKCE was rejected naming state/code_challenge'
              : 'authorize response did not isolate state/PKCE enforcement (unknown probe client or login wall)'));
    }
  }

  // ---- SAML metadata + unsigned assertion to ACS ----
  let samlAcsPath = null;
  {
    let metadata = null;
    let metadataPath = null;
    const lines = [];
    for (const p of ['/saml/metadata', '/saml2/metadata', '/auth/saml/metadata', '/.well-known/saml/metadata']) {
      const res = await prober.probe(at(p));
      lines.push(`GET ${p} -> ${res.status || res.error || 0}`);
      if (res.status === 200 && !isSoft404(res, ctx)
        && /(EntityDescriptor|IDPSSODescriptor|SPSSODescriptor)/i.test(res.text || '')) {
        metadata = res.text || '';
        metadataPath = p;
        break;
      }
    }
    const samlLink = /(saml|sso)/i.test(allText)
      || [...surface.pages.keys()].some((u) => /saml/i.test(pathOf(u)));
    if (!metadata) {
      deep('deep:saml-metadata', 'inconclusive',
        `no SAML metadata document discovered; ${lines.join('; ')}${samlLink ? '; SAML/SSO marker in crawl, verify manually' : ''}`);
    } else {
      const issues = [];
      if (/WantAssertionsSigned\s*=\s*["']false["']/i.test(metadata)) {
        issues.push('WantAssertionsSigned=false');
      }
      if (/AuthnRequestsSigned\s*=\s*["']false["']/i.test(metadata)) {
        issues.push('AuthnRequestsSigned=false');
      }
      const acs = metadata.match(/AssertionConsumerService[^>]*Location\s*=\s*["']([^"']+)["']/i);
      if (acs) {
        try {
          const acsUrl = new URL(acs[1], finalUrl);
          if (acsUrl.origin === finalUrl.origin) samlAcsPath = acsUrl.pathname;
          if (acsUrl.protocol === 'http:' && finalUrl.protocol === 'https:') {
            issues.push('ACS Location is http:// from an https service');
          }
        } catch { /* unparseable ACS location */ }
      }
      if (!/X509Certificate/i.test(metadata)) issues.push('no signing X509Certificate in metadata');
      deep('deep:saml-metadata', issues.length ? 'finding' : 'blocked',
        `GET ${metadataPath} -> 200 SAML metadata; `
        + (issues.length ? `VULNERABILITY: ${issues.join('; ')}` : 'signed assertions required and signing certificate present'));
    }
    const acsCandidates = [...new Set([
      ...(samlAcsPath ? [samlAcsPath] : []),
      '/saml/acs', '/saml2/acs', '/auth/saml/callback', '/sso/saml/acs',
    ])];
    // Unsigned, clearly-fake assertion: no signature element at all.
    const fakeAssertion = Buffer.from(
      '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">'
      + '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">'
      + '<saml:Subject><saml:NameID>pangoline-probe-nonexistent@example.invalid</saml:NameID>'
      + '</saml:Subject></saml:Assertion></samlp:Response>').toString('base64');
    let acsVerdict = null;
    const acsLines = [];
    for (const p of acsCandidates) {
      const res = await prober.probe(at(p), {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ SAMLResponse: fakeAssertion, RelayState: '/' }).toString(),
      });
      acsLines.push(`POST ${p} unsigned assertion -> ${res.status || res.error || 0}`);
      if (res.status === 404 || isSoft404(res, ctx)) continue;
      const sessionCookie = setCookiesOf(res).some((c) => /(sess|auth|token)/i.test(String(c).split('=')[0]));
      const success = /(welcome|logged in|authenticated|dashboard)/i.test(res.text || '');
      if ((res.status >= 200 && res.status < 300 && (sessionCookie || success))
        || ([301, 302, 303].includes(res.status) && sessionCookie)) {
        acsVerdict = ['finding',
          `VULNERABILITY: ACS ${p} accepted an unsigned fake SAML assertion (session cookie/success marker issued)`];
      } else if (rejectedStatus(res.status)
        || /(signature|invalid|rejected|failed)/i.test(res.text || '')) {
        acsVerdict = ['blocked', `ACS ${p} rejected the unsigned fake SAML assertion`];
      } else {
        acsVerdict = ['inconclusive',
          `ACS ${p} answered ${res.status} without a clear accept/reject marker for the unsigned assertion`];
      }
      break;
    }
    deep('deep:saml-acs-unsigned',
      acsVerdict ? acsVerdict[0] : 'inconclusive',
      acsVerdict ? `${acsVerdict[1]}; ${acsLines.join('; ')}`
        : `no SAML ACS endpoint answered; ${acsLines.join('; ')}`);
  }

  // ---- Login account enumeration (known test user vs fake user) ----
  {
    const form = surface.loginForm;
    const account = (Array.isArray(ctx.testAccounts) ? ctx.testAccounts : [])[0];
    if (!form || !account || !account.username) {
      deep('deep:login-enumeration', 'inconclusive',
        !form ? 'no login form discovered'
          : 'no test account supplied, so a known-username response cannot be compared with a fake-username response');
    } else {
      const userField = form.inputs.find((i) => /user|email|login|name/i.test(i.name)
        && i.type !== 'password');
      const passField = form.inputs.find((i) => i.type === 'password');
      const attempt = (username) => submitForm(ctx, form, {
        [userField ? userField.name : 'username']: username,
        [passField ? passField.name : 'password']: 'pangoline-probe-wrong-password',
      });
      const known = await attempt(account.username);
      const fake = await attempt('pangoline-enum-nonexistent-2');
      const classify = (res) => {
        const text = res.text || '';
        if (/(no such user|user not found|account does not exist|unknown (user|email)|not registered)/i.test(text)) return 'unknown-account message';
        if (/(incorrect password|wrong password|password.*(incorrect|wrong|invalid))/i.test(text)) return 'wrong-password message';
        if (/(invalid|incorrect|failed)/i.test(text)) return 'generic failure message';
        return 'no failure marker';
      };
      const knownClass = classify(known);
      const fakeClass = classify(fake);
      const differ = known.status !== fake.status || knownClass !== fakeClass
        || bodyHash(known) !== bodyHash(fake);
      const explicitDiffer = knownClass !== fakeClass
        && [knownClass, fakeClass].some((c) => c !== 'generic failure message' && c !== 'no failure marker');
      deep('deep:login-enumeration',
        explicitDiffer || known.status !== fake.status ? 'finding'
          : !differ ? 'blocked' : 'inconclusive',
        `one wrong-password attempt each (known test username vs clearly fake username, usernames not stored): `
        + `known -> ${known.status} (${knownClass}), fake -> ${fake.status} (${fakeClass}); `
        + (explicitDiffer || known.status !== fake.status
          ? 'VULNERABILITY: responses distinguish existing from non-existing accounts'
          : !differ ? 'identical generic failure response'
            : 'responses differ in body without an explicit enumeration marker (may be CSRF/token rotation)'));
    }
  }

  // ---- HTTP request smuggling indicators (raw, single connection) ----
  {
    const path = `${finalUrl.pathname || '/'}${finalUrl.search || ''}`;
    const variants = [
      ['CL+TE both present', ['Content-Length: 5', 'Transfer-Encoding: chunked'], '0\r\n\r\n'],
      ['duplicate differing Content-Length', ['Content-Length: 4', 'Content-Length: 5'], '12345'],
      ['obfuscated Transfer-Encoding', ['Transfer-Encoding:\x0bchunked', 'Content-Length: 5'], '0\r\n\r\n'],
    ];
    const lines = [];
    let accepted = [];
    let rejected = 0;
    let answered = 0;
    for (const [label, headerLines, body] of variants) {
      const res = await prober.rawProbe(finalUrl, {
        method: 'POST', path, headerLines, body,
      });
      lines.push(`${label} -> ${res.status || res.error || 0}`);
      if (!res.status) continue;
      answered += 1;
      if ([400, 403, 426, 431, 501, 505].includes(res.status)) rejected += 1;
      else accepted.push(label);
    }
    deep('deep:http-smuggling-indicators',
      accepted.length ? 'finding' : answered && rejected === answered ? 'blocked' : 'inconclusive',
      `raw single-connection ambiguous-framing probes (indicator only: front/back-end desync cannot be proved from one origin, verify the proxy chain): ${lines.join('; ')}; `
      + (accepted.length
        ? `VULNERABILITY INDICATOR: ambiguous framing was not rejected for ${accepted.join(', ')}`
        : answered ? 'every ambiguous-framing request was rejected (400/403/426/431/501/505)'
          : 'no raw probe answered'));
  }

  // ---- Cache deception (static-extension suffix on private pages) ----
  {
    const candidates = [...new Set([
      ...(surface.objectUrls[0] ? [surface.objectUrls[0].pathname] : []),
      '/account', '/profile',
    ])].filter((p) => !/\.(css|js|png|jpe?g|svg|ico)$/i.test(p)).slice(0, 3);
    const privateMarker = /(owner|balance|private account|account holder|\"email\"\s*:|\"total\"\s*:)/i;
    const lines = [];
    let finding = null;
    let exercised = 0;
    for (const p of candidates) {
      const original = session
        ? await prober.probe(at(p), { headers: sessionHeaders(session) })
        : null;
      for (const suffix of ['.css', ';.css']) {
        const variantPath = `${p}${suffix}`;
        const authRes = await prober.probe(at(variantPath),
          session ? { headers: sessionHeaders(session) } : {});
        if (!authRes.status) continue;
        exercised += 1;
        const cc = header(authRes, 'cache-control');
        const cacheable = /(public|s-maxage|max-age=[1-9])/i.test(cc)
          || Boolean(header(authRes, 'x-cache') || header(authRes, 'age')
            || header(authRes, 'cf-cache-status'));
        const sameAsOriginal = original && original.status === 200
          && authRes.status === 200 && bodyHash(authRes) === bodyHash(original);
        const isPrivate = authRes.status === 200 && !isSoft404(authRes, ctx)
          && (privateMarker.test(authRes.text || '') || sameAsOriginal);
        let unauthSame = false;
        if (isPrivate && session) {
          const unauthRes = await prober.probe(at(variantPath));
          unauthSame = unauthRes.status === 200
            && bodyHash(unauthRes) === bodyHash(authRes);
        }
        lines.push(`GET ${variantPath}${session ? ' as test account' : ''} -> ${authRes.status}`
          + `${cacheable ? ' cacheable' : ''}${isPrivate ? ' private-content' : ''}`
          + `${unauthSame ? ' unauthenticated-repeat-identical' : ''}`);
        if (isPrivate && (cacheable || unauthSame)) {
          finding = variantPath;
        }
      }
    }
    deep('deep:cache-deception',
      finding ? 'finding' : exercised ? 'blocked' : 'inconclusive',
      exercised
        ? `static-extension suffix probes on private-shaped paths (indicator: shared-cache serving cannot be proved from one client): ${lines.join('; ')}; `
          + (finding
            ? `VULNERABILITY INDICATOR: ${finding} served private content with cacheable headers and/or to an unauthenticated repeat`
            : 'no suffixed private path served cacheable private content')
        : 'no private-shaped path candidate answered');
  }

  // ---- Cache poisoning: unkeyed header reflection + cacheability ----
  {
    const lines = [];
    let finding = null;
    let reflectedUncacheable = null;
    let exercised = 0;
    for (const name of ['x-forwarded-host', 'x-host', 'x-forwarded-server']) {
      const res = await prober.probe(finalUrl, { headers: { [name]: 'pgl-evil.example' } });
      if (!res.status) continue;
      exercised += 1;
      const reflected = (res.text || '').includes('pgl-evil.example')
        || header(res, 'location').includes('pgl-evil.example');
      const cc = header(res, 'cache-control');
      const cacheable = /(public|s-maxage|max-age=[1-9])/i.test(cc)
        || Boolean(header(res, 'x-cache') || header(res, 'age')
          || header(res, 'cf-cache-status'));
      lines.push(`${name} -> ${res.status}${reflected ? ' reflected' : ''}${cacheable ? ' cacheable' : ''}`);
      if (reflected && cacheable) finding = name;
      else if (reflected) reflectedUncacheable = name;
    }
    deep('deep:cache-poisoning-unkeyed',
      finding ? 'finding' : exercised && !reflectedUncacheable ? 'blocked' : 'inconclusive',
      exercised
        ? `unkeyed-header probes on the base page: ${lines.join('; ')}; `
          + (finding
            ? `VULNERABILITY INDICATOR: ${finding} is reflected into a cacheable response (shared cache may serve the poisoned copy)`
            : reflectedUncacheable
              ? `${reflectedUncacheable} reflected but response is not marked cacheable; shared-cache poisoning cannot be confirmed`
              : 'no unkeyed header reflected')
        : 'base page did not answer unkeyed-header probes');
  }

  // ---- Header-override access (X-Original-URL / XFF trust) ----
  {
    const adminMarker = /(admin dashboard|admin panel|administrator|manage users)/i;
    const baselineSearch = await prober.probe(at('/search?q=pangoline'));
    const baselineAdmin = await prober.probe(at('/admin'));
    const lines = [`GET /admin unauthenticated -> ${baselineAdmin.status || 0}`];
    let finding = null;
    for (const [label, url, headers] of [
      ['X-Original-URL: /admin', at('/search?q=pangoline'), { 'x-original-url': '/admin' }],
      ['X-Rewrite-URL: /admin', at('/search?q=pangoline'), { 'x-rewrite-url': '/admin' }],
      ['X-Forwarded-For: 127.0.0.1 on /admin', at('/admin'),
        { 'x-forwarded-for': '127.0.0.1', 'x-real-ip': '127.0.0.1' }],
    ]) {
      const res = await prober.probe(url, { headers });
      const hit = res.status === 200 && adminMarker.test(res.text || '')
        && !(label.startsWith('X-Forwarded') && adminMarker.test(baselineAdmin.text || ''))
        && !(label.startsWith('X-') && !label.startsWith('X-Forwarded')
          && adminMarker.test(baselineSearch.text || ''));
      lines.push(`${label} -> ${res.status || res.error || 0}${hit ? ' admin-content' : ''}`);
      if (hit) finding = label;
    }
    deep('deep:header-override-access',
      finding ? 'finding' : baselineAdmin.status ? 'blocked' : 'inconclusive',
      `header-override probes: ${lines.join('; ')}; `
      + (finding
        ? `VULNERABILITY: ${finding} returned admin content without authentication (proxy/header trust)`
        : 'no override header returned admin content'));
  }

  // ---- HTTP parameter pollution on the cart form ----
  {
    const cartForm = surface.forms.find((f) => f.method === 'post'
      && f.inputs.some((i) => /^(quantity|qty)$/i.test(i.name))
      && !/(pay|confirm|place)/i.test(f.action.pathname));
    if (!cartForm) {
      deep('deep:http-parameter-pollution', 'inconclusive',
        'no cart/quantity POST form discovered for duplicate-parameter probes');
    } else {
      const baseFields = new URLSearchParams(formFields(cartForm)).toString();
      const qtyName = cartForm.inputs.find((i) => /^(quantity|qty)$/i.test(i.name)).name;
      const priceInput = cartForm.inputs.find((i) => /^(price|amount|total)$/i.test(i.name));
      const lines = [];
      let finding = null;
      const probes = [[qtyName, '-5', /(total[^0-9-]*-\d|quantity[^0-9-]*-5)/i]];
      if (priceInput) probes.push([priceInput.name, '0', /(total[^0-9]*0(\.0+)?\b)/i]);
      for (const [name, value, acceptRe] of probes) {
        const res = await prober.probe(cartForm.action, {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: `${baseFields}&${encodeURIComponent(name)}=${encodeURIComponent(value)}`,
        });
        const accepted = res.status >= 200 && res.status < 300
          && acceptRe.test(res.text || '');
        lines.push(`POST ${cartForm.action.pathname} duplicate ${name} (valid first, tampered second) -> ${res.status || res.error || 0}${accepted ? ' tampered-value-accepted' : ''}`);
        if (accepted) finding = name;
      }
      deep('deep:http-parameter-pollution',
        finding ? 'finding' : 'blocked',
        `${lines.join('; ')}; `
        + (finding
          ? `VULNERABILITY: duplicate ${finding} parameter — the tampered second value won over the validated first value`
          : 'duplicate tampered parameter values were not accepted'));
    }
  }

  // ---- OSINT / cloud exposure ----
  {
    const providers = [
      ['AWS S3', /s3[.-][a-z0-9-]*\.amazonaws\.com|s3\.amazonaws\.com/i],
      ['Google Cloud Storage', /storage\.googleapis\.com/i],
      ['Azure Blob', /blob\.core\.windows\.net/i],
      ['Firebase', /firebaseio\.com|firebasestorage\.googleapis\.com/i],
      ['DigitalOcean Spaces', /digitaloceanspaces\.com/i],
      ['Cloudflare R2', /r2\.cloudflarestorage\.com/i],
    ];
    const hits = providers.filter(([, re]) => re.test(allText)).map(([name]) => name);
    deep('deep:cloud-storage-exposure',
      hits.length ? 'finding' : 'blocked',
      hits.length
        ? `VULNERABILITY SURFACE: cloud-storage reference(s) in crawled pages/scripts: ${hits.join(', ')} `
          + '(bucket/container names not stored; the bucket itself was not fetched — it is outside the authorised origin — verify listing/ACL manually)'
        : 'no cloud-storage reference in crawled pages/scripts');
  }
  {
    const lines = [];
    let finding = null;
    for (const p of ['/latest/meta-data/', '/latest/meta-data/iam/security-credentials/',
      '/metadata/v1/', '/computeMetadata/v1/']) {
      const res = await prober.probe(at(p));
      lines.push(`GET ${p} -> ${res.status || res.error || 0}`);
      if (res.status === 200 && !isSoft404(res, ctx)
        && /(ami-id|instance-id|iam\/|security-credentials|accesskey|computeMetadata)/i.test(res.text || '')) {
        finding = p;
      }
    }
    deep('deep:cloud-metadata-exposure',
      finding ? 'finding' : 'blocked',
      `cloud metadata paths on the authorised origin: ${lines.join('; ')}; `
      + (finding
        ? `VULNERABILITY: ${finding} served instance-metadata content through the web origin`
        : 'no metadata content served through the web origin'));
  }
  {
    // Per-page scan so the evidence can name the page path and a
    // redacted shape/domain for each distinct address (full values
    // are never stored). Same regex, filter and threshold as before;
    // see scanOsintPeople for the explicit example.com/pangoline
    // filtering (alice/bob @example.com test accounts included).
    const osint = scanOsintPeople([...surface.pages.values()]
      .map(({ url, res }) => ({ path: url.pathname, text: res.text || '' })));
    deep('deep:osint-people-exposure',
      osint.finding ? 'finding' : 'blocked', osint.evidence);
  }
  {
    const hostname = finalUrl.hostname.replace(/^\[|\]$/g, '');
    if (net.isIP(hostname) || isLocalHostname(hostname) || !hostname.includes('.')) {
      deep('deep:dns-email-auth', 'inconclusive',
        'target host is an IP/local name; SPF/DMARC DNS posture not applicable');
    } else {
      const domain = takeoverBaseDomain(hostname);
      const resolveTxt = (ctx.dnsResolvers && ctx.dnsResolvers.resolveTxt)
        || ((host) => dns.promises.resolveTxt(host));
      const txtOf = async (host) => {
        try {
          const records = await withDnsTimeout(
            Promise.resolve(resolveTxt(host)), DNS_LOOKUP_TIMEOUT_MS);
          return (records || []).map((r) => (Array.isArray(r) ? r.join('') : String(r)));
        } catch { return null; }
      };
      const [spf, dmarc] = [await txtOf(domain), await txtOf(`_dmarc.${domain}`)];
      if (spf === null && dmarc === null) {
        deep('deep:dns-email-auth', 'inconclusive',
          `TXT lookups for ${domain} and _dmarc.${domain} failed/timed out; SPF/DMARC posture undecidable`);
      } else {
        const assessed = assessEmailAuth(spf || [], dmarc || []);
        deep('deep:dns-email-auth', assessed.status,
          `${domain}: ${assessed.evidence}`
          + (assessed.status === 'finding'
            ? ' — VULNERABILITY SURFACE: domain spoofing/phishing from this domain is not prevented'
            : ''));
      }
    }
  }

  // ---- Stored XSS via comment-shaped forms ----
  {
    const form = surface.forms.find((f) => f.method === 'post'
      && f.inputs.some((i) => /^(comment|message|review|feedback|body|content|text)$/i.test(i.name))
      && !/(pay|payment|order|delete|remove|login|logout)/i.test(f.action.pathname));
    if (!form) {
      deep('deep:xss-stored', 'inconclusive',
        'no comment/message POST form discovered for a stored-XSS marker');
    } else {
      const field = form.inputs.find((i) => /^(comment|message|review|feedback|body|content|text)$/i.test(i.name));
      const marker = `pglstored${crypto.randomBytes(4).toString('hex')}`;
      const payload = `<svg onload=${marker}>`;
      const overrides = { [field.name]: payload };
      for (const input of form.inputs) {
        if (/email/i.test(input.name)) overrides[input.name] = 'pangoline-probe@example.invalid';
        else if (/name|title/i.test(input.name)) overrides[input.name] = 'pangoline-probe';
      }
      const post = await submitForm(ctx, form, overrides,
        session ? sessionHeaders(session) : {});
      const lines = [`POST ${form.action.pathname} harmless stored marker -> ${post.status || post.error || 0}`];
      let persisted = null;
      let escapedOnly = false;
      const readPaths = [...new Set([form.page.pathname, form.action.pathname])];
      for (const p of readPaths) {
        const res = await prober.probe(at(p),
          session ? { headers: sessionHeaders(session) } : {});
        lines.push(`GET ${p} -> ${res.status || res.error || 0}`);
        if ((res.text || '').includes(payload)) persisted = p;
        else if ((res.text || '').includes(marker)) escapedOnly = true;
      }
      deep('deep:xss-stored',
        persisted ? 'finding' : post.status ? 'blocked' : 'inconclusive',
        `${lines.join('; ')}; `
        + (persisted
          ? `VULNERABILITY: stored marker payload served unescaped on ${persisted} (stored XSS; marker only, no script executed by this runner)`
          : escapedOnly
            ? 'stored marker served only in escaped form'
            : 'stored marker not served back unescaped on the form/action page'));
    }
  }

  // ---- DOM XSS + postMessage (script analysis) ----
  {
    const scriptUnits = [
      ...surface.scripts.filter(({ res }) => res.status === 200)
        .map(({ url, res }) => ({ label: url.pathname, text: res.text || '' })),
      ...[...surface.pages.values()]
        .filter(({ res }) => /<script/i.test(res.text || ''))
        .map(({ url, res }) => ({ label: `${url.pathname} (inline)`, text: res.text || '' })),
    ];
    const domHits = [];
    const pmHits = [];
    for (const unit of scriptUnits) {
      const scanned = scanDomXss(unit.text);
      if (scanned.dom.length) domHits.push(`${unit.label}: ${scanned.dom[0]}`);
      if (scanned.postMessage) pmHits.push(unit.label);
    }
    deep('deep:xss-dom-sink',
      domHits.length ? 'finding' : scriptUnits.length ? 'blocked' : 'inconclusive',
      scriptUnits.length
        ? `${scriptUnits.length} script unit(s) analysed for source->sink shapes; `
          + (domHits.length
            ? `VULNERABILITY: ${domHits.join('; ')} (static shape; confirm in a browser)`
            : 'no URL/referrer source reaches an HTML/eval sink')
        : 'no same-origin or inline script was fetched to analyse');
    deep('deep:xss-postmessage',
      pmHits.length ? 'finding' : scriptUnits.length ? 'blocked' : 'inconclusive',
      scriptUnits.length
        ? `${scriptUnits.length} script unit(s) analysed for message listeners; `
          + (pmHits.length
            ? `VULNERABILITY: message listener without an origin check handling message data in ${pmHits.join(', ')} (cross-origin DOM XSS shape)`
            : 'no unchecked-origin message listener found')
        : 'no same-origin or inline script was fetched to analyse');
  }

  // ---- GraphQL field authorisation / GET mutation / errors ----
  {
    let gqlUrl = surface.graphqlUrl || null;
    if (!gqlUrl) {
      for (const p of ['/graphql', '/api/graphql']) {
        const res = await prober.probe(at(p), {
          method: 'POST', headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ query: '{__typename}' }),
        });
        if (res.status && res.status !== 404 && !isSoft404(res, ctx)) { gqlUrl = at(p); break; }
      }
    }
    if (!gqlUrl) {
      for (const id of ['deep:graphql-field-authz', 'deep:graphql-get-mutation',
        'deep:graphql-error-disclosure']) {
        deep(id, 'inconclusive', 'no GraphQL endpoint answered (discovered or /graphql, /api/graphql)');
      }
    } else {
      const gqlPost = (query) => prober.probe(gqlUrl, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ query }),
      });
      const lines = [];
      let fieldFinding = null;
      let fieldAnswered = 0;
      for (const fieldName of ['users', 'me', 'admin']) {
        const res = await gqlPost(`{${fieldName}{id email}}`);
        lines.push(`{${fieldName}} unauthenticated -> ${res.status || res.error || 0}`);
        if (!res.status) continue;
        fieldAnswered += 1;
        let parsed = null;
        try { parsed = JSON.parse(res.text || ''); } catch { parsed = null; }
        const data = parsed && parsed.data && parsed.data[fieldName];
        const hasRecords = Array.isArray(data) ? data.length > 0
          : Boolean(data && (data.email || data.id));
        if (res.status === 200 && hasRecords && !(parsed.errors && parsed.errors.length)) {
          fieldFinding = fieldName;
        }
      }
      deep('deep:graphql-field-authz',
        fieldFinding ? 'finding' : fieldAnswered ? 'blocked' : 'inconclusive',
        `POST ${gqlUrl.pathname} sensitive-field queries without authentication: ${lines.join('; ')}; `
        + (fieldFinding
          ? `VULNERABILITY: {${fieldFinding}} returned records unauthenticated (resolver authorisation missing; record contents not stored)`
          : 'no sensitive field returned records unauthenticated'));
      const getUrl = new URL(gqlUrl.toString());
      getUrl.searchParams.set('query', 'mutation{__typename}');
      const getRes = await prober.probe(getUrl);
      const getExecuted = getRes.status === 200
        && /"__typename"\s*:/.test(getRes.text || '')
        && !/"errors"/.test(getRes.text || '');
      deep('deep:graphql-get-mutation',
        getExecuted ? 'finding' : getRes.status ? 'blocked' : 'inconclusive',
        `GET ${gqlUrl.pathname}?query=mutation{__typename} -> ${getRes.status || getRes.error || 0}; `
        + (getExecuted
          ? 'VULNERABILITY: GraphQL mutation executed over GET (CSRF-able state change shape; __typename only, nothing mutated)'
          : 'mutation over GET was not executed'));
      const errRes = await gqlPost('{__typename');
      const errMarkers = [
        [/stack trace|Traceback/i, 'stack trace'],
        [/\bat [\w.$]+\([\w./]+:\d+:\d+\)/, 'JS stack frame with path'],
        [/SQLSTATE|ORA-\d{5}|PG::|sqlite3\./i, 'database error'],
        [/\/var\/www\/|\/home\/[\w-]+\/|[A-Z]:\\inetpub\\/i, 'filesystem path'],
      ].filter(([re]) => re.test(errRes.text || '')).map(([, label]) => label);
      deep('deep:graphql-error-disclosure',
        errMarkers.length ? 'finding' : errRes.status ? 'blocked' : 'inconclusive',
        `POST ${gqlUrl.pathname} malformed query -> ${errRes.status || errRes.error || 0}; `
        + (errMarkers.length
          ? `VULNERABILITY: error response discloses ${errMarkers.join(', ')} (body not stored)`
          : 'error response discloses no internals'));
    }
  }

  // ---- Business race / idempotency / step-skip / amount bounds ----
  const cartForm = surface.forms.find((f) => f.method === 'post'
    && f.inputs.some((i) => /^(quantity|qty|coupon|discount|promo)$/i.test(i.name))
    && !/(pay|payment|confirm|place)/i.test(f.action.pathname));
  {
    const couponInput = cartForm
      && cartForm.inputs.find((i) => /^(coupon|discount|promo|voucher)/i.test(i.name));
    if (!cartForm || !couponInput) {
      deep('deep:race-coupon-double-apply', 'inconclusive',
        'no coupon field on a discovered cart form for parallel double-apply probes');
    } else {
      const results = await Promise.all(Array.from({ length: 10 }, () => submitForm(
        ctx, cartForm, { [couponInput.name]: 'PANGOLINE-PROBE-100' },
        session ? sessionHeaders(session) : {})));
      const applied = results.filter((r) => /(discount applied|coupon applied)/i.test(r.text || '')).length;
      const statuses = results.map((r) => r.status || 0);
      deep('deep:race-coupon-double-apply',
        applied > 1 ? 'finding' : statuses.some(Boolean) ? 'blocked' : 'inconclusive',
        `10 parallel identical coupon submissions to ${cartForm.action.pathname} (cart-level only, no order placed) -> statuses ${statuses.join(',')}; discount-applied marker x${applied}; `
        + (applied > 1
          ? 'VULNERABILITY: the same coupon applied more than once under parallelism (non-atomic redemption)'
          : 'coupon did not double-apply under parallelism'));
    }
  }
  {
    if (!cartForm) {
      deep('deep:business-idempotency', 'inconclusive',
        'no cart form discovered for idempotency-key replay probes');
    } else {
      const key = `pgl-idem-${crypto.randomBytes(6).toString('hex')}`;
      const headers = {
        'idempotency-key': key,
        ...(session ? sessionHeaders(session) : {}),
      };
      const first = await submitForm(ctx, cartForm, {}, headers);
      const second = await submitForm(ctx, cartForm, {}, headers);
      const idOf = (res) => {
        const m = (res.text || '').match(/(?:cartId|orderId|cart_id|order_id)["']?\s*[:=]\s*["']?([A-Za-z0-9-]+)/i);
        return m ? m[1] : null;
      };
      const [firstId, secondId] = [idOf(first), idOf(second)];
      deep('deep:business-idempotency',
        firstId && secondId && firstId !== secondId ? 'finding'
          : (firstId && secondId && firstId === secondId) || second.status === 409 ? 'blocked'
            : 'inconclusive',
        `same Idempotency-Key submitted twice to ${cartForm.action.pathname} (cart-level only) -> ${first.status || 0} then ${second.status || 0}; `
        + (firstId && secondId
          ? (firstId !== secondId
            ? 'VULNERABILITY: replay with the same idempotency key created a second cart/order identifier (identifiers not stored)'
            : 'replay returned the same cart/order identifier')
          : second.status === 409
            ? 'replay rejected with 409'
            : 'no cart/order identifier in responses, so duplicate creation cannot be judged'));
    }
  }
  {
    const lines = [];
    let finding = null;
    let answered = 0;
    for (const p of ['/checkout/success', '/order/complete', '/payment/success', '/checkout/complete']) {
      const res = await prober.probe(at(p));
      lines.push(`GET ${p} unauthenticated -> ${res.status || res.error || 0}`);
      if (!res.status) continue;
      answered += 1;
      if (res.status === 200 && !isSoft404(res, ctx)
        && /(order confirmed|payment successful|thank you for your order|checkout complete|order complete)/i
          .test(res.text || '')) {
        finding = p;
      }
    }
    deep('deep:business-step-skip',
      finding ? 'finding' : answered ? 'blocked' : 'inconclusive',
      `checkout step-skip probes (GET only, no payment/order submitted): ${lines.join('; ')}; `
      + (finding
        ? `VULNERABILITY: ${finding} shows a completed-order/payment success state without authentication, cart or payment`
        : 'no success state reachable by skipping checkout steps'));
  }
  {
    if (!cartForm) {
      deep('deep:business-amount-boundary', 'inconclusive',
        'no cart form discovered for amount/quantity boundary probes');
    } else {
      const qtyInput = cartForm.inputs.find((i) => /^(quantity|qty|count)$/i.test(i.name));
      const priceInput = cartForm.inputs.find((i) => /^(price|amount|total)$/i.test(i.name));
      const probes = [];
      if (qtyInput) {
        probes.push([qtyInput.name, '999999', /(cart updated|added)/i]);
        probes.push([qtyInput.name, '1.5', /(cart updated|added)/i]);
      }
      if (priceInput) probes.push([priceInput.name, '-100', /(total[^0-9-]*-\d|cart updated)/i]);
      const lines = [];
      let finding = null;
      for (const [name, value, acceptRe] of probes) {
        const res = await submitForm(ctx, cartForm, { [name]: value },
          session ? sessionHeaders(session) : {});
        const accepted = res.status >= 200 && res.status < 300
          && acceptRe.test(res.text || '')
          && !/(invalid|error|rejected|must be|not allowed)/i.test(res.text || '');
        lines.push(`${name}=${value} -> ${res.status || res.error || 0}${accepted ? ' accepted' : ''}`);
        if (accepted) finding = `${name}=${value}`;
      }
      deep('deep:business-amount-boundary',
        finding ? 'finding' : probes.length ? 'blocked' : 'inconclusive',
        probes.length
          ? `cart boundary probes (cart-level only): ${lines.join('; ')}; `
            + (finding
              ? `VULNERABILITY: boundary value ${finding} was accepted (overflow/fractional/negative amount shape)`
              : 'boundary values were rejected')
          : 'cart form has no quantity/price field to boundary-probe');
    }
  }
}

async function deepAbuse(ctx) {
  const { prober, deep, surface, finalUrl, at } = ctx;
  // Race: 10 parallel identical requests, limited label.
  const couponForm = surface.forms.find((f) => f.inputs.some((i) => /coupon|discount|promo/i.test(i.name))
    && !/(pay|confirm|place)/i.test(f.action.pathname));
  let raceResults;
  let raceLabel;
  if (couponForm) {
    raceLabel = `${couponForm.method.toUpperCase()} ${couponForm.action.pathname} (coupon/cart form)`;
    raceResults = await Promise.all(Array.from({ length: 10 }, () => submitForm(ctx, couponForm, {})));
  } else {
    const target = surface.objectUrls[0] || finalUrl;
    raceLabel = `GET ${target.pathname}`;
    raceResults = await Promise.all(Array.from({ length: 10 }, () => prober.probe(target)));
  }
  const raceStatuses = raceResults.map((r) => r.status || 0);
  const applied = raceResults.filter((r) => /(discount applied|coupon applied)/i.test(r.text || '')).length;
  const inconsistent = new Set(raceStatuses).size > 1
    && raceStatuses.some((s) => s >= 500);
  deep('deep:race-condition',
    applied > 1 ? 'finding' : raceStatuses.some(Boolean) ? 'blocked' : 'inconclusive',
    `limited race probe: 10 parallel identical ${raceLabel} -> statuses ${raceStatuses.join(',')}`
    + (applied ? `; discount-applied marker x${applied}` : '')
    + (inconsistent ? '; inconsistent 5xx under parallelism' : '; consistent responses')
    + ' (single-endpoint shape only, not a full race-condition proof)');
  // General rate limit: 30 rapid requests.
  const ratePath = [...surface.apiEndpoints].find((p) => /health/i.test(p))
    || [...surface.apiEndpoints].find((p) => !/graphql|orders|webhook/i.test(p))
    || finalUrl.pathname;
  const rateStatuses = [];
  for (let i = 0; i < 30; i += 1) {
    const res = await prober.probe(at(ratePath));
    rateStatuses.push(res.status || 0);
    if (res.status === 429) break;
  }
  deep('deep:rate-limit-general',
    rateStatuses.includes(429) ? 'blocked' : rateStatuses.some(Boolean) ? 'finding' : 'inconclusive',
    `${rateStatuses.length} rapid GET ${ratePath} -> ${rateStatuses.includes(429) ? '429 observed' : `no 429 (statuses ${[...new Set(rateStatuses)].join(',')})`}`);
  // Upload rejection.
  const uploadForm = surface.forms.find((f) => f.inputs.some((i) => i.type === 'file')
    || /multipart/i.test(f.enctype) || /upload/i.test(f.action.pathname));
  if (!uploadForm) {
    deep('deep:upload-rejection', 'inconclusive', 'no upload form discovered');
  } else {
    const fileField = uploadForm.inputs.find((i) => i.type === 'file');
    const lines = [];
    let accepted = false;
    let rejectedCount = 0;
    for (const name of ['pgl-probe.php', 'pgl-probe.html']) {
      const boundary = `----pangoline${crypto.randomBytes(6).toString('hex')}`;
      const body = `--${boundary}\r\nContent-Disposition: form-data; name="${fileField ? fileField.name : 'file'}"; filename="${name}"\r\nContent-Type: text/plain\r\n\r\npangoline harmless probe text\r\n--${boundary}--\r\n`;
      const res = await prober.probe(uploadForm.action, {
        method: 'POST',
        headers: { 'content-type': `multipart/form-data; boundary=${boundary}` },
        body,
      });
      const okMarker = res.status >= 200 && res.status < 300
        && /(uploaded|stored|saved|success)/i.test(res.text || '');
      if (okMarker) accepted = true;
      if ([400, 403, 413, 415, 422].includes(res.status)
        || /(invalid|not allowed|rejected|unsupported)/i.test(res.text || '')) rejectedCount += 1;
      lines.push(`POST ${uploadForm.action.pathname} ${name} (harmless text) -> ${res.status || res.error}`);
    }
    deep('deep:upload-rejection',
      accepted ? 'finding' : rejectedCount ? 'blocked' : 'inconclusive', lines.join('; '));
  }
  // Webhook signature.
  const webhookPath = [...surface.apiEndpoints].find((p) => /webhook/i.test(p))
    || [...surface.pages.keys()].map((u) => pathOf(u)).find((p) => /webhook/i.test(p));
  if (!webhookPath) {
    deep('deep:webhook-signature', 'inconclusive', 'no webhook-ish endpoint discovered');
  } else {
    const res = await prober.probe(at(webhookPath), {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ pangolineProbe: true }),
    });
    deep('deep:webhook-signature',
      res.status >= 200 && res.status < 300 ? 'finding'
        : [400, 401, 403].includes(res.status) ? 'blocked' : 'inconclusive',
      `unsigned POST ${webhookPath} -> ${res.status || res.error}`
      + (res.status >= 200 && res.status < 300 ? '; accepted without a signature' : ''));
  }
  await runExternalEngines(ctx);
}

/**
 * External engines, all enabled by default in the deep profile.
 * Each tool runs as a SEPARATE external process invoked by this
 * runner; no tool code is merged or copied into Pangoline (GPL
 * tools sqlmap/commix/nikto included — separate-process use only,
 * see THIRD-PARTY-NOTICES). Binary paths come from env
 * (PANGOLINE_<TOOL>_BIN) or auto-detection in common locations
 * (/usr/local/bin, /usr/bin, and in dev/allowLocal mode
 * ~/workspace/tools/pentest/bin). Every engine is scoped to the
 * authorised target / one discovered parameter, rate-capped and
 * time-capped; test-account credentials are never passed to an
 * engine (argv carries the target URL / parameter name only, and
 * the child environment is PATH + a tmp HOME). An absent engine
 * emits an inconclusive row naming the tool — never a fake pass.
 *
 * Nuclei runs the FULL http template tree when
 * PANGOLINE_NUCLEI_TEMPLATES points at a full tree (the templates
 * root or its http/ directory) or when dev auto-detection finds
 * ~/workspace/tools/pentest/nuclei-templates/http: rate 150/s,
 * concurrency 25 (Nuclei's own defaults), intrusive/dos/fuzz tags
 * excluded, 900s cap. At the old 10/s + 300s the ~11.5k eligible
 * templates could never finish (10/s x 300s = 3,000 requests max
 * against ~14k template requests), so every full-tree run was
 * partial by construction. 150/s gives the full tree room to
 * complete; -nmhe stops Nuclei silently skipping the host after
 * 30 errors, which would otherwise fake a completed run.
 * ZAP is driven headless: zap.sh -cmd -quickurl <target>
 * -quickprogress -quickout report.json in a tmp workdir, and its
 * alerts are parsed from that report. Engine finding rows are
 * deduped within an engine (Nuclei template-id+matched path, ZAP
 * pluginid+URL path) and across engines by normalised title/path
 * where that is feasible; emitted rows are capped at 50 per
 * engine with the overflow stated in the summary row.
 */
const EXTERNAL_ENGINES = [
  ['httpx', 'PANGOLINE_HTTPX_BIN', ['httpx']],
  ['katana', 'PANGOLINE_KATANA_BIN', ['katana']],
  ['ffuf', 'PANGOLINE_FFUF_BIN', ['ffuf']],
  ['nuclei', 'PANGOLINE_NUCLEI_BIN', ['nuclei']],
  ['dalfox', 'PANGOLINE_DALFOX_BIN', ['dalfox']],
  ['sqlmap', 'PANGOLINE_SQLMAP_BIN', ['sqlmap']],
  ['commix', 'PANGOLINE_COMMIX_BIN', ['commix']],
  ['nikto', 'PANGOLINE_NIKTO_BIN', ['nikto']],
  ['zap', 'PANGOLINE_ZAP_BIN', ['zap.sh', 'zap']],
  ['nmap', 'PANGOLINE_NMAP_BIN', ['nmap']],
];
// Per-engine wall-clock caps. The whole engine phase is also
// capped by the engine budget (default 2700s = the sum of the
// per-engine caps, env PANGOLINE_EXTERNAL_ENGINE_BUDGET_MS) and
// the 60-minute deep deadline, so no engine is starved by an
// earlier one and the full Nuclei tree can complete instead of
// timing out partial.
const ENGINE_TIMEOUTS_MS = Object.freeze({
  httpx: 60000, katana: 120000, ffuf: 240000, nuclei: 900000,
  dalfox: 180000, sqlmap: 600000, commix: 420000, nikto: 240000,
  zap: 900000, nmap: 300000,
});
const ENGINE_BUDGET_DEFAULT_MS = 3960000;
// Raised engine rates (authorised target only; the authorisation
// tick still gates every run). Nuclei 150/s + concurrency 25 are
// Nuclei's own defaults and are what a full ~11.5k-template tree
// needs to finish; the discovery/fuzz engines run at 50/s.
const ENGINE_RATE_LIMITS = Object.freeze({
  httpx: 50, katana: 50, ffuf: 50, nuclei: 150,
  nucleiConcurrency: 25,
});
const ENGINE_FINDING_ROW_CAP = 50;
// Built-in ffuf wordlist: original generic path words (~200),
// used only when PANGOLINE_FFUF_WORDLIST does not point at a
// readable operator wordlist.
const FFUF_WORDLIST = Object.freeze([
  'dashboard', 'account', 'settings', 'users', 'orders', 'products',
  'cart', 'checkout', 'upload', 'webhooks', 'graphql', 'metrics',
  'health', 'debug', 'backup', 'config', 'private', 'internal',
  'test', 'dev', 'staging', 'old', 'adminer', 'phpmyadmin',
  'admin', 'login', 'register', 'signup', 'profile', 'billing',
  'invoice', 'invoices', 'payment', 'payments', 'subscription',
  'subscriptions', 'pricing', 'plans', 'features', 'about', 'contact',
  'support', 'help', 'blog', 'news', 'articles', 'posts', 'pages',
  'media', 'images', 'files', 'documents', 'download', 'downloads',
  'assets', 'static', 'resources', 'content', 'search', 'results',
  'category', 'categories', 'tags', 'archive', 'api', 'apis', 'rest',
  'v1', 'v2', 'auth', 'oauth', 'token', 'tokens', 'session',
  'sessions', 'password', 'passwords', 'reset', 'verify',
  'verification', 'confirm', 'activation', 'invite', 'invites',
  'team', 'teams', 'organization', 'organizations', 'workspace',
  'workspaces', 'project', 'projects', 'task', 'tasks', 'calendar',
  'events', 'messages', 'notifications', 'inbox', 'chat', 'comments',
  'reviews', 'ratings', 'wishlist', 'favorites', 'coupons',
  'promotions', 'offers', 'deals', 'sales', 'shop', 'store', 'stores',
  'catalog', 'inventory', 'stock', 'warehouse', 'shipping',
  'delivery', 'tracking', 'returns', 'refunds', 'warranty',
  'service', 'services', 'booking', 'bookings', 'appointments',
  'schedule', 'schedules', 'report', 'reports', 'analytics', 'stats',
  'statistics', 'logs', 'audit', 'history', 'activity', 'export',
  'exports', 'import', 'imports', 'data', 'database', 'db', 'sql',
  'mysql', 'postgres', 'redis', 'mongo', 'elasticsearch', 'kibana',
  'grafana', 'prometheus', 'jenkins', 'gitlab', 'github', 'ci', 'cd',
  'deploy', 'deployment', 'deployments', 'release', 'releases',
  'version', 'versions', 'build', 'builds', 'console', 'terminal',
  'shell', 'command', 'exec', 'eval', 'setup', 'install', 'installer',
  'upgrade', 'update', 'updates', 'migration', 'migrations', 'seed',
  'seeds', 'fixtures', 'demo', 'sample', 'example', 'examples',
  'template', 'templates', 'theme', 'themes', 'plugin', 'plugins',
  'module', 'modules', 'extension', 'extensions', 'addon', 'addons',
  'widget', 'widgets', 'cron', 'jobs', 'queue', 'queues', 'worker',
  'workers', 'webhook', 'callback', 'callbacks', 'sitemap', 'robots',
  'favicon', 'manifest', 'sw', 'service-worker', 'offline', 'cache',
  'tmp', 'temp', 'storage', 'uploads', 'avatar', 'avatars',
  'thumbnail', 'thumbnails', 'preview', 'previews', 'embed', 'share',
  'sharing',
]);

function detectEngineBin(ctx, envName, names) {
  const env = ctx.env || {};
  const executable = (p) => {
    try { fs.accessSync(p, fs.constants.X_OK); return true; } catch { return false; }
  };
  const configured = env[envName];
  if (configured) {
    if (path.isAbsolute(configured)) {
      return executable(configured)
        ? { bin: configured, source: envName } : { bin: null, source: `${envName} set but missing/not executable` };
    }
    // Bare name: resolve in the same common locations.
    names = [configured];
  }
  const home = env.HOME || require('node:os').homedir();
  const dirs = [];
  if (env.PANGOLINE_PENTEST_BIN_DIR) dirs.push(env.PANGOLINE_PENTEST_BIN_DIR);
  if (ctx.allowLocal) {
    dirs.push(path.join(home, 'workspace', 'tools', 'pentest', 'bin'));
    dirs.push(path.join(home, 'workspace', 'tools', 'pentest', 'nuclei'));
    dirs.push(path.join(home, 'workspace', 'tools', 'pentest', 'zap'));
  }
  dirs.push('/usr/local/bin', '/usr/bin');
  for (const dir of dirs) {
    for (const name of names) {
      const candidate = path.join(dir, name);
      if (executable(candidate)) return { bin: candidate, source: `auto-detected in ${dir}` };
    }
  }
  return { bin: null, source: configured ? `${envName} set but not found` : 'not configured and not auto-detected' };
}

// ----- engine finding dedupe (within + across engines) -----
function normalizeEnginePath(raw) {
  let p = String(raw || '/');
  try { p = new URL(p).pathname; } catch { p = p.split(/[?#]/)[0] || '/'; }
  try { p = decodeURIComponent(p); } catch { /* keep raw path */ }
  if (!p.startsWith('/')) p = `/${p}`;
  if (p.length > 1) p = p.replace(/\/+$/, '');
  return p.slice(0, 200);
}
// Common cross-engine aliases: Nuclei template ids/names and ZAP
// alert names describe the same issue in different words. Only
// well-known equivalences are folded; anything else dedupes on
// its normalised title tokens, so distinct issues stay distinct.
const ENGINE_TITLE_ALIASES = [
  [/clickjacking|x-frame-options|anti-click/, 'clickjacking'],
  [/content-security-policy|\bcsp\b/, 'content-security-policy'],
  [/x-content-type-options|mime.*sniff/, 'x-content-type-options'],
  [/strict-transport-security|\bhsts\b/, 'strict-transport-security'],
  [/sql[ -]?injection|\bsqli\b/, 'sql-injection'],
  [/cross[ -]?site[ -]?scripting|\bxss\b/, 'xss'],
  [/directory (listing|browsing)|index of/, 'directory-listing'],
  [/cookie.*(secure|without secure|missing secure)/, 'cookie-secure'],
  [/cookie.*httponly/, 'cookie-httponly'],
  [/cookie.*samesite/, 'cookie-samesite'],
  [/cross[ -]?origin resource sharing|\bcors\b/, 'cors'],
  [/cross[ -]?site request forgery|\bcsrf\b|anti-csrf/, 'csrf'],
  [/open redirect|external redirect/, 'open-redirect'],
  [/server[ -]?side request forgery|\bssrf\b/, 'ssrf'],
  [/(path|directory) traversal/, 'path-traversal'],
  [/command injection|os command/, 'command-injection'],
  [/\.env|env(ironment)? file (exposure|disclosure)/, 'env-file-exposure'],
  [/\.git|git (exposure|repository|config)/, 'git-exposure'],
  [/phpinfo/, 'phpinfo'],
  [/mixed content/, 'mixed-content'],
  [/password.*autocomplete|autocomplete.*password/, 'password-autocomplete'],
  [/cache[ -]?control|cacheable|private content.*cache/, 'cache-control'],
  [/server (version|header).*disclosure|version disclosure|banner/, 'version-disclosure'],
  [/backup file|database (backup|dump)/, 'backup-exposure'],
];
function normalizeEngineFindingKey(title, rawPath) {
  const text = String(title || '').toLowerCase().replace(/[_/]+/g, '-');
  let slug = null;
  for (const [re, alias] of ENGINE_TITLE_ALIASES) {
    if (re.test(text)) { slug = alias; break; }
  }
  if (!slug) {
    const stop = new Set(['missing', 'absent', 'header', 'headers', 'not',
      'set', 'configured', 'detected', 'found', 'vulnerability', 'the',
      'a', 'an', 'in', 'on', 'of', 'without', 'lack', 'no']);
    slug = text.replace(/[^a-z0-9-]+/g, ' ').split(/[\s-]+/)
      .filter((w) => w && !stop.has(w)).join('-') || 'finding';
  }
  return `${slug}|${normalizeEnginePath(rawPath)}`;
}
const enginePathSuffix = (p) => (normalizeEnginePath(p) === '/'
  ? '' : `-${crypto.createHash('sha256').update(normalizeEnginePath(p)).digest('hex').slice(0, 8)}`);
const engineSeverity = (value) => {
  const v = String(value || 'info').toLowerCase();
  if (v.startsWith('crit')) return 'critical';
  if (v.startsWith('high')) return 'high';
  if (v.startsWith('med')) return 'medium';
  if (v.startsWith('low')) return 'low';
  return 'info'; // info / informational / unknown
};

// ----- per-engine check counts (full-count reflection) -----
// Each engine summary row carries engineStats so a run total can
// reflect the templates/rules an engine actually ran, not just
// the listed rows. Honesty rules: run/matched/blocked are
// integers or null (null = not determinable, never invented);
// counted=true only when run is included in counts.totalChecks;
// partial=true when the engine did not finish its full set;
// ran=false for absent/skipped/not-exercised engines (they do
// not make the total a minimum); excludedFromTotal=true for
// discovery/fingerprint engines (httpx/katana) that are not
// vulnerability checks by design (they also never force a
// minimum). An engine that ran but whose check count is not
// exposed/determinable is counted=false, which makes the run
// total an honest minimum ("at least").
const ENGINE_STATS_META = Object.freeze({
  // engine: [label, unit, excludedFromTotal]
  httpx: ['httpx', 'fingerprint', true],
  katana: ['katana', 'URLs found', true],
  ffuf: ['ffuf', 'paths tried', false],
  nuclei: ['Nuclei', 'templates', false],
  dalfox: ['dalfox', 'parameter test', false],
  sqlmap: ['sqlmap', 'parameter tests', false],
  commix: ['commix', 'parameter tests', false],
  nikto: ['nikto', 'items checked', false],
  zap: ['OWASP ZAP', 'rules', false],
  nmap: ['Nmap', 'ports scanned', false],
  semgrep: ['Semgrep', 'rules', false],
  gitleaks: ['gitleaks', 'rules', false],
  trufflehog: ['trufflehog', 'detectors', false],
  trivy: ['trivy', 'checks', false],
  bandit: ['bandit', 'test ids enabled', false],
  'eslint-security': ['ESLint + eslint-plugin-security', 'rules', false],
});
const intOrNull = (v) => (Number.isInteger(v) && v >= 0 ? v : null);
function makeEngineStats(engine, {
  run = null, matched = null, blocked = null, partial = false,
  counted = false, ran = false, note = '',
} = {}) {
  const [label, unit, excludedFromTotal] = ENGINE_STATS_META[engine]
    || [engine, 'checks', false];
  return {
    engine, label, unit,
    run: intOrNull(run), matched: intOrNull(matched),
    blocked: intOrNull(blocked),
    partial: !!partial, counted: !!counted && intOrNull(run) != null,
    ran: !!ran, excludedFromTotal: !!excludedFromTotal,
    note: String(note || '').slice(0, 240),
  };
}
const notRunStats = (engine, note) => makeEngineStats(engine, { ran: false, note });
const blockedOf = (run, matched) => (run == null || matched == null
  ? null : Math.max(0, run - matched));
const distinctCount = (items, key) => new Set(items.map((i) => i[key])).size;

// Nuclei -jsonl: one JSON object per match. Dedupe by
// template-id + matched path; raw match count kept for evidence.
function parseNucleiOutput(stdout) {
  const findings = [];
  const seen = new Set();
  let rawCount = 0;
  for (const line of String(stdout || '').split('\n')) {
    if (!line.trim()) continue;
    let parsed;
    try { parsed = JSON.parse(line); } catch { continue; }
    if (!parsed || typeof parsed !== 'object') continue;
    rawCount += 1;
    const templateId = String(parsed['template-id'] || parsed.templateID || 'unknown').slice(0, 80);
    const matchedPath = normalizeEnginePath(parsed['matched-at'] || parsed.host || '/');
    const key = `${templateId}|${matchedPath}`;
    if (seen.has(key)) continue;
    seen.add(key);
    findings.push({
      templateId,
      name: String((parsed.info && parsed.info.name) || templateId).slice(0, 120),
      severity: engineSeverity(parsed.info && parsed.info.severity),
      path: matchedPath,
    });
  }
  return { findings, rawCount, duplicates: rawCount - findings.length };
}

// ZAP traditional JSON report (-quickout report.json):
// { site: [{ alerts: [{ pluginid, name, riskdesc,
//   instances: [{ uri }] }] }] }. Tolerates site as object and
// alerts at the top level. Dedupe by pluginid + URL path; alert
// descriptions/evidence bodies are never carried into results.
function parseZapReport(text) {
  let report;
  try { report = JSON.parse(String(text || '')); } catch { return null; }
  if (!report || typeof report !== 'object') return null;
  const sites = Array.isArray(report.site) ? report.site
    : report.site ? [report.site]
      : Array.isArray(report) ? report : [report];
  const findings = [];
  const seen = new Set();
  let rawCount = 0;
  for (const site of sites) {
    const alerts = site && Array.isArray(site.alerts) ? site.alerts : [];
    for (const alert of alerts) {
      if (!alert || typeof alert !== 'object') continue;
      const pluginId = String(alert.pluginid || alert.pluginId || alert.id || 'unknown').slice(0, 40);
      const name = String(alert.name || alert.alert || `ZAP plugin ${pluginId}`).slice(0, 120);
      const severity = engineSeverity(alert.riskdesc || alert.risk || alert.severity);
      const instances = Array.isArray(alert.instances) && alert.instances.length
        ? alert.instances : [{ uri: alert.url || alert.uri || '/' }];
      for (const instance of instances) {
        rawCount += 1;
        const alertPath = normalizeEnginePath(
          (instance && (instance.uri || instance.url)) || '/');
        const key = `${pluginId}|${alertPath}`;
        if (seen.has(key)) continue;
        seen.add(key);
        findings.push({ pluginId, name, severity, path: alertPath });
      }
    }
  }
  return { findings, rawCount, duplicates: rawCount - findings.length };
}

// Nikto text output: "+ ..." lines mix real findings with
// informational/summary lines. Nikto's own verdict is the
// "Scan terminated: N errors and M items reported" line; a
// clean scan still prints SSL Info / Platform / No CGI
// Directories / Scan terminated / host(s) tested lines, and
// counting those as items invents a finding nikto did not
// report. Exclude only the named informational/summary shapes;
// every other "+ " line stays a finding. If nikto reports more
// items than the parsed finding lines, the larger number wins
// so a parser gap can never hide a reported item.
const NIKTO_INFORMATIONAL_LINE = new RegExp([
  '^Server:', '^Target\\b', '^Start Time:', '^End Time:',
  'requests:', 'error\\(s\\)', 'items checked',
  '^SSL Info:', '^Platform:', '^No CGI Directories\\b',
  '^Scan terminated:', '^\\d+\\s+host\\(s\\) tested',
  '^\\d+\\s+item\\(s\\) reported',
  // Maxtime stop is a partial-scan marker, not a finding: nikto
  // prints it after its own "0 items reported" verdict when the
  // 200s cap is reached (full Gitea rerun 2026-12-30). Partial
  // status is derived separately from this line; counting it
  // invents a medium finding. Reported-items safety above
  // still wins if nikto reported real items.
  '^ERROR: Host maximum execution time',
].join('|'), 'i');
function parseNiktoOutput(out) {
  const text = String(out || '');
  const findingLines = text.split('\n')
    .filter((l) => /^\+\s/.test(l))
    .map((l) => l.replace(/^\+\s+/, ''))
    .filter((l) => !NIKTO_INFORMATIONAL_LINE.test(l));
  const itemsMatch = text.match(/(\d[\d,]*)\s+items checked/i)
    || text.match(/items checked\s*:\s*(\d[\d,]*)/i);
  const itemsChecked = itemsMatch
    ? Number(itemsMatch[1].replace(/,/g, '')) : null;
  const reportedMatch = text.match(
    /Scan terminated:[^\n]*?(\d[\d,]*)\s+items?\s+reported/i)
    || text.match(/(\d[\d,]*)\s+item\(s\)\s+reported/i);
  const reportedItems = reportedMatch
    ? Number(reportedMatch[1].replace(/,/g, '')) : null;
  const matched = Math.max(findingLines.length,
    reportedItems == null ? 0 : reportedItems);
  const sample = findingLines.slice(0, 5).map((l) => {
    const m = l.match(/(\/[A-Za-z0-9._/-]*)/);
    return m ? m[1].slice(0, 60) : 'header/config note';
  });
  return { findingLines, itemsChecked, reportedItems, matched, sample };
}

// Tags the Nuclei runner always excludes (-etags). Templates
// carrying any of them are in the tree but never run, so they
// are subtracted from the run count.
const NUCLEI_EXCLUDED_TAGS = Object.freeze(['intrusive', 'dos', 'fuzz']);

// Tags from a template's info: block only (a `tags:` key inside
// a request body is not template metadata). Handles the formats
// the template library uses: `tags: cve,exposure`,
// `tags: [cve, dos]`, quoted values, and YAML list style:
//   tags:
//     - cve
//     - dos
function templateInfoTags(text) {
  const lines = String(text || '').split('\n');
  let inInfo = false;
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (/^info\s*:/.test(line)) { inInfo = true; continue; }
    if (!inInfo) continue;
    if (/^[^\s#]/.test(line)) break; // next top-level key: info ended
    const m = line.match(/^(\s*)tags\s*:\s*(.*)$/);
    if (!m) continue;
    const rest = m[2].replace(/\s+#.*$/, '').trim();
    if (rest) {
      return rest.replace(/^\[|\]$/g, '').split(/[,\s]+/)
        .map((t) => t.replace(/^["']|["']$/g, '').toLowerCase())
        .filter(Boolean);
    }
    const tags = [];
    const indent = m[1].length;
    for (let j = i + 1; j < lines.length; j += 1) {
      const item = lines[j].match(/^(\s*)-\s*([^\s#]+)/);
      if (item && item[1].length > indent) {
        tags.push(item[2].replace(/^["']|["']$/g, '').toLowerCase());
      } else if (lines[j].trim()) break;
    }
    return tags;
  }
  return [];
}

// Count template files under the given dirs/files, if
// determinable (bounded walk; null on any filesystem error).
function countTemplateFiles(entries) {
  let count = 0;
  let visited = 0;
  const stack = [...entries];
  try {
    while (stack.length) {
      const current = stack.pop();
      visited += 1;
      if (visited > 200000) return null;
      const stat = fs.statSync(current);
      if (stat.isDirectory()) {
        for (const name of fs.readdirSync(current)) {
          stack.push(path.join(current, name));
        }
      } else if (/\.ya?ml$/i.test(current)) {
        count += 1;
      }
    }
  } catch { return null; }
  return count;
}

/**
 * Count Nuclei templates in the tree and how many are eligible
 * to run (tree minus intrusive/dos/fuzz-tagged, which -etags
 * excludes). Bounded walk like countTemplateFiles; each file's
 * head is read for its info.tags. Null on any filesystem error
 * or when the bound is hit (count not determinable).
 *
 * Nuclei's -stats-json was evaluated for an executed-template
 * count and rejected: on the pinned 3.11.1 it hung with no
 * output for 60s on a 2-template fixture in one probe (a second
 * probe completed and reported templates=eligible), so it is
 * not trustworthy enough to put in the engine path — a hang
 * would burn the whole engine cap and turn a completed run
 * partial. Eligible-template counting is the primary method; a
 * timed-out/truncated run reports run=null (partial), never the
 * eligible count as if it had finished.
 */
function countNucleiTemplates(entries) {
  let total = 0;
  let excluded = 0;
  let visited = 0;
  const stack = [...entries];
  try {
    while (stack.length) {
      const current = stack.pop();
      visited += 1;
      if (visited > 200000) return null;
      const stat = fs.statSync(current);
      if (stat.isDirectory()) {
        for (const name of fs.readdirSync(current)) {
          stack.push(path.join(current, name));
        }
      } else if (/\.ya?ml$/i.test(current)) {
        total += 1;
        const fd = fs.openSync(current, 'r');
        try {
          const buf = Buffer.alloc(Math.min(stat.size, 256 * 1024));
          fs.readSync(fd, buf, 0, buf.length, 0);
          const tags = templateInfoTags(buf.toString('utf8'));
          if (tags.some((t) => NUCLEI_EXCLUDED_TAGS.includes(t))) excluded += 1;
        } finally { fs.closeSync(fd); }
      }
    }
  } catch { return null; }
  return { total, excluded, eligible: total - excluded };
}

/**
 * Resolve the Nuclei template argument. A configured full tree
 * (templates root containing http/, or the http/ directory
 * itself) runs ALL http templates; any other configured
 * dir/file/comma list runs exactly as configured and is labelled
 * operator-configured, not the full library. Dev auto-detection
 * uses the full http tree, never scoped subdirectories.
 */
function resolveNucleiTemplates(ctx) {
  const env = ctx.env || {};
  const configured = env.PANGOLINE_NUCLEI_TEMPLATES;
  const isDir = (p) => { try { return fs.statSync(p).isDirectory(); } catch { return false; } };
  if (configured) {
    const entries = String(configured).split(',').map((s) => s.trim()).filter(Boolean);
    const resolved = [];
    let fullTree = entries.length === 1;
    for (const rawEntry of entries) {
      const entry = path.resolve(rawEntry);
      if (!fs.existsSync(entry)) return { missing: entry };
      if (isDir(entry) && path.basename(entry) !== 'http'
        && isDir(path.join(entry, 'http'))) {
        resolved.push(path.join(entry, 'http')); // full tree root -> all http templates
      } else {
        resolved.push(entry);
        if (!isDir(entry) || path.basename(entry) !== 'http') fullTree = false;
      }
    }
    return { entries: resolved, fullTree, source: 'PANGOLINE_NUCLEI_TEMPLATES' };
  }
  if (ctx.allowLocal) {
    const home = env.HOME || require('node:os').homedir();
    const httpTree = path.join(
      home, 'workspace', 'tools', 'pentest', 'nuclei-templates', 'http');
    if (isDir(httpTree)) {
      return { entries: [httpTree], fullTree: true, source: 'auto-detected full http template tree' };
    }
  }
  return null;
}


// ----- per-run engine options (exposed, validated, deterministic) -----
const NUCLEI_SEVERITIES = ['info', 'low', 'medium', 'high', 'critical', 'unknown'];
const SQLMAP_DBMS = ['mysql', 'mariadb', 'postgresql', 'mssql', 'oracle', 'sqlite', 'access', 'firebird', 'maxdb', 'sybase', 'db2', 'hsqldb', 'informix', 'mongodb', 'couchdb', 'cassandra', 'redshift', 'vertica', 'clickhouse', 'spanner', 'presto', 'altibase', 'mimer', 'cratdb', 'tidb', 'yugabytedb', 'cockroachdb'];
function cleanTagList(value, max = 20) {
  if (!Array.isArray(value)) return [];
  return [...new Set(value.map((v) => String(v || '').trim().toLowerCase())
    .filter((v) => /^[a-z0-9][a-z0-9._-]{0,63}$/.test(v)))].slice(0, max);
}
function normalizeEngineOptions(raw = {}) {
  const o = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const intIn = (v, lo, hi, dflt) => (Number.isInteger(v) && v >= lo && v <= hi ? v : dflt);
  const severity = cleanTagList(o.nucleiSeverity, 6)
    .filter((v) => NUCLEI_SEVERITIES.includes(v));
  return Object.freeze({
    nucleiTags: cleanTagList(o.nucleiTags),
    nucleiExcludeTags: cleanTagList(o.nucleiExcludeTags),
    nucleiSeverity: severity,
    sqlmapLevel: intIn(o.sqlmapLevel, 1, 5, 3),
    sqlmapRisk: intIn(o.sqlmapRisk, 1, 3, 2),
    sqlmapDbms: SQLMAP_DBMS.includes(String(o.sqlmapDbms || '').toLowerCase())
      ? String(o.sqlmapDbms).toLowerCase() : null,
    commixLevel: intIn(o.commixLevel, 1, 3, 2),
    maxInjectionParams: intIn(o.maxInjectionParams, 1, 12, 8),
    zapPolicy: ['default', 'high-strength'].includes(o.zapPolicy) ? o.zapPolicy : 'high-strength',
    nmapTopPorts: intIn(o.nmapTopPorts, 10, 1000, 200),
  });
}
// Template severity from info: block (for filtered eligible counts).
function templateInfoSeverity(text) {
  const m = String(text || '').match(/^\s+severity\s*:\s*['"]?([a-z]+)/mi);
  return m ? m[1].toLowerCase() : 'unknown';
}
// Count eligible templates under tag/severity filters: a template
// is eligible when it carries no excluded tag, carries at least one
// included tag (when tags are given) and its severity is in the
// severity list (when given). Same bounded walk as above.
function countNucleiTemplatesFiltered(entries, { tags = [], excludeTags = [], severity = [] } = {}) {
  const excludedTags = [...new Set([...NUCLEI_EXCLUDED_TAGS, ...excludeTags])];
  let total = 0; let excluded = 0; let eligible = 0; let visited = 0;
  const stack = [...entries];
  try {
    while (stack.length) {
      const current = stack.pop(); visited += 1;
      if (visited > 200000) return null;
      const stat = fs.statSync(current);
      if (stat.isDirectory()) {
        for (const name of fs.readdirSync(current)) stack.push(path.join(current, name));
      } else if (/\.ya?ml$/i.test(current)) {
        total += 1;
        const fd = fs.openSync(current, 'r');
        try {
          const buf = Buffer.alloc(Math.min(stat.size, 256 * 1024));
          fs.readSync(fd, buf, 0, buf.length, 0);
          const text = buf.toString('utf8');
          const tplTags = templateInfoTags(text);
          const sev = templateInfoSeverity(text);
          if (tplTags.some((t) => excludedTags.includes(t))
            || (tags.length && !tplTags.some((t) => tags.includes(t)))
            || (severity.length && !severity.includes(sev))) excluded += 1;
          else eligible += 1;
        } finally { fs.closeSync(fd); }
      }
    }
  } catch { return null; }
  return { total, excluded, eligible };
}
// sqlmap injection-point detail (parameter, type, title, DBMS) —
// names only, payloads/bodies never carried into evidence.
function parseSqlmapDetail(out) {
  const text = String(out || '');
  const dbms = (text.match(/back-end DBMS:\s*([^\n]+)/i) || [])[1];
  const points = [];
  const re = /Parameter:\s*([^\s(]+)[^\n]*\n(?:\s+Type:\s*([^\n]+)\n)?(?:\s+Title:\s*([^\n]+)\n)?/g;
  let m;
  while ((m = re.exec(text)) && points.length < 20) {
    points.push({ param: m[1].slice(0, 64),
      type: m[2] ? m[2].trim().slice(0, 80) : null,
      title: m[3] ? m[3].trim().slice(0, 120) : null });
  }
  return { dbms: dbms ? dbms.trim().slice(0, 80) : null, points };
}
// Nmap XML (-oX): open ports with service/product/version + script
// ids. Script output bodies are never carried into evidence.
function parseNmapXml(text) {
  const xml = String(text || '');
  if (!/<nmaprun/.test(xml)) return null;
  const ports = [];
  const re = /<port protocol="([^"]+)" portid="(\d+)">([\s\S]*?)<\/port>/g;
  let m;
  while ((m = re.exec(xml))) {
    const body = m[3];
    const state = (body.match(/<state state="([^"]+)"/) || [])[1] || 'unknown';
    const svc = body.match(/<service name="([^"]*)"(?: product="([^"]*)")?(?: version="([^"]*)")?/);
    const scripts = [...body.matchAll(/<script id="([^"]+)"/g)].map((x) => x[1]);
    ports.push({ protocol: m[1], port: Number(m[2]), state,
      service: svc ? svc[1] : '', product: svc && svc[2] ? svc[2] : '',
      version: svc && svc[3] ? svc[3] : '', scripts });
  }
  const hostScripts = [...xml.matchAll(/<hostscript>[\s\S]*?<\/hostscript>/g)]
    .flatMap((h) => [...h[0].matchAll(/<script id="([^"]+)"/g)].map((x) => x[1]));
  return { ports, open: ports.filter((p) => p.state === 'open'), hostScripts };
}
// ZAP Automation Framework plan: context scoped to the authorised
// origin, spider + passive wait + active scan with an explicit
// policy definition, traditional-json report. When a test-account
// session exists its cookie/bearer is injected via a replacer rule
// (session material lives only in the tmp plan file, deleted with
// the workdir; the password itself is never written anywhere).
function buildZapPlan({ target, authHeaders = [], policy = 'high-strength', maxMinutes = 12, reportDir = '.' }) {
  const u = new URL(target);
  const esc = (v) => String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  const strength = policy === 'high-strength' ? 'high' : 'medium';
  const threshold = policy === 'high-strength' ? 'low' : 'medium';
  const replacer = authHeaders.length ? [
    '  - type: replacer',
    '    parameters:',
    '      deleteAllRules: true',
    '    rules:',
    ...authHeaders.flatMap(([name, value], i) => [
      `      - description: "pangoline-auth-${i}"`,
      '        url: ""',
      '        matchType: req_header',
      `        matchString: "${esc(name)}"`,
      '        matchRegex: false',
      `        replacementString: "${esc(value)}"`,
      '        initiators: []',
    ]),
  ] : [];
  return [
    'env:',
    '  contexts:',
    '    - name: pangoline',
    '      urls:',
    `        - "${esc(u.origin)}"`,
    '      includePaths:',
    `        - "${esc(u.origin)}/.*"`,
    '      excludePaths: []',
    '      authentication:',
    '        method: manual',
    '      sessionManagement:',
    '        method: cookie',
    '  parameters:',
    '    failOnError: false',
    '    failOnWarning: false',
    '    progressToStdout: true',
    'jobs:',
    ...replacer,
    '  - type: spider',
    '    parameters:',
    '      context: pangoline',
    `      url: "${esc(target)}"`,
    '      maxDepth: 5',
    `      maxDuration: ${Math.max(1, Math.floor(maxMinutes / 3))}`,
    '      acceptCookies: true',
    '  - type: passiveScan-wait',
    '    parameters:',
    `      maxDuration: ${Math.max(1, Math.floor(maxMinutes / 6))}`,
    '  - type: activeScan',
    '    parameters:',
    '      context: pangoline',
    `      maxDuration: ${Math.max(1, Math.floor(maxMinutes / 2))}`,
    '      maxRuleDuration: 5',
    '      maxScanDurationInMins: ' + Math.max(1, Math.floor(maxMinutes / 2)),
    '    policyDefinition:',
    `      defaultStrength: ${strength}`,
    `      defaultThreshold: ${threshold}`,
    '      rules: []',
    '  - type: report',
    '    parameters:',
    '      template: traditional-json',
    `      reportDir: "${esc(reportDir)}"`,
    '      reportFile: report.json',
    '      reportTitle: Pangoline Security Test',
    '',
  ].join('\n');
}

async function runExternalEngines(ctx) {
  const { deep, emit, finalUrl, surface } = ctx;
  const env = ctx.env || {};
  const budgetMs = Number(env.PANGOLINE_EXTERNAL_ENGINE_BUDGET_MS) > 0
    ? Number(env.PANGOLINE_EXTERNAL_ENGINE_BUDGET_MS) : ENGINE_BUDGET_DEFAULT_MS;
  const engineDeadline = Math.min(ctx.deadline, Date.now() + budgetMs);
  const engineOptions = normalizeEngineOptions(ctx.engineOptions || {});
  const paramTarget = (ctx.paramTargets || [])
    .find((t) => /^(q|search|query|id)$/i.test(t.param)) || (ctx.paramTargets || [])[0];
  const paramUrl = paramTarget ? paramTarget.url.toString() : finalUrl.toString();
  const paramLabel = paramTarget
    ? `${paramTarget.url.pathname}?${paramTarget.param}` : finalUrl.pathname;
  // Injection engines test every discovered parameter (bounded),
  // not one: deduped path?param, preferred names first.
  const injectionTargets = (() => {
    const seen = new Set(); const picked = [];
    const all = [...(ctx.paramTargets || [])].sort((a, b) =>
      (/^(q|search|query|id)$/i.test(b.param) ? 1 : 0)
      - (/^(q|search|query|id)$/i.test(a.param) ? 1 : 0));
    for (const t of all) {
      const sig = `${t.url.pathname}?${t.param}`;
      if (seen.has(sig)) continue;
      seen.add(sig); picked.push(t);
      if (picked.length >= engineOptions.maxInjectionParams) break;
    }
    if (!picked.length && paramTarget) picked.push(paramTarget);
    return picked;
  })();
  // Cross-engine dedupe registry: normalised title/path -> engine
  // that emitted it first. Later duplicates are suppressed and
  // counted in that engine's summary evidence, never double rows.
  const emittedEngineFindings = new Map();

  async function execEngine(bin, args, timeoutMs, { keepFiles = [], maxBuffer = 4 * 1024 * 1024, extraEnv = {} } = {}) {
    const workDir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'pangoline-engine-'));
    try {
      const argv = typeof args === 'function' ? args(workDir) : args;
      const run = await new Promise((resolve) => {
        execFile(bin, argv, {
          // input:'' closes stdin: some engines (katana) otherwise
          // wait on stdin and never start. No credentials in argv
          // or env: target URL / parameter name only.
          input: '',
          timeout: timeoutMs, maxBuffer, cwd: workDir,
          env: { PATH: process.env.PATH || '/usr/bin:/bin', HOME: workDir, ...extraEnv },
        }, (error, stdout, stderr) => resolve({
          error, stdout: stdout || '', stderr: stderr || '',
        }));
      });
      const files = {};
      for (const name of keepFiles) {
        try {
          const full = path.join(workDir, name);
          files[name] = fs.statSync(full).size <= 16 * 1024 * 1024
            ? fs.readFileSync(full, 'utf8') : '';
        } catch { /* report absent: caller labels inconclusive */ }
      }
      return { ...run, files };
    } finally {
      try { fs.rmSync(workDir, { recursive: true, force: true }); } catch { /* tmp cleanup */ }
    }
  }
  const timedOut = (error) => error && (error.killed || error.code === 'ETIMEDOUT'
    || /timed out/i.test(error.message || ''));

  /**
   * Emit deduped engine finding rows (cap 50/engine). `findings`
   * is already within-engine deduped. Returns counts for the
   * summary row: emitted, cross-engine duplicates suppressed
   * (with the first engine named), and cap overflow.
   */
  function emitEngineFindings(engine, findings, makeRow) {
    let emitted = 0;
    let crossDuplicates = 0;
    let overflow = 0;
    const duplicateOf = new Set();
    for (const finding of findings) {
      const key = normalizeEngineFindingKey(
        `${finding.name || ''} ${finding.templateId || finding.pluginId || ''}`,
        finding.path);
      if (emittedEngineFindings.has(key)) {
        crossDuplicates += 1;
        duplicateOf.add(emittedEngineFindings.get(key));
        continue;
      }
      if (emitted >= ENGINE_FINDING_ROW_CAP) { overflow += 1; continue; }
      emittedEngineFindings.set(key, engine);
      emit(makeRow(finding));
      surface.externalFindings += 1;
      emitted += 1;
    }
    return { emitted, crossDuplicates, duplicateOf: [...duplicateOf], overflow };
  }
  const dedupeNote = ({ emitted, crossDuplicates, duplicateOf, overflow }) => (
    `, ${emitted} row(s) emitted`
    + (overflow ? `, ${overflow} more deduped finding(s) over the ${ENGINE_FINDING_ROW_CAP}-row cap not emitted` : '')
    + (crossDuplicates
      ? `, ${crossDuplicates} duplicate(s) of finding(s) already reported by ${duplicateOf.join(', ')} suppressed`
      : ''));

  const runners = {
    async httpx(bin, timeoutMs) {
      const { error, stdout } = await execEngine(bin, [
        '-u', finalUrl.toString(), '-silent', '-json', '-tech-detect',
        '-status-code', '-title', '-threads', '10',
        '-rate-limit', String(ENGINE_RATE_LIMITS.httpx),
        '-timeout', '5', '-duc',
      ], timeoutMs);
      let parsed = null;
      for (const line of stdout.split('\n')) {
        try { parsed = JSON.parse(line); } catch { /* keep looking */ }
        if (parsed) break;
      }
      if (!parsed) {
        return ['inconclusive', `engine:httpx ran but produced no JSON result${timedOut(error) ? ' (timed out)' : ''}`,
          makeEngineStats('httpx', { ran: true, partial: timedOut(error),
            note: 'tech fingerprint only; not counted in total checks' })];
      }
      const tech = Array.isArray(parsed.tech) ? parsed.tech.slice(0, 8).join(', ') : '(none reported)';
      return ['blocked',
        `engine:httpx ran (rate ${ENGINE_RATE_LIMITS.httpx}/s): status ${parsed.status_code || '?'}, tech: ${tech}`,
        makeEngineStats('httpx', { ran: true,
          note: 'tech fingerprint only; not counted in total checks' })];
    },
    async katana(bin, timeoutMs) {
      const crawlSec = Math.max(5, Math.min(100, Math.floor(timeoutMs / 1000) - 10));
      const { error, stdout } = await execEngine(bin, [
        '-u', finalUrl.toString(), '-d', '1', '-silent',
        '-fs', 'fqdn', '-ct', `${crawlSec}s`,
        '-c', '10', '-rl', String(ENGINE_RATE_LIMITS.katana),
        '-timeout', '5', '-duc',
      ], timeoutMs);
      const paths = new Set();
      for (const line of stdout.split('\n').slice(0, 300)) {
        if (!line.trim()) continue;
        try {
          const parsed = JSON.parse(line);
          const u = (parsed.request && parsed.request.endpoint) || parsed.url || parsed.endpoint;
          if (u && new URL(u).origin === finalUrl.origin) paths.add(pathOf(u));
        } catch {
          if (/^https?:\/\//.test(line.trim())
            && new URL(line.trim()).origin === finalUrl.origin) paths.add(pathOf(line.trim()));
        }
      }
      const katanaStats = makeEngineStats('katana', {
        ran: true, matched: paths.size, partial: timedOut(error),
        note: 'crawl/discovery only; not counted in total checks',
      });
      if (!paths.size) {
        return ['inconclusive', `engine:katana ran but reported no URLs${timedOut(error) ? ' (timed out)' : ''}`, katanaStats];
      }
      return ['blocked',
        `engine:katana ran (depth 1, host-scoped, rate ${ENGINE_RATE_LIMITS.katana}/s): ${paths.size} URL path(s): ${[...paths].slice(0, 10).join(', ')}`,
        katanaStats];
    },
    async ffuf(bin, timeoutMs) {
      // Real wordlist: bundled SecLists common-paths (4,751 words,
      // engines/wordlists/common-paths.txt) by default; operator
      // wordlist via PANGOLINE_FFUF_WORDLIST overrides; the small
      // built-in list is only a last-resort fallback and is
      // labelled as such. Word count is always reported.
      const bundled = path.join(__dirname, '..', 'engines', 'wordlists', 'common-paths.txt');
      let wordlist = env.PANGOLINE_FFUF_WORDLIST;
      let wordlistNote = 'operator wordlist';
      let wordCount = null;
      let tempWordlist = null;
      const countWords = (file) => fs.readFileSync(file, 'utf8').split('\n')
        .filter((w) => w.trim() && !w.trim().startsWith('#')).length;
      if (wordlist && fs.existsSync(wordlist)) {
        wordlist = path.resolve(wordlist);
        try {
          wordCount = fs.statSync(wordlist).size <= 16 * 1024 * 1024 ? countWords(wordlist) : null;
          wordlistNote = `operator wordlist (${wordCount == null ? 'count not determinable' : `${wordCount} words`}, PANGOLINE_FFUF_WORDLIST)`;
        } catch { wordlistNote = 'operator wordlist (PANGOLINE_FFUF_WORDLIST)'; }
      } else if (fs.existsSync(bundled)) {
        wordlist = bundled;
        wordCount = countWords(bundled);
        wordlistNote = `bundled SecLists common-paths wordlist (${wordCount} words)`;
      } else {
        wordlistNote = `built-in original ${FFUF_WORDLIST.length}-word fallback list (bundled wordlist missing)`;
        wordCount = FFUF_WORDLIST.length;
        tempWordlist = path.join(require('node:os').tmpdir(),
          `pangoline-ffuf-${crypto.randomBytes(6).toString('hex')}.txt`);
        fs.writeFileSync(tempWordlist, FFUF_WORDLIST.join('\n'));
        wordlist = tempWordlist;
      }
      try {
        const maxTimeSec = Math.max(5, Math.floor(timeoutMs / 1000) - 10);
        const { error, stdout } = await execEngine(bin, [
          '-u', `${finalUrl.origin}/FUZZ`, '-w', wordlist, '-json', '-s',
          '-rate', String(ENGINE_RATE_LIMITS.ffuf), '-t', '20',
          '-timeout', '5', '-maxtime', String(maxTimeSec),
          '-mc', '200,401,403,405', '-ac',
        ], timeoutMs, { maxBuffer: 16 * 1024 * 1024 });
        const hits = [];
        const seenHits = new Set();
        for (const line of stdout.split('\n').slice(0, 5000)) {
          if (!line.trim()) continue;
          try {
            const parsed = JSON.parse(line);
            let word = parsed.input && parsed.input.FUZZ;
            if (word) {
              const decoded = Buffer.from(String(word), 'base64').toString('utf8');
              if (/^[A-Za-z0-9._/-]+$/.test(decoded)) word = decoded;
              const hit = `/${String(word).replace(/^\/+/, '').slice(0, 80)} -> ${parsed.status}`;
              if (!seenHits.has(hit)) { seenHits.add(hit); hits.push(hit); }
            }
          } catch { /* non-JSON line */ }
        }
        const sensitiveHit = hits.some((h) => /\/(debug|backup|config|private|internal|metrics|adminer|phpmyadmin|console|terminal|shell|database|logs|audit|setup|install|\.env|\.git)/.test(h));
        const partial = timedOut(error);
        const ffufRun = partial ? null : wordCount;
        return [sensitiveHit ? 'finding' : partial ? 'inconclusive' : 'blocked',
          `engine:ffuf ran (${wordlistNote}, rate ${ENGINE_RATE_LIMITS.ffuf}/s, autocalibrate): `
          + `${ffufRun == null ? 'paths tried not counted (partial or word count unknown)' : `${ffufRun} path(s) tried`}, `
          + `${hits.length} hit(s)${hits.length ? `: ${hits.slice(0, 15).join(', ')}${hits.length > 15 ? `, +${hits.length - 15} more` : ''}` : ''}${partial ? ' (timed out, partial)' : ''}`,
          makeEngineStats('ffuf', {
            ran: true, run: ffufRun, matched: hits.length,
            blocked: blockedOf(ffufRun, hits.length),
            partial, counted: ffufRun != null,
            note: wordCount == null
              ? 'word count not determinable, not counted'
              : partial
                ? `${wordCount} words in wordlist; timed out partial, paths tried not counted`
                : `${wordCount} words in wordlist`,
          })];
      } finally {
        if (tempWordlist) { try { fs.rmSync(tempWordlist, { force: true }); } catch { /* tmp */ } }
      }
    },
    async nuclei(bin, timeoutMs) {
      const resolved = resolveNucleiTemplates(ctx);
      if (!resolved) {
        return ['inconclusive',
          'engine:nuclei binary detected but no templates configured (PANGOLINE_NUCLEI_TEMPLATES), not run; built-in checks are not a Nuclei template run',
          notRunStats('nuclei', 'not run: no templates configured')];
      }
      if (resolved.missing) {
        return ['inconclusive',
          'engine:nuclei templates configured (PANGOLINE_NUCLEI_TEMPLATES) but the path does not exist, not run; built-in checks are not a Nuclei template run',
          notRunStats('nuclei', 'not run: templates path does not exist')];
      }
      const tpl = countNucleiTemplatesFiltered(resolved.entries, {
        tags: engineOptions.nucleiTags,
        excludeTags: engineOptions.nucleiExcludeTags,
        severity: engineOptions.nucleiSeverity,
      });
      const filterNote = [
        engineOptions.nucleiTags.length ? `tags=${engineOptions.nucleiTags.join(',')}` : null,
        engineOptions.nucleiExcludeTags.length ? `exclude-tags=${engineOptions.nucleiExcludeTags.join(',')}` : null,
        engineOptions.nucleiSeverity.length ? `severity=${engineOptions.nucleiSeverity.join(',')}` : null,
      ].filter(Boolean).join(' ') || 'no tag/severity filter (all severities)';
      const templateCount = tpl ? tpl.total : null;
      const { error, stdout } = await execEngine(bin, [
        '-u', finalUrl.toString(), '-t', resolved.entries.join(','),
        '-jsonl', '-silent', '-duc', '-ni',
        '-rl', String(ENGINE_RATE_LIMITS.nuclei),
        '-c', String(ENGINE_RATE_LIMITS.nucleiConcurrency),
        // -nmhe: never silently skip the host after errors; a run
        // that cannot finish must time out partial, not fake done.
        '-nmhe', '-timeout', '5', '-retries', '0',
        '-etags', [...NUCLEI_EXCLUDED_TAGS, ...engineOptions.nucleiExcludeTags].join(','),
        ...(engineOptions.nucleiTags.length ? ['-tags', engineOptions.nucleiTags.join(',')] : []),
        ...(engineOptions.nucleiSeverity.length ? ['-severity', engineOptions.nucleiSeverity.join(',')] : []),
      ], timeoutMs, { maxBuffer: 16 * 1024 * 1024 });
      const { findings, rawCount, duplicates } = parseNucleiOutput(stdout);
      const treeNote = resolved.fullTree
        ? 'full http template tree'
        : 'operator-configured template tree (not labelled the full library)';
      const counts = emitEngineFindings('nuclei', findings, (finding) => result(
        `engine:nuclei:${finding.templateId.replace(/[^A-Za-z0-9._-]+/g, '-')}${enginePathSuffix(finding.path)}`,
        'external-engine', `Nuclei: ${finding.name}`, 'finding', finding.severity,
        `engine:nuclei actually ran (${treeNote}, rate ${ENGINE_RATE_LIMITS.nuclei}/s, concurrency ${ENGINE_RATE_LIMITS.nucleiConcurrency}, `
        + `intrusive/dos/fuzz tags excluded): template ${finding.templateId} `
        + `matched ${finding.path} (body not stored)`,
        'Review the Nuclei template finding and remediate the matched surface.', 'engine'));
      // Templates run = eligible (tree minus excluded tags) only
      // when the scan completed; timed out / truncated / spawn
      // error is partial with run=null, never the eligible count.
      const truncated = error && error.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER';
      const partial = timedOut(error) || truncated
        || (error && typeof error.code === 'string');
      const matchedTemplates = distinctCount(findings, 'templateId');
      const nucleiRun = !partial && tpl ? tpl.eligible : null;
      const nucleiBlocked = blockedOf(nucleiRun, matchedTemplates);
      return [findings.length ? 'finding' : partial ? 'inconclusive' : 'blocked',
        `engine:nuclei ran ${treeNote} (${resolved.source}) at ${ENGINE_RATE_LIMITS.nuclei} req/s, concurrency ${ENGINE_RATE_LIMITS.nucleiConcurrency}, `
        + `excluding intrusive/dos/fuzz tags, ${filterNote}: `
        + (templateCount == null
          ? 'template count not determinable; '
          : `${templateCount} template file(s) in tree, ${tpl.excluded} filtered out, ${tpl.eligible} eligible; `)
        + (nucleiRun == null
          ? `templates run not counted (partial), ${matchedTemplates} template(s) matched so far; `
          : `${nucleiRun} templates run, ${matchedTemplates} matched, ${nucleiBlocked} blocked/no match; `)
        + `${rawCount} raw match(es) deduped by template-id+matched path to `
        + `${findings.length} finding(s)${duplicates ? ` (${duplicates} duplicate match(es) collapsed)` : ''}`
        + `${dedupeNote(counts)}${timedOut(error) ? ' (timed out, partial — summary inconclusive unless findings above)' : ''}`
        + `${truncated ? ' (output truncated, partial)' : ''}`,
        makeEngineStats('nuclei', {
          ran: true, run: nucleiRun, matched: matchedTemplates,
          blocked: nucleiBlocked, partial, counted: nucleiRun != null,
          note: tpl
            ? `${tpl.total} template files in tree, ${tpl.excluded} filtered out `
              + `(intrusive/dos/fuzz + ${filterNote}), ${tpl.eligible} eligible`
              + (partial ? '; partial, templates run not counted' : '; completed')
            : 'template count not determinable, not counted',
        })];
    },
    async dalfox(bin, timeoutMs) {
      const scanTimeoutSec = Math.max(5, Math.min(150, Math.floor(timeoutMs / 1000) - 15));
      const { error, stdout, stderr } = await execEngine(bin, [
        'scan', paramUrl, '--silence', '--format', 'jsonl', '--timeout', '5',
        '--scan-timeout', String(scanTimeoutSec), '--delay', '20', '--workers', '10',
        '--skip-mining', '--no-color',
      ], timeoutMs);
      const out = `${stdout}\n${stderr}`;
      let pocLines = 0;
      for (const line of out.split('\n')) {
        if (/\[V\]|\[R\]/.test(line)) { pocLines += 1; continue; }
        try {
          const parsed = JSON.parse(line);
          const type = parsed.type || parsed.finding_type || parsed.severity;
          if (type && /^(v|r|vulnerable|reflected)$/i.test(String(type))) pocLines += 1;
        } catch { /* not JSON */ }
      }
      const vuln = pocLines > 0;
      const dalfoxNote = 'one parameter test; payload count not exposed, not claimed';
      if (timedOut(error) && !pocLines) {
        return ['inconclusive', `engine:dalfox timed out on ${paramLabel} (partial, no verdict)`,
          makeEngineStats('dalfox', { ran: true, partial: true, note: dalfoxNote })];
      }
      return [vuln || pocLines ? 'finding' : 'blocked',
        `engine:dalfox ran on ${paramLabel} (workers 10, delay 20ms): ${pocLines} POC line(s)${vuln ? ', XSS reported' : ', no XSS reported'}`,
        makeEngineStats('dalfox', {
          ran: true, run: 1, matched: vuln ? 1 : 0,
          blocked: vuln ? 0 : 1, counted: true, note: dalfoxNote,
        })];
    },
    async sqlmap(bin, timeoutMs) {
      // Every discovered parameter (bounded), level/risk/dbms from
      // engineOptions (defaults level 3, risk 2 — deep, not the old
      // level1/risk1 one-param). Per-parameter verdicts + injection
      // point detail (type/title/DBMS names only).
      const targets = injectionTargets.length ? injectionTargets
        : [{ url: finalUrl, param: null }];
      const perTargetMs = Math.max(20000, Math.floor(timeoutMs / targets.length));
      const rows = [];
      let anyPartial = false;
      for (const target of targets) {
        const label = `${target.url.pathname}?${target.param || '(none)'}`;
        const { error, stdout, stderr } = await execEngine(bin, [
          '-u', target.url.toString(), ...(target.param ? ['-p', target.param] : []),
          '--batch', `--level=${engineOptions.sqlmapLevel}`,
          `--risk=${engineOptions.sqlmapRisk}`,
          '--technique=BEUST', '--threads=4',
          ...(engineOptions.sqlmapDbms ? [`--dbms=${engineOptions.sqlmapDbms}`] : []),
          '--timeout=5', '--retries=0', '--flush-session', '--disable-coloring',
          '--answers=follow=N', '--smart',
        ], perTargetMs);
        const out = `${stdout}\n${stderr}`;
        const detail = parseSqlmapDetail(out);
        const vulnerable = /is vulnerable|appears to be.*injectable/i.test(out) || detail.points.length > 0;
        const notInjectable = /all tested parameters do not appear to be injectable|not injectable/i.test(out);
        if (timedOut(error) && !vulnerable && !notInjectable) anyPartial = true;
        rows.push({ label, vulnerable, notInjectable, detail,
          partial: timedOut(error) && !vulnerable && !notInjectable });
      }
      const vulnRows = rows.filter((r) => r.vulnerable);
      const cleanRows = rows.filter((r) => !r.vulnerable && r.notInjectable);
      const unknownRows = rows.filter((r) => !r.vulnerable && !r.notInjectable);
      const detailNote = vulnRows.map((r) => `${r.label}: `
        + (r.detail.points.map((pt) => [pt.type, pt.title].filter(Boolean).join(' / ') || 'injectable').join('; ')
          || 'injectable')
        + (r.detail.dbms ? `, DBMS ${r.detail.dbms}` : '')).join(' | ');
      const note = `${rows.length} parameter test(s), level ${engineOptions.sqlmapLevel}, risk ${engineOptions.sqlmapRisk}`
        + `${engineOptions.sqlmapDbms ? `, dbms=${engineOptions.sqlmapDbms}` : ', dbms auto-detect'}`
        + (anyPartial ? '; partial (timeout on at least one parameter)' : '');
      const status = vulnRows.length ? 'finding'
        : unknownRows.length ? 'inconclusive' : 'blocked';
      return [status,
        `engine:sqlmap ran on ${rows.length} parameter(s) (${rows.map((r) => r.label).join(', ')}) `
        + `(level ${engineOptions.sqlmapLevel}, risk ${engineOptions.sqlmapRisk}, technique BEUST`
        + `${engineOptions.sqlmapDbms ? `, dbms=${engineOptions.sqlmapDbms}` : ''}, separate GPL process): `
        + `${vulnRows.length} injectable, ${cleanRows.length} not injectable, ${unknownRows.length} no clear verdict`
        + (detailNote ? `; injection point(s): ${detailNote}` : ''),
        makeEngineStats('sqlmap', {
          ran: true, run: rows.length, matched: vulnRows.length,
          blocked: anyPartial ? null : cleanRows.length,
          partial: anyPartial, counted: true, note,
        })];
    },
    async commix(bin, timeoutMs) {
      const targets = injectionTargets.length ? injectionTargets
        : [{ url: finalUrl, param: null }];
      const perTargetMs = Math.max(20000, Math.floor(timeoutMs / targets.length));
      const rows = [];
      let anyPartial = false;
      for (const target of targets) {
        const label = `${target.url.pathname}?${target.param || '(none)'}`;
        const { error, stdout, stderr } = await execEngine(bin, [
          `--url=${target.url.toString()}`, ...(target.param ? ['-p', target.param] : []),
          '--batch', `--level=${engineOptions.commixLevel}`,
          '--timeout=5', '--retries=0', '--delay=0.02',
          '--flush-session',
        ], perTargetMs);
        const out = `${stdout}\n${stderr}`;
        const vulnerable = (/is vulnerable|command injection.*found|injection point/i.test(out)
          && !/not vulnerable|no injection/i.test(out));
        const clean = /not vulnerable|no.*injection.*found|does not seem to be injectable/i.test(out);
        if (timedOut(error) && !vulnerable && !clean) anyPartial = true;
        rows.push({ label, vulnerable, clean });
      }
      const vulnRows = rows.filter((r) => r.vulnerable);
      const cleanRows = rows.filter((r) => !r.vulnerable && r.clean);
      const unknownRows = rows.filter((r) => !r.vulnerable && !r.clean);
      const note = `${rows.length} parameter test(s), level ${engineOptions.commixLevel}`
        + (anyPartial ? '; partial (timeout on at least one parameter)' : '');
      return [vulnRows.length ? 'finding' : unknownRows.length ? 'inconclusive' : 'blocked',
        `engine:commix ran on ${rows.length} parameter(s) (${rows.map((r) => r.label).join(', ')}) `
        + `(level ${engineOptions.commixLevel}, separate GPL process): `
        + `${vulnRows.length} command-injectable${vulnRows.length ? ` (${vulnRows.map((r) => r.label).join(', ')})` : ''}, `
        + `${cleanRows.length} clean, ${unknownRows.length} no clear verdict`,
        makeEngineStats('commix', {
          ran: true, run: rows.length, matched: vulnRows.length,
          blocked: anyPartial ? null : cleanRows.length,
          partial: anyPartial, counted: true, note,
        })];
    },
    async nikto(bin, timeoutMs) {
      const maxTimeSec = Math.max(5, Math.min(200, Math.floor(timeoutMs / 1000) - 20));
      const { error, stdout, stderr } = await execEngine(bin, [
        '-h', finalUrl.toString(), '-nointeractive', '-maxtime', `${maxTimeSec}s`,
        '-timeout', '5', '-Pause', '0', '-Tuning', '123bde',
        '-Display', 'S',
      ], timeoutMs);
      const out = `${stdout}\n${stderr}`;
      const { findingLines, itemsChecked, matched, sample } =
        parseNiktoOutput(out);
      if (!out.trim()) {
        return ['inconclusive', `engine:nikto produced no output${timedOut(error) ? ' (timed out)' : ''}`,
          makeEngineStats('nikto', { ran: true, partial: timedOut(error),
            note: 'no output; item count not exposed, not counted' })];
      }
      // Evidence carries counts + first path-like tokens only.
      // Nikto's own summary ("N items checked: ...") is the run
      // count when present. A timed-out / maxtime-stopped scan is
      // partial: the parsed count is counted, blocked is not
      // claimed. No summary line = count not exposed, not counted.
      // Informational/summary "+ " lines are not findings (see
      // parseNiktoOutput); matched never drops below nikto's own
      // reported item count.
      const niktoPartial = timedOut(error)
        || /maximum execution time|maxtime.*reached/i.test(out);
      return [matched ? 'finding' : timedOut(error) ? 'inconclusive' : 'blocked',
        `engine:nikto ran (separate GPL process, tuning 123bde, maxtime ${maxTimeSec}s): `
        + `${itemsChecked == null ? 'items checked not exposed' : `${itemsChecked} items checked`}, `
        + `${matched} item(s)${sample.length ? `, e.g. ${sample.join(', ')}` : ''}${timedOut(error) ? ' (timed out, partial — summary inconclusive unless items above)' : ''}`,
        makeEngineStats('nikto', {
          ran: true, run: itemsChecked, matched,
          blocked: niktoPartial ? null : blockedOf(itemsChecked, matched),
          partial: niktoPartial, counted: itemsChecked != null,
          note: itemsChecked == null
            ? 'item count not exposed by nikto output, not counted'
            : niktoPartial ? 'partial scan; blocked not claimed' : 'items checked reported by nikto',
        })];
    },
    async zap(bin, timeoutMs) {
      // Automation Framework plan (not -quickurl): context scoped
      // to the authorised origin, spider, passive wait, active
      // scan with explicit policy strength/threshold, json report.
      // Authenticated when a test-account session succeeded: its
      // cookie/bearer is injected via replacer in the tmp plan
      // (deleted with workdir; password never written).
      const session = (surface.sessions || []).find((x) => x.ok
        && ((x.jar && x.jar.size) || x.bearer));
      const authHeaders = [];
      if (session) {
        if (session.jar && session.jar.size) authHeaders.push(['Cookie', jarHeader(session.jar)]);
        if (session.bearer) authHeaders.push(['Authorization', `Bearer ${session.bearer}`]);
      }
      const ipv4Target = /^(\d+\.\d+\.\d+\.\d+|localhost)$/i.test(finalUrl.hostname);
      const maxMinutes = Math.max(2, Math.floor(timeoutMs / 60000) - 1);
      const { error, files } = await execEngine(bin, (workDir) => {
        fs.writeFileSync(path.join(workDir, 'plan.yaml'), buildZapPlan({
          target: finalUrl.toString(), authHeaders,
          policy: engineOptions.zapPolicy, maxMinutes, reportDir: workDir,
        }));
        return ['-cmd', '-dir', path.join(workDir, 'zap-home'),
          '-autorun', path.join(workDir, 'plan.yaml')];
      }, timeoutMs, {
        keepFiles: ['report.json'], maxBuffer: 8 * 1024 * 1024,
        extraEnv: ipv4Target
          ? { JAVA_TOOL_OPTIONS: '-Djava.net.preferIPv4Stack=true' } : {},
      });
      const reportText = files['report.json'];
      const authNote = session
        ? `authenticated as test account ${session.label} (session injected, password not stored)`
        : 'unauthenticated (no test-account session)';
      const zapNote = `automation plan, policy ${engineOptions.zapPolicy}, ${authNote}; rule count not exposed by ZAP report, not counted`;
      if (reportText == null) {
        return ['inconclusive',
          `engine:zap ran automation plan (spider + active scan, policy ${engineOptions.zapPolicy}, ${authNote}) but produced no report.json`
          + `${timedOut(error) ? ' (timed out)' : ''}; no verdict, not faked`,
          makeEngineStats('zap', { ran: true, partial: timedOut(error), note: zapNote })];
      }
      const parsed = parseZapReport(reportText);
      if (!parsed) {
        return ['inconclusive',
          `engine:zap ran automation plan (policy ${engineOptions.zapPolicy}, ${authNote}) but report.json was not parseable`
          + `${timedOut(error) ? ' (timed out)' : ''}; no verdict, not faked`,
          makeEngineStats('zap', { ran: true, partial: timedOut(error), note: zapNote })];
      }
      const { findings, rawCount, duplicates } = parsed;
      const counts = emitEngineFindings('zap', findings, (finding) => result(
        `engine:zap:${finding.pluginId.replace(/[^A-Za-z0-9._-]+/g, '-')}${enginePathSuffix(finding.path)}`,
        'external-engine', `ZAP: ${finding.name}`, 'finding', finding.severity,
        `engine:zap actually ran (automation plan active scan, policy ${engineOptions.zapPolicy}, ${authNote}, separate Apache-2.0 process): `
        + `plugin ${finding.pluginId} alert on ${finding.path} (alert body not stored)`,
        'Review the ZAP alert and remediate the matched surface.', 'engine'));
      const status = timedOut(error) ? 'inconclusive'
        : findings.length ? 'finding' : 'blocked';
      return [status,
        `engine:zap ran automation plan (spider + passive + active scan, policy ${engineOptions.zapPolicy}, ${authNote}, `
        + `separate Apache-2.0 process): ${rawCount} alert instance(s) deduped by `
        + `pluginid+URL path to ${findings.length} finding(s)`
        + `${duplicates ? ` (${duplicates} duplicate instance(s) collapsed)` : ''}`
        + `${dedupeNote(counts)}; rule count not exposed, not counted in total`
        + `${timedOut(error) ? ' (timed out, partial — summary inconclusive)' : ''}`,
        makeEngineStats('zap', {
          ran: true, matched: findings.length,
          partial: timedOut(error), note: zapNote,
        })];
    },
    async nmap(bin, timeoutMs) {
      // Service/version + safe default scripts on the authorised
      // host only. TCP connect scan (-sT, no raw-socket privilege
      // needed in container), top ports bounded, XML parsed.
      // Finding = open port other than the target web port(s).
      const host = finalUrl.hostname;
      const webPorts = new Set([Number(finalUrl.port)
        || (finalUrl.protocol === 'https:' ? 443 : 80), 80, 443]);
      const { error, files } = await execEngine(bin, (workDir) => [
        '-sT', '-sV', '--version-intensity', '5',
        '-sC', '--script', 'banner,http-title,ssl-cert',
        '--top-ports', String(engineOptions.nmapTopPorts),
        '-T4', '--max-retries', '1', '--host-timeout',
        `${Math.max(30, Math.floor(timeoutMs / 1000) - 10)}s`,
        '-oX', path.join(workDir, 'nmap.xml'), '-oN', '-',
        host,
      ], timeoutMs, { keepFiles: ['nmap.xml'], maxBuffer: 8 * 1024 * 1024 });
      const parsed = parseNmapXml(files['nmap.xml']);
      if (!parsed) {
        return ['inconclusive',
          `engine:nmap ran service/version+safe-script scan on ${host} (top ${engineOptions.nmapTopPorts} ports) but produced no parseable XML`
          + `${timedOut(error) ? ' (timed out)' : ''}; no verdict, not faked`,
          makeEngineStats('nmap', { ran: true, partial: timedOut(error),
            note: `top ${engineOptions.nmapTopPorts} ports; no XML, not counted` })];
      }
      const unexpected = parsed.open.filter((p) => !webPorts.has(p.port));
      const openNote = parsed.open.map((p) => `${p.port}/${p.protocol} ${p.service}`
        + `${p.product ? ` ${p.product}` : ''}${p.version ? ` ${p.version}` : ''}`
        + `${p.scripts.length ? ` [scripts: ${p.scripts.join(',')}]` : ''}`).join('; ');
      const partial = timedOut(error);
      return [unexpected.length ? 'finding' : partial ? 'inconclusive' : 'blocked',
        `engine:nmap ran service/version+safe-script scan on ${host} `
        + `(top ${engineOptions.nmapTopPorts} ports, -sT -sV -sC banner/http-title/ssl-cert): `
        + `${parsed.ports.length} port(s) reported, ${parsed.open.length} open`
        + `${openNote ? `: ${openNote}` : ''}`
        + `${unexpected.length ? `; unexpected open port(s) beyond web: ${unexpected.map((p) => p.port).join(', ')}` : '; no unexpected open ports'}`
        + `${partial ? ' (timed out, partial)' : ''}`,
        makeEngineStats('nmap', {
          ran: true, run: partial ? null : engineOptions.nmapTopPorts,
          matched: unexpected.length,
          blocked: partial ? null : engineOptions.nmapTopPorts - unexpected.length,
          partial, counted: !partial,
          note: `top ${engineOptions.nmapTopPorts} ports, ${parsed.open.length} open, ${unexpected.length} unexpected`,
        })];
    },
  };

  const enginePhase = (index, elapsedMs = 0) => {
    if (!ctx.onPhase) return;
    const mins = Math.floor(elapsedMs / 60000);
    ctx.onPhase(`engine-${index + 1}-of-${EXTERNAL_ENGINES.length}`
      + (mins > 0 ? `-${mins}m` : ''));
  };
  for (let engineIndex = 0; engineIndex < EXTERNAL_ENGINES.length; engineIndex += 1) {
    const [tool, envName, names] = EXTERNAL_ENGINES[engineIndex];
    const id = `engine:${tool}`;
    // Show which engine is running (and, via the heartbeat below,
    // for how long) instead of sitting on the abuse-limits phase
    // with a frozen row count for minutes.
    enginePhase(engineIndex);
    const detected = detectEngineBin(ctx, envName, names);
    if (!detected.bin) {
      deep(id, 'inconclusive',
        `engine:${tool} absent (${detected.source}); set ${envName} to run it as a separate process — not run, not faked`,
        notRunStats(tool, 'not run: engine absent'));
      continue;
    }
    const remaining = engineDeadline - Date.now();
    if (remaining < 5000) {
      deep(id, 'inconclusive',
        `engine:${tool} detected (${detected.source}) but skipped: external-engine time budget reached`,
        notRunStats(tool, 'not run: external-engine time budget reached'));
      continue;
    }
    const engineStarted = Date.now();
    const heartbeat = ctx.onPhase ? setInterval(
      () => enginePhase(engineIndex, Date.now() - engineStarted), 15000) : null;
    if (heartbeat && heartbeat.unref) heartbeat.unref();
    try {
      const [status, evidence, stats] = await runners[tool](
        detected.bin, Math.min(ENGINE_TIMEOUTS_MS[tool], remaining));
      deep(id, status, `${evidence} [${detected.source}]`,
        stats || notRunStats(tool, 'not run'));
    } catch (e) {
      deep(id, 'inconclusive',
        `engine:${tool} failed to run (${String((e && e.code) || 'error').slice(0, 40)}) [${detected.source}]`,
        notRunStats(tool, 'failed to run'));
    } finally {
      if (heartbeat) clearInterval(heartbeat);
    }
  }
  if (ctx.onPhase) ctx.onPhase('abuse-limits');
}

// ---------- GitHub static scan ----------
const PLACEHOLDER = /example|placeholder|changeme|change-me|your[-_]|xxxx|test|dummy|sample|redacted|\$\{|process\.env|os\.environ/i;

const STATIC_RULES = [
  {
    id: 'static:secret-private-key', category: 'static-secrets', severity: 'critical',
    title: 'Private key committed in source',
    test: (path, text) => /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/.test(text),
    fix: 'Remove the key, rotate it, and load keys from a secret store.',
  },
  {
    id: 'static:secret-cloud-key', category: 'static-secrets', severity: 'critical',
    title: 'Cloud access key committed in source',
    test: (path, text) => /\bAKIA[0-9A-Z]{16}\b/.test(text)
      || /\bAIza[0-9A-Za-z_-]{35}\b/.test(text),
    fix: 'Remove and rotate the key; use short-lived workload credentials.',
  },
  {
    id: 'static:secret-vcs-token', category: 'static-secrets', severity: 'critical',
    title: 'GitHub/token credential committed in source',
    test: (path, text) => /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b/.test(text)
      || /\bgithub_pat_[A-Za-z0-9_]{40,}\b/.test(text)
      || /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/.test(text),
    fix: 'Remove and revoke the token; keep tokens in the secret store only.',
  },
  {
    id: 'static:secret-jwt', category: 'static-secrets', severity: 'high',
    title: 'JWT committed in source',
    test: (path, text) => /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/.test(text),
    fix: 'Remove the token; issue short-lived tokens at runtime.',
  },
  {
    id: 'static:secret-generic-assignment', category: 'static-secrets', severity: 'high',
    title: 'Hard-coded secret assignment',
    test: (path, text) => {
      const re = /(?:api[_-]?key|secret|password|passwd|access[_-]?token)\s*[:=]\s*['"]([^'"]{12,})['"]/gi;
      let m;
      while ((m = re.exec(text))) {
        if (!PLACEHOLDER.test(m[1])) return true;
      }
      return false;
    },
    fix: 'Move secrets to environment/secret-store injection; rotate exposed values.',
  },
  {
    id: 'static:env-file-committed', category: 'static-secrets', severity: 'high',
    title: '.env file committed',
    test: (path) => /(^|\/)\.env(\.[A-Za-z0-9_-]+)?$/.test(path)
      && !/\.(example|sample|template)$/.test(path),
    fix: 'Remove .env from the repo, rotate its values, commit .env.example only.',
  },
  {
    id: 'static:container-config', category: 'static-config', severity: 'medium',
    title: 'Container runs as root / unpinned / privileged / baked secret',
    relevant: (path) => /(^|\/)(Dockerfile[^/]*|docker-compose[^/]*\.ya?ml)$/i.test(path),
    test: (path, text) => /^\s*USER\s+root\b/im.test(text)
      || /^FROM\s+\S+:latest\b/im.test(text)
      || /privileged:\s*true/.test(text)
      || /^\s*ENV\s+\w*(SECRET|PASSWORD|TOKEN)\w*\s*=/im.test(text),
    fix: 'Run as a non-root user, pin image digests, drop privileged mode, inject secrets at runtime.',
  },
  {
    id: 'static:k8s-config', category: 'static-config', severity: 'medium',
    title: 'Kubernetes privileged/root/host-network configuration',
    relevant: (path) => /\.ya?ml$/i.test(path),
    test: (path, text) => /privileged:\s*true|runAsUser:\s*0\b|hostNetwork:\s*true|automountServiceAccountToken:\s*true/.test(text),
    fix: 'Drop privileged/root/hostNetwork; disable SA token automount unless needed.',
  },
  {
    id: 'static:cloud-config', category: 'static-config', severity: 'high',
    title: 'Cloud public bucket / open ingress / public database',
    relevant: (path) => /\.(tf|json|ya?ml)$/i.test(path),
    test: (path, text) => /acl\s*=\s*"public/.test(text)
      || /0\.0\.0\.0\/0/.test(text)
      || /publicly_accessible\s*=\s*true/.test(text)
      || /"Principal"\s*:\s*"\*"/.test(text),
    fix: 'Make buckets/databases private and scope ingress to named ranges.',
  },
  {
    id: 'static:tls-verify-off', category: 'static-code', severity: 'high',
    title: 'TLS certificate verification disabled',
    test: (path, text) => /rejectUnauthorized\s*:\s*false/.test(text)
      || /verify\s*=\s*False/.test(text)
      || /InsecureSkipVerify\s*:\s*true/.test(text)
      || /CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)/i.test(text),
    fix: 'Keep certificate verification on; pin or trust the real CA instead.',
  },
  {
    id: 'static:weak-crypto', category: 'static-code', severity: 'medium',
    title: 'Weak random / hash / cipher',
    test: (path, text) => /Math\.random\(\)|random\.random\(\)/.test(text)
      || /createHash\(\s*['"](?:md5|sha1)['"]\)|\bmd5\(|\bsha1\(/.test(text)
      || /\bDES\b|['"]ECB['"]/.test(text),
    fix: 'Use CSPRNGs, SHA-256+, and authenticated encryption (AES-GCM/ChaCha20-Poly1305).',
  },
  {
    id: 'static:dangerous-exec', category: 'static-code', severity: 'high',
    title: 'Dangerous code/command execution pattern',
    test: (path, text) => /\beval\s*\(|new Function\s*\(/.test(text)
      || /child_process[^;]*\bexec\s*\([^)]*\+/.test(text)
      || /os\.system\s*\(|shell\s*=\s*True/.test(text),
    fix: 'Remove eval/dynamic code; run commands with argument arrays, no shell.',
  },
  {
    id: 'static:sql-concat', category: 'static-code', severity: 'high',
    title: 'SQL built by string concatenation/interpolation',
    test: (path, text) => /\b(?:query|execute|raw)\s*\(\s*(?:`[^`]*\$\{|['"][^'"]*['"]\s*\+|f['"])/.test(text),
    fix: 'Use parameterised queries with bound values.',
  },
  {
    id: 'static:xss-sink', category: 'static-code', severity: 'medium',
    title: 'Unsafe HTML sink (innerHTML/document.write/dangerouslySetInnerHTML)',
    test: (path, text) => /\.innerHTML\s*=\s*[^;\n]*\+|document\.write\s*\(|dangerouslySetInnerHTML/.test(text),
    fix: 'Use textContent or a sanitiser; never inject unescaped HTML.',
  },
  {
    id: 'static:cors-wildcard', category: 'static-config', severity: 'medium',
    title: 'Wildcard CORS origin in code/config',
    test: (path, text) => /Access-Control-Allow-Origin['"]?\s*[:,]\s*['"]\*['"]/.test(text)
      || /origin\s*:\s*['"]\*['"]/.test(text)
      || /CORS_ALLOW_ALL_ORIGINS\s*=\s*True/.test(text),
    fix: 'Allow only named trusted origins.',
  },
  {
    id: 'static:supply-chain', category: 'static-dependencies', severity: 'high',
    title: 'Dependency install script / unpinned or insecure dependency source',
    relevant: (path) => /(^|\/)(package\.json|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|requirements[^/]*\.txt|Pipfile[^/]*)$/.test(path),
    test: (path, text) => /"postinstall"\s*:\s*"[^"]*(?:curl|wget)[^"]*\|[^"]*sh/.test(text)
      || /http:\/\/registry\./.test(text)
      || /"(?:[^"]+)"\s*:\s*"(?:\*|latest)"/.test(text)
      || /git\+http:\/\//.test(text),
    fix: 'Pin exact versions with a lockfile; no curl|sh install scripts; https registries only.',
  },
  {
    id: 'static:ci-unpinned', category: 'static-config', severity: 'medium',
    title: 'CI action unpinned or pull_request_target with head checkout',
    relevant: (path) => /\.github\/workflows\/[^/]+\.ya?ml$/.test(path),
    test: (path, text) => /uses:\s*\S+@(main|master)\b/.test(text)
      || (/pull_request_target/.test(text) && /head\.sha|head\.ref/.test(text)),
    fix: 'Pin actions to full commit SHAs; never check out PR head under pull_request_target.',
  },
  {
    id: 'static:mobile-config', category: 'static-config', severity: 'medium',
    title: 'Mobile backup/cleartext/exported-component configuration',
    relevant: (path) => /(AndroidManifest\.xml|\.plist|\.gradle|\.properties)$/i.test(path),
    test: (path, text) => /allowBackup\s*=\s*"true"|usesCleartextTraffic\s*=\s*"true"|NSAllowsArbitraryLoads|android:exported\s*=\s*"true"/.test(text),
    fix: 'Disable backup/cleartext; export only components that must be public.',
  },
  {
    id: 'static:backdoor-shell-file', category: 'static-backdoor', severity: 'critical',
    title: 'Webshell / backdoor filename in repo',
    test: (path) => /(^|\/)(shell|cmd|c99|r57|wso|alfa|b374k|backdoor|webshell|filemanager|fm)\.(php|aspx|jsp|jspx)$/i.test(path)
      || /(^|\/)(uploads?|public|images|tmp)\/[^/]+\.(php|aspx|jsp|jspx|phtml)$/i.test(path),
    fix: 'Remove the shell, rotate secrets, audit upload/deploy history for entry point.',
  },
  {
    id: 'static:backdoor-eval-request', category: 'static-backdoor', severity: 'critical',
    title: 'Eval/exec of request input (backdoor pattern)',
    test: (path, text) => /\b(eval|assert|create_function|preg_replace\s*\([^)]*\/e)\s*\([^)]*\$_(GET|POST|REQUEST|COOKIE)/.test(text)
      || /\b(eval|exec)\s*\([^)]*(req\.|request\.|input|params|query|body)/.test(text)
      || /system\s*\([^)]*\$_(GET|POST|REQUEST)/.test(text),
    fix: 'Delete the backdoor code path; never eval/exec request input.',
  },
  {
    id: 'static:backdoor-decode-chain', category: 'static-backdoor', severity: 'critical',
    title: 'Decode-and-execute chain (base64/hex/gzip into eval)',
    test: (path, text) => /\b(eval|assert|create_function)\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin|convert_uudecode)/.test(text)
      || /\b(eval|Function)\s*\([^)]*(atob|Buffer\.from\([^)]*base64)/.test(text)
      || /exec\s*\(\s*base64\.b64decode/.test(text),
    fix: 'Remove obfuscated decode-exec code; treat as compromise until proven otherwise.',
  },
  {
    id: 'static:backdoor-reverse-shell', category: 'static-backdoor', severity: 'critical',
    title: 'Reverse-shell pattern',
    test: (path, text) => /\/dev\/tcp\/|nc\s+-[a-z]*e\b|bash\s+-i\s+>&|socket\.socket\([^)]*\)[^;]*connect\(|fsockopen\s*\([^)]*\)[^;]*fputs/i.test(text)
      || /child_process[^;]*(net\.connect|createConnection)/.test(text),
    fix: 'Remove reverse-shell code, isolate host, rotate credentials, review egress logs.',
  },
  {
    id: 'static:backdoor-hardcoded-account', category: 'static-backdoor', severity: 'critical',
    title: 'Hard-coded backdoor account / master password',
    test: (path, text) => /(backdoor|master[_-]?password|superadmin|god[_-]?mode|bypass[_-]?password)/i.test(text)
      || /(username|user|login)\s*===?\s*['"](admin|root|support|backdoor)['"]\s*&&[^;]*(password|pass)\s*===?\s*['"][^'"]+['"]/.test(text),
    fix: 'Remove hard-coded accounts/passwords; use managed admin accounts with MFA.',
  },
  {
    id: 'static:backdoor-auth-bypass', category: 'static-backdoor', severity: 'critical',
    title: 'Auth-bypass condition (magic param/header/cookie)',
    test: (path, text) => /(if|&&|\|\|)[^;{]*(debug|backdoor|bypass|test[_-]?mode|magic|secret[_-]?key)\s*===?\s*['"][^'"]+['"][^;{]*(admin|auth|session|login|isAdmin|role)/i.test(text)
      || /\$_(GET|POST|COOKIE|HEADER)[^;]*(debug|backdoor|bypass)[^;]*(admin|auth|session)/i.test(text),
    fix: 'Remove magic-parameter/header auth bypasses entirely.',
  },
  {
    id: 'static:backdoor-cron-persistence', category: 'static-backdoor', severity: 'high',
    title: 'Cron / scheduled-task persistence',
    // Same line only: a README/jobs doc mentioning cron in one
    // place and node in another is not persistence.
    relevant: (path) => /\.(sh|bash|js|mjs|cjs|ts|tsx|py|php|rb|pl|ya?ml|toml|service|timer)$/i.test(path)
      || /(^|\/)(crontab|Dockerfile[^/]*)$/i.test(path),
    test: (path, text) => String(text).split('\n').some((line) =>
      /(crontab|\/etc\/cron|schtasks|systemd.*timer|@reboot|@every)/i.test(line)
      && /(curl|wget|bash|sh\s|python|node|nc\s|\/tmp\/)/i.test(line)),
    fix: 'Remove unauthorised cron/timer persistence; allow-list scheduled jobs in code review.',
  },
  {
    id: 'static:backdoor-miner', category: 'static-backdoor', severity: 'high',
    title: 'Crypto-miner pattern',
    test: (path, text) => /(xmrig|stratum\+tcp|coinhive|cryptonight|minerd|pool\.minexmr|nicehash)/i.test(text),
    fix: 'Remove miner, audit CPU/egress, rotate credentials.',
  },
  {
    id: 'static:backdoor-suspicious-outbound', category: 'static-backdoor', severity: 'high',
    title: 'Suspicious outbound fetch-and-run / exfiltration',
    test: (path, text) => /(curl|wget|fetch|axios\.get|requests\.get)\s*\([^)]*https?:\/\/[^)]*\)[^;]*(eval|exec|system|shell|writeFile|fwrite)/i.test(text)
      || /(curl|wget)[^\n]*\|\s*(sh|bash)/.test(text),
    fix: 'Remove fetch-and-run code; pin and verify any remote artefact.',
  },
  {
    id: 'static:backdoor-obfuscated', category: 'static-backdoor', severity: 'high',
    title: 'Obfuscated executable file (long encoded blob)',
    relevant: (path) => /\.(php|js|py|rb|pl|aspx|jsp)$/i.test(path),
    test: (path, text) => /[A-Za-z0-9+/=]{800,}/.test(text) && /(eval|exec|base64|decode|Function|system)/i.test(text),
    fix: 'Deobfuscate or delete; legitimate code should be readable and reviewed.',
  },
  {
    id: 'static:backdoor-persistence-hook', category: 'static-backdoor', severity: 'high',
    title: 'Persistence hook (auto_prepend / plugin / startup injection)',
    test: (path, text) => /(auto_prepend_file|auto_append_file|LD_PRELOAD|wp-content\/mu-plugins|sitecustomize|usercustomize|\.pth\b)/i.test(text)
      && /(eval|exec|curl|wget|base64|socket|shell)/i.test(text),
    fix: 'Remove persistence hooks; allow-list startup code.',
  },
  {
    id: 'static:backdoor-upload-executable', category: 'static-backdoor', severity: 'high',
    title: 'Upload handling allows executable / no type check',
    test: (path, text) => /(move_uploaded_file|multer|busboy|formidable|upload)/i.test(text)
      && /(originalname|filename|\$_FILES)/.test(text)
      && !/(mimetype|extension|allowlist|whitelist|fileFilter|extname)/i.test(text),
    fix: 'Allow-list upload types by content, random names, store outside web root, no execute.',
  },

];

// Deep static rules: taint source->sink + SAST/config/dependency shapes
const TAINT_SOURCE = /(req\.|request\.|\$_(GET|POST|REQUEST|COOKIE|FILES)|params\.|body\.|query\.|input\.|args\.|form\.|headers\.)/;
function taintTest(sinkRe) { return (path, text) => { const lines=String(text).split('\n'); for(let i=0;i<lines.length;i++){ if(sinkRe.test(lines[i]) && !(/\$\d|%s|\?/.test(lines[i]) && !/(\+|\$\{|f['"])/.test(lines[i]))){ const win=lines.slice(Math.max(0,i-3),i+1).join('\n'); if(TAINT_SOURCE.test(win)) return true; } } return false; }; }
const DEEP_STATIC_TUPLES = [["sqli-taint", "static-injection", "critical", "SQL injection: request input reaches query", "TAINT:(query|execute|raw|prepare)\\s*\\(", "Parameterise queries; never build SQL from request input."], ["nosql-taint", "static-injection", "high", "NoSQL injection: request object reaches query", "TAINT:(find|findOne|aggregate|updateOne|deleteOne)\\s*\\(\\s*(req\\.|request\\.|params|body)", "Validate types; reject operator objects ($where/$gt) from clients."], ["ldap-injection", "static-injection", "high", "LDAP injection shape", "TAINT:(search|bind)\\s*\\([^)]*(filter|dn)", "Escape LDAP filter values."], ["xpath-injection", "static-injection", "high", "XPath injection shape", "TAINT:(xpath|evaluate|selectNodes)\\s*\\(", "Use parameterised XPath variables."], ["ssti-taint", "static-injection", "critical", "Template injection: request input rendered as template", "TAINT:(render_template_string|Template\\s*\\(|compile\\s*\\(|renderString)", "Never render client input as a template."], ["command-taint", "static-injection", "critical", "Command injection: request input reaches shell", "TAINT:(exec\\s*\\(|execSync|system\\s*\\(|popen|shell_exec|Runtime\\.exec|ProcessBuilder)", "Use argument arrays, allow-list commands."], ["code-eval-taint", "static-injection", "critical", "Code execution of request input", "TAINT:(eval|Function|exec|compile)\\s*\\(", "Remove eval of client input."], ["log-injection", "static-injection", "medium", "Log injection / forged log lines", "TAINT:(log|logger|console\\.log)\\w*\\s*\\(", "Strip CR/LF from logged client input."], ["header-injection", "static-injection", "high", "Response header injection shape", "TAINT:(setHeader|header\\s*\\(|headers\\[)", "Validate header values; reject CR/LF."], ["csv-formula", "static-injection", "medium", "CSV formula injection in export", "(csv|export)[^\\n]{0,80}(req\\.|request\\.|body|params)", "Prefix cells starting =,+,-,@ with a quote."], ["xxe", "static-injection", "high", "XML external entities enabled", "(resolve_entities\\s*=\\s*True|XMLParser\\([^)]*resolve|DocumentBuilderFactory(?![^\\n]*disallow)|libxml_disable_entity_loader\\s*\\(\\s*false|simplexml_load)", "Disable DTD/external entities in XML parsers."], ["deser-pickle", "static-deserialization", "critical", "Unsafe deserialization: pickle/marshal", "(pickle\\.loads|marshal\\.loads|dill\\.loads)", "Use JSON; never unpickle untrusted data."], ["deser-yaml", "static-deserialization", "high", "Unsafe YAML load", "yaml\\.load\\s*\\((?![^)]*SafeLoader)", "Use yaml.safe_load."], ["deser-java", "static-deserialization", "critical", "Java native deserialization", "(ObjectInputStream|readObject\\s*\\()", "Use a data format; filter classes if unavoidable."], ["deser-php", "static-deserialization", "critical", "PHP unserialize of data", "unserialize\\s*\\(", "Use json_decode; sign serialised state."], ["deser-ruby", "static-deserialization", "critical", "Ruby Marshal/YAML unsafe load", "(Marshal\\.load|YAML\\.unsafe_load)", "Use safe_load / JSON."], ["deser-node", "static-deserialization", "high", "Node unsafe deserialize", "(node-serialize|unserialize\\s*\\(|serialize\\.unserialize)", "Use JSON.parse with schema validation."], ["prototype-pollution", "static-injection", "high", "Prototype pollution shape (merge of client object)", "TAINT:(merge|extend|assign|defaultsDeep)\\s*\\(\\s*\\{?\\s*\\}?\\s*,", "Block __proto__/constructor keys when merging client objects."], ["mass-assignment", "static-injection", "high", "Mass assignment of request body to model", "TAINT:(create|update|save|fill|assign_attributes)\\s*\\(\\s*(req\\.body|request\\.|params)", "Allow-list assignable fields."], ["regex-dos", "static-injection", "medium", "Regex on client input / catastrophic pattern", "TAINT:(RegExp\\s*\\(|\\.match\\s*\\(|re\\.search\\s*\\()", "Bound input length; avoid nested quantifiers."], ["xss-reflected-taint", "static-xss", "high", "Reflected XSS: request input in response HTML", "TAINT:(send|write|render|echo|print)\\s*\\([^)]*(<|html)", "Escape output for HTML context."], ["xss-safe-filter", "static-xss", "high", "Template autoescape bypass (|safe / mark_safe)", "(\\|\\s*safe\\b|mark_safe\\s*\\(|Markup\\s*\\()", "Remove |safe; escape or sanitise."], ["xss-autoescape-off", "static-xss", "high", "Autoescape disabled", "(autoescape\\s+false|autoescape\\s*=\\s*False|escape\\s*:\\s*false)", "Keep autoescape on."], ["xss-v-html", "static-xss", "high", "v-html / raw HTML binding", "(v-html|ng-bind-html|\\[innerHTML\\])", "Use text binding or sanitise."], ["xss-bypass-sanitizer", "static-xss", "high", "Angular sanitizer bypass", "bypassSecurityTrust\\w*\\s*\\(", "Do not bypass the sanitizer with client data."], ["xss-markdown-raw", "static-xss", "medium", "Markdown rendered with raw HTML", "(marked|markdown|showdown)[^\\n]{0,60}(sanitize\\s*:\\s*false|html\\s*:\\s*true)", "Sanitise rendered markdown HTML."], ["xss-content-sniff", "static-xss", "medium", "User file served inline without nosniff", "(Content-Disposition[^\\n]*inline|sendFile|send_file)", "Serve uploads as attachment with nosniff."], ["xss-dom-location", "static-xss", "medium", "DOM XSS source to sink shape", "(location\\.(hash|search)|document\\.referrer|window\\.name)[^\\n]{0,80}(innerHTML|document\\.write|eval)", "Never write URL/referrer data as HTML."], ["auth-admin-no-middleware", "static-auth", "critical", "Admin route without auth middleware shape", "(app|router)\\.(get|post|put|delete|patch)\\s*\\(\\s*['\"][^'\"]*admin[^'\"]*['\"]\\s*,\\s*(async\\s*)?\\(", "Protect admin routes with auth+role middleware."], ["auth-plaintext-compare", "static-auth", "critical", "Plaintext password comparison", "(password|passwd|pwd)\\s*===?\\s*[^\\n;]*(req\\.|request\\.|input|params|body)|===?\\s*['\"][^'\"]+['\"][^\\n;]*password", "Hash passwords (argon2/bcrypt) and compare hashes."], ["auth-password-plain-store", "static-auth", "critical", "Password stored without hashing shape", "(password\\s*[:=]\\s*(req\\.|request\\.|body|params|input))", "Hash before storage."], ["auth-weak-policy", "static-auth", "medium", "Weak password length policy", "(minlength|min_length|minimum)\\D{0,20}[1-7]\\b[^\\n]*password|password[^\\n]{0,40}(minlength|min_length)\\D{0,20}[1-7]\\b", "Require at least 12 characters."], ["session-cookie-httponly", "static-session", "medium", "Session cookie without HttpOnly", "(cookie|set-cookie)[^\\n]{0,80}(session|sid|auth)(?![^\\n]*[Hh]ttpOnly)", "Set HttpOnly on session cookies."], ["session-cookie-secure", "static-session", "medium", "Session cookie without Secure", "(cookie|set-cookie)[^\\n]{0,80}(session|sid|auth)(?![^\\n]*[Ss]ecure)", "Set Secure on session cookies."], ["session-cookie-samesite", "static-session", "medium", "Session cookie without SameSite", "(cookie|set-cookie)[^\\n]{0,80}(session|sid|auth)(?![^\\n]*[Ss]ameSite)", "Set SameSite=Lax/Strict."], ["session-fixation", "static-session", "high", "Session id accepted from client / not rotated on login", "(session_?id|sid)\\s*[:=]\\s*(req\\.|request\\.|params|query|cookie)", "Rotate session id after login; never accept client-chosen ids."], ["jwt-none", "static-jwt", "critical", "JWT alg=none accepted", "(algorithms?[^\\n]{0,40}none|alg\\s*[:=]\\s*['\"]none)", "Reject alg=none; pin expected algorithm."], ["jwt-no-verify", "static-jwt", "critical", "JWT decoded without verification", "jwt\\.decode\\s*\\((?![^)]*verify)", "Verify signature, issuer, audience, expiry."], ["jwt-no-exp", "static-jwt", "medium", "JWT issued without expiry", "(jwt\\.sign|encode)\\s*\\((?![^\\n)]*(exp|expiresIn))", "Set short expiry on tokens."], ["jwt-weak-secret", "static-jwt", "high", "JWT secret hard-coded/short", "(jwt|token)[^\\n]{0,40}(secret|key)\\s*[:=]\\s*['\"][^'\"]{1,15}['\"]", "Use a long random secret from secret store."], ["oauth-redirect-taint", "static-auth", "high", "OAuth redirect URI from client", "TAINT:(redirect_uri|redirectUri|returnUrl|next)\\s*[:=]", "Allow-list redirect URIs exactly."], ["oauth-state-missing", "static-auth", "medium", "OAuth flow without state parameter shape", "(oauth|authorize)[^\\n]{0,100}(client_id|response_type)(?![^\\n]*state)", "Use state + PKCE."], ["auth-2fa-bypass-shape", "static-auth", "high", "2FA step skippable shape", "(otp|totp|two_?factor|2fa)[^\\n]{0,80}(skip|bypass|optional\\s*[:=]\\s*true|verified\\s*[:=]\\s*true)", "Enforce 2FA server-side before session."], ["auth-reset-predictable", "static-auth", "high", "Predictable password-reset token", "(reset|token)[^\\n]{0,60}(Math\\.random|time\\(\\)|Date\\.now|random\\.random)", "Use CSPRNG reset tokens, single use, short expiry."], ["auth-login-no-ratelimit", "static-auth", "medium", "Login route without rate-limit shape", "(app|router)\\.post\\s*\\(\\s*['\"][^'\"]*(login|signin)[^'\"]*['\"](?![^\\n]*(rateLimit|limiter|throttle))", "Rate-limit and lock out login attempts."], ["auth-enumeration", "static-auth", "low", "Account enumeration error messages", "(user not found|no such user|email not registered|account does not exist)", "Use generic auth errors."], ["auth-remember-forever", "static-session", "medium", "Very long session/remember lifetime", "(maxAge|expires|remember)[^\\n]{0,40}(365|30\\s*\\*\\s*24|2592000|31536000)", "Bound session lifetime; rotate refresh tokens."], ["auth-default-creds", "static-auth", "critical", "Default credentials in code/config", "(admin|root|administrator)\\s*[:/]\\s*(admin|password|123456|changeme|letmein)", "Remove default accounts; force change on first login."], ["idor-findbyid-params", "static-access", "high", "Object fetched by client id without owner check shape", "TAINT:(findById|find_by_id|get_object_or_404|findUnique|findFirst)\\s*\\(", "Scope queries by owner/tenant, not id alone."], ["idor-delete-no-owner", "static-access", "high", "Delete by client id shape", "TAINT:(delete|destroy|remove)\\w*\\s*\\(\\s*\\{?\\s*(id|where)", "Check ownership before delete."], ["idor-tenant-from-body", "static-access", "high", "Tenant/workspace id taken from client body", "(tenant|workspace|org|company)_?id\\s*[:=]\\s*(req\\.body|request\\.|params|body\\.)", "Derive tenant from session, not client."], ["idor-role-client", "static-access", "high", "Role taken from client input", "role\\s*[:=]\\s*(req\\.body|request\\.|params|body\\.)", "Assign roles server-side only."], ["access-client-only-check", "static-access", "medium", "Authorisation check only in frontend shape", "(isAdmin|canEdit|hasPermission)[^\\n]{0,60}(localStorage|sessionStorage|cookie)", "Enforce authorisation on the server."], ["access-file-by-id", "static-access", "high", "File download by client path/id", "TAINT:(download|sendFile|send_file|FileResponse)\\s*\\(", "Authorise file access; use opaque ids."], ["graphql-resolver-no-auth", "static-graphql", "high", "GraphQL resolver without auth context shape", "(Query|Mutation)\\s*:\\s*\\{[^}]{0,200}(async\\s*)?\\(\\s*(parent|_|root)\\s*,\\s*(args|input)\\s*\\)(?![^}]*context)", "Check auth in every resolver."], ["graphql-introspection", "static-graphql", "medium", "GraphQL introspection enabled in production shape", "introspection\\s*:\\s*true", "Disable introspection in production."], ["graphql-no-depth", "static-graphql", "medium", "GraphQL without depth/complexity limit shape", "(ApolloServer|GraphQLServer|makeExecutableSchema)(?![^\\n]{0,120}(depth|complexity|validationRules))", "Add depth/complexity limits."], ["api-no-auth-route", "static-access", "high", "Sensitive API route shape without auth", "(app|router)\\.(get|post|put|delete|patch)\\s*\\(\\s*['\"][^'\"]*(users|orders|payments|invoices|admin)[^'\"]*['\"]\\s*,\\s*(async\\s*)?\\(", "Require auth on sensitive routes."], ["biz-price-client", "static-business", "critical", "Price taken from client", "(price|amount|total)\\s*[:=]\\s*(req\\.body|request\\.|body\\.|params)", "Compute price server-side from catalogue."], ["biz-total-client", "static-business", "high", "Order total trusted from client", "(grand_?total|order_?total|total_?amount)\\s*[:=]\\s*(req\\.|request\\.|body)", "Recompute totals server-side."], ["biz-negative-qty", "static-business", "high", "Quantity without positive check shape", "(quantity|qty|count)\\s*[:=]\\s*(req\\.|request\\.|body)(?![^\\n]*(>|>=|positive|min))", "Validate quantity > 0 server-side."], ["biz-coupon-client", "static-business", "high", "Discount/coupon value from client", "(discount|coupon|promo)[^\\n]{0,40}[:=]\\s*(req\\.|request\\.|body)", "Validate coupons server-side, single use."], ["biz-stock-no-check", "static-business", "medium", "Stock decrement without availability check shape", "(stock|inventory)\\s*(-=|decrement)(?![^\\n]*(if|>=|where))", "Check and reserve stock atomically."], ["biz-webhook-no-signature", "static-business", "critical", "Payment webhook without signature verification shape", "(webhook)[^\\n]{0,120}(payment|stripe|razorpay|paypal)(?![^\\n]*(signature|verify|constructEvent))", "Verify webhook signatures."], ["biz-refund-no-auth", "static-business", "high", "Refund route shape", "(app|router)\\.post\\s*\\(\\s*['\"][^'\"]*refund[^'\"]*['\"]\\s*,\\s*(async\\s*)?\\(", "Require admin auth + audit for refunds."], ["biz-currency-client", "static-business", "medium", "Currency taken from client", "currency\\s*[:=]\\s*(req\\.|request\\.|body)", "Fix currency server-side per price."], ["biz-race-check-act", "static-business", "medium", "Check-then-act race shape (balance/stock)", "(balance|stock|quota)[^\\n]{0,80}if\\s*\\([^)]*>=[^)]*\\)[^\\n]{0,120}(-=|deduct|decrement)", "Use atomic updates/transactions."], ["biz-payment-amount-mismatch", "static-business", "high", "Payment success trusted from client shape", "(payment_?status|paid|success)\\s*[:=]\\s*(req\\.|request\\.|body|query)", "Confirm payment with provider server-side."], ["crypto-md5-password", "static-crypto", "high", "MD5/SHA1 for passwords", "(md5|sha1)\\s*\\([^)]*password|password[^\\n]{0,40}(md5|sha1)", "Use argon2/bcrypt for passwords."], ["crypto-ecb", "static-crypto", "medium", "ECB mode encryption", "(AES/ECB|['\"]ecb['\"]|MODE_ECB)", "Use AES-GCM."], ["crypto-des-rc4", "static-crypto", "medium", "DES/RC4 cipher", "(createCipheriv\\s*\\(\\s*['\"](des|rc4)|DES\\.new|ARC4)", "Use modern AEAD ciphers."], ["crypto-static-iv", "static-crypto", "high", "Static IV/nonce", "(iv|nonce)\\s*[:=]\\s*['\"][^'\"]+['\"]|iv\\s*[:=]\\s*Buffer\\.alloc\\(\\d+\\)", "Random IV per message."], ["crypto-bcrypt-low", "static-crypto", "medium", "bcrypt low cost factor", "(bcrypt|hashpw|genSalt)[^\\n]{0,40}\\b[4-9]\\b", "Use cost >= 12 (or argon2)."], ["crypto-token-mathrandom", "static-crypto", "high", "Token from Math.random", "(token|otp|code|secret)[^\\n]{0,60}Math\\.random", "Use crypto.randomBytes."], ["crypto-timing-compare", "static-crypto", "medium", "Secret compared with == (timing)", "(secret|token|signature|hmac)\\s*===?\\s*[^\\n;]+|===?\\s*[^\\n;]*(secret|signature)", "Use timingSafeEqual."], ["crypto-no-salt", "static-crypto", "medium", "Hash without salt shape", "createHash\\([^)]*\\)\\.update\\([^)]*password", "Salt password hashes (argon2/bcrypt do)."], ["secret-stripe", "static-secrets", "critical", "Stripe secret key committed", "\\b(sk|rk)_(live|test)_[A-Za-z0-9]{16,}\\b", "Rotate; load from secret store."], ["secret-sendgrid-twilio", "static-secrets", "critical", "SendGrid/Twilio key committed", "(SG\\.[A-Za-z0-9_-]{20,}\\.[A-Za-z0-9_-]{20,}|\\bSK[0-9a-f]{32}\\b)", "Rotate; secret store only."], ["secret-db-url", "static-secrets", "critical", "Database URL with password committed", "(postgres|mysql|mongodb|redis)://[^:\\s'\"]+:[^@\\s'\"]+@", "Rotate DB password; inject via env."], ["secret-basic-auth-url", "static-secrets", "high", "Credentials embedded in URL", "https?://[^:\\s/'\"]+:[^@\\s/'\"]+@", "Remove embedded credentials."], ["secret-bearer-hardcoded", "static-secrets", "high", "Hard-coded Bearer token", "Bearer\\s+[A-Za-z0-9._-]{20,}", "Load tokens at runtime."], ["secret-firebase", "static-secrets", "medium", "Firebase config / service account committed", "(service_account|firebase-adminsdk|private_key_id)", "Keep service accounts out of repo."], ["secret-ssh-key-path", "static-secrets", "high", "SSH/private key file in repo shape", "(^|/)(id_rsa|id_ed25519|.*\\.pem|.*\\.key)$", "Remove keys from repo; rotate."], ["secret-env-in-docker", "static-secrets", "high", "Secret baked into image/env file", "(ENV|ARG)\\s+\\w*(SECRET|PASSWORD|TOKEN|KEY)\\w*\\s*=\\s*\\S+", "Inject secrets at runtime, not build."], ["ssrf-fetch-taint", "static-ssrf", "critical", "SSRF: server fetches client URL", "TAINT:(fetch|axios\\.get|requests\\.get|urllib|http\\.get|got\\s*\\()", "Allow-list outbound hosts; block private IPs."], ["open-redirect-taint", "static-ssrf", "medium", "Open redirect to client URL", "TAINT:(redirect|Location)\\s*\\(?\\s*[:=]?", "Allow-list redirect targets."], ["path-traversal-taint", "static-path", "critical", "Path traversal: client input in file path", "TAINT:(readFile|createReadStream|open\\s*\\(|sendFile|path\\.join)", "Resolve and confine paths to a base dir."], ["zip-slip", "static-path", "high", "Zip extraction without path check shape", "(extractall|unzip|ZipFile|adm-zip|yauzl)(?![^\\n]*(\\.\\.\\/|resolve|normalize))", "Validate entry paths on extraction."], ["upload-ext-client", "static-upload", "high", "Upload keeps client filename/extension", "(originalname|original_filename|filename)\\s*[:=][^\\n]*(path\\.join|destination|save)", "Random server-side names; allow-list types."], ["upload-svg", "static-upload", "medium", "SVG upload allowed shape", "(svg)[^\\n]{0,60}(allow|accept|mimetype|extension)", "Sanitise SVG or serve as attachment."], ["file-include-taint", "static-path", "critical", "File inclusion of client input", "TAINT:(include|require|import)\\s*\\(?\\s*\\$?(_GET|_POST|req\\.|params)", "Never include client-named files."], ["xxe-svg", "static-upload", "medium", "XML/SVG parser external entity shape", "(lxml|etree|DOMParser|xml2js)[^\\n]{0,80}(resolve|external|noent\\s*:\\s*true)", "Disable external entities."], ["cors-reflect", "static-cors", "high", "CORS reflects any origin with credentials shape", "(origin\\s*:\\s*true|Access-Control-Allow-Origin[^\\n]*(req\\.headers\\.origin|origin))[^\\n]{0,80}credentials|credentials\\s*:\\s*true[^\\n]{0,80}origin\\s*:\\s*true", "Allow-list origins when credentials are used."], ["csrf-disabled", "static-csrf", "high", "CSRF protection disabled", "(csrf\\s*[:=]\\s*false|csrf_exempt|@csrf_exempt|CsrfViewMiddleware[^\\n]*#|disable.*csrf)", "Keep CSRF protection on state-changing routes."], ["csrf-form-no-token", "static-csrf", "medium", "POST form without CSRF token shape", "<form[^>]*method\\s*=\\s*['\"]?post(?![^>]*csrf)", "Add CSRF tokens to forms."], ["csp-unsafe", "static-headers", "medium", "CSP allows unsafe-inline/unsafe-eval", "(unsafe-inline|unsafe-eval)", "Remove unsafe CSP directives."], ["headers-frame-missing", "static-headers", "low", "No frame-ancestors/X-Frame-Options in config shape", "(helmet|security_?headers|add_header)(?![^\\n]*(frame|Frame))", "Set frame-ancestors 'none'/X-Frame-Options."], ["cache-private-missing", "static-headers", "low", "Authenticated response cacheable shape", "(Cache-Control[^\\n]*public)[^\\n]{0,60}(user|account|profile|order)", "Mark private responses no-store."], ["cookie-domain-broad", "static-session", "low", "Cookie scoped to broad domain", "domain\\s*[:=]\\s*['\"]\\.[^'\"]+['\"]", "Scope cookies to the exact host."], ["debug-enabled", "static-config", "high", "Debug mode enabled in config", "(DEBUG\\s*=\\s*True|debug\\s*:\\s*true|APP_DEBUG\\s*=\\s*true|development.*debug)", "Disable debug in production."], ["error-stack-exposed", "static-config", "medium", "Stack traces returned to client", "(err\\.stack|error\\.stack|traceback)[^\\n]{0,60}(send|json|response|res\\.)", "Return generic errors; log details server-side."], ["verbose-health", "static-config", "low", "Health/debug endpoint exposes internals shape", "(app|router)\\.get\\s*\\(\\s*['\"][^'\"]*(debug|env|config|actuator)[^'\"]*['\"]", "Protect/remove debug endpoints."], ["docker-add-url", "static-config", "medium", "Dockerfile ADD from URL", "^ADD\\s+https?://", "Download with checksum verification instead."], ["docker-curl-pipe", "static-config", "high", "Dockerfile curl|sh", "(curl|wget)[^\\n]*\\|\\s*(sh|bash)", "Verify checksums; no pipe-to-shell."], ["compose-db-public", "static-config", "high", "Database port published in compose", "ports:\\s*\\n?[^\\n]{0,80}(5432|3306|27017|6379):", "Do not publish DB ports publicly."], ["nginx-autoindex", "static-config", "medium", "nginx autoindex on", "autoindex\\s+on", "Disable directory listing."], ["nginx-server-tokens", "static-config", "low", "nginx server_tokens on", "server_tokens\\s+on", "Set server_tokens off."], ["tls-old", "static-config", "medium", "Old TLS versions enabled", "(TLSv1\\.0|TLSv1\\.1|ssl_protocols[^;]*TLSv1\\s|SSLv3)", "TLS 1.2+ only."], ["terraform-no-encryption", "static-config", "medium", "Terraform storage encryption off", "(encrypted\\s*=\\s*false|storage_encrypted\\s*=\\s*false)", "Enable encryption at rest."], ["iam-wildcard", "static-config", "high", "IAM wildcard action/resource", "\"Action\"\\s*:\\s*\"\\*\"|\"Resource\"\\s*:\\s*\"\\*\"|actions\\s*=\\s*\\[\"\\*\"\\]", "Scope IAM to named actions/resources."], ["sg-ssh-open", "static-config", "high", "SSH open to the world in IaC", "(22)[^\\n]{0,80}0\\.0\\.0\\.0/0|0\\.0\\.0\\.0/0[^\\n]{0,80}\\b22\\b", "Restrict SSH to named ranges/VPN."], ["k8s-no-limits", "static-config", "low", "Kubernetes container without resource limits shape", "containers:\\s*\\n?[^\\n]{0,120}image:(?![^\\n]{0,200}limits:)", "Set CPU/memory limits."], ["k8s-hostpath", "static-config", "high", "Kubernetes hostPath volume", "hostPath:", "Avoid hostPath; use scoped volumes."], ["ci-permissions-writeall", "static-config", "high", "CI permissions write-all", "permissions:\\s*write-all", "Least-privilege CI permissions."], ["ci-secret-echo", "static-config", "high", "CI echoes secrets", "echo[^\\n]*\\$\\{\\{\\s*secrets\\.", "Never print secrets in CI."], ["ci-curl-pipe", "static-config", "medium", "CI curl|sh install", "(curl|wget)[^\\n]*\\|\\s*(sh|bash)", "Pin and verify CI tooling."], ["backup-artefact", "static-config", "medium", "Backup/dump artefact referenced in repo", "(\\.sql\\.gz|\\.dump|backup\\.(zip|tar|sql)|db_backup)", "Remove backup artefacts from repo."], ["dep-lodash-old", "static-dependencies", "high", "Old lodash (<4.17.21) pinned", "\"lodash\"\\s*:\\s*\"[~^]?4\\.17\\.(1[0-9]|20)\\b", "Upgrade lodash."], ["dep-log4j-old", "static-dependencies", "critical", "log4j vulnerable range", "log4j[^\\n]{0,40}2\\.(1[0-6]|[0-9])\\b", "Upgrade log4j to fixed release."], ["dep-django-old", "static-dependencies", "high", "Old Django pinned", "django\\s*==\\s*[12]\\.|\"django\"\\s*:\\s*\"[12]\\.", "Upgrade Django."], ["dep-rails-old", "static-dependencies", "high", "Old Rails pinned", "gem\\s+['\"]rails['\"][^\\n]*['\"][1-5]\\.", "Upgrade Rails."], ["dep-node-old", "static-dependencies", "medium", "Old Node engine pinned", "\"node\"\\s*:\\s*\"[~^>= ]*(1[0-6]|[0-9])\\.", "Use a supported Node LTS."], ["dep-python-unpinned", "static-dependencies", "medium", "Unpinned Python dependencies", "^[A-Za-z0-9_.-]+\\s*$", "Pin exact versions with hashes."], ["dep-gem-unpinned", "static-dependencies", "low", "Unpinned gem dependency", "gem\\s+['\"][^'\"]+['\"]\\s*$", "Pin gem versions; commit lockfile."], ["dep-go-replace", "static-dependencies", "medium", "Go replace directive to local/fork", "^replace\\s+\\S+\\s+=>", "Review replace directives before release."], ["dep-maven-snapshot", "static-dependencies", "medium", "Maven SNAPSHOT dependency", "<version>[^<]*-SNAPSHOT</version>", "Use release versions in production."], ["dep-typosquat-shape", "static-dependencies", "medium", "Dependency from non-registry URL", "\"[^\"]+\"\\s*:\\s*\"https?://[^\"]+\\.(tgz|tar\\.gz)\"", "Use registry packages with integrity hashes."]];
const CODE_FILE = /\.(js|jsx|ts|tsx|mjs|cjs|py|php|java|go|rb|cs|kt|swift|vue|svelte|html|erb|ejs|hbs|jinja2?|twig)$/i;
const CONFIG_FILE = /(Dockerfile[^/]*|docker-compose[^/]*\.ya?ml|\.tf|\.ya?ml|\.json|\.toml|\.ini|\.conf|nginx[^/]*|\.github\/workflows\/[^/]+|AndroidManifest\.xml|\.plist)$/i;
const DEP_FILE = /(package\.json|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|requirements[^/]*\.txt|Pipfile[^/]*|Gemfile[^/]*|go\.mod|pom\.xml|build\.gradle|composer\.json)$/;
for (const [id, category, severity, title, pattern, fix] of DEEP_STATIC_TUPLES) {
  const isTaint = pattern.startsWith('TAINT:');
  const re = new RegExp(isTaint ? pattern.slice(6) : pattern, 'im');
  const relevant = category === 'static-dependencies' ? (p) => DEP_FILE.test(p)
    : (category === 'static-config' || category === 'static-headers' || category === 'static-cors')
      ? (p) => CONFIG_FILE.test(p) || CODE_FILE.test(p)
      : category === 'static-secrets' ? undefined
      : (p) => CODE_FILE.test(p) || CONFIG_FILE.test(p);
  // secret-ssh-key-path is a PATH shape: matching its pattern
  // against file text flagged .gitignore lines like "*.pem"
  // (the file that blocks keys) as a leaked key.
  const test = id === 'secret-ssh-key-path'
    ? (path) => /(^|\/)(id_rsa|id_ed25519|id_ecdsa|[^/]+\.(pem|key|p12|pfx))$/i.test(path)
    : isTaint ? taintTest(re) : (path, text) => re.test(text);
  STATIC_RULES.push({ id: 'static:' + id, category, severity, title,
    relevant, test, fix });
}

// Documentation / ignore files mention dangerous words without
// being dangerous: a jobs README is not cron persistence and a
// .gitignore "*.pem" line is protection, not a leaked key. Only
// actual secret-material patterns scan those files.
const DOC_OR_IGNORE_FILE = /(\.(md|mdx|rst|adoc)$|(^|\/)(README[^/]*|CHANGELOG[^/]*|LICENSE[^/]*|NOTICE[^/]*|\.gitignore|\.dockerignore|\.npmignore|\.eslintignore|\.prettierignore)$)/i;
const DOC_ALLOWED_RULES = new Set([
  'static:secret-private-key', 'static:secret-cloud-key',
  'static:secret-vcs-token', 'static:secret-jwt',
  'static:secret-stripe', 'static:secret-sendgrid-twilio',
  'static:secret-db-url', 'static:secret-basic-auth-url',
  'static:secret-bearer-hardcoded',
]);
const LOCKFILE_PATH = /(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|composer\.lock|Gemfile\.lock|Pipfile\.lock|poetry\.lock|go\.sum)$/;
const isLockfilePath = (path) => LOCKFILE_PATH.test(String(path || ''));

// Safe matched context: the matched line with quoted strings and
// token-like values redacted; secret-shaped lines are not shown.
function safeMatchContext(rule, file, lineNo) {
  if (rule.category === 'static-secrets') return 'context redacted (secret-shaped)';
  const line = String(file.content || '').split('\n')[lineNo - 1] || '';
  if (/(private key|api[_-]?key|secret|password|passwd|token)\s*[:=]/i.test(line)
    || /-----BEGIN/.test(line)) return 'context redacted (secret-shaped)';
  const clean = line.replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/'[^']{8,}'|"[^"]{8,}"/g, "'[redacted]'")
    .replace(/\b(?=[A-Za-z0-9+/=_-]*\d)[A-Za-z0-9+/=_-]{24,}\b/g, '[redacted]')
    .replace(/\s+/g, ' ').trim().slice(0, 120);
  return clean ? `context: ${clean}` : 'context: (blank line)';
}

function firstMatchLine(rule, path, text) {
  // Line number of the first line the rule fires on, without ever
  // returning the line's text (it may contain the secret itself).
  const lines = String(text).split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    try { if (rule.test(path, lines.slice(Math.max(0,i-3),i+1).join('\n'))) return i + 1; } catch { /* keep scanning */ }
  }
  return 1;
}

/**
 * Static scan of [{path, content}]. Contents are scanned in memory
 * and never returned or stored; evidence is path + line + rule.
 */
function scanStaticFiles(files, { onResult = null, includeManual = true, coverage = null } = {}) {
  const results = [];
  const emit = (r) => { results.push(r); if (onResult) onResult(r); };
  // Coverage row first: files scanned / total is never hidden.
  const cov = coverage || { scannedFiles: files.length, totalFiles: null,
    skippedFiles: null, complete: false, source: 'supplied files' };
  emit(result('static:coverage', 'static-coverage', 'Files scanned / total',
    cov.complete ? 'blocked' : 'inconclusive', 'info',
    cov.totalFiles == null
      ? `${cov.scannedFiles} file(s) scanned (${cov.source}); repo total not supplied, completeness not claimed`
      : `${cov.scannedFiles} of ${cov.totalFiles} repo file(s) scanned`
        + (cov.skippedFiles ? `; ${cov.skippedFiles} skipped (${cov.skipReason || 'binary/vendor/over cap'})` : '')
        + (cov.truncated ? '; GitHub tree was truncated, list may be partial' : '')
        + (cov.complete ? '; complete within caps' : '; partial — caps reached, not a complete scan'),
    'Raise caps or split the repo if coverage is partial.', 'static'));
  for (const rule of STATIC_RULES) {
    const relevant = files.filter((f) => (!rule.relevant || rule.relevant(f.path))
      && (!DOC_OR_IGNORE_FILE.test(f.path) || DOC_ALLOWED_RULES.has(rule.id)));
    const hits = [];
    for (const file of relevant) {
      let fired = false;
      try { fired = rule.test(file.path, file.content); } catch { fired = false; }
      if (fired) {
        const lineNo = firstMatchLine(rule, file.path, file.content);
        hits.push(`${file.path}:${lineNo} (${safeMatchContext(rule, file, lineNo)})`);
      }
      if (hits.length >= 5) break;
    }
    emit(result(rule.id, rule.category, rule.title,
      hits.length ? 'finding' : relevant.length ? 'blocked' : 'inconclusive',
      rule.severity,
      hits.length
        ? `static scan matched in ${hits.join(', ')}${hits.length >= 5 ? ' (first 5)' : ''}; secret text never stored`
        : relevant.length
          ? `static scan of ${relevant.length} relevant file(s): no match`
          : 'no relevant file was supplied, rule not exercised',
      rule.fix, 'static'));
  }
  // Lockfile presence is only meaningful when a manifest was sent.
  const hasManifest = files.some((f) => /(^|\/)package\.json$/.test(f.path));
  const hasLock = files.some((f) => isLockfilePath(f.path));
  emit(result('static:lockfile', 'static-dependencies', 'Dependency lockfile supplied',
    hasManifest && hasLock ? 'blocked' : 'inconclusive', 'low',
    hasManifest
      ? (hasLock ? 'package.json and a lockfile were supplied'
        : 'package.json supplied without a lockfile in the scanned set (set may be partial)')
      : 'no package.json in the scanned set',
    'Commit a lockfile and install with frozen/CI mode.', 'static'));
  if (includeManual) for (const manual of MANUAL_CHECKS) emit({ ...manual });
  return results;
}

// ---------- GitHub code-scanning engines (separate processes) ----------
// Semgrep (original Pangoline rules by default; operator-mounted
// rule packs via PANGOLINE_SEMGREP_RULES — the Semgrep-maintained
// registry rules are internal-use-only and are not bundled),
// gitleaks, trufflehog (verification OFF: no credential is ever
// sent to a provider), trivy (vuln/secret/misconfig, offline DB
// cache from the image; never downloaded at runtime), bandit and
// ESLint + eslint-plugin-security. Each runs as a separate
// external process over a private tmp copy of the supplied files
// (0700, deleted after the run); no engine code is merged into
// Pangoline. Findings are merged and deduped across engines by
// path:line + normalised issue; matched secret/code text from
// engine output (trufflehog Raw, trivy Match/Code, bandit code,
// eslint source, semgrep lines) is dropped by the parsers and
// never stored. An absent, timed-out or unparseable engine is an
// inconclusive summary row, never a fake pass. One planned
// summary row per engine; deduped finding rows are extra rows on
// top (cap 50 emitted per engine, overflow stated), like the
// Nuclei/ZAP rows in URL runs.
const CODE_ENGINES = [
  // [tool, env var, binary names, title, remediation]
  ['semgrep', 'PANGOLINE_SEMGREP_BIN', ['semgrep'],
    'External engine: Semgrep (SAST rules)',
    'Fix the Semgrep findings; install Semgrep or set PANGOLINE_SEMGREP_BIN.'],
  ['gitleaks', 'PANGOLINE_GITLEAKS_BIN', ['gitleaks'],
    'External engine: gitleaks (committed secrets)',
    'Remove and rotate every leaked secret; install gitleaks or set PANGOLINE_GITLEAKS_BIN.'],
  ['trufflehog', 'PANGOLINE_TRUFFLEHOG_BIN', ['trufflehog'],
    'External engine: trufflehog (credential detectors, verification off)',
    'Remove and rotate every detected credential; install trufflehog or set PANGOLINE_TRUFFLEHOG_BIN.'],
  ['trivy', 'PANGOLINE_TRIVY_BIN', ['trivy'],
    'External engine: trivy (dependency vulns / IaC / secrets)',
    'Upgrade vulnerable dependencies and fix IaC/secret findings; install trivy or set PANGOLINE_TRIVY_BIN and PANGOLINE_TRIVY_CACHE_DIR.'],
  ['bandit', 'PANGOLINE_BANDIT_BIN', ['bandit'],
    'External engine: bandit (Python security lint)',
    'Fix the bandit findings; install bandit or set PANGOLINE_BANDIT_BIN.'],
  ['eslint-security', 'PANGOLINE_ESLINT_BIN', ['eslint'],
    'External engine: ESLint + eslint-plugin-security (JS/TS-shape lint)',
    'Fix the eslint-plugin-security findings; install ESLint or set PANGOLINE_ESLINT_BIN.'],
];
const CODE_ENGINE_TIMEOUTS_MS = Object.freeze({
  semgrep: 180000, gitleaks: 120000, trufflehog: 120000,
  trivy: 240000, bandit: 120000, 'eslint-security': 180000,
});
const CODE_ENGINE_BUDGET_DEFAULT_MS = 900000;
const CODE_ENGINE_FINDING_ROW_CAP = 50;
// Rule/detector counts for the pinned image versions, verified
// against those releases (see THIRD-PARTY-NOTICES.md). Semgrep's
// count is computed from the actual rule files at runtime.
// gitleaks/trufflehog/trivy do not expose a trustworthy count via
// their CLI, so none is claimed for them.
const CODE_ENGINE_RULE_NOTES = Object.freeze({
  gitleaks: 'default rule set (rule count not exposed by the binary, not claimed)',
  trufflehog: 'built-in credential detectors (detector count not exposed by the binary, not claimed)',
  trivy: 'vuln DB + secret rules + IaC checks bundle from the image cache (check count not exposed by the binary, not claimed)',
  bandit: '82 test ids (B101-B704, pinned bandit 1.9.4)',
  'eslint-security': '15 eslint-plugin-security rules, all enabled (pinned plugin 4.2.1)',
});
// Files that would suppress/configure an engine from inside the
// scanned repo are not materialised for the engines (they are
// still covered by the built-in static rules in memory).
const ENGINE_SUPPRESSION_FILES = /(^|\/)(\.semgrepignore|\.gitleaksignore|\.gitleaks\.toml|\.trivyignore|trivy\.ya?ml|\.eslintignore|\.bandit|bandit\.ya?ml)$/i;

const sanitizeEngineText = (value, max = 160) => String(value == null ? '' : value)
  .replace(/[\u0000-\u001f\u007f]/g, ' ')
  // Defence in depth: never carry a secret an engine echoed into
  // a title/message into a row (bandit quotes the hardcoded
  // password value; other engines quote matched names). Long
  // quoted strings and long digit-bearing token-like strings are
  // redacted; plain hyphenated rule ids survive.
  .replace(/'[^']{8,}'|"[^"]{8,}"/g, "'[redacted]'")
  .replace(/\b(?=[A-Za-z0-9+/=_-]*\d)[A-Za-z0-9+/=_-]{24,}\b/g, '[redacted]')
  .replace(/\s+/g, ' ').trim().slice(0, max);

function normalizeCodePath(rawPath, scanDir) {
  let p = String(rawPath || '').replace(/\\/g, '/');
  if (scanDir && p.startsWith(`${scanDir}/`)) p = p.slice(scanDir.length + 1);
  p = p.replace(/^\.\//, '').replace(/^\/+/, '');
  if (!p || p.split('/').includes('..') || p.length > 512) return null;
  return p;
}
const codeFinding = (engine, ruleId, title, severity, rawPath, line, scanDir, remediation) => {
  const p = normalizeCodePath(rawPath, scanDir);
  if (!p) return null;
  return {
    engine,
    ruleId: sanitizeEngineText(ruleId || 'unknown', 120) || 'unknown',
    title: sanitizeEngineText(title || ruleId || 'finding') || 'finding',
    severity: ['critical', 'high', 'medium', 'low', 'info'].includes(severity)
      ? severity : 'info',
    path: p,
    line: Number.isInteger(Number(line)) && Number(line) > 0 ? Number(line) : 1,
    remediation: remediation || 'Review the finding at this path:line and remediate it.',
  };
};

// Cross-engine issue aliases: the same secret/code issue reported
// by two engines at the same path:line is one finding, not two.
const CODE_ISSUE_ALIASES = [
  [/private[-_ ]?key|asymmetric/, 'private-key'],
  [/aws|amazon|cloud[-_ ]?(access[-_ ]?)?key|access[-_ ]?key[-_ ]?id/, 'cloud-key'],
  [/github|ghp_|gitlab/, 'vcs-token'],
  [/stripe/, 'stripe-key'],
  [/slack/, 'slack-token'],
  [/generic[-_ ]?(api[-_ ]?key|secret)|hardcoded.*(password|secret)|password.*hardcod|b105|b106|b107/, 'hardcoded-secret'],
  [/pickle|marshal|deserial|unserialize|b301|b302/, 'unsafe-deserialization'],
  [/yaml.*(load|unsafe)|b506/, 'unsafe-yaml'],
  [/shell|child[-_ ]?process|command[-_ ]?(injection|exec)|os\.system|b602|b605|b404/, 'shell-command'],
  [/\beval\b|exec\(|code[-_ ]?execution|b307/, 'eval-exec'],
  [/md5|sha1|weak[-_ ]?(hash|crypto)|b303|b324|b304|b305/, 'weak-crypto'],
  [/innerhtml|document\.write|dangerously|dom[-_ ]?xss|\bxss\b/, 'xss-sink'],
  [/sql.*(concat|injection|format)|sqli|b608/, 'sql-injection'],
  [/tls|certificate|skip[-_ ]?verify|verify\s*=\s*false|rejectunauthorized|b501|b502|b503/, 'tls-verify-off'],
  [/docker.*root|user.*root|ds-0002/, 'docker-root'],
  [/latest.*tag|ds-0001/, 'docker-latest'],
  [/privileged/, 'privileged-config'],
  [/secret|credential|token|api[-_ ]?key/, 'secret'],
];
function normalizeCodeFindingKey(finding) {
  const text = `${finding.ruleId} ${finding.title}`.toLowerCase();
  let alias = null;
  for (const [re, name] of CODE_ISSUE_ALIASES) {
    if (re.test(text)) { alias = name; break; }
  }
  if (!alias) {
    alias = text.replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 80)
      || 'finding';
  }
  return `${finding.path}:${finding.line}|${alias}`;
}

function parseSemgrepOutput(text, scanDir) {
  let parsed;
  try { parsed = JSON.parse(String(text || '')); } catch { return null; }
  if (!parsed || !Array.isArray(parsed.results)) return null;
  const findings = [];
  for (const r of parsed.results) {
    if (!r || typeof r !== 'object') continue;
    const extra = r.extra || {};
    // extra.lines (matched source) is deliberately dropped.
    const sev = String(extra.severity || '').toUpperCase();
    const ruleId = String(r.check_id || 'unknown').split('.').pop();
    const f = codeFinding('semgrep', ruleId,
      extra.message || ruleId,
      sev === 'ERROR' ? 'high' : sev === 'WARNING' ? 'medium' : 'low',
      r.path, r.start && r.start.line, scanDir,
      'Fix the Semgrep finding at this path:line.');
    if (f) findings.push(f);
  }
  const errors = Array.isArray(parsed.errors) ? parsed.errors.length : 0;
  const scanned = parsed.paths && Array.isArray(parsed.paths.scanned)
    ? parsed.paths.scanned.length : null;
  return { findings, errors, scanned };
}

function parseGitleaksReport(text, scanDir) {
  let parsed;
  try { parsed = JSON.parse(String(text || '')); } catch { return null; }
  if (!Array.isArray(parsed)) return null;
  const findings = [];
  for (const r of parsed) {
    if (!r || typeof r !== 'object') continue;
    // Secret/Match fields are deliberately dropped (the runner
    // also passes --redact=100).
    const ruleId = String(r.RuleID || 'unknown');
    const critical = /private-key|aws|gcp|azure|github|stripe|slack/i.test(ruleId);
    const f = codeFinding('gitleaks', ruleId,
      r.Description || `Secret detected (${ruleId})`,
      critical ? 'critical' : 'high',
      r.File, r.StartLine, scanDir,
      'Remove the secret from the repo and rotate/revoke it; load secrets from a secret store.');
    if (f) findings.push(f);
  }
  return { findings };
}

function parseTrufflehogOutput(text, scanDir) {
  const findings = [];
  let parsedLines = 0;
  for (const line of String(text || '').split('\n')) {
    if (!line.trim()) continue;
    let r;
    try { r = JSON.parse(line); } catch { continue; }
    if (!r || typeof r !== 'object' || !r.DetectorName) continue;
    parsedLines += 1;
    // Raw/RawV2/Redacted/ExtraData (the credential itself) are
    // deliberately dropped.
    const meta = r.SourceMetadata && r.SourceMetadata.Data
      && r.SourceMetadata.Data.Filesystem;
    const f = codeFinding('trufflehog', String(r.DetectorName),
      `Credential detected (${r.DetectorName}, unverified: verification disabled)`,
      r.Verified ? 'critical' : 'high',
      meta && meta.file, meta && meta.line, scanDir,
      'Remove the credential from the repo and rotate/revoke it; load secrets from a secret store.');
    if (f) findings.push(f);
  }
  return { findings, parsedLines };
}

function parseTrivyReport(text, scanDir) {
  let parsed;
  const raw = String(text || '').trim();
  try { parsed = JSON.parse(raw); } catch {
    // Tolerate log lines before the JSON object.
    const start = raw.indexOf('{');
    try { parsed = start >= 0 ? JSON.parse(raw.slice(start)) : null; }
    catch { return null; }
  }
  if (!parsed || typeof parsed !== 'object') return null;
  // Clean scan: trivy emits Results:null (or omits it) — that is
  // a parseable zero-finding report, not a parse failure.
  if (parsed.Results == null) {
    return ('SchemaVersion' in parsed || 'ArtifactName' in parsed
      || 'ArtifactType' in parsed)
      ? { findings: [], counts: { vuln: 0, secret: 0, misconfig: 0 } }
      : null;
  }
  if (!Array.isArray(parsed.Results)) return null;
  const findings = [];
  const counts = { vuln: 0, secret: 0, misconfig: 0 };
  for (const res of parsed.Results) {
    if (!res || typeof res !== 'object') continue;
    const target = res.Target || '';
    for (const v of res.Vulnerabilities || []) {
      counts.vuln += 1;
      const f = codeFinding('trivy', v.VulnerabilityID || 'vuln',
        `${v.PkgName || 'package'} ${v.InstalledVersion || ''} ${v.VulnerabilityID || ''}`
          + `${v.FixedVersion ? ` (fixed in ${v.FixedVersion})` : ' (no fix listed)'}`,
        engineSeverity(v.Severity), target, 1, scanDir,
        'Upgrade the vulnerable dependency to a fixed version.');
      if (f) findings.push(f);
    }
    for (const s of res.Secrets || []) {
      // Match/Code fields are deliberately dropped.
      counts.secret += 1;
      const f = codeFinding('trivy', s.RuleID || 'secret',
        s.Title || 'Secret detected', engineSeverity(s.Severity),
        target, s.StartLine, scanDir,
        'Remove the secret from the repo and rotate/revoke it.');
      if (f) findings.push(f);
    }
    for (const m of res.Misconfigurations || []) {
      // CauseMetadata.Code (source lines) is deliberately dropped.
      counts.misconfig += 1;
      const cause = m.CauseMetadata || {};
      const f = codeFinding('trivy', m.ID || 'misconfig',
        m.Title || 'Misconfiguration', engineSeverity(m.Severity),
        target, cause.StartLine || 1, scanDir,
        sanitizeEngineText(m.Resolution || 'Fix the IaC misconfiguration.', 300));
      if (f) findings.push(f);
    }
  }
  return { findings, counts };
}

function parseBanditOutput(text, scanDir) {
  let parsed;
  try { parsed = JSON.parse(String(text || '')); } catch { return null; }
  if (!parsed || !Array.isArray(parsed.results)) return null;
  const findings = [];
  for (const r of parsed.results) {
    if (!r || typeof r !== 'object') continue;
    // r.code (matched source lines) is deliberately dropped.
    const f = codeFinding('bandit', r.test_id || r.test_name || 'bandit',
      r.issue_text || r.test_name || 'Bandit finding',
      engineSeverity(r.issue_severity), r.filename, r.line_number, scanDir,
      'Fix the bandit finding at this path:line.');
    if (f) findings.push(f);
  }
  const errors = Array.isArray(parsed.errors) ? parsed.errors.length : 0;
  return { findings, errors };
}

function parseEslintOutput(text, scanDir) {
  let parsed;
  try { parsed = JSON.parse(String(text || '')); } catch { return null; }
  if (!Array.isArray(parsed)) return null;
  const findings = [];
  let fatal = 0;
  let filesLinted = 0;
  for (const fileResult of parsed) {
    if (!fileResult || typeof fileResult !== 'object') continue;
    // fileResult.source (full file text) is deliberately dropped.
    filesLinted += 1;
    for (const m of fileResult.messages || []) {
      if (!m || typeof m !== 'object') continue;
      if (m.fatal || !m.ruleId) { fatal += 1; continue; }
      const f = codeFinding('eslint-security', m.ruleId,
        m.message || m.ruleId, m.severity >= 2 ? 'high' : 'medium',
        fileResult.filePath, m.line, scanDir,
        'Fix the eslint-plugin-security finding at this path:line.');
      if (f) findings.push(f);
    }
  }
  return { findings, fatal, filesLinted };
}

function detectCodeEngineBin(ctx, envName, names, tool) {
  const detected = detectEngineBin(ctx, envName, names);
  if (detected.bin) return detected;
  // Image layout siblings of the pentest bin dir:
  // /opt/pentest/venv/bin/{semgrep,bandit},
  // /opt/pentest/eslint/node_modules/.bin/eslint.
  const env = ctx.env || {};
  const roots = [];
  if (env.PANGOLINE_PENTEST_BIN_DIR) {
    roots.push(path.dirname(path.resolve(env.PANGOLINE_PENTEST_BIN_DIR)));
  }
  roots.push('/opt/pentest');
  const rel = tool === 'eslint-security'
    ? path.join('eslint', 'node_modules', '.bin', 'eslint')
    : path.join('venv', 'bin', names[0]);
  for (const root of roots) {
    const candidate = path.join(root, rel);
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      return { bin: candidate, source: `auto-detected in ${path.dirname(candidate)}` };
    } catch { /* keep looking */ }
  }
  return detected;
}

function countSemgrepRules(rulesPath) {
  let count = 0;
  let files = 0;
  const stack = [rulesPath];
  try {
    while (stack.length) {
      const current = stack.pop();
      const stat = fs.statSync(current);
      if (stat.isDirectory()) {
        for (const name of fs.readdirSync(current)) {
          stack.push(path.join(current, name));
        }
      } else if (/\.ya?ml$/i.test(current)) {
        files += 1;
        const text = fs.readFileSync(current, 'utf8');
        count += (text.match(/^\s*-\s+id\s*:/gm) || []).length;
      }
    }
  } catch { return null; }
  return files ? count : null;
}

function resolveSemgrepRules(ctx) {
  const env = ctx.env || {};
  if (env.PANGOLINE_SEMGREP_RULES) {
    return fs.existsSync(env.PANGOLINE_SEMGREP_RULES)
      ? { rulesPath: path.resolve(env.PANGOLINE_SEMGREP_RULES), source: 'PANGOLINE_SEMGREP_RULES (operator-mounted rule pack)' }
      : { missing: true, source: 'PANGOLINE_SEMGREP_RULES set but path does not exist' };
  }
  const candidates = [
    path.join(__dirname, '..', 'engines', 'semgrep-rules'),
    '/opt/pentest/semgrep-rules',
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return { rulesPath: candidate, source: 'bundled original Pangoline rules' };
    }
  }
  return { missing: true, source: 'no bundled rules found and PANGOLINE_SEMGREP_RULES unset' };
}

function resolveEslintConfig(ctx) {
  const env = ctx.env || {};
  if (env.PANGOLINE_ESLINT_CONFIG) {
    return fs.existsSync(env.PANGOLINE_ESLINT_CONFIG)
      ? { configPath: path.resolve(env.PANGOLINE_ESLINT_CONFIG), source: 'PANGOLINE_ESLINT_CONFIG' }
      : { missing: true, source: 'PANGOLINE_ESLINT_CONFIG set but path does not exist' };
  }
  const candidates = [
    '/opt/pentest/eslint/eslint.config.mjs',
    path.join(__dirname, '..', 'engines', 'eslint', 'eslint.config.mjs'),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return { configPath: candidate, source: 'bundled config' };
  }
  return { missing: true, source: 'no bundled ESLint config found' };
}

/**
 * Run the code-scanning engines over [{path, content}]. Emits one
 * summary row per engine plus deduped finding rows via emit().
 * Returns per-engine summary info for tests/reporting.
 */
async function runCodeEngines(files, { emit, env = process.env, allowLocal = false, engineTimeouts = null } = {}) {
  const ctx = { env, allowLocal };
  const budgetMs = Number(env.PANGOLINE_CODE_ENGINE_BUDGET_MS) > 0
    ? Number(env.PANGOLINE_CODE_ENGINE_BUDGET_MS) : CODE_ENGINE_BUDGET_DEFAULT_MS;
  const deadline = Date.now() + budgetMs;
  const workRoot = fs.mkdtempSync(
    path.join(require('node:os').tmpdir(), 'pangoline-code-scan-'));
  const scanDir = path.join(workRoot, 'repo');
  const summaries = {};
  // Cross-engine dedupe registry: path:line|issue -> first engine.
  const emittedFindings = new Map();
  let suppressedFiles = 0;
  try {
    fs.mkdirSync(scanDir, { recursive: true, mode: 0o700 });
    for (const file of files) {
      const rel = normalizeCodePath(file.path, null);
      if (!rel) continue;
      if (ENGINE_SUPPRESSION_FILES.test(rel)) { suppressedFiles += 1; continue; }
      const dest = path.join(scanDir, rel);
      if (!dest.startsWith(`${scanDir}${path.sep}`)) continue;
      fs.mkdirSync(path.dirname(dest), { recursive: true, mode: 0o700 });
      fs.writeFileSync(dest, file.content, { mode: 0o600 });
    }
    const suppressionNote = suppressedFiles
      ? `; ${suppressedFiles} engine-suppression file(s) in the repo were not materialised for engines`
      : '';

    async function execCodeEngine(bin, args, timeoutMs, { cwd = scanDir, keepFiles = [] } = {}) {
      const run = await new Promise((resolve) => {
        execFile(bin, args, {
          input: '', timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024, cwd,
          env: {
            PATH: process.env.PATH || '/usr/bin:/bin',
            HOME: workRoot,
            SEMGREP_ENABLE_VERSION_CHECK: '0',
            TRIVY_SKIP_VERSION_CHECK: 'true',
          },
        }, (error, stdout, stderr) => resolve({
          error, stdout: stdout || '', stderr: stderr || '',
        }));
      });
      const kept = {};
      for (const name of keepFiles) {
        try {
          const full = path.join(workRoot, name);
          kept[name] = fs.statSync(full).size <= 16 * 1024 * 1024
            ? fs.readFileSync(full, 'utf8') : '';
        } catch { /* report absent: caller labels inconclusive */ }
      }
      return { ...run, files: kept };
    }
    const timedOut = (error) => error && (error.killed
      || error.code === 'ETIMEDOUT' || /timed out/i.test(error.message || ''));

    function emitFindings(tool, findings) {
      let emitted = 0;
      let duplicates = 0;
      let overflow = 0;
      const duplicateOf = new Set();
      const withinSeen = new Set();
      for (const finding of findings) {
        const key = normalizeCodeFindingKey(finding);
        if (withinSeen.has(key)) { duplicates += 1; continue; }
        withinSeen.add(key);
        if (emittedFindings.has(key)) {
          duplicates += 1;
          duplicateOf.add(emittedFindings.get(key));
          continue;
        }
        if (emitted >= CODE_ENGINE_FINDING_ROW_CAP) { overflow += 1; continue; }
        emittedFindings.set(key, tool);
        emit(result(
          `engine:${tool}:${finding.ruleId.replace(/[^A-Za-z0-9._-]+/g, '-')}`
            + `-${crypto.createHash('sha256').update(key).digest('hex').slice(0, 8)}`,
          'code-engine', `${tool}: ${finding.title}`, 'finding',
          finding.severity,
          `engine:${tool} actually ran (separate process): ${finding.ruleId} `
            + `at ${finding.path}:${finding.line}; matched text not stored`,
          finding.remediation, 'engine'));
        emitted += 1;
      }
      return { emitted, duplicates, duplicateOf: [...duplicateOf], overflow };
    }
    const dedupeNote = ({ emitted, duplicates, duplicateOf, overflow }) => (
      `, ${emitted} finding row(s) emitted`
      + (overflow ? `, ${overflow} more over the ${CODE_ENGINE_FINDING_ROW_CAP}-row cap not emitted` : '')
      + (duplicates
        ? `, ${duplicates} duplicate(s) at the same path:line suppressed`
          + (duplicateOf.length ? ` (already reported by ${duplicateOf.join(', ')})` : '')
        : ''));

    const materialisedFiles = files.filter(
      (f) => normalizeCodePath(f.path, null)
        && !ENGINE_SUPPRESSION_FILES.test(f.path)).length;
    const hasPython = files.some((f) => /\.py$/i.test(f.path));
    const jsTsFiles = files.filter(
      (f) => /\.(js|mjs|cjs|jsx|ts|tsx|mts|cts)$/i.test(f.path)).length;
    const hasJsTs = jsTsFiles > 0;

    const runners = {
      async semgrep(bin, timeoutMs) {
        const resolved = resolveSemgrepRules(ctx);
        if (resolved.missing) {
          return ['inconclusive',
            `engine:semgrep binary detected but rules unavailable (${resolved.source}), not run`,
            notRunStats('semgrep', 'not run: rules unavailable')];
        }
        const ruleCount = countSemgrepRules(resolved.rulesPath);
        const { error, stdout } = await execCodeEngine(bin, [
          'scan', '--config', resolved.rulesPath, '--metrics=off',
          '--disable-version-check', '--json', '--quiet', '--no-git-ignore',
          '--jobs', '2', '--timeout', '30', scanDir,
        ], timeoutMs);
        const parsed = parseSemgrepOutput(stdout, scanDir);
        if (!parsed) {
          return ['inconclusive',
            `engine:semgrep ran but produced no parseable JSON${timedOut(error) ? ' (timed out)' : ''}; no verdict, not faked`,
            makeEngineStats('semgrep', { ran: true, partial: timedOut(error),
              note: 'no parseable output; rules run not counted' })];
        }
        const counts = emitFindings('semgrep', parsed.findings);
        const status = timedOut(error) || parsed.errors
          ? (parsed.findings.length ? 'finding' : 'inconclusive')
          : parsed.findings.length ? 'finding' : 'blocked';
        const semgrepPartial = timedOut(error) || parsed.errors > 0;
        const semgrepRun = !semgrepPartial ? ruleCount : null;
        const semgrepMatched = distinctCount(parsed.findings, 'ruleId');
        return [status,
          `engine:semgrep ran (${resolved.source}: `
          + `${ruleCount == null ? 'rule count not determinable' : `${ruleCount} rule(s)`}; `
          + `metrics off, no-git-ignore): ${parsed.scanned == null ? '?' : parsed.scanned} file(s) scanned, `
          + `${parsed.findings.length} finding(s)${dedupeNote(counts)}`
          + `${parsed.errors ? `, ${parsed.errors} scan error(s) (partial)` : ''}`
          + `${timedOut(error) ? ' (timed out, partial)' : ''}`,
          makeEngineStats('semgrep', {
            ran: true, run: semgrepRun, matched: semgrepMatched,
            blocked: blockedOf(semgrepRun, semgrepMatched),
            partial: semgrepPartial, counted: semgrepRun != null,
            note: `${parsed.scanned == null ? '?' : parsed.scanned} file(s) scanned`
              + (ruleCount == null ? '; rule count not determinable, not counted'
                : semgrepPartial ? '; partial, rules run not counted' : ''),
          })];
      },
      async gitleaks(bin, timeoutMs) {
        const reportPath = path.join(workRoot, 'gitleaks.json');
        const { error, files: kept } = await execCodeEngine(bin, [
          'dir', scanDir, '--no-banner', '--redact=100',
          '--report-format', 'json', '--report-path', reportPath,
          '--exit-code', '0', '--max-target-megabytes', '1',
        ], timeoutMs, { keepFiles: ['gitleaks.json'] });
        const gitleaksNote = 'rule count not exposed, not counted';
        if (kept['gitleaks.json'] == null) {
          return ['inconclusive',
            `engine:gitleaks ran but produced no report${timedOut(error) ? ' (timed out)' : ''}; no verdict, not faked`,
            makeEngineStats('gitleaks', { ran: true, partial: timedOut(error), note: gitleaksNote })];
        }
        const parsed = parseGitleaksReport(kept['gitleaks.json'], scanDir);
        if (!parsed) {
          return ['inconclusive', 'engine:gitleaks report was not parseable; no verdict, not faked',
            makeEngineStats('gitleaks', { ran: true, partial: timedOut(error), note: gitleaksNote })];
        }
        const counts = emitFindings('gitleaks', parsed.findings);
        return [parsed.findings.length ? 'finding' : timedOut(error) ? 'inconclusive' : 'blocked',
          `engine:gitleaks ran (${CODE_ENGINE_RULE_NOTES.gitleaks}; secrets redacted in its own output): `
          + `${parsed.findings.length} leak(s)${dedupeNote(counts)}`
          + `${timedOut(error) ? ' (timed out, partial)' : ''}`,
          makeEngineStats('gitleaks', {
            ran: true, matched: parsed.findings.length,
            partial: timedOut(error), note: gitleaksNote,
          })];
      },
      async trufflehog(bin, timeoutMs) {
        const { error, stdout } = await execCodeEngine(bin, [
          'filesystem', scanDir, '--no-verification', '--json', '--no-color',
          '--concurrency', '2',
          '--results=unverified,unknown,filtered_unverified',
        ], timeoutMs);
        const parsed = parseTrufflehogOutput(stdout, scanDir);
        const trufflehogNote = 'detector count not exposed, not counted';
        if (timedOut(error) && !parsed.findings.length) {
          return ['inconclusive', 'engine:trufflehog timed out (partial, no verdict)',
            makeEngineStats('trufflehog', { ran: true, partial: true, note: trufflehogNote })];
        }
        if (error && !parsed.findings.length && !stdout.trim()) {
          return ['inconclusive',
            `engine:trufflehog failed to run (${String(error.code || 'error').slice(0, 40)}); no verdict, not faked`,
            makeEngineStats('trufflehog', { ran: true, partial: timedOut(error), note: trufflehogNote })];
        }
        const counts = emitFindings('trufflehog', parsed.findings);
        return [parsed.findings.length ? 'finding' : 'blocked',
          `engine:trufflehog ran (${CODE_ENGINE_RULE_NOTES.trufflehog}; verification OFF, `
          + `no credential sent anywhere): ${parsed.findings.length} credential(s)${dedupeNote(counts)}`
          + `${timedOut(error) ? ' (timed out, partial)' : ''}`,
          makeEngineStats('trufflehog', {
            ran: true, matched: parsed.findings.length,
            partial: timedOut(error), note: trufflehogNote,
          })];
      },
      async trivy(bin, timeoutMs) {
        const cacheDir = env.PANGOLINE_TRIVY_CACHE_DIR
          ? path.resolve(env.PANGOLINE_TRIVY_CACHE_DIR)
          : '/opt/pentest/trivy-cache';
        const dbMetaPath = path.join(cacheDir, 'db', 'metadata.json');
        const hasDb = fs.existsSync(dbMetaPath);
        const hasChecks = fs.existsSync(path.join(cacheDir, 'policy'));
        if (!hasDb && !hasChecks) {
          return ['inconclusive',
            'engine:trivy binary detected but no offline DB/checks cache '
            + '(PANGOLINE_TRIVY_CACHE_DIR); the DB is never downloaded at runtime, not run',
            notRunStats('trivy', 'not run: no offline DB/checks cache')];
        }
        let dbNote = 'dependency vuln DB absent from cache: deps not exercised';
        if (hasDb) {
          try {
            const meta = JSON.parse(fs.readFileSync(dbMetaPath, 'utf8'));
            dbNote = `vuln DB updated ${String(meta.UpdatedAt || 'unknown').slice(0, 10)} (image cache, offline)`;
          } catch { dbNote = 'vuln DB present in image cache (offline, date unreadable)'; }
        }
        const scanners = hasDb ? 'vuln,secret,misconfig' : 'secret,misconfig';
        const reportPath = path.join(workRoot, 'trivy.json');
        const { error, files: kept } = await execCodeEngine(bin, [
          'fs', scanDir, '--scanners', scanners, '--format', 'json',
          '--output', reportPath, '--cache-dir', cacheDir,
          '--skip-db-update', '--skip-check-update', '--skip-java-db-update',
          '--offline-scan', '--no-progress', '--exit-code', '0',
          '--ignorefile', '', '--timeout', `${Math.max(10, Math.floor(timeoutMs / 1000) - 5)}s`,
        ], timeoutMs, { keepFiles: ['trivy.json'] });
        const trivyNote = 'check count not exposed, not counted';
        if (kept['trivy.json'] == null) {
          return ['inconclusive',
            `engine:trivy ran but produced no report${timedOut(error) ? ' (timed out)' : ''}; no verdict, not faked`,
            makeEngineStats('trivy', { ran: true, partial: timedOut(error), note: trivyNote })];
        }
        const parsed = parseTrivyReport(kept['trivy.json'], scanDir);
        if (!parsed) {
          return ['inconclusive', 'engine:trivy report was not parseable; no verdict, not faked',
            makeEngineStats('trivy', { ran: true, partial: timedOut(error), note: trivyNote })];
        }
        const counts = emitFindings('trivy', parsed.findings);
        const status = parsed.findings.length ? 'finding'
          : (timedOut(error) || !hasDb) ? 'inconclusive' : 'blocked';
        return [status,
          `engine:trivy ran (scanners ${scanners}; ${dbNote}; `
          + `${CODE_ENGINE_RULE_NOTES.trivy}): ${parsed.counts.vuln} dependency vuln(s), `
          + `${parsed.counts.secret} secret(s), ${parsed.counts.misconfig} IaC misconfig(s)`
          + `${dedupeNote(counts)}${timedOut(error) ? ' (timed out, partial)' : ''}`,
          makeEngineStats('trivy', {
            ran: true, matched: parsed.findings.length,
            partial: timedOut(error) || !hasDb,
            note: hasDb ? trivyNote : `${trivyNote}; dependency vuln DB absent`,
          })];
      },
      async bandit(bin, timeoutMs) {
        const { error, stdout } = await execCodeEngine(bin, [
          '-r', scanDir, '-f', 'json', '-q', '--exit-zero',
        ], timeoutMs);
        const parsed = parseBanditOutput(stdout, scanDir);
        if (!parsed) {
          return ['inconclusive',
            `engine:bandit ran but produced no parseable JSON${timedOut(error) ? ' (timed out)' : ''}; no verdict, not faked`,
            makeEngineStats('bandit', { ran: true, partial: timedOut(error),
              note: 'no parseable output; test ids not counted' })];
        }
        const counts = emitFindings('bandit', parsed.findings);
        const status = parsed.findings.length ? 'finding'
          : (timedOut(error) || parsed.errors) ? 'inconclusive' : 'blocked';
        const banditPartial = timedOut(error) || parsed.errors > 0;
        const banditRun = banditPartial ? null : 82;
        const banditMatched = distinctCount(parsed.findings, 'ruleId');
        return [status,
          `engine:bandit ran (${CODE_ENGINE_RULE_NOTES.bandit}): `
          + `${parsed.findings.length} finding(s)${dedupeNote(counts)}`
          + `${parsed.errors ? `, ${parsed.errors} file error(s) (partial)` : ''}`
          + `${timedOut(error) ? ' (timed out, partial)' : ''}`,
          makeEngineStats('bandit', {
            ran: true, run: banditRun, matched: banditMatched,
            blocked: blockedOf(banditRun, banditMatched),
            partial: banditPartial, counted: banditRun != null,
            note: '82 test ids enabled'
              + (banditPartial ? '; partial, not counted' : ''),
          })];
      },
      async 'eslint-security'(bin, timeoutMs) {
        const resolved = resolveEslintConfig(ctx);
        if (resolved.missing) {
          return ['inconclusive',
            `engine:eslint-security binary detected but config unavailable (${resolved.source}), not run`,
            notRunStats('eslint-security', 'not run: config unavailable')];
        }
        const { error, stdout } = await execCodeEngine(bin, [
          '--no-config-lookup', '--no-ignore', '-c', resolved.configPath,
          '-f', 'json', '.',
        ], timeoutMs);
        const parsed = parseEslintOutput(stdout, scanDir);
        if (!parsed) {
          return ['inconclusive',
            `engine:eslint-security ran but produced no parseable JSON${timedOut(error) ? ' (timed out)' : ''}; no verdict, not faked`,
            makeEngineStats('eslint-security', { ran: true, partial: timedOut(error),
              note: 'no parseable output; rules run not counted' })];
        }
        const counts = emitFindings('eslint-security', parsed.findings);
        const status = parsed.findings.length ? 'finding'
          : (timedOut(error) || parsed.fatal) ? 'inconclusive' : 'blocked';
        const eslintPartial = timedOut(error) || parsed.fatal > 0;
        const eslintRun = eslintPartial ? null : 15;
        const eslintMatched = distinctCount(parsed.findings, 'ruleId');
        return [status,
          `engine:eslint-security ran (${CODE_ENGINE_RULE_NOTES['eslint-security']}; JS/TS files in set: ${jsTsFiles}; `
          + `repo ESLint config/ignores not used): ${parsed.filesLinted} file(s) linted, `
          + `${parsed.findings.length} finding(s)${dedupeNote(counts)}`
          + `${parsed.fatal ? `, ${parsed.fatal} parse/fatal message(s) (partial)` : ''}`
          + `${timedOut(error) ? ' (timed out, partial)' : ''}`,
          makeEngineStats('eslint-security', {
            ran: true, run: eslintRun, matched: eslintMatched,
            blocked: blockedOf(eslintRun, eslintMatched),
            partial: eslintPartial, counted: eslintRun != null,
            note: `${parsed.filesLinted} file(s) linted`
              + (eslintPartial ? '; partial, rules run not counted' : ''),
          })];
      },
    };

    for (const [tool, envName, names, title, remediation] of CODE_ENGINES) {
      const id = `engine:${tool}`;
      const summary = (status, evidence, stats) => {
        const engineStats = stats || notRunStats(tool, 'not run');
        summaries[tool] = { status, evidence, engineStats };
        const row = result(id, 'code-engine', title, status,
          status === 'finding' ? 'high' : 'info',
          `${evidence}${suppressionNote}`, remediation, 'engine');
        row.engineStats = engineStats;
        emit(row);
      };
      if (tool === 'bandit' && !hasPython) {
        summary('inconclusive',
          `engine:bandit not applicable: no Python (.py) file in the scanned set (${materialisedFiles} file(s))`,
          notRunStats(tool, 'not applicable: no Python file in set'));
        continue;
      }
      if (tool === 'eslint-security' && !hasJsTs) {
        summary('inconclusive',
          `engine:eslint-security not applicable: no JS/TS file in the scanned set (${materialisedFiles} file(s))`,
          notRunStats(tool, 'not applicable: no JS/TS file in set'));
        continue;
      }
      const detected = detectCodeEngineBin(ctx, envName, names, tool);
      if (!detected.bin) {
        summary('inconclusive',
          `engine:${tool} absent (${detected.source}); set ${envName} to run it as a separate process — not run, not faked`,
          notRunStats(tool, 'not run: engine absent'));
        continue;
      }
      const remaining = deadline - Date.now();
      if (remaining < 5000) {
        summary('inconclusive',
          `engine:${tool} detected (${detected.source}) but skipped: code-engine time budget reached`,
          notRunStats(tool, 'not run: code-engine time budget reached'));
        continue;
      }
      try {
        const [status, evidence, stats] = await runners[tool](
          detected.bin, Math.min((engineTimeouts && engineTimeouts[tool]) || CODE_ENGINE_TIMEOUTS_MS[tool], remaining));
        summary(status, `${evidence} [${detected.source}]`, stats);
      } catch (e) {
        summary('inconclusive',
          `engine:${tool} failed to run (${String((e && e.code) || 'error').slice(0, 40)}) [${detected.source}]`,
          notRunStats(tool, 'failed to run'));
      }
    }
  } finally {
    try { fs.rmSync(workRoot, { recursive: true, force: true }); } catch { /* tmp cleanup */ }
  }
  return summaries;
}

// ---------- Backend GitHub fetch (operator UI) ----------
// Desktop still fetches with its own connection and posts files.
// The backend UI has no Desktop, so an operator may instead name
// a repo: public repos fetch unauthenticated, private repos need
// a token the operator pastes for this run only. The token lives
// in job memory, is sent only to api.github.com, and is cleared
// after the run — never stored, logged or audited. Files are
// capped exactly like Desktop-supplied files and never stored.
function parseGithubRepoInput(input) {
  let s = String(input || '').trim();
  let branch = null;
  const tree = s.match(/^(.*?)\/tree\/([^/?#]+)(?:[/?#].*)?$/);
  if (tree && /github\.com/i.test(s)) { s = tree[1]; branch = decodeURIComponent(tree[2]); }
  s = s.replace(/^git@github\.com:/i, '')
    .replace(/^https?:\/\/(www\.)?github\.com\//i, '')
    .replace(/\.git$/i, '').replace(/\/+$/, '');
  const m = s.match(/^([A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)\/([A-Za-z0-9_.-]+)$/);
  if (!m || m[2] === '.' || m[2] === '..') {
    throw new SecurityTestError(400, 'VALIDATION',
      'repo must be "owner/name" or a github.com repo URL');
  }
  if (branch !== null && !/^[A-Za-z0-9._/-]{1,128}$/.test(branch)) {
    throw new SecurityTestError(400, 'VALIDATION', 'branch name is not valid');
  }
  return { owner: m[1], name: m[2], repo: `${m[1]}/${m[2]}`, branch };
}

const GITHUB_SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build',
  'vendor', '.next', 'coverage', '__pycache__', '.venv', 'target']);
const GITHUB_BINARY_EXT = /\.(png|jpe?g|gif|webp|ico|svg|pdf|zip|gz|tgz|tar|woff2?|ttf|eot|mp[34]|mov|wav|bin|exe|dll|so|dylib|class|jar|wasm|db|sqlite3?)$/i;
const GITHUB_PRIORITY = /(^|\/)(package(-lock)?\.json|yarn\.lock|pnpm-lock\.yaml|requirements[^/]*\.txt|Pipfile(\.lock)?|composer\.(json|lock)|Gemfile(\.lock)?|go\.(mod|sum)|Cargo\.(toml|lock)|Dockerfile[^/]*|docker-compose[^/]*\.ya?ml|\.github\/workflows\/[^/]+\.ya?ml|[^/]+\.(tf|tfvars))$/i;
const GITHUB_SOURCE_EXT = /\.(js|jsx|ts|tsx|mjs|cjs|py|php|rb|go|java|kt|cs|rs|c|h|cpp|hpp|sh|ya?ml|toml|json|xml|html|env\.example|sql)$/i;
const GITHUB_DOC_EXT = /\.(md|mdx|rst|txt)$/i;

async function fetchGithubRepoFiles(input, {
  token = null, branch = null, apiBase = 'https://api.github.com',
  fetchImpl = null, timeoutMs = 20000,
} = {}) {
  const parsed = typeof input === 'string' ? parseGithubRepoInput(input) : input;
  const wantBranch = branch || parsed.branch || null;
  const doFetch = fetchImpl || globalThis.fetch;
  const base = String(apiBase).replace(/\/+$/, '');
  const headers = {
    accept: 'application/vnd.github+json',
    'x-github-api-version': '2022-11-28',
    'user-agent': 'pangoline-security-test',
    ...(token ? { authorization: `Bearer ${token}` } : {}),
  };
  async function gh(pathname, raw = false) {
    let res;
    try {
      res = await doFetch(base + pathname, {
        headers: raw ? { ...headers, accept: 'application/vnd.github.raw+json' } : headers,
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch {
      throw new SecurityTestError(502, 'GITHUB_FETCH_FAILED',
        'could not reach GitHub to fetch the repo');
    }
    if (res.status === 404) {
      throw new SecurityTestError(400, 'GITHUB_REPO_NOT_FOUND',
        token
          ? 'repo not found, or the token cannot read it'
          : 'repo not found or private — add a GitHub token for a private repo');
    }
    if (res.status === 401 || res.status === 403) {
      throw new SecurityTestError(400, 'GITHUB_FETCH_FAILED',
        token
          ? 'GitHub refused the token (check it can read this repo)'
          : 'GitHub rate limit or access refused — add a GitHub token');
    }
    if (!res.ok) {
      throw new SecurityTestError(502, 'GITHUB_FETCH_FAILED',
        `GitHub fetch failed (${res.status})`);
    }
    return raw ? res.text() : res.json();
  }
  const enc = encodeURIComponent;
  const meta = await gh(`/repos/${enc(parsed.owner)}/${enc(parsed.name)}`);
  const useBranch = wantBranch || meta.default_branch || 'main';
  const tree = await gh(`/repos/${enc(parsed.owner)}/${enc(parsed.name)}`
    + `/git/trees/${enc(useBranch)}?recursive=1`);
  const allBlobs = (tree.tree || []).filter((e) => e.type === 'blob'
    && typeof e.path === 'string');
  const capFor = (p) => (isLockfilePath(p)
    ? LIMITS.maxLockfileBytes : LIMITS.maxFileBytes);
  let skippedBinaryVendor = 0;
  let skippedTooLarge = 0;
  const blobs = allBlobs.filter((e) => {
    if (e.path.length > LIMITS.maxPathChars || e.path.startsWith('/')
      || e.path.split('/').includes('..')
      || e.path.split('/').some((seg) => GITHUB_SKIP_DIRS.has(seg))
      || GITHUB_BINARY_EXT.test(e.path)) { skippedBinaryVendor += 1; return false; }
    if (!Number.isInteger(e.size) || e.size > capFor(e.path)) {
      skippedTooLarge += 1; return false;
    }
    return true;
  });
  const rank = (p) => (GITHUB_PRIORITY.test(p) || isLockfilePath(p) ? 0
    : GITHUB_SOURCE_EXT.test(p) ? 1
    : GITHUB_DOC_EXT.test(p) || DOC_OR_IGNORE_FILE.test(p) ? 3 : 2);
  blobs.sort((a, b) => rank(a.path) - rank(b.path) || a.path.localeCompare(b.path));
  const selected = [];
  let totalBytes = 0;
  let skippedOverCap = 0;
  for (const blob of blobs) {
    if (selected.length >= LIMITS.maxFiles
      || totalBytes + blob.size > LIMITS.maxTotalFileBytes) {
      skippedOverCap += 1; continue;
    }
    selected.push(blob);
    totalBytes += blob.size;
  }
  if (!selected.length) {
    throw new SecurityTestError(400, 'GITHUB_REPO_EMPTY',
      'no scannable files found in that repo');
  }
  const files = new Array(selected.length);
  let next = 0;
  async function worker() {
    while (next < selected.length) {
      const i = next; next += 1;
      const p = selected[i].path;
      const content = await gh(`/repos/${enc(parsed.owner)}/${enc(parsed.name)}`
        + `/contents/${p.split('/').map(enc).join('/')}?ref=${enc(useBranch)}`, true);
      files[i] = { path: p, content: String(content).slice(0, capFor(p)) };
    }
  }
  await Promise.all(Array.from({ length: Math.min(8, selected.length) }, worker));
  const skippedFiles = allBlobs.length - selected.length;
  return {
    files, repo: parsed.repo, branch: useBranch,
    private: Boolean(meta.private), truncated: Boolean(tree.truncated),
    treeFiles: allBlobs.length,
    coverage: {
      scannedFiles: selected.length, totalFiles: allBlobs.length,
      skippedFiles, truncated: Boolean(tree.truncated),
      complete: skippedOverCap === 0 && !tree.truncated,
      source: 'GitHub repo fetch',
      skipReason: `${skippedBinaryVendor} binary/vendor, `
        + `${skippedTooLarge} over per-file cap, ${skippedOverCap} over total/file-count cap`,
    },
  };
}

/**
 * Full GitHub scan: built-in static rules + code-scanning engines
 * + manual rows. File contents are scanned in memory / in a
 * private tmp copy for the engines and never stored; evidence is
 * path + line + rule only.
 */
async function runGithubSecurityTest(files, {
  onResult = null, onPhase = null, env = process.env, allowLocal = false,
  engineTimeouts = null, coverage = null,
} = {}) {
  const results = [];
  const emit = (r) => { results.push(r); if (onResult) onResult(r); };
  if (onPhase) onPhase('static-scan');
  for (const r of scanStaticFiles(files, { includeManual: false, coverage })) emit(r);
  if (onPhase) onPhase('code-engines');
  await runCodeEngines(files, { emit, env, allowLocal, engineTimeouts });
  for (const manual of MANUAL_CHECKS) emit({ ...manual });
  return results;
}


const STATIC_CHECK_COUNT = STATIC_RULES.length + 2; // + lockfile + coverage rows

function plannedTotal(targetType, profile) {
  // GitHub: coverage row + built-in static rules + one planned summary row per
  // code-scanning engine + manual. Deduped engine finding rows
  // are extra rows on top (cap 50 emitted per engine), so the
  // progress total may grow during a run, as with URL engines.
  if (targetType === 'github') {
    return STATIC_CHECK_COUNT + CODE_ENGINES.length + MANUAL_CHECKS.length;
  }
  // Deep is an honest estimate: baseline + full class probes + the
  // fixed deep catalogue (DEEP_CHECKS; surface-dependent checks are
  // listed inconclusive when their surface is absent, so the count
  // holds) + manual. External-engine finding rows (Nuclei/ZAP,
  // deduped, capped at 50 emitted rows per engine) are extra rows
  // on top, so progress total may grow during a run; the server
  // sets total = done at completion.
  return BASELINE_CHECK_COUNT + FULL_EXTRA_CHECK_COUNT
    + DEEP_EXTRA_CHECK_COUNT + MANUAL_CHECKS.length;
}

function countsOf(results) {
  // `vulnerability` is the plain-words alias of `finding` (the run
  // log and export use it); `libraryEvidence` counts library-catalogue
  // evidence rows if a future runner emits them (level 'library' or a
  // library-evidence status) — the current deterministic runner emits
  // none, so it is honestly 0, never folded into blocked/finding.
  //
  // Full-count reflection: `total`/`listedChecks` are the listed
  // result rows (back-compat). `builtInChecks` is every non-engine
  // row (URL 183 of 193 listed, GitHub 166 of 172; engine summary
  // rows are excluded so their templates/rules are not double
  // counted, and engine finding rows are matched outcomes, not
  // extra checks). `engineChecksRun` sums engineStats.run over
  // counted engines only; `engineMatched`/`engineBlocked` sum the
  // same counted engines. `totalChecks = builtInChecks +
  // engineChecksRun`. `totalIsMinimum` is true when an engine
  // that actually ran is partial or uncounted (its check count is
  // not exposed/determinable), so the total is an honest "at
  // least". Absent/not-exercised engines (ran=false) and
  // discovery/fingerprint engines (excludedFromTotal) never force
  // a minimum. Old runs recorded before engineStats existed have
  // engine summary rows without stats: totalChecks falls back to
  // builtInChecks and totalIsMinimum=true (honest "at least",
  // since what those engines ran was not recorded).
  //
  // Headline status counts are DISTINCT counts, never row counts:
  // each checkId counts once per status (duplicate rows of the
  // same check collapse), and an engine summary row
  // (engine:<tool>) whose engine also emitted finding rows
  // (engine:<tool>:<finding>) is not counted again in `finding`
  // — the summary and its rows are the same matched outcomes.
  // A summary-only engine (nikto/ffuf/nmap shape: finding status,
  // no finding rows) still counts once, so its finding is not
  // lost. Blocked/inconclusive summaries have no rows beneath
  // them and count once per distinct engine. `listedChecks`
  // stays the raw listed-row count; the excluded summary count
  // is reported as `engineSummaryRowsExcluded`.
  const counts = {
    finding: 0, vulnerability: 0, blocked: 0, inconclusive: 0,
    manual: 0, libraryEvidence: 0, total: results.length,
    listedChecks: results.length, builtInChecks: 0,
    engineChecksRun: 0, engineMatched: 0, engineBlocked: 0,
    engineSummaryRowsExcluded: 0,
    totalChecks: 0, totalIsMinimum: false,
  };
  const enginesWithFindingRows = new Set(results
    .filter((r) => r.status === 'finding'
      && /^engine:[^:]+:.+/.test(String(r.checkId || '')))
    .map((r) => String(r.checkId).split(':')[1]));
  const seenHeadline = new Set();
  const seenBuiltIn = new Set();
  let summaryRowsWithoutStats = 0;
  for (const r of results) {
    const checkId = String(r.checkId || '');
    const summaryMatch = /^engine:([^:]+)$/.exec(checkId);
    if (['finding', 'blocked', 'inconclusive', 'manual'].includes(r.status)) {
      if (summaryMatch && r.status === 'finding'
        && enginesWithFindingRows.has(summaryMatch[1])) {
        counts.engineSummaryRowsExcluded += 1;
      } else {
        const key = `${r.status}|${checkId}`;
        if (!seenHeadline.has(key)) {
          seenHeadline.add(key);
          counts[r.status] += 1;
        }
      }
    }
    if (r.level === 'library'
      || r.status === 'library_evidence' || r.status === 'library-evidence') {
      const key = `library|${checkId}`;
      if (!seenHeadline.has(key)) {
        seenHeadline.add(key);
        counts.libraryEvidence += 1;
      }
    }
    if (!checkId.startsWith('engine:') && !seenBuiltIn.has(checkId)) {
      seenBuiltIn.add(checkId);
      counts.builtInChecks += 1;
    }
    const stats = r.engineStats;
    if (stats && typeof stats === 'object') {
      if (stats.counted && Number.isInteger(stats.run)) {
        counts.engineChecksRun += stats.run;
        if (Number.isInteger(stats.matched)) counts.engineMatched += stats.matched;
        if (Number.isInteger(stats.blocked)) counts.engineBlocked += stats.blocked;
      }
      if (stats.ran && !stats.excludedFromTotal
        && (stats.partial || !stats.counted)) {
        counts.totalIsMinimum = true;
      }
    } else if (/^engine:[^:]+$/.test(checkId)) {
      summaryRowsWithoutStats += 1;
    }
  }
  if (summaryRowsWithoutStats > 0) counts.totalIsMinimum = true;
  counts.totalChecks = counts.builtInChecks + counts.engineChecksRun;
  counts.vulnerability = counts.finding;
  return counts;
}

function buildMarkdownReport(run, results) {
  const counts = countsOf(results);
  const engineStats = results
    .map((r) => r.engineStats)
    .filter((stats) => stats && typeof stats === 'object');
  const cell = (v) => String(v == null ? '' : v).replace(/\|/g, '\\|');
  const lines = [
    '# Pangoline Security Test report',
    '',
    `- Run: ${run.id}`,
    `- Target: ${run.targetType} ${run.target}`,
    `- Profile: ${run.profile}`,
    `- Status: ${run.status}`,
    `- Created: ${run.createdAt}`,
    run.completedAt ? `- Completed: ${run.completedAt}` : null,
    `- Requests made: ${run.requestsMade == null ? 'n/a (static scan)' : run.requestsMade}`,
    '',
    '## Summary',
    '',
    `- Total checks counted: ${counts.totalIsMinimum ? 'at least ' : ''}${counts.totalChecks}`,
    `- Built-in checks: ${counts.builtInChecks}`,
    `- Engine templates/rules run (counted): ${counts.engineChecksRun}`,
    `- Engine matched: ${counts.engineMatched}`,
    `- Engine blocked / no match: ${counts.engineBlocked}`,
    `- Listed result rows: ${counts.listedChecks}`,
    `- Vulnerability found: ${counts.finding}`,
    `- Blocked / no issue observed: ${counts.blocked}`,
    `- Inconclusive (not exercised or undecidable): ${counts.inconclusive}`,
    `- Manual/external, uncovered: ${counts.manual}`,
    '',
    'Total = built-in checks + counted engine templates/rules run.',
    'Headline status counts are distinct check counts: duplicate',
    'rows collapse, and an engine summary row is not counted again',
    'beside its own finding rows (listed rows below may therefore',
    'exceed the headline count).',
    'Uncounted or partial engines are excluded, so the total is a',
    'minimum when flagged "at least". Deterministic probes only',
    '(no LLM, no API key); manual/external checks are uncovered,',
    'never passes. Evidence carries status codes, header names and',
    'file paths only; bodies and matched secret text are not stored.',
    '',
  ].filter((l) => l !== null);
  if (engineStats.length) {
    lines.push('## Engine checks', '',
      '| Engine | Unit | Run | Matched | Blocked | Note |',
      '|---|---|---|---|---|---|');
    for (const stats of engineStats) {
      const runCell = `${stats.run == null ? 'not counted' : stats.run}`
        + `${stats.partial ? ' (partial)' : ''}`;
      lines.push(`| ${cell(stats.label || stats.engine)} | ${cell(stats.unit)} `
        + `| ${runCell} | ${stats.matched == null ? '—' : stats.matched} `
        + `| ${stats.blocked == null ? '—' : stats.blocked} | ${cell(stats.note)} |`);
    }
    lines.push('');
  } else if (results.some((r) => /^engine:[^:]+$/.test(String(r.checkId || '')))) {
    lines.push('Engine check counts were not recorded for this run.', '');
  }
  for (const status of ['finding', 'inconclusive', 'manual', 'blocked']) {
    const group = results.filter((r) => r.status === status);
    if (!group.length) continue;
    const heading = { finding: 'Vulnerability found', blocked: 'Blocked',
      inconclusive: 'Inconclusive', manual: 'Manual' }[status] || status;
    lines.push(`## ${heading} (${counts[status]} distinct`
      + `${group.length !== counts[status] ? `; ${group.length} listed row(s)` : ''})`, '');
    for (const r of group) {
      lines.push(`- **${r.checkId}** (${r.category}, ${r.level}, severity ${r.severity}) — ${r.title}`);
      lines.push(`  - Evidence: ${r.evidence}`);
      if (r.remediation) lines.push(`  - Fix: ${r.remediation}`);
    }
    lines.push('');
  }
  return lines.join('\n');
}

module.exports = {
  PROFILES, PROFILE, LIMITS, MANUAL_CHECKS, STATIC_RULES, STATIC_CHECK_COUNT,
  BASELINE_CHECK_COUNT, FULL_EXTRA_CHECK_COUNT, DEEP_EXTRA_CHECK_COUNT,
  DEEP_CHECKS, DEEP_PHASES, SENSITIVE_PATHS,
  JS_SECRET_PATTERNS, scanJsSecrets, analyseImageBytes, scanDomXss, assessEmailAuth,
  isBlockResponse, bodySimilarity, hiddenParamMarkers, assessHiddenParamProbe,
  csrfProbeOverrides, assessCsrfEnforcement, scanOsintPeople, redactEmailShape,
  panelFingerprint, assessPanelSurface,
  TAKEOVER_FINGERPRINTS, TAKEOVER_LABELS, takeoverBaseDomain,
  detectDanglingCname, checkSubdomainTakeover,
  ENGINE_TIMEOUTS_MS, ENGINE_BUDGET_DEFAULT_MS, ENGINE_RATE_LIMITS,
  ENGINE_FINDING_ROW_CAP,
  FFUF_WORDLIST, parseNucleiOutput, parseZapReport, parseNiktoOutput, parseNmapXml,
  parseSqlmapDetail, buildZapPlan, normalizeEngineOptions,
  countNucleiTemplatesFiltered, EXTERNAL_ENGINES,
  normalizeEngineFindingKey, resolveNucleiTemplates, countTemplateFiles,
  countNucleiTemplates, templateInfoTags, makeEngineStats, ENGINE_STATS_META,
  SecurityTestError, isBlockedIp, isLocalHostname, validateTargetUrl,
  runUrlSecurityTest, scanStaticFiles, runGithubSecurityTest,
  parseGithubRepoInput, fetchGithubRepoFiles, isLockfilePath,
  runCodeEngines, CODE_ENGINES, CODE_ENGINE_TIMEOUTS_MS,
  CODE_ENGINE_BUDGET_DEFAULT_MS, CODE_ENGINE_FINDING_ROW_CAP,
  CODE_ENGINE_RULE_NOTES, parseSemgrepOutput, parseGitleaksReport,
  parseTrufflehogOutput, parseTrivyReport, parseBanditOutput,
  parseEslintOutput, normalizeCodeFindingKey, countSemgrepRules,
  plannedTotal, countsOf,
  buildMarkdownReport,
};
