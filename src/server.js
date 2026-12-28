'use strict';
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const net = require('node:net');
const os = require('node:os');
const { DatabaseSync } = require('node:sqlite');
const {
  sha256hex, randomToken, canonical, hashPassword, verifyPassword,
  createSigner, importDevicePublicKey, importSigningPublicKey,
  encryptPacketToDevice, verifyPacket, generateDeviceKeyPair,
  generateDeviceSigningKeyPair, verifyDeviceSignature, ed25519Fingerprint, x25519Fingerprint,
} = require('./crypto');
const { purgeRetention: purgeRetentionDb } = require('./retention');
const {
  PROFILES: SECURITY_TEST_PROFILES, LIMITS: SECURITY_TEST_LIMITS,
  SecurityTestError, validateTargetUrl, runUrlSecurityTest,
  runGithubSecurityTest, parseGithubRepoInput, fetchGithubRepoFiles,
  isLockfilePath,
  plannedTotal: securityTestPlannedTotal,
  countsOf: securityTestCounts, buildMarkdownReport, normalizeEngineOptions,
} = require('./security-test');
const {
  PangolineGuard, GuardViolation, ROUTE_REGISTRY, SYSTEM_WORKSPACE,
  RULE_VECTORS, loadGuardConfig, assertRouteCoverage,
} = require('./pangoline-guard');

const DAY = 24 * 60 * 60 * 1000;
const SAFETY_TOKEN_ACTIONS = new Set([
  'emergency_lock', 'emergency_release', 'device_revoke', 'developer_exit',
  'token_revoke', 'audit_anchor', 'audit_export',
]);
const SIGNAL_TYPES = new Set([
  'fetch_authorisation', 'submit', 'senior_pass', 'senior_reject',
  'publish', 'deploy_health', 'alert',
]);
// Payload keys that must never reach this backend (shared rule vectors,
// checked against the Python library by scripts/check-guard-drift.py).
// Normalised by removing separators, so "file_contents" and
// "fileContents" are both caught, while "diffHash" / "baseHash" (hashes,
// which are allowed) are not.
const FORBIDDEN_KEYS = new Set(RULE_VECTORS.forbiddenPayloadKeys);
const ID_RE = /^[A-Za-z0-9._-]{1,128}$/;
const NONCE_RE = /^[A-Za-z0-9._-]{8,128}$/;
// Known weak/default secret values. Refused outside explicit dev mode,
// even if an operator sets them deliberately: they are public knowledge.
const KNOWN_WEAK_SECRETS = new Set([
  'change-me-dev', 'dev-signer-passphrase-change-me', 'password',
  'password123', 'admin', 'operator', 'changeme', 'change-me',
  'letmein', 'secret', 'dev', 'test', 'pangoline', 'default',
]);
// Minimum length applies to the signer passphrase only. The operator
// password has no length rule (owner decision 2026-12-27); known
// weak/default values above are still refused for both.
const MIN_SECRET_LENGTH = 16;
const DEVICE_SIG_MAX_SKEW_SEC = 300;
// Submission relay: the packet zip is encrypted on the developer PC
// (ChaCha20-Poly1305, key HKDF-derived from the workspace key; see
// README) and this backend stores ciphertext only, never plaintext
// code. 10 MB caps the decoded ciphertext; the JSON body cap for
// that one route is raised to fit its base64 form.
const SUBMISSION_PACKET_ALG = 'chacha20-poly1305'; // legacy v1 (workspace-key derived)
const SUBMISSION_PACKET_ALG_V2 = 'x25519-chacha20-poly1305'; // sealed to Desktop X25519 key
const FOLDER_CODE_ACTIONS = new Set(['unlock', 'read', 'edit']);
const FOLDER_CODE_TTL_SEC = 30;
// One 30-second code per IP/app per developer, never per folder.
// Issuance (Desktop relay and phone token request) is app-scoped:
// the token/relay row carries this sentinel area and the unlock
// action whatever folder a legacy client named. The folder is only
// chosen at verify time, where it is checked against the
// developer's grants for the token's app, so changing folder never
// resets or re-issues the code.
const APP_CODE_AREA = '__app__';
const APP_CODE_ACTION = 'unlock';
const SUBMISSION_MAX_CIPHERTEXT_BYTES = 10 * 1024 * 1024;
const SUBMISSION_BODY_LIMIT_BYTES = Math.ceil(SUBMISSION_MAX_CIPHERTEXT_BYTES * 4 / 3) + 65536;
// Fetch-request relay: the developer IDE never reads the repo
// directly and holds no repo token. After the phone code verifies,
// the IDE asks for its granted folders; Desktop seals a zip of
// exactly those folders to that PC's X25519 key and uploads the
// ciphertext here; the IDE downloads, opens it locally, and acks,
// which deletes the ciphertext. Backend stores ciphertext only.
const FETCH_PACKET_ALG = 'x25519-chacha20-poly1305'; // sealed to the IDE PC X25519 key
const FETCH_MAX_CIPHERTEXT_BYTES = 25 * 1024 * 1024;
const FETCH_BODY_LIMIT_BYTES = Math.ceil(FETCH_MAX_CIPHERTEXT_BYTES * 4 / 3) + 65536;
const FETCH_REQUEST_TTL_MS = 10 * 60 * 1000;
const FETCH_CODE_VERIFIED_WINDOW_MS = 120 * 1000;
// Wrong phone-code attempts: 2 wrong attempts lock that
// developer + device + IP/app for 5 minutes (attempt 1 leaves
// 1 remaining, attempt 2 locks). Backend-enforced, persisted.
const CODE_MAX_WRONG_ATTEMPTS = 2;
const CODE_LOCK_MS = 5 * 60 * 1000;

class ApiError extends Error {
  constructor(status, code, message, rule) {
    super(message);
    this.status = status;
    this.code = code;
    if (rule) this.rule = rule;
  }
}
const err = (status, code, message, rule) => new ApiError(status, code, message, rule);
const notFound = () => err(404, 'NOT_FOUND', 'not found');

function licenceStateOf(expiresAtIso, nowMs) {
  const exp = Date.parse(expiresAtIso);
  if (nowMs <= exp) return exp - nowMs <= 14 * DAY ? 'expiring' : 'active';
  if (nowMs <= exp + 14 * DAY) return 'grace';
  return 'expired';
}

/**
 * Reject IP-carrying payloads and malformed shapes, fail closed:
 * forbidden keys at any depth, nesting deeper than the vector limit,
 * too many keys, or oversized strings all refuse the request instead
 * of being waved through.
 */
function validatePayloadShape(body, { allowTopLevelCode = null, allowSubmissionPacket = false, allowSecurityTest = false } = {}) {
  // Narrow exemption: the pairing redeem and 6-digit verify routes
  // carry a top-level `code` string (a pairing/display code, not source
  // code). It is allowed only on those routes, only at the top level,
  // and only in the exact code shape; every other `code` key, at any
  // depth, is still rejected as IP-shaped.
  let keyCount = 0;
  const walk = (value, depth, keyPath = '') => {
    if (depth > RULE_VECTORS.maxPayloadDepth) {
      throw err(400, 'IP_CONTENT_REJECTED', 'payload nesting too deep; refused (fail closed)');
    }
    if (typeof value === 'string') {
      // Narrow exemption: on the packet-relay routes only
      // (POST /api/submissions, POST /api/fetch-requests/:id/packet),
      // the packet ciphertext (base64, size-capped and shape-checked
      // in the handler) may exceed the string cap. Every other
      // string, and every forbidden key at any depth, is still refused.
      const exemptCiphertext = allowSubmissionPacket && keyPath === 'packet.ciphertext';
      // Narrow exemption: POST /api/security-test/runs only, the
      // static-scan file contents Desktop fetched itself. They are
      // scanned in memory and never stored (see security-test.js);
      // capped here, shape-checked again in the handler.
      const exemptScanContent = allowSecurityTest && keyPath === 'files.content'
        && value.length <= SECURITY_TEST_LIMITS.maxLockfileBytes;
      if (!exemptCiphertext && !exemptScanContent
        && value.length > RULE_VECTORS.maxPayloadStringChars) {
        throw err(400, 'VALIDATION', 'payload string too long');
      }
      return;
    }
    if (!value || typeof value !== 'object') return;
    if (Array.isArray(value)) {
      const arrayCap = allowSecurityTest && keyPath === 'files'
        ? SECURITY_TEST_LIMITS.maxFiles : 512;
      if (value.length > arrayCap) throw err(400, 'VALIDATION', 'payload array too long');
      for (const item of value) walk(item, depth + 1, keyPath);
      return;
    }
    for (const [key, val] of Object.entries(value)) {
      keyCount += 1;
      if (keyCount > (allowSecurityTest
        ? SECURITY_TEST_LIMITS.maxFiles * 2 + 16 : RULE_VECTORS.maxPayloadKeys)) {
        throw err(400, 'VALIDATION', 'payload has too many keys');
      }
      const normalised = key.toLowerCase().replace(/[^a-z]/g, '');
      const exemptCode = depth === 0 && key === 'code' && allowTopLevelCode
        && typeof val === 'string' && allowTopLevelCode.test(val);
      // Same narrow security-test exemption: only the exact keys
      // repo (top-level label), files, files[].path, files[].content.
      // Every other forbidden key, at any depth, is still refused,
      // githubToken is exempted here only so the handler can
      // accept it for an operator repo-fetch run (job memory
      // only, never stored); every other token field/shape is
      // refused in the handler.
      // Narrow exemption, same route only: testAccounts for a deep
      // URL run, exact shape {label?, username, password, loginUrl?}
      // (shape/lengths/origin re-checked in the handler). The
      // credentials are held only in job memory, never stored in
      // the DB, results, report or audit, and cleared after the
      // run. Every other key/shape is still refused as before.
      const exemptTestAccountKey = allowSecurityTest && (
        (depth === 0 && key === 'testAccounts' && Array.isArray(val) && val.length <= 2)
        || (keyPath === 'testAccounts' && key === 'label'
          && typeof val === 'string' && val.length <= 64)
        || (keyPath === 'testAccounts' && key === 'username'
          && typeof val === 'string' && val.length <= 128)
        || (keyPath === 'testAccounts' && key === 'password'
          && typeof val === 'string' && val.length <= 256)
        || (keyPath === 'testAccounts' && key === 'loginUrl'
          && typeof val === 'string' && val.length <= 2048));
      const exemptScanKey = allowSecurityTest && (
        (depth === 0 && key === 'repo' && typeof val === 'string' && val.length <= 512)
        || (depth === 0 && key === 'githubToken' && typeof val === 'string' && val.length <= 512)
        || (depth === 0 && key === 'files' && Array.isArray(val)
          && val.length <= SECURITY_TEST_LIMITS.maxFiles)
        || (keyPath === 'files' && key === 'path'
          && typeof val === 'string' && val.length <= SECURITY_TEST_LIMITS.maxPathChars)
        || (keyPath === 'files' && key === 'content'
          && typeof val === 'string' && val.length <= SECURITY_TEST_LIMITS.maxLockfileBytes));
      if (FORBIDDEN_KEYS.has(normalised) && !exemptCode && !exemptScanKey && !exemptTestAccountKey) {
        throw err(400, 'IP_CONTENT_REJECTED',
          'payload carries a forbidden key: this backend stores no code, diff, tree, or file contents');
      }
      walk(val, depth + 1, keyPath ? `${keyPath}.${key}` : key);
    }
  };
  walk(body, 0);
}

// Free-text fields (names, labels, reasons) are routing metadata, not a
// side channel for code: single line, no code-like shapes, no long
// unbroken tokens (which is how snippets/base64 blobs would travel).
const CODE_LIKE_RE = /[{}<>]|=>|function\s*\(|require\s*\(|import\s+\S|SELECT\s+\S+\s+FROM|INSERT\s+INTO|<\/?[a-zA-Z][^>]*>/i;
function checkFreeText(value, field, { maxTokenChars = 40 } = {}) {
  if (/[\r\n\t`]/.test(value) || /[\u0000-\u001f\u007f]/.test(value)) {
    throw err(400, 'VALIDATION', `${field} must be a single line of plain text`);
  }
  if (CODE_LIKE_RE.test(value)) {
    throw err(400, 'VALIDATION', `${field} must be plain text, not code-like content`);
  }
  for (const token of value.split(/\s+/)) {
    if (token.length > maxTokenChars) {
      throw err(400, 'VALIDATION', `${field} contains an over-long token; keep it a short plain-text note`);
    }
  }
  return value;
}

function secretFromEnv(env, name) {
  if (env[name]) return env[name];
  const file = env[`${name}_FILE`];
  if (file) {
    // Docker/Kubernetes secret files. Fail closed if unreadable.
    return fs.readFileSync(file, 'utf8').trim();
  }
  return null;
}

function parseTrustProxy(value) {
  if (value === undefined || value === null || value === false || value === '' || value === '0') {
    return null;
  }
  if (value === true || value === '1' || value === 'true' || value === 'loopback') {
    return { loopback: true, exact: new Set(), cidrs: [] };
  }
  const out = { loopback: false, exact: new Set(), cidrs: [] };
  for (const part of String(value).split(',').map((s) => s.trim()).filter(Boolean)) {
    if (part === 'loopback') out.loopback = true;
    else if (part.includes('/')) out.cidrs.push(part);
    else if (net.isIP(part)) out.exact.add(part);
    else throw new Error(`PANGOLINE_TRUST_PROXY entry "${part}" is not an IP, CIDR, or "loopback"`);
  }
  return out;
}
function normaliseIp(ip) {
  if (!ip) return 'unknown';
  return ip.startsWith('::ffff:') ? ip.slice(7) : ip;
}
function isLoopback(ip) {
  return ip === '::1' || ip.startsWith('127.');
}
function ipInCidr(ip, cidr) {
  const [base, bitsRaw] = cidr.split('/');
  const bits = Number(bitsRaw);
  if (net.isIPv4(ip) && net.isIPv4(base) && Number.isInteger(bits) && bits >= 0 && bits <= 32) {
    const toInt = (s) => s.split('.').reduce((acc, o) => ((acc << 8) | Number(o)) >>> 0, 0);
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return (toInt(ip) & mask) === (toInt(base) & mask);
  }
  return false; // IPv6 CIDRs are not honoured; list exact addresses instead.
}
function isTrustedProxy(trust, ip) {
  if (!trust || !ip || ip === 'unknown') return false;
  if (trust.loopback && isLoopback(ip)) return true;
  if (trust.exact.has(ip)) return true;
  return trust.cidrs.some((cidr) => ipInCidr(ip, cidr));
}

// RFC 1918 private IPv4 only (10/8, 172.16/12, 192.168/16). Used to
// print the address a phone on the same Wi-Fi can actually reach in
// DEV LAN mode; loopback (127.0.0.1) only ever reaches the PC itself.
function isPrivateIPv4(ip) {
  if (!net.isIPv4(ip)) return false;
  const [a, b] = ip.split('.').map(Number);
  return a === 10
    || (a === 172 && b >= 16 && b <= 31)
    || (a === 192 && b === 168);
}
function lanUrls(port, interfaces = os.networkInterfaces()) {
  const seen = new Set();
  const urls = [];
  for (const entries of Object.values(interfaces || {})) {
    for (const entry of entries || []) {
      if (!entry || entry.internal || entry.family !== 'IPv4') continue;
      if (!isPrivateIPv4(entry.address) || seen.has(entry.address)) continue;
      seen.add(entry.address);
      urls.push(`http://${entry.address}:${port}`);
    }
  }
  // Home Wi-Fi (192.168.x.x) first, then 10.x, then 172.16-31.x.
  const rank = (url) => (url.startsWith('http://192.168.') ? 0
    : url.startsWith('http://10.') ? 1 : 2);
  return urls.sort((x, y) => rank(x) - rank(y) || x.localeCompare(y));
}

function createBackend(options = {}) {
  const env = process.env;
  const devMode = options.devMode !== undefined
    ? Boolean(options.devMode)
    : env.PANGOLINE_DEV_MODE === '1';
  // DEV LAN: local phone-pairing test only. Lets a phone on the same
  // Wi-Fi reach this PC (bind 0.0.0.0 instead of loopback). It is
  // valid ONLY together with dev mode; on its own it refuses to
  // start, so it can never widen a production/public deployment.
  const devLan = options.devLan !== undefined
    ? Boolean(options.devLan)
    : env.PANGOLINE_DEV_LAN === '1';
  if (devLan && !devMode) {
    throw new Error('PANGOLINE_DEV_LAN requires PANGOLINE_DEV_MODE=1; refusing to start: '
      + 'DEV LAN is a local same-Wi-Fi phone-pairing test only, never public/production');
  }
  const config = {
    devMode,
    devLan,
    dbPath: options.dbPath || env.PANGOLINE_DB_PATH || path.join(__dirname, '..', 'data', 'backend.db'),
    dataDir: options.dataDir || env.PANGOLINE_DATA_DIR || null,
    adminUser: options.adminUser || env.PANGOLINE_ADMIN_USER || 'operator',
    adminPassword: options.adminPassword || secretFromEnv(env, 'PANGOLINE_ADMIN_PASSWORD'),
    signerPassphrase: options.signerPassphrase || secretFromEnv(env, 'PANGOLINE_SIGNER_PASSPHRASE'),
    // Licence enforcement is ON by default. Testing-free (licence expiry
    // does not block delivery) is an explicit opt-in only:
    // PANGOLINE_TESTING_FREE=1. It is never the production default.
    testingFree: options.testingFree !== undefined
      ? Boolean(options.testingFree)
      : (env.PANGOLINE_TESTING_FREE === '1' || env.PANGOLINE_TESTING_FREE === 'true'),
    seedDemo: options.seedDemo !== undefined ? Boolean(options.seedDemo) : env.PANGOLINE_SEED_DEMO === '1',
    rateLimitPerMinute: options.rateLimitPerMinute || Number(env.PANGOLINE_RATE_LIMIT_PER_MINUTE || 300),
    bodyLimitBytes: options.bodyLimitBytes || Number(env.PANGOLINE_BODY_LIMIT_BYTES || 65536),
    trustProxy: parseTrustProxy(
      options.trustProxy !== undefined ? options.trustProxy : env.PANGOLINE_TRUST_PROXY),
    retentionDays: options.retentionDays !== undefined
      ? Number(options.retentionDays)
      : Number(env.PANGOLINE_RETENTION_DAYS || 30),
    // Security Test run log retention: its own longer window
    // (who ran what, when), default 365 days. See src/retention.js.
    securityTestRetentionDays: options.securityTestRetentionDays !== undefined
      ? Number(options.securityTestRetentionDays)
      : Number(env.PANGOLINE_SECURITY_TEST_RETENTION_DAYS || 365),
    storePlainArea: options.storePlainArea !== undefined
      ? Boolean(options.storePlainArea)
      : env.PANGOLINE_STORE_PLAIN_AREA === '1',
    purgeIntervalMs: options.purgeIntervalMs !== undefined ? Number(options.purgeIntervalMs) : DAY,
    // Security Test may probe loopback/LAN targets only in explicit
    // dev mode (or DEV LAN); production runs are SSRF-guarded to
    // public addresses, metadata always refused.
    securityTestAllowLocal: devMode || devLan
      || (options.securityTestAllowLocal === true && devMode),
    // GitHub API base for operator repo-fetch scans. Production
    // is pinned to api.github.com; an override is honoured only
    // in explicit dev mode (tests / local fixture).
    githubApiBase: devMode
      ? (options.githubApiBase || env.PANGOLINE_GITHUB_API_BASE
        || 'https://api.github.com')
      : 'https://api.github.com',
    guardConfig: options.guardConfig,
    guardConfigPath: options.guardConfigPath || env.PANGOLINE_GUARD_CONFIG || null,
    now: options.now || (() => Date.now()),
  };
  if (!Number.isInteger(config.retentionDays) || config.retentionDays < 1 || config.retentionDays > 3650) {
    throw new Error('PANGOLINE_RETENTION_DAYS must be an integer between 1 and 3650');
  }
  if (!Number.isInteger(config.securityTestRetentionDays)
    || config.securityTestRetentionDays < 1 || config.securityTestRetentionDays > 3650) {
    throw new Error('PANGOLINE_SECURITY_TEST_RETENTION_DAYS must be an integer between 1 and 3650');
  }
  if (config.seedDemo && !config.devMode) {
    throw new Error('PANGOLINE_SEED_DEMO requires PANGOLINE_DEV_MODE=1; refusing to seed demo data in production mode');
  }
  if (!config.dataDir) config.dataDir = path.dirname(path.resolve(config.dbPath));
  fs.mkdirSync(config.dataDir, { recursive: true });
  fs.mkdirSync(path.dirname(path.resolve(config.dbPath)), { recursive: true });

  // ---- Secrets: fail closed outside explicit dev mode ----
  // There are no known default credentials in code, compose, or docs.
  // Production mode refuses to start without strong secrets from env or
  // secret files. Dev mode (PANGOLINE_DEV_MODE=1; loopback only, or
  // 0.0.0.0 with the explicit PANGOLINE_DEV_LAN=1 phone-test opt-in)
  // generates random per-install secrets and stores them 0600 in the
  // data dir, printing the operator password once at first generation.
  if (config.devMode) {
    const devSecretsPath = path.join(config.dataDir, 'dev-secrets.json');
    let devSecrets = {};
    try {
      const parsed = JSON.parse(fs.readFileSync(devSecretsPath, 'utf8'));
      if (parsed && typeof parsed === 'object') devSecrets = parsed;
    } catch { /* first run, or unreadable: treated as absent below */ }
    const persistedAdmin = typeof devSecrets.adminPassword === 'string'
      && devSecrets.adminPassword.length > 0
      && !KNOWN_WEAK_SECRETS.has(devSecrets.adminPassword)
      ? devSecrets.adminPassword : null;
    const persistedSigner = typeof devSecrets.signerPassphrase === 'string'
      && devSecrets.signerPassphrase.length >= MIN_SECRET_LENGTH
      ? devSecrets.signerPassphrase : null;
    // Legacy dev data dir: an older build generated fresh dev secrets
    // on every run and never persisted them, so an existing signer key
    // is encrypted with a passphrase nobody has any more. Generating a
    // new one here would only fail later with "cannot decrypt signer
    // key" after looking started. Refuse up front, in plain words,
    // with the exact recovery. (Production is unaffected: it never
    // generates secrets and still fails closed on a wrong passphrase.)
    if (!config.signerPassphrase && !persistedSigner
      && fs.existsSync(path.join(config.dataDir, 'signer-key.json'))) {
      throw new Error('dev data folder already has a signer key from an older run, '
        + 'but no saved dev secrets to unlock it, so the backend cannot start with this folder. '
        + `Recovery (dev data only): rename or delete the data folder (${config.dataDir}) `
        + 'and start again for a fresh dev install, or set PANGOLINE_SIGNER_PASSPHRASE '
        + '(16+ characters) to the passphrase the key was created with and keep using '
        + 'that same value on every start.');
    }
    let generatedAdmin = false;
    let dirty = false;
    if (!config.adminPassword) {
      config.adminPassword = persistedAdmin || randomToken('dev-');
      if (!persistedAdmin) generatedAdmin = true;
      if (devSecrets.adminPassword !== config.adminPassword) dirty = true;
      devSecrets.adminPassword = config.adminPassword;
    }
    if (!config.signerPassphrase) {
      config.signerPassphrase = persistedSigner || randomToken('dev-');
      if (devSecrets.signerPassphrase !== config.signerPassphrase) dirty = true;
      devSecrets.signerPassphrase = config.signerPassphrase;
    }
    // Persist on ANY generation (admin or signer), so a restart with
    // the same data folder always reuses the same dev secrets and the
    // signer key stays decryptable. Labelled dev-only in the file.
    if (dirty || !fs.existsSync(devSecretsPath)) {
      const record = {
        note: 'DEV ONLY generated secrets for local testing. Never use for real data or production.',
        ...devSecrets,
      };
      fs.writeFileSync(devSecretsPath, JSON.stringify(record, null, 2), { mode: 0o600 });
      try { fs.chmodSync(devSecretsPath, 0o600); } catch { /* best effort */ }
    }
    if (generatedAdmin) {
      // Printed by the CLI entry point only after a successful listen,
      // so a failed start never looks like a running backend.
      config.devGeneratedAdminPassword = config.adminPassword;
    }
  } else {
    for (const [label, value, envName, minLength] of [
      // Operator password: no length rule, known defaults still refused.
      ['operator password', config.adminPassword, 'PANGOLINE_ADMIN_PASSWORD', 0],
      ['signer passphrase', config.signerPassphrase, 'PANGOLINE_SIGNER_PASSPHRASE', MIN_SECRET_LENGTH],
    ]) {
      if (!value) {
        throw new Error(`refusing to start: ${envName} (or ${envName}_FILE) is required outside dev mode (PANGOLINE_DEV_MODE=1 is local development only: loopback, or same-Wi-Fi with PANGOLINE_DEV_LAN=1)`);
      }
      if (KNOWN_WEAK_SECRETS.has(value)) {
        throw new Error(`refusing to start: ${label} is a known default; set a unique ${envName}`);
      }
      if (value.length < minLength) {
        throw new Error(`refusing to start: ${label} is shorter than ${minLength} characters; set a strong unique ${envName}`);
      }
    }
    if (config.adminPassword === config.signerPassphrase) {
      throw new Error('refusing to start: operator password and signer passphrase must be different secrets');
    }
  }

  const db = new DatabaseSync(config.dbPath);
  db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');
  db.exec(`
    CREATE TABLE IF NOT EXISTS operators (
      id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL, password_version INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY, operator_id TEXT NOT NULL,
      pwd_version INTEGER, expires_at TEXT NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS stepups (
      token_hash TEXT PRIMARY KEY, operator_id TEXT NOT NULL,
      action_hash TEXT NOT NULL, expires_at TEXT NOT NULL,
      used_at TEXT, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS workspaces (
      id TEXT PRIMARY KEY, name TEXT NOT NULL, contact_ref TEXT,
      licence_tier TEXT NOT NULL, licence_expires_at TEXT NOT NULL,
      api_key_hash TEXT NOT NULL, demo INTEGER NOT NULL DEFAULT 0,
      revoked_at TEXT, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS licence_renewals (
      id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, days INTEGER NOT NULL,
      state TEXT NOT NULL, created_at TEXT NOT NULL,
      decided_at TEXT, decided_by TEXT);
    CREATE TABLE IF NOT EXISTS apps (
      workspace_id TEXT NOT NULL, app_id TEXT NOT NULL, label TEXT,
      publish_mode TEXT, connector_ref TEXT, created_at TEXT NOT NULL,
      PRIMARY KEY (workspace_id, app_id));
    CREATE TABLE IF NOT EXISTS devices (
      workspace_id TEXT NOT NULL, device_id TEXT NOT NULL, developer_id TEXT,
      public_key TEXT NOT NULL, signing_public_key TEXT, label TEXT,
      role TEXT, kind TEXT, ip_name TEXT, developer_name TEXT,
      last_seen_at TEXT, desktop_public_key TEXT, desktop_fingerprint TEXT,
      state TEXT NOT NULL, created_at TEXT NOT NULL, revoked_at TEXT,
      PRIMARY KEY (workspace_id, device_id));
    -- One developer pairing, issued by the IP admin. Only the code
    -- hash is stored; the plaintext code is shown once at issue. One
    -- code redeems at most one authenticator (phone) AND at most one
    -- IDE device for the same developer/role/grants/app (see
    -- pairing_redemptions); a second redeem of the same kind is a
    -- replay and is refused. The kind column is the optional legacy
    -- selector older clients sent at issue: it is recorded/echoed and
    -- used only as the default kind for a legacy redeem that names
    -- none; it never restricts which kinds may redeem. The pending
    -- grants ride on the pairing record and become real grants only
    -- on IP-admin approval. Device states: pending_approval -> paired
    -- (active) or rejected; revoked is terminal via register.
    CREATE TABLE IF NOT EXISTS pairing_codes (
      id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, code_hash TEXT NOT NULL,
      ip_name TEXT NOT NULL, developer_id TEXT NOT NULL, developer_name TEXT,
      role TEXT NOT NULL, grants_json TEXT NOT NULL, state TEXT NOT NULL,
      kind TEXT, app_id TEXT, desktop_public_key TEXT, desktop_fingerprint TEXT,
      device_id TEXT, expires_at TEXT NOT NULL, created_at TEXT NOT NULL,
      redeemed_at TEXT, decided_at TEXT, decided_by TEXT);
    CREATE UNIQUE INDEX IF NOT EXISTS pairing_codes_hash
      ON pairing_codes (code_hash);
    CREATE TABLE IF NOT EXISTS pairing_redemptions (
      pairing_id TEXT NOT NULL, workspace_id TEXT NOT NULL,
      kind TEXT NOT NULL, device_id TEXT NOT NULL, state TEXT NOT NULL,
      redeemed_at TEXT NOT NULL, decided_at TEXT, decided_by TEXT,
      PRIMARY KEY (pairing_id, kind));
    -- Folder grants belong to the developer + app, not to a device:
    -- one grant set applies to every paired device of that developer
    -- (phone and IDE alike; there is no phone/IDE grant split).
    -- app_id '' is the legacy all-apps scope; a named app_id scopes
    -- the grant to that app and overrides the all-apps access for
    -- the same area in that app. Issued only by the IP admin
    -- (pairing approval or POST /api/grants); devices display them,
    -- they cannot add any. Area is stored plain by necessity: it is
    -- the routing rule checked at token issue and shown back to the
    -- granted device.
    CREATE TABLE IF NOT EXISTS developer_grants (
      workspace_id TEXT NOT NULL, developer_id TEXT NOT NULL,
      app_id TEXT NOT NULL DEFAULT '', area TEXT NOT NULL,
      access TEXT NOT NULL, created_at TEXT NOT NULL,
      PRIMARY KEY (workspace_id, developer_id, app_id, area));
    -- Legacy per-device grant mirror, kept in sync from
    -- developer_grants for older readers of the device registry.
    -- Enforcement reads developer_grants, never this mirror alone
    -- when the device has a developer.
    CREATE TABLE IF NOT EXISTS grants (
      workspace_id TEXT NOT NULL, device_id TEXT NOT NULL,
      area TEXT NOT NULL, access TEXT NOT NULL, created_at TEXT NOT NULL,
      PRIMARY KEY (workspace_id, device_id, area));
    CREATE TABLE IF NOT EXISTS tokens (
      token_hash TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, app_id TEXT,
      action TEXT NOT NULL, area TEXT, area_hash TEXT, subject_id TEXT,
      device_id TEXT, diff_hash TEXT, nonce_hash TEXT NOT NULL,
      code_hash TEXT, code_attempts INTEGER NOT NULL DEFAULT 0,
      expires_at TEXT NOT NULL, state TEXT NOT NULL, created_at TEXT NOT NULL,
      used_at TEXT, revoked_at TEXT);
    CREATE TABLE IF NOT EXISTS code_relays (
      token_hash TEXT PRIMARY KEY, workspace_id TEXT NOT NULL,
      device_id TEXT NOT NULL, app_id TEXT, area TEXT, action TEXT,
      packet_json TEXT NOT NULL,
      expires_at TEXT NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS signals (
      id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, type TEXT NOT NULL,
      app_id TEXT, submission_id TEXT, diff_hash TEXT, base_hash TEXT,
      actor_id TEXT, approver_id TEXT, actor_device_id TEXT,
      approver_device_id TEXT, idempotency_key TEXT, state TEXT NOT NULL,
      reason TEXT, severity TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
    CREATE UNIQUE INDEX IF NOT EXISTS signals_idempotency
      ON signals (workspace_id, idempotency_key) WHERE idempotency_key IS NOT NULL;
    -- Submission relay packets: ciphertext only. The plaintext packet
    -- zip (submission.json + changed files) is encrypted on the
    -- developer PC to a key derived from the workspace key, so this
    -- backend can route and hold it for Desktop Authority without
    -- ever being able to read the code. message/areas are routing
    -- metadata for the Desktop queue list. ciphertext is set NULL
    -- when Desktop acknowledges download (ack route).
    CREATE TABLE IF NOT EXISTS submission_packets (
      id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL,
      submission_id TEXT NOT NULL, app_id TEXT,
      submitter_device_id TEXT, developer_id TEXT, message TEXT,
      areas_json TEXT, diff_hash TEXT, base_hash TEXT, nonce TEXT,
      ciphertext TEXT, packet_alg TEXT, ephemeral_public_key TEXT,
      state TEXT NOT NULL, publish_commit TEXT,
      created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
      UNIQUE (workspace_id, submission_id));
    -- Fetch-request relay packets: ciphertext only, sealed by
    -- Desktop to the requesting IDE PC's X25519 key (zip of exactly
    -- the granted folders). ciphertext is set NULL on ack/expiry.
    CREATE TABLE IF NOT EXISTS fetch_requests (
      id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL,
      developer_id TEXT, device_id TEXT NOT NULL, app_id TEXT NOT NULL,
      folders_json TEXT NOT NULL,
      packet_alg TEXT, ephemeral_public_key TEXT, nonce TEXT,
      ciphertext TEXT, state TEXT NOT NULL,
      expires_at TEXT NOT NULL, created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS fetch_requests_workspace_state
      ON fetch_requests (workspace_id, state, created_at);
    -- Code-verification lock: 2 wrong phone-code attempts lock the
    -- developer's code verification for 5 minutes (persisted, so a
    -- restart does not clear it). Keyed by developer (device_id is
    -- the device that triggered it); no code is stored here.
    CREATE TABLE IF NOT EXISTS code_locks (
      workspace_id TEXT NOT NULL, developer_id TEXT NOT NULL,
      device_id TEXT NOT NULL DEFAULT '', app_id TEXT NOT NULL DEFAULT '',
      failures INTEGER NOT NULL DEFAULT 0,
      locked_until TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
      PRIMARY KEY (workspace_id, developer_id, device_id, app_id));
    CREATE TABLE IF NOT EXISTS signal_acks (
      signal_id TEXT NOT NULL, server_id TEXT NOT NULL, ack_state TEXT NOT NULL,
      created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
      PRIMARY KEY (signal_id, server_id));
    CREATE TABLE IF NOT EXISTS emergency (
      workspace_id TEXT PRIMARY KEY, locked INTEGER NOT NULL DEFAULT 0,
      reason TEXT, servers_json TEXT, signal_id TEXT, updated_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS audit_anchors (
      id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id TEXT NOT NULL,
      seq INTEGER NOT NULL, chain_head TEXT NOT NULL, created_at TEXT NOT NULL,
      UNIQUE (workspace_id, seq));
    CREATE TABLE IF NOT EXISTS device_nonces (
      workspace_id TEXT NOT NULL, device_id TEXT NOT NULL,
      nonce_hash TEXT NOT NULL, expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL,
      PRIMARY KEY (workspace_id, device_id, nonce_hash));
    -- Hash-only activity log: who/what/when for Desktop's device
    -- registry and activity screens. Area is stored hashed; never a
    -- code, diff, or file content. Recorded by the backend itself on
    -- the routes, never trusted from clients.
    CREATE TABLE IF NOT EXISTS activity (
      id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id TEXT NOT NULL,
      developer_id TEXT, device_id TEXT, kind TEXT, type TEXT NOT NULL,
      area_hash TEXT, submission_id TEXT, state TEXT,
      created_at TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS activity_workspace
      ON activity (workspace_id, id DESC);
    CREATE TABLE IF NOT EXISTS operator_audit (
      id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL,
      action TEXT NOT NULL, target TEXT, detail TEXT,
      created_at TEXT NOT NULL);
    -- Pangoline Security Test runs: the audit log of who ran a
    -- Security Test. Workspace, actor (id/name/role/device, derived
    -- from the authenticated identity, never the request body),
    -- target, start/end, status, counts (counts_json) and the
    -- proxy-aware source IP + user-agent of the start request.
    -- Target + counts + evidence summaries only: response bodies,
    -- scanned file contents and test-account passwords are never
    -- stored (see src/security-test.js).
    CREATE TABLE IF NOT EXISTS security_test_runs (
      id TEXT PRIMARY KEY, workspace_id TEXT, target_type TEXT NOT NULL,
      target TEXT NOT NULL, profile TEXT NOT NULL, status TEXT NOT NULL,
      progress_done INTEGER NOT NULL DEFAULT 0,
      progress_total INTEGER NOT NULL DEFAULT 0, phase TEXT,
      counts_json TEXT, requests_made INTEGER, error TEXT,
      created_by TEXT, actor_id TEXT, actor_name TEXT, actor_role TEXT,
      actor_device_id TEXT, source_ip TEXT, user_agent TEXT,
      created_at TEXT NOT NULL,
      started_at TEXT, completed_at TEXT);
    CREATE TABLE IF NOT EXISTS security_test_results (
      id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL,
      check_id TEXT NOT NULL, category TEXT NOT NULL, title TEXT NOT NULL,
      status TEXT NOT NULL, severity TEXT NOT NULL, level TEXT NOT NULL,
      evidence TEXT NOT NULL, remediation TEXT, engine_json TEXT,
      created_at TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS security_test_results_run
      ON security_test_results (run_id, id);
    CREATE INDEX IF NOT EXISTS security_test_runs_workspace
      ON security_test_runs (workspace_id, created_at DESC);
  `);
  // Migrations for databases created by earlier builds.
  const addColumn = (table, column, definition) => {
    const cols = db.prepare(`PRAGMA table_info(${table})`).all().map((c) => c.name);
    if (!cols.includes(column)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
  };
  addColumn('operators', 'password_version', 'INTEGER NOT NULL DEFAULT 1');
  addColumn('sessions', 'pwd_version', 'INTEGER');
  addColumn('devices', 'signing_public_key', 'TEXT');
  addColumn('tokens', 'area_hash', 'TEXT');
  addColumn('signals', 'actor_device_id', 'TEXT');
  addColumn('signals', 'approver_device_id', 'TEXT');
  addColumn('devices', 'role', 'TEXT');
  addColumn('devices', 'kind', 'TEXT');
  addColumn('devices', 'ip_name', 'TEXT');
  addColumn('tokens', 'code_hash', 'TEXT');
  addColumn('tokens', 'code_attempts', 'INTEGER NOT NULL DEFAULT 0');
  addColumn('devices', 'developer_name', 'TEXT');
  addColumn('devices', 'last_seen_at', 'TEXT');
  addColumn('devices', 'desktop_public_key', 'TEXT');
  addColumn('devices', 'desktop_fingerprint', 'TEXT');
  addColumn('pairing_codes', 'kind', 'TEXT');
  addColumn('pairing_codes', 'app_id', 'TEXT');
  addColumn('pairing_codes', 'desktop_public_key', 'TEXT');
  addColumn('pairing_codes', 'desktop_fingerprint', 'TEXT');
  addColumn('submission_packets', 'packet_alg', 'TEXT');
  addColumn('submission_packets', 'ephemeral_public_key', 'TEXT');
  addColumn('security_test_runs', 'phase', 'TEXT');
  addColumn('security_test_runs', 'actor_id', 'TEXT');
  addColumn('security_test_runs', 'actor_name', 'TEXT');
  addColumn('security_test_runs', 'actor_role', 'TEXT');
  addColumn('security_test_runs', 'actor_device_id', 'TEXT');
  addColumn('security_test_runs', 'source_ip', 'TEXT');
  addColumn('security_test_runs', 'user_agent', 'TEXT');
  // Per-engine check counts (engineStats JSON) on summary rows;
  // null on every other row and on runs recorded before this
  // column existed (those report an honest minimum total).
  addColumn('security_test_results', 'engine_json', 'TEXT');
  // code_locks v2: keyed developer+device+app with failure count.
  {
    const cols = db.prepare('PRAGMA table_info(code_locks)').all()
      .map((c) => c.name);
    if (!cols.includes('app_id') || !cols.includes('failures')) {
      db.exec(`ALTER TABLE code_locks RENAME TO code_locks_old;
        CREATE TABLE code_locks (
          workspace_id TEXT NOT NULL, developer_id TEXT NOT NULL,
          device_id TEXT NOT NULL DEFAULT '', app_id TEXT NOT NULL DEFAULT '',
          failures INTEGER NOT NULL DEFAULT 0,
          locked_until TEXT, created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          PRIMARY KEY (workspace_id, developer_id, device_id, app_id));
        INSERT OR IGNORE INTO code_locks
          (workspace_id, developer_id, device_id, app_id, failures,
           locked_until, created_at, updated_at)
          SELECT workspace_id, developer_id, COALESCE(device_id, ''), '',
            0, locked_until, created_at, updated_at FROM code_locks_old;
        DROP TABLE code_locks_old;`);
    }
  }
  db.exec(`CREATE INDEX IF NOT EXISTS security_test_runs_actor
    ON security_test_runs (workspace_id, actor_id, created_at DESC)`);
  // Backfills for databases created before unified pairing /
  // developer+app grants. Idempotent: existing rows win.
  db.exec(`
    INSERT OR IGNORE INTO pairing_redemptions
      (pairing_id, workspace_id, kind, device_id, state, redeemed_at,
       decided_at, decided_by)
    SELECT p.id, p.workspace_id,
      CASE WHEN d.kind IN ('authenticator', 'ide') THEN d.kind
           WHEN p.kind IN ('authenticator', 'ide') THEN p.kind
           ELSE 'authenticator' END,
      p.device_id,
      CASE p.state WHEN 'approved' THEN 'approved'
                   WHEN 'rejected' THEN 'rejected'
                   ELSE 'pending_approval' END,
      COALESCE(p.redeemed_at, p.created_at), p.decided_at, p.decided_by
    FROM pairing_codes p
    LEFT JOIN devices d
      ON d.workspace_id = p.workspace_id AND d.device_id = p.device_id
    WHERE p.device_id IS NOT NULL AND p.state IN ('redeemed', 'approved', 'rejected');
    INSERT INTO developer_grants
      (workspace_id, developer_id, app_id, area, access, created_at)
    SELECT g.workspace_id, d.developer_id, '', g.area,
      CASE WHEN MAX(g.access = 'edit') THEN 'edit' ELSE 'read-only' END,
      MIN(g.created_at)
    FROM grants g
    JOIN devices d
      ON d.workspace_id = g.workspace_id AND d.device_id = g.device_id
    WHERE d.developer_id IS NOT NULL AND d.state = 'paired'
    GROUP BY g.workspace_id, d.developer_id, g.area
    ON CONFLICT(workspace_id, developer_id, app_id, area) DO NOTHING;
  `);

  let signer;
  try {
    signer = createSigner(config.dataDir, config.signerPassphrase);
  } catch (e) {
    if (config.devMode && /cannot decrypt signer key/.test(e.message)) {
      throw new Error('cannot decrypt the dev signer key in this data folder '
        + '(the saved dev secrets do not match the key). '
        + `Recovery (dev data only): rename or delete the data folder (${config.dataDir}) `
        + 'and start again for a fresh dev install, or set PANGOLINE_SIGNER_PASSPHRASE '
        + '(16+ characters) to the passphrase the key was created with and keep using '
        + 'that same value on every start.');
    }
    throw e;
  }
  const nowIso = () => new Date(config.now()).toISOString();
  // 2 wrong attempts -> 5-minute lock for developer+device+IP/app.
  const codeLockActive = (wsId, developerId, deviceId, appId) => {
    if (!developerId) return null;
    const rows = db.prepare(`SELECT * FROM code_locks
      WHERE workspace_id = ? AND developer_id = ?
        AND (? IS NULL OR device_id = ?)
        AND (? IS NULL OR app_id = ? OR app_id = '')
        AND locked_until IS NOT NULL AND locked_until > ?
      ORDER BY locked_until DESC`).all(wsId, developerId,
      deviceId || null, deviceId || null, appId || null, appId || null,
      nowIso());
    if (!rows.length) return null;
    const lockedUntil = rows[0].locked_until;
    return { locked_until: lockedUntil,
      retry_after_seconds: Math.max(1,
        Math.ceil((Date.parse(lockedUntil) - config.now()) / 1000)) };
  };
  const recordCodeFailure = (wsId, developerId, deviceId, appId) => {
    const dev = developerId || deviceId || '';
    const devId = deviceId || '';
    const app = appId || '';
    const row = db.prepare(`SELECT * FROM code_locks
      WHERE workspace_id = ? AND developer_id = ? AND device_id = ?
        AND app_id = ?`).get(wsId, dev, devId, app);
    const lockExpired = row && row.locked_until
      && Date.parse(row.locked_until) <= config.now();
    const failures = (lockExpired ? 0 : Number(row && row.failures) || 0) + 1;
    const lockedUntil = failures >= CODE_MAX_WRONG_ATTEMPTS
      ? new Date(config.now() + CODE_LOCK_MS).toISOString()
      : (row && !lockExpired ? row.locked_until : null);
    db.prepare(`INSERT INTO code_locks
      (workspace_id, developer_id, device_id, app_id, failures,
       locked_until, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(workspace_id, developer_id, device_id, app_id)
      DO UPDATE SET failures = excluded.failures,
        locked_until = excluded.locked_until,
        updated_at = excluded.updated_at`)
      .run(wsId, dev, devId, app, failures, lockedUntil, nowIso(), nowIso());
    return { failures, locked_until: lockedUntil,
      retry_after_seconds: lockedUntil ? Math.max(1,
        Math.ceil((Date.parse(lockedUntil) - config.now()) / 1000)) : 0,
      attempts_remaining: Math.max(0, CODE_MAX_WRONG_ATTEMPTS - failures) };
  };
  const clearCodeFailures = (wsId, developerId, deviceId, appId) => {
    db.prepare(`DELETE FROM code_locks WHERE workspace_id = ?
      AND developer_id = ? AND device_id = ? AND app_id = ?`)
      .run(wsId, developerId || deviceId || '', deviceId || '', appId || '');
  };
  const codeLockedBody = (lock) => ({
    attempts_remaining: 0, locked: true,
    locked_until: lock.locked_until,
    retry_after_seconds: lock.retry_after_seconds });

  // System workspace for guard alerts: a real row (revoked, random key
  // hash, filtered from operator lists/counts) so alert signals are
  // never orphans pointing at a workspace that does not exist.
  if (!db.prepare('SELECT id FROM workspaces WHERE id = ?').get(SYSTEM_WORKSPACE)) {
    const t = nowIso();
    db.prepare(`INSERT INTO workspaces (id, name, contact_ref, licence_tier, licence_expires_at,
      api_key_hash, demo, revoked_at, created_at) VALUES (?, ?, NULL, 'basic', ?, ?, 0, ?, ?)`)
      .run(SYSTEM_WORKSPACE, 'Pangoline guard (system)',
        new Date(config.now() + 3650 * DAY).toISOString(),
        sha256hex(randomToken('ws_')), t, t);
  }

  const guardLoaded = loadGuardConfig({
    dataDir: config.dataDir, signer,
    override: config.guardConfig, configPath: config.guardConfigPath,
  });
  const guard = new PangolineGuard({
    db, config: guardLoaded.config, configSource: guardLoaded.source,
    now: config.now, rateLimitPerMinute: config.rateLimitPerMinute,
    dataDir: config.dataDir,
    recordAlert: ({ workspaceId, severity, reason }) => insertSignal(workspaceId, {
      type: 'alert', actorId: 'pangoline-guard', state: 'recorded', severity, reason,
    }),
  });

  function auditOperator(actor, action, target = null, detail = null) {
    db.prepare('INSERT INTO operator_audit (actor, action, target, detail, created_at) VALUES (?, ?, ?, ?, ?)')
      .run(String(actor).slice(0, 128), action,
        target ? String(target).slice(0, 256) : null,
        detail ? String(detail).slice(0, 140) : null, nowIso());
  }

  // Hash-only activity recording (see activity table). Area is hashed;
  // no code/diff/content ever lands here.
  function recordActivity(wsId, { developerId = null, deviceId = null, kind = null,
    type, area = null, submissionId = null, state = null } = {}) {
    try {
      db.prepare(`INSERT INTO activity (workspace_id, developer_id, device_id, kind,
        type, area_hash, submission_id, state, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
        .run(wsId, developerId, deviceId, kind, type,
          area ? sha256hex(area) : null, submissionId, state, nowIso());
    } catch (e) { console.error('activity record failed:', e.message); }
  }
  function recordSubmissionQueued(wsId, fields) {
    // One queue entry per submission, however it arrived (packet
    // upload and/or submit signal).
    const seen = db.prepare(`SELECT id FROM activity WHERE workspace_id = ?
      AND type = 'submission_queued' AND submission_id = ? LIMIT 1`)
      .get(wsId, fields.submissionId);
    if (!seen) recordActivity(wsId, { ...fields, type: 'submission_queued' });
  }
  function touchDevice(wsId, deviceId) {
    db.prepare('UPDATE devices SET last_seen_at = ? WHERE workspace_id = ? AND device_id = ?')
      .run(nowIso(), wsId, deviceId);
  }

  // Seed / rotate the operator account from the environment. A changed
  // password bumps password_version and revokes every session and
  // step-up token, so rotating the env secret actually kicks out
  // whoever held the old session.
  const existingOp = db.prepare('SELECT * FROM operators WHERE username = ?').get(config.adminUser);
  if (existingOp) {
    if (!verifyPassword(config.adminPassword, existingOp.password_hash)) {
      db.prepare('UPDATE operators SET password_hash = ?, password_version = password_version + 1 WHERE id = ?')
        .run(hashPassword(config.adminPassword), existingOp.id);
      db.prepare('DELETE FROM sessions WHERE operator_id = ?').run(existingOp.id);
      db.prepare('DELETE FROM stepups WHERE operator_id = ?').run(existingOp.id);
      auditOperator('system', 'operator.password_rotated', config.adminUser,
        'password changed via environment; all sessions revoked');
    }
  } else {
    db.prepare('INSERT INTO operators (id, username, password_hash, password_version, created_at) VALUES (?, ?, ?, 1, ?)')
      .run(crypto.randomUUID(), config.adminUser, hashPassword(config.adminPassword), nowIso());
  }

  if (config.seedDemo && !db.prepare('SELECT id FROM workspaces WHERE demo = 1').get()) {
    const wsId = crypto.randomUUID();
    const t = nowIso();
    db.prepare(`INSERT INTO workspaces (id, name, contact_ref, licence_tier, licence_expires_at,
      api_key_hash, demo, created_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?)`)
      .run(wsId, 'Demo workspace (demo)', 'demo', 'advanced',
        new Date(config.now() + 365 * DAY).toISOString(), sha256hex(randomToken('ws_')), t);
    db.prepare(`INSERT INTO apps (workspace_id, app_id, label, publish_mode, connector_ref, created_at)
      VALUES (?, ?, ?, ?, ?, ?)`).run(wsId, 'demo-app', 'Demo app (demo)', 'connector', 'demo-connector', t);
    db.prepare(`INSERT INTO signals (id, workspace_id, type, app_id, actor_id, state, severity, created_at, updated_at)
      VALUES (?, ?, 'alert', 'demo-app', 'demo', 'recorded', 'info', ?, ?)`)
      .run(crypto.randomUUID(), wsId, t, t);
    db.prepare('INSERT INTO audit_anchors (workspace_id, seq, chain_head, created_at) VALUES (?, 1, ?, ?)')
      .run(wsId, sha256hex('demo-anchor'), t);
  }

  // ---------- retention ----------
  // Routing metadata is retained for config.retentionDays (default 30),
  // then purged: signals (including alerts), tokens, acks, expired
  // nonces/sessions/step-ups/dedupe rows. Audit anchors are kept: they
  // are the hash-chain proof and carry no activity detail. The signal
  // backing a workspace's current emergency state is also kept.
  function purgeRetention() {
    return purgeRetentionDb(db, config.retentionDays, config.now(), {
      securityTestRetentionDays: config.securityTestRetentionDays,
    });
  }
  try { purgeRetention(); } catch (e) { console.error('startup retention purge failed:', e.message); }
  let purgeTimer = null;
  if (config.purgeIntervalMs > 0) {
    purgeTimer = setInterval(() => {
      try { purgeRetention(); } catch (e) { console.error('retention purge failed:', e.message); }
    }, config.purgeIntervalMs);
    if (purgeTimer.unref) purgeTimer.unref();
  }

  // ---------- helpers ----------
  function workspaceView(ws) {
    return {
      id: ws.id, name: ws.name, contactRef: ws.contact_ref,
      licenceTier: ws.licence_tier,
      licenceState: ws.revoked_at ? 'revoked' : licenceStateOf(ws.licence_expires_at, config.now()),
      licenceExpiresAt: ws.licence_expires_at,
      demo: Boolean(ws.demo), revokedAt: ws.revoked_at, createdAt: ws.created_at,
    };
  }
  function signalView(sig) {
    const acks = db.prepare('SELECT server_id, ack_state, updated_at FROM signal_acks WHERE signal_id = ? ORDER BY server_id')
      .all(sig.id).map((a) => ({ serverId: a.server_id, ackState: a.ack_state, updatedAt: a.updated_at }));
    return {
      id: sig.id, workspaceId: sig.workspace_id, type: sig.type, appId: sig.app_id,
      submissionId: sig.submission_id, diffHash: sig.diff_hash, baseHash: sig.base_hash,
      actorId: sig.actor_id, approverId: sig.approver_id,
      actorDeviceId: sig.actor_device_id || null,
      approverDeviceId: sig.approver_device_id || null,
      state: sig.state, reason: sig.reason, severity: sig.severity, acks,
      createdAt: sig.created_at, updatedAt: sig.updated_at,
    };
  }
  function tokenView(t) {
    return {
      tokenHash: t.token_hash, workspaceId: t.workspace_id, appId: t.app_id,
      action: t.action,
      // Area (folder/module path) is stored hashed by default; the plain
      // area is present only when PANGOLINE_STORE_PLAIN_AREA=1 was set
      // at issue time. areaHash always allows correlation without the path.
      area: t.area || null, areaHash: t.area_hash || null,
      subjectId: t.subject_id, deviceId: t.device_id,
      diffHash: t.diff_hash, state: effectiveTokenState(t),
      expiresAt: t.expires_at, createdAt: t.created_at, usedAt: t.used_at,
    };
  }
  function effectiveTokenState(t) {
    if (t.state === 'issued' && Date.parse(t.expires_at) <= config.now()) return 'expired';
    return t.state;
  }

  function bearer(req) {
    const auth = req.headers.authorization || '';
    if (auth.startsWith('Bearer ')) return auth.slice(7).trim();
    return (req.headers['x-api-key'] || req.headers['x-workspace-key'] || '').trim() || null;
  }
  function resolveAuth(req) {
    const token = bearer(req);
    if (!token) return {};
    const hash = sha256hex(token);
    const session = db.prepare('SELECT * FROM sessions WHERE token_hash = ?').get(hash);
    if (session && Date.parse(session.expires_at) > config.now()) {
      const operator = db.prepare('SELECT id, username, password_version FROM operators WHERE id = ?')
        .get(session.operator_id);
      // Sessions die when the operator password rotates (version bump).
      if (operator && session.pwd_version === operator.password_version) return { operator };
    }
    const workspace = db.prepare('SELECT * FROM workspaces WHERE api_key_hash = ?').get(hash);
    if (workspace && workspace.id !== SYSTEM_WORKSPACE) return { workspace };
    return {};
  }
  function requireOperator(auth) {
    if (!auth.operator) throw err(401, 'UNAUTHORISED', 'operator login required');
    return auth.operator;
  }
  function requireWorkspace(auth, { safety = false } = {}) {
    if (!auth.workspace) throw err(401, 'UNAUTHORISED', 'workspace key required');
    if (auth.workspace.revoked_at && !safety) throw err(403, 'WORKSPACE_REVOKED', 'workspace is revoked');
    return auth.workspace;
  }
  function targetWorkspace(auth, query, { safety = false } = {}) {
    if (auth.workspace) {
      const wanted = query.get('workspaceId');
      if (wanted) guard.assertWorkspaceScope(auth, wanted, 'workspace'); // 404, no oracle
      return requireWorkspace(auth, { safety });
    }
    if (auth.operator) {
      const id = query.get('workspaceId');
      if (!id) throw err(400, 'VALIDATION', 'workspaceId query parameter required for operator');
      const ws = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(id);
      if (!ws) throw err(404, 'WORKSPACE_NOT_FOUND', 'workspace not found');
      return ws;
    }
    throw err(401, 'UNAUTHORISED', 'authentication required');
  }
  function checkLicence(ws, { safety = false } = {}) {
    guard.checkLicenceDelivery({
      licenceState: licenceStateOf(ws.licence_expires_at, config.now()),
      safetyAction: safety, testingFree: config.testingFree,
      workspaceId: ws.id, what: 'delivery',
    });
  }
  function consumeStepUp(req, operator, action) {
    const token = (req.headers['x-step-up'] || '').trim();
    if (!token) throw err(401, 'STEP_UP_REQUIRED', 'step-up authentication required for this action');
    const rec = db.prepare('SELECT * FROM stepups WHERE token_hash = ?').get(sha256hex(token));
    if (!rec || rec.operator_id !== operator.id || rec.used_at
      || Date.parse(rec.expires_at) <= config.now()
      || rec.action_hash !== sha256hex(action)) {
      throw err(403, 'STEP_UP_INVALID', 'step-up token invalid, expired, used, or for a different action');
    }
    db.prepare('UPDATE stepups SET used_at = ? WHERE token_hash = ?').run(nowIso(), rec.token_hash);
  }

  function reqStr(body, field, max = 256) {
    const v = body[field];
    if (typeof v !== 'string' || !v.trim() || v.length > max) {
      throw err(400, 'VALIDATION', `${field} is required (string, max ${max})`);
    }
    return v.trim();
  }
  function optStr(body, field, max = 256) {
    const v = body[field];
    if (v === undefined || v === null || v === '') return null;
    if (typeof v !== 'string' || v.length > max) throw err(400, 'VALIDATION', `${field} must be a string`);
    return v.trim();
  }
  function reqFreeText(body, field, max) {
    return checkFreeText(reqStr(body, field, max), field);
  }
  function optFreeText(body, field, max) {
    const v = optStr(body, field, max);
    return v === null ? null : checkFreeText(v, field);
  }
  function reqReason(body) {
    // Reasons are short plain-text notes (max 140 chars), never a
    // channel for code, file lists, or long tokens.
    return checkFreeText(reqStr(body, 'reason', 140), 'reason');
  }
  function optReason(body) {
    const v = optStr(body, 'reason', 140);
    return v === null ? null : checkFreeText(v, 'reason');
  }
  function reqId(body, field) {
    const v = reqStr(body, field, 128);
    if (!ID_RE.test(v)) throw err(400, 'VALIDATION', `${field} has invalid characters`);
    return v;
  }
  function reqDays(body, field = 'days') {
    return guard.checkDays(body[field], field);
  }
  function requireApp(wsId, appId, auth = null) {
    const app = db.prepare('SELECT * FROM apps WHERE workspace_id = ? AND app_id = ?').get(wsId, appId);
    if (!app) {
      // Same 404 whether the app is absent or belongs to another
      // workspace (alerted, deduped): no existence oracle.
      const elsewhere = db.prepare('SELECT workspace_id FROM apps WHERE app_id = ? LIMIT 1').get(appId);
      if (elsewhere && auth) guard.assertWorkspaceScope(auth, elsewhere.workspace_id, 'app');
      throw notFound();
    }
    return app;
  }
  function getDevice(wsId, deviceId) {
    return db.prepare('SELECT * FROM devices WHERE workspace_id = ? AND device_id = ?').get(wsId, deviceId);
  }
  function insertSignal(wsId, fields) {
    const id = crypto.randomUUID();
    const t = nowIso();
    db.prepare(`INSERT INTO signals (id, workspace_id, type, app_id, submission_id, diff_hash,
      base_hash, actor_id, approver_id, actor_device_id, approver_device_id,
      idempotency_key, state, reason, severity, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(id, wsId, fields.type, fields.appId || null, fields.submissionId || null,
        fields.diffHash || null, fields.baseHash || null, fields.actorId || null,
        fields.approverId || null, fields.actorDeviceId || null,
        fields.approverDeviceId || null, fields.idempotencyKey || null, fields.state,
        fields.reason || null, fields.severity || null, t, t);
    return db.prepare('SELECT * FROM signals WHERE id = ?').get(id);
  }
  // Insert, tolerating a concurrent duplicate idempotency key: the loser
  // of the race returns the winner's signal instead of a 500.
  function insertSignalIdempotent(wsId, fields) {
    try {
      return { signal: insertSignal(wsId, fields), existing: false };
    } catch (e) {
      if (fields.idempotencyKey && /UNIQUE constraint/i.test(e.message)) {
        const existing = db.prepare(
          'SELECT * FROM signals WHERE workspace_id = ? AND idempotency_key = ?')
          .get(wsId, fields.idempotencyKey);
        if (existing) return { signal: existing, existing: true };
      }
      throw e;
    }
  }
  function setAcks(signalId, servers, ackState = 'pending') {
    const t = nowIso();
    const stmt = db.prepare(`INSERT INTO signal_acks (signal_id, server_id, ack_state, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?) ON CONFLICT(signal_id, server_id)
      DO UPDATE SET ack_state = excluded.ack_state, updated_at = excluded.updated_at`);
    for (const s of servers) stmt.run(signalId, s, ackState, t, t);
  }
  function signedAuthorisation(claims) {
    return { claims, signature: signer.sign(claims), claimsHash: sha256hex(canonical(claims)) };
  }

  // ---------- device-bound identity ----------
  // Actor/approver actions must be signed by a registered device's
  // Ed25519 key over method/path/body-hash/nonce/timestamp. The actor
  // identity is derived from the device registration; caller-supplied
  // actor strings that disagree are rejected. There is no unsigned
  // fallback, in production or dev mode. See README client protocol.
  // Signature headers: X-Pangoline-Device-Id (existing clients) or
  // X-Device-Id (authenticator protocol); both present must agree.
  function deviceSigHeaders(ctx) {
    const a = (ctx.req.headers['x-pangoline-device-id'] || '').trim();
    const b = (ctx.req.headers['x-device-id'] || '').trim();
    if (a && b && a !== b) throw err(400, 'VALIDATION', 'X-Device-Id and X-Pangoline-Device-Id disagree');
    const deviceId = a || b;
    const timestamp = (ctx.req.headers['x-pangoline-timestamp'] || '').trim();
    const nonce = (ctx.req.headers['x-pangoline-nonce'] || '').trim();
    const signature = (ctx.req.headers['x-pangoline-signature'] || '').trim();
    if (!deviceId && !timestamp && !nonce && !signature) return null;
    if (!deviceId || !timestamp || !nonce || !signature) {
      throw err(401, 'DEVICE_SIGNATURE_REQUIRED',
        'this action requires a device-signed request (X-Device-Id, X-Pangoline-Timestamp, -Nonce, -Signature)');
    }
    if (!ID_RE.test(deviceId) || !NONCE_RE.test(nonce) || !/^\d{1,12}$/.test(timestamp)) {
      throw err(400, 'VALIDATION', 'device signature headers are malformed');
    }
    const skew = Math.abs(Math.floor(config.now() / 1000) - Number(timestamp));
    if (skew > DEVICE_SIG_MAX_SKEW_SEC) {
      throw err(403, 'DEVICE_SIGNATURE_STALE', 'device signature timestamp is outside the accepted window');
    }
    return { deviceId, timestamp, nonce, signature };
  }
  function deviceStateError(device) {
    if (device.state === 'pending_approval') {
      return err(403, 'DEVICE_PENDING_APPROVAL',
        'device is paired but not yet approved by the IP admin');
    }
    if (device.state === 'rejected') {
      return err(403, 'DEVICE_REJECTED', 'device pairing was rejected by the IP admin');
    }
    return err(403, 'DEVICE_IDENTITY_INVALID',
      'signing device is not registered, is revoked, or has no signing key (re-pair required)');
  }
  function consumeDeviceNonce(wsId, hdrs) {
    try {
      db.prepare(`INSERT INTO device_nonces (workspace_id, device_id, nonce_hash, expires_at, created_at)
        VALUES (?, ?, ?, ?, ?)`)
        .run(wsId, hdrs.deviceId, sha256hex(hdrs.nonce),
          new Date(config.now() + (DEVICE_SIG_MAX_SKEW_SEC * 2) * 1000).toISOString(), nowIso());
    } catch (e) {
      if (/UNIQUE constraint/i.test(e.message)) {
        throw err(403, 'DEVICE_NONCE_REPLAY', 'device signature nonce has already been used');
      }
      throw e;
    }
  }
  function signatureVerifies(ctx, device, hdrs) {
    if (!device.signing_public_key) return false;
    return verifyDeviceSignature(device.signing_public_key, {
      method: ctx.method, path: ctx.pathWithQuery, rawBody: ctx.rawBody,
      nonce: hdrs.nonce, timestamp: hdrs.timestamp,
    }, hdrs.signature);
  }
  function verifyDeviceIdentity(ctx, ws, { allowStates = ['paired'] } = {}) {
    const hdrs = deviceSigHeaders(ctx);
    if (!hdrs) {
      throw err(401, 'DEVICE_SIGNATURE_REQUIRED',
        'this action requires a device-signed request (X-Device-Id, X-Pangoline-Timestamp, -Nonce, -Signature)');
    }
    const device = getDevice(ws.id, hdrs.deviceId);
    if (!device || !device.signing_public_key) {
      throw err(403, 'DEVICE_IDENTITY_INVALID',
        'signing device is not registered, is revoked, or has no signing key (re-pair required)');
    }
    if (!signatureVerifies(ctx, device, hdrs)) {
      throw err(403, 'DEVICE_SIGNATURE_INVALID', 'device signature does not verify');
    }
    if (!allowStates.includes(device.state)) throw deviceStateError(device);
    consumeDeviceNonce(ws.id, hdrs);
    touchDevice(ws.id, hdrs.deviceId);
    return { device, deviceId: hdrs.deviceId, actorId: device.developer_id || device.device_id, workspace: ws };
  }
  // Device-signed auth with NO workspace key (authenticator protocol):
  // the workspace is derived from the device registration. The same
  // device_id may exist in several workspaces; the one whose signing
  // key verifies the signature is the identity. Authenticator devices
  // never hold the workspace key.
  function resolveDeviceAuth(ctx, { allowStates = ['paired'] } = {}) {
    const hdrs = deviceSigHeaders(ctx);
    if (!hdrs) {
      throw err(401, 'DEVICE_SIGNATURE_REQUIRED',
        'this action requires a device-signed request (X-Device-Id, X-Pangoline-Timestamp, -Nonce, -Signature)');
    }
    const candidates = db.prepare('SELECT * FROM devices WHERE device_id = ?').all(hdrs.deviceId);
    const matches = candidates.filter((d) => signatureVerifies(ctx, d, hdrs));
    if (matches.length === 0) {
      throw err(403, candidates.length ? 'DEVICE_SIGNATURE_INVALID' : 'DEVICE_IDENTITY_INVALID',
        candidates.length ? 'device signature does not verify' : 'signing device is not registered');
    }
    if (matches.length > 1) {
      throw err(409, 'DEVICE_AMBIGUOUS',
        'device id and signing key are registered in more than one workspace; use distinct device keys per workspace');
    }
    const device = matches[0];
    if (!allowStates.includes(device.state)) throw deviceStateError(device);
    const ws = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(device.workspace_id);
    if (!ws || ws.id === SYSTEM_WORKSPACE) throw err(403, 'DEVICE_IDENTITY_INVALID', 'device workspace is not available');
    consumeDeviceNonce(ws.id, hdrs);
    touchDevice(ws.id, hdrs.deviceId);
    return { device, deviceId: hdrs.deviceId, actorId: device.developer_id || device.device_id, workspace: ws };
  }
  function optionalDeviceIdentity(ctx, ws) {
    if (!deviceSigHeaders(ctx)) return null;
    return verifyDeviceIdentity(ctx, ws);
  }
  function assertNotAuthenticator(identity, what) {
    if (identity && identity.device.kind === 'authenticator') {
      throw err(403, 'ROLE_DENIED',
        `authenticator devices cannot ${what}; this needs the IP admin or a Desktop/CLI device`);
    }
  }
  // ---------- RBAC matrix ----------
  // One matrix, enforced by the handlers below and published at
  // GET /api/rbac/permissions (and as `permissions` on pairing
  // responses). The phone Authenticator's 30-second code is the
  // connection proof; the extension validates code + developer +
  // grants through the backend and opens only granted folders.
  // Legacy workspace-key-only calls (no device signature) are the
  // IP-admin Desktop and count as ip_admin; but a signed device
  // that also presents the workspace key is judged by its own
  // role/kind, so a senior/developer signature can never escalate
  // through the key. Unauthenticated access is only the pairing
  // code redeem, health, signer public key, operator login, and
  // Desktop-signed workspace registration.
  const RBAC_PERMISSIONS = Object.freeze({
    ip_admin: Object.freeze([
      'pairing.issue', 'pairing.approve', 'pairing.reject',
      'grants.edit', 'grants.view.own', 'devices.view',
      'devices.revoke', 'activity.view', 'queue.approve',
      'queue.reject', 'queue.view', 'submit.own', 'publish',
      'security_test.run', 'security_test.view.workspace',
      'security_test.export', 'workspace.manage', 'code.request',
      'code.verify', 'heartbeat',
    ]),
    senior: Object.freeze([
      'queue.approve', 'queue.reject', 'queue.view',
      'devices.view', 'activity.view', 'submit.own',
      'grants.view.own', 'code.request', 'code.verify', 'heartbeat',
      'security_test.run', 'security_test.view.workspace',
      'security_test.export',
    ]),
    developer: Object.freeze([
      'code.request', 'code.verify', 'submit.own',
      'grants.view.own', 'heartbeat',
      'security_test.run', 'security_test.view.own',
      'security_test.export.own',
    ]),
  });
  const rbacPermissionsFor = (role) => [...(RBAC_PERMISSIONS[role] || [])];
  function assertDeviceRole(identity, roles, what, { kinds = null } = {}) {
    const device = identity && identity.device;
    if (!device || !roles.includes(device.role)
      || (kinds && !kinds.includes(device.kind || 'desktop'))) {
      throw err(403, 'ROLE_DENIED',
        `${what} needs a ${roles.join(' or ')} device`
        + (kinds ? ` (${kinds.join('/')})` : '')
        + `; this device is ${device ? `${device.role || 'no role'}/${device.kind || 'desktop'}` : 'unsigned'}`);
    }
  }
  // IP-admin authority: the workspace key alone (legacy IP-admin
  // Desktop), or a device-signed ip_admin device with no workspace
  // key. A signed non-ip_admin device is refused even if it also
  // presents the workspace key, and an authenticator device is
  // refused whatever its role: pairing issue/approval, grant
  // edits, revoke-other, publish and workspace management are
  // never phone, senior, or developer actions.
  function requireWorkspaceOrIpAdmin(ctx, { safety = false } = {}) {
    if (ctx.auth.workspace) {
      const ws = requireWorkspace(ctx.auth, { safety });
      const identity = optionalDeviceIdentity(ctx, ws);
      if (identity) {
        assertNotAuthenticator(identity,
          'issue pairing codes, approve pairings, edit grants, or manage the workspace');
        assertDeviceRole(identity, ['ip_admin'],
          'this action (pairing, grants, revoke, publish, security test, workspace)');
      }
      return { ws, identity, via: identity ? 'ip_admin_device' : 'workspace_key' };
    }
    const identity = resolveDeviceAuth(ctx);
    if (identity.device.role !== 'ip_admin' || identity.device.kind === 'authenticator') {
      throw err(403, 'ROLE_DENIED',
        'this action needs the workspace key (IP-admin Desktop) or a signed ip_admin device');
    }
    if (identity.workspace.revoked_at && !safety) {
      throw err(403, 'WORKSPACE_REVOKED', 'workspace is revoked');
    }
    return { ws: identity.workspace, identity, via: 'ip_admin_device' };
  }
  // Workspace-key routes that stay key-only (apps, device register,
  // licence renew, packet download): the key alone is the legacy
  // IP-admin Desktop, but a signed caller must be ip_admin.
  function assertWorkspaceKeyCallerIsIpAdmin(ctx, ws) {
    const identity = optionalDeviceIdentity(ctx, ws);
    if (identity) {
      assertNotAuthenticator(identity, 'manage the workspace');
      assertDeviceRole(identity, ['ip_admin'], 'workspace management');
    }
    return identity;
  }
  // Devices/activity viewing: ip_admin and senior (IDE/Desktop
  // kind), the legacy workspace key, and (devices only) the
  // Pangoline operator naming a workspace. Developers and phones
  // cannot read the registry or the activity log.
  function requireRegistryView(ctx, { allowOperator = false } = {}) {
    if (ctx.auth.operator && !ctx.auth.workspace && allowOperator) {
      return { ws: targetWorkspace(ctx.auth, ctx.query), identity: null, via: 'operator' };
    }
    if (ctx.auth.workspace) {
      const ws = requireWorkspace(ctx.auth, { safety: true });
      const identity = optionalDeviceIdentity(ctx, ws);
      if (identity) {
        assertDeviceRole(identity, ['senior', 'ip_admin'],
          'viewing devices/activity', { kinds: ['ide', 'desktop'] });
      }
      return { ws, identity, via: identity ? 'device' : 'workspace_key' };
    }
    const identity = resolveDeviceAuth(ctx);
    assertDeviceRole(identity, ['senior', 'ip_admin'],
      'viewing devices/activity', { kinds: ['ide', 'desktop'] });
    if (identity.workspace.revoked_at) {
      throw err(403, 'WORKSPACE_REVOKED', 'workspace is revoked');
    }
    return { ws: identity.workspace, identity, via: 'device' };
  }

  function assertCallerIdentity(body, identity, fields) {
    for (const field of fields) {
      const claimed = body[field];
      if (claimed !== undefined && claimed !== null && claimed !== ''
        && claimed !== identity.actorId && claimed !== identity.deviceId) {
        throw err(403, 'IDENTITY_MISMATCH',
          `${field} does not match the signing device identity; identity is derived from the device, not the request body`);
      }
    }
  }

  // ---------- pairing codes and folder grants ----------
  const DEVICE_ROLES = new Set(['developer', 'senior', 'ip_admin']);
  const GRANT_ACCESS_ACTIONS = {
    'read-only': new Set(['unlock', 'read']),
    edit: new Set(['unlock', 'edit', 'submit']),
  };
  // New protocol bodies are snake_case; camelCase aliases are accepted
  // so existing Desktop/CLI clients can share the routes.
  function pick(body, snake, camel) {
    return body[snake] !== undefined ? body[snake] : body[camel];
  }
  function reqPickId(body, snake, camel) {
    const v = pick(body, snake, camel);
    if (typeof v !== 'string' || !ID_RE.test(v.trim())) {
      throw err(400, 'VALIDATION', `${snake} is required (id characters)`);
    }
    return v.trim();
  }
  function reqPickFreeText(body, snake, camel, max) {
    const v = pick(body, snake, camel);
    if (typeof v !== 'string' || !v.trim() || v.length > max) {
      throw err(400, 'VALIDATION', `${snake} is required (string, max ${max})`);
    }
    return checkFreeText(v.trim(), snake);
  }
  function optPickFreeText(body, snake, camel, max) {
    const v = pick(body, snake, camel);
    if (v === undefined || v === null || v === '') return null;
    if (typeof v !== 'string' || v.length > max) throw err(400, 'VALIDATION', `${snake} must be a string`);
    return checkFreeText(v.trim(), snake);
  }
  // A grant area is one folder path, optionally ending in /** to cover
  // everything under it, or ** for the whole app. No parent traversal.
  function checkAreaPath(area, { allowWildcard = false } = {}) {
    if (typeof area !== 'string' || !area.trim() || area.length > 256) {
      throw err(400, 'VALIDATION', 'area is required (folder/module path, max 256)');
    }
    const a = area.trim();
    const base = allowWildcard && a.endsWith('/**') ? a.slice(0, -3) : a;
    if (allowWildcard && a === '**') return a;
    if (!/^[A-Za-z0-9._/-]+$/.test(base) || base.startsWith('/') || base.endsWith('/')
      || base.split('/').some((seg) => seg === '..' || seg === '.' || seg === '')) {
      throw err(400, 'VALIDATION',
        'area must be a single folder/module path (letters, digits, . _ / -)'
        + (allowWildcard ? ', optionally ending in /**' : ''));
    }
    return a;
  }
  function parseGrantList(value) {
    if (!Array.isArray(value) || value.length > 200) {
      throw err(400, 'VALIDATION', 'grants must be an array of {area, access} (max 200)');
    }
    const seen = new Map();
    for (const g of value) {
      if (!g || typeof g !== 'object' || Array.isArray(g)) {
        throw err(400, 'VALIDATION', 'each grant must be an object {area, access}');
      }
      const area = checkAreaPath(g.area, { allowWildcard: true });
      const access = g.access === 'read_only' ? 'read-only' : g.access;
      if (!GRANT_ACCESS_ACTIONS[access]) {
        throw err(400, 'VALIDATION', 'grant access must be edit or read-only');
      }
      seen.set(area, { area, access });
    }
    return [...seen.values()];
  }
  function grantsFor(wsId, deviceId) {
    return db.prepare('SELECT area, access FROM grants WHERE workspace_id = ? AND device_id = ? ORDER BY area')
      .all(wsId, deviceId).map((g) => ({ area: g.area, access: g.access }));
  }
  function grantAreaMatches(grantArea, area) {
    if (grantArea === '**') return true;
    if (grantArea.endsWith('/**')) {
      const prefix = grantArea.slice(0, -3);
      return area === prefix || area.startsWith(prefix + '/');
    }
    return grantArea === area;
  }
  function developerDevices(wsId, developerId, states = ['paired']) {
    if (!developerId) return [];
    const marks = states.map(() => '?').join(',');
    return db.prepare(`SELECT * FROM devices WHERE workspace_id = ?
      AND developer_id = ? AND state IN (${marks}) ORDER BY device_id`)
      .all(wsId, developerId, ...states);
  }
  // Grants are stored per developer + app (developer_grants) and
  // apply to every paired device of that developer: the phone and
  // the IDE always see and are checked against the same set, with
  // no phone/IDE split. app_id '' (shown as no app_id) is the
  // all-apps scope; a named app scopes the grant to that app and
  // overrides the all-apps access for the same area in that app.
  const grantScope = (appId) => appId || '';
  const grantView = (g) => (g.app_id
    ? { area: g.area, access: g.access, app_id: g.app_id }
    : { area: g.area, access: g.access });
  function developerGrantRows(wsId, developerId) {
    if (!developerId) return [];
    return db.prepare(`SELECT app_id, area, access FROM developer_grants
      WHERE workspace_id = ? AND developer_id = ?
      ORDER BY area, app_id`).all(wsId, developerId);
  }
  function legacyDeveloperGrants(wsId, developerId) {
    const seen = new Map();
    for (const d of developerDevices(wsId, developerId)) {
      for (const g of grantsFor(wsId, d.device_id)) {
        const prev = seen.get(g.area);
        if (!prev || (prev.access !== 'edit' && g.access === 'edit')) seen.set(g.area, g);
      }
    }
    return [...seen.values()].sort((a, b) => a.area.localeCompare(b.area));
  }
  // appId undefined: every scope (display). appId given (or null
  // for the all-apps scope only): the effective set for that app.
  function developerGrants(wsId, developerId, appId = undefined) {
    const rows = developerGrantRows(wsId, developerId);
    if (rows.length === 0) return legacyDeveloperGrants(wsId, developerId);
    if (appId === undefined) return rows.map(grantView);
    const byArea = new Map();
    for (const g of rows.filter((r) => r.app_id === '')) byArea.set(g.area, g);
    if (appId) {
      for (const g of rows.filter((r) => r.app_id === appId)) byArea.set(g.area, g);
    }
    return [...byArea.values()]
      .sort((a, b) => a.area.localeCompare(b.area)).map(grantView);
  }
  function setDeviceGrants(wsId, deviceId, grants) {
    db.prepare('DELETE FROM grants WHERE workspace_id = ? AND device_id = ?')
      .run(wsId, deviceId);
    const insert = db.prepare(`INSERT INTO grants (workspace_id, device_id, area, access, created_at)
      VALUES (?, ?, ?, ?, ?)`);
    for (const g of grants) insert.run(wsId, deviceId, g.area, g.access, nowIso());
  }
  // Refresh the legacy per-device mirror from the developer+app
  // grants (union across scopes, edit wins) on every paired device.
  function syncGrantMirrors(wsId, developerId) {
    const devices = developerDevices(wsId, developerId);
    const union = new Map();
    for (const g of developerGrants(wsId, developerId)) {
      const prev = union.get(g.area);
      if (!prev || (prev.access !== 'edit' && g.access === 'edit')) {
        union.set(g.area, { area: g.area, access: g.access });
      }
    }
    for (const d of devices) setDeviceGrants(wsId, d.device_id, [...union.values()]);
    return devices.map((d) => d.device_id);
  }
  // Replace one developer+app scope with exactly these grants and
  // apply the result to all the developer's paired devices.
  function setDeveloperGrants(wsId, developerId, appId, grants) {
    const scope = grantScope(appId);
    db.prepare(`DELETE FROM developer_grants
      WHERE workspace_id = ? AND developer_id = ? AND app_id = ?`)
      .run(wsId, developerId, scope);
    const insert = db.prepare(`INSERT INTO developer_grants
      (workspace_id, developer_id, app_id, area, access, created_at)
      VALUES (?, ?, ?, ?, ?, ?)`);
    for (const g of grants) {
      insert.run(wsId, developerId, scope, g.area, g.access, nowIso());
    }
    return syncGrantMirrors(wsId, developerId);
  }
  function syncGrantsToDeveloper(wsId, developerId, grants, appId = null) {
    return setDeveloperGrants(wsId, developerId, appId, grants);
  }
  function effectiveGrants(wsId, device, appId = undefined) {
    if (device.developer_id) {
      const grants = developerGrants(wsId, device.developer_id, appId);
      if (grants.length || developerGrantRows(wsId, device.developer_id).length) {
        return grants;
      }
    }
    return grantsFor(wsId, device.device_id);
  }
  function grantCovers(grants, area, action) {
    return grants.some((g) => grantAreaMatches(g.area, area)
      && GRANT_ACCESS_ACTIONS[g.access].has(action));
  }
  // Grant check against the developer+app set, identical on phone
  // and IDE. Authenticator and IDE devices fail closed: no
  // matching grant, no area/action, even when the grant list is
  // empty. Only ip_admin bypasses. Legacy Desktop devices with no
  // grants configured anywhere keep the workspace-key flow; once
  // grants exist for the developer they are checked like everyone
  // else (including for an app with no grant of its own).
  function checkGrant(wsId, device, area, action, appId = undefined) {
    if (device.role === 'ip_admin') return;
    const grants = effectiveGrants(wsId, device, appId);
    const configured = grants.length > 0
      || (device.developer_id
        && developerGrantRows(wsId, device.developer_id).length > 0)
      || grantsFor(wsId, device.device_id).length > 0;
    if (!['authenticator', 'ide'].includes(device.kind) && !configured) return;
    const matching = grants.filter((g) => grantAreaMatches(g.area, area));
    if (matching.length === 0) {
      throw err(403, 'GRANT_DENIED',
        'no folder grant covers this area; grants are issued by the IP admin, not typed on the device');
    }
    if (!matching.some((g) => GRANT_ACCESS_ACTIONS[g.access].has(action))) {
      throw err(403, 'GRANT_DENIED',
        `grant access for this area does not allow action "${action}" (read-only: unlock/read; edit: unlock/edit/submit)`);
    }
  }
  // The developer's granted folders for one app, in the wire shape
  // verify-code returns so the IDE can open any of them on the one
  // app-scoped code without asking again per folder.
  function grantedFolders(wsId, device, appId) {
    return effectiveGrants(wsId, device, appId)
      .map((g) => ({ area: g.area, access: g.access, app_id: appId }));
  }
  // App-scoped code issuance needs only this: the developer holds at
  // least one folder grant for the app. Which folder the code opens
  // is decided (and grant-checked) at verify time, not here, so no
  // folder named at issue time can narrow or reset the code.
  // ip_admin bypasses, exactly as in checkGrant.
  function requireAppGrant(wsId, device, appId) {
    const folders = grantedFolders(wsId, device, appId);
    if (device.role !== 'ip_admin' && folders.length === 0) {
      throw err(403, 'GRANT_DENIED',
        'developer has no folder grant for this app; grants are issued by the IP admin, not typed on the device');
    }
    return folders;
  }
  const normaliseKind = (v) => (v === 'auth' ? 'authenticator' : v);
  const PAIRING_CODE_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
  function generatePairingCode() {
    const chars = Array.from({ length: 12 },
      () => PAIRING_CODE_ALPHABET[crypto.randomInt(PAIRING_CODE_ALPHABET.length)]);
    return [chars.slice(0, 4).join(''), chars.slice(4, 8).join(''), chars.slice(8, 12).join('')].join('-');
  }
  const normalisePairingCode = (code) => String(code).toUpperCase().replace(/[^A-Z0-9]/g, '');
  const pairingCodeHash = (code) => sha256hex(normalisePairingCode(code));
  // Same derivation the phone shows: SHA-256 of the raw 32-byte
  // Ed25519 key, first 16 hex chars grouped XXXX-XXXX-XXXX-XXXX
  // (see ed25519Fingerprint in crypto.js). Null when the device has
  // no (usable) signing key, e.g. legacy registrations.
  function deviceFingerprint(device) {
    if (!device || !device.signing_public_key) return null;
    try { return ed25519Fingerprint(device.signing_public_key); } catch { return null; }
  }
  function pairingStateOf(pairing, device) {
    if (pairing.state === 'approved') return device && device.state === 'revoked' ? 'revoked' : 'active';
    if (pairing.state === 'rejected') return 'rejected';
    return 'pending_approval';
  }
  // Unified pairing: one code, at most one authenticator and one
  // IDE redemption, same developer/role/grants/app for both.
  const PAIRING_KINDS = Object.freeze(['authenticator', 'ide']);
  function pairingRedemptions(pairingId) {
    return db.prepare(`SELECT * FROM pairing_redemptions
      WHERE pairing_id = ? ORDER BY redeemed_at, kind`).all(pairingId);
  }
  function pairingKindsView(pairing) {
    const redeemed = pairingRedemptions(pairing.id).map((r) => r.kind);
    const expired = Date.parse(pairing.expires_at) <= config.now();
    const remaining = pairing.state === 'rejected' || expired
      ? [] : PAIRING_KINDS.filter((k) => !redeemed.includes(k));
    return {
      kinds: [...PAIRING_KINDS], redeemable_kinds: remaining,
      redeemed_kinds: redeemed, remaining_kinds: remaining,
    };
  }
  function pairingGrantsOf(pairing) {
    try { return JSON.parse(pairing.grants_json); } catch { return []; }
  }

  // ---------- submission relay (ciphertext only) ----------
  function submissionView(row) {
    return {
      submissionId: row.submission_id, workspaceId: row.workspace_id,
      appId: row.app_id, submitterDeviceId: row.submitter_device_id,
      developerId: row.developer_id, message: row.message,
      areas: row.areas_json ? JSON.parse(row.areas_json) : [],
      diffHash: row.diff_hash, baseHash: row.base_hash,
      state: row.state, publishCommit: row.publish_commit,
      packetAlg: row.packet_alg || SUBMISSION_PACKET_ALG,
      packet_alg: row.packet_alg || SUBMISSION_PACKET_ALG,
      hasPacket: row.ciphertext !== null && row.ciphertext !== undefined,
      createdAt: row.created_at, updatedAt: row.updated_at,
    };
  }
  function getSubmission(wsId, submissionId) {
    return db.prepare(
      'SELECT * FROM submission_packets WHERE workspace_id = ? AND submission_id = ?')
      .get(wsId, submissionId);
  }
  function parseBase64Strict(value, field) {
    if (typeof value !== 'string' || !value
      || value.length % 4 !== 0
      || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) {
      throw err(400, 'VALIDATION', `${field} must be standard base64`);
    }
    return Buffer.from(value, 'base64');
  }
  // Packet state follows the signal log: senior_pass -> approved,
  // senior_reject -> rejected, publish (authorised) -> published.
  // A stale-base/diff-moved decision returns it to review instead.
  function submissionStateForSignal(type, signalState) {
    if (signalState === 'returned_to_review') return 'returned_to_review';
    if (type === 'senior_pass') return 'approved';
    if (type === 'senior_reject') return 'rejected';
    if (type === 'publish') return 'published';
    return null;
  }
  function updateSubmissionFromSignal(wsId, submissionId, type, signalState, publishCommit) {
    const state = submissionStateForSignal(type, signalState);
    if (!state || !submissionId) return;
    db.prepare(`UPDATE submission_packets
      SET state = ?, publish_commit = COALESCE(?, publish_commit), updated_at = ?
      WHERE workspace_id = ? AND submission_id = ?`)
      .run(state, publishCommit || null, nowIso(), wsId, submissionId);
  }
  // State for a packet uploaded after decisions already exist (old
  // CLI sent the submit signal first): reflect the latest decision
  // instead of resetting the queue entry to in_review.
  function submissionStateFromSignals(wsId, submissionId) {
    const decision = db.prepare(`SELECT * FROM signals
      WHERE workspace_id = ? AND submission_id = ?
      AND type IN ('senior_pass', 'senior_reject', 'publish')
      ORDER BY created_at DESC, rowid DESC`).get(wsId, submissionId);
    if (!decision) return { state: 'in_review', publishCommit: null };
    return {
      state: submissionStateForSignal(decision.type, decision.state) || 'in_review',
      publishCommit: null,
    };
  }

  // ---------- route handlers ----------
  const routes = [];
  const route = (method, pattern, handler) => {
    const keys = [];
    const regex = new RegExp('^' + pattern.replace(/:[A-Za-z]+/g, (m) => { keys.push(m.slice(1)); return '([^/]+)'; }) + '$');
    routes.push({ method, pattern, regex, keys, handler });
  };

  // Liveness only: no version, counts, or configuration leak.
  route('GET', '/health', () => ({ status: 200, body: { ok: true } }));

  route('POST', '/api/admin/login', ({ body, sourceKey }) => {
    const username = reqStr(body, 'username', 128);
    const password = reqStr(body, 'password', 512);
    guard.checkAuthLock(sourceKey, username);
    const op = db.prepare('SELECT * FROM operators WHERE username = ?').get(username);
    if (!op || !verifyPassword(password, op.password_hash)) {
      guard.noteAuthFailure(sourceKey, username);
      throw err(401, 'INVALID_CREDENTIALS', 'invalid username or password');
    }
    const sessionToken = randomToken('sess_');
    const expiresAt = new Date(config.now() + 8 * 60 * 60 * 1000).toISOString();
    db.prepare('INSERT INTO sessions (token_hash, operator_id, pwd_version, expires_at, created_at) VALUES (?, ?, ?, ?, ?)')
      .run(sha256hex(sessionToken), op.id, op.password_version, expiresAt, nowIso());
    auditOperator(op.username, 'operator.login');
    // Bearer session token; no cookies are set anywhere in this service.
    return { status: 200, body: { sessionToken, expiresAt, username: op.username } };
  });

  route('POST', '/api/admin/step-up', ({ auth, body, sourceKey }) => {
    const operator = requireOperator(auth);
    const password = reqStr(body, 'password', 512);
    const action = reqStr(body, 'action', 256);
    const op = db.prepare('SELECT * FROM operators WHERE id = ?').get(operator.id);
    if (!verifyPassword(password, op.password_hash)) {
      guard.noteAuthFailure(sourceKey, operator.username);
      throw err(401, 'INVALID_CREDENTIALS', 'invalid password');
    }
    const stepUpToken = randomToken('step_');
    const expiresAt = new Date(config.now() + 5 * 60 * 1000).toISOString();
    db.prepare(`INSERT INTO stepups (token_hash, operator_id, action_hash, expires_at, created_at)
      VALUES (?, ?, ?, ?, ?)`)
      .run(sha256hex(stepUpToken), operator.id, sha256hex(action), expiresAt, nowIso());
    return { status: 200, body: { stepUpToken, action, expiresAt } };
  });

  route('GET', '/api/admin/audit', ({ auth }) => {
    requireOperator(auth);
    const rows = db.prepare('SELECT * FROM operator_audit ORDER BY id DESC LIMIT 500').all();
    return {
      status: 200,
      body: {
        audit: rows.map((r) => ({
          id: r.id, actor: r.actor, action: r.action, target: r.target,
          detail: r.detail, createdAt: r.created_at,
        })),
      },
    };
  });

  route('POST', '/api/admin/retention/purge', ({ req, auth }) => {
    const operator = requireOperator(auth);
    consumeStepUp(req, operator, 'retention.purge');
    const result = purgeRetention();
    auditOperator(operator.username, 'retention.purge', null,
      `retention ${result.retentionDays}d; security-test ${result.securityTestRetentionDays}d; `
      + `deleted signals ${result.deleted.signals}, tokens ${result.deleted.tokens}, `
      + `security-test runs ${result.deleted.securityTestRuns || 0}`);
    return { status: 200, body: result };
  });

  // Self-registration with the Pangoline service (the backend is
  // Pangoline-owned; an IP admin never configures it and never sees an
  // operator password or the workspace credential). Desktop generates
  // the workspace id + credential locally, stores the credential
  // encrypted, and sends only sha256(credential) here, with the whole
  // request signed by its device Ed25519 key (same canonical format as
  // every device-signed route). Idempotent: the same id + credential
  // hash + device keys returns the existing workspace, so a lost
  // response can be retried safely. A different credential hash or
  // device key for an existing id is refused. New workspaces start on
  // the basic tier; licence state is testing-free while that mode is on.
  const registerAttempts = new Map(); // sourceKey -> [timestamps]
  route('POST', '/api/workspaces/register', (ctx) => {
    const { body, sourceKey } = ctx;
    const nowMs = config.now();
    const recent = (registerAttempts.get(sourceKey) || [])
      .filter((t) => nowMs - t < 60 * 60 * 1000);
    if (recent.length >= 20) {
      throw err(429, 'RATE_LIMITED',
        'too many workspace registrations from this source; try again later');
    }
    recent.push(nowMs);
    registerAttempts.set(sourceKey, recent);
    const workspaceId = reqStr(body, 'workspaceId', 64);
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(workspaceId)) {
      throw err(400, 'VALIDATION', 'workspaceId must be a UUID generated by Desktop');
    }
    const name = reqFreeText(body, 'name', 200);
    const apiKeyHash = reqStr(body, 'apiKeyHash', 64).toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(apiKeyHash)) {
      throw err(400, 'VALIDATION', 'apiKeyHash must be the sha256 hex of the Desktop-generated credential');
    }
    const device = body.device;
    if (!device || typeof device !== 'object' || Array.isArray(device)) {
      throw err(400, 'VALIDATION', 'device is required');
    }
    const deviceId = reqId(device, 'deviceId');
    const publicKey = reqStr(device, 'publicKey', 1024);
    try { importDevicePublicKey(publicKey); } catch {
      throw err(400, 'VALIDATION', 'device.publicKey must be an X25519 public key');
    }
    const signingPublicKey = reqStr(device, 'signingPublicKey', 1024);
    try { importSigningPublicKey(signingPublicKey); } catch {
      throw err(400, 'VALIDATION', 'device.signingPublicKey must be an Ed25519 public key');
    }
    const developerId = device.developerId === undefined
      ? null : reqId(device, 'developerId');
    const hdrs = deviceSigHeaders(ctx);
    if (!hdrs || hdrs.deviceId !== deviceId
      || !verifyDeviceSignature(signingPublicKey, {
        method: ctx.method, path: ctx.pathWithQuery, rawBody: ctx.rawBody,
        nonce: hdrs.nonce, timestamp: hdrs.timestamp,
      }, hdrs.signature)) {
      throw err(403, 'DEVICE_SIGNATURE_INVALID',
        'registration must be signed by the Desktop device key');
    }
    const existing = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(workspaceId);
    if (existing) {
      const existingDevice = getDevice(workspaceId, deviceId);
      if (existing.api_key_hash !== apiKeyHash || !existingDevice
        || existingDevice.signing_public_key !== signingPublicKey
        || existingDevice.public_key !== publicKey) {
        throw err(409, 'WORKSPACE_EXISTS',
          'this workspace id is already registered with different credentials');
      }
      if (existing.revoked_at) throw err(403, 'WORKSPACE_REVOKED', 'workspace is revoked');
      return { status: 200, body: {
        workspace: workspaceView(existing), existing: true,
        licence: licenceBody(existing),
      } };
    }
    const expiresAt = new Date(config.now() + 365 * DAY).toISOString();
    db.exec('BEGIN');
    try {
      db.prepare(`INSERT INTO workspaces (id, name, contact_ref, licence_tier,
        licence_expires_at, api_key_hash, demo, created_at)
        VALUES (?, ?, NULL, 'basic', ?, ?, 0, ?)`)
        .run(workspaceId, name, expiresAt, apiKeyHash, nowIso());
      db.prepare(`INSERT INTO devices (workspace_id, device_id, developer_id,
        public_key, signing_public_key, label, role, kind, state, created_at)
        VALUES (?, ?, ?, ?, ?, 'Desktop Authority', 'ip_admin', 'desktop', 'paired', ?)`)
        .run(workspaceId, deviceId, developerId, publicKey, signingPublicKey, nowIso());
      db.exec('COMMIT');
    } catch (e) { db.exec('ROLLBACK'); throw e; }
    const ws = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(workspaceId);
    auditOperator('pangoline-service', 'workspace.register', workspaceId,
      'self-registered by Desktop Authority (device-signed)');
    return { status: 201, body: {
      workspace: workspaceView(ws), existing: false, licence: licenceBody(ws),
    } };
  });

  route('POST', '/api/workspaces', ({ req, auth, body }) => {
    const operator = requireOperator(auth);
    const name = reqFreeText(body, 'name', 200);
    const contactRef = optFreeText(body, 'contactRef', 200);
    const tier = body.licenceTier === undefined ? 'basic' : body.licenceTier;
    if (!['basic', 'advanced'].includes(tier)) throw err(400, 'VALIDATION', 'licenceTier must be basic or advanced');
    const days = body.licenceDays === undefined ? 365 : reqDays(body, 'licenceDays');
    consumeStepUp(req, operator, 'workspace.create');
    const id = crypto.randomUUID();
    const apiKey = randomToken('ws_');
    const expiresAt = new Date(config.now() + days * DAY).toISOString();
    db.prepare(`INSERT INTO workspaces (id, name, contact_ref, licence_tier, licence_expires_at,
      api_key_hash, demo, created_at) VALUES (?, ?, ?, ?, ?, ?, 0, ?)`)
      .run(id, name, contactRef, tier, expiresAt, sha256hex(apiKey), nowIso());
    const ws = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(id);
    auditOperator(operator.username, 'workspace.create', id, `tier ${tier}, ${days} days`);
    // The API key is shown exactly once, here; only its hash is stored.
    return { status: 201, body: { workspace: workspaceView(ws), apiKey } };
  });

  route('GET', '/api/workspaces', ({ auth }) => {
    requireOperator(auth);
    const rows = db.prepare('SELECT * FROM workspaces WHERE id != ? ORDER BY created_at')
      .all(SYSTEM_WORKSPACE);
    return { status: 200, body: { workspaces: rows.map(workspaceView) } };
  });

  route('POST', '/api/workspaces/:id/revoke', ({ req, auth, params }) => {
    const operator = requireOperator(auth);
    const ws = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(params.id);
    if (!ws || ws.id === SYSTEM_WORKSPACE) throw err(404, 'WORKSPACE_NOT_FOUND', 'workspace not found');
    consumeStepUp(req, operator, `workspace.revoke:${params.id}`);
    db.prepare('UPDATE workspaces SET revoked_at = ? WHERE id = ?').run(nowIso(), params.id);
    auditOperator(operator.username, 'workspace.revoke', params.id);
    return { status: 200, body: { workspace: workspaceView(db.prepare('SELECT * FROM workspaces WHERE id = ?').get(params.id)) } };
  });

  // Remove a seeded demo workspace and everything under it. Only
  // demo rows can be deleted this way; real workspaces are revoked,
  // never deleted, so their audit trail survives.
  route('POST', '/api/workspaces/:id/delete-demo', ({ req, auth, params }) => {
    const operator = requireOperator(auth);
    const ws = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(params.id);
    if (!ws || ws.id === SYSTEM_WORKSPACE) throw err(404, 'WORKSPACE_NOT_FOUND', 'workspace not found');
    if (!ws.demo) throw err(409, 'NOT_DEMO_WORKSPACE', 'only a demo workspace can be deleted; revoke a real workspace instead');
    consumeStepUp(req, operator, `workspace.delete-demo:${params.id}`);
    const signalIds = db.prepare('SELECT id FROM signals WHERE workspace_id = ?').all(params.id).map((r) => r.id);
    db.exec('BEGIN');
    try {
      for (const sid of signalIds) db.prepare('DELETE FROM signal_acks WHERE signal_id = ?').run(sid);
      for (const table of ['signals', 'submission_packets', 'fetch_requests', 'code_locks', 'tokens', 'grants', 'developer_grants', 'pairing_redemptions', 'pairing_codes', 'devices', 'activity',
        'apps', 'licence_renewals', 'audit_anchors', 'device_nonces', 'emergency']) {
        db.prepare(`DELETE FROM ${table} WHERE workspace_id = ?`).run(params.id);
      }
      db.prepare('DELETE FROM workspaces WHERE id = ?').run(params.id);
      db.exec('COMMIT');
    } catch (e) { db.exec('ROLLBACK'); throw e; }
    auditOperator(operator.username, 'workspace.delete_demo', params.id, ws.name);
    return { status: 200, body: { deleted: true, workspaceId: params.id, name: ws.name } };
  });

  // Workspace key rotation: operator with step-up, or the workspace
  // itself with its current key plus a device-signed request. The old
  // key stops working immediately; the new key is shown exactly once.
  route('POST', '/api/workspaces/:id/rotate-key', (ctx) => {
    const { req, auth, params } = ctx;
    let ws;
    let actor;
    if (auth.operator) {
      ws = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(params.id);
      if (!ws || ws.id === SYSTEM_WORKSPACE) throw err(404, 'WORKSPACE_NOT_FOUND', 'workspace not found');
      consumeStepUp(req, auth.operator, `workspace.rotate-key:${params.id}`);
      actor = auth.operator.username;
    } else if (auth.workspace) {
      if (params.id !== auth.workspace.id) {
        guard.assertWorkspaceScope(auth, params.id, 'workspace'); // 404, no oracle
      }
      ws = requireWorkspace(auth, { safety: true });
      const identity = verifyDeviceIdentity(ctx, ws);
      assertNotAuthenticator(identity, 'rotate the workspace key');
      assertDeviceRole(identity, ['ip_admin'], 'workspace key rotation');
      actor = `workspace:${ws.id} device:${identity.deviceId}`;
    } else {
      throw err(401, 'UNAUTHORISED', 'authentication required');
    }
    const apiKey = randomToken('ws_');
    db.prepare('UPDATE workspaces SET api_key_hash = ? WHERE id = ?')
      .run(sha256hex(apiKey), ws.id);
    auditOperator(actor, 'workspace.rotate_key', ws.id, 'old key revoked immediately');
    const fresh = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(ws.id);
    return { status: 200, body: { workspace: workspaceView(fresh), apiKey } };
  });

  function licenceBody(ws) {
    const exp = Date.parse(ws.licence_expires_at);
    return {
      workspaceId: ws.id, workspaceName: ws.name, demo: Boolean(ws.demo),
      licenceTier: ws.licence_tier,
      state: ws.revoked_at ? 'revoked' : licenceStateOf(ws.licence_expires_at, config.now()),
      licenceExpiresAt: ws.licence_expires_at,
      graceEndsAt: new Date(exp + 14 * DAY).toISOString(),
      testingFree: config.testingFree,
      enforcementActive: !config.testingFree,
    };
  }
  route('GET', '/api/licence/state', ({ auth, query }) => {
    const ws = targetWorkspace(auth, query, { safety: true });
    return { status: 200, body: licenceBody(ws) };
  });

  route('POST', '/api/licence/renew-request', (ctx) => {
    const { auth, body } = ctx;
    const ws = requireWorkspace(auth, { safety: true });
    assertWorkspaceKeyCallerIsIpAdmin(ctx, ws);
    const days = reqDays(body);
    const pending = db.prepare(
      "SELECT * FROM licence_renewals WHERE workspace_id = ? AND state = 'pending' ORDER BY created_at DESC").get(ws.id);
    if (pending) {
      return { status: 200, body: { renewal: renewalView(pending), existing: true } };
    }
    const id = crypto.randomUUID();
    db.prepare('INSERT INTO licence_renewals (id, workspace_id, days, state, created_at) VALUES (?, ?, ?, ?, ?)')
      .run(id, ws.id, days, 'pending', nowIso());
    return { status: 201, body: { renewal: renewalView(db.prepare('SELECT * FROM licence_renewals WHERE id = ?').get(id)) } };
  });
  function renewalView(r) {
    const ws = db.prepare('SELECT name FROM workspaces WHERE id = ?').get(r.workspace_id);
    return {
      id: r.id, workspaceId: r.workspace_id, workspaceName: ws ? ws.name : null,
      days: r.days, state: r.state, createdAt: r.created_at, decidedAt: r.decided_at,
    };
  }
  route('GET', '/api/licence/renewals', (ctx) => {
    const { auth, query } = ctx;
    let rows;
    if (auth.operator) {
      const state = query.get('state');
      rows = state
        ? db.prepare('SELECT * FROM licence_renewals WHERE state = ? ORDER BY created_at DESC').all(state)
        : db.prepare('SELECT * FROM licence_renewals ORDER BY created_at DESC').all();
    } else {
      const ws = requireWorkspace(auth, { safety: true });
      assertWorkspaceKeyCallerIsIpAdmin(ctx, ws);
      rows = db.prepare('SELECT * FROM licence_renewals WHERE workspace_id = ? ORDER BY created_at DESC').all(ws.id);
    }
    return { status: 200, body: { renewals: rows.map(renewalView) } };
  });

  route('POST', '/api/licence/decide', ({ req, auth, body }) => {
    const operator = requireOperator(auth);
    const id = reqStr(body, 'id', 128);
    if (typeof body.approve !== 'boolean') throw err(400, 'VALIDATION', 'approve must be a boolean');
    const days = body.days === undefined ? null : reqDays(body);
    const renewal = db.prepare('SELECT * FROM licence_renewals WHERE id = ?').get(id);
    if (!renewal) throw err(404, 'RENEWAL_NOT_FOUND', 'renewal request not found');
    if (renewal.state !== 'pending') throw err(409, 'RENEWAL_DECIDED', 'renewal already decided');
    consumeStepUp(req, operator, `licence.decide:${id}`);
    const t = nowIso();
    if (body.approve) {
      const ws = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(renewal.workspace_id);
      const base = Math.max(config.now(), Date.parse(ws.licence_expires_at));
      const newExpiry = new Date(base + (days || renewal.days) * DAY).toISOString();
      db.prepare('UPDATE workspaces SET licence_expires_at = ? WHERE id = ?').run(newExpiry, ws.id);
      db.prepare("UPDATE licence_renewals SET state = 'approved', decided_at = ?, decided_by = ? WHERE id = ?")
        .run(t, operator.id, id);
    } else {
      db.prepare("UPDATE licence_renewals SET state = 'rejected', decided_at = ?, decided_by = ? WHERE id = ?")
        .run(t, operator.id, id);
    }
    auditOperator(operator.username, 'licence.decide', renewal.workspace_id,
      body.approve ? `approved ${days || renewal.days} days` : 'rejected');
    const ws = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(renewal.workspace_id);
    return {
      status: 200,
      body: {
        renewal: renewalView(db.prepare('SELECT * FROM licence_renewals WHERE id = ?').get(id)),
        licence: licenceBody(ws),
      },
    };
  });

  route('POST', '/api/apps', (ctx) => {
    const { auth, body } = ctx;
    const ws = requireWorkspace(auth);
    assertWorkspaceKeyCallerIsIpAdmin(ctx, ws);
    const appId = reqId(body, 'appId');
    const label = optFreeText(body, 'label', 200);
    const publishMode = optStr(body, 'publishMode', 64) || 'connector';
    if (!['connector', 'direct_server', 'internal_repo'].includes(publishMode)) {
      throw err(400, 'VALIDATION', 'publishMode must be connector, direct_server, or internal_repo');
    }
    const connectorRef = optFreeText(body, 'connectorRef', 256);
    db.prepare(`INSERT INTO apps (workspace_id, app_id, label, publish_mode, connector_ref, created_at)
      VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(workspace_id, app_id)
      DO UPDATE SET label = excluded.label, publish_mode = excluded.publish_mode, connector_ref = excluded.connector_ref`)
      .run(ws.id, appId, label, publishMode, connectorRef, nowIso());
    const app = requireApp(ws.id, appId);
    return { status: 201, body: { app: appView(app) } };
  });
  function appView(a) {
    return {
      workspaceId: a.workspace_id, appId: a.app_id, label: a.label,
      publishMode: a.publish_mode, connectorRef: a.connector_ref, createdAt: a.created_at,
    };
  }
  route('GET', '/api/apps', (ctx) => {
    const { auth, query } = ctx;
    const ws = targetWorkspace(auth, query);
    if (auth.workspace) {
      const identity = optionalDeviceIdentity(ctx, ws);
      assertNotAuthenticator(identity, 'list workspace apps');
    }
    const rows = db.prepare('SELECT * FROM apps WHERE workspace_id = ? ORDER BY app_id').all(ws.id);
    return { status: 200, body: { apps: rows.map(appView) } };
  });

  // Device registration is first enrolment only. It can never un-revoke
  // a revoked device or silently replace keys/developer: that is a
  // re-pair, which needs the operator step-up endpoint below.
  route('POST', '/api/devices/register', (ctx) => {
    const { auth, body } = ctx;
    const ws = requireWorkspace(auth);
    assertWorkspaceKeyCallerIsIpAdmin(ctx, ws);
    const deviceId = reqId(body, 'deviceId');
    const publicKey = reqStr(body, 'publicKey', 1024);
    try { importDevicePublicKey(publicKey); } catch {
      throw err(400, 'VALIDATION', 'publicKey must be an X25519 public key (base64url SPKI DER or PEM)');
    }
    const signingPublicKey = reqStr(body, 'signingPublicKey', 1024);
    try { importSigningPublicKey(signingPublicKey); } catch {
      throw err(400, 'VALIDATION', 'signingPublicKey must be an Ed25519 public key (base64url SPKI DER or PEM)');
    }
    const label = optFreeText(body, 'label', 200);
    const developerId = body.developerId === undefined ? null : reqId(body, 'developerId');
    // Role is assigned by whoever holds the workspace key (Desktop
    // Authority), never self-declared by a phone: authenticator devices
    // are created only by pairing-code redeem + IP-admin approval.
    const role = body.role === undefined ? null : body.role;
    if (role !== null && !DEVICE_ROLES.has(role)) {
      throw err(400, 'VALIDATION', 'role must be developer, senior, or ip_admin');
    }
    const kind = body.kind === undefined ? 'desktop' : body.kind;
    if (!['desktop', 'ide'].includes(kind)) {
      throw err(400, 'VALIDATION',
        'kind must be desktop or ide here; authenticator devices pair with a one-time pairing code');
    }
    const ipName = optPickFreeText(body, 'ip_name', 'ipName', 200);
    const developerName = optPickFreeText(body, 'developer_name', 'developerName', 200);
    const existing = getDevice(ws.id, deviceId);
    if (existing) {
      if (existing.state === 'revoked') {
        throw err(409, 'DEVICE_REPAIR_REQUIRED',
          'device is revoked; re-pairing requires operator step-up approval (POST /api/devices/:id/repair)');
      }
      if (existing.public_key !== publicKey
        || existing.signing_public_key !== signingPublicKey
        || (existing.developer_id || null) !== developerId
        || (body.role !== undefined && (existing.role || null) !== role)
        || (body.kind !== undefined && (existing.kind || 'desktop') !== kind)) {
        throw err(409, 'DEVICE_REPAIR_REQUIRED',
          'device already registered with different keys or developer; key replacement requires operator step-up approval');
      }
      if (label !== null && label !== existing.label) {
        db.prepare('UPDATE devices SET label = ? WHERE workspace_id = ? AND device_id = ?')
          .run(label, ws.id, deviceId);
      }
      return { status: 200, body: { device: deviceView(getDevice(ws.id, deviceId)), existing: true } };
    }
    db.prepare(`INSERT INTO devices (workspace_id, device_id, developer_id, public_key,
      signing_public_key, label, role, kind, ip_name, developer_name, state, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'paired', ?)`)
      .run(ws.id, deviceId, developerId, publicKey, signingPublicKey, label, role, kind, ipName, developerName, nowIso());
    // A newly registered device of a developer who already has
    // developer+app grants (e.g. phone approved first) starts in
    // sync with exactly the same set.
    if (developerId) syncGrantMirrors(ws.id, developerId);
    return { status: 201, body: { device: deviceView(getDevice(ws.id, deviceId)) } };
  });

  // Operator-approved re-pair: the only path that replaces device keys
  // or resurrects a revoked device.
  route('POST', '/api/devices/:id/repair', ({ req, auth, params, body }) => {
    const operator = requireOperator(auth);
    const workspaceId = reqStr(body, 'workspaceId', 128);
    const publicKey = reqStr(body, 'publicKey', 1024);
    const signingPublicKey = reqStr(body, 'signingPublicKey', 1024);
    try { importDevicePublicKey(publicKey); } catch {
      throw err(400, 'VALIDATION', 'publicKey must be an X25519 public key');
    }
    try { importSigningPublicKey(signingPublicKey); } catch {
      throw err(400, 'VALIDATION', 'signingPublicKey must be an Ed25519 public key');
    }
    const device = getDevice(workspaceId, params.id);
    if (!device) throw err(404, 'DEVICE_NOT_FOUND', 'device not found');
    consumeStepUp(req, operator, `device.repair:${workspaceId}:${params.id}`);
    const developerId = body.developerId === undefined
      ? device.developer_id : reqId(body, 'developerId');
    const label = body.label === undefined ? device.label : optFreeText(body, 'label', 200);
    const role = body.role === undefined ? device.role : body.role;
    if (role !== null && role !== undefined && !DEVICE_ROLES.has(role)) {
      throw err(400, 'VALIDATION', 'role must be developer, senior, or ip_admin');
    }
    const kind = body.kind === undefined ? device.kind : body.kind;
    if (kind !== null && kind !== undefined && !['desktop', 'ide', 'authenticator'].includes(kind)) {
      throw err(400, 'VALIDATION', 'kind must be desktop, ide, or authenticator');
    }
    db.prepare(`UPDATE devices SET public_key = ?, signing_public_key = ?,
      developer_id = ?, label = ?, role = ?, kind = ?, state = 'paired', revoked_at = NULL
      WHERE workspace_id = ? AND device_id = ?`)
      .run(publicKey, signingPublicKey, developerId, label, role || null, kind || null, workspaceId, params.id);
    db.prepare('DELETE FROM device_nonces WHERE workspace_id = ? AND device_id = ?')
      .run(workspaceId, params.id);
    const repaired = getDevice(workspaceId, params.id);
    if (repaired.developer_id) syncGrantMirrors(workspaceId, repaired.developer_id);
    auditOperator(operator.username, 'device.repair', `${workspaceId}:${params.id}`,
      device.state === 'revoked' ? 'revoked device re-paired with new keys' : 'device keys replaced');
    return { status: 200, body: { device: deviceView(getDevice(workspaceId, params.id)) } };
  });

  function deviceView(d) {
    const lastSeenMs = d.last_seen_at ? Date.parse(d.last_seen_at) : null;
    return {
      workspaceId: d.workspace_id, deviceId: d.device_id, developerId: d.developer_id,
      developer_id: d.developer_id, developer_name: d.developer_name || null,
      developerName: d.developer_name || null,
      label: d.label, role: d.role || null, kind: d.kind || null,
      ipName: d.ip_name || null, state: d.state,
      fingerprint: deviceFingerprint(d),
      desktop_fingerprint: d.desktop_fingerprint || null,
      grants: d.state === 'paired' ? effectiveGrants(d.workspace_id, d) : [],
      last_seen_at: d.last_seen_at || null, lastSeenAt: d.last_seen_at || null,
      online: lastSeenMs !== null && config.now() - lastSeenMs < 90 * 1000,
      signingKeyRegistered: Boolean(d.signing_public_key),
      public_key: d.public_key || null,
      createdAt: d.created_at, revokedAt: d.revoked_at,
    };
  }
  route('GET', '/api/devices', (ctx) => {
    const { ws } = requireRegistryView(ctx, { allowOperator: true });
    const rows = db.prepare('SELECT * FROM devices WHERE workspace_id = ? ORDER BY device_id').all(ws.id);
    return { status: 200, body: { devices: rows.map(deviceView) } };
  });

  // ---------- Unified developer pairing (one code, phone + IDE) ----------
  // The phone and the IDE never hold the workspace key. The IP
  // admin issues ONE pairing code naming the developer, role,
  // grants and (optionally) app; there is no kind selector to
  // choose. The same code redeems at most one authenticator
  // (phone) and at most one IDE device, both for that same
  // developer/role/grants/app, each into pending_approval; a
  // second redeem of the same kind is a replay (409). The IP
  // admin approves/rejects the pending device(s) on the pairing;
  // approving one kind never auto-approves a later redeem of the
  // other kind, and rejecting with nothing approved burns the
  // remaining slot. Identity, role, app and grants come from the
  // pairing record, never from anything typed on a device. A
  // legacy `kind` at issue is accepted and echoed but does not
  // restrict redemption; at redeem, `kind` names the redeeming
  // device (default: the legacy issue kind, else authenticator,
  // so old phone clients keep working).
  route('POST', '/api/pairing-codes', (ctx) => {
    const { body } = ctx;
    const { ws, identity } = requireWorkspaceOrIpAdmin(ctx);
    const ipName = reqPickFreeText(body, 'ip_name', 'ipName', 200);
    const developerId = reqPickId(body, 'developer_id', 'developerId');
    const developerName = optPickFreeText(body, 'developer_name', 'developerName', 200);
    let legacyKind = null;
    if (body.kind !== undefined && body.kind !== null && body.kind !== '') {
      legacyKind = normaliseKind(body.kind);
      if (!PAIRING_KINDS.includes(legacyKind)) {
        throw err(400, 'VALIDATION', 'kind must be authenticator or ide when given (it is optional and legacy)');
      }
    }
    const role = body.role;
    if (!['developer', 'senior'].includes(role)) {
      throw err(400, 'VALIDATION', 'role must be developer or senior (pairing never creates an ip_admin)');
    }
    const appIdRaw = pick(body, 'app_id', 'appId');
    const appId = appIdRaw === undefined || appIdRaw === null || appIdRaw === ''
      ? null : reqPickId(body, 'app_id', 'appId');
    if (appId) requireApp(ws.id, appId, { workspace: ws });
    const desktopPublicKey = pick(body, 'desktop_public_key', 'desktopPublicKey') || null;
    let desktopFingerprint = null;
    if (desktopPublicKey !== null) {
      if (typeof desktopPublicKey !== 'string' || desktopPublicKey.length > 1024) {
        throw err(400, 'VALIDATION', 'desktop_public_key must be an X25519 public key (base64url SPKI DER)');
      }
      try { desktopFingerprint = x25519Fingerprint(desktopPublicKey); } catch {
        throw err(400, 'VALIDATION', 'desktop_public_key must be an X25519 public key (base64url SPKI DER)');
      }
    }
    const grants = parseGrantList(body.grants === undefined ? [] : body.grants);
    const ttlMinutes = pick(body, 'ttl_minutes', 'ttlMinutes') === undefined
      ? 15 : pick(body, 'ttl_minutes', 'ttlMinutes');
    if (!Number.isInteger(ttlMinutes) || ttlMinutes < 1 || ttlMinutes > 60) {
      throw err(400, 'VALIDATION', 'ttl_minutes must be an integer between 1 and 60');
    }
    const pairingId = crypto.randomUUID();
    const code = generatePairingCode();
    const expiresAt = new Date(config.now() + ttlMinutes * 60 * 1000).toISOString();
    db.prepare(`INSERT INTO pairing_codes (id, workspace_id, code_hash, ip_name,
      developer_id, developer_name, role, grants_json, state, kind, app_id,
      desktop_public_key, desktop_fingerprint, expires_at, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'issued', ?, ?, ?, ?, ?, ?)`)
      .run(pairingId, ws.id, pairingCodeHash(code), ipName, developerId,
        developerName, role, JSON.stringify(grants), legacyKind, appId,
        desktopPublicKey, desktopFingerprint, expiresAt, nowIso());
    auditOperator(identity ? `device:${identity.deviceId}` : `workspace:${ws.id}`,
      'pairing.code_issue', pairingId, `developer ${developerId}, role ${role}, ${grants.length} grants`);
    recordActivity(ws.id, {
      developerId, kind: legacyKind, type: 'pairing_issued', state: 'issued',
    });
    // Plaintext code is returned exactly once, here; only its hash is stored.
    return {
      status: 201,
      body: {
        pairing_id: pairingId, code, expires_at: expiresAt,
        kind: legacyKind, kinds: [...PAIRING_KINDS],
        redeemable_kinds: [...PAIRING_KINDS], redeemed_kinds: [],
        remaining_kinds: [...PAIRING_KINDS], unified: true,
        workspace_id: ws.id, ip_name: ipName, developer_id: developerId,
        developer_name: developerName, role, app_id: appId, grants,
        permissions: rbacPermissionsFor(role),
        desktop_public_key: desktopPublicKey,
        desktop_fingerprint: desktopFingerprint,
      },
    };
  });

  // IP-admin pairing queue (Desktop Authority): one entry per
  // device waiting for the approve/reject decision (with the
  // fingerprint the IP admin compares against the device screen),
  // plus an 'issued' entry while a kind slot is still redeemable
  // and no device is waiting. Workspace key (legacy IP-admin
  // Desktop) or signed ip_admin device only.
  route('GET', '/api/pairing/pending', (ctx) => {
    const { ws } = requireWorkspaceOrIpAdmin(ctx);
    db.prepare("UPDATE pairing_codes SET state = 'expired' "
      + "WHERE workspace_id = ? AND state = 'issued' AND expires_at <= ?")
      .run(ws.id, nowIso());
    const rows = db.prepare(`SELECT * FROM pairing_codes
      WHERE workspace_id = ? AND state IN ('issued', 'redeemed', 'approved')
      ORDER BY created_at ASC, rowid ASC`).all(ws.id);
    const pending = [];
    for (const pairing of rows) {
      const redemptions = pairingRedemptions(pairing.id);
      const waiting = redemptions.filter((r) => r.state === 'pending_approval');
      const kindsView = pairingKindsView(pairing);
      const base = {
        pairing_id: pairing.id,
        ip_name: pairing.ip_name,
        developer_id: pairing.developer_id,
        developer_name: pairing.developer_name || null,
        role: pairing.role,
        app_id: pairing.app_id || null,
        ...kindsView,
        desktop_fingerprint: pairing.desktop_fingerprint || null,
        grants: pairingGrantsOf(pairing),
        expires_at: pairing.expires_at,
        created_at: pairing.created_at,
      };
      for (const redemption of waiting) {
        const device = getDevice(ws.id, redemption.device_id);
        pending.push({
          ...base,
          device_id: redemption.device_id,
          device_name: device ? (device.label || null) : null,
          kind: redemption.kind,
          fingerprint: device ? deviceFingerprint(device) : null,
          state: 'pending_approval', can_decide: true,
        });
      }
      if (waiting.length === 0 && kindsView.remaining_kinds.length > 0) {
        pending.push({
          ...base, device_id: null, device_name: null,
          kind: pairing.kind || null, fingerprint: null, state: 'issued',
          can_decide: false,
        });
      }
    }
    return { status: 200, body: { pending } };
  });

  route('POST', '/api/pairing/redeem', ({ body }) => {
    const code = body.code;
    if (typeof code !== 'string' || normalisePairingCode(code).length !== 12) {
      throw err(400, 'VALIDATION', 'code is required (XXXX-XXXX-XXXX)');
    }
    const pairing = db.prepare('SELECT * FROM pairing_codes WHERE code_hash = ?')
      .get(pairingCodeHash(code));
    if (!pairing) throw err(404, 'PAIRING_CODE_INVALID', 'pairing code is not recognised');
    if (pairing.state === 'rejected' || pairing.state === 'expired') {
      throw err(409, 'PAIRING_CODE_USED', 'pairing code has already been used or decided; ask the IP admin for a new one');
    }
    if (Date.parse(pairing.expires_at) <= config.now()) {
      if (pairing.state === 'issued') {
        db.prepare("UPDATE pairing_codes SET state = 'expired' WHERE id = ?").run(pairing.id);
      }
      throw err(410, 'PAIRING_CODE_EXPIRED', 'pairing code has expired; ask the IP admin for a new one');
    }
    const ws = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(pairing.workspace_id);
    if (!ws || ws.revoked_at) throw err(403, 'WORKSPACE_REVOKED', 'workspace is revoked');
    // Identity comes from the pairing record. A developer_id, role
    // or app_id typed on the device that disagrees is refused,
    // never adopted, and does not burn a kind slot.
    const claimedDeveloper = pick(body, 'developer_id', 'developerId');
    if (claimedDeveloper !== undefined && claimedDeveloper !== null && claimedDeveloper !== ''
      && claimedDeveloper !== pairing.developer_id) {
      throw err(403, 'DEVELOPER_MISMATCH',
        'developer_id does not match the pairing code; identity is issued by the IP admin, not typed on the device');
    }
    if (body.role !== undefined && body.role !== null && body.role !== ''
      && body.role !== pairing.role) {
      throw err(403, 'ROLE_MISMATCH',
        'role does not match the pairing code; role is issued by the IP admin, not typed on the device');
    }
    const claimedApp = pick(body, 'app_id', 'appId');
    if (claimedApp !== undefined && claimedApp !== null && claimedApp !== ''
      && pairing.app_id && claimedApp !== pairing.app_id) {
      throw err(403, 'APP_MISMATCH',
        'app_id does not match the pairing code; the app is issued by the IP admin, not typed on the device');
    }
    const kindRaw = pick(body, 'kind', 'device_kind') ?? body.deviceKind;
    const kind = normaliseKind(
      kindRaw === undefined || kindRaw === null || kindRaw === ''
        ? (pairing.kind || 'authenticator') : kindRaw);
    if (!PAIRING_KINDS.includes(kind)) {
      throw err(400, 'VALIDATION', 'kind must be authenticator or ide');
    }
    if (pairingRedemptions(pairing.id).some((r) => r.kind === kind)) {
      throw err(409, 'PAIRING_CODE_USED',
        `this pairing code has already redeemed its ${kind} device; one code pairs at most one authenticator and one IDE`);
    }
    const deviceId = reqPickId(body, 'device_id', 'deviceId');
    const deviceName = optPickFreeText(body, 'device_name', 'deviceName', 200);
    const publicKey = pick(body, 'x25519_public_key', 'publicKey');
    const signingPublicKey = pick(body, 'ed25519_public_key', 'signingPublicKey');
    if (typeof publicKey !== 'string' || !publicKey) {
      throw err(400, 'VALIDATION', 'x25519_public_key is required');
    }
    if (typeof signingPublicKey !== 'string' || !signingPublicKey) {
      throw err(400, 'VALIDATION', 'ed25519_public_key is required');
    }
    try { importDevicePublicKey(publicKey); } catch {
      throw err(400, 'VALIDATION', 'x25519_public_key must be an X25519 public key (base64url SPKI DER or PEM)');
    }
    try { importSigningPublicKey(signingPublicKey); } catch {
      throw err(400, 'VALIDATION', 'ed25519_public_key must be an Ed25519 public key (base64url SPKI DER or PEM)');
    }
    const existing = getDevice(ws.id, deviceId);
    if (existing && ['paired', 'pending_approval'].includes(existing.state)) {
      throw err(409, 'DEVICE_EXISTS',
        'device_id is already registered in this workspace; use a new device id or revoke it first');
    }
    // Claim the kind slot and create the pending device in one
    // transaction: the (pairing_id, kind) primary key is the
    // replay gate, so a raced second redeem of the same kind
    // loses here even if both passed the check above.
    db.exec('BEGIN');
    try {
      db.prepare(`INSERT INTO pairing_redemptions
        (pairing_id, workspace_id, kind, device_id, state, redeemed_at)
        VALUES (?, ?, ?, ?, 'pending_approval', ?)`)
        .run(pairing.id, ws.id, kind, deviceId, nowIso());
      if (existing) {
        // Re-pair of a revoked/rejected device: still needs IP-admin
        // approval below before it can act; its grant mirror is
        // dropped (developer+app grants are untouched).
        db.prepare('DELETE FROM grants WHERE workspace_id = ? AND device_id = ?').run(ws.id, deviceId);
        db.prepare('DELETE FROM device_nonces WHERE workspace_id = ? AND device_id = ?').run(ws.id, deviceId);
        db.prepare(`UPDATE devices SET developer_id = ?, public_key = ?, signing_public_key = ?,
          label = ?, role = ?, kind = ?, ip_name = ?, developer_name = ?,
          desktop_public_key = ?, desktop_fingerprint = ?, last_seen_at = ?,
          state = 'pending_approval', revoked_at = NULL
          WHERE workspace_id = ? AND device_id = ?`)
          .run(pairing.developer_id, publicKey, signingPublicKey, deviceName,
            pairing.role, kind, pairing.ip_name, pairing.developer_name,
            pairing.desktop_public_key, pairing.desktop_fingerprint, nowIso(),
            ws.id, deviceId);
      } else {
        db.prepare(`INSERT INTO devices (workspace_id, device_id, developer_id, public_key,
          signing_public_key, label, role, kind, ip_name, developer_name,
          desktop_public_key, desktop_fingerprint, last_seen_at, state, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending_approval', ?)`)
          .run(ws.id, deviceId, pairing.developer_id, publicKey, signingPublicKey,
            deviceName, pairing.role, kind, pairing.ip_name,
            pairing.developer_name, pairing.desktop_public_key,
            pairing.desktop_fingerprint, nowIso(), nowIso());
      }
      db.prepare(`UPDATE pairing_codes
        SET state = 'redeemed',
            device_id = COALESCE(device_id, ?),
            redeemed_at = COALESCE(redeemed_at, ?)
        WHERE id = ?`).run(deviceId, nowIso(), pairing.id);
      db.exec('COMMIT');
    } catch (e) {
      db.exec('ROLLBACK');
      if (/UNIQUE constraint/i.test(e.message)) {
        throw err(409, 'PAIRING_CODE_USED',
          `this pairing code has already redeemed its ${kind} device; one code pairs at most one authenticator and one IDE`);
      }
      throw e;
    }
    const device = getDevice(ws.id, deviceId);
    recordActivity(ws.id, {
      developerId: pairing.developer_id, deviceId, kind,
      type: 'pairing_redeemed', state: 'pending_approval',
    });
    return {
      status: 201,
      body: {
        pairing_id: pairing.id, device_id: deviceId, workspace_id: ws.id,
        workspace_name: ws.name,
        ip_name: pairing.ip_name, developer_id: pairing.developer_id,
        developer_name: pairing.developer_name || null,
        role: pairing.role, kind, ...pairingKindsView(pairing),
        app_id: pairing.app_id || null,
        fingerprint: deviceFingerprint(device),
        desktop_public_key: pairing.desktop_public_key || null,
        desktop_fingerprint: pairing.desktop_fingerprint || null,
        grants: pairingGrantsOf(pairing),
        permissions: rbacPermissionsFor(pairing.role),
        state: 'pending_approval',
      },
    };
  });

  route('GET', '/api/pairing/:id/status', (ctx) => {
    const identity = resolveDeviceAuth(ctx, {
      allowStates: ['paired', 'pending_approval', 'rejected', 'revoked'],
    });
    const pairing = db.prepare('SELECT * FROM pairing_codes WHERE id = ?').get(ctx.params.id);
    const redemption = pairing
      ? pairingRedemptions(pairing.id)
        .find((r) => r.device_id === identity.deviceId)
      : null;
    if (!pairing || pairing.workspace_id !== identity.workspace.id
      || (!redemption && pairing.device_id !== identity.deviceId)) {
      throw notFound();
    }
    const state = redemption
      ? (redemption.state === 'approved'
        ? (identity.device.state === 'revoked' ? 'revoked' : 'active')
        : redemption.state)
      : pairingStateOf(pairing, identity.device);
    return {
      status: 200,
      body: {
        pairing_id: pairing.id, device_id: identity.deviceId,
        workspace_id: pairing.workspace_id,
        workspace_name: (db.prepare('SELECT name FROM workspaces WHERE id = ?')
          .get(pairing.workspace_id) || {}).name || null,
        ip_name: pairing.ip_name,
        developer_id: pairing.developer_id,
        developer_name: pairing.developer_name || null,
        role: pairing.role,
        kind: redemption ? redemption.kind
          : normaliseKind(identity.device.kind || pairing.kind || 'authenticator'),
        ...pairingKindsView(pairing),
        app_id: pairing.app_id || null,
        fingerprint: deviceFingerprint(identity.device),
        desktop_public_key: pairing.desktop_public_key || null,
        desktop_fingerprint: pairing.desktop_fingerprint || null,
        grants: state === 'pending_approval'
          ? pairingGrantsOf(pairing)
          : state === 'active'
            ? effectiveGrants(pairing.workspace_id, identity.device,
              pairing.app_id || undefined)
            : [],
        permissions: rbacPermissionsFor(pairing.role),
        state,
      },
    };
  });

  // Approve/reject every device currently waiting on this
  // pairing (one kind, or both if both redeemed before the
  // decision). A kind redeemed later waits for its own decision.
  function decidePairing(ctx, approve) {
    const { ws, identity } = requireWorkspaceOrIpAdmin(ctx);
    const pairing = db.prepare('SELECT * FROM pairing_codes WHERE id = ?').get(ctx.params.id);
    if (!pairing || pairing.workspace_id !== ws.id) throw notFound();
    const redemptions = pairingRedemptions(pairing.id);
    const waiting = redemptions.filter((r) => r.state === 'pending_approval');
    if (waiting.length === 0) {
      if (redemptions.length === 0 && pairing.state === 'issued') {
        throw err(409, 'PAIRING_NOT_REDEEMED', 'pairing code has not been redeemed yet');
      }
      throw err(409, 'PAIRING_DECIDED', 'pairing has already been decided or has expired');
    }
    for (const redemption of waiting) {
      const device = getDevice(ws.id, redemption.device_id);
      if (!device || device.state !== 'pending_approval') {
        throw err(409, 'PAIRING_DECIDED', 'device is no longer pending approval');
      }
    }
    const decidedBy = identity ? `device:${identity.deviceId}` : `workspace:${ws.id}`;
    const decidedDevices = [];
    if (approve) {
      const pairingGrants = pairingGrantsOf(pairing);
      // Grants are stored per developer+app and applied to ALL
      // paired devices of this developer, phone and IDE alike.
      // An approval carrying no grants (second kind paired after
      // the first, or a re-pair) keeps the developer's existing
      // grants instead of wiping them.
      for (const redemption of waiting) {
        db.prepare("UPDATE devices SET state = 'paired', revoked_at = NULL WHERE workspace_id = ? AND device_id = ?")
          .run(ws.id, redemption.device_id);
        db.prepare(`UPDATE pairing_redemptions
          SET state = 'approved', decided_at = ?, decided_by = ?
          WHERE pairing_id = ? AND kind = ?`)
          .run(nowIso(), decidedBy, pairing.id, redemption.kind);
      }
      if (pairing.developer_name) {
        db.prepare(`UPDATE devices SET developer_name = ?
          WHERE workspace_id = ? AND developer_id = ? AND state = 'paired'`)
          .run(pairing.developer_name, ws.id, pairing.developer_id);
      }
      const synced = pairingGrants.length
        ? setDeveloperGrants(ws.id, pairing.developer_id,
          pairing.app_id || null, pairingGrants)
        : syncGrantMirrors(ws.id, pairing.developer_id);
      db.prepare("UPDATE pairing_codes SET state = 'approved', decided_at = ?, decided_by = ? WHERE id = ?")
        .run(nowIso(), decidedBy, pairing.id);
      for (const redemption of waiting) {
        const device = getDevice(ws.id, redemption.device_id);
        auditOperator(decidedBy, 'pairing.approve', pairing.id,
          `device ${redemption.device_id}, developer ${pairing.developer_id}, ${pairingGrants.length} grants`);
        recordActivity(ws.id, {
          developerId: pairing.developer_id, deviceId: redemption.device_id,
          kind: redemption.kind, type: 'pairing_approved', state: 'active',
        });
        decidedDevices.push({
          device_id: redemption.device_id, kind: redemption.kind,
          state: 'active', fingerprint: deviceFingerprint(device),
          grants: effectiveGrants(ws.id, device, pairing.app_id || undefined),
        });
      }
      const first = decidedDevices[0];
      return {
        status: 200,
        body: {
          pairing_id: pairing.id, device_id: first.device_id, state: 'active',
          devices: decidedDevices,
          workspace_id: ws.id,
          ip_name: pairing.ip_name, developer_id: pairing.developer_id,
          developer_name: pairing.developer_name || null,
          role: pairing.role, kind: first.kind,
          ...pairingKindsView(pairing),
          app_id: pairing.app_id || null,
          fingerprint: first.fingerprint,
          desktop_public_key: pairing.desktop_public_key || null,
          desktop_fingerprint: pairing.desktop_fingerprint || null,
          grants: first.grants,
          permissions: rbacPermissionsFor(pairing.role),
          synced_device_ids: synced,
        },
      };
    }
    const anyApproved = redemptions.some((r) => r.state === 'approved');
    for (const redemption of waiting) {
      const device = getDevice(ws.id, redemption.device_id);
      db.prepare("UPDATE devices SET state = 'rejected' WHERE workspace_id = ? AND device_id = ?")
        .run(ws.id, redemption.device_id);
      db.prepare('DELETE FROM grants WHERE workspace_id = ? AND device_id = ?')
        .run(ws.id, redemption.device_id);
      db.prepare(`UPDATE pairing_redemptions
        SET state = 'rejected', decided_at = ?, decided_by = ?
        WHERE pairing_id = ? AND kind = ?`)
        .run(nowIso(), decidedBy, pairing.id, redemption.kind);
      auditOperator(decidedBy, 'pairing.reject', pairing.id, `device ${redemption.device_id}`);
      recordActivity(ws.id, {
        developerId: pairing.developer_id, deviceId: redemption.device_id,
        kind: redemption.kind, type: 'pairing_rejected', state: 'rejected',
      });
      decidedDevices.push({
        device_id: redemption.device_id, kind: redemption.kind,
        state: 'rejected', fingerprint: deviceFingerprint(device), grants: [],
      });
    }
    // Rejecting with nothing approved burns the remaining kind
    // slot: a rejected code cannot be retried as the other kind.
    // An already-approved kind stays approved.
    db.prepare('UPDATE pairing_codes SET state = ?, decided_at = ?, decided_by = ? WHERE id = ?')
      .run(anyApproved ? 'approved' : 'rejected', nowIso(), decidedBy, pairing.id);
    const first = decidedDevices[0];
    return {
      status: 200,
      body: {
        pairing_id: pairing.id, device_id: first.device_id, state: 'rejected',
        devices: decidedDevices,
        workspace_id: ws.id,
        ip_name: pairing.ip_name, developer_id: pairing.developer_id,
        developer_name: pairing.developer_name || null, role: pairing.role,
        kind: first.kind,
        ...pairingKindsView({ ...pairing, state: anyApproved ? 'approved' : 'rejected' }),
        app_id: pairing.app_id || null,
        fingerprint: first.fingerprint,
        desktop_public_key: pairing.desktop_public_key || null,
        desktop_fingerprint: pairing.desktop_fingerprint || null,
        grants: [],
        permissions: rbacPermissionsFor(pairing.role),
      },
    };
  }
  route('POST', '/api/pairing/:id/approve', (ctx) => decidePairing(ctx, true));
  route('POST', '/api/pairing/:id/reject', (ctx) => decidePairing(ctx, false));

  // The RBAC matrix, for Desktop/CLI/Authenticator to render the
  // same permissions the backend enforces. Any authenticated
  // caller (operator, workspace key, or signed device) may read
  // it; the caller's own role/permissions are included when the
  // caller is a signed device or the legacy workspace key.
  route('GET', '/api/rbac/permissions', (ctx) => {
    let callerRole = null;
    let workspaceId = null;
    if (ctx.auth.operator && !ctx.auth.workspace
      && !deviceSigHeaders(ctx)) {
      callerRole = 'operator';
    } else if (ctx.auth.workspace) {
      const ws = requireWorkspace(ctx.auth, { safety: true });
      workspaceId = ws.id;
      const identity = optionalDeviceIdentity(ctx, ws);
      callerRole = identity ? (identity.device.role || null) : 'ip_admin';
    } else {
      const identity = resolveDeviceAuth(ctx);
      callerRole = identity.device.role || null;
      workspaceId = identity.workspace.id;
    }
    return {
      status: 200,
      body: {
        roles: {
          ip_admin: rbacPermissionsFor('ip_admin'),
          senior: rbacPermissionsFor('senior'),
          developer: rbacPermissionsFor('developer'),
        },
        matrix: {
          ip_admin: rbacPermissionsFor('ip_admin'),
          senior: rbacPermissionsFor('senior'),
          developer: rbacPermissionsFor('developer'),
        },
        caller_role: callerRole,
        caller_permissions: rbacPermissionsFor(callerRole),
        workspace_id: workspaceId,
        notes: [
          'workspace key alone is the legacy IP-admin Desktop (ip_admin)',
          'a signed device is judged by its own role/kind even with the workspace key',
          'unauthenticated: pairing redeem, health, signer public key, operator login, Desktop-signed workspace registration only',
          'grants are per developer+app and identical on phone and IDE',
        ],
      },
    };
  });

  // The phone's own grants, device-signed with no workspace key.
  // Display only: there is no phone path that adds a grant.
  route('GET', '/api/devices/me/grants', (ctx) => {
    const identity = resolveDeviceAuth(ctx);
    const { device, workspace: ws } = identity;
    const grants = effectiveGrants(ws.id, device);
    const grantApps = [...new Set(grants.map((g) => g.app_id).filter(Boolean))];
    return {
      status: 200,
      body: {
        device_id: device.device_id, workspace_id: ws.id,
        // Active device only (resolveDeviceAuth enforces it): the
        // phone needs state + app scope to show its 30-second code
        // without waiting for the pending screen.
        state: 'active', pairing_state: 'active',
        app_id: grantApps.length === 1 ? grantApps[0] : null,
        signer_public_key: signer.publicKeyBase64url(),
        ip_name: device.ip_name || null, developer_id: device.developer_id,
        developer_name: device.developer_name || null,
        kind: device.kind || null,
        role: device.role || null, grants,
        permissions: rbacPermissionsFor(device.role),
      },
    };
  });

  // Heartbeat: device-signed, no workspace key. Marks the device
  // online (last_seen_at) and records device_online activity.
  route('POST', '/api/devices/me/heartbeat', (ctx) => {
    const identity = resolveDeviceAuth(ctx);
    const { device, workspace: ws } = identity;
    if (ctx.auth.workspace && ctx.auth.workspace.id !== ws.id) throw notFound();
    const state = ctx.body.state === undefined ? 'online' : ctx.body.state;
    if (state !== 'online') {
      throw err(400, 'VALIDATION', 'state must be "online"');
    }
    recordActivity(ws.id, {
      developerId: device.developer_id, deviceId: device.device_id,
      kind: device.kind || null, type: 'device_online', state: 'online',
    });
    const fresh = getDevice(ws.id, device.device_id);
    return {
      status: 200,
      body: {
        ok: true, state: 'online', pairing_state: 'active', online: true,
        server_time: nowIso(), serverTime: nowIso(),
        device: deviceView(fresh),
        grants: effectiveGrants(ws.id, fresh),
        permissions: rbacPermissionsFor(fresh.role),
        last_seen_at: fresh.last_seen_at,
      },
    };
  });

  // Activity log: ip_admin and senior (IDE/Desktop) view, or the
  // legacy workspace key. Hash-only rows, newest first,
  // filterable by developer/device/type. Developers/phones: no.
  route('GET', '/api/activity', (ctx) => {
    const { ws } = requireRegistryView(ctx);
    const clauses = ['workspace_id = ?'];
    const params = [ws.id];
    for (const [names, column] of [
      [['developer_id', 'developerId'], 'developer_id'],
      [['device_id', 'deviceId'], 'device_id'],
      [['type'], 'type'],
    ]) {
      const v = names.map((n) => ctx.query.get(n)).find((x) => x);
      if (v) { clauses.push(`${column} = ?`); params.push(v); }
    }
    let limit = Number(ctx.query.get('limit') || 500);
    if (!Number.isInteger(limit) || limit < 1) limit = 500;
    limit = Math.min(limit, 1000);
    const rows = db.prepare(`SELECT * FROM activity WHERE ${clauses.join(' AND ')}
      ORDER BY id DESC LIMIT ?`).all(...params, limit);
    const activity = rows.map((r) => ({
      id: r.id, workspace_id: r.workspace_id, developer_id: r.developer_id,
      device_id: r.device_id, kind: r.kind, type: r.type,
      area_hash: r.area_hash, submission_id: r.submission_id,
      state: r.state, created_at: r.created_at,
    }));
    return { status: 200, body: { activity } };
  });

  // Grant edits: IP admin only (workspace key alone = legacy
  // IP-admin Desktop, or signed ip_admin device). Grants are
  // stored per developer+app and applied to every paired device
  // of that developer. Target by developer_id (+ optional
  // app_id), or legacy device_id (its developer is the target;
  // a device with no developer keeps a device-only mirror grant).
  function grantTarget(ctx, ws, { requireActiveDevice = false } = {}) {
    const body = ctx.body || {};
    const developerRaw = pick(body, 'developer_id', 'developerId')
      || ctx.query.get('developer_id') || ctx.query.get('developerId');
    const deviceRaw = pick(body, 'device_id', 'deviceId')
      || ctx.query.get('device_id') || ctx.query.get('deviceId');
    const appRaw = pick(body, 'app_id', 'appId')
      || ctx.query.get('app_id') || ctx.query.get('appId');
    const appId = appRaw === undefined || appRaw === null || appRaw === ''
      ? null : appRaw;
    if (appId !== null && !ID_RE.test(appId)) {
      throw err(400, 'VALIDATION', 'app_id has invalid characters');
    }
    if (appId) requireApp(ws.id, appId, { workspace: ws });
    let device = null;
    if (deviceRaw) {
      if (!ID_RE.test(deviceRaw)) throw err(400, 'VALIDATION', 'device_id has invalid characters');
      device = getDevice(ws.id, deviceRaw);
      if (!device) throw notFound();
      if (requireActiveDevice && device.state !== 'paired') {
        throw err(409, 'DEVICE_NOT_ACTIVE', 'grants can be issued only to an active (approved) device');
      }
    }
    let developerId = developerRaw || (device ? device.developer_id : null);
    if (developerId !== null && developerId !== undefined
      && !ID_RE.test(developerId)) {
      throw err(400, 'VALIDATION', 'developer_id has invalid characters');
    }
    if (developerRaw && device && device.developer_id
      && developerRaw !== device.developer_id) {
      throw err(403, 'DEVELOPER_MISMATCH',
        'developer_id does not match the named device');
    }
    if (!developerId && !device) {
      throw err(400, 'VALIDATION', 'developer_id or device_id is required');
    }
    return {
      developerId: developerId || null,
      device, deviceId: device ? device.device_id : null,
      appId, appGiven: appRaw !== undefined && appRaw !== null && appRaw !== '',
    };
  }
  route('POST', '/api/grants', (ctx) => {
    const { ws, identity } = requireWorkspaceOrIpAdmin(ctx);
    const target = grantTarget(ctx, ws, { requireActiveDevice: true });
    const [grant] = parseGrantList([{ area: ctx.body.area, access: ctx.body.access }]);
    let synced;
    let grants;
    if (target.developerId) {
      db.prepare(`INSERT INTO developer_grants
        (workspace_id, developer_id, app_id, area, access, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(workspace_id, developer_id, app_id, area)
        DO UPDATE SET access = excluded.access`)
        .run(ws.id, target.developerId, grantScope(target.appId),
          grant.area, grant.access, nowIso());
      synced = syncGrantMirrors(ws.id, target.developerId);
      grants = developerGrants(ws.id, target.developerId, target.appId);
    } else {
      db.prepare(`INSERT INTO grants (workspace_id, device_id, area, access, created_at)
        VALUES (?, ?, ?, ?, ?) ON CONFLICT(workspace_id, device_id, area)
        DO UPDATE SET access = excluded.access`)
        .run(ws.id, target.deviceId, grant.area, grant.access, nowIso());
      synced = [target.deviceId];
      grants = grantsFor(ws.id, target.deviceId);
    }
    auditOperator(identity ? `device:${identity.deviceId}` : `workspace:${ws.id}`,
      'grant.issue', target.deviceId || target.developerId,
      `${grant.area} ${grant.access}`);
    recordActivity(ws.id, {
      developerId: target.developerId, deviceId: target.deviceId,
      kind: target.device ? (target.device.kind || null) : null,
      type: 'grant_changed', area: grant.area, state: grant.access,
    });
    return {
      status: 201,
      body: {
        device_id: target.deviceId, developer_id: target.developerId,
        app_id: target.appId,
        area: grant.area, access: grant.access,
        grants, synced_device_ids: synced,
      },
    };
  });

  route('DELETE', '/api/grants', (ctx) => {
    const { ws, identity } = requireWorkspaceOrIpAdmin(ctx);
    const target = grantTarget(ctx, ws);
    const area = ctx.body.area || ctx.query.get('area');
    checkAreaPath(area, { allowWildcard: true });
    const trimmed = area.trim();
    let changes = 0;
    let synced = [];
    let grants;
    if (target.developerId) {
      // With an explicit app_id, delete only that scope; without
      // one (legacy call), the area goes from every scope.
      changes = target.appGiven
        ? Number(db.prepare(`DELETE FROM developer_grants
            WHERE workspace_id = ? AND developer_id = ? AND app_id = ? AND area = ?`)
          .run(ws.id, target.developerId, grantScope(target.appId), trimmed).changes)
        : Number(db.prepare(`DELETE FROM developer_grants
            WHERE workspace_id = ? AND developer_id = ? AND area = ?`)
          .run(ws.id, target.developerId, trimmed).changes);
      // Legacy mirror rows for the same area go too, so a grant
      // that only ever lived in the mirror is still deletable.
      for (const d of developerDevices(ws.id, target.developerId,
        ['paired', 'pending_approval', 'rejected', 'revoked'])) {
        changes += Number(db.prepare(
          'DELETE FROM grants WHERE workspace_id = ? AND device_id = ? AND area = ?')
          .run(ws.id, d.device_id, trimmed).changes);
      }
      if (changes < 1) throw notFound();
      synced = syncGrantMirrors(ws.id, target.developerId);
      grants = developerGrants(ws.id, target.developerId,
        target.appGiven ? target.appId : undefined);
    } else {
      changes = Number(db.prepare(
        'DELETE FROM grants WHERE workspace_id = ? AND device_id = ? AND area = ?')
        .run(ws.id, target.deviceId, trimmed).changes);
      if (changes < 1) throw notFound();
      synced = [target.deviceId];
      grants = grantsFor(ws.id, target.deviceId);
    }
    auditOperator(identity ? `device:${identity.deviceId}` : `workspace:${ws.id}`,
      'grant.delete', target.deviceId || target.developerId, trimmed);
    recordActivity(ws.id, {
      developerId: target.developerId, deviceId: target.deviceId,
      kind: target.device ? (target.device.kind || null) : null,
      type: 'grant_changed', area: trimmed, state: 'deleted',
    });
    return {
      status: 200,
      body: {
        deleted: true, device_id: target.deviceId,
        developer_id: target.developerId, app_id: target.appId,
        area: trimmed, grants, synced_device_ids: synced,
      },
    };
  });

  // Revoke: workspace key (Desktop Authority) may revoke any device.
  // A device-signed request with no workspace key may revoke only
  // itself, unless it is an ip_admin device. An authenticator phone
  // can therefore never revoke another device, even if it somehow
  // also presents the workspace key while signing as itself.
  route('POST', '/api/devices/:id/revoke', (ctx) => {
    const { auth, params } = ctx;
    let ws;
    let identity = null;
    if (auth.workspace) {
      ws = requireWorkspace(auth, { safety: true });
      identity = optionalDeviceIdentity(ctx, ws);
    } else {
      identity = resolveDeviceAuth(ctx, { allowStates: ['paired', 'pending_approval'] });
      ws = identity.workspace;
    }
    const device = getDevice(ws.id, params.id);
    if (!device) {
      if (auth.workspace) {
        const elsewhere = db.prepare('SELECT workspace_id FROM devices WHERE device_id = ? LIMIT 1').get(params.id);
        if (elsewhere) guard.assertWorkspaceScope(auth, elsewhere.workspace_id, 'device');
      }
      throw notFound();
    }
    if (identity && params.id !== identity.deviceId
      && (identity.device.role !== 'ip_admin'
        || identity.device.kind === 'authenticator')) {
      throw err(403, 'ROLE_DENIED',
        'a device may revoke only itself; revoking another device needs the workspace key (IP-admin Desktop) or a signed ip_admin device; senior/developer cannot revoke others');
    }
    const wasRevoked = device.state === 'revoked';
    db.prepare("UPDATE devices SET state = 'revoked', revoked_at = ? WHERE workspace_id = ? AND device_id = ?")
      .run(nowIso(), ws.id, params.id);
    db.prepare('DELETE FROM grants WHERE workspace_id = ? AND device_id = ?').run(ws.id, params.id);
    if (!wasRevoked) {
      recordActivity(ws.id, {
        developerId: device.developer_id, deviceId: params.id,
        kind: device.kind || null, type: 'device_revoked', state: 'revoked',
      });
    }
    return { status: 200, body: { device: deviceView(getDevice(ws.id, params.id)) } };
  });

  // Developer exit is an IP-admin action (revoke + grant removal).
  route('POST', '/api/developers/:id/exit', (ctx) => {
    const { params } = ctx;
    const { ws } = requireWorkspaceOrIpAdmin(ctx, { safety: true });
    const exiting = developerDevices(ws.id, params.id,
      ['paired', 'pending_approval', 'rejected']);
    const result = db.prepare(
      "UPDATE devices SET state = 'revoked', revoked_at = ? WHERE workspace_id = ? AND developer_id = ? AND state != 'revoked'")
      .run(nowIso(), ws.id, params.id);
    db.prepare(`DELETE FROM grants WHERE workspace_id = ? AND device_id IN
      (SELECT device_id FROM devices WHERE workspace_id = ? AND developer_id = ?)`)
      .run(ws.id, ws.id, params.id);
    db.prepare('DELETE FROM developer_grants WHERE workspace_id = ? AND developer_id = ?')
      .run(ws.id, params.id);
    for (const d of exiting) {
      recordActivity(ws.id, {
        developerId: params.id, deviceId: d.device_id,
        kind: d.kind || null, type: 'device_revoked', state: 'revoked',
      });
    }
    return {
      status: 200,
      body: {
        developerId: params.id, revokedDevices: Number(result.changes),
        note: 'Grants and pending submissions are reassigned customer-side; already fetched local copies cannot be recalled.',
      },
    };
  });

  route('GET', '/api/signer/public-key', () => ({
    status: 200,
    body: { alg: 'Ed25519', publicKey: signer.publicKeyBase64url() },
  }));

  // Token issue: workspace key + device signature (Desktop/CLI), or
  // device-signed alone with no workspace key (authenticator phone).
  // Grant check at issue for authenticator / grant-managed devices.

  // Desktop-generated 30-second code relay. Admin Desktop Authority
  // generates the code, encrypts it to the paired phone, and sends
  // only ciphertext + hashes here. Backend never sees the code.
  // Scope is the IP/app, never a folder: one code per app per
  // developer. Legacy clients may still send area/action; both are
  // accepted and normalised away (stored area is the APP_CODE_AREA
  // sentinel, stored action is 'unlock'), so the folder the
  // developer happens to have open in Desktop cannot narrow the
  // code or force a new one when they change folder. The only
  // grant requirement at issue is that the developer holds at
  // least one folder grant for the app; the folder actually opened
  // is grant-checked at verify time.
  route('POST', '/api/codes/desktop', (ctx) => {
    const { ws, identity } = requireWorkspaceOrIpAdmin(ctx);
    const body = ctx.body || {};
    const developerId = reqPickId(body, 'developer_id', 'developerId');
    const deviceId = reqPickId(body, 'device_id', 'deviceId');
    const appId = reqPickId(body, 'app_id', 'appId');
    if (body.action !== undefined && body.action !== null && body.action !== ''
        && !FOLDER_CODE_ACTIONS.has(body.action)) {
      throw err(400, 'VALIDATION', 'action must be unlock, read or edit');
    }
    const area = APP_CODE_AREA;
    const action = APP_CODE_ACTION;
    requireApp(ws.id, appId, { workspace: ws });
    const device = getDevice(ws.id, deviceId);
    if (!device || device.kind !== 'authenticator'
        || device.developer_id !== developerId) throw notFound();
    if (device.state !== 'paired') throw deviceStateError(device);
    requireAppGrant(ws.id, device, appId);
    const activeLock = codeLockActive(ws.id, developerId, null, appId);
    if (activeLock) {
      return { status: 403, body: { ok: false,
        error: { code: 'CODE_LOCKED',
          message: 'locked after 2 wrong attempts; try again in '
            + activeLock.retry_after_seconds + 's' },
        ...codeLockedBody(activeLock) } };
    }
    const tokenHash = reqStr(body, 'token_hash', 128);
    const codeHash = reqStr(body, 'code_hash', 128);
    const nonceHash = reqStr(body, 'nonce_hash', 128);
    if (!/^[0-9a-f]{64}$/.test(tokenHash)
        || !/^[0-9a-f]{64}$/.test(codeHash)
        || !/^[0-9a-f]{64}$/.test(nonceHash)) {
      throw err(400, 'VALIDATION', 'token_hash, code_hash and nonce_hash must be sha256 hex');
    }
    const expSec = Number(body.exp);
    const nowSec = Math.floor(config.now() / 1000);
    if (!Number.isInteger(expSec) || expSec <= nowSec
        || expSec > nowSec + FOLDER_CODE_TTL_SEC + 2) {
      throw err(400, 'VALIDATION', 'exp must be within the next 30 seconds');
    }
    const packet = body.packet;
    if (!packet || typeof packet !== 'object'
        || typeof packet.ciphertext !== 'string'
        || packet.ciphertext.length > 8192
        || typeof packet.ephemeralPublicKey !== 'string'
        || typeof packet.iv !== 'string'
        || typeof packet.authTag !== 'string') {
      throw err(400, 'VALIDATION', 'packet must be the encrypted code packet for the phone');
    }
    const expiresAt = new Date(expSec * 1000).toISOString();
    db.prepare(`INSERT INTO tokens (token_hash, workspace_id, app_id, action, area, area_hash,
      subject_id, device_id, diff_hash, nonce_hash, code_hash, code_attempts,
      expires_at, state, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, 0, ?, 'issued', ?)`)
      .run(tokenHash, ws.id, appId, action,
        config.storePlainArea ? area : null, sha256hex(area),
        developerId, deviceId, nonceHash, codeHash, expiresAt, nowIso());
    db.prepare(`INSERT INTO code_relays (token_hash, workspace_id, device_id,
      app_id, area, action, packet_json, expires_at, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(tokenHash, ws.id, deviceId, appId, area, action,
        JSON.stringify(packet),
        expiresAt, nowIso());
    recordActivity(ws.id, {
      developerId, deviceId, kind: 'authenticator',
      type: 'code_requested', area, state: 'issued',
    });
    return { status: 201, body: {
      ok: true, state: 'transferring', token_hash: tokenHash,
      device_id: deviceId, developer_id: developerId, app_id: appId,
      scope: 'app', area, action,
      expires_at: expiresAt, ttl_sec: expSec - nowSec,
    } };
  });

  // Phone fetches its latest Desktop-generated code packet. The
  // packet is app-scoped, so the only filter is the app: legacy
  // area/action query parameters are ignored, never matched, and
  // changing folder on the phone or in VS Code cannot hide or
  // reset the packet. Only app-scope relay rows are served;
  // per-folder rows from before this change are not.
  const desktopRelayLatest = (ctx) => {
    const identity = resolveDeviceAuth(ctx);
    const device = identity.device;
    if (device.kind !== 'authenticator') {
      throw err(403, 'ROLE_DENIED', 'codes are fetched by the paired phone only');
    }
    const wantApp = ctx.query.get('appId') || ctx.query.get('app_id');
    const row = db.prepare(`SELECT r.*
      FROM code_relays r JOIN tokens t ON t.token_hash = r.token_hash
      WHERE r.workspace_id = ? AND r.device_id = ?
        AND r.expires_at > ? AND t.state = 'issued'
        AND r.area = ? AND r.action = ?
        AND (? IS NULL OR r.app_id = ?)
      ORDER BY r.created_at DESC, r.rowid DESC LIMIT 1`)
      .get(identity.workspace.id, device.device_id, nowIso(),
        APP_CODE_AREA, APP_CODE_ACTION, wantApp, wantApp);
    const phoneLock = codeLockActive(identity.workspace.id,
      device.developer_id, null, wantApp);
    if (phoneLock) {
      return { status: 200, body: { code: null,
        ...codeLockedBody(phoneLock) } };
    }
    if (!row) return { status: 200, body: { code: null } };
    const receipt = {
      token_hash: row.token_hash, device_id: row.device_id,
      developer_id: device.developer_id, app_id: row.app_id,
      scope: 'app', area: row.area, action: row.action,
      exp: Math.floor(Date.parse(row.expires_at) / 1000),
      source: 'desktop',
    };
    return { status: 200, body: { code: {
      tokenPacket: JSON.parse(row.packet_json),
      receipt, receipt_signature: signer.sign(receipt),
      signer_public_key: signer.publicKeyBase64url(),
      scope: 'app', app_id: row.app_id,
      area: row.area, action: row.action,
      expires_at: row.expires_at,
    }, tokenPacket: JSON.parse(row.packet_json),
      receipt, receipt_signature: signer.sign(receipt),
      signer_public_key: signer.publicKeyBase64url() } };
  };
  route('GET', '/api/codes/me', desktopRelayLatest);
  route('GET', '/api/tokens/desktop-relay/latest', desktopRelayLatest);

  route('POST', '/api/tokens/request', (ctx) => {
    const { auth, body } = ctx;
    let ws;
    let identity;
    if (auth.workspace) {
      ws = requireWorkspace(auth);
      identity = verifyDeviceIdentity(ctx, ws);
    } else {
      identity = resolveDeviceAuth(ctx);
      ws = identity.workspace;
      if (ws.revoked_at) throw err(403, 'WORKSPACE_REVOKED', 'workspace is revoked');
    }
    const appId = reqPickId(body, 'app_id', 'appId');
    const requestedAction = reqStr(body, 'action', 128);
    const deviceId = reqPickId(body, 'device_id', 'deviceId');
    const diffHash = optStr(body, 'diffHash', 256) || optStr(body, 'diff_hash', 256);
    // Unlock/read/edit codes live 30 seconds: default and max. A
    // larger request is capped to 30, never honoured. Publish/submit
    // token packets from Desktop keep their requested ttl (guard cap).
    // An unlock/read/edit code is app-scoped, exactly like the
    // Desktop relay: area is optional and ignored, the stored scope
    // is the APP_CODE_AREA sentinel with action 'unlock', and the
    // folder is grant-checked only when the IDE verifies the code.
    // Publish/submit keep their exact area + action, unchanged.
    const folderCode = FOLDER_CODE_ACTIONS.has(requestedAction);
    const action = folderCode ? APP_CODE_ACTION : requestedAction;
    const rawArea = folderCode ? APP_CODE_AREA : reqStr(body, 'area', 256);
    let ttlSec = pick(body, 'ttl_sec', 'ttlSec') === undefined
      ? (folderCode ? FOLDER_CODE_TTL_SEC : 300)
      : pick(body, 'ttl_sec', 'ttlSec');
    if (folderCode && Number.isInteger(ttlSec) && ttlSec > FOLDER_CODE_TTL_SEC) {
      ttlSec = FOLDER_CODE_TTL_SEC;
    }
    guard.checkTokenRequest({
      ttlSec, area: rawArea, action,
      licenceState: licenceStateOf(ws.licence_expires_at, config.now()),
      safetyAction: SAFETY_TOKEN_ACTIONS.has(requestedAction),
      testingFree: config.testingFree, workspaceId: ws.id,
    });
    guard.noteTokenRequest(ws.id);
    const area = folderCode ? APP_CODE_AREA : checkAreaPath(rawArea);
    requireApp(ws.id, appId, auth.workspace ? auth : { workspace: ws });
    // The requesting device signs; the token is issued to that same
    // device, and the subject is derived from its registration.
    if (deviceId !== identity.deviceId) {
      if (getDevice(ws.id, deviceId)) {
        throw err(403, 'DEVICE_MISMATCH', 'token deviceId must be the signing device');
      }
      guard.alert('scope.idor', 'token request for unknown device refused (answered 404)',
        { workspaceId: ws.id, severity: 'high', dedupeKey: `idor:${ws.id}:device:${deviceId}` });
      throw notFound();
    }
    assertCallerIdentity(body, identity, ['subjectId', 'subject_id']);
    const device = identity.device;
    // App codes are issued to the phone authenticator (or an
    // ip_admin desktop device) only. An IDE device never gets codes
    // by itself, even with grants; a developer/senior desktop device
    // may still request publish/submit packets, not app codes.
    if (device.kind === 'ide'
      || (folderCode && device.kind !== 'authenticator' && device.role !== 'ip_admin')) {
      recordActivity(ws.id, {
        developerId: device.developer_id, deviceId: device.device_id,
        kind: device.kind || null, type: 'code_refused', area, state: 'refused',
      });
      throw err(403, 'ROLE_DENIED',
        'app codes are issued to the authenticator phone or an ip_admin device only; IDE/desktop developer devices cannot request them');
    }
    // App code: any one grant for the app is enough at issue; the
    // folder opened is checked at verify. Other actions keep the
    // exact area + action grant check.
    if (folderCode) requireAppGrant(ws.id, device, appId);
    else checkGrant(ws.id, device, area, action, appId);

    const exp = Math.floor(config.now() / 1000) + ttlSec;
    const nonce = crypto.randomBytes(16).toString('base64url');
    // 6-digit display code: shown on the authenticator, typed into the
    // IDE/CLI, verified server-side by POST /api/tokens/verify-code.
    // It travels only inside the encrypted packet; the database holds
    // a hash bound to this token, never the digits.
    const displayCode = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
    const claims = {
      workspace: ws.id, app: appId, action, area, subject: identity.actorId,
      device: deviceId, exp, nonce, diffHash: diffHash || null, displayCode,
      ...(folderCode ? { scope: 'app' } : {}),
    };
    const signature = signer.sign(claims);
    const tokenHash = sha256hex(canonical(claims) + '.' + signature);
    const packet = encryptPacketToDevice(device.public_key, { claims, signature });
    const expiresAt = new Date(exp * 1000).toISOString();
    // Only the hash, scope summary (area hashed unless plain-area storage
    // was explicitly opted into), nonce hash, display-code hash, expiry
    // and state are stored.
    db.prepare(`INSERT INTO tokens (token_hash, workspace_id, app_id, action, area, area_hash,
      subject_id, device_id, diff_hash, nonce_hash, code_hash, code_attempts,
      expires_at, state, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 'issued', ?)`)
      .run(tokenHash, ws.id, appId, action,
        config.storePlainArea ? area : null, sha256hex(area),
        identity.actorId, deviceId, diffHash,
        sha256hex(nonce), sha256hex(`${tokenHash}:${displayCode}`), expiresAt, nowIso());
    recordActivity(ws.id, {
      developerId: device.developer_id, deviceId, kind: device.kind || null,
      type: 'code_requested', area, state: 'issued',
    });
    // Only the encrypted packet leaves; no plain signature/claims copy
    // (and no plain display code) is returned alongside it.
    return {
      status: 201,
      body: {
        tokenPacket: packet, tokenHash, expiresAt,
        ttl_sec: ttlSec, action, area, app_id: appId,
        scope: folderCode ? 'app' : 'area', device_id: deviceId,
        developer_id: device.developer_id, kind: device.kind || null,
      },
    };
  });

  // 6-digit code entry (IDE/CLI): verifies the app-scoped code the
  // phone displayed and burns it once. The request names the folder
  // to open (area) and the action wanted there; the code itself is
  // scoped to the IP/app, not to that folder, so the same code
  // opens any folder the developer is granted in that app and
  // changing folder never resets it. On success the response lists
  // every granted folder for the app, so the IDE can open the rest
  // of them on this one verification. Caller: workspace key, or an
  // active device-signed device in the same workspace and developer
  // as the token (the IDE device). Wrong codes count against the
  // token; 2 wrong attempts lock the code AND the developer's code
  // verification for 5 minutes (persisted lock_until), during which
  // even the right code is refused with retry_after_seconds. After
  // the lock expires a new code can verify. An ungranted-folder
  // (or wrong-app) attempt is
  // refused WITHOUT burning the code -- the same code can still
  // open a granted folder -- but it does count toward that lock, so
  // probing folders with a stolen code still locks it.
  route('POST', '/api/tokens/verify-code', (ctx) => {
    const { auth, body } = ctx;
    // Signing device is the IDE device (device-signed, no workspace
    // key needed). Exceptions: an ip_admin desktop device may verify
    // for a named registered IDE device (Desktop preview), and the
    // legacy workspace-key-only Desktop call (no signature) is kept
    // for existing Desktop clients. An authenticator signing is
    // always refused: the phone shows the code, the IDE spends it.
    let ws;
    let identity = null;
    if (deviceSigHeaders(ctx)) {
      identity = resolveDeviceAuth(ctx);
      ws = identity.workspace;
      if (auth.workspace && auth.workspace.id !== ws.id) throw notFound();
    } else if (auth.workspace) {
      ws = requireWorkspace(auth, { safety: true });
    } else {
      throw err(401, 'DEVICE_SIGNATURE_REQUIRED',
        'this action requires a device-signed request (X-Device-Id, X-Pangoline-Timestamp, -Nonce, -Signature)');
    }
    const deviceId = reqPickId(body, 'device_id', 'deviceId');
    // area is the folder to open, chosen here -- never the code's
    // scope. The app-scope sentinel is not a folder.
    const area = checkAreaPath(body.area);
    if (area === APP_CODE_AREA) {
      throw err(400, 'VALIDATION',
        'area must be the folder to open; the code itself is scoped to the app');
    }
    const action = body.action === undefined || body.action === null || body.action === ''
      ? APP_CODE_ACTION : reqStr(body, 'action', 128);
    if (!FOLDER_CODE_ACTIONS.has(action)) {
      throw err(400, 'VALIDATION', 'action must be unlock, read or edit');
    }
    // app_id is optional; when the IDE sends it, it must be the app
    // the code was issued for.
    const wantAppId = pick(body, 'app_id', 'appId') === undefined
      || pick(body, 'app_id', 'appId') === null || pick(body, 'app_id', 'appId') === ''
      ? null : reqPickId(body, 'app_id', 'appId');
    const code = body.code;
    if (typeof code !== 'string' || !/^\d{6}$/.test(code)) {
      throw err(400, 'VALIDATION', 'code must be the 6-digit display code');
    }
    const fail = (status, codeName, message, extra = {}) => ({
      status, body: { ok: false, error: { code: codeName, message }, ...extra },
    });
    const requesting = getDevice(ws.id, deviceId);
    if (!requesting) throw notFound();
    const refused = (developerId, devId, kind) => recordActivity(ws.id, {
      developerId, deviceId: devId, kind: kind || null,
      type: 'code_refused', area, state: 'refused',
    });
    if (requesting.state !== 'paired') throw deviceStateError(requesting);
    if (identity) {
      const signer = identity.device;
      if (signer.kind === 'authenticator') {
        refused(signer.developer_id, signer.device_id, signer.kind);
        throw err(403, 'ROLE_DENIED',
          'authenticator devices cannot verify app codes; type the phone code into the paired IDE device');
      }
      if (signer.role === 'ip_admin') {
        // Desktop preview: named device must be a registered IDE
        // (legacy desktop-kind developer device counts as IDE here).
        if (!['ide', 'desktop'].includes(requesting.kind || 'desktop')) {
          refused(requesting.developer_id, deviceId, requesting.kind);
          throw err(403, 'ROLE_DENIED',
            'ip_admin verify-code must name a registered IDE device');
        }
      } else {
        if (!['ide', 'desktop'].includes(signer.kind || 'desktop')) {
          refused(signer.developer_id, signer.device_id, signer.kind);
          throw err(403, 'ROLE_DENIED',
            'app codes are verified by the paired IDE device only');
        }
        if (deviceId !== identity.deviceId) {
          refused(signer.developer_id, signer.device_id, signer.kind);
          throw err(403, 'IDENTITY_MISMATCH',
            'device_id must be the signing IDE device');
        }
      }
    }
    const activeLock = codeLockActive(ws.id,
      requesting.developer_id, deviceId, wantAppId);
    if (activeLock) {
      refused(requesting.developer_id, deviceId, requesting.kind);
      return fail(403, 'CODE_LOCKED',
        'locked after 2 wrong attempts; try again in '
          + activeLock.retry_after_seconds + 's',
        codeLockedBody(activeLock));
    }
    // Find the app-scoped token this code belongs to (any developer,
    // any folder -- the folder plays no part in the lookup), so a
    // code from another developer's phone is refused as such instead
    // of being spendable here. Per-folder tokens from before the
    // app-scope change do not match and cannot be spent.
    const appTokens = db.prepare(`SELECT * FROM tokens
      WHERE workspace_id = ? AND area_hash = ? AND action = ? AND code_hash IS NOT NULL
      ORDER BY created_at DESC, rowid DESC`)
      .all(ws.id, sha256hex(APP_CODE_AREA), APP_CODE_ACTION);
    const codeMatches = (t) => {
      const expected = Buffer.from(t.code_hash, 'hex');
      const actual = Buffer.from(sha256hex(`${t.token_hash}:${code}`), 'hex');
      return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
    };
    const issuerOf = (t) => (t.device_id ? getDevice(ws.id, t.device_id) : null);
    // The code must belong to this developer, issued to their paired
    // phone (Desktop relay and phone request both record the phone
    // as the token device), and be spent from their IDE device.
    const belongsToRequester = (t) => {
      const issuer = issuerOf(t);
      const developerMatches = requesting.developer_id
        ? (t.subject_id === requesting.developer_id
          || (issuer && issuer.developer_id === requesting.developer_id))
        : t.subject_id === requesting.device_id;
      const issuerOk = issuer && ((issuer.kind === 'authenticator'
        && issuer.developer_id === requesting.developer_id)
        || issuer.role === 'ip_admin'
        || (!identity && issuer.device_id === requesting.device_id));
      return Boolean(developerMatches && issuerOk);
    };
    const matches = appTokens.filter(codeMatches);
    // Same 6 digits can exist on two developers'/apps' live codes;
    // prefer this developer's (and the named app's) token.
    const matched = matches.find((t) => belongsToRequester(t)
      && (!wantAppId || t.app_id === wantAppId))
      || matches.find((t) => belongsToRequester(t))
      || matches[0];
    const countAttempt = (t) => {
      const attempts = Number(t.code_attempts) + 1;
      db.prepare('UPDATE tokens SET code_attempts = ? WHERE token_hash = ?')
        .run(attempts, t.token_hash);
      return attempts;
    };
    // Refuse without burning, but count the attempt toward the
    // 2-attempt lock: attempt 1 leaves 1 remaining, attempt 2
    // locks this code and the developer's verification for
    // 5 minutes.
    const countedRefusal = (t, codeName, message) => {
      countAttempt(t);
      const lock = recordCodeFailure(ws.id, requesting.developer_id,
        deviceId, (t && t.app_id) || wantAppId || '');
      refused(requesting.developer_id, deviceId, requesting.kind);
      if (lock.locked_until) {
        return fail(403, 'CODE_LOCKED',
          'locked after 2 wrong attempts; try again in '
            + lock.retry_after_seconds + 's', codeLockedBody(lock));
      }
      return fail(403, codeName, message,
        { attempts_remaining: lock.attempts_remaining });
    };
    if (matched) {
      if (!belongsToRequester(matched)) {
        return countedRefusal(matched, 'CODE_INVALID',
          'code does not belong to this developer\'s paired phone and IDE device');
      }
      if (wantAppId && matched.app_id !== wantAppId) {
        return countedRefusal(matched, 'APP_MISMATCH',
          'code was issued for a different app');
      }
      if (matched.state === 'used') {
        refused(requesting.developer_id, deviceId, requesting.kind);
        return fail(409, 'CODE_REPLAY', 'this code has already been used');
      }
      if (matched.state === 'revoked') {
        refused(requesting.developer_id, deviceId, requesting.kind);
        return fail(403, 'TOKEN_REVOKED', 'token has been revoked');
      }
      if (Date.parse(matched.expires_at) <= config.now()) {
        db.prepare("UPDATE tokens SET state = 'expired' WHERE token_hash = ? AND state = 'issued'")
          .run(matched.token_hash);
        refused(requesting.developer_id, deviceId, requesting.kind);
        return fail(410, 'CODE_EXPIRED', 'this code has expired; request a new one');
      }
      if (Number(matched.code_attempts) >= CODE_MAX_WRONG_ATTEMPTS) {
        refused(requesting.developer_id, deviceId, requesting.kind);
        return fail(403, 'CODE_LOCKED',
          'this code is locked after 2 wrong attempts; request a new one',
          { attempts_remaining: 0, locked: true, locked_until: null,
            retry_after_seconds: 0 });
      }
      // The folder to open must be in the developer's grants for
      // the code's app (synced phone + IDE), for the action wanted.
      if (requesting.role !== 'ip_admin'
        && !grantCovers(effectiveGrants(ws.id, requesting, matched.app_id || undefined), area, action)) {
        return countedRefusal(matched, 'GRANT_DENIED',
          'no folder grant covers this area for this developer in this app');
      }
      const burned = db.prepare(
        "UPDATE tokens SET state = 'used', used_at = ? WHERE token_hash = ? AND state = 'issued'")
        .run(nowIso(), matched.token_hash);
      if (Number(burned.changes) !== 1) {
        refused(requesting.developer_id, deviceId, requesting.kind);
        return fail(409, 'CODE_REPLAY', 'this code has already been used');
      }
      clearCodeFailures(ws.id, requesting.developer_id, deviceId,
        matched.app_id || wantAppId || '');
      recordActivity(ws.id, {
        developerId: requesting.developer_id, deviceId,
        kind: requesting.kind || null, type: 'code_verified', area,
        state: 'verified',
      });
      return { status: 200, body: {
        ok: true, scope: 'app', app_id: matched.app_id,
        developer_id: requesting.developer_id, device_id: deviceId,
        area, action,
        granted_folders: grantedFolders(ws.id, requesting, matched.app_id),
      } };
    }
    // Wrong code: count it against the newest live app code for
    // this developer (in the named app, if one was named).
    const candidates = appTokens.filter((t) => (t.device_id === deviceId
      || (requesting.developer_id && t.subject_id === requesting.developer_id)
      || (issuerOf(t) && issuerOf(t).developer_id === requesting.developer_id))
      && (!wantAppId || t.app_id === wantAppId));
    const live = candidates.find((t) => t.state === 'issued'
      && Date.parse(t.expires_at) > config.now());
    refused(requesting.developer_id, deviceId, requesting.kind);
    if (live) countAttempt(live);
    const lock = recordCodeFailure(ws.id, requesting.developer_id,
      deviceId, (live && live.app_id) || wantAppId || '');
    if (lock.locked_until) {
      return fail(403, 'CODE_LOCKED',
        'locked after 2 wrong attempts; try again in '
          + lock.retry_after_seconds + 's', codeLockedBody(lock));
    }
    if (!live) {
      return fail(403, 'CODE_INVALID', 'code is not recognised for this app',
        { attempts_remaining: lock.attempts_remaining });
    }
    return fail(403, 'CODE_INVALID', 'code does not match',
      { attempts_remaining: lock.attempts_remaining });
  });

  route('POST', '/api/tokens/verify', (ctx) => {
    const { auth, body } = ctx;
    const ws = requireWorkspace(auth, { safety: true });
    assertWorkspaceKeyCallerIsIpAdmin(ctx, ws);
    const presented = body.token && typeof body.token === 'object' ? body.token : body;
    const claims = presented.claims;
    const signature = presented.signature;
    const deviceId = reqId(body, 'deviceId');
    if (!claims || typeof claims !== 'object' || typeof signature !== 'string') {
      throw err(400, 'VALIDATION', 'token with claims and signature is required');
    }
    if (claims.workspace !== ws.id) {
      guard.alert('scope.idor', 'token verify for another workspace refused',
        { workspaceId: ws.id, severity: 'high', dedupeKey: `idor:${ws.id}:token-verify` });
      throw err(403, 'TOKEN_INVALID', 'token is not recognised');
    }
    if (!signer.verify(claims, signature)) throw err(403, 'TOKEN_INVALID', 'token signature is invalid');
    const tokenHash = sha256hex(canonical(claims) + '.' + signature);
    const rec = db.prepare('SELECT * FROM tokens WHERE token_hash = ?').get(tokenHash);
    if (!rec || rec.workspace_id !== ws.id) throw err(403, 'TOKEN_INVALID', 'token is not recognised');
    if (rec.state === 'revoked') throw err(403, 'TOKEN_REVOKED', 'token has been revoked');
    if (rec.state === 'used') throw err(403, 'TOKEN_REPLAY', 'token has already been used');
    if (claims.device !== deviceId || rec.device_id !== deviceId) {
      throw err(403, 'TOKEN_WRONG_DEVICE', 'token is bound to a different device');
    }
    const device = getDevice(ws.id, deviceId);
    if (!device || device.state !== 'paired') throw err(403, 'DEVICE_REVOKED', 'device is revoked or not registered');
    if (sha256hex(String(claims.nonce || '')) !== rec.nonce_hash) {
      throw err(403, 'TOKEN_INVALID', 'token nonce does not match');
    }
    if (Number(claims.exp) * 1000 <= config.now() || Date.parse(rec.expires_at) <= config.now()) {
      db.prepare("UPDATE tokens SET state = 'expired' WHERE token_hash = ? AND state = 'issued'").run(tokenHash);
      throw err(403, 'TOKEN_EXPIRED', 'token has expired');
    }
    db.prepare("UPDATE tokens SET state = 'used', used_at = ? WHERE token_hash = ?").run(nowIso(), tokenHash);
    return {
      status: 200,
      body: {
        valid: true, tokenHash, state: 'used',
        claims: {
          workspace: claims.workspace, app: claims.app, action: claims.action,
          area: claims.area, subject: claims.subject, device: claims.device,
          exp: claims.exp, diffHash: claims.diffHash || null,
        },
      },
    };
  });

  route('POST', '/api/tokens/:hash/revoke', (ctx) => {
    const { auth, params } = ctx;
    const rec = db.prepare('SELECT * FROM tokens WHERE token_hash = ?').get(params.hash);
    if (auth.workspace) {
      const ws = requireWorkspace(auth, { safety: true });
      assertWorkspaceKeyCallerIsIpAdmin(ctx, ws);
      if (!rec) throw notFound();
      guard.assertWorkspaceScope(auth, rec.workspace_id, 'token'); // 404, no oracle
    } else {
      requireOperator(auth);
      if (!rec) throw notFound();
    }
    if (rec.state === 'issued') {
      db.prepare("UPDATE tokens SET state = 'revoked', revoked_at = ? WHERE token_hash = ?").run(nowIso(), params.hash);
    }
    return { status: 200, body: { token: tokenView(db.prepare('SELECT * FROM tokens WHERE token_hash = ?').get(params.hash)) } };
  });

  route('GET', '/api/tokens', (ctx) => {
    const { auth, query } = ctx;
    let rows;
    if (auth.operator && !query.get('workspaceId') && !deviceSigHeaders(ctx)) {
      rows = db.prepare('SELECT * FROM tokens ORDER BY created_at DESC LIMIT 500').all();
    } else {
      const ws = targetWorkspace(auth, query, { safety: true });
      if (auth.workspace) assertWorkspaceKeyCallerIsIpAdmin(ctx, ws);
      rows = db.prepare('SELECT * FROM tokens WHERE workspace_id = ? ORDER BY created_at DESC LIMIT 500').all(ws.id);
    }
    return { status: 200, body: { tokens: rows.map(tokenView) } };
  });

  route('POST', '/api/signals', (ctx) => {
    const { auth, body } = ctx;
    // Device-signed; workspace key no longer required (Desktop may
    // still send it, in which case the signer must be in that
    // workspace).
    let ws;
    let identity;
    if (auth.workspace) {
      ws = requireWorkspace(auth);
      identity = verifyDeviceIdentity(ctx, ws);
    } else {
      identity = resolveDeviceAuth(ctx);
      ws = identity.workspace;
      if (ws.revoked_at) throw err(403, 'WORKSPACE_REVOKED', 'workspace is revoked');
    }
    const type = reqStr(body, 'type', 64);
    if (!SIGNAL_TYPES.has(type)) throw err(400, 'VALIDATION', `type must be one of ${[...SIGNAL_TYPES].join(', ')}`);
    const appId = body.appId === undefined ? null : reqId(body, 'appId');
    const submissionId = body.submissionId === undefined ? null : reqId(body, 'submissionId');
    const diffHash = optStr(body, 'diffHash', 256);
    const baseHash = optStr(body, 'baseHash', 256);
    const idempotencyKey = optStr(body, 'idempotencyKey', 256);
    const reason = optReason(body);
    const severity = optStr(body, 'severity', 32);
    // Publish signals may carry the resulting commit; it lands on
    // the submission relay row so the developer's status query can
    // show it. Routing metadata only (a commit id, never code).
    const publishCommit = optStr(body, 'publishCommit', 128);
    if (publishCommit && !/^[A-Za-z0-9._-]+$/.test(publishCommit)) {
      throw err(400, 'VALIDATION', 'publishCommit has invalid characters');
    }
    if (severity && !['info', 'warning', 'high', 'critical'].includes(severity)) {
      throw err(400, 'VALIDATION', 'severity must be info, warning, high, or critical');
    }
    // Identity comes from the signing device, never from body strings.
    assertNotAuthenticator(identity, 'route signals or approve submissions');
    // RBAC by signal type, judged by the signing device's own
    // role even when the workspace key is also presented:
    // developer (and legacy no-role) IDE/Desktop: fetch, submit
    // own, alert. Senior: those plus queue approve/reject.
    // Publish: ip_admin only; senior/developer publish is denied
    // with or without the workspace key.
    const signerRole = identity.device.role;
    const seniorLike = ['senior', 'ip_admin'].includes(signerRole);
    if (type === 'publish' && signerRole !== 'ip_admin') {
      throw err(403, 'ROLE_DENIED',
        'publish needs a signed ip_admin device; senior and developer cannot publish');
    }
    if (type === 'senior_pass' || type === 'senior_reject') {
      // Self-approval is named as such even when the submitter's
      // role also cannot approve: the guard invariant, not just
      // the role, is what refused it.
      const priorSubmit = submissionId
        ? db.prepare("SELECT * FROM signals WHERE workspace_id = ? AND submission_id = ? AND type = 'submit' ORDER BY created_at DESC, rowid DESC").get(ws.id, submissionId)
        : null;
      if (priorSubmit && (priorSubmit.actor_id === identity.actorId
        || (priorSubmit.actor_device_id
          && priorSubmit.actor_device_id === identity.deviceId))) {
        guard.violate('code_lock.no_self_approval', 403, 'SELF_APPROVAL_FORBIDDEN',
          'the submitting device cannot approve or reject its own submission',
          { workspaceId: ws.id });
      }
    }
    if ((type === 'senior_pass' || type === 'senior_reject') && !seniorLike) {
      throw err(403, 'ROLE_DENIED',
        'senior pass/reject needs a senior or ip_admin device; developer devices cannot approve');
    }
    if (type === 'deploy_health' && !seniorLike) {
      throw err(403, 'ROLE_DENIED',
        'deploy_health needs a senior or ip_admin device');
    }
    if (!seniorLike
      && !['fetch_authorisation', 'submit', 'alert'].includes(type)) {
      throw err(403, 'ROLE_DENIED',
        'a developer device may send fetch_authorisation, submit, or alert signals only');
    }
    assertCallerIdentity(body, identity, ['actorId', 'approverId']);
    const actorId = identity.actorId;
    const approverId = (type === 'senior_pass' || type === 'senior_reject') ? identity.actorId : null;
    if (type === 'publish' && !idempotencyKey) {
      throw err(400, 'VALIDATION', 'idempotencyKey is required for publish, so a retry can never double-publish');
    }

    if (idempotencyKey) {
      const existing = db.prepare('SELECT * FROM signals WHERE workspace_id = ? AND idempotency_key = ?')
        .get(ws.id, idempotencyKey);
      if (existing) {
        const same = existing.type === type
          && (existing.submission_id || null) === submissionId
          && (existing.app_id || null) === appId
          && (existing.diff_hash || null) === diffHash
          && (existing.base_hash || null) === baseHash
          && (existing.actor_device_id || null) === identity.deviceId;
        if (same) return { status: 200, body: { signal: signalView(existing), idempotent: true } };
        throw err(409, 'IDEMPOTENCY_CONFLICT',
          'idempotencyKey already used for a different signal (type/submission/app/diff/base/device differ)');
      }
    }
    if (appId) requireApp(ws.id, appId, auth.workspace ? auth : { workspace: ws });
    if (type === 'fetch_authorisation' || type === 'publish') checkLicence(ws);

    const latestSubmit = submissionId
      ? db.prepare("SELECT * FROM signals WHERE workspace_id = ? AND submission_id = ? AND type = 'submit' ORDER BY created_at DESC, rowid DESC").get(ws.id, submissionId)
      : null;
    const staleBase = Boolean(latestSubmit && baseHash && latestSubmit.base_hash && baseHash !== latestSubmit.base_hash);
    const diffMoved = Boolean(latestSubmit && diffHash && latestSubmit.diff_hash && diffHash !== latestSubmit.diff_hash);

    let state;
    if (type === 'fetch_authorisation') {
      if (!appId) throw err(400, 'VALIDATION', 'appId is required for fetch_authorisation');
      state = 'authorised';
    } else if (type === 'submit') {
      if (!submissionId) throw err(400, 'VALIDATION', 'submissionId is required for submit');
      state = 'in_review';
    } else if (type === 'senior_pass' || type === 'senior_reject') {
      if (!submissionId) throw err(400, 'VALIDATION', 'submissionId is required');
      if (!latestSubmit) throw err(409, 'NO_SUBMISSION', 'no submit signal exists for this submission');
      // No self-approval at device level AND developer level: the same
      // device, or another device of the same developer, cannot pass.
      if (latestSubmit.actor_device_id && latestSubmit.actor_device_id === identity.deviceId) {
        guard.violate('code_lock.no_self_approval', 403, 'SELF_APPROVAL_FORBIDDEN',
          'the submitting device cannot approve or reject its own submission',
          { workspaceId: ws.id });
      }
      guard.checkSignal({
        type, approverId, submitterId: latestSubmit.actor_id, workspaceId: ws.id,
      });
      // Senior pass is a role, not a device that merely exists: the
      // approver device must be senior or ip_admin. A developer-role
      // device (or one with no role assigned) cannot approve.
      if (!['senior', 'ip_admin'].includes(identity.device.role)) {
        throw err(403, 'ROLE_DENIED',
          'senior pass/reject needs a senior or ip_admin device; developer devices cannot approve');
      }
      if (type === 'senior_pass' && (staleBase || diffMoved)) state = 'returned_to_review';
      else state = type === 'senior_pass' ? 'approved' : 'rejected';
    } else if (type === 'publish') {
      if (!submissionId) throw err(400, 'VALIDATION', 'submissionId is required for publish');
      if (!latestSubmit) throw err(409, 'NO_SUBMISSION', 'no submit signal exists for this submission');
      const decision = db.prepare(`SELECT * FROM signals WHERE workspace_id = ? AND submission_id = ?
        AND type IN ('senior_pass', 'senior_reject') ORDER BY created_at DESC, rowid DESC`).get(ws.id, submissionId);
      guard.checkSignal({
        type, workspaceId: ws.id,
        hasApprovedSeniorPass: Boolean(decision && decision.type === 'senior_pass' && decision.state === 'approved'),
      });
      state = (staleBase || diffMoved) ? 'returned_to_review' : 'publish_authorised';
    } else if (type === 'deploy_health') {
      const allowed = ['healthy', 'unhealthy', 'unknown', 'recorded'];
      state = body.state === undefined ? 'recorded' : body.state;
      if (!allowed.includes(state)) throw err(400, 'VALIDATION', `state must be one of ${allowed.join(', ')}`);
    } else { // alert
      state = 'recorded';
    }

    const { signal: sig, existing: raced } = insertSignalIdempotent(ws.id, {
      type, appId, submissionId, diffHash, baseHash, actorId, approverId,
      actorDeviceId: identity.deviceId,
      approverDeviceId: approverId ? identity.deviceId : null,
      idempotencyKey, state, reason, severity,
    });
    if (raced) return { status: 200, body: { signal: signalView(sig), idempotent: true } };
    // Submission relay state follows the decision/publish signal.
    if (submissionId
      && (type === 'senior_pass' || type === 'senior_reject' || type === 'publish')) {
      updateSubmissionFromSignal(ws.id, submissionId, type, state,
        type === 'publish' ? publishCommit : null);
    }
    if (type === 'fetch_authorisation' && state === 'authorised') {
      recordActivity(ws.id, {
        developerId: identity.device.developer_id, deviceId: identity.deviceId,
        kind: identity.device.kind || null, type: 'fetch_authorised',
        submissionId, state,
      });
    } else if (type === 'submit') {
      recordSubmissionQueued(ws.id, {
        developerId: identity.device.developer_id, deviceId: identity.deviceId,
        kind: identity.device.kind || null, submissionId, state,
      });
    } else if (type === 'senior_pass' || type === 'senior_reject') {
      recordActivity(ws.id, {
        developerId: identity.device.developer_id, deviceId: identity.deviceId,
        kind: identity.device.kind || null, type, submissionId, state,
      });
    } else if (type === 'publish') {
      recordActivity(ws.id, {
        developerId: identity.device.developer_id, deviceId: identity.deviceId,
        kind: identity.device.kind || null, type: 'published',
        submissionId, state,
      });
    }
    let authorisation = null;
    if ((type === 'fetch_authorisation' && state === 'authorised')
      || (type === 'publish' && state === 'publish_authorised')) {
      authorisation = signedAuthorisation({
        workspace: ws.id, app: appId, type, signalId: sig.id,
        actor: actorId, device: identity.deviceId, submission: submissionId,
        diffHash: diffHash || null,
        exp: Math.floor(config.now() / 1000) + 300,
        nonce: crypto.randomBytes(16).toString('base64url'),
      });
    }
    const out = { signal: signalView(sig) };
    if (authorisation) out.authorisation = authorisation;
    return { status: 201, body: out };
  });

  route('GET', '/api/signals', (ctx) => {
    const { auth, query } = ctx;
    if (!auth.operator && !auth.workspace) {
      // Device-signed with no workspace key: senior/ip_admin
      // IDE/Desktop devices see the queue; developer and
      // authenticator devices see own-workspace alerts only.
      const identity = resolveDeviceAuth(ctx);
      const queueView = ['senior', 'ip_admin'].includes(identity.device.role)
        && identity.device.kind !== 'authenticator';
      const rows = queueView
        ? db.prepare(`SELECT * FROM signals WHERE workspace_id = ?
            ORDER BY created_at DESC, rowid DESC LIMIT 500`)
          .all(identity.workspace.id)
        : db.prepare(`SELECT * FROM signals
            WHERE workspace_id = ? AND type = 'alert'
            ORDER BY created_at DESC, rowid DESC LIMIT 500`)
          .all(identity.workspace.id);
      const typeFilter = query.get('type');
      const filtered = typeFilter
        ? rows.filter((r) => r.type === typeFilter) : rows;
      return { status: 200, body: { signals: filtered.map(signalView) } };
    }
    if (auth.workspace && deviceSigHeaders(ctx)) {
      // A signed caller with the key is judged by its own role:
      // developer/phone signatures get alerts only, not the queue.
      const ws = requireWorkspace(auth, { safety: true });
      const identity = optionalDeviceIdentity(ctx, ws);
      if (identity && !(['senior', 'ip_admin'].includes(identity.device.role)
        && identity.device.kind !== 'authenticator')) {
        const rows = db.prepare(`SELECT * FROM signals
          WHERE workspace_id = ? AND type = 'alert'
          ORDER BY created_at DESC, rowid DESC LIMIT 500`).all(ws.id);
        return { status: 200, body: { signals: rows.map(signalView) } };
      }
    }
    const clauses = [];
    const params = [];
    if (auth.operator && !query.get('workspaceId')) {
      // operator: all workspaces, including guard system alerts
    } else {
      const ws = targetWorkspace(auth, query, { safety: true });
      clauses.push('workspace_id = ?'); params.push(ws.id);
    }
    for (const [param, column] of [['type', 'type'], ['appId', 'app_id'], ['submissionId', 'submission_id'], ['state', 'state']]) {
      const v = query.get(param);
      if (v) { clauses.push(`${column} = ?`); params.push(v); }
    }
    const sql = 'SELECT * FROM signals' + (clauses.length ? ' WHERE ' + clauses.join(' AND ') : '')
      + ' ORDER BY created_at DESC, rowid DESC LIMIT 500';
    const rows = db.prepare(sql).all(...params);
    return { status: 200, body: { signals: rows.map(signalView) } };
  });

  route('GET', '/api/signals/:id', (ctx) => {
    const { auth, params } = ctx;
    const sig = db.prepare('SELECT * FROM signals WHERE id = ?').get(params.id);
    if (auth.workspace) {
      const ws = requireWorkspace(auth, { safety: true });
      const identity = optionalDeviceIdentity(ctx, ws);
      if (identity) {
        assertDeviceRole(identity, ['senior', 'ip_admin'],
          'viewing queue signals', { kinds: ['ide', 'desktop'] });
      }
      if (!sig) throw notFound();
      guard.assertWorkspaceScope(auth, sig.workspace_id, 'signal');
    } else {
      requireOperator(auth);
      if (!sig) throw notFound();
    }
    return { status: 200, body: { signal: signalView(sig) } };
  });

  route('POST', '/api/signals/:id/ack', (ctx) => {
    const { auth, params, body } = ctx;
    const sig = db.prepare('SELECT * FROM signals WHERE id = ?').get(params.id);
    if (auth.workspace) {
      const ws = requireWorkspace(auth, { safety: true });
      assertWorkspaceKeyCallerIsIpAdmin(ctx, ws);
      if (!sig) throw notFound();
      guard.assertWorkspaceScope(auth, sig.workspace_id, 'signal');
    } else {
      requireOperator(auth);
      if (!sig) throw notFound();
    }
    const serverId = reqId(body, 'serverId');
    const ackState = reqStr(body, 'ackState', 64);
    if (!['pending', 'acknowledged', 'locked', 'released', 'failed'].includes(ackState)) {
      throw err(400, 'VALIDATION', 'ackState must be pending, acknowledged, locked, released, or failed');
    }
    setAcks(sig.id, [serverId], ackState);
    db.prepare('UPDATE signals SET updated_at = ? WHERE id = ?').run(nowIso(), sig.id);
    return { status: 200, body: { signal: signalView(db.prepare('SELECT * FROM signals WHERE id = ?').get(sig.id)) } };
  });

  // Submission relay: VS Code/CLI push -> Desktop queue -> approve ->
  // publish. The packet zip is encrypted on the developer PC
  // (ChaCha20-Poly1305; key = HKDF-SHA256(workspace key, salt =
  // workspaceId, info = "pangoline-submission-packet-v1"); AAD =
  // submissionId). This backend stores ciphertext only and cannot
  // read the code; Desktop Authority holds the workspace key and
  // decrypts after download. message/areas are queue routing
  // metadata only.
  route('POST', '/api/submissions', (ctx) => {
    const { auth, body } = ctx;
    // Device-signed only; NO workspace key required (the IDE never
    // holds it). Desktop may still present the workspace key, in
    // which case the signer must belong to that workspace.
    let ws;
    let identity;
    if (auth.workspace) {
      ws = requireWorkspace(auth);
      identity = verifyDeviceIdentity(ctx, ws);
    } else {
      identity = resolveDeviceAuth(ctx);
      ws = identity.workspace;
      if (ws.revoked_at) throw err(403, 'WORKSPACE_REVOKED', 'workspace is revoked');
    }
    const submissionId = reqId(body, 'submissionId');
    const appId = reqId(body, 'appId');
    const message = optFreeText(body, 'message', 280);
    const diffHash = reqStr(body, 'diffHash', 256);
    const baseHash = optStr(body, 'baseHash', 256);
    if (!Array.isArray(body.areas) || body.areas.length === 0 || body.areas.length > 50) {
      throw err(400, 'VALIDATION', 'areas must be a non-empty array of folder paths (max 50)');
    }
    const areas = [...new Set(body.areas.map((a) => checkAreaPath(a)))];
    const packet = body.packet;
    if (!packet || typeof packet !== 'object' || Array.isArray(packet)) {
      throw err(400, 'VALIDATION', 'packet {alg, nonce, ciphertext} is required');
    }
    // Packet v2 is sealed to the pinned Desktop X25519 key
    // (ephemeral X25519 + HKDF-SHA256 + ChaCha20-Poly1305; see spec).
    // Legacy v1 workspace-key packets are still accepted so already
    // queued submissions keep opening in Desktop. The backend only
    // validates shape and stores ciphertext; it cannot decrypt either.
    if (![SUBMISSION_PACKET_ALG, SUBMISSION_PACKET_ALG_V2].includes(packet.alg)) {
      throw err(400, 'VALIDATION',
        `packet.alg must be "${SUBMISSION_PACKET_ALG_V2}" (legacy "${SUBMISSION_PACKET_ALG}" still accepted)`);
    }
    let ephemeralPublicKey = null;
    if (packet.alg === SUBMISSION_PACKET_ALG_V2) {
      ephemeralPublicKey = packet.ephemeral_public_key || packet.ephemeralPublicKey;
      if (typeof ephemeralPublicKey !== 'string' || !ephemeralPublicKey
        || ephemeralPublicKey.length > 1024) {
        throw err(400, 'VALIDATION',
          'packet.ephemeral_public_key is required for packet v2 (base64url SPKI DER)');
      }
      try { importDevicePublicKey(ephemeralPublicKey); } catch {
        throw err(400, 'VALIDATION',
          'packet.ephemeral_public_key must be an X25519 public key (base64url SPKI DER)');
      }
    }
    const nonceBytes = parseBase64Strict(packet.nonce, 'packet.nonce');
    if (nonceBytes.length !== 12) {
      throw err(400, 'VALIDATION', 'packet.nonce must decode to 12 bytes');
    }
    const ciphertextBytes = parseBase64Strict(packet.ciphertext, 'packet.ciphertext');
    if (ciphertextBytes.length > SUBMISSION_MAX_CIPHERTEXT_BYTES) {
      throw err(413, 'PACKET_TOO_LARGE',
        `packet ciphertext exceeds ${SUBMISSION_MAX_CIPHERTEXT_BYTES} bytes (10 MB)`);
    }
    if (ciphertextBytes.length < 17) {
      throw err(400, 'VALIDATION', 'packet.ciphertext is too short to be an encrypted packet');
    }
    // Signing device must be a developer IDE device or a Desktop
    // senior/ip_admin device (legacy Desktop developer devices keep
    // working). An authenticator device can never submit.
    assertNotAuthenticator(identity, 'submit code for review');
    assertCallerIdentity(body, identity, ['actorId', 'developerId', 'submitterDeviceId']);
    requireApp(ws.id, appId, auth.workspace ? auth : { workspace: ws });
    // Each area must be edit-granted to this developer. IDE and
    // authenticator devices fail closed on empty grants; ip_admin
    // bypasses; legacy Desktop devices with no grants configured
    // keep the existing flow.
    for (const area of areas) checkGrant(ws.id, identity.device, area, 'submit', appId);

    const existing = getSubmission(ws.id, submissionId);
    if (existing) {
      if (existing.diff_hash === diffHash
        && existing.submitter_device_id === identity.deviceId) {
        return { status: 200, body: { submission: submissionView(existing), idempotent: true } };
      }
      throw err(409, 'SUBMISSION_CONFLICT',
        'submissionId already exists with a different diffHash or submitter device');
    }
    const latestSubmit = db.prepare(`SELECT * FROM signals
      WHERE workspace_id = ? AND submission_id = ? AND type = 'submit'
      ORDER BY created_at DESC, rowid DESC`).get(ws.id, submissionId);
    if (latestSubmit && latestSubmit.diff_hash && latestSubmit.diff_hash !== diffHash) {
      throw err(409, 'SUBMISSION_CONFLICT',
        'a submit signal for this submissionId already carries a different diffHash');
    }
    const derived = submissionStateFromSignals(ws.id, submissionId);
    const t = nowIso();
    db.exec('BEGIN');
    try {
      db.prepare(`INSERT INTO submission_packets (id, workspace_id, submission_id,
        app_id, submitter_device_id, developer_id, message, areas_json,
        diff_hash, base_hash, nonce, ciphertext, packet_alg,
        ephemeral_public_key, state, publish_commit,
        created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
        .run(crypto.randomUUID(), ws.id, submissionId, appId,
          identity.deviceId, identity.actorId, message,
          JSON.stringify(areas), diffHash, baseHash, packet.nonce,
          packet.ciphertext, packet.alg, ephemeralPublicKey,
          derived.state, derived.publishCommit, t, t);
      // Ensure the submit signal Desktop/senior-pass flow keys off.
      if (!latestSubmit) {
        insertSignal(ws.id, {
          type: 'submit', appId, submissionId, diffHash, baseHash,
          actorId: identity.actorId, actorDeviceId: identity.deviceId,
          idempotencyKey: `submission-packet:${submissionId}`,
          state: 'in_review',
        });
      }
      db.exec('COMMIT');
    } catch (e) {
      db.exec('ROLLBACK');
      // Concurrent duplicate upload: same id + diff + device is the
      // idempotent retry, anything else is the conflict above.
      if (/UNIQUE constraint/i.test(e.message)) {
        const raced = getSubmission(ws.id, submissionId);
        if (raced && raced.diff_hash === diffHash
          && raced.submitter_device_id === identity.deviceId) {
          return { status: 200, body: { submission: submissionView(raced), idempotent: true } };
        }
        throw err(409, 'SUBMISSION_CONFLICT',
          'submissionId already exists with a different diffHash or submitter device');
      }
      throw e;
    }
    recordSubmissionQueued(ws.id, {
      developerId: identity.device.developer_id, deviceId: identity.deviceId,
      kind: identity.device.kind || null, submissionId,
      area: areas[0] || null, state: derived.state,
    });
    return { status: 201, body: { submission: submissionView(getSubmission(ws.id, submissionId)) } };
  });

  route('GET', '/api/submissions', (ctx) => {
    const { auth, query } = ctx;
    let wsId;
    let ownDeviceId = null;
    if (auth.workspace) {
      const ws = requireWorkspace(auth, { safety: true });
      const identity = optionalDeviceIdentity(ctx, ws);
      assertNotAuthenticator(identity, 'list the submission queue');
      wsId = ws.id;
      // Workspace key alone (IP-admin Desktop) and senior/ip_admin
      // signatures see the queue; a developer signature sees own.
      if (identity && !['senior', 'ip_admin'].includes(identity.device.role)) {
        ownDeviceId = identity.deviceId;
      }
    } else {
      // Device-signed, no workspace key: senior/ip_admin see the
      // queue, developer sees own submissions only.
      const identity = resolveDeviceAuth(ctx);
      assertNotAuthenticator(identity, 'list the submission queue');
      wsId = identity.workspace.id;
      if (!['senior', 'ip_admin'].includes(identity.device.role)) {
        ownDeviceId = identity.deviceId;
      }
    }
    const clauses = ['workspace_id = ?'];
    const params = [wsId];
    if (ownDeviceId) { clauses.push('submitter_device_id = ?'); params.push(ownDeviceId); }
    for (const [param, column] of [['state', 'state'], ['appId', 'app_id']]) {
      const v = query.get(param);
      if (v) { clauses.push(`${column} = ?`); params.push(v); }
    }
    const rows = db.prepare(
      `SELECT * FROM submission_packets WHERE ${clauses.join(' AND ')}
       ORDER BY created_at DESC, rowid DESC LIMIT 500`).all(...params);
    // Metadata only: ciphertext and nonce never leave in a list.
    return { status: 200, body: { submissions: rows.map(submissionView) } };
  });

  route('GET', '/api/submissions/:submissionId/packet', (ctx) => {
    const { auth, params } = ctx;
    // Workspace key only (Desktop Authority). A device signature, if
    // presented, must not be an authenticator; the submitter device
    // holding only its device key cannot download packets.
    const ws = requireWorkspace(auth, { safety: true });
    assertWorkspaceKeyCallerIsIpAdmin(ctx, ws);
    const row = getSubmission(ws.id, params.submissionId);
    if (!row) throw notFound();
    if (row.ciphertext === null || row.ciphertext === undefined) {
      throw err(410, 'PACKET_NOT_AVAILABLE',
        'packet ciphertext was already acknowledged and deleted from the relay');
    }
    return {
      status: 200,
      body: {
        submission: submissionView(row),
        packet: {
          alg: row.packet_alg || SUBMISSION_PACKET_ALG,
          ...(row.ephemeral_public_key ? {
            ephemeral_public_key: row.ephemeral_public_key,
            ephemeralPublicKey: row.ephemeral_public_key,
          } : {}),
          nonce: row.nonce, ciphertext: row.ciphertext,
        },
      },
    };
  });

  route('POST', '/api/submissions/:submissionId/ack', (ctx) => {
    const { auth, params } = ctx;
    const ws = requireWorkspace(auth, { safety: true });
    assertWorkspaceKeyCallerIsIpAdmin(ctx, ws);
    const row = getSubmission(ws.id, params.submissionId);
    if (!row) throw notFound();
    // Desktop has the packet: delete the ciphertext from the relay.
    // State is unchanged; acking twice is a no-op success.
    db.prepare(`UPDATE submission_packets SET ciphertext = NULL, updated_at = ?
      WHERE workspace_id = ? AND submission_id = ?`)
      .run(nowIso(), ws.id, params.submissionId);
    return {
      status: 200,
      body: { ok: true, submission: submissionView(getSubmission(ws.id, params.submissionId)) },
    };
  });

  route('GET', '/api/submissions/:submissionId/status', (ctx) => {
    const { auth, params } = ctx;
    let wsId;
    let ownDeviceId = null;
    if (auth.workspace) {
      const ws = requireWorkspace(auth, { safety: true });
      const identity = optionalDeviceIdentity(ctx, ws);
      assertNotAuthenticator(identity, 'read submission status');
      wsId = ws.id;
      // Workspace key alone (Desktop) reads any submission in the
      // workspace. A signed developer device (the CLI) reads only
      // its own; senior/ip_admin devices read the queue's.
      if (identity && !['senior', 'ip_admin'].includes(identity.device.role)) {
        ownDeviceId = identity.deviceId;
      }
    } else {
      const identity = resolveDeviceAuth(ctx);
      assertNotAuthenticator(identity, 'read submission status');
      wsId = identity.workspace.id;
      if (!['senior', 'ip_admin'].includes(identity.device.role)) {
        ownDeviceId = identity.deviceId;
      }
    }
    const row = getSubmission(wsId, params.submissionId);
    if (!row || (ownDeviceId && row.submitter_device_id !== ownDeviceId)) {
      throw notFound(); // own-only, with no existence oracle
    }
    return {
      status: 200,
      body: {
        submissionId: row.submission_id, state: row.state,
        publishCommit: row.publish_commit, updatedAt: row.updated_at,
      },
    };
  });

  // ---------- fetch-request relay (ciphertext only) ----------
  // The developer IDE never reads the repo directly and holds no
  // repo token. Flow: phone code verifies (verify-code) -> IDE
  // POSTs a fetch request for its granted folders -> Desktop polls
  // the pending list (workspace key), seals a zip of exactly those
  // folders to that PC's X25519 key, uploads ciphertext -> IDE
  // polls its own request, opens the packet locally, acks (which
  // deletes the ciphertext). The backend stores ciphertext only:
  // no plain code, no plain files. Requests expire in 10 minutes.
  function fetchRequestView(row, { includePacket = false } = {}) {
    const view = {
      id: row.id, workspace_id: row.workspace_id,
      developer_id: row.developer_id, device_id: row.device_id,
      app_id: row.app_id,
      folders: JSON.parse(row.folders_json),
      state: row.state,
      has_packet: row.ciphertext !== null && row.ciphertext !== undefined,
      expires_at: row.expires_at,
      created_at: row.created_at, updated_at: row.updated_at,
    };
    if (includePacket) {
      view.packet = row.state === 'ready' && row.ciphertext
        ? {
          alg: row.packet_alg || FETCH_PACKET_ALG,
          ephemeral_public_key: row.ephemeral_public_key,
          nonce: row.nonce, ciphertext: row.ciphertext,
        }
        : null;
    }
    return view;
  }
  function expireFetchRequests(wsId) {
    db.prepare(`UPDATE fetch_requests
      SET state = 'expired', ciphertext = NULL, updated_at = ?
      WHERE workspace_id = ? AND state IN ('pending', 'ready')
        AND expires_at <= ?`).run(nowIso(), wsId, nowIso());
  }
  function getFetchRequest(wsId, id) {
    expireFetchRequests(wsId);
    return db.prepare(
      'SELECT * FROM fetch_requests WHERE workspace_id = ? AND id = ?')
      .get(wsId, id);
  }
  // Device-signed IDE caller (no workspace key on the developer
  // PC). A workspace key, if also presented, must be this
  // workspace's; the signer is still judged as the IDE device.
  function requireIdeDevice(ctx) {
    const identity = resolveDeviceAuth(ctx);
    if (ctx.auth.workspace && ctx.auth.workspace.id !== identity.workspace.id) {
      throw notFound();
    }
    if (identity.workspace.revoked_at) {
      throw err(403, 'WORKSPACE_REVOKED', 'workspace is revoked');
    }
    if (identity.device.kind !== 'ide') {
      throw err(403, 'ROLE_DENIED',
        'fetch requests come from the paired IDE device only; '
        + 'the phone shows the code, the IDE spends it');
    }
    return identity;
  }

  route('POST', '/api/fetch-requests', (ctx) => {
    const identity = requireIdeDevice(ctx);
    const ws = identity.workspace;
    const { body } = ctx;
    const appId = reqPickId(body, 'app_id', 'appId');
    requireApp(ws.id, appId, { workspace: ws });
    if (!Array.isArray(body.folders) || body.folders.length === 0
      || body.folders.length > 50) {
      throw err(400, 'VALIDATION',
        'folders must be a non-empty array of granted folder paths (max 50)');
    }
    const folders = [...new Set(body.folders.map(
      (f) => checkAreaPath(f, { allowWildcard: true })))];
    // Every folder grant-checked for this developer/app. IDE
    // devices fail closed: no matching grant, no fetch.
    for (const folder of folders) {
      checkGrant(ws.id, identity.device, folder, 'unlock', appId);
    }
    // The phone code must have just verified on this device:
    // a code_verified activity for this device within 120s.
    const since = new Date(
      config.now() - FETCH_CODE_VERIFIED_WINDOW_MS).toISOString();
    const verified = db.prepare(`SELECT id FROM activity
      WHERE workspace_id = ? AND device_id = ?
        AND type = 'code_verified' AND created_at >= ?
      ORDER BY id DESC LIMIT 1`).get(ws.id, identity.deviceId, since);
    if (!verified) {
      throw err(403, 'CODE_REQUIRED',
        'enter the 6-digit code from your phone first; '
        + 'a fetch request needs a code verified on this device '
        + 'within the last 120 seconds');
    }
    expireFetchRequests(ws.id);
    const id = crypto.randomUUID();
    const t = nowIso();
    const expiresAt = new Date(config.now() + FETCH_REQUEST_TTL_MS).toISOString();
    db.prepare(`INSERT INTO fetch_requests
      (id, workspace_id, developer_id, device_id, app_id, folders_json,
       state, expires_at, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)`)
      .run(id, ws.id, identity.device.developer_id, identity.deviceId,
        appId, JSON.stringify(folders), expiresAt, t, t);
    recordActivity(ws.id, {
      developerId: identity.device.developer_id,
      deviceId: identity.deviceId, kind: identity.device.kind || null,
      type: 'fetch_requested', area: folders[0], state: 'pending',
    });
    const view = fetchRequestView(getFetchRequest(ws.id, id));
    return { status: 201, body: { ...view, fetch_request: view } };
  });

  // Desktop queue service (workspace key): pending requests with
  // the requesting PC's X25519 public key, so Desktop can seal
  // the granted-folders zip to exactly that PC.
  route('GET', '/api/fetch-requests', (ctx) => {
    const ws = requireWorkspace(ctx.auth, { safety: true });
    assertWorkspaceKeyCallerIsIpAdmin(ctx, ws);
    expireFetchRequests(ws.id);
    const rows = db.prepare(`SELECT * FROM fetch_requests
      WHERE workspace_id = ? AND state = 'pending'
      ORDER BY created_at ASC, rowid ASC LIMIT 500`).all(ws.id);
    return {
      status: 200,
      body: {
        fetch_requests: rows.map((row) => {
          const device = getDevice(ws.id, row.device_id);
          return {
            ...fetchRequestView(row),
            public_key: device ? device.public_key : null,
            x25519_public_key: device ? device.public_key : null,
          };
        }),
      },
    };
  });

  route('POST', '/api/fetch-requests/:id/packet', (ctx) => {
    const ws = requireWorkspace(ctx.auth, { safety: true });
    assertWorkspaceKeyCallerIsIpAdmin(ctx, ws);
    const row = getFetchRequest(ws.id, ctx.params.id);
    if (!row) throw notFound();
    if (row.state === 'expired') {
      throw err(410, 'FETCH_REQUEST_EXPIRED',
        'this fetch request expired; the developer must fetch again '
        + 'with a new phone code');
    }
    const packet = ctx.body.packet;
    if (!packet || typeof packet !== 'object' || Array.isArray(packet)) {
      throw err(400, 'VALIDATION',
        'packet {alg, ephemeral_public_key, nonce, ciphertext} is required');
    }
    if (packet.alg !== FETCH_PACKET_ALG) {
      throw err(400, 'VALIDATION', `packet.alg must be "${FETCH_PACKET_ALG}"`);
    }
    const ephemeralPublicKey = packet.ephemeral_public_key
      || packet.ephemeralPublicKey;
    if (typeof ephemeralPublicKey !== 'string' || !ephemeralPublicKey
      || ephemeralPublicKey.length > 1024) {
      throw err(400, 'VALIDATION',
        'packet.ephemeral_public_key is required (base64url SPKI DER)');
    }
    try { importDevicePublicKey(ephemeralPublicKey); } catch {
      throw err(400, 'VALIDATION',
        'packet.ephemeral_public_key must be an X25519 public key (base64url SPKI DER)');
    }
    const nonceBytes = parseBase64Strict(packet.nonce, 'packet.nonce');
    if (nonceBytes.length !== 12) {
      throw err(400, 'VALIDATION', 'packet.nonce must decode to 12 bytes');
    }
    const ciphertextBytes = parseBase64Strict(
      packet.ciphertext, 'packet.ciphertext');
    if (ciphertextBytes.length > FETCH_MAX_CIPHERTEXT_BYTES) {
      throw err(413, 'PACKET_TOO_LARGE',
        `packet ciphertext exceeds ${FETCH_MAX_CIPHERTEXT_BYTES} bytes (25 MB)`);
    }
    if (ciphertextBytes.length < 17) {
      throw err(400, 'VALIDATION',
        'packet.ciphertext is too short to be an encrypted packet');
    }
    if (row.state === 'ready') {
      // Idempotent retry of the same packet; a different packet
      // for a ready request is a conflict, never an overwrite.
      if (row.ciphertext === packet.ciphertext
        && row.ephemeral_public_key === ephemeralPublicKey
        && row.nonce === packet.nonce) {
        const view = fetchRequestView(row);
        return { status: 200, body: { ...view, fetch_request: view } };
      }
      throw err(409, 'FETCH_REQUEST_READY',
        'this fetch request already has a packet');
    }
    if (row.state !== 'pending') {
      throw err(409, 'FETCH_REQUEST_NOT_PENDING',
        `this fetch request is ${row.state}; no packet can be added`);
    }
    db.prepare(`UPDATE fetch_requests
      SET packet_alg = ?, ephemeral_public_key = ?, nonce = ?,
        ciphertext = ?, state = 'ready', updated_at = ?
      WHERE workspace_id = ? AND id = ? AND state = 'pending'`)
      .run(FETCH_PACKET_ALG, ephemeralPublicKey, packet.nonce,
        packet.ciphertext, nowIso(), ws.id, row.id);
    const view = fetchRequestView(getFetchRequest(ws.id, row.id));
    return { status: 200, body: { ...view, fetch_request: view } };
  });

  route('GET', '/api/fetch-requests/:id', (ctx) => {
    const identity = requireIdeDevice(ctx);
    const row = getFetchRequest(identity.workspace.id, ctx.params.id);
    // Own request only, with no existence oracle.
    if (!row || row.device_id !== identity.deviceId) throw notFound();
    const view = fetchRequestView(row, { includePacket: true });
    return { status: 200, body: { ...view, fetch_request: view } };
  });

  route('POST', '/api/fetch-requests/:id/ack', (ctx) => {
    const identity = requireIdeDevice(ctx);
    const ws = identity.workspace;
    const row = getFetchRequest(ws.id, ctx.params.id);
    if (!row || row.device_id !== identity.deviceId) throw notFound();
    if (row.state === 'delivered') {
      const view = fetchRequestView(row);
      return { status: 200, body: { ok: true, ...view, fetch_request: view } };
    }
    if (row.state === 'expired') {
      throw err(410, 'FETCH_REQUEST_EXPIRED',
        'this fetch request expired before delivery');
    }
    if (row.state !== 'ready') {
      throw err(409, 'FETCH_REQUEST_NOT_READY',
        'this fetch request has no packet to acknowledge yet');
    }
    // IDE has imported the packet: delete the ciphertext.
    db.prepare(`UPDATE fetch_requests
      SET ciphertext = NULL, state = 'delivered', updated_at = ?
      WHERE workspace_id = ? AND id = ?`).run(nowIso(), ws.id, row.id);
    recordActivity(ws.id, {
      developerId: identity.device.developer_id,
      deviceId: identity.deviceId, kind: identity.device.kind || null,
      type: 'fetch_delivered',
      area: JSON.parse(row.folders_json)[0] || null, state: 'delivered',
    });
    const view = fetchRequestView(getFetchRequest(ws.id, row.id));
    return { status: 200, body: { ok: true, ...view, fetch_request: view } };
  });

  function emergencyView(wsId) {
    const row = db.prepare('SELECT * FROM emergency WHERE workspace_id = ?').get(wsId);
    if (!row) return { workspaceId: wsId, locked: false, reason: null, servers: [], acks: [], signalId: null, updatedAt: null };
    const sig = row.signal_id ? db.prepare('SELECT * FROM signals WHERE id = ?').get(row.signal_id) : null;
    return {
      workspaceId: wsId, locked: Boolean(row.locked), reason: row.reason,
      servers: row.servers_json ? JSON.parse(row.servers_json) : [],
      acks: sig ? signalView(sig).acks : [],
      signalId: row.signal_id, updatedAt: row.updated_at,
    };
  }
  function parseServers(body, fallback = []) {
    if (body.servers === undefined) return fallback;
    if (!Array.isArray(body.servers) || body.servers.length > 200
      || body.servers.some((s) => typeof s !== 'string' || !ID_RE.test(s))) {
      throw err(400, 'VALIDATION', 'servers must be an array of server ids');
    }
    return body.servers;
  }
  function emergencyIdempotent(wsId, idempotencyKey, type) {
    if (!idempotencyKey) return null;
    const existing = db.prepare('SELECT * FROM signals WHERE workspace_id = ? AND idempotency_key = ?')
      .get(wsId, idempotencyKey);
    if (!existing) return null;
    if (existing.type !== type) {
      throw err(409, 'IDEMPOTENCY_CONFLICT', 'idempotencyKey already used for a different action');
    }
    return existing;
  }

  route('POST', '/api/emergency-lock', (ctx) => {
    const { auth, body } = ctx;
    const ws = requireWorkspace(auth, { safety: true });
    guard.checkEmergencyReason(body.reason, { workspaceId: ws.id });
    const reason = reqReason(body);
    const servers = parseServers(body);
    const idempotencyKey = optStr(body, 'idempotencyKey', 256);
    const identity = verifyDeviceIdentity(ctx, ws);
    assertNotAuthenticator(identity, 'trigger or release an emergency lock');
    assertCallerIdentity(body, identity, ['actorId']);
    const existing = emergencyIdempotent(ws.id, idempotencyKey, 'emergency_lock');
    if (existing) {
      return { status: 200, body: { signal: signalView(existing), emergency: emergencyView(ws.id), idempotent: true } };
    }
    const { signal: sig, existing: raced } = insertSignalIdempotent(ws.id, {
      type: 'emergency_lock', actorId: identity.actorId, actorDeviceId: identity.deviceId,
      idempotencyKey, state: 'locked', reason,
    });
    if (raced) {
      return { status: 200, body: { signal: signalView(sig), emergency: emergencyView(ws.id), idempotent: true } };
    }
    setAcks(sig.id, servers, 'pending');
    db.prepare(`INSERT INTO emergency (workspace_id, locked, reason, servers_json, signal_id, updated_at)
      VALUES (?, 1, ?, ?, ?, ?) ON CONFLICT(workspace_id) DO UPDATE SET locked = 1,
      reason = excluded.reason, servers_json = excluded.servers_json,
      signal_id = excluded.signal_id, updated_at = excluded.updated_at`)
      .run(ws.id, reason, JSON.stringify(servers), sig.id, nowIso());
    return { status: 201, body: { signal: signalView(sig), emergency: emergencyView(ws.id) } };
  });

  // Safety action: release is never blocked by licence expiry. Workspace
  // release needs a device signature; operator release needs step-up
  // for that exact workspace. Idempotent by idempotencyKey.
  route('POST', '/api/emergency-lock/release', (ctx) => {
    const { req, auth, body } = ctx;
    guard.checkEmergencyReason(body.reason, {
      workspaceId: auth.workspace ? auth.workspace.id : SYSTEM_WORKSPACE,
    });
    const reason = reqReason(body);
    const idempotencyKey = optStr(body, 'idempotencyKey', 256);
    let ws;
    let actorId;
    let actorDeviceId = null;
    if (auth.operator && !auth.workspace) {
      const workspaceId = reqStr(body, 'workspaceId', 128);
      ws = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(workspaceId);
      if (!ws) throw err(404, 'WORKSPACE_NOT_FOUND', 'workspace not found');
      const existing = emergencyIdempotent(ws.id, idempotencyKey, 'emergency_release');
      if (existing) {
        return { status: 200, body: { signal: signalView(existing), emergency: emergencyView(ws.id), idempotent: true } };
      }
      consumeStepUp(req, auth.operator, `emergency.release:${ws.id}`);
      actorId = `operator:${auth.operator.username}`;
    } else {
      ws = requireWorkspace(auth, { safety: true });
      const identity = verifyDeviceIdentity(ctx, ws);
      assertNotAuthenticator(identity, 'trigger or release an emergency lock');
      assertCallerIdentity(body, identity, ['actorId']);
      actorId = identity.actorId;
      actorDeviceId = identity.deviceId;
      const existing = emergencyIdempotent(ws.id, idempotencyKey, 'emergency_release');
      if (existing) {
        return { status: 200, body: { signal: signalView(existing), emergency: emergencyView(ws.id), idempotent: true } };
      }
    }
    const current = emergencyView(ws.id);
    const servers = parseServers(body, current.servers);
    const { signal: sig, existing: raced } = insertSignalIdempotent(ws.id, {
      type: 'emergency_release', actorId, actorDeviceId,
      idempotencyKey, state: 'released', reason,
    });
    if (raced) {
      return { status: 200, body: { signal: signalView(sig), emergency: emergencyView(ws.id), idempotent: true } };
    }
    setAcks(sig.id, servers, 'pending');
    db.prepare(`INSERT INTO emergency (workspace_id, locked, reason, servers_json, signal_id, updated_at)
      VALUES (?, 0, ?, ?, ?, ?) ON CONFLICT(workspace_id) DO UPDATE SET locked = 0,
      reason = excluded.reason, servers_json = excluded.servers_json,
      signal_id = excluded.signal_id, updated_at = excluded.updated_at`)
      .run(ws.id, reason, JSON.stringify(servers), sig.id, nowIso());
    if (auth.operator && !auth.workspace) {
      auditOperator(auth.operator.username, 'emergency.release', ws.id, reason);
    }
    return { status: 201, body: { signal: signalView(sig), emergency: emergencyView(ws.id) } };
  });

  const emergencyStateHandler = ({ auth, query }) => {
    const ws = targetWorkspace(auth, query, { safety: true });
    return { status: 200, body: { emergency: emergencyView(ws.id) } };
  };
  route('GET', '/api/emergency-lock', emergencyStateHandler);
  route('GET', '/api/emergency-lock/state', emergencyStateHandler);

  route('POST', '/api/audit/anchor', ({ auth, body }) => {
    const ws = requireWorkspace(auth, { safety: true });
    const chainHead = reqStr(body, 'chainHead', 256);
    const last = db.prepare('SELECT MAX(seq) AS maxSeq FROM audit_anchors WHERE workspace_id = ?').get(ws.id);
    const lastSeq = last && last.maxSeq !== null ? Number(last.maxSeq) : 0;
    let seq = lastSeq + 1;
    if (body.seq !== undefined) {
      if (!Number.isInteger(body.seq) || body.seq <= lastSeq) {
        throw err(409, 'ANCHOR_SEQ_NOT_MONOTONIC', 'seq must be greater than the last anchored seq');
      }
      seq = body.seq;
    }
    db.prepare('INSERT INTO audit_anchors (workspace_id, seq, chain_head, created_at) VALUES (?, ?, ?, ?)')
      .run(ws.id, seq, chainHead, nowIso());
    return { status: 201, body: { anchor: { workspaceId: ws.id, seq, chainHead, createdAt: nowIso() } } };
  });

  route('GET', '/api/audit/anchors', ({ auth, query }) => {
    let rows;
    if (auth.operator && !query.get('workspaceId')) {
      rows = db.prepare('SELECT * FROM audit_anchors ORDER BY created_at DESC, id DESC LIMIT 500').all();
    } else {
      const ws = targetWorkspace(auth, query, { safety: true });
      rows = db.prepare('SELECT * FROM audit_anchors WHERE workspace_id = ? ORDER BY seq DESC LIMIT 500').all(ws.id);
    }
    return {
      status: 200,
      body: {
        anchors: rows.map((a) => ({
          workspaceId: a.workspace_id, seq: a.seq, chainHead: a.chain_head, createdAt: a.created_at,
        })),
      },
    };
  });

  route('GET', '/api/status', ({ auth }) => {
    requireOperator(auth);
    const count = (sql, ...p) => Number(db.prepare(sql).get(...p).c);
    const workspaces = db.prepare('SELECT * FROM workspaces WHERE id != ?').all(SYSTEM_WORKSPACE);
    const licenceStates = { active: 0, expiring: 0, grace: 0, expired: 0, revoked: 0 };
    for (const ws of workspaces) licenceStates[workspaceView(ws).licenceState] += 1;
    return {
      status: 200,
      body: {
        workspaces: workspaces.length,
        licenceStates,
        apps: count('SELECT COUNT(*) AS c FROM apps'),
        devices: count('SELECT COUNT(*) AS c FROM devices'),
        devicesRevoked: count("SELECT COUNT(*) AS c FROM devices WHERE state = 'revoked'"),
        tokens: count('SELECT COUNT(*) AS c FROM tokens'),
        tokensIssued: count("SELECT COUNT(*) AS c FROM tokens WHERE state = 'issued'"),
        signals: count('SELECT COUNT(*) AS c FROM signals'),
        renewalsPending: count("SELECT COUNT(*) AS c FROM licence_renewals WHERE state = 'pending'"),
        emergencyLocked: count('SELECT COUNT(*) AS c FROM emergency WHERE locked = 1'),
        auditAnchors: count('SELECT COUNT(*) AS c FROM audit_anchors'),
        testingFree: config.testingFree,
        enforcementActive: !config.testingFree,
        devMode: config.devMode,
        devLan: config.devLan,
        retentionDays: config.retentionDays,
        securityTestRetentionDays: config.securityTestRetentionDays,
        guard: {
          behaviourMode: guard.config.behaviourMode,
          hardMode: guard.config.hardMode,
          routesCovered: guard.coverage ? guard.coverage.total : 0,
          locks: guard.listLocks().length,
          canaryTriggeredAt: guard.canary ? guard.canary.triggeredAt : null,
        },
        signerPublicKeyFingerprint: sha256hex(Buffer.from(signer.publicKeyBase64url(), 'base64url')),
      },
    };
  });

  route('GET', '/api/settings', ({ auth }) => {
    requireOperator(auth);
    return {
      status: 200,
      body: {
        testingFree: config.testingFree,
        enforcementActive: !config.testingFree,
        devMode: config.devMode,
        devLan: config.devLan,
        retentionDays: config.retentionDays,
        securityTestRetentionDays: config.securityTestRetentionDays,
        storePlainArea: config.storePlainArea,
        trustProxyConfigured: Boolean(config.trustProxy),
        deviceSignatureRequired: true,
        rateLimitPerMinute: config.rateLimitPerMinute,
        bodyLimitBytes: config.bodyLimitBytes,
        signer: { alg: 'Ed25519', publicKey: signer.publicKeyBase64url(), provider: 'software' },
        guard: guard.status(),
        securityFloors: [
          'No self-approval',
          'One token, one area, one action, one-time nonce',
          'Basic security never paywalled or weakened',
          'Safety actions never blocked by licence expiry',
          'Step-up authentication for sensitive operator actions',
          'No plaintext code, diff, tree, or file contents stored (submission packets are ciphertext only)',
          'Actor identity bound to a registered device signature',
        ].map((label) => ({ label, locked: true })),
      },
    };
  });

  route('GET', '/api/guard/status', ({ auth }) => {
    requireOperator(auth);
    return { status: 200, body: { guard: guard.status() } };
  });

  route('POST', '/api/guard/locks/release', ({ req, auth, body }) => {
    const operator = requireOperator(auth);
    const source = reqStr(body, 'sourceKey', 256);
    consumeStepUp(req, operator, `guard.lock.release:${source}`);
    const released = guard.releaseLock(source);
    auditOperator(operator.username, 'guard.lock_release', source);
    return { status: 200, body: { source, released, locks: guard.listLocks() } };
  });

  // ---------- Pangoline Security Test ----------
  // Deterministic probes only (src/security-test.js): no LLM, no
  // API key. A run is created only with authorized:true (the caller
  // asserts they own or are authorised to test the target). URL
  // targets are SSRF-guarded; GitHub targets are static scans of
  // files Desktop fetched with its own connection, or (operator
  // backend UI only) files this backend fetched from the named
  // repo — public unauthenticated, private with a run-only token
  // held in job memory and never stored. File contents are never
  // stored, only findings.
  //
  // Every run is an audit-log row (security_test_runs) plus
  // operator_audit entries security_test.start / .complete /
  // .failed, whoever ran it: workspace, actor id/name/role/device
  // (from the authenticated identity, never the body), target,
  // start/end, status, counts, and the proxy-aware source IP +
  // user-agent of the start request. Test-account passwords live
  // only in job memory: never in the run row, results, audit
  // detail, export or logs.
  //
  // RBAC (enforced server-side on list, detail, report and export
  // alike, so the list scope cannot be bypassed by guessing an id):
  //   operator            all runs (optionally ?workspaceId= scoped)
  //   ip_admin / workspace key (legacy IP-admin Desktop)
  //                       all runs in the workspace
  //   senior (signed IDE/Desktop device)  all runs in the workspace
  //   developer (signed IDE/Desktop)      only own runs
  // Authenticator (phone) devices and role-less legacy devices can
  // neither run nor read. A signed device presenting the workspace
  // key is judged by its own role, never escalated by the key.
  // Full counts (incl. engine templates/rules run) are computed
  // from the stored rows with the same countsOf the runner uses,
  // so list/detail/export/report can never disagree. Old runs
  // without engine_json get engineStats=[] and a minimum total.
  function securityTestDbResults(runId) {
    return db.prepare(
      'SELECT check_id, status, level, engine_json FROM security_test_results WHERE run_id = ? ORDER BY id',
    ).all(runId).map((row) => {
      let engineStats = null;
      if (row.engine_json) {
        try { engineStats = JSON.parse(row.engine_json); } catch { engineStats = null; }
      }
      return {
        checkId: row.check_id, status: row.status, level: row.level,
        engineStats,
      };
    });
  }
  function securityTestCountsFromDb(runId) {
    return securityTestCounts(securityTestDbResults(runId));
  }
  function securityTestRunView(row) {
    const results = securityTestDbResults(row.id);
    return {
      id: row.id,
      workspaceId: row.workspace_id || null,
      targetType: row.target_type,
      target: row.target,
      profile: row.profile,
      status: row.status,
      progress: { done: row.progress_done, total: row.progress_total },
      phase: row.phase || null,
      counts: securityTestCounts(results),
      // Summary rows' engineStats in result order ([] for runs
      // recorded before engine counts existed).
      engineStats: results.map((r) => r.engineStats).filter(Boolean),
      requestsMade: row.requests_made,
      error: row.error || null,
      createdBy: row.created_by || null,
      actor: {
        id: row.actor_id || null,
        name: row.actor_name || null,
        role: row.actor_role || null,
        deviceId: row.actor_device_id || null,
      },
      actorId: row.actor_id || null,
      actorName: row.actor_name || null,
      actorRole: row.actor_role || null,
      actorDeviceId: row.actor_device_id || null,
      sourceIp: row.source_ip || null,
      userAgent: row.user_agent || null,
      createdAt: row.created_at,
      startedAt: row.started_at || null,
      completedAt: row.completed_at || null,
    };
  }
  function securityTestResultView(row) {
    let engineStats = null;
    if (row.engine_json) {
      try { engineStats = JSON.parse(row.engine_json); } catch { engineStats = null; }
    }
    return {
      id: row.id, runId: row.run_id, checkId: row.check_id,
      category: row.category, title: row.title, status: row.status,
      severity: row.severity, level: row.level, evidence: row.evidence,
      remediation: row.remediation || '',
      engineStats,
    };
  }
  const SECURITY_TEST_ROLES = ['ip_admin', 'senior', 'developer'];
  function securityTestCallerFromIdentity(identity) {
    assertNotAuthenticator(identity, 'run or read security tests');
    assertDeviceRole(identity, SECURITY_TEST_ROLES, 'security test');
    const device = identity.device;
    return {
      workspaceId: identity.workspace.id,
      scope: device.role === 'developer' ? 'own' : 'workspace',
      actorId: device.developer_id || device.device_id,
      actorName: device.developer_name || null,
      actorRole: device.role,
      actorDeviceId: device.device_id,
      createdBy: `device:${device.device_id}`,
    };
  }
  // Resolve who is calling and what they may see. Workspace callers
  // are pinned to their own workspace (404, no oracle, for anyone
  // else's). Operators may name a workspace or act unscoped
  // (workspaceId null, scope 'all').
  function securityTestCaller(ctx, wantedWorkspaceId) {
    const { auth } = ctx;
    if (auth.workspace) {
      if (wantedWorkspaceId) {
        guard.assertWorkspaceScope(auth, wantedWorkspaceId, 'security test run');
      }
      const ws = requireWorkspace(auth);
      const identity = optionalDeviceIdentity(ctx, ws);
      if (identity) return securityTestCallerFromIdentity(identity);
      // Workspace key alone: the legacy IP-admin Desktop.
      return {
        workspaceId: ws.id, scope: 'workspace',
        actorId: 'workspace', actorName: null, actorRole: 'ip_admin',
        actorDeviceId: null, createdBy: 'workspace',
      };
    }
    if (auth.operator && !deviceSigHeaders(ctx)) {
      if (wantedWorkspaceId) {
        const ws = db.prepare('SELECT id FROM workspaces WHERE id = ?').get(wantedWorkspaceId);
        if (!ws || wantedWorkspaceId === SYSTEM_WORKSPACE) {
          throw err(404, 'WORKSPACE_NOT_FOUND', 'workspace not found');
        }
      }
      return {
        workspaceId: wantedWorkspaceId || null,
        scope: wantedWorkspaceId ? 'workspace' : 'all',
        actorId: auth.operator.username, actorName: null,
        actorRole: 'operator', actorDeviceId: null,
        createdBy: `operator:${auth.operator.username}`,
      };
    }
    if (deviceSigHeaders(ctx)) {
      const identity = resolveDeviceAuth(ctx);
      const caller = securityTestCallerFromIdentity(identity);
      if (wantedWorkspaceId && wantedWorkspaceId !== identity.workspace.id) {
        throw notFound();
      }
      if (identity.workspace.revoked_at) {
        throw err(403, 'WORKSPACE_REVOKED', 'workspace is revoked');
      }
      return caller;
    }
    throw err(401, 'UNAUTHORISED', 'authentication required');
  }
  function securityTestRunIsOwn(row, caller) {
    if (row.actor_id && row.actor_role === 'developer') {
      return row.actor_id === caller.actorId;
    }
    // Legacy rows (before actor columns): own = same signing device.
    if (caller.actorDeviceId) {
      return row.actor_device_id === caller.actorDeviceId
        || row.created_by === `device:${caller.actorDeviceId}`;
    }
    return false;
  }
  function securityTestRunVisible(row, caller) {
    if (caller.scope === 'all') return true;
    if (row.workspace_id !== caller.workspaceId) return false;
    if (caller.scope === 'workspace') return true;
    return securityTestRunIsOwn(row, caller); // developer: own only
  }
  function listSecurityTestRuns(caller, limit) {
    let rows;
    if (caller.scope === 'all') {
      rows = db.prepare(`SELECT * FROM security_test_runs
        ORDER BY created_at DESC, id DESC LIMIT ?`).all(limit);
    } else if (caller.scope === 'workspace') {
      rows = db.prepare(`SELECT * FROM security_test_runs WHERE workspace_id = ?
        ORDER BY created_at DESC, id DESC LIMIT ?`).all(caller.workspaceId, limit);
    } else {
      // Developer own runs, matched in SQL (actor id, with the
      // legacy created_by device fallback) so the limit applies to
      // own runs only, never to other developers' newer runs.
      rows = db.prepare(`SELECT * FROM security_test_runs
        WHERE workspace_id = ? AND (
          (actor_id = ? AND actor_role = 'developer')
          OR actor_device_id = ? OR created_by = ?)
        ORDER BY created_at DESC, id DESC LIMIT ?`)
        .all(caller.workspaceId, caller.actorId, caller.actorDeviceId,
          `device:${caller.actorDeviceId}`, limit);
    }
    return rows;
  }
  function securityTestLimit(query, fallback, max) {
    const raw = query.get('limit');
    if (raw === null) return fallback;
    const n = Number(raw);
    if (!Number.isInteger(n) || n < 1 || n > max) {
      throw err(400, 'VALIDATION', `limit must be an integer between 1 and ${max}`);
    }
    return n;
  }
  function getSecurityTestRun(ctx, runId) {
    const caller = securityTestCaller(ctx, null);
    const row = db.prepare('SELECT * FROM security_test_runs WHERE id = ?').get(runId);
    if (!row) throw notFound();
    if (!securityTestRunVisible(row, caller)) {
      // Cross-workspace with a workspace key: same 404, guard-alerted
      // (no existence oracle), as before.
      if (ctx.auth.workspace && row.workspace_id
        && row.workspace_id !== ctx.auth.workspace.id) {
        guard.assertWorkspaceScope(ctx.auth, row.workspace_id, 'security test run');
      }
      throw notFound();
    }
    return row;
  }
  function auditSecurityTest(row, action, detail) {
    auditOperator(row.created_by || row.actor_id || 'security-test',
      action, row.id, detail);
  }
  function executeSecurityTestRun(runId, job) {
    let done = 0;
    const onResult = (r) => {
      done += 1;
      try {
        db.prepare(`INSERT INTO security_test_results
          (run_id, check_id, category, title, status, severity, level, evidence, remediation, engine_json, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
          .run(runId, r.checkId, r.category, r.title, r.status, r.severity,
            r.level, r.evidence, r.remediation || null,
            r.engineStats ? JSON.stringify(r.engineStats) : null, nowIso());
        // Progress total may grow (e.g. external-engine findings
        // beyond the planned estimate); it never shrinks mid-run.
        db.prepare(`UPDATE security_test_runs SET progress_done = ?,
          progress_total = MAX(progress_total, ?) WHERE id = ?`)
          .run(done, done, runId);
      } catch { /* backend closing mid-run: nothing else to do */ }
    };
    const onPhase = (phase, info = {}) => {
      try {
        if (info && Number.isInteger(info.plannedTotal)) {
          db.prepare(`UPDATE security_test_runs SET phase = ?,
            progress_total = MAX(progress_total, ?) WHERE id = ?`)
            .run(String(phase).slice(0, 64), info.plannedTotal, runId);
        } else {
          db.prepare('UPDATE security_test_runs SET phase = ? WHERE id = ?')
            .run(String(phase).slice(0, 64), runId);
        }
      } catch { /* backend closing mid-run */ }
    };
    (async () => {
      try {
        let requestsMade = null;
        let results;
        if (job.targetType === 'url') {
          const out = await runUrlSecurityTest({
            url: job.url, profile: job.profile,
            allowLocal: job.allowLocal, onResult, onPhase,
            testAccounts: job.testAccounts || [],
            engineOptions: job.engineOptions || {},
          });
          results = out.results;
          requestsMade = out.requestsMade;
        } else {
          if (job.repoFetch) {
            onPhase('fetching-repo');
            const fetched = await fetchGithubRepoFiles(job.repoFetch.repo, {
              token: job.repoFetch.token || null,
              branch: job.repoFetch.branch || null,
              apiBase: config.githubApiBase,
            });
            job.files = fetched.files;
            job.coverage = fetched.coverage || null;
            job.repoFetch.token = '';
          }
          results = await runGithubSecurityTest(job.files, {
            onResult, onPhase, allowLocal: job.allowLocal,
            coverage: job.coverage || null,
          });
          job.files = null; // contents live only for the scan
        }
        // Final invariant: progress_done == results == progress_total.
        const counts = securityTestCounts(results);
        db.prepare(`UPDATE security_test_runs SET status = 'complete',
          progress_done = ?, progress_total = ?, counts_json = ?,
          requests_made = ?, completed_at = ? WHERE id = ?`)
          .run(done, done, JSON.stringify(counts),
            requestsMade, nowIso(), runId);
        const row = db.prepare('SELECT * FROM security_test_runs WHERE id = ?').get(runId);
        if (row) {
          auditSecurityTest(row, 'security_test.complete',
            `${row.target_type} ${row.target} vulnerability ${counts.vulnerability} `
            + `blocked ${counts.blocked} inconclusive ${counts.inconclusive} `
            + `manual ${counts.manual} library-evidence ${counts.libraryEvidence} `
            + `total-checks ${counts.totalChecks}${counts.totalIsMinimum ? ' (minimum)' : ''}`);
        }
      } catch (e) {
        try {
          // Scrub any test-account password out of the error text
          // before it is stored or audited (defence in depth: the
          // runner's own errors never carry credentials).
          let message = String((e && e.message) || 'security test failed');
          for (const account of job.testAccounts || []) {
            if (account && account.password) {
              message = message.split(account.password).join('[redacted]');
            }
          }
          if (job.repoFetch && job.repoFetch.token) {
            message = message.split(job.repoFetch.token).join('[redacted]');
          }
          message = message.slice(0, 300);
          const counts = securityTestCountsFromDb(runId);
          db.prepare(`UPDATE security_test_runs SET status = 'failed',
            progress_done = ?, progress_total = ?, counts_json = ?,
            error = ?, completed_at = ? WHERE id = ?`)
            .run(done, done, JSON.stringify(counts), message, nowIso(), runId);
          const row = db.prepare('SELECT * FROM security_test_runs WHERE id = ?').get(runId);
          if (row) {
            auditSecurityTest(row, 'security_test.failed',
              `${row.target_type} ${row.target} error: ${message}`);
          }
        } catch { /* backend closing mid-run */ }
      } finally {
        // Test-account credentials: job memory only, cleared here
        // and in the runner; never persisted anywhere.
        if (Array.isArray(job.testAccounts)) {
          for (const account of job.testAccounts) {
            if (account && typeof account === 'object') account.password = '';
          }
        }
        job.testAccounts = null;
        if (job.repoFetch) job.repoFetch.token = '';
        job.repoFetch = null;
        job.files = null;
      }
    })();
  }

  route('POST', '/api/security-test/runs', async (ctx) => {
    const { auth, body } = ctx;
    const wantedWorkspaceId = body.workspaceId === undefined || body.workspaceId === null
      ? null : reqStr(body, 'workspaceId', 128);
    const caller = securityTestCaller(ctx, wantedWorkspaceId);
    if (body.authorized !== true) {
      throw err(400, 'AUTHORIZATION_REQUIRED',
        'authorized:true is required: only test targets you own or are authorised to test');
    }
    for (const field of ['token', 'accessToken', 'apiKey']) {
      if (body[field] !== undefined) {
        throw err(400, 'VALIDATION',
          'never send a GitHub token to this backend; Desktop fetches files with its own connection and posts the files');
      }
    }
    // githubToken: operator repo-fetch runs only (validated in the
    // github branch below); refused with Desktop-supplied files.
    if (body.githubToken !== undefined
      && (typeof body.githubToken !== 'string' || !body.githubToken
        || body.githubToken.length > 512)) {
      throw err(400, 'VALIDATION', 'githubToken must be a string within the size cap');
    }
    const targetType = reqStr(body, 'targetType', 16);
    if (!['url', 'github'].includes(targetType)) {
      throw err(400, 'VALIDATION', 'targetType must be "url" or "github"');
    }
    const profile = body.profile === undefined ? 'deep-deterministic' : reqStr(body, 'profile', 32);
    if (!SECURITY_TEST_PROFILES.includes(profile)) {
      throw err(400, 'VALIDATION',
        'Security Test runs the Deep deterministic profile only '
        + '(profile: "deep-deterministic"); Safe baseline and Full '
        + 'deterministic were removed.');
    }
    // testAccounts: deep URL runs only, max 2, exact shape. Held
    // only in job memory; never stored/logged/audited (audit below
    // records targetType + profile only).
    let testAccounts = [];
    if (body.testAccounts !== undefined) {
      if (targetType !== 'url') {
        throw err(400, 'VALIDATION',
          'testAccounts are accepted only for a url target');
      }
      if (!Array.isArray(body.testAccounts) || body.testAccounts.length > 2) {
        throw err(400, 'VALIDATION', 'testAccounts must be an array of at most 2 accounts');
      }
      testAccounts = body.testAccounts.map((account, i) => {
        if (!account || typeof account !== 'object' || Array.isArray(account)
          || Object.keys(account).some((k) => !['label', 'username', 'password', 'loginUrl'].includes(k))
          || typeof account.username !== 'string' || !account.username
          || account.username.length > 128
          || typeof account.password !== 'string' || !account.password
          || account.password.length > 256
          || (account.label !== undefined
            && (typeof account.label !== 'string' || account.label.length > 64
              || /[\u0000-\u001f\u007f]/.test(account.label)))
          || (account.loginUrl !== undefined
            && (typeof account.loginUrl !== 'string' || !account.loginUrl
              || account.loginUrl.length > 2048))) {
          throw err(400, 'VALIDATION',
            'each test account must be {label?, username, password, loginUrl?} within length caps');
        }
        return {
          label: account.label ? account.label.trim() : `account-${i + 1}`,
          username: account.username,
          password: account.password,
          loginUrl: account.loginUrl || null,
        };
      });
    }
    // engineOptions: exposed Nuclei tag/severity filters, sqlmap
    // level/risk/dbms, commix level, ZAP policy, Nmap ports.
    // Normalised (allow-listed) here; invalid values fall back to
    // deep defaults, never passed raw to a shell (execFile argv).
    let engineOptions = {};
    if (body.engineOptions !== undefined) {
      if (targetType !== 'url' || !body.engineOptions
        || typeof body.engineOptions !== 'object' || Array.isArray(body.engineOptions)
        || Object.keys(body.engineOptions).some((k) => ![
          'nucleiTags', 'nucleiExcludeTags', 'nucleiSeverity',
          'sqlmapLevel', 'sqlmapRisk', 'sqlmapDbms', 'commixLevel',
          'maxInjectionParams', 'zapPolicy', 'nmapTopPorts',
        ].includes(k))) {
        throw err(400, 'VALIDATION', 'engineOptions must be an object with known engine option keys (url target only)');
      }
      engineOptions = normalizeEngineOptions(body.engineOptions);
    }
    let job;
    let targetLabel;
    if (targetType === 'url') {
      const rawUrl = reqStr(body, 'url', 2048);
      if (body.allowLocal === true && !config.devMode) {
        throw err(400, 'SSRF_BLOCKED',
          'allowLocal is honoured only in explicit dev mode');
      }
      const allowLocal = config.securityTestAllowLocal
        || (body.allowLocal === true && config.devMode);
      let validated;
      try {
        validated = await validateTargetUrl(rawUrl, { allowLocal });
      } catch (e) {
        if (e instanceof SecurityTestError) throw err(e.status, e.code, e.message);
        throw e;
      }
      // Store origin + path only: a query string can carry secrets
      // and is not needed to identify the run.
      targetLabel = `${validated.url.origin}${validated.url.pathname}`;
      for (const account of testAccounts) {
        if (!account.loginUrl) continue;
        let loginUrl;
        try { loginUrl = new URL(account.loginUrl); } catch {
          throw err(400, 'VALIDATION', 'test account loginUrl must be a valid URL');
        }
        if (!['http:', 'https:'].includes(loginUrl.protocol)
          || loginUrl.username || loginUrl.password
          || loginUrl.origin !== validated.url.origin) {
          throw err(400, 'VALIDATION',
            'test account loginUrl must be same-origin with the target and carry no credentials');
        }
        account.loginUrl = loginUrl.toString();
      }
      job = {
        targetType, url: validated.url.toString(), profile, allowLocal, testAccounts, engineOptions,
      };
    } else {
      let parsedRepo;
      try {
        parsedRepo = parseGithubRepoInput(reqStr(body, 'repo', 512));
      } catch (e) {
        if (e instanceof SecurityTestError) throw err(e.status, e.code, e.message);
        throw e;
      }
      const branch = body.branch === undefined ? parsedRepo.branch
        : reqStr(body, 'branch', 128);
      if (branch !== null && branch !== undefined
        && !/^[A-Za-z0-9._/-]{1,128}$/.test(branch)) {
        throw err(400, 'VALIDATION', 'branch name is not valid');
      }
      targetLabel = parsedRepo.repo;
      if (body.files === undefined) {
        // Backend UI repo fetch: operator only. Public repo needs
        // no token; private repo uses the run-only token (job
        // memory, cleared after, never stored/audited).
        if (caller.actorRole !== 'operator') {
          throw err(403, 'FORBIDDEN',
            'repo fetch is operator-only; Desktop fetches files with its own connection and posts the files');
        }
        job = {
          targetType, profile, allowLocal: config.devMode,
          repoFetch: {
            repo: parsedRepo.repo, branch: branch || null,
            token: body.githubToken || null,
          },
        };
      } else {
        if (body.githubToken !== undefined) {
          throw err(400, 'VALIDATION',
            'never send a GitHub token with supplied files; Desktop fetches files with its own connection');
        }
        const files = body.files;
        if (!Array.isArray(files) || files.length < 1
          || files.length > SECURITY_TEST_LIMITS.maxFiles) {
          throw err(400, 'VALIDATION',
            `files must be an array of 1..${SECURITY_TEST_LIMITS.maxFiles} {path, content} entries fetched by Desktop`);
        }
        let totalBytes = 0;
        for (const file of files) {
          if (!file || typeof file !== 'object' || Array.isArray(file)
            || Object.keys(file).some((k) => !['path', 'content'].includes(k))
            || typeof file.path !== 'string' || !file.path
            || file.path.length > SECURITY_TEST_LIMITS.maxPathChars
            || file.path.startsWith('/') || file.path.split('/').includes('..')
            || typeof file.content !== 'string'
            || Buffer.byteLength(file.content) > (isLockfilePath(file.path)
              ? SECURITY_TEST_LIMITS.maxLockfileBytes
              : SECURITY_TEST_LIMITS.maxFileBytes)) {
            throw err(400, 'VALIDATION',
              'each file must be {path, content} with a relative path and content within the size cap');
          }
          totalBytes += Buffer.byteLength(file.content);
        }
        if (totalBytes > SECURITY_TEST_LIMITS.maxTotalFileBytes) {
          throw err(400, 'VALIDATION', 'files exceed the total size cap for one scan');
        }
        job = { targetType, files, profile, allowLocal: config.devMode };
      }
    }
    const runId = randomToken('sectest_');
    const createdAt = nowIso();
    // Source identity of the start request: ctx.clientIp is the
    // proxy-aware client IP (X-Forwarded-For honoured only from a
    // configured trusted proxy, first untrusted hop wins — see
    // clientInfo), so a caller cannot spoof it with its own header.
    const userAgent = String(ctx.req.headers['user-agent'] || '')
      .replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, 256) || null;
    db.prepare(`INSERT INTO security_test_runs
      (id, workspace_id, target_type, target, profile, status,
       progress_done, progress_total, created_by, actor_id, actor_name,
       actor_role, actor_device_id, source_ip, user_agent,
       created_at, started_at)
      VALUES (?, ?, ?, ?, ?, 'running', 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(runId, caller.workspaceId, targetType, targetLabel, profile,
        securityTestPlannedTotal(targetType, profile), caller.createdBy,
        caller.actorId, caller.actorName, caller.actorRole,
        caller.actorDeviceId, ctx.clientIp || null, userAgent,
        createdAt, createdAt);
    // Audit detail: who/where/what only — never test-account
    // credentials, file contents or the target query string.
    auditOperator(caller.createdBy, 'security_test.start', runId,
      `ws ${caller.workspaceId || '-'} ${caller.actorRole}:${caller.actorId} `
      + `${targetType} ${targetLabel} ${profile} from ${ctx.clientIp || 'unknown'}`);
    setImmediate(() => executeSecurityTestRun(runId, job));
    const row = db.prepare('SELECT * FROM security_test_runs WHERE id = ?').get(runId);
    return { status: 202, body: { run: securityTestRunView(row) } };
  });

  route('GET', '/api/security-test/runs', (ctx) => {
    const caller = securityTestCaller(ctx, ctx.query.get('workspaceId') || null);
    const rows = listSecurityTestRuns(caller, securityTestLimit(ctx.query, 100, 500));
    return { status: 200, body: { runs: rows.map(securityTestRunView) } };
  });

  // Export the run log in exactly the caller's list scope
  // (operator all / ip_admin+senior workspace / developer own):
  // ?format=json (default) or ?format=csv, ?limit= up to 1000,
  // operator may add ?workspaceId=. Run rows only (who ran what,
  // when, counts) — never results evidence or credentials.
  route('GET', '/api/security-test/runs/export', (ctx) => {
    const caller = securityTestCaller(ctx, ctx.query.get('workspaceId') || null);
    const format = (ctx.query.get('format') || 'json').toLowerCase();
    if (!['json', 'csv'].includes(format)) {
      throw err(400, 'VALIDATION', 'format must be json or csv');
    }
    const rows = listSecurityTestRuns(caller, securityTestLimit(ctx.query, 1000, 1000));
    const runs = rows.map(securityTestRunView);
    if (format === 'json') {
      return {
        status: 200,
        body: { exportedAt: nowIso(), scope: caller.scope, runs },
      };
    }
    const columns = [
      ['id', (r) => r.id], ['workspace_id', (r) => r.workspaceId],
      ['actor_id', (r) => r.actorId], ['actor_name', (r) => r.actorName],
      ['actor_role', (r) => r.actorRole],
      ['actor_device_id', (r) => r.actorDeviceId],
      ['created_by', (r) => r.createdBy],
      ['source_ip', (r) => r.sourceIp], ['user_agent', (r) => r.userAgent],
      ['target_type', (r) => r.targetType], ['target', (r) => r.target],
      ['profile', (r) => r.profile], ['status', (r) => r.status],
      ['started_at', (r) => r.startedAt], ['completed_at', (r) => r.completedAt],
      ['requests_made', (r) => r.requestsMade],
      ['vulnerability', (r) => r.counts.vulnerability],
      ['blocked', (r) => r.counts.blocked],
      ['inconclusive', (r) => r.counts.inconclusive],
      ['manual', (r) => r.counts.manual],
      ['library_evidence', (r) => r.counts.libraryEvidence],
      ['total', (r) => r.counts.total],
      ['built_in_checks', (r) => r.counts.builtInChecks],
      ['engine_checks_run', (r) => r.counts.engineChecksRun],
      ['engine_matched', (r) => r.counts.engineMatched],
      ['engine_blocked', (r) => r.counts.engineBlocked],
      ['total_checks', (r) => r.counts.totalChecks],
      ['total_is_minimum', (r) => r.counts.totalIsMinimum],
      ['error', (r) => r.error],
    ];
    const cell = (v) => {
      if (v === null || v === undefined) return '';
      let text = String(v);
      // Spreadsheet formula-injection guard for text cells.
      if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
      return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
    };
    const csv = [columns.map(([name]) => name).join(',')]
      .concat(runs.map((r) => columns.map(([, get]) => cell(get(r))).join(',')))
      .join('\n') + '\n';
    return {
      status: 200, raw: csv,
      contentType: 'text/csv; charset=utf-8',
      headers: {
        'content-disposition': 'attachment; filename="security-test-runs.csv"',
      },
    };
  });

  route('GET', '/api/security-test/runs/:id', (ctx) => {
    const { params } = ctx;
    const row = getSecurityTestRun(ctx, params.id);
    const results = db.prepare(
      'SELECT * FROM security_test_results WHERE run_id = ? ORDER BY id',
    ).all(row.id).map(securityTestResultView);
    return { status: 200, body: { run: securityTestRunView(row), results } };
  });

  route('GET', '/api/security-test/runs/:id/report', (ctx) => {
    const { params } = ctx;
    const row = getSecurityTestRun(ctx, params.id);
    const results = db.prepare(
      'SELECT * FROM security_test_results WHERE run_id = ? ORDER BY id',
    ).all(row.id).map(securityTestResultView);
    return {
      status: 200,
      body: {
        runId: row.id, format: 'markdown',
        markdown: buildMarkdownReport(securityTestRunView(row), results),
      },
    };
  });


  guard.coverage = assertRouteCoverage(routes);

  // ---------- HTTP plumbing ----------
  const indexHtmlPath = path.join(__dirname, '..', 'public', 'index.html');

  // Client identity behind a reverse proxy: X-Forwarded-For/Proto are
  // honoured only when the immediate peer is a configured trusted
  // proxy, and the client is the first untrusted hop from the right,
  // so a client cannot spoof its source by sending its own header.
  function clientInfo(req) {
    const peer = normaliseIp(req.socket.remoteAddress || 'unknown');
    let clientIp = peer;
    let proto = 'http';
    if (isTrustedProxy(config.trustProxy, peer)) {
      const xff = String(req.headers['x-forwarded-for'] || '')
        .split(',').map((s) => normaliseIp(s.trim())).filter(Boolean);
      if (xff.length && xff.every((ip) => net.isIP(ip))) {
        let candidate = xff[0];
        for (let i = xff.length - 1; i >= 0; i -= 1) {
          if (!isTrustedProxy(config.trustProxy, xff[i])) { candidate = xff[i]; break; }
          candidate = xff[i];
        }
        clientIp = candidate;
      }
      const xfp = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
      if (xfp === 'https' || xfp === 'http') proto = xfp;
    }
    return { peer, clientIp, proto, sourceKey: `ip:${clientIp}` };
  }
  function secureHeaders(info, contentType) {
    const headers = {
      'content-type': contentType,
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      'referrer-policy': 'no-referrer',
      'permissions-policy': 'camera=(), microphone=(), geolocation=()',
      'cross-origin-resource-policy': 'same-origin',
      'cache-control': 'no-store',
    };
    // HSTS only when the request actually arrived over HTTPS (via the
    // trusted TLS-terminating proxy); sending it over plain HTTP would
    // be ignored by browsers and misleading in local testing.
    if (info && info.proto === 'https') {
      headers['strict-transport-security'] = 'max-age=31536000; includeSubDomains';
    }
    return headers;
  }
  function sendJson(res, status, body, info) {
    res.writeHead(status, {
      ...secureHeaders(info, 'application/json; charset=utf-8'),
      'content-security-policy': "default-src 'none'; frame-ancestors 'none'",
    });
    res.end(JSON.stringify(body));
  }
  function sendError(res, e, info) {
    if (e instanceof ApiError || e instanceof GuardViolation) {
      const error = { code: e.code, message: e.message };
      if (e.rule) error.rule = e.rule;
      sendJson(res, e.status, { error }, info);
    } else {
      console.error('internal error:', e && e.message);
      sendJson(res, 500, { error: { code: 'INTERNAL', message: 'internal error' } }, info);
    }
  }

  const server = http.createServer(async (req, res) => {
    const info = clientInfo(req);
    try {
      const url = new URL(req.url, 'http://localhost');
      const pathname = decodeURIComponent(url.pathname);
      if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        const html = fs.readFileSync(indexHtmlPath, 'utf8');
        res.writeHead(200, {
          ...secureHeaders(info, 'text/html; charset=utf-8'),
          'content-security-policy': "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
        });
        res.end(html);
        return;
      }
      if (pathname === '/favicon.ico') {
        res.writeHead(204, secureHeaders(info, 'image/x-icon'));
        res.end();
        return;
      }

      let body = {};
      let rawBody = '';
      if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
        const chunks = [];
        let size = 0;
        const isFetchPacket = req.method === 'POST'
          && /^\/api\/fetch-requests\/[^/]+\/packet$/.test(pathname);
        const bodyLimit = (req.method === 'POST' && pathname === '/api/submissions')
          ? Math.max(config.bodyLimitBytes, SUBMISSION_BODY_LIMIT_BYTES)
          : isFetchPacket
            ? Math.max(config.bodyLimitBytes, FETCH_BODY_LIMIT_BYTES)
          : (req.method === 'POST' && pathname === '/api/security-test/runs')
            ? Math.max(config.bodyLimitBytes,
              SECURITY_TEST_LIMITS.maxTotalFileBytes + 65536)
            : config.bodyLimitBytes;
        for await (const chunk of req) {
          size += chunk.length;
          if (size > bodyLimit) throw err(413, 'BODY_TOO_LARGE', 'request body too large');
          chunks.push(chunk);
        }
        rawBody = Buffer.concat(chunks).toString('utf8');
        const raw = rawBody.trim();
        if (raw) {
          try { body = JSON.parse(raw); } catch { throw err(400, 'INVALID_JSON', 'request body must be JSON'); }
          if (!body || typeof body !== 'object' || Array.isArray(body)) {
            throw err(400, 'VALIDATION', 'request body must be a JSON object');
          }
        }
        validatePayloadShape(body, {
          allowSubmissionPacket: (req.method === 'POST' && pathname === '/api/submissions')
            || isFetchPacket,
          allowSecurityTest: req.method === 'POST' && pathname === '/api/security-test/runs',
          allowTopLevelCode: pathname === '/api/pairing/redeem'
            ? /^[A-Za-z0-9][A-Za-z0-9- ]{10,18}$/
            : pathname === '/api/tokens/verify-code' ? /^\d{6}$/ : null,
        });
      }

      const auth = resolveAuth(req);
      const sourceKey = info.sourceKey;
      if (pathname.startsWith('/api/')) {
        guard.checkCanary({ bearerToken: bearer(req), body, sourceKey });
        guard.checkSourceLock(sourceKey, auth);
        const who = auth.workspace ? `ws:${auth.workspace.id}`
          : auth.operator ? `op:${auth.operator.id}`
            : sourceKey;
        guard.rateLimit(who, {
          workspaceId: auth.workspace ? auth.workspace.id : SYSTEM_WORKSPACE,
        });
      }

      for (const r of routes) {
        if (r.method !== req.method) continue;
        const match = pathname.match(r.regex);
        if (!match) continue;
        const params = {};
        r.keys.forEach((key, i) => { params[key] = decodeURIComponent(match[i + 1]); });
        const entry = ROUTE_REGISTRY.find(
          (e) => e.method === r.method && e.pattern === r.pattern);
        guard.checkRoute(entry, auth, req);
        guard.checkNoNegativeAmounts(body, {
          workspaceId: auth.workspace ? auth.workspace.id : SYSTEM_WORKSPACE,
        });
        const result = await r.handler({
          req, auth, body, params, query: url.searchParams, sourceKey,
          method: req.method, pathWithQuery: pathname + url.search, rawBody,
          clientIp: info.clientIp, proto: info.proto,
        });
        if (result.raw !== undefined) {
          res.writeHead(result.status, {
            ...secureHeaders(info, result.contentType || 'text/plain; charset=utf-8'),
            'content-security-policy': "default-src 'none'; frame-ancestors 'none'",
            ...(result.headers || {}),
          });
          res.end(result.raw);
        } else {
          sendJson(res, result.status, result.body, info);
        }
        return;
      }
      throw err(404, 'NOT_FOUND', 'route not found');
    } catch (e) {
      sendError(res, e, info);
    }
  });

  return {
    server, db, signer, config, guard, purgeRetention,
    // Internal: lets tests drive a run to the failed/audit path
    // without a live target; not reachable over HTTP.
    executeSecurityTestRun,
    listen(port = 0, host = '127.0.0.1') {
      // Dev mode binds loopback only, whatever the caller asked for —
      // except explicit DEV LAN (devMode + devLan, phone-pairing test
      // on the same Wi-Fi), which binds 0.0.0.0. Production uses the
      // caller's host (loopback default, TLS proxy in front).
      const bindHost = config.devMode
        ? (config.devLan ? '0.0.0.0' : '127.0.0.1')
        : host;
      return new Promise((resolve, reject) => {
        const onError = (e) => reject(e);
        server.once('error', onError);
        server.listen(port, bindHost, () => {
          server.removeListener('error', onError);
          resolve(server.address());
        });
      });
    },
    close() {
      if (purgeTimer) clearInterval(purgeTimer);
      return new Promise((resolve) => {
        server.close(() => { try { db.close(); } catch { /* already closed */ } resolve(); });
        if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
      });
    },
  };
}

if (require.main === module) {
  let backend;
  try {
    backend = createBackend();
  } catch (e) {
    console.error(`Pangoline backend refusing to start: ${e.message}`);
    process.exit(1);
  }
  const port = Number(process.env.PORT || 8787);
  // Production binds loopback by default and expects a TLS-terminating
  // reverse proxy in front (see deploy/nginx.conf.example). Set HOST
  // only when the network placement is deliberate. Dev mode is loopback
  // unless DEV LAN was explicitly opted into for a phone test.
  const host = backend.config.devLan
    ? '0.0.0.0'
    : backend.config.devMode ? '127.0.0.1' : (process.env.HOST || '127.0.0.1');
  // Warnings, generated dev password, guard line and listening URLs
  // print only after a successful listen, so a failed start (wrong
  // passphrase, port already in use) never looks like a running
  // backend with usable URLs.
  backend.listen(port, host).then((address) => {
    if (backend.config.devGeneratedAdminPassword) {
      console.warn(`DEV MODE: generated operator password for "${backend.config.adminUser}": ${backend.config.devGeneratedAdminPassword}`);
      console.warn(backend.config.devLan
        ? 'DEV LAN MODE: reachable by anyone on this Wi-Fi, never use for real data. Stop the backend after the phone test.'
        : 'DEV MODE: loopback only, never use for real data. Set PANGOLINE_ADMIN_PASSWORD / PANGOLINE_SIGNER_PASSPHRASE and drop PANGOLINE_DEV_MODE for production.');
    }
    if (backend.config.devLan) {
      console.warn('================================================================');
      console.warn('!!! DEV LAN MODE (PANGOLINE_DEV_MODE=1 + PANGOLINE_DEV_LAN=1) !!!');
      console.warn('!!! The backend is reachable by ANYONE on this Wi-Fi.        !!!');
      console.warn('!!! Local phone-pairing test ONLY: never real data, never    !!!');
      console.warn('!!! public, never port-forward this. Phone and PC must be    !!!');
      console.warn('!!! on the same Wi-Fi. STOP the backend after the test.      !!!');
      console.warn('================================================================');
    } else if (backend.config.devMode) {
      console.warn('DEV MODE (PANGOLINE_DEV_MODE=1): loopback only, generated dev secrets, never for real data.');
      console.warn('Phone on the same Wi-Fi cannot reach loopback; for a local phone-pairing test add PANGOLINE_DEV_LAN=1.');
    }
    if (backend.config.testingFree) {
      console.warn('Testing-free mode is ON (explicit opt-in): licence expiry does not block token delivery.');
    }
    console.log(`Pangoline guard: ${backend.guard.coverage.total} routes covered, `
      + `hard violations enforce, behaviour ${backend.guard.config.behaviourMode}, `
      + 'canary seeded, signed guard config verified.');
    const boundPort = address && address.port ? address.port : port;
    if (backend.config.devLan) {
      console.log(`Backend Admin on this PC: http://127.0.0.1:${boundPort}`);
      const urls = lanUrls(boundPort);
      if (urls.length) {
        for (const url of urls) {
          console.log(`Phone pairing URL (same Wi-Fi, use this in the QR / app): ${url}`);
        }
      } else {
        console.warn('DEV LAN MODE: no private IPv4 address (192.168.x.x / 10.x.x.x / 172.16-31.x.x) '
          + 'found on this PC, so no phone pairing URL could be printed. Check the PC is on Wi-Fi '
          + '(Windows: ipconfig) — the phone cannot use 127.0.0.1, that is the phone itself.');
      }
      console.warn('DEV LAN MODE: stop this backend (Ctrl+C) as soon as the phone test is done.');
    } else {
      console.log(`Backend Admin listening on http://${host}:${boundPort}`);
    }
  }).catch((e) => {
    if (e && e.code === 'EADDRINUSE') {
      console.error(`Pangoline backend refusing to start: port ${port} is already in use. `
        + 'Another backend copy is probably still running; stop it first (Ctrl+C in its window), then start again.');
    } else {
      console.error(`Pangoline backend refusing to start: ${e && e.message ? e.message : e}`);
    }
    process.exit(1);
  });
}

module.exports = {
  createBackend, licenceStateOf, verifyPacket, generateDeviceKeyPair,
  generateDeviceSigningKeyPair, ROUTE_REGISTRY, validatePayloadShape,
  isPrivateIPv4, lanUrls,
};
