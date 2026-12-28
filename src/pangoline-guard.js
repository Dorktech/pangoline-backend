'use strict';
/**
 * Pangoline guard for the Pangoline backend itself (dogfooding).
 *
 * The Pangoline library is Python; this backend is Node. This module is
 * therefore a vendored JavaScript implementation of the library rules,
 * not an import of the Python library. Each rule names the library
 * package it mirrors:
 *
 *   pangoline-agent (routes)        route-coverage registry + startup
 *                                   self-check; the actual Python route
 *                                   detector is run against
 *                                   guard-routes.json (see README).
 *   pangoline (canary)              canary workspace key: hash-only
 *                                   registry, use -> 403 + alert +
 *                                   source lock until operator release.
 *   pangoline (code_lock)           one token = one area = one action,
 *                                   TTL cap, no self-approval.
 *   pangoline-algorithm-packs       deterministic invariants on actions
 *                                   (ttl, licence vs delivery, publish
 *                                   only after senior pass, renewal
 *                                   bounds, emergency reason, no
 *                                   negative amount-like fields).
 *   pangoline-alert (unusual_access) auth-failure burst, token-request
 *                                   burst, odd-hours; shadow by default
 *                                   for behaviour, enforce for hard
 *                                   violations. Alerts are recorded as
 *                                   `alert` signals, visible in the
 *                                   Alerts & emergency screen/API.
 *   pangoline-control-plane         emergency release always needs a
 *                                   reason and is never licence-blocked
 *                                   (safety carve-out floor).
 *   pangoline-crypto (release)      guard config is Ed25519-signed with
 *                                   the backend signer and verified at
 *                                   startup; tamper fails closed.
 *
 * Security floors are locked in code: no signed config, however validly
 * signed, can raise the token TTL cap above 900s, allow self-approval,
 * remove the safety carve-out, or put hard violations into shadow mode.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { sha256hex, canonical } = require('./crypto');

const GUARD_CONFIG_FORMAT = 'pangoline-backend-guard-config/1';
// Alert scope when no workspace is known. The server seeds a real
// system workspace row with this id (filtered out of operator lists and
// counts), so guard alerts are never orphaned rows pointing at a
// workspace that does not exist.
const SYSTEM_WORKSPACE = 'pangoline-guard';
// Shared rule vectors: the single source for floors, the canary prefix,
// forbidden payload keys and the invariant list. The Python library is
// checked against the same file by scripts/check-guard-drift.py, so a
// rule changed on only one side fails that check instead of drifting.
const RULE_VECTORS = require('../guard/rule-vectors.json');
const CANARY_PREFIX = RULE_VECTORS.canaryPrefix; // mirrors pangoline.canary CANARY_TOKEN_PREFIX
const SECURITY_FLOORS = Object.freeze({ ...RULE_VECTORS.floors });

const DEFAULT_GUARD_CONFIG = Object.freeze({
  hardMode: 'enforce', // floor: cannot be lowered to shadow
  behaviourMode: 'shadow', // 'shadow' alerts only; 'enforce' also locks/blocks
  maxTokenTtlSec: 900, // floor: cannot exceed 900
  noSelfApproval: true, // floor
  safetyCarveOut: true, // floor
  authFailureBurst: { threshold: 5, windowSec: 300 },
  tokenRequestBurst: { threshold: 20, windowSec: 60 },
  // Equal start/end disables odd-hours (library unusual_access rule).
  oddHours: { start: 0, end: 0, timezone: 'UTC' },
  alertDedupeWindowSec: 60,
  canaryLockSec: 3600,
});

/**
 * Route registry: every route the backend serves, classified
 * public / operator / workspace / safety, with the auth the guard
 * enforces before the handler runs. Startup fails closed if a served
 * route has no entry here, or an entry here is not served.
 * auth: public | credentials | operator | workspace | operator_or_workspace
 *       | device (device-signed, no workspace key; handler verifies the
 *         signature and derives the workspace from the device)
 *       | workspace_or_device (either; handler enforces role rules)
 *       | pairing_code (one-time code is the credential; handler
 *         validates it, single-use, hash-only storage)
 */
const ROUTE_REGISTRY = Object.freeze([
  { method: 'GET', pattern: '/health', classification: 'public', auth: 'public' },
  { method: 'POST', pattern: '/api/admin/login', classification: 'operator', auth: 'credentials' },
  { method: 'POST', pattern: '/api/admin/step-up', classification: 'operator', auth: 'operator' },
  { method: 'POST', pattern: '/api/workspaces', classification: 'operator', auth: 'operator', stepUp: 'workspace.create' },
  // Pangoline-service self-registration (Desktop Authority first run):
  // the Desktop generates its workspace credential locally and sends
  // only its hash, signed by the Desktop device key. No operator
  // password is ever given to an IP admin. Handler verifies the
  // signature against the supplied device key and rate-limits per source.
  { method: 'POST', pattern: '/api/workspaces/register', classification: 'workspace', auth: 'device' },
  { method: 'GET', pattern: '/api/workspaces', classification: 'operator', auth: 'operator' },
  { method: 'POST', pattern: '/api/workspaces/:id/revoke', classification: 'operator', auth: 'operator', stepUp: 'workspace.revoke:<id>' },
  { method: 'POST', pattern: '/api/workspaces/:id/delete-demo', classification: 'operator', auth: 'operator', stepUp: 'workspace.delete-demo:<id>' },
  { method: 'POST', pattern: '/api/workspaces/:id/rotate-key', classification: 'operator', auth: 'operator_or_workspace', safety: true, stepUp: 'workspace.rotate-key:<id> (operator only; workspace self-rotation needs a device signature)' },
  { method: 'GET', pattern: '/api/admin/audit', classification: 'operator', auth: 'operator' },
  { method: 'POST', pattern: '/api/admin/retention/purge', classification: 'operator', auth: 'operator', stepUp: 'retention.purge' },
  { method: 'GET', pattern: '/api/licence/state', classification: 'safety', auth: 'operator_or_workspace', safety: true },
  { method: 'POST', pattern: '/api/licence/renew-request', classification: 'safety', auth: 'workspace', safety: true },
  { method: 'GET', pattern: '/api/licence/renewals', classification: 'safety', auth: 'operator_or_workspace', safety: true },
  { method: 'POST', pattern: '/api/licence/decide', classification: 'operator', auth: 'operator', stepUp: 'licence.decide:<id>' },
  { method: 'POST', pattern: '/api/apps', classification: 'workspace', auth: 'workspace' },
  { method: 'GET', pattern: '/api/apps', classification: 'workspace', auth: 'operator_or_workspace' },
  { method: 'POST', pattern: '/api/devices/register', classification: 'workspace', auth: 'workspace' },
  { method: 'GET', pattern: '/api/devices', classification: 'workspace', auth: 'workspace_or_device' },
  { method: 'POST', pattern: '/api/devices/:id/revoke', classification: 'safety', auth: 'workspace_or_device', safety: true },
  { method: 'POST', pattern: '/api/pairing-codes', classification: 'workspace', auth: 'workspace_or_device' },
  { method: 'GET', pattern: '/api/pairing/pending', classification: 'workspace', auth: 'workspace_or_device' },
  { method: 'POST', pattern: '/api/pairing/redeem', classification: 'workspace', auth: 'pairing_code' },
  { method: 'GET', pattern: '/api/pairing/:id/status', classification: 'workspace', auth: 'device' },
  { method: 'POST', pattern: '/api/pairing/:id/approve', classification: 'workspace', auth: 'workspace_or_device' },
  { method: 'POST', pattern: '/api/pairing/:id/reject', classification: 'workspace', auth: 'workspace_or_device' },
  { method: 'GET', pattern: '/api/rbac/permissions', classification: 'workspace', auth: 'workspace_or_device' },
  { method: 'GET', pattern: '/api/devices/me/grants', classification: 'workspace', auth: 'device' },
  { method: 'POST', pattern: '/api/devices/me/heartbeat', classification: 'workspace', auth: 'device' },
  { method: 'GET', pattern: '/api/activity', classification: 'workspace', auth: 'workspace_or_device' },
  { method: 'POST', pattern: '/api/grants', classification: 'workspace', auth: 'workspace_or_device' },
  { method: 'DELETE', pattern: '/api/grants', classification: 'workspace', auth: 'workspace_or_device' },
  { method: 'POST', pattern: '/api/devices/:id/repair', classification: 'operator', auth: 'operator', stepUp: 'device.repair:<workspaceId>:<deviceId>' },
  { method: 'POST', pattern: '/api/developers/:id/exit', classification: 'safety', auth: 'workspace_or_device', safety: true },
  { method: 'GET', pattern: '/api/signer/public-key', classification: 'public', auth: 'public' },
  { method: 'POST', pattern: '/api/tokens/request', classification: 'workspace', auth: 'workspace_or_device' },
  { method: 'POST', pattern: '/api/codes/desktop', classification: 'workspace', auth: 'workspace_or_device' },
  { method: 'GET', pattern: '/api/codes/me', classification: 'workspace', auth: 'device' },
  { method: 'GET', pattern: '/api/tokens/desktop-relay/latest', classification: 'workspace', auth: 'device' },
  { method: 'POST', pattern: '/api/tokens/verify-code', classification: 'safety', auth: 'workspace_or_device', safety: true },
  { method: 'POST', pattern: '/api/tokens/verify', classification: 'safety', auth: 'workspace', safety: true },
  { method: 'POST', pattern: '/api/tokens/:hash/revoke', classification: 'safety', auth: 'operator_or_workspace', safety: true },
  { method: 'GET', pattern: '/api/tokens', classification: 'workspace', auth: 'operator_or_workspace', safety: true },
  { method: 'POST', pattern: '/api/signals', classification: 'workspace', auth: 'workspace_or_device' },
  { method: 'GET', pattern: '/api/signals', classification: 'workspace', auth: 'workspace_or_device', safety: true },
  { method: 'GET', pattern: '/api/signals/:id', classification: 'workspace', auth: 'operator_or_workspace', safety: true },
  { method: 'POST', pattern: '/api/signals/:id/ack', classification: 'workspace', auth: 'operator_or_workspace', safety: true },
  { method: 'POST', pattern: '/api/submissions', classification: 'workspace', auth: 'workspace_or_device' },
  { method: 'GET', pattern: '/api/submissions', classification: 'workspace', auth: 'workspace_or_device' },
  { method: 'GET', pattern: '/api/submissions/:submissionId/packet', classification: 'workspace', auth: 'workspace' },
  { method: 'POST', pattern: '/api/submissions/:submissionId/ack', classification: 'workspace', auth: 'workspace' },
  { method: 'GET', pattern: '/api/submissions/:submissionId/status', classification: 'workspace', auth: 'workspace_or_device' },
  { method: 'POST', pattern: '/api/fetch-requests', classification: 'workspace', auth: 'device' },
  { method: 'GET', pattern: '/api/fetch-requests', classification: 'workspace', auth: 'workspace' },
  { method: 'POST', pattern: '/api/fetch-requests/:id/packet', classification: 'workspace', auth: 'workspace' },
  { method: 'GET', pattern: '/api/fetch-requests/:id', classification: 'workspace', auth: 'device' },
  { method: 'POST', pattern: '/api/fetch-requests/:id/ack', classification: 'workspace', auth: 'device' },
  { method: 'POST', pattern: '/api/emergency-lock', classification: 'safety', auth: 'workspace', safety: true },
  { method: 'POST', pattern: '/api/emergency-lock/release', classification: 'safety', auth: 'operator_or_workspace', safety: true, stepUp: 'emergency.release:<workspaceId> (operator only)' },
  { method: 'GET', pattern: '/api/emergency-lock', classification: 'safety', auth: 'operator_or_workspace', safety: true },
  { method: 'GET', pattern: '/api/emergency-lock/state', classification: 'safety', auth: 'operator_or_workspace', safety: true },
  { method: 'POST', pattern: '/api/audit/anchor', classification: 'safety', auth: 'workspace', safety: true },
  { method: 'GET', pattern: '/api/audit/anchors', classification: 'safety', auth: 'operator_or_workspace', safety: true },
  { method: 'GET', pattern: '/api/status', classification: 'operator', auth: 'operator' },
  { method: 'GET', pattern: '/api/settings', classification: 'operator', auth: 'operator' },
  { method: 'GET', pattern: '/api/guard/status', classification: 'operator', auth: 'operator' },
  { method: 'POST', pattern: '/api/security-test/runs', classification: 'workspace', auth: 'workspace_or_device' },
  { method: 'GET', pattern: '/api/security-test/runs', classification: 'workspace', auth: 'workspace_or_device' },
  { method: 'GET', pattern: '/api/security-test/runs/export', classification: 'workspace', auth: 'workspace_or_device' },
  { method: 'GET', pattern: '/api/security-test/runs/:id', classification: 'workspace', auth: 'workspace_or_device' },
  { method: 'GET', pattern: '/api/security-test/runs/:id/report', classification: 'workspace', auth: 'workspace_or_device' },
  { method: 'POST', pattern: '/api/guard/locks/release', classification: 'safety', auth: 'operator', safety: true, stepUp: 'guard.lock.release:<source>' },
].map((entry) => Object.freeze(entry)));

class GuardViolation extends Error {
  constructor(status, code, rule, message) {
    super(message);
    this.status = status;
    this.code = code;
    this.rule = rule;
  }
}

function mergeConfig(base, override) {
  if (!override || typeof override !== 'object' || Array.isArray(override)) return { ...base };
  const out = { ...base };
  for (const [key, value] of Object.entries(override)) {
    if (value && typeof value === 'object' && !Array.isArray(value)
      && base[key] && typeof base[key] === 'object') {
      out[key] = mergeConfig(base[key], value);
    } else {
      out[key] = value;
    }
  }
  return out;
}

/** Validate a guard config against the locked security floors. */
function validateGuardConfig(config) {
  const fail = (msg) => { throw new Error(`guard config rejected: ${msg}`); };
  if (!config || typeof config !== 'object' || Array.isArray(config)) fail('config must be an object');
  const known = new Set(Object.keys(DEFAULT_GUARD_CONFIG));
  for (const key of Object.keys(config)) if (!known.has(key)) fail(`unknown option "${key}"`);
  if (config.hardMode !== 'enforce') fail('hardMode is a locked floor and must stay "enforce"');
  if (!['shadow', 'enforce'].includes(config.behaviourMode)) fail('behaviourMode must be shadow or enforce');
  if (!Number.isInteger(config.maxTokenTtlSec) || config.maxTokenTtlSec < 1
    || config.maxTokenTtlSec > SECURITY_FLOORS.maxTokenTtlSec) {
    fail(`maxTokenTtlSec is a locked floor and cannot exceed ${SECURITY_FLOORS.maxTokenTtlSec}`);
  }
  if (config.noSelfApproval !== true) fail('noSelfApproval is a locked floor and cannot be disabled');
  if (config.safetyCarveOut !== true) fail('safetyCarveOut is a locked floor and cannot be disabled');
  for (const section of ['authFailureBurst', 'tokenRequestBurst']) {
    const s = config[section];
    if (!s || !Number.isInteger(s.threshold) || s.threshold < 2
      || !Number.isInteger(s.windowSec) || s.windowSec < 1) {
      fail(`${section} needs integer threshold >= 2 and windowSec >= 1`);
    }
  }
  const odd = config.oddHours;
  if (!odd || !Number.isInteger(odd.start) || odd.start < 0 || odd.start > 23
    || !Number.isInteger(odd.end) || odd.end < 0 || odd.end > 23
    || typeof odd.timezone !== 'string' || !odd.timezone) {
    fail('oddHours needs start/end hours 0-23 and a timezone');
  }
  try {
    new Intl.DateTimeFormat('en-GB', { timeZone: odd.timezone, hour: 'numeric' });
  } catch { fail(`oddHours.timezone "${odd.timezone}" is not a known timezone`); }
  if (!Number.isInteger(config.alertDedupeWindowSec) || config.alertDedupeWindowSec < 0) {
    fail('alertDedupeWindowSec must be a non-negative integer');
  }
  if (!Number.isInteger(config.canaryLockSec) || config.canaryLockSec < 1) {
    fail('canaryLockSec must be a positive integer');
  }
  return config;
}

function signGuardConfig(config, signer) {
  validateGuardConfig(config);
  const doc = { format: GUARD_CONFIG_FORMAT, config };
  return { ...doc, signature: signer.sign(doc) };
}

function verifySignedGuardConfig(doc, signer) {
  if (!doc || doc.format !== GUARD_CONFIG_FORMAT || typeof doc.signature !== 'string') {
    throw new Error('guard config rejected: not a signed guard config document; refusing to start (fail closed)');
  }
  const signed = { format: doc.format, config: doc.config };
  if (!signer.verify(signed, doc.signature)) {
    throw new Error('guard config signature does not verify (tampered config); refusing to start in enforce mode (fail closed)');
  }
  return validateGuardConfig(doc.config);
}

/**
 * Load the signed guard config from disk, seeding a signed default on
 * first run. An explicit in-process override (tests / embedding) is
 * merged over the defaults, floor-validated, signed, and written.
 * A tampered on-disk config refuses startup: fail closed.
 */
function loadGuardConfig({ dataDir, signer, override, configPath }) {
  const file = configPath || path.join(dataDir, 'guard-config.json');
  if (override !== undefined) {
    const config = validateGuardConfig(mergeConfig(DEFAULT_GUARD_CONFIG, override));
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, JSON.stringify(signGuardConfig(config, signer), null, 2), { mode: 0o600 });
    return { config, configPath: file, source: 'override (signed and written)' };
  }
  if (fs.existsSync(file)) {
    let doc;
    try { doc = JSON.parse(fs.readFileSync(file, 'utf8')); } catch {
      throw new Error('guard config is unreadable/corrupt; refusing to start (fail closed)');
    }
    return { config: verifySignedGuardConfig(doc, signer), configPath: file, source: 'signed file, verified at startup' };
  }
  const config = validateGuardConfig(mergeConfig(DEFAULT_GUARD_CONFIG, {}));
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(signGuardConfig(config, signer), null, 2), { mode: 0o600 });
  return { config, configPath: file, source: 'signed default seeded at first startup' };
}

/**
 * Startup self-check (pangoline-agent routes rule): every served route
 * must be classified in the registry with an auth check, and every
 * registry entry must be served. Any gap fails closed at startup, so a
 * new sensitive route cannot ship unguarded by forgetting the registry.
 */
function assertRouteCoverage(servedRoutes, registry = ROUTE_REGISTRY) {
  const key = (r) => `${r.method} ${r.pattern}`;
  const served = new Map(servedRoutes.map((r) => [key(r), r]));
  const registered = new Map(registry.map((r) => [key(r), r]));
  const problems = [];
  for (const k of served.keys()) {
    if (!registered.has(k)) problems.push(`served route ${k} has no guard registry entry`);
  }
  for (const [k, entry] of registered) {
    if (!served.has(k)) problems.push(`guard registry entry ${k} is not served (stale entry)`);
    if (entry.classification !== 'public' && (!entry.auth || entry.auth === 'public')) {
      problems.push(`sensitive route ${k} has no auth check in the guard registry`);
    }
    if (!['public', 'operator', 'workspace', 'safety'].includes(entry.classification)) {
      problems.push(`route ${k} has unknown classification "${entry.classification}"`);
    }
  }
  if (problems.length) {
    throw new Error(`Pangoline guard route coverage failed closed: ${problems.join('; ')}`);
  }
  return {
    total: registry.length,
    byClassification: registry.reduce((acc, r) => {
      acc[r.classification] = (acc[r.classification] || 0) + 1;
      return acc;
    }, {}),
  };
}

/** Route list for the library's Python route detector (generic input). */
function detectorRouteList(registry = ROUTE_REGISTRY) {
  return {
    routes: registry.map((entry) => ({
      method: entry.method,
      path: entry.pattern,
      // The guard dispatch runs pangolineGuard on every route; public
      // routes are deliberately unauthenticated and carry no marker.
      markers: entry.classification === 'public' ? [] : ['pangolineGuard'],
      handler: `${entry.classification}:${entry.auth}`,
    })),
  };
}

const AMOUNT_FIELD_RE = /(amount|price|total|cost|fee|balance|days|ttl|seq|count|quantity|seats)/i;

class PangolineGuard {
  constructor({ db, config, configSource, now, recordAlert, rateLimitPerMinute, dataDir }) {
    this.db = db;
    this.config = config;
    this.configSource = configSource;
    this.now = now;
    this.recordAlert = recordAlert;
    this.rateLimitPerMinute = rateLimitPerMinute;
    this.dataDir = dataDir;
    this.rateBuckets = new Map();
    this.events = new Map(); // behaviour tracking: key -> [timestamps ms]
    this.alertSeen = new Map(); // dedupe: key -> last alert ms
    this.coverage = null;
    this.canary = null;
    db.exec(`
      CREATE TABLE IF NOT EXISTS guard_canaries (
        token_hash TEXT PRIMARY KEY, scope TEXT NOT NULL,
        created_at TEXT NOT NULL, triggered_at TEXT, trigger_source TEXT);
      CREATE TABLE IF NOT EXISTS guard_locks (
        source_key TEXT PRIMARY KEY, scope TEXT NOT NULL, reason TEXT NOT NULL,
        locked_at TEXT NOT NULL, locked_until TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS guard_alert_dedupe (
        dedupe_key_hash TEXT PRIMARY KEY, last_alert_at TEXT NOT NULL);
    `);
    this.seedCanary();
  }

  nowIso() { return new Date(this.now()).toISOString(); }

  // ---- alerts (pangoline-alert) ----
  alert(rule, detail, { workspaceId = SYSTEM_WORKSPACE, severity = 'warning', dedupeKey } = {}) {
    const key = dedupeKey || `${rule}:${workspaceId}`;
    // Dedupe is persisted (hashed key + timestamp only), so a restart or
    // a probing loop cannot flood the alerts table: one alert per key
    // per dedupe window, across restarts.
    const keyHash = sha256hex(key);
    const row = this.db.prepare(
      'SELECT last_alert_at FROM guard_alert_dedupe WHERE dedupe_key_hash = ?').get(keyHash);
    const last = row ? Date.parse(row.last_alert_at) : 0;
    if (this.now() - last < this.config.alertDedupeWindowSec * 1000) return null;
    this.db.prepare(`INSERT INTO guard_alert_dedupe (dedupe_key_hash, last_alert_at)
      VALUES (?, ?) ON CONFLICT(dedupe_key_hash)
      DO UPDATE SET last_alert_at = excluded.last_alert_at`).run(keyHash, this.nowIso());
    return this.recordAlert({
      workspaceId, severity,
      // Same 140-char cap as user free text; details carry no raw IPs or
      // usernames (callers pass hashes), only rule + short context.
      reason: `guard:${rule} ${detail}`.slice(0, 140),
    });
  }

  /** Record an alert, then throw the structured guard error. */
  violate(rule, status, code, message, alertOpts = {}) {
    this.alert(rule, message, { severity: 'high', ...alertOpts });
    throw new GuardViolation(status, code, rule, message);
  }

  // ---- canary (pangoline.canary) ----
  seedCanary() {
    const row = this.db.prepare('SELECT * FROM guard_canaries ORDER BY created_at LIMIT 1').get();
    const keyFile = path.join(this.dataDir, 'canary-key.txt');
    if (row) {
      let value = null;
      try {
        const text = fs.readFileSync(keyFile, 'utf8');
        const match = text.match(/pgl_canary_[A-Za-z0-9_-]+/);
        if (match && sha256hex(match[0]) === row.token_hash) value = match[0];
      } catch { /* decoy value file removed; hash registry still detects use */ }
      this.canary = {
        seeded: true, scope: row.scope, hashPrefix: row.token_hash.slice(0, 12),
        keyFile, value, triggeredAt: row.triggered_at,
      };
      return;
    }
    const value = CANARY_PREFIX + crypto.randomBytes(24).toString('base64url');
    const hash = sha256hex(value);
    this.db.prepare('INSERT INTO guard_canaries (token_hash, scope, created_at) VALUES (?, ?, ?)')
      .run(hash, 'workspace-key', this.nowIso());
    // The decoy value lives only in this 0600 file for the operator to
    // plant (config sample, leaked-credential bait). The database holds
    // only its hash, exactly like the library canary registry.
    fs.writeFileSync(keyFile,
      'Pangoline canary workspace key (decoy). Plant this where a leaked\n'
      + 'credential might be found. It is never a valid key: any use raises\n'
      + 'a Pangoline Alert and locks the source until operator release.\n'
      + `${value}\n`, { mode: 0o600 });
    try { fs.chmodSync(keyFile, 0o600); } catch { /* best effort */ }
    this.canary = {
      seeded: true, scope: 'workspace-key', hashPrefix: hash.slice(0, 12),
      keyFile, value, triggeredAt: null,
    };
  }

  isCanaryValue(value) {
    if (typeof value !== 'string' || !value.startsWith(CANARY_PREFIX)) return false;
    return Boolean(this.db.prepare('SELECT token_hash FROM guard_canaries WHERE token_hash = ?')
      .get(sha256hex(value.trim())));
  }

  bodyContainsCanary(value, depth = 0) {
    if (depth > 12 || value === null || value === undefined) return false;
    if (typeof value === 'string') {
      if (this.isCanaryValue(value)) return true;
      const match = value.match(/pgl_canary_[A-Za-z0-9_-]+/);
      return Boolean(match && this.isCanaryValue(match[0]));
    }
    if (typeof value === 'object') {
      return Object.values(value).some((v) => this.bodyContainsCanary(v, depth + 1));
    }
    return false;
  }

  triggerCanary(sourceKey, where) {
    const until = new Date(this.now() + this.config.canaryLockSec * 1000).toISOString();
    this.db.prepare('UPDATE guard_canaries SET triggered_at = ?, trigger_source = ?')
      .run(this.nowIso(), sourceKey);
    this.db.prepare(`INSERT INTO guard_locks (source_key, scope, reason, locked_at, locked_until)
      VALUES (?, 'canary', ?, ?, ?) ON CONFLICT(source_key) DO UPDATE SET
      reason = excluded.reason, locked_at = excluded.locked_at, locked_until = excluded.locked_until`)
      .run(sourceKey, `canary workspace key used (${where})`, this.nowIso(), until);
    if (this.canary) this.canary.triggeredAt = this.nowIso();
    this.alert('canary.triggered',
      `canary key used via ${where}; source locked (src ${sha256hex(sourceKey).slice(0, 12)})`,
      { severity: 'critical', dedupeKey: `canary:${sourceKey}:${this.now()}` });
    throw new GuardViolation(403, 'CANARY_TRIGGERED', 'canary.triggered',
      'canary credential used; this source is locked pending operator review');
  }

  checkCanary({ bearerToken, body, sourceKey }) {
    if (bearerToken && this.isCanaryValue(bearerToken)) this.triggerCanary(sourceKey, 'authorization header');
    if (body && this.bodyContainsCanary(body)) this.triggerCanary(sourceKey, 'request body');
  }

  // ---- source locks ----
  activeLock(sourceKey) {
    const row = this.db.prepare('SELECT * FROM guard_locks WHERE source_key = ?').get(sourceKey);
    if (!row) return null;
    if (Date.parse(row.locked_until) <= this.now()) {
      this.db.prepare('DELETE FROM guard_locks WHERE source_key = ?').run(sourceKey);
      return null;
    }
    return row;
  }

  checkSourceLock(sourceKey, auth) {
    // Operators are exempt so they can always review alerts and release
    // a lock; a locked source cannot act as a workspace or anonymously.
    if (auth && auth.operator) return;
    const lock = this.activeLock(sourceKey);
    if (lock) {
      throw new GuardViolation(403, 'GUARD_LOCKED', 'canary.source_locked',
        `source is locked (${lock.reason}) until operator release or ${lock.locked_until}`);
    }
  }

  releaseLock(sourceKey) {
    const result = this.db.prepare('DELETE FROM guard_locks WHERE source_key = ?').run(sourceKey);
    return Number(result.changes) > 0;
  }

  listLocks() {
    return this.db.prepare('SELECT * FROM guard_locks ORDER BY locked_at').all()
      .filter((row) => Date.parse(row.locked_until) > this.now())
      .map((row) => ({
        source: row.source_key, scope: row.scope, reason: row.reason,
        lockedAt: row.locked_at, lockedUntil: row.locked_until,
      }));
  }

  // ---- route auth + scope (pangoline-agent routes / IDOR) ----
  checkRoute(entry, auth, req = null) {
    const unauth = (msg) => new GuardViolation(401, 'UNAUTHORISED', 'route.auth', msg);
    // Device-signed routes: the guard checks signature headers are
    // present; the handler verifies the signature, derives the
    // workspace from the device, and enforces role/grant rules.
    const hasDeviceHeaders = Boolean(req && req.headers
      && (req.headers['x-pangoline-device-id'] || req.headers['x-device-id'])
      && req.headers['x-pangoline-signature']);
    switch (entry.auth) {
      case 'public':
      case 'credentials':
      case 'pairing_code': // one-time code validated by the handler
        return;
      case 'operator':
        if (!auth.operator) throw unauth('operator login required');
        return;
      case 'workspace':
        if (!auth.workspace) throw unauth('workspace key required');
        break;
      case 'operator_or_workspace':
        if (!auth.operator && !auth.workspace) throw unauth('authentication required');
        break;
      case 'device':
        if (!hasDeviceHeaders) throw unauth('device-signed request required');
        return;
      case 'workspace_or_device':
        if (!auth.operator && !auth.workspace && !hasDeviceHeaders) {
          throw unauth('workspace key or device-signed request required');
        }
        break;
      default:
        throw new Error(`guard registry entry ${entry.method} ${entry.pattern} has unknown auth "${entry.auth}"`);
    }
    if (auth.workspace && auth.workspace.revoked_at && !entry.safety) {
      throw new GuardViolation(403, 'WORKSPACE_REVOKED', 'route.workspace_revoked', 'workspace is revoked');
    }
  }

  /**
   * IDOR/scope: a workspace key may only act on its own workspace.
   * The response is 404 NOT_FOUND, byte-identical in shape to "does not
   * exist", so a workspace key cannot probe whether another tenant's
   * app/device/signal/token id exists (no existence oracle). The probe
   * is still alerted (persisted dedupe, so probing cannot flood alerts).
   */
  assertWorkspaceScope(auth, targetWorkspaceId, what = 'resource') {
    if (auth.workspace && targetWorkspaceId && targetWorkspaceId !== auth.workspace.id) {
      this.alert('scope.idor', `cross-workspace ${what} access refused (answered 404)`,
        { workspaceId: auth.workspace.id, severity: 'high',
          dedupeKey: `idor:${auth.workspace.id}:${what}:${targetWorkspaceId}` });
      throw new GuardViolation(404, 'NOT_FOUND', undefined, 'not found'); // no rule field: identical to absent
    }
  }

  // ---- rate limit (routed through the guard) ----
  rateLimit(key, { workspaceId = SYSTEM_WORKSPACE } = {}) {
    const windowStart = Math.floor(this.now() / 60000);
    const bucketKey = `${windowStart}:${key}`;
    const count = (this.rateBuckets.get(bucketKey) || 0) + 1;
    this.rateBuckets.set(bucketKey, count);
    if (this.rateBuckets.size > 10000) {
      for (const k of this.rateBuckets.keys()) {
        if (!k.startsWith(`${windowStart}:`)) this.rateBuckets.delete(k);
      }
    }
    if (count > this.rateLimitPerMinute) {
      this.alert('rate_limit.exceeded', `rate limit exceeded (who ${sha256hex(key).slice(0, 12)})`,
        { workspaceId, dedupeKey: `rate:${key}:${windowStart}` });
      throw new GuardViolation(429, 'RATE_LIMITED', 'rate_limit.exceeded', 'rate limit exceeded');
    }
  }

  // ---- algorithm-pack style invariants ----
  checkNoNegativeAmounts(body, { workspaceId = SYSTEM_WORKSPACE } = {}, depth = 0) {
    if (!body || typeof body !== 'object' || depth > 12) return; // payload depth is capped at 12 server-side
    for (const [key, value] of Object.entries(body)) {
      if (typeof value === 'number' && value < 0 && AMOUNT_FIELD_RE.test(key)) {
        this.violate('algorithm_pack.non_negative', 400, 'GUARD_INVARIANT_VIOLATION',
          `field "${key}" must not be negative`, { workspaceId });
      }
      if (value && typeof value === 'object') {
        this.checkNoNegativeAmounts(value, { workspaceId }, depth + 1);
      }
    }
  }

  checkDays(days, field, { workspaceId = SYSTEM_WORKSPACE } = {}) {
    if (!Number.isInteger(days) || days < SECURITY_FLOORS.minRenewalDays
      || days > SECURITY_FLOORS.maxRenewalDays) {
      this.violate('algorithm_pack.renewal_days_bounds', 400, 'VALIDATION',
        `${field} must be an integer between ${SECURITY_FLOORS.minRenewalDays} and ${SECURITY_FLOORS.maxRenewalDays}`,
        { workspaceId });
    }
    return days;
  }

  checkTokenRequest({ ttlSec, area, action, licenceState, safetyAction, testingFree, workspaceId }) {
    const cap = Math.min(this.config.maxTokenTtlSec, SECURITY_FLOORS.maxTokenTtlSec);
    if (!Number.isInteger(ttlSec) || ttlSec < 1 || ttlSec > cap) {
      this.violate('code_lock.token_ttl_cap', 400, 'VALIDATION',
        `ttlSec must be an integer between 1 and ${cap}`, { workspaceId });
    }
    for (const [field, value] of [['area', area], ['action', action]]) {
      if (typeof value !== 'string' || !value.trim() || /[,;|*\s]/.test(value.trim())) {
        this.violate('code_lock.one_area_one_action', 400, 'GUARD_INVARIANT_VIOLATION',
          `one token covers exactly one ${field}; wildcards and lists are refused`, { workspaceId });
      }
    }
    this.checkLicenceDelivery({ licenceState, safetyAction, testingFree, workspaceId, what: 'token delivery' });
  }

  checkLicenceDelivery({ licenceState, safetyAction, testingFree, workspaceId, what }) {
    // Safety carve-out floor: safety actions are never licence-blocked.
    if (safetyAction || testingFree) return;
    if (licenceState === 'expired') {
      this.violate('algorithm_pack.licence_vs_delivery', 403, 'LICENCE_EXPIRED',
        `licence expired; ${what} blocked, safety actions remain available`, { workspaceId });
    }
  }

  checkSignal({ type, approverId, submitterId, hasApprovedSeniorPass, workspaceId }) {
    if ((type === 'senior_pass' || type === 'senior_reject')
      && approverId && submitterId && approverId === submitterId) {
      this.violate('code_lock.no_self_approval', 403, 'SELF_APPROVAL_FORBIDDEN',
        'the submitter cannot approve or reject their own submission', { workspaceId });
    }
    if (type === 'publish' && !hasApprovedSeniorPass) {
      this.violate('algorithm_pack.publish_after_pass', 409, 'NO_SENIOR_PASS',
        'publish requires an approved senior pass for this submission', { workspaceId });
    }
  }

  checkEmergencyReason(reason, { workspaceId = SYSTEM_WORKSPACE } = {}) {
    if (typeof reason !== 'string' || !reason.trim()) {
      this.violate('control_plane.emergency_reason', 400, 'VALIDATION',
        'reason is required for emergency lock/release', { workspaceId });
    }
  }

  // ---- unusual access (pangoline-alert) ----
  recordEvent(key, windowSec) {
    const cutoff = this.now() - windowSec * 1000;
    const list = (this.events.get(key) || []).filter((t) => t > cutoff);
    list.push(this.now());
    this.events.set(key, list);
    return list.length;
  }

  eventCount(key, windowSec) {
    const cutoff = this.now() - windowSec * 1000;
    return (this.events.get(key) || []).filter((t) => t > cutoff).length;
  }

  /** Returns true when behaviour enforcement should lock this source. */
  noteAuthFailure(sourceKey, username) {
    const { threshold, windowSec } = this.config.authFailureBurst;
    const key = `authfail:${sourceKey}:${username || ''}`;
    const count = this.recordEvent(key, windowSec);
    if (count >= threshold) {
      this.alert('unusual_access.auth_failure_burst',
        `${count} failed operator logins for "${username}" from ${sourceKey} within ${windowSec}s `
        + `(behaviour mode: ${this.config.behaviourMode})`,
        { severity: 'high', dedupeKey: `authburst:${key}` });
    }
    return count;
  }

  checkAuthLock(sourceKey, username) {
    if (this.config.behaviourMode !== 'enforce') return; // shadow: alert only
    const { threshold, windowSec } = this.config.authFailureBurst;
    if (this.eventCount(`authfail:${sourceKey}:${username || ''}`, windowSec) >= threshold) {
      throw new GuardViolation(429, 'GUARD_UNUSUAL_ACCESS', 'unusual_access.auth_failure_burst',
        'too many failed logins; temporarily locked by Pangoline unusual-access enforcement');
    }
  }

  noteTokenRequest(workspaceId) {
    const { threshold, windowSec } = this.config.tokenRequestBurst;
    const count = this.recordEvent(`tokenreq:${workspaceId}`, windowSec);
    if (count >= threshold) {
      this.alert('unusual_access.token_request_burst',
        `${count} token requests within ${windowSec}s (threshold ${threshold}; `
        + `behaviour mode: ${this.config.behaviourMode})`,
        { workspaceId, dedupeKey: `tokenburst:${workspaceId}` });
    }
    if (this.config.behaviourMode === 'enforce' && count > threshold * 2) {
      // Library rule: a burst at twice the threshold quarantines.
      this.violate('unusual_access.token_request_burst', 429, 'GUARD_UNUSUAL_ACCESS',
        'token request burst at twice the threshold; quarantined by Pangoline unusual-access enforcement',
        { workspaceId, dedupeKey: `tokenburst-q:${workspaceId}` });
    }
    this.checkOddHours(workspaceId);
    return count;
  }

  checkOddHours(workspaceId) {
    const { start, end, timezone } = this.config.oddHours;
    if (start === end) return; // disabled
    const hour = Number(new Intl.DateTimeFormat('en-GB', {
      timeZone: timezone, hour: 'numeric', hourCycle: 'h23',
    }).format(new Date(this.now())));
    const odd = start < end ? (hour >= start && hour < end) : (hour >= start || hour < end);
    if (!odd) return;
    this.alert('unusual_access.odd_hours',
      `token request at local hour ${hour} (${timezone}), inside configured odd hours ${start}-${end} `
      + `(behaviour mode: ${this.config.behaviourMode})`,
      { workspaceId, dedupeKey: `oddhours:${workspaceId}` });
    if (this.config.behaviourMode === 'enforce') {
      throw new GuardViolation(403, 'GUARD_UNUSUAL_ACCESS', 'unusual_access.odd_hours',
        'token delivery refused during configured odd hours (unusual-access enforcement)');
    }
  }

  status() {
    return {
      protectedBy: 'Pangoline guard (JS implementation of library rules; see README)',
      hardMode: this.config.hardMode,
      behaviourMode: this.config.behaviourMode,
      configSource: this.configSource,
      configHash: sha256hex(canonical(this.config)),
      floors: { ...SECURITY_FLOORS },
      routeCoverage: this.coverage,
      routes: ROUTE_REGISTRY.map((r) => ({
        method: r.method, pattern: r.pattern,
        classification: r.classification, auth: r.auth,
        safety: Boolean(r.safety), stepUp: r.stepUp || null,
      })),
      canary: this.canary ? {
        seeded: true, scope: this.canary.scope,
        hashPrefix: this.canary.hashPrefix, triggeredAt: this.canary.triggeredAt,
      } : { seeded: false },
      locks: this.listLocks(),
      thresholds: {
        authFailureBurst: this.config.authFailureBurst,
        tokenRequestBurst: this.config.tokenRequestBurst,
        oddHours: this.config.oddHours,
      },
    };
  }
}

module.exports = {
  PangolineGuard, GuardViolation, ROUTE_REGISTRY, SECURITY_FLOORS, RULE_VECTORS,
  DEFAULT_GUARD_CONFIG, GUARD_CONFIG_FORMAT, SYSTEM_WORKSPACE,
  validateGuardConfig, signGuardConfig, verifySignedGuardConfig,
  loadGuardConfig, assertRouteCoverage, detectorRouteList,
};
