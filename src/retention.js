'use strict';
/**
 * Retention purge, shared by the server (startup + daily + operator
 * endpoint) and scripts/purge.js so the two can never drift.
 * Routing metadata is kept for retentionDays, then deleted: signals
 * (including alerts), tokens, acks, expired nonces/sessions/step-ups,
 * alert-dedupe rows and expired guard locks. Audit anchors are kept
 * (hash-chain proof, no activity detail), as is the signal backing a
 * workspace's current emergency state.
 *
 * Security Test runs/results are an audit log of who ran a test, so
 * they have their own, longer window: securityTestRetentionDays
 * (default 365, PANGOLINE_SECURITY_TEST_RETENTION_DAYS), counted from
 * completion (created_at for legacy rows with no completed_at). A run
 * still marked running is never purged, however old, so an in-flight
 * or stuck run is not deleted under the runner. The operator_audit
 * security_test.start/complete/failed entries are not purged here:
 * they are the operator audit log, kept like the other audit rows.
 */
const DAY = 24 * 60 * 60 * 1000;
const DEFAULT_SECURITY_TEST_RETENTION_DAYS = 365;

function purgeRetention(db, retentionDays, nowMs = Date.now(), options = {}) {
  const securityTestRetentionDays = options.securityTestRetentionDays !== undefined
    ? Number(options.securityTestRetentionDays)
    : DEFAULT_SECURITY_TEST_RETENTION_DAYS;
  if (!Number.isInteger(securityTestRetentionDays)
    || securityTestRetentionDays < 1 || securityTestRetentionDays > 3650) {
    throw new Error('PANGOLINE_SECURITY_TEST_RETENTION_DAYS must be an integer between 1 and 3650');
  }
  const cutoff = new Date(nowMs - retentionDays * DAY).toISOString();
  const securityTestCutoff = new Date(
    nowMs - securityTestRetentionDays * DAY).toISOString();
  const nowIso = new Date(nowMs).toISOString();
  const deleted = {};
  const run = (label, sql, ...params) => {
    deleted[label] = Number(db.prepare(sql).run(...params).changes);
  };
  run('signalAcks', `DELETE FROM signal_acks WHERE signal_id IN (
    SELECT id FROM signals WHERE created_at < ?
    AND id NOT IN (SELECT signal_id FROM emergency WHERE signal_id IS NOT NULL))`, cutoff);
  run('signals', `DELETE FROM signals WHERE created_at < ?
    AND id NOT IN (SELECT signal_id FROM emergency WHERE signal_id IS NOT NULL)`, cutoff);
  run('tokens', 'DELETE FROM tokens WHERE created_at < ?', cutoff);
  run('deviceNonces', 'DELETE FROM device_nonces WHERE expires_at <= ?', nowIso);
  run('sessions', 'DELETE FROM sessions WHERE expires_at <= ?', nowIso);
  run('stepups', 'DELETE FROM stepups WHERE expires_at <= ?', nowIso);
  // guard_alert_dedupe / guard_locks are created by the guard; a purge
  // script run against a fresh DB may not have them yet.
  const hasTable = (name) => Boolean(db.prepare(
    "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?").get(name));
  // Pairing codes are short-lived credentials (hash only); purge the
  // records with the rest of the routing metadata. Grants are current
  // configuration, not activity, and are kept until revoked/deleted.
  if (hasTable('pairing_redemptions') && hasTable('pairing_codes')) {
    run('pairingRedemptions', `DELETE FROM pairing_redemptions
      WHERE pairing_id IN (SELECT id FROM pairing_codes WHERE created_at < ?)`, cutoff);
  }
  if (hasTable('pairing_codes')) {
    run('pairingCodes', 'DELETE FROM pairing_codes WHERE created_at < ?', cutoff);
  }
  // Submission packets are ciphertext-only relay state; they purge
  // with the signals that routed them, same window.
  // Activity rows (including device_online heartbeat entries) are
  // hash-only routing metadata and purge on the same window.
  if (hasTable('activity')) {
    run('activity', 'DELETE FROM activity WHERE created_at < ?', cutoff);
  }
  if (hasTable('submission_packets')) {
    run('submissionPackets', 'DELETE FROM submission_packets WHERE created_at < ?', cutoff);
  }
  if (hasTable('fetch_requests')) {
    run('fetchRequests', 'DELETE FROM fetch_requests WHERE created_at < ?', cutoff);
  }
  if (hasTable('code_locks')) {
    run('codeLocks', 'DELETE FROM code_locks WHERE locked_until <= ?', nowIso);
  }
  // Security Test runs/results: own window (see header). Results go
  // with their run; running runs are exempt.
  if (hasTable('security_test_results') && hasTable('security_test_runs')) {
    const expiredRuns = `SELECT id FROM security_test_runs
      WHERE status != 'running'
        AND COALESCE(completed_at, created_at) < ?`;
    run('securityTestResults',
      `DELETE FROM security_test_results WHERE run_id IN (${expiredRuns})`,
      securityTestCutoff);
    run('securityTestRuns',
      `DELETE FROM security_test_runs WHERE id IN (${expiredRuns})`,
      securityTestCutoff);
  }
  if (hasTable('guard_alert_dedupe')) {
    run('alertDedupe', 'DELETE FROM guard_alert_dedupe WHERE last_alert_at < ?',
      new Date(nowMs - DAY).toISOString());
  }
  if (hasTable('guard_locks')) {
    run('guardLocks', 'DELETE FROM guard_locks WHERE locked_until <= ?', nowIso);
  }
  return {
    cutoff, retentionDays, securityTestCutoff, securityTestRetentionDays, deleted,
  };
}

module.exports = { purgeRetention, DEFAULT_SECURITY_TEST_RETENTION_DAYS };
