'use strict';
/**
 * Retention purge from the command line (the server also purges at
 * startup, daily in-process, and via POST /api/admin/retention/purge).
 *   PANGOLINE_RETENTION_DAYS=30 node scripts/purge.js [dbPath]
 * Deletes routing metadata older than the retention window; audit
 * anchors are kept. Security Test runs/results use their own window,
 * PANGOLINE_SECURITY_TEST_RETENTION_DAYS (default 365). See
 * src/retention.js.
 */
const path = require('node:path');
const fs = require('node:fs');
const { DatabaseSync } = require('node:sqlite');
const { purgeRetention } = require('../src/retention');

const dbPath = process.argv[2] || process.env.PANGOLINE_DB_PATH
  || path.join(__dirname, '..', 'data', 'backend.db');
const retentionDays = Number(process.env.PANGOLINE_RETENTION_DAYS || 30);
if (!Number.isInteger(retentionDays) || retentionDays < 1 || retentionDays > 3650) {
  console.error('PANGOLINE_RETENTION_DAYS must be an integer between 1 and 3650');
  process.exit(1);
}
const securityTestRetentionDays = Number(
  process.env.PANGOLINE_SECURITY_TEST_RETENTION_DAYS || 365);
if (!Number.isInteger(securityTestRetentionDays)
  || securityTestRetentionDays < 1 || securityTestRetentionDays > 3650) {
  console.error('PANGOLINE_SECURITY_TEST_RETENTION_DAYS must be an integer between 1 and 3650');
  process.exit(1);
}
if (!fs.existsSync(dbPath)) {
  console.error(`database not found: ${dbPath}`);
  process.exit(1);
}
const db = new DatabaseSync(dbPath);
try {
  const result = purgeRetention(db, retentionDays, Date.now(), { securityTestRetentionDays });
  console.log(JSON.stringify(result, null, 2));
} finally {
  db.close();
}
