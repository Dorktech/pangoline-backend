'use strict';
/**
 * Restore. Stop the backend before restoring over its live data dir.
 *
 * Whole data dir archive (from backup.js --data-dir):
 *   PANGOLINE_BACKUP_PASSPHRASE=... node scripts/restore.js \
 *     --archive /backups/pangoline-<date>.tar.gz.enc --data-dir /data [--force]
 * Verifies the SHA-256 manifest and database integrity before writing,
 * refuses to overwrite existing files without --force, writes 0600.
 *
 * Legacy single-database mode:
 *   node scripts/restore.js <backupPath> [dbPath] [--force]
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const os = require('node:os');
const { DatabaseSync } = require('node:sqlite');
const { readTarGz, decryptArchive } = require('./archive');

const sha256hex = (buf) => crypto.createHash('sha256').update(buf).digest('hex');

function checkDbBuffer(data) {
  const tmp = path.join(os.tmpdir(), `pangoline-restore-check-${process.pid}.db`);
  fs.writeFileSync(tmp, data, { mode: 0o600 });
  try {
    const check = new DatabaseSync(tmp, { readOnly: true });
    try {
      const row = check.prepare('PRAGMA integrity_check').get();
      const result = row && Object.values(row)[0];
      if (result !== 'ok') throw new Error(`backup failed integrity check: ${result}`);
      const tables = check.prepare(
        "SELECT COUNT(*) AS c FROM sqlite_master WHERE type = 'table' AND name = 'workspaces'").get();
      if (!tables || Number(tables.c) !== 1) {
        throw new Error('backup does not look like a backend database (no workspaces table)');
      }
    } finally {
      check.close();
    }
  } finally {
    try { fs.unlinkSync(tmp); } catch { /* already gone */ }
  }
}

function restoreArchive(archivePath, dataDir, force, passphrase) {
  if (!fs.existsSync(archivePath)) {
    console.error(`archive not found: ${archivePath}`);
    process.exit(1);
  }
  let files;
  try {
    files = readTarGz(decryptArchive(fs.readFileSync(archivePath), passphrase));
  } catch (e) {
    console.error(e.message);
    process.exit(1);
  }
  const byName = new Map(files.map((f) => [f.name, f.data]));
  const manifestRaw = byName.get('manifest.json');
  if (!manifestRaw) {
    console.error('archive has no manifest.json; refusing to restore');
    process.exit(1);
  }
  const manifest = JSON.parse(manifestRaw.toString('utf8'));
  for (const [name, meta] of Object.entries(manifest.files)) {
    const data = byName.get(name);
    if (!data || sha256hex(data) !== meta.sha256 || data.length !== meta.size) {
      console.error(`archive member ${name} fails manifest verification; refusing to restore`);
      process.exit(1);
    }
  }
  if (!byName.has('backend.db')) {
    console.error('archive has no backend.db; refusing to restore');
    process.exit(1);
  }
  try {
    checkDbBuffer(byName.get('backend.db'));
  } catch (e) {
    console.error(e.message);
    process.exit(1);
  }
  fs.mkdirSync(dataDir, { recursive: true });
  const targets = [...Object.keys(manifest.files)];
  const existing = targets.filter((name) => fs.existsSync(path.join(dataDir, name)));
  if (existing.length && !force) {
    console.error(`target already has ${existing.join(', ')}; refusing to overwrite without --force: ${dataDir}`);
    process.exit(1);
  }
  for (const name of targets) {
    const target = path.join(dataDir, name);
    fs.writeFileSync(target, byName.get(name), { mode: 0o600 });
    try { fs.chmodSync(target, 0o600); } catch { /* best effort */ }
    for (const suffix of ['-wal', '-shm']) {
      try { fs.unlinkSync(target + suffix); } catch { /* not present */ }
    }
  }
  console.log(`restored: ${archivePath} -> ${dataDir} (${targets.join(', ')})`);
}

function restoreSingleDb(backupPath, dbPath, force) {
  if (!backupPath || !fs.existsSync(backupPath)) {
    console.error('usage: node scripts/restore.js <backupPath> [dbPath] [--force]');
    process.exit(1);
  }
  try {
    checkDbBuffer(fs.readFileSync(backupPath));
  } catch (e) {
    console.error(e.message);
    process.exit(1);
  }
  if (fs.existsSync(dbPath) && !force) {
    console.error(`target already exists, refusing to overwrite without --force: ${dbPath}`);
    process.exit(1);
  }
  fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
  fs.copyFileSync(backupPath, dbPath);
  for (const suffix of ['-wal', '-shm']) {
    try { fs.unlinkSync(dbPath + suffix); } catch { /* not present */ }
  }
  try { fs.chmodSync(dbPath, 0o600); } catch { /* best effort */ }
  console.log(`restored: ${backupPath} -> ${dbPath}`);
}

const args = process.argv.slice(2);
const force = args.includes('--force');
if (args.includes('--archive')) {
  const archivePath = args[args.indexOf('--archive') + 1];
  const dirIdx = args.indexOf('--data-dir');
  const dataDir = dirIdx >= 0 ? args[dirIdx + 1]
    : (process.env.PANGOLINE_DATA_DIR || path.join(__dirname, '..', 'data'));
  restoreArchive(archivePath, dataDir, force, process.env.PANGOLINE_BACKUP_PASSPHRASE || null);
} else {
  const positional = args.filter((a) => a !== '--force');
  restoreSingleDb(positional[0],
    positional[1] || process.env.PANGOLINE_DB_PATH
      || path.join(__dirname, '..', 'data', 'backend.db'),
    force);
}
