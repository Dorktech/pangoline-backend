'use strict';
/**
 * Backup.
 *
 * Whole data dir (recommended; this is what a restore needs):
 *   PANGOLINE_BACKUP_PASSPHRASE=... node scripts/backup.js \
 *     --data-dir /data --out /backups/pangoline-<date>.tar.gz.enc
 * Archives backend.db (consistent VACUUM INTO snapshot), signer-key.json,
 * guard-config.json and canary-key.txt with a SHA-256 manifest, gzipped
 * tar, AES-256-GCM encrypted when PANGOLINE_BACKUP_PASSPHRASE is set
 * (strongly recommended; keep the passphrase separate from the backup,
 * and copy the archive offsite). Without a passphrase the archive is
 * plain tar.gz and a warning is printed.
 *
 * Legacy single-database mode (kept for existing drills):
 *   node scripts/backup.js [dbPath] [backupPath]
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const { createTarGz, encryptArchive } = require('./archive');

const DATA_FILES = ['signer-key.json', 'guard-config.json', 'canary-key.txt'];
const sha256hex = (buf) => crypto.createHash('sha256').update(buf).digest('hex');

function snapshotDb(dbPath) {
  const tmp = `${dbPath}.backup-tmp-${process.pid}`;
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    db.exec(`VACUUM INTO '${tmp.replace(/'/g, "''")}'`);
  } finally {
    db.close();
  }
  try {
    return fs.readFileSync(tmp);
  } finally {
    try { fs.unlinkSync(tmp); } catch { /* already gone */ }
  }
}

function backupDataDir(dataDir, outPath, passphrase) {
  const dbPath = path.join(dataDir, 'backend.db');
  if (!fs.existsSync(dbPath)) {
    console.error(`database not found: ${dbPath}`);
    process.exit(1);
  }
  if (fs.existsSync(outPath)) {
    console.error(`backup already exists, refusing to overwrite: ${outPath}`);
    process.exit(1);
  }
  const files = [{ name: 'backend.db', data: snapshotDb(dbPath) }];
  for (const name of DATA_FILES) {
    const file = path.join(dataDir, name);
    if (fs.existsSync(file)) files.push({ name, data: fs.readFileSync(file) });
    else console.warn(`warning: ${name} not present in data dir; restore will seed a fresh one`);
  }
  const manifest = {
    format: 'pangoline-backend-backup/1',
    createdAt: new Date().toISOString(),
    files: Object.fromEntries(files.map((f) => [f.name, {
      sha256: sha256hex(f.data), size: f.data.length,
    }])),
  };
  files.push({ name: 'manifest.json', data: Buffer.from(JSON.stringify(manifest, null, 2)) });
  let archive = createTarGz(files);
  if (passphrase) {
    archive = encryptArchive(archive, passphrase);
  } else {
    console.warn('WARNING: PANGOLINE_BACKUP_PASSPHRASE not set; archive is NOT encrypted. '
      + 'It contains the encrypted signer key and canary decoy: store it like a secret, or set a passphrase.');
  }
  fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
  fs.writeFileSync(outPath, archive, { mode: 0o600 });
  try { fs.chmodSync(outPath, 0o600); } catch { /* best effort */ }
  console.log(`backup written: ${outPath} (${files.length} files, ${passphrase ? 'encrypted' : 'plain'})`);
}

function backupSingleDb(dbPath, backupPath) {
  if (!fs.existsSync(dbPath)) {
    console.error(`database not found: ${dbPath}`);
    process.exit(1);
  }
  fs.mkdirSync(path.dirname(path.resolve(backupPath)), { recursive: true });
  if (fs.existsSync(backupPath)) {
    console.error(`backup already exists, refusing to overwrite: ${backupPath}`);
    process.exit(1);
  }
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    db.exec(`VACUUM INTO '${path.resolve(backupPath).replace(/'/g, "''")}'`);
  } finally {
    db.close();
  }
  try { fs.chmodSync(backupPath, 0o600); } catch { /* best effort */ }
  console.log(`backup written: ${backupPath}`);
  console.warn('note: single-database backup only. Prefer --data-dir so the signer key, '
    + 'guard config and canary are backed up with it.');
}

const args = process.argv.slice(2);
if (args.includes('--data-dir')) {
  const dataDir = args[args.indexOf('--data-dir') + 1];
  const outIdx = args.indexOf('--out');
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const outPath = outIdx >= 0 ? args[outIdx + 1]
    : path.join(dataDir, 'backups', `pangoline-${stamp}.tar.gz${process.env.PANGOLINE_BACKUP_PASSPHRASE ? '.enc' : ''}`);
  if (!dataDir) {
    console.error('usage: node scripts/backup.js --data-dir <dir> --out <archive>');
    process.exit(1);
  }
  backupDataDir(dataDir, outPath, process.env.PANGOLINE_BACKUP_PASSPHRASE || null);
} else {
  const dbPath = args[0] || process.env.PANGOLINE_DB_PATH
    || path.join(__dirname, '..', 'data', 'backend.db');
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const backupPath = args[1]
    || path.join(path.dirname(path.resolve(dbPath)), 'backups', `backend-${stamp}.db`);
  backupSingleDb(dbPath, backupPath);
}
