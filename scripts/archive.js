'use strict';
/**
 * Minimal ustar archive + optional AES-256-GCM encryption for whole
 * data-dir backups, Node stdlib only (no tar/openssl dependency, so it
 * works the same in the Alpine image). Encrypted format:
 *   "PGLBKP1\n" + JSON header line {kdf,salt,iv,tag} + "\n" + ciphertext
 * where the plaintext is the gzipped tar. The passphrase comes from the
 * environment and is never written to disk by these scripts.
 */
const crypto = require('node:crypto');
const zlib = require('node:zlib');

const MAGIC = 'PGLBKP1\n';

function tarHeader(name, size) {
  const header = Buffer.alloc(512, 0);
  header.write(name.slice(0, 100), 0, 100, 'utf8');
  header.write('0000600\0', 100, 8, 'ascii'); // mode 0600
  header.write('0000000\0', 108, 8, 'ascii'); // uid
  header.write('0000000\0', 116, 8, 'ascii'); // gid
  header.write(size.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii');
  header.write(Math.floor(Date.now() / 1000).toString(8).padStart(11, '0') + '\0', 136, 12, 'ascii');
  header.write('        ', 148, 8, 'ascii'); // checksum placeholder
  header.write('0', 156, 1, 'ascii'); // regular file
  header.write('ustar\0', 257, 6, 'ascii');
  header.write('00', 263, 2, 'ascii');
  let checksum = 0;
  for (const byte of header) checksum += byte;
  header.write(checksum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii');
  return header;
}

function createTarGz(files) {
  // files: [{ name, data: Buffer }] with flat names only.
  const chunks = [];
  for (const file of files) {
    if (file.name.includes('/') || file.name.includes('\\') || file.name.includes('..')) {
      throw new Error(`refusing non-flat archive member name: ${file.name}`);
    }
    chunks.push(tarHeader(file.name, file.data.length));
    chunks.push(file.data);
    const pad = (512 - (file.data.length % 512)) % 512;
    if (pad) chunks.push(Buffer.alloc(pad, 0));
  }
  chunks.push(Buffer.alloc(1024, 0)); // end-of-archive
  return zlib.gzipSync(Buffer.concat(chunks));
}

function readTarGz(buffer) {
  const tar = zlib.gunzipSync(buffer);
  const files = [];
  let offset = 0;
  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) break;
    const name = header.subarray(0, 100).toString('utf8').replace(/\0.*$/, '');
    const size = parseInt(header.subarray(124, 136).toString('ascii').replace(/\0.*$/, '').trim(), 8);
    if (!name || Number.isNaN(size)) throw new Error('corrupt archive header');
    if (name.includes('/') || name.includes('\\') || name.includes('..')) {
      throw new Error(`refusing non-flat archive member name: ${name}`);
    }
    const data = tar.subarray(offset + 512, offset + 512 + size);
    files.push({ name, data: Buffer.from(data) });
    offset += 512 + Math.ceil(size / 512) * 512;
  }
  return files;
}

function encryptArchive(tarGz, passphrase) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.scryptSync(String(passphrase), salt, 32);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(tarGz), cipher.final()]);
  const header = JSON.stringify({
    kdf: 'scrypt', cipher: 'AES-256-GCM',
    salt: salt.toString('base64url'), iv: iv.toString('base64url'),
    tag: cipher.getAuthTag().toString('base64url'),
  });
  return Buffer.concat([Buffer.from(MAGIC + header + '\n', 'utf8'), ciphertext]);
}

function decryptArchive(buffer, passphrase) {
  const text = buffer.toString('latin1');
  if (!text.startsWith(MAGIC)) return buffer; // plain tar.gz
  if (!passphrase) throw new Error('archive is encrypted; set PANGOLINE_BACKUP_PASSPHRASE');
  const headerEnd = text.indexOf('\n', MAGIC.length);
  const header = JSON.parse(text.slice(MAGIC.length, headerEnd));
  const key = crypto.scryptSync(String(passphrase), Buffer.from(header.salt, 'base64url'), 32);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(header.iv, 'base64url'));
  decipher.setAuthTag(Buffer.from(header.tag, 'base64url'));
  try {
    return Buffer.concat([
      decipher.update(buffer.subarray(headerEnd + 1)), decipher.final(),
    ]);
  } catch {
    throw new Error('cannot decrypt archive: wrong PANGOLINE_BACKUP_PASSPHRASE or corrupt archive');
  }
}

module.exports = { createTarGz, readTarGz, encryptArchive, decryptArchive, MAGIC };
