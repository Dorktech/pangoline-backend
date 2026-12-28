'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const b64url = (buf) => Buffer.from(buf).toString('base64url');
const fromB64url = (s) => Buffer.from(String(s), 'base64url');
const sha256hex = (data) => crypto.createHash('sha256').update(data).digest('hex');
const randomToken = (prefix = '') => prefix + b64url(crypto.randomBytes(32));

function canonical(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
}

// ---- Password hashing (scrypt) ----
function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(String(password), salt, 64);
  return `scrypt$${b64url(salt)}$${b64url(hash)}`;
}
function verifyPassword(password, stored) {
  try {
    const [, salt, hash] = String(stored).split('$');
    const expected = fromB64url(hash);
    const actual = crypto.scryptSync(String(password), fromB64url(salt), expected.length);
    return crypto.timingSafeEqual(actual, expected);
  } catch { return false; }
}

// ---- Signer providers (HSM-ready interface) ----
// The backend signs routine token packets through this interface only.
// SoftwareSigner is the current implementation: an Ed25519 key encrypted
// at rest. Pkcs11Signer is the future HSM path and fails closed until a
// real PKCS#11 module is wired in; it must never silently fall back.
class SignerProvider {
  sign(_claims) { throw new Error('signer not implemented'); }
  publicKeyBase64url() { throw new Error('signer not implemented'); }
  verify(_claims, _signatureB64url) { throw new Error('signer not implemented'); }
}

class Pkcs11Signer extends SignerProvider {
  constructor() { super(); throw new Error('PKCS#11 signer not configured: failing closed'); }
}

class SoftwareSigner extends SignerProvider {
  constructor(privateKey, publicKey) {
    super();
    this.privateKey = privateKey;
    this.publicKey = publicKey;
  }

  static loadOrCreate(dataDir, passphrase) {
    fs.mkdirSync(dataDir, { recursive: true });
    const file = path.join(dataDir, 'signer-key.json');
    if (fs.existsSync(file)) {
      const rec = JSON.parse(fs.readFileSync(file, 'utf8'));
      const key = crypto.scryptSync(String(passphrase), fromB64url(rec.salt), 32);
      const decipher = crypto.createDecipheriv('aes-256-gcm', key, fromB64url(rec.iv));
      decipher.setAuthTag(fromB64url(rec.tag));
      let der;
      try {
        der = Buffer.concat([decipher.update(fromB64url(rec.ciphertext)), decipher.final()]);
      } catch {
        throw new Error('cannot decrypt signer key: wrong PANGOLINE_SIGNER_PASSPHRASE');
      }
      const privateKey = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
      return new SoftwareSigner(privateKey, crypto.createPublicKey(privateKey));
    }
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const der = privateKey.export({ type: 'pkcs8', format: 'der' });
    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);
    const key = crypto.scryptSync(String(passphrase), salt, 32);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const ciphertext = Buffer.concat([cipher.update(der), cipher.final()]);
    const rec = {
      alg: 'Ed25519',
      kdf: 'scrypt',
      cipher: 'AES-256-GCM',
      salt: b64url(salt),
      iv: b64url(iv),
      tag: b64url(cipher.getAuthTag()),
      ciphertext: b64url(ciphertext),
      publicKey: b64url(publicKey.export({ type: 'spki', format: 'der' })),
      createdAt: new Date().toISOString(),
    };
    fs.writeFileSync(file, JSON.stringify(rec, null, 2), { mode: 0o600 });
    try { fs.chmodSync(file, 0o600); } catch { /* best effort on non-POSIX */ }
    return new SoftwareSigner(privateKey, publicKey);
  }

  publicKeyBase64url() {
    return b64url(this.publicKey.export({ type: 'spki', format: 'der' }));
  }

  sign(claims) {
    return b64url(crypto.sign(null, Buffer.from(canonical(claims), 'utf8'), this.privateKey));
  }

  verify(claims, signatureB64url) {
    try {
      return crypto.verify(null, Buffer.from(canonical(claims), 'utf8'), this.publicKey, fromB64url(signatureB64url));
    } catch { return false; }
  }
}

function createSigner(dataDir, passphrase) {
  if (process.env.PANGOLINE_SIGNER === 'pkcs11') return new Pkcs11Signer();
  return SoftwareSigner.loadOrCreate(dataDir, passphrase);
}

// ---- Device keys and token packet encryption (X25519 + HKDF + AES-256-GCM) ----
function generateDeviceKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  return {
    publicKey: b64url(publicKey.export({ type: 'spki', format: 'der' })),
    privateKey: b64url(privateKey.export({ type: 'pkcs8', format: 'der' })),
  };
}

function importDevicePublicKey(value) {
  const s = String(value || '').trim();
  if (s.includes('BEGIN PUBLIC KEY')) return crypto.createPublicKey(s);
  const key = crypto.createPublicKey({ key: fromB64url(s), format: 'der', type: 'spki' });
  if (key.asymmetricKeyType !== 'x25519') throw new Error('device public key must be X25519');
  return key;
}

function importDevicePrivateKey(value) {
  if (value && typeof value === 'object' && value.type === 'private') return value;
  const s = String(value || '').trim();
  if (s.includes('BEGIN PRIVATE KEY')) return crypto.createPrivateKey(s);
  return crypto.createPrivateKey({ key: fromB64url(s), format: 'der', type: 'pkcs8' });
}

function derivePacketKey(sharedSecret, ephemeralPublicDer) {
  return Buffer.from(crypto.hkdfSync('sha256', sharedSecret, ephemeralPublicDer, Buffer.from('token-packet-v1'), 32));
}

function encryptPacketToDevice(devicePublicKeyB64url, payloadObject) {
  const devicePublic = importDevicePublicKey(devicePublicKeyB64url);
  const ephemeral = crypto.generateKeyPairSync('x25519');
  const ephemeralDer = ephemeral.publicKey.export({ type: 'spki', format: 'der' });
  const shared = crypto.diffieHellman({ privateKey: ephemeral.privateKey, publicKey: devicePublic });
  const key = derivePacketKey(shared, ephemeralDer);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([
    cipher.update(Buffer.from(JSON.stringify(payloadObject), 'utf8')),
    cipher.final(),
  ]);
  return {
    alg: 'X25519+HKDF-SHA256+AES-256-GCM',
    ephemeralPublicKey: b64url(ephemeralDer),
    iv: b64url(iv),
    authTag: b64url(cipher.getAuthTag()),
    ciphertext: b64url(ciphertext),
  };
}

// Receiver-side helper: decrypt a token packet with the device private key.
// Returns the sealed payload, normally { claims, signature }.
function verifyPacket(packet, devicePrivateKey) {
  const priv = importDevicePrivateKey(devicePrivateKey);
  const ephemeralDer = fromB64url(packet.ephemeralPublicKey);
  const ephemeralPublic = crypto.createPublicKey({ key: ephemeralDer, format: 'der', type: 'spki' });
  const shared = crypto.diffieHellman({ privateKey: priv, publicKey: ephemeralPublic });
  const key = derivePacketKey(shared, ephemeralDer);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, fromB64url(packet.iv));
  decipher.setAuthTag(fromB64url(packet.authTag));
  const plain = Buffer.concat([decipher.update(fromB64url(packet.ciphertext)), decipher.final()]);
  return JSON.parse(plain.toString('utf8'));
}

// ---- Device identity signing (Ed25519) ----
// Each registered device has two key pairs: X25519 for receiving encrypted
// token packets, and Ed25519 for signing actor/approver requests so the
// backend can derive WHO is acting from the device registration instead of
// trusting a caller-supplied actorId string. The private signing key never
// leaves the device; the backend stores only the public key.
function generateDeviceSigningKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    publicKey: b64url(publicKey.export({ type: 'spki', format: 'der' })),
    privateKey: b64url(privateKey.export({ type: 'pkcs8', format: 'der' })),
  };
}

function importSigningPublicKey(value) {
  const s = String(value || '').trim();
  const key = s.includes('BEGIN PUBLIC KEY')
    ? crypto.createPublicKey(s)
    : crypto.createPublicKey({ key: fromB64url(s), format: 'der', type: 'spki' });
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('signing public key must be Ed25519');
  return key;
}

// Device fingerprint, byte-identical to what the authenticator phone
// shows (Rust core DeviceKeys::fingerprint / KotlinCore.fingerprint):
// SHA-256 of the raw 32-byte Ed25519 public key (not the SPKI DER
// wrapper), first 8 bytes as 16 uppercase hex chars grouped
// XXXX-XXXX-XXXX-XXXX. The IP admin compares this value in Desktop
// Authority against the phone screen before approving a pairing, so
// every backend surface must derive it exactly this way.
function ed25519Fingerprint(signingPublicKey) {
  const der = importSigningPublicKey(signingPublicKey)
    .export({ type: 'spki', format: 'der' });
  const raw = der.subarray(der.length - 32);
  const hex = crypto.createHash('sha256').update(raw).digest('hex')
    .slice(0, 16).toUpperCase();
  return hex.match(/.{4}/g).join('-');
}

// Canonical message a device signs for one request. Clients must reproduce
// this exactly (see README "Client protocol: device-signed requests"):
//   pangoline-device-sig-v1\n<METHOD>\n<path+query>\n<sha256hex(raw body)>\n<nonce>\n<unix seconds>
// Desktop Authority fingerprint shown in the pairing QR (f=<32hex>):
// SHA-256 of the raw 32-byte X25519 public key, first 32 hex chars,
// lowercase. Clients verify this before pinning desktop_public_key.
function x25519Fingerprint(publicKey) {
  const der = importDevicePublicKey(publicKey).export({ type: 'spki', format: 'der' });
  const raw = der.subarray(der.length - 32);
  return crypto.createHash('sha256').update(raw).digest('hex').slice(0, 32);
}

function deviceSignatureMessage({ method, path, rawBody, nonce, timestamp }) {
  return ['pangoline-device-sig-v1', String(method).toUpperCase(), path,
    sha256hex(rawBody || ''), nonce, String(timestamp)].join('\n');
}

function signDeviceRequest(privateKeyB64url, parts) {
  const priv = importDevicePrivateKey(privateKeyB64url);
  return b64url(crypto.sign(null, Buffer.from(deviceSignatureMessage(parts), 'utf8'), priv));
}

function verifyDeviceSignature(signingPublicKey, parts, signatureB64url) {
  try {
    const pub = importSigningPublicKey(signingPublicKey);
    return crypto.verify(null, Buffer.from(deviceSignatureMessage(parts), 'utf8'),
      pub, fromB64url(signatureB64url));
  } catch { return false; }
}

module.exports = {
  b64url, fromB64url, sha256hex, randomToken, canonical,
  hashPassword, verifyPassword,
  SignerProvider, SoftwareSigner, Pkcs11Signer, createSigner,
  generateDeviceKeyPair, importDevicePublicKey, importDevicePrivateKey,
  encryptPacketToDevice, verifyPacket,
  generateDeviceSigningKeyPair, importSigningPublicKey, ed25519Fingerprint, x25519Fingerprint,
  deviceSignatureMessage, signDeviceRequest, verifyDeviceSignature,
};
