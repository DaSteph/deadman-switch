'use strict';

const crypto = require('crypto');

const DATA_DIR = process.env.DATA_DIR || '/data';

// Parse a 32-byte hex-encoded salt from env
function parseSalt(hex) {
  const buf = Buffer.from(hex, 'hex');
  if (buf.length !== 32) {
    throw new Error(`ENC_SALT must be 64 hex chars (32 bytes), got ${hex.length} chars`);
  }
  return buf;
}

// PBKDF2: password + stored salt → 256-bit AES key
// 600k iterations per OWASP 2023 recommendation for SHA-256
function deriveKey(password, salt) {
  return crypto.pbkdf2Sync(password, salt, 600_000, 32, 'sha256');
}

// Encrypt a Buffer → Buffer
// Layout: [12B iv][16B gcm-tag][ciphertext]
function encryptBuffer(plain, key) {
  const iv     = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc    = Buffer.concat([cipher.update(plain), cipher.final()]);
  const tag    = cipher.getAuthTag();
  return Buffer.concat([iv, tag, enc]);
}

// Decrypt a Buffer → Buffer
function decryptBuffer(data, key) {
  const iv  = data.subarray(0, 12);
  const tag = data.subarray(12, 28);
  const enc = data.subarray(28);
  const dec = crypto.createDecipheriv('aes-256-gcm', key, iv);
  dec.setAuthTag(tag);
  return Buffer.concat([dec.update(enc), dec.final()]);
}

module.exports = { DATA_DIR, parseSalt, deriveKey, encryptBuffer, decryptBuffer };
