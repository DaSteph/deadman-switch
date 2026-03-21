#!/usr/bin/env node
'use strict';

/**
 * encrypt-file.js
 *
 * Encrypts any file in the data directory with AES-256-GCM.
 *
 * Usage (via docker exec):
 *   docker exec -e ADMIN_PASSWORD=pw -e ENC_SALT=<hex> deadman node src/encrypt-file.js <filename>
 *
 * Example:
 *   docker exec -e ADMIN_PASSWORD=pw -e ENC_SALT=<hex> deadman node src/encrypt-file.js vault.kdbx
 *   docker exec -e ADMIN_PASSWORD=pw -e ENC_SALT=<hex> deadman node src/encrypt-file.js notes.pdf
 *
 * Reads  : /data/<filename>         (your plain file)
 * Writes : /data/<filename>.enc     (AES-256-GCM encrypted)
 * Deletes: /data/<filename>         (plain file is wiped after encryption)
 */

const crypto = require('crypto');
const fs     = require('fs');
const path   = require('path');
const { DATA_DIR, parseSalt, deriveKey, encryptBuffer } = require('./crypto');

const filename = process.argv[2];
if (!filename) {
  console.error('Usage: node encrypt-file.js <filename>');
  console.error('  e.g. node encrypt-file.js vault.kdbx');
  process.exit(1);
}

// Prevent path traversal
if (filename.includes('/') || filename.includes('\\') || filename === '.' || filename === '..') {
  console.error('[ERROR] Filename must not contain path separators');
  process.exit(1);
}

const password = process.env.ADMIN_PASSWORD;
if (!password) {
  console.error('[ERROR] ADMIN_PASSWORD env variable is required');
  process.exit(1);
}
if (!process.env.ENC_SALT) {
  console.error('[ERROR] ENC_SALT env variable is required (64 hex chars)');
  console.error('        Use the same value as in docker-compose.yml');
  process.exit(1);
}

const srcPath = path.join(DATA_DIR, filename);
const encPath = path.join(DATA_DIR, filename + '.enc');

if (!fs.existsSync(srcPath)) {
  console.error('[ERROR] File not found:', srcPath);
  console.error('        Copy the file to the data directory first.');
  process.exit(1);
}

console.log('[encrypt] Reading', srcPath, '...');
const plain = fs.readFileSync(srcPath);
console.log('[encrypt] File size:', plain.length, 'bytes');

const salt = parseSalt(process.env.ENC_SALT);
const key  = deriveKey(password, salt);
const enc  = encryptBuffer(plain, key);

fs.writeFileSync(encPath, enc, { mode: 0o600 });
console.log('[encrypt] Encrypted file written →', encPath);

// Securely wipe plain file: overwrite with random bytes, then delete
const fd = fs.openSync(srcPath, 'r+');
const rand = Buffer.alloc(plain.length);
crypto.randomFillSync(rand);
fs.writeSync(fd, rand, 0, rand.length, 0);
fs.closeSync(fd);
fs.unlinkSync(srcPath);
console.log('[encrypt] Plain file wiped and removed');
console.log('[encrypt] Done. Restart the app if it is already running.');
