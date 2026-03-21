#!/usr/bin/env node
'use strict';

/**
 * hash-password.js
 *
 * Generates ADMIN_PASSWORD_HASH and ENC_SALT for docker-compose.yml.
 * Run this OFFLINE (on your local machine, not in the container).
 *
 * Usage:
 *   node hash-password.js
 *
 * Reads password from stdin (no echo in terminal).
 * Outputs both values ready to paste into docker-compose.yml.
 */

const bcrypt = require('bcryptjs');
const crypto = require('crypto');

process.stderr.write('Enter password: ');
process.stdin.setRawMode && process.stdin.setRawMode(true);

let pw = '';
process.stdin.resume();
process.stdin.setEncoding('utf8');
process.stdin.on('data', (ch) => {
  const c = ch.toString();
  if (c === '\n' || c === '\r' || c === '\u0004') {
    process.stderr.write('\n');
    process.stdin.setRawMode && process.stdin.setRawMode(false);
    if (!pw) {
      console.error('[ERROR] Empty password.');
      process.exit(1);
    }
    const hash = bcrypt.hashSync(pw, 12);
    const salt = crypto.randomBytes(32).toString('hex');
    console.log(`ADMIN_PASSWORD_HASH: "${hash}"`);
    console.log(`ENC_SALT: "${salt}"`);
    process.exit(0);
  } else if (c === '\u0003') {
    process.stderr.write('\n');
    process.exit(130);
  } else if (c === '\u007f' || c === '\b') {
    pw = pw.slice(0, -1);
  } else {
    pw += c;
  }
});
