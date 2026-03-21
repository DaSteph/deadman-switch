'use strict';

const express    = require('express');
const session    = require('express-session');
const nodemailer = require('nodemailer');
const bcrypt     = require('bcryptjs');
const crypto     = require('crypto');
const fs         = require('fs');
const path       = require('path');

const { DATA_DIR, parseSalt, deriveKey, decryptBuffer } = require('./crypto');

// ─── Config ───────────────────────────────────────────────────────────────────
const PORT           = parseInt(process.env.PORT        || '3000');
const WARN_DAYS      = parseInt(process.env.WARN_DAYS   || '60');
const EXPIRE_DAYS    = parseInt(process.env.EXPIRE_DAYS || '90');
const ADMIN_PW_HASH  = process.env.ADMIN_PASSWORD_HASH;
const SESSION_SEC    = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

const SMTP_HOST    = process.env.SMTP_HOST    || '';
const SMTP_PORT    = parseInt(process.env.SMTP_PORT || '587');
const SMTP_USER    = process.env.SMTP_USER    || '';
const SMTP_PASS    = process.env.SMTP_PASS    || '';
const SMTP_FROM    = process.env.SMTP_FROM    || SMTP_USER;
const NOTIFY_OWNER = process.env.NOTIFY_OWNER || '';
const NOTIFY_HEIRS = (process.env.NOTIFY_HEIRS || '')
                       .split(',').map(s => s.trim()).filter(Boolean);
const APP_URL      = process.env.APP_URL || `http://localhost:${PORT}`;

// List all .enc files in data directory
function listEncFiles() {
  try {
    return fs.readdirSync(DATA_DIR).filter(f => f.endsWith('.enc')).sort();
  } catch { return []; }
}

// ─── Guards ───────────────────────────────────────────────────────────────────
if (!ADMIN_PW_HASH) {
  console.error('[FATAL] ADMIN_PASSWORD_HASH is required');
  console.error('        Generate one with: node src/hash-password.js');
  process.exit(1);
}
if (!process.env.ENC_SALT) {
  console.error('[FATAL] ENC_SALT is required (64 hex chars)');
  console.error('        Generate one with: node src/hash-password.js');
  process.exit(1);
}

// Parse encryption salt from env (key is derived at login from user-supplied password)
const ENC_SALT = parseSalt(process.env.ENC_SALT);

// ─── In-memory timer state ────────────────────────────────────────────────────
// Reset = container restart. Simple, tamper-resistant, no DB needed.
const TIMER_START = Date.now();
const mailSent = { warn: false, expire: false };

function timerInfo() {
  const now      = Date.now();
  const elapsed  = now - TIMER_START;
  const expMs    = EXPIRE_DAYS * 864e5;
  const warnMs   = WARN_DAYS   * 864e5;
  const remain   = Math.max(0, expMs - elapsed);
  return {
    elapsed,
    remain,
    remDays:     Math.floor(remain  / 864e5),
    remHours:    Math.floor((remain  % 864e5) / 36e5),
    elapsedDays: Math.floor(elapsed / 864e5),
    pct:         Math.min(100, (elapsed / expMs) * 100),
    expired:     elapsed >= expMs,
    inWarn:      elapsed >= warnMs && elapsed < expMs,
    warnDays:    WARN_DAYS,
    expireDays:  EXPIRE_DAYS,
  };
}

// ─── Email ────────────────────────────────────────────────────────────────────
function makeTransport() {
  if (!SMTP_HOST || !SMTP_USER || !SMTP_PASS) {
    console.warn('[mail] SMTP not fully configured — emails disabled');
    return null;
  }
  return nodemailer.createTransport({
    host: SMTP_HOST,
    port: SMTP_PORT,
    secure: SMTP_PORT === 465,
    auth: { user: SMTP_USER, pass: SMTP_PASS },
  });
}

async function sendMail(to, subject, text) {
  const t = makeTransport();
  if (!t) return;
  const toArr = Array.isArray(to) ? to : [to];
  try {
    await t.sendMail({ from: SMTP_FROM, to: toArr.join(', '), subject, text });
    console.log('[mail] Sent:', subject, '→', toArr.join(', '));
  } catch (e) {
    console.error('[mail] Error:', e.message);
  }
}

async function mailStartup() {
  if (!NOTIFY_OWNER) return;
  const i = timerInfo();
  await sendMail(
    NOTIFY_OWNER,
    '[Deadman] Application started',
    `The deadman switch has been started (or restarted).

Timer settings:
  Warning after: ${i.warnDays} days
  Expires after: ${i.expireDays} days

Dashboard: ${APP_URL}

This message confirms that the container is running.
Restarting the container automatically resets the timer.
If you did not expect this email, check your server.`
  );
}

async function mailWarn() {
  if (!NOTIFY_OWNER) return;
  const i = timerInfo();
  await sendMail(
    NOTIFY_OWNER,
    '[Deadman] WARNING: Timer is expiring',
    `The deadman timer has reached ${i.warnDays} days.

Time remaining: ${i.remDays} days, ${i.remHours} hours

If you are still around, restart the container to reset the timer:

  docker compose restart

If no action is taken, the encrypted files will be released to
your heirs in ${i.remDays} days.

Dashboard: ${APP_URL}`
  );
}

async function mailExpired() {
  const i = timerInfo();

  if (NOTIFY_OWNER) {
    await sendMail(
      NOTIFY_OWNER,
      '[Deadman] Timer expired — files released',
      `The deadman timer has expired after ${i.expireDays} days.

The encrypted files are now available for download after login.
Your heirs have been notified by email.

If this was a mistake, restart the container:
  docker compose restart
This will lock downloads again.`
    );
  }

  if (NOTIFY_HEIRS.length > 0) {
    await sendMail(
      NOTIFY_HEIRS,
      'Important: Access to digital legacy',
      `This message is sent automatically when a predetermined period
has passed without a sign of life.

You are receiving this because you have been designated as an heir
to a digital estate.

What to do now:
1. Open the following URL in your browser: ${APP_URL}
2. Log in with the password that was shared with you.
3. Download the available files.

This message was generated automatically by the deadman switch.`
    );
  }
}

// ─── Scheduler ────────────────────────────────────────────────────────────────
function startScheduler() {
  setInterval(async () => {
    const i = timerInfo();
    if (i.inWarn && !mailSent.warn) {
      await mailWarn();
      mailSent.warn = true;
    }
    if (i.expired && !mailSent.expire) {
      await mailExpired();
      mailSent.expire = true;
    }
  }, 6 * 60 * 60 * 1000);

  console.log('[scheduler] Running (check interval: 6h)');
}

// ─── Brute-force protection ──────────────────────────────────────────────────
// Global (single-user app): doubling delay on each consecutive fail, alert after 5th
const loginFails = { count: 0, nextAllowed: 0, alerted: false, lastFail: 0 };
const FAIL_RESET_MS = 15 * 60 * 1000; // reset counter after 15min of silence

async function mailBruteForce(count) {
  if (!NOTIFY_OWNER) return;
  await sendMail(
    NOTIFY_OWNER,
    '[Deadman] WARNING: Multiple failed login attempts',
    `${count} failed login attempts have been recorded.

If this was not you, someone may be trying to guess the password.
The delay between attempts is automatically doubled.

Dashboard: ${APP_URL}`
  );
}

// ─── Express ──────────────────────────────────────────────────────────────────
const app = express();
app.set('trust proxy', 1);
app.use(express.urlencoded({ extended: false }));
app.use(express.json());
app.use(session({
  secret: SESSION_SEC,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'strict', maxAge: 30 * 60 * 1000 },
}));
app.use(express.static(path.join(__dirname, '..', 'public')));

function auth(req, res, next) {
  if (req.session.authed) return next();
  res.redirect('/');
}

// ─── Routes ───────────────────────────────────────────────────────────────────
app.get('/', (req, res) => {
  if (req.session.authed) return res.redirect('/dashboard');
  res.sendFile(path.join(__dirname, '..', 'public', 'login.html'));
});

app.post('/login', async (req, res) => {
  const now = Date.now();

  // Reset counter after 15min of silence
  if (loginFails.count > 0 && (now - loginFails.lastFail) > FAIL_RESET_MS) {
    loginFails.count = 0;
    loginFails.alerted = false;
  }

  // Reject if still in cooldown
  if (now < loginFails.nextAllowed) {
    return res.redirect('/?err=1');
  }

  const { password } = req.body;
  if (!password) return res.redirect('/?err=1');
  const ok = await bcrypt.compare(password, ADMIN_PW_HASH);

  if (!ok) {
    loginFails.count++;
    loginFails.lastFail = Date.now();
    const delay = 1000 * Math.pow(2, Math.min(loginFails.count - 1, 15));
    loginFails.nextAllowed = Date.now() + delay;

    if (loginFails.count === 5 && !loginFails.alerted) {
      loginFails.alerted = true;
      mailBruteForce(loginFails.count);
    }

    console.log(`[auth] Failed login #${loginFails.count} (next allowed in ${Math.round(delay / 1000)}s)`);
    await new Promise(r => setTimeout(r, Math.min(delay, 5000)));
    return res.redirect('/?err=1');
  }

  // Success: reset fails
  loginFails.count = 0;
  loginFails.alerted = false;
  req.session.authed = true;
  req.session.encKey = deriveKey(password, ENC_SALT).toString('hex');
  res.redirect('/dashboard');
});

app.get('/logout', (req, res) => {
  req.session.destroy(() => res.redirect('/'));
});

app.get('/dashboard', auth, (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'public', 'dashboard.html'));
});

app.get('/api/status', auth, (req, res) => {
  const i = timerInfo();
  const files = listEncFiles();
  res.json({
    remDays:     i.remDays,
    remHours:    i.remHours,
    elapsedDays: i.elapsedDays,
    pct:         Math.round(i.pct),
    expired:     i.expired,
    inWarn:      i.inWarn,
    warnDays:    i.warnDays,
    expireDays:  i.expireDays,
    files,
  });
});

app.get('/download/:filename', auth, (req, res) => {
  const i = timerInfo();
  if (!i.expired) {
    return res.status(403).json({ error: 'Timer has not expired yet.' });
  }
  if (!req.session.encKey) {
    return res.status(401).json({ error: 'Session missing encryption key. Please log in again.' });
  }

  const filename = req.params.filename;
  // Must be a .enc file, no path traversal
  if (!filename.endsWith('.enc') || filename.includes('/') || filename.includes('\\')
      || filename === '.enc' || filename.startsWith('.')) {
    return res.status(400).json({ error: 'Invalid filename.' });
  }

  const filePath = path.join(DATA_DIR, filename);
  if (!fs.existsSync(filePath)) {
    return res.status(404).json({ error: 'File not found on server.' });
  }

  try {
    const encKey = Buffer.from(req.session.encKey, 'hex');
    const decrypted = decryptBuffer(fs.readFileSync(filePath), encKey);
    const originalName = filename.replace(/\.enc$/, '');
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="${originalName}"`);
    res.setHeader('Content-Length', decrypted.length);
    res.send(decrypted);
    console.log(`[download] ${originalName} downloaded`);
  } catch (e) {
    console.error('[download] Decryption failed:', e.message);
    res.status(500).json({ error: 'Decryption failed.' });
  }
});

// ─── Boot ─────────────────────────────────────────────────────────────────────
startScheduler();

app.listen(PORT, '0.0.0.0', async () => {
  const i = timerInfo();
  console.log(`[server] Running on port ${PORT}`);
  console.log(`[timer]  Started at boot | Expires in ${i.remDays}d ${i.remHours}h`);
  console.log(`[files]  Encrypted files: ${listEncFiles().length}`);
  await mailStartup();
});
