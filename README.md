# Deadman Switch

Self-hosted deadman switch that releases encrypted files to your heirs after a configurable period of inactivity.

## Concept

```
Your password  →  encrypts files with AES-256-GCM (second layer on top of any file-level encryption)
```

The password is **never** stored in plaintext.
The server only knows the bcrypt hash (`ADMIN_PASSWORD_HASH`).
At login the password is verified against the hash and the decryption key is derived from it.

- **Day 0–60**: Login available, timer visible, downloads locked
- **Day 60**: Warning email sent to owner
- **Day 90**: Email to owner (monitoring) + email to heirs, downloads unlocked
- **Reset**: `docker compose restart` — timer restarts (lives in memory)

No database. The timer lives only in process memory.
Restart = reset. Simple, tamper-resistant.

You can encrypt any file — KeePass vaults, PDFs, text files, archives, whatever you need to pass on.

---

## Quick start

### 1. Generate credentials

```bash
# Run locally (not in the container):
node hash-password.js
# → outputs ADMIN_PASSWORD_HASH and ENC_SALT
```

### 2. Configure

```bash
# Edit docker-compose.yml:
# ADMIN_PASSWORD_HASH, ENC_SALT, SMTP_*, NOTIFY_OWNER, NOTIFY_HEIRS, APP_URL
```

### 3. Start

```bash
docker compose up -d
```

### 4. Encrypt files

```bash
# Copy files into the data/ directory
cp /path/to/secret.pdf ./data/secret.pdf

# Encrypt (reads file, writes file.enc, securely deletes original)
docker exec -e ADMIN_PASSWORD=yourpassword -e ENC_SALT=yoursalt deadman node src/encrypt-file.js secret.pdf
```

You can encrypt multiple files — all `.enc` files in the data directory will be listed and downloadable when the timer expires.

### 5. Test

Open `http://localhost:3000`, log in. You should see the timer and your encrypted files.

---

## Reset the timer

```bash
docker compose restart
```

That's it. The process restarts, the in-memory timer starts at 0.
A startup email confirms the restart.

---

## Add or update files

```bash
cp /path/to/newfile.pdf ./data/newfile.pdf
docker exec -e ADMIN_PASSWORD=yourpassword -e ENC_SALT=yoursalt deadman node src/encrypt-file.js newfile.pdf
```

---

## Volume contents

| File              | Contents                        | If lost                      |
|-------------------|---------------------------------|------------------------------|
| `*.enc`           | Encrypted files                 | No inheritance possible      |

Back up regularly. The salt is in `ENC_SALT` (docker-compose.yml), not a file.

---

## Heir workflow (when the timer expires)

1. Heirs receive an email with URL and instructions
2. Log in with the password shared with them
3. Download the available files — each is decrypted on the fly

---

## Environment variables

| Variable              | Required | Description                                          |
|-----------------------|----------|------------------------------------------------------|
| `ADMIN_PASSWORD_HASH` | yes      | bcrypt hash of the admin password                    |
| `ENC_SALT`            | yes      | 64 hex chars (32 bytes) for key derivation           |
| `WARN_DAYS`           | —        | Warning email after N days (default: 60)             |
| `EXPIRE_DAYS`         | —        | Release after N days (default: 90)                   |
| `SMTP_HOST`           | —        | SMTP server                                          |
| `SMTP_PORT`           | —        | SMTP port (default: 587)                             |
| `SMTP_USER`           | —        | SMTP username                                        |
| `SMTP_PASS`           | —        | SMTP password                                        |
| `SMTP_FROM`           | —        | Sender address                                       |
| `NOTIFY_OWNER`        | —        | Your email (monitoring)                              |
| `NOTIFY_HEIRS`        | —        | Comma-separated heir addresses                       |
| `APP_URL`             | —        | Public URL (used in email links)                     |
| `PORT`                | —        | HTTP port (default: 3000)                            |
| `DATA_DIR`            | —        | Data path (default: /data)                           |
