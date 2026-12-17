![Python](https://img.shields.io/badge/Python-3.12+-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)


# Personal vault

[![Open Issues](https://img.shields.io/github/issues/teodordanailov/personal-vault)](https://github.com/teodordanailov/personal-vault/issues)
[![Release](https://img.shields.io/github/v/release/teodordanailov/personal-vault)](https://github.com/teodordanailov/personal-vault/releases)
[![License](https://img.shields.io/github/license/teodordanailov/personal-vault)](https://github.com/teodordanailov/personal-vault/blob/main/LICENSE)

A self-hosted, zero-knowledge encrypted notes and secrets vault built with **Python 3.12 + FastAPI + SQLite (WAL)** and native browser **Web Crypto API + ES Modules** — with **zero Node.js or npm** dependencies.

## Features & Security Architecture

- **Zero-Knowledge Client-Side Cryptography** (`static/js/crypto.js`):
  - **Key Derivation:** PBKDF2-SHA256 (`600,000` iterations) followed by HKDF-SHA256 domain separation into an authentication key (`authKey`) and Key Encryption Key (`KEK`).
  - **Vault Key Wrapping:** A 256-bit AES-GCM `VaultKey` encrypts every note and lives strictly in browser RAM while unlocked (never written to `localStorage` or `sessionStorage`).
  - **Recovery Key:** A 256-bit Base32 Recovery Key wraps a second copy of the `VaultKey` for passphrase recovery without server-side key access.
- **Two-Factor Authentication (TOTP + Backup Codes):**
  - Authenticator app enrollment via inline SVG QR code (`pyotp` + `segno`) and 8 single-use backup codes.
  - Server-side `authKey` verification using Argon2id and `HttpOnly; SameSite=Strict` session cookies.
- **Strict Browser Hardening:**
  - Strict `Content-Security-Policy` (`default-src 'self'`, `script-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on `/api/*`.
- **Notes, Secrets & Ergonomics:**
  - Markdown editor with task checklists, syntax-highlighted code blocks, and inline `:::secret` blocks with **Reveal** and **Copy** controls.
  - Quick command palette (`⌘K` / `Ctrl+K`) searching decrypted titles, tags, and secret labels (never indexing secret values).
  - Obsidian Minimal **Dark** and **Light** themes, plus **English (`EN`)** and **Bulgarian (`BG`)** UI translations.

---

## Local Development

### Prerequisites

- Python 3.12+

### Setup & Run

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
COOKIE_SECURE=false DATA_DIR=./data .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open `http://localhost:8000` (or `http://127.0.0.1:8000`).

> **Note:** Set `COOKIE_SECURE=false` **only** for local `http://localhost` development. Production deployments must keep `COOKIE_SECURE=true` behind HTTPS.

---

## Production Deployment (Docker Compose)

1. Create your environment file from the template:

   ```bash
   cp .env.example .env
   ```

   Review `.env` (keep `COOKIE_SECURE=true` and `TRUST_PROXY=true` when serving behind Caddy or Nginx).

2. Check out the release tag you intend to deploy and set `release_tag` to that tag. Create the host data directory with matching UID/GID ownership (`1000:1000` by default), then check the tag against `origin` before building:

   ```bash
   mkdir -p data
   sudo chown 1000:1000 data
   release_tag=v0.2.0
   APP_VERSION=$(bash scripts/resolve-release-version.sh "$release_tag") &&
     export APP_VERSION && docker compose up -d --build
   ```

   If your Linux host user has a different UID/GID, export `APP_VERSION` as above and pass matching `VAULT_UID` / `VAULT_GID` build arguments so the container `vault` user matches `./data`:

   ```bash
   docker compose build --build-arg VAULT_UID=$(id -u) --build-arg VAULT_GID=$(id -g)
   docker compose up -d
   ```

3. Verify the container healthcheck:

   ```bash
   docker compose ps
   curl -fsS http://127.0.0.1:8000/api/health
   ```

The `docker-compose.yml` binds port `8000` exclusively to `127.0.0.1` so the vault is never exposed over plain HTTP on public interfaces, mounts `./data:/data`, runs as non-root user `vault` (deterministic `1000:1000` by default via `VAULT_UID`/`VAULT_GID`), and applies `read_only: true` with `no-new-privileges:true`.

---

## Reverse Proxy & HTTPS (Required for Web Crypto API)

Browsers restrict the **Web Crypto API** (`crypto.subtle`) to **Secure Contexts** (`https://` origins, or `http://localhost` / `http://127.0.0.1`). Serving the vault over plain `http://` on a domain name or LAN IP will disable client-side encryption and prevent `COOKIE_SECURE=true` session cookies from being sent.

Always terminate TLS in front of the container with a reverse proxy such as Caddy or Nginx.

### Caddy (`Caddyfile`)

```caddyfile
vault.example.com {
    reverse_proxy 127.0.0.1:8000
}
```

Caddy automatically provisions TLS certificates via Let's Encrypt and sets `X-Forwarded-For` / `X-Forwarded-Proto`.

### Nginx

```nginx
server {
    listen 443 ssl http2;
    server_name vault.example.com;

    ssl_certificate     /etc/letsencrypt/live/vault.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/vault.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

Ensure `TRUST_PROXY=true` is set in `.env` so the server honors `X-Forwarded-For` for rate limiting. When `TRUST_PROXY=true`, edge proxies must overwrite untrusted client `X-Forwarded-For` headers with `$remote_addr` rather than appending to them, to prevent rate-limit spoofing.

---

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `DATA_DIR` | `./data` (`/data` in Docker) | Directory storing `vault.db` and `.server-secret` |
| `PORT` | `8000` | Listen port (host bind port in `docker-compose.yml`) |
| `SERVER_SECRET` | Auto-generated in `$DATA_DIR/.server-secret` | Optional secret for Fernet encryption of the TOTP secret at rest and HMAC-SHA256 signing of ephemeral setup/recovery/rotation tokens (`0600` file if unset; losing or rotating it breaks TOTP decryption until `python -m app.cli reset-2fa` is run) |
| `TRUST_PROXY` | `false` (`true` in Compose) | Honor `X-Forwarded-For` header for client IP resolution |
| `COOKIE_SECURE` | `true` | Require HTTPS for the `vault_session` cookie |
| `SESSION_TTL_HOURS` | `24` | Session cookie lifetime in hours |

---

## Backup & Restore

### 1. Client-Side Encrypted Backup (`.vault.json`)

Inside the unlocked vault UI (**Settings → Export**), you can export a portable `.vault.json` archive containing your encrypted vault payload, or export redacted Markdown notes (which strip `:::secret` values). Keep `.vault.json` backups alongside your Master Passphrase / Recovery Key.

### 2. Consistent SQLite Snapshot (`python -m app.cli snapshot`)

Because SQLite runs in WAL mode, never copy `vault.db` directly while the server is running without WAL consistency. Use the built-in `VACUUM INTO` snapshot command instead:

```bash
# Docker
docker compose exec vault python -m app.cli snapshot /data/backup-$(date +%F).db

# Local Python
DATA_DIR=./data .venv/bin/python -m app.cli snapshot ./backups/vault-$(date +%F).db
```

### 3. Host Data Directory (`/data`)

Back up both `./data/vault.db` (or a snapshot) and `./data/.server-secret` (if you do not pin `SERVER_SECRET` in `.env`).

---

## Emergency Host-Level 2FA Reset

If you lose your authenticator device and all backup codes, an administrator with host access can force TOTP re-enrollment on the next login and invalidate all active sessions:

```bash
# Docker
docker compose exec vault python -m app.cli reset-2fa

# Local Python
DATA_DIR=./data .venv/bin/python -m app.cli reset-2fa
```

On the next login with your Master Passphrase (or Recovery Key), the vault will prompt you to enroll a new authenticator secret and generate fresh backup codes.

---

## Running the Test Suite

```bash
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/pytest -v
```

---

## Container releases

The [Vault CI and image workflow](.github/workflows/vault.yml) runs Python checks and
smoke-tests the Linux amd64 image on pull requests and pushes to `main`.

To publish, push a release tag for the current `main` commit, then manually run the
workflow on `main` with that exact tag in `release_tag`. The workflow checks the tag
against the selected commit and confirms that both version endpoints return the tag
from the built container. It pushes the tested image to GHCR with a commit and run tag,
attests build provenance and the SPDX SBOM, and reports the release version and immutable
image reference in the run summary. On first publication, set the GHCR package visibility
to public if it must support anonymous pulls.

Verify the image before promoting its digest:

```bash
gh attestation verify "oci://ghcr.io/teodordanailov/personal-vault@sha256:<digest>" \
  --repo teodordanailov/personal-vault \
  --signer-workflow teodordanailov/personal-vault/.github/workflows/vault.yml \
  --source-ref refs/heads/main
```

After deploying the digest, check that `/api/health`, `/api/status`, and the vault UI
all show the release tag from the workflow summary.

## License

Copyright (C) 2026 Teodor Danailov

This project is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** — see the [LICENSE](LICENSE) file for details.
