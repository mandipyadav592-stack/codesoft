# VaultShare — Encrypted File Sharing Prototype

VaultShare is a full-stack educational file-sharing prototype. The backend provides user authentication, access controls, file sharing, expiring download links, and audit events. File contents are encrypted at rest using AES-256-GCM with a per-file key wrapped by a configured master key. The UI is a React/Vite dashboard.

> This is a learning prototype, not a production zero-trust service. It does not include HTTPS termination, malware scanning, persistent multi-worker token revocation, or forensic-grade erasure. Do not store sensitive or irreplaceable files without a separate security review.

## Features

- Argon2id password hashing and JWT bearer authentication.
- ADMIN, MANAGER, and USER roles.
- Extension/MIME allowlists and a configurable maximum upload size (default 25 MiB).
- Per-file AES-256-GCM encryption with a wrapped file-encryption key.
- File metadata, access-controlled sharing, revocation, expiring links, and download limits.
- Audit events and administrative user/log endpoints.

## Requirements

- Python 3.10+
- Node.js 18+ and npm
- A stable 32-byte master key and JWT secret for persistent use

## Configure secrets

From the repository root, copy the example file:

Windows PowerShell:

    Copy-Item vaultshare/.env.example vaultshare/.env

Linux/macOS:

    cp vaultshare/.env.example vaultshare/.env

Generate values (run from any terminal with Python):

    python -c "import secrets,base64; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
    python -c "import secrets; print(secrets.token_urlsafe(48))"

Put the first value in VAULTSHARE_MASTER_KEY and the second in VAULTSHARE_JWT_SECRET in vaultshare/.env. The backend loads this file. Never commit or share it. Back up the master key securely; losing it makes existing encrypted files unrecoverable. If the master key is omitted, a temporary development key is generated and stored files will not decrypt after restart.

## Run the backend

From the repository root:

    cd vaultshare/backend
    python -m venv .venv
    # Windows: .\.venv\Scripts\Activate.ps1
    # Linux/macOS: source .venv/bin/activate
    python -m pip install -r requirements.txt
    python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8001

Health endpoint: http://127.0.0.1:8001/api/health. API docs: http://127.0.0.1:8001/docs.

## Run the frontend

In a second terminal from the repository root:

    cd vaultshare/frontend
    npm install
    npm run dev

Open http://localhost:5174. Vite proxies /api to port 8001.

## First administrator account

The first successfully registered account is assigned ADMIN. Keep the service private on localhost during initial setup and register the intended administrator first. Public self-registration needs additional controls before deployment.

## API areas

| Prefix | Purpose |
|---|---|
| /api/auth | Register, login, logout, current user, password change |
| /api/files | Upload, list, metadata, download, delete |
| /api/shares | Share files, list shares, revoke access |
| /api/links | Create, list, revoke, and use expiring links |
| /api/dashboard | Dashboard statistics and recent activity |
| /api/admin | User/role management and audit-log queries |

## Tests

From the repository root: python -m pytest vaultshare/backend/tests -v

The suite contains seven pytest test functions. Scenario details are recorded in docs/testing_report.md.

## Security limitations

- HTTPS must be configured separately, for example at a reverse proxy.
- JWT revocation and rate-limit counters are stored in process memory; restart clears them and multiple workers do not share them.
- Extension and MIME checks are basic allowlists. MIME is client-provided and is not a malware/content scan.
- Deletion removes a blob from managed storage after a best-effort overwrite. SSD wear-levelling, snapshots, backups, or replication may retain prior bytes; this is not forensic erasure.
- SQLite is initialized on startup; no migration framework is included.
- Audit records are stored in the same application database and are not tamper-proof.
