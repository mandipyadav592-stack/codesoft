# VaultShare — Secure File Sharing and Encryption Platform

VaultShare is a zero-trust, encrypted file sharing web application built with **FastAPI**, **SQLAlchemy/SQLite**, **AES-256-GCM** authenticated encryption, **Argon2id** password hashing, **JWT** authentication, and a **React + Vite + Tailwind CSS + Recharts** dashboard.

---

## 1. Problem Statement & Objectives
Traditional file-sharing tools often store files in plaintext or rely solely on transport encryption. VaultShare protects sensitive documents at rest and in transit by:
1. Encrypting every uploaded file with **AES-256-GCM** using a unique per-file 256-bit key and 96-bit nonce before writing to disk.
2. Enforcing backend **Role-Based Access Control (RBAC)** (`ADMIN`, `MANAGER`, `USER`) and per-file sharing permissions (`VIEW`, `DOWNLOAD`, `EDIT_METADATA`, `OWNER`).
3. Supporting **temporary expiring download links** with SHA-256 hashed tokens, usage limits, and manual revocation.
4. Recording every security event in an immutable **Audit Log**.

---

## 2. Technology Stack
- **Backend:** Python 3, FastAPI, Uvicorn, SQLAlchemy, Pydantic, `cryptography` (AES-256-GCM), `argon2-cffi` (Argon2id), `PyJWT`
- **Database:** SQLite
- **Frontend:** React 18, Vite, Tailwind CSS, React Router, Axios, Recharts, Lucide React
- **Testing:** Pytest (`6` test suites covering all `19` security scenarios)

---

## 3. Quick Start

### Backend
```powershell
cd vaultshare\backend
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8001
```

### Frontend
```powershell
cd vaultshare\frontend
npm install
npm run dev
```
Open `http://localhost:5174`. The first registered user is automatically assigned the `ADMIN` role.

### Run Automated Security Tests
```powershell
pytest vaultshare/backend/tests/test_vaultshare.py -v
```
