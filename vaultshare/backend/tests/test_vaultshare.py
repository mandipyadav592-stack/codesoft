"""Comprehensive Pytest security & functional suite for VaultShare (19+ scenarios)."""

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

from app.config import settings
from app.database import Base, get_db
from app.main import app
from app.models import AuditLog, DownloadLink, FileRecord, User
from app.security import hash_password, verify_password
from app.services.encryption_service import (
    decrypt_file,
    encrypt_file,
    generate_encryption_key,
    verify_file_integrity,
)


@pytest.fixture()
def env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_vaultshare.db"
    storage_dir = tmp_path / "encrypted"
    storage_dir.mkdir()
    monkeypatch.setattr(settings, "storage_dir", storage_dir)

    engine = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False})
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as client:
        yield client, TestingSessionLocal, storage_dir
    app.dependency_overrides.clear()


def _register_and_login(client: TestClient, username: str, email: str, password: str = "Str0ngPass!23"):
    reg = client.post("/api/auth/register", json={"username": username, "email": email, "password": password})
    assert reg.status_code == 201
    login = client.post("/api/auth/login", json={"username": username, "password": password})
    assert login.status_code == 200
    data = login.json()
    return data["access_token"], data["user"]


def test_01_to_04_auth_and_argon2id_hashing(env):
    client, TestingSessionLocal, _ = env
    # 1. Registration & 2. Successful login
    token, user = _register_and_login(client, "alice_admin", "alice@vault.local", "SecurePass!99")
    assert user["role"] == "ADMIN"  # First user is admin

    # 3. Invalid login
    bad = client.post("/api/auth/login", json={"username": "alice_admin", "password": "WrongPassword!"})
    assert bad.status_code == 401

    # 4. Argon2id password hashing verification
    db = TestingSessionLocal()
    try:
        db_user = db.query(User).filter(User.username == "alice_admin").first()
        assert db_user.password_hash.startswith("$argon2id$")
        assert db_user.password_hash != "SecurePass!99"
        assert verify_password("SecurePass!99", db_user.password_hash) is True
        assert verify_password("Wrong", db_user.password_hash) is False
    finally:
        db.close()

    # Protected /me route
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["username"] == "alice_admin"


def test_05_to_08_upload_encrypt_decrypt_and_integrity(env):
    client, TestingSessionLocal, storage_dir = env
    token, _ = _register_and_login(client, "admin1", "admin1@vault.local")

    secret_bytes = b"CONFIDENTIAL_FINANCIAL_LEDGER_2026"
    # 5. File upload
    up = client.post(
        "/api/files/upload",
        headers={"Authorization": f"Bearer {token}"},
        files={"file": ("ledger.txt", secret_bytes, "text/plain")},
    )
    assert up.status_code == 201
    file_id = up.json()["id"]

    # 6. Verify encrypted storage does NOT contain original plaintext
    db = TestingSessionLocal()
    try:
        rec = db.query(FileRecord).filter(FileRecord.id == file_id).first()
        enc_path = storage_dir / rec.encrypted_storage_name
        assert enc_path.exists()
        raw_disk = enc_path.read_bytes()
        assert secret_bytes not in raw_disk
        assert verify_file_integrity(raw_disk) is True

        # 8. Tampering with encrypted content causes authentication failure
        tampered = bytearray(raw_disk)
        tampered[-1] ^= 0xFF
        assert verify_file_integrity(bytes(tampered)) is False
        with pytest.raises(ValueError):
            decrypt_file(bytes(tampered))
    finally:
        db.close()

    # 7. Authorized file decryption via download
    dl = client.get(f"/api/files/{file_id}/download", headers={"Authorization": f"Bearer {token}"})
    assert dl.status_code == 200
    assert dl.content == secret_bytes


def test_09_to_12_rbac_unauthorized_download_and_sharing(env):
    client, _, _ = env
    admin_tok, _ = _register_and_login(client, "admin_u", "admin_u@vault.local")
    bob_tok, bob = _register_and_login(client, "bob_u", "bob@vault.local")
    eve_tok, _ = _register_and_login(client, "eve_u", "eve@vault.local")

    assert bob["role"] == "USER"

    # 11. RBAC: regular USER cannot access admin endpoints
    assert client.get("/api/admin/users", headers={"Authorization": f"Bearer {bob_tok}"}).status_code == 403
    assert client.get("/api/admin/users", headers={"Authorization": f"Bearer {admin_tok}"}).status_code == 200

    # Bob uploads a private file
    up = client.post(
        "/api/files/upload",
        headers={"Authorization": f"Bearer {bob_tok}"},
        files={"file": ("secret_plan.txt", b"Bob secret plan", "text/plain")},
    )
    assert up.status_code == 201
    fid = up.json()["id"]

    # 9. Unauthorized file download by Eve returns 403
    unauth = client.get(f"/api/files/{fid}/download", headers={"Authorization": f"Bearer {eve_tok}"})
    assert unauth.status_code == 403

    # 12. Share file with Eve (DOWNLOAD permission)
    sh = client.post(
        "/api/shares",
        headers={"Authorization": f"Bearer {bob_tok}"},
        json={"file_id": fid, "recipient": "eve_u", "permission": "DOWNLOAD"},
    )
    assert sh.status_code == 201
    share_id = sh.json()["id"]

    # 10. Authorized download by Eve succeeds
    ok_dl = client.get(f"/api/files/{fid}/download", headers={"Authorization": f"Bearer {eve_tok}"})
    assert ok_dl.status_code == 200
    assert ok_dl.content == b"Bob secret plan"

    # Revoke share -> Eve loses access
    rev = client.delete(f"/api/shares/{share_id}", headers={"Authorization": f"Bearer {bob_tok}"})
    assert rev.status_code == 200
    assert client.get(f"/api/files/{fid}/download", headers={"Authorization": f"Bearer {eve_tok}"}).status_code == 403


def test_13_to_17_temporary_links_expiration_revocation_and_limits(env):
    client, TestingSessionLocal, _ = env
    tok, _ = _register_and_login(client, "link_owner", "link@vault.local")

    up = client.post(
        "/api/files/upload",
        headers={"Authorization": f"Bearer {tok}"},
        files={"file": ("report.pdf", b"%PDF-1.4 sample payload", "application/pdf")},
    )
    fid = up.json()["id"]

    # 13. Link generation (max_downloads = 1)
    lk = client.post(
        "/api/links/create",
        headers={"Authorization": f"Bearer {tok}"},
        json={"file_id": fid, "expires_in_minutes": 15, "max_downloads": 1},
    )
    assert lk.status_code == 201
    share_url = lk.json()["share_url"]
    link_id = lk.json()["id"]

    # 14. Valid temporary link download
    dl1 = client.get(share_url)
    assert dl1.status_code == 200
    assert dl1.content == b"%PDF-1.4 sample payload"

    # 17. Download limit enforcement (2nd attempt rejected)
    dl2 = client.get(share_url)
    assert dl2.status_code == 403

    # 16. Revoked temporary link
    lk2 = client.post(
        "/api/links/create",
        headers={"Authorization": f"Bearer {tok}"},
        json={"file_id": fid, "expires_in_minutes": 60, "max_downloads": 5},
    )
    url2 = lk2.json()["share_url"]
    id2 = lk2.json()["id"]
    assert client.delete(f"/api/links/{id2}", headers={"Authorization": f"Bearer {tok}"}).status_code == 200
    assert client.get(url2).status_code == 403

    # 15. Expired temporary link
    lk3 = client.post(
        "/api/links/create",
        headers={"Authorization": f"Bearer {tok}"},
        json={"file_id": fid, "expires_in_minutes": 60, "max_downloads": 5},
    )
    url3 = lk3.json()["share_url"]
    id3 = lk3.json()["id"]
    db = TestingSessionLocal()
    try:
        link_row = db.query(DownloadLink).filter(DownloadLink.id == id3).first()
        link_row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
        db.commit()
    finally:
        db.close()
    assert client.get(url3).status_code == 403


def test_18_and_19_secure_deletion_and_audit_logs(env):
    client, TestingSessionLocal, storage_dir = env
    tok, _ = _register_and_login(client, "auditor", "auditor@vault.local")

    up = client.post(
        "/api/files/upload",
        headers={"Authorization": f"Bearer {tok}"},
        files={"file": ("notes.txt", b"Sensitive deletion test", "text/plain")},
    )
    fid = up.json()["id"]

    db = TestingSessionLocal()
    try:
        rec = db.query(FileRecord).filter(FileRecord.id == fid).first()
        enc_path = storage_dir / rec.encrypted_storage_name
        assert enc_path.exists()
    finally:
        db.close()

    # 18. Secure file deletion
    del_resp = client.delete(f"/api/files/{fid}", headers={"Authorization": f"Bearer {tok}"})
    assert del_resp.status_code == 200
    assert not enc_path.exists()
    assert client.get(f"/api/files/{fid}", headers={"Authorization": f"Bearer {tok}"}).status_code == 404

    # 19. Audit log creation
    logs = client.get("/api/admin/audit-logs", headers={"Authorization": f"Bearer {tok}"})
    assert logs.status_code == 200
    actions = {row["action"] for row in logs.json()}
    assert {"USER_REGISTER", "USER_LOGIN", "FILE_UPLOAD", "FILE_DELETE"}.issubset(actions)


def test_crypto_unit_key_generation():
    k1 = generate_encryption_key()
    k2 = generate_encryption_key()
    assert len(k1) == 32
    assert k1 != k2
    blob = encrypt_file(b"hello vaultshare", encryption_key=k1)
    assert decrypt_file(blob) == b"hello vaultshare"
