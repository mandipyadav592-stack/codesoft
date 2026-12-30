"""Security regression tests comparing vulnerable_app vs remediated_app."""

import json
import pickle
import sys
from pathlib import Path

import pytest

ASSESSMENT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ASSESSMENT_DIR))

import remediated_app
import vulnerable_app
from static_scanner import scan_file


def test_sql_injection_blocked_in_remediated():
    v_conn = vulnerable_app.init_db(":memory:")
    v_conn.execute(
        "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
        ("admin", vulnerable_app.hash_password("StrongPass!99"), "admin"),
    )
    # Vulnerable app allows SQLi bypass
    assert vulnerable_app.authenticate_user(v_conn, "admin' --", "wrong") is not None

    r_conn = remediated_app.init_db(":memory:")
    r_conn.execute(
        "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
        ("admin", remediated_app.hash_password("StrongPass!99"), "admin"),
    )
    # Remediated app blocks SQLi and verifies PBKDF2 password
    assert remediated_app.authenticate_user(r_conn, "admin' --", "wrong") is None
    assert remediated_app.authenticate_user(r_conn, "admin", "StrongPass!99") == (1, "admin", "admin")


def test_command_injection_blocked_in_remediated():
    with pytest.raises(ValueError):
        remediated_app.ping_host("127.0.0.1 && whoami")
    with pytest.raises(ValueError):
        remediated_app.ping_host("-c 1 127.0.0.1")


def test_path_traversal_blocked_in_remediated(tmp_path):
    upload_dir = tmp_path / "uploads"
    upload_dir.mkdir()
    safe_file = upload_dir / "hello.txt"
    safe_file.write_text("safe content", encoding="utf-8")

    secret_file = tmp_path / "secret.txt"
    secret_file.write_text("top secret", encoding="utf-8")

    assert remediated_app.read_uploaded_file("hello.txt", base_dir=upload_dir) == "safe content"
    with pytest.raises(ValueError):
        remediated_app.read_uploaded_file("../secret.txt", base_dir=upload_dir)


def test_xss_escaped_in_remediated():
    payload = '<script>alert("xss")</script>'
    assert "<script>" in vulnerable_app.render_greeting(payload)
    rendered = remediated_app.render_greeting(payload)
    assert "<script>" not in rendered
    assert "&lt;script&gt;" in rendered


def test_deserialization_uses_json_in_remediated():
    raw_pickle = pickle.dumps({"user": "alice"})
    assert vulnerable_app.load_session_token(raw_pickle) == {"user": "alice"}

    with pytest.raises(UnicodeDecodeError):
        remediated_app.load_session_token(raw_pickle)

    raw_json = json.dumps({"user": "alice"}).encode("utf-8")
    assert remediated_app.load_session_token(raw_json) == {"user": "alice"}


def test_static_scanner_flags_vulnerable_and_passes_remediated():
    v_findings = scan_file(ASSESSMENT_DIR / "vulnerable_app.py")
    r_findings = scan_file(ASSESSMENT_DIR / "remediated_app.py")
    assert len(v_findings) >= 5
    assert len(r_findings) == 0
