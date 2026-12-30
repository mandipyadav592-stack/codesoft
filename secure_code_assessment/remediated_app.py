"""Remediated secure Python module addressing all findings from the assessment."""

import hmac
import html
import json
import os
import re
import secrets
import sqlite3
import subprocess
from pathlib import Path

# Load secret from environment or generate an ephemeral one for dev/testing
API_SECRET_KEY = os.environ.get("APP_SECRET_KEY") or secrets.token_hex(32)
DB_PATH = "app_users.db"
UPLOAD_DIR = Path("./uploads").resolve()
HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9.-]{1,253}$")


def init_db(db_path: str = DB_PATH) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT, role TEXT)"
    )
    conn.commit()
    return conn


def hash_password(password: str, salt: bytes | None = None) -> str:
    """Hash password using salted PBKDF2-HMAC-SHA256."""
    if salt is None:
        salt = secrets.token_bytes(16)
    dk = hashlib_pbkdf2(password, salt)
    return f"{salt.hex()}:{dk.hex()}"


def hashlib_pbkdf2(password: str, salt: bytes) -> bytes:
    import hashlib

    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time verification against stored salt:hash."""
    try:
        salt_hex, dk_hex = stored_hash.split(":", 1)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(dk_hex)
    except ValueError:
        return False
    actual = hashlib_pbkdf2(password, salt)
    return hmac.compare_digest(actual, expected)


def authenticate_user(conn: sqlite3.Connection, username: str, password: str):
    """Authenticate user with parameterized SQL query and PBKDF2 verification."""
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, username, password_hash, role FROM users WHERE username = ?",
        (username,),
    )
    row = cursor.fetchone()
    if not row:
        return None
    user_id, uname, stored_hash, role = row
    if not verify_password(password, stored_hash):
        return None
    return (user_id, uname, role)


def ping_host(hostname: str) -> str:
    """Validate hostname strictly and invoke ping without a shell."""
    if not HOSTNAME_RE.match(hostname) or hostname.startswith("-"):
        raise ValueError("Invalid hostname")
    flag = "-n" if os.name == "nt" else "-c"
    result = subprocess.run(
        ["ping", flag, "1", hostname],
        shell=False,
        capture_output=True,
        text=True,
        timeout=5,
    )
    return result.stdout


def read_uploaded_file(filename: str, base_dir: Path = UPLOAD_DIR) -> str:
    """Safely read a file strictly inside base_dir, preventing path traversal."""
    base_resolved = base_dir.resolve()
    target_path = (base_resolved / filename).resolve()
    if not target_path.is_relative_to(base_resolved) or target_path == base_resolved:
        raise ValueError("Access denied: path escapes upload directory")
    with open(target_path, "r", encoding="utf-8") as f:
        return f.read()


def render_greeting(username: str) -> str:
    """Escape HTML special characters to prevent reflected XSS."""
    safe_name = html.escape(username, quote=True)
    return f"<html><body><h1>Welcome back, {safe_name}!</h1></body></html>"


def load_session_token(raw_bytes: bytes) -> dict:
    """Safely deserialize session data using JSON instead of pickle."""
    data = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Session payload must be a JSON object")
    return data
