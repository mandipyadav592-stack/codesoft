"""Intentionally vulnerable Python web/API module for Task 3 Secure Code Assessment."""

import hashlib
import os
import pickle
import sqlite3
import subprocess

# CWE-798: Hardcoded cryptographic secret
API_SECRET_KEY = "super-secret-hardcoded-key-12345"
DB_PATH = "app_users.db"
UPLOAD_DIR = "./uploads"


def init_db(db_path: str = DB_PATH) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT, role TEXT)"
    )
    conn.commit()
    return conn


def hash_password(password: str) -> str:
    # CWE-328: Weak hash (unsalted MD5)
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def authenticate_user(conn: sqlite3.Connection, username: str, password: str):
    pwd_hash = hash_password(password)
    # CWE-89: SQL Injection via string interpolation
    query = f"SELECT id, username, role FROM users WHERE username = '{username}' AND password_hash = '{pwd_hash}'"
    cursor = conn.cursor()
    cursor.execute(query)
    return cursor.fetchone()


def ping_host(hostname: str) -> str:
    # CWE-78: OS Command Injection via shell=True and unsanitized input
    cmd = f"ping -n 1 {hostname}" if os.name == "nt" else f"ping -c 1 {hostname}"
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return result.stdout


def read_uploaded_file(filename: str) -> str:
    # CWE-22: Path Traversal (no canonicalization or base-dir enforcement)
    target_path = os.path.join(UPLOAD_DIR, filename)
    with open(target_path, "r", encoding="utf-8") as f:
        return f.read()


def render_greeting(username: str) -> str:
    # CWE-79: Reflected Cross-Site Scripting (unescaped user input in HTML)
    return f"<html><body><h1>Welcome back, {username}!</h1></body></html>"


def load_session_token(raw_bytes: bytes) -> dict:
    # CWE-502: Insecure Deserialization using pickle
    return pickle.loads(raw_bytes)
