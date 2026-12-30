# Secure Code Assessment Report (Task 3)

**Target Application:** Python Web/API Utility Module (`vulnerable_app.py`)  
**Assessment Methods:** Manual Security Code Review + Automated AST Static Analysis (`static_scanner.py`) + Automated Security Regression Tests (`tests/test_security.py`)  
**Remediation Target:** `remediated_app.py`

---

## 1. Executive Summary

A combined manual and static security code review was conducted on `vulnerable_app.py`. The assessment identified **7 distinct security vulnerabilities** spanning **3 Critical**, **3 High**, and **1 Medium** severity issues across authentication, database access, OS command execution, file handling, HTML rendering, cryptography, and deserialization.

All 7 vulnerabilities were remediated in `remediated_app.py`, verified with:
- Automated AST static analysis (`0` remaining findings vs. `6` in the vulnerable baseline)
- Automated security regression tests (`6/6` tests passing in `pytest`)

| ID | Vulnerability | CWE | Severity | Detection Method | Status |
|---|---|---|---|---|---|
| F-01 | SQL Injection in `authenticate_user` | CWE-89 | **CRITICAL** | Static + Manual | Remediated |
| F-02 | OS Command Injection in `ping_host` | CWE-78 | **CRITICAL** | Static + Manual | Remediated |
| F-03 | Insecure Deserialization in `load_session_token` | CWE-502 | **CRITICAL** | Static + Manual | Remediated |
| F-04 | Path Traversal in `read_uploaded_file` | CWE-22 | **HIGH** | Manual Review | Remediated |
| F-05 | Reflected Cross-Site Scripting (XSS) in `render_greeting` | CWE-79 | **HIGH** | Static + Manual | Remediated |
| F-06 | Hardcoded Cryptographic Secret (`API_SECRET_KEY`) | CWE-798 | **HIGH** | Static + Manual | Remediated |
| F-07 | Weak Password Hashing (`hashlib.md5` unsalted) | CWE-328 | **MEDIUM** | Static + Manual | Remediated |

---

## 2. Static Code Analysis Output

Running `python secure_code_assessment/static_scanner.py secure_code_assessment/vulnerable_app.py secure_code_assessment/remediated_app.py`:

```text
=== Static Scan: secure_code_assessment/vulnerable_app.py (6 finding(s)) ===
  [HIGH] CWE-798 Line 10: Hardcoded Secret — Variable 'API_SECRET_KEY' is assigned a hardcoded string literal.
  [MEDIUM] CWE-328 Line 26: Weak Cryptographic Hash — Call to 'hashlib.md5' is unsuitable for password hashing.
  [CRITICAL] CWE-89 Line 32: SQL Injection Risk — SQL query constructed using f-string interpolation instead of parameterized placeholders.
  [CRITICAL] CWE-78 Line 41: OS Command Injection Risk — 'subprocess.run' invoked with shell=True.
  [HIGH] CWE-79 Line 54: Reflected XSS Risk — Unescaped formatted value interpolated directly into HTML response.
  [CRITICAL] CWE-502 Line 59: Insecure Deserialization — Call to 'pickle.loads' can execute arbitrary code on untrusted input.
=== Static Scan: secure_code_assessment/remediated_app.py (0 finding(s)) ===
```

*(Note: `F-04` Path Traversal was identified via manual code review and verified with an automated regression test, demonstrating why manual review complements static analysis.)*

---

## 3. Detailed Findings & Recommended Fixes

### F-01: SQL Injection (`CWE-89`) — CRITICAL
- **Location:** `vulnerable_app.py` line 32 (`authenticate_user`)
- **Flaw:** User-controlled `username` and `pwd_hash` are interpolated directly into a SQL string using an f-string:
  ```python
  query = f"SELECT id, username, role FROM users WHERE username = '{username}' AND password_hash = '{pwd_hash}'"
  cursor.execute(query)
  ```
- **Impact:** An attacker can supply `admin' --` as the username to bypass password verification completely and log in as `admin`.
- **Recommended Fix:** Use parameterized queries (`?` placeholders in `sqlite3`):
  ```python
  cursor.execute("SELECT id, username, password_hash, role FROM users WHERE username = ?", (username,))
  ```

### F-02: OS Command Injection (`CWE-78`) — CRITICAL
- **Location:** `vulnerable_app.py` line 41 (`ping_host`)
- **Flaw:** `subprocess.run(cmd, shell=True, ...)` executes an interpolated shell command string.
- **Impact:** Supplying `127.0.0.1 && whoami` or `; cat /etc/passwd` executes arbitrary OS commands.
- **Recommended Fix:** Validate `hostname` against a strict allowlist regex (`^[a-zA-Z0-9.-]{1,253}$`, rejecting leading `-` flags), pass an argument list `["ping", flag, "1", hostname]`, and set `shell=False` with a timeout.

### F-03: Insecure Deserialization (`CWE-502`) — CRITICAL
- **Location:** `vulnerable_app.py` line 59 (`load_session_token`)
- **Flaw:** `pickle.loads(raw_bytes)` deserializes untrusted binary data.
- **Impact:** Crafted `pickle` payloads execute arbitrary Python code during deserialization (`__reduce__` gadget).
- **Recommended Fix:** Replace `pickle` with a data-only format such as `json.loads()` and validate the resulting schema/type.

### F-04: Path Traversal (`CWE-22`) — HIGH
- **Location:** `vulnerable_app.py` line 47 (`read_uploaded_file`)
- **Flaw:** `os.path.join(UPLOAD_DIR, filename)` does not prevent `../` sequences from escaping `UPLOAD_DIR`.
- **Impact:** An attacker requesting `../../etc/passwd` or `../secret.txt` can read arbitrary files on the host.
- **Recommended Fix:** Resolve both `base_dir` and `target_path` using `Path.resolve()` and enforce `target_path.is_relative_to(base_resolved)`.

### F-05: Reflected Cross-Site Scripting (`CWE-79`) — HIGH
- **Location:** `vulnerable_app.py` line 54 (`render_greeting`)
- **Flaw:** Unescaped `username` is embedded directly into HTML:
  ```python
  return f"<html><body><h1>Welcome back, {username}!</h1></body></html>"
  ```
- **Impact:** Attackers can inject `<script>...</script>` payloads that execute in the victim's browser.
- **Recommended Fix:** Escape all untrusted values using `html.escape(username, quote=True)` or use an auto-escaping template engine (e.g., Jinja2 with `autoescape=True`).

### F-06: Hardcoded Cryptographic Secret (`CWE-798`) — HIGH
- **Location:** `vulnerable_app.py` line 10 (`API_SECRET_KEY`)
- **Flaw:** `API_SECRET_KEY = "super-secret-hardcoded-key-12345"` is committed in source code.
- **Impact:** Anyone with repository or artifact access can forge signed tokens or decrypt secrets.
- **Recommended Fix:** Load secrets from environment variables (`os.environ.get("APP_SECRET_KEY")`) or a secrets manager, falling back to `secrets.token_hex(32)` only for ephemeral dev/test runs.

### F-07: Weak Password Hashing (`CWE-328`) — MEDIUM
- **Location:** `vulnerable_app.py` line 26 (`hash_password`)
- **Flaw:** Passwords are hashed with unsalted `hashlib.md5`.
- **Impact:** Vulnerable to rainbow tables and rapid GPU brute-forcing.
- **Recommended Fix:** Use a slow, salted key derivation function such as `hashlib.pbkdf2_hmac("sha256", ..., salt, 200_000)` (or Argon2id/bcrypt) and compare digests with `hmac.compare_digest`.

---

## 4. Secure Coding Practices Summary

1. **Never trust user input:** Validate against strict allowlists and canonicalize paths before file I/O.
2. **Parameterize all queries:** Never concatenate or f-string user data into SQL or OS commands.
3. **Avoid `shell=True` and `pickle`:** Use argument arrays for subprocesses and JSON for data interchange.
4. **Encode output by context:** Use `html.escape(..., quote=True)` for HTML responses.
5. **Use strong cryptography & externalized secrets:** Store secrets outside source control and hash passwords with salted PBKDF2/Argon2/bcrypt.
6. **Automate security gates in CI:** Run static analysis (`bandit`, `semgrep`, or custom AST checks) and security regression tests on every pull request.
