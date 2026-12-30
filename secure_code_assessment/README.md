# Secure Code Assessment — Vulnerability Review Lab

A Python training project that compares an intentionally vulnerable module with a remediated example. It includes manual assessment notes, an AST-based pattern scanner, and security regression tests.

> **Warning:** vulnerable_app.py is deliberately insecure. Run it only as a local training target. Never expose it to a network or use it with real credentials or production data.

## Project files

| File | Purpose |
|---|---|
| vulnerable_app.py | Insecure baseline for comparison |
| remediated_app.py | Safer example implementations |
| static_scanner.py | AST checks for selected insecure patterns |
| SECURITY_ASSESSMENT_REPORT.md | Detailed findings and remediation notes |
| tests/test_security.py | Regression tests comparing both versions |

## Findings covered

| Vulnerability | CWE | Severity | Demonstrated mitigation |
|---|---|---|---|
| SQL injection | CWE-89 | Critical | Parameterized SQL and password verification |
| OS command injection | CWE-78 | Critical | Input validation and subprocess argument list without shell |
| Insecure deserialization | CWE-502 | Critical | JSON parsing instead of untrusted pickle |
| Path traversal | CWE-22 | High | Canonical path containment check |
| Reflected XSS | CWE-79 | High | HTML escaping |
| Hardcoded secret | CWE-798 | High | Externalized secret configuration |
| Weak password hashing | CWE-328 | Medium | Salted PBKDF2-HMAC-SHA256 and constant-time comparison |

The AST scanner detects six patterns in the supplied vulnerable baseline. Path traversal is documented and tested manually because the current scanner does not implement that check. The scanner is a learning tool, not a complete static-analysis engine.

## Requirements

Python 3.10+ and pytest. The assessment modules use Python standard-library APIs.

## Run the scanner

From the repository root:

    python secure_code_assessment/static_scanner.py secure_code_assessment/vulnerable_app.py secure_code_assessment/remediated_app.py

The scanner exits with status 1 if it reports findings and 0 if none are reported for the supplied files.

## Run the regression tests

    python -m pytest secure_code_assessment/tests -v

Or run the repository test runner after installing the dependencies listed in the root README:

    python run_tests.py

## Limitations

- AST checks can miss vulnerabilities and can produce false positives.
- A clean scan is not proof that a program is secure.
- Manual review, dependency checks, runtime tests, and threat modelling remain necessary.
- remediated_app.py demonstrates individual safer functions; it is not a complete production application.
