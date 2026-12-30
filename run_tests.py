"""Run CodeSoft test suites in isolated Python processes."""
from __future__ import annotations
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SUITES = (
    ("Network Packet Analyzer", "tests"),
    ("NetShield AI", "netshield-ai/backend/tests"),
    ("Secure Code Assessment", "secure_code_assessment/tests"),
    ("VaultShare", "vaultshare/backend/tests"),
)

def main() -> int:
    failed = []
    for name, path in SUITES:
        print(f"\n===== {name} =====", flush=True)
        result = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", path],
            cwd=ROOT,
            check=False,
        )
        if result.returncode:
            failed.append(name)
    if failed:
        print("Failed suites: " + ", ".join(failed), file=sys.stderr)
        return 1
    print("\nAll CodeSoft test suites passed.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
