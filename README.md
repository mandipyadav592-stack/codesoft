# CodeSoft Cybersecurity Projects

A portfolio collection of five independent cybersecurity projects. Each project explores a different part of defensive security: network intrusion monitoring, packet analysis, phishing education, secure-code review, and encrypted file sharing.

> **Scope:** These are learning and demonstration projects, not production-ready security products. Read each project’s limitations and safety notes before running it.

## Projects at a glance

| # | Project | What it demonstrates | Main technologies |
|---|---|---|---|
| 1 | [NetShield AI](netshield-ai/README.md) | Suricata EVE log monitoring, heuristic threat scoring, alert management, safe response simulation, and a dashboard. | Python, FastAPI, SQLAlchemy, SQLite, Suricata, React, Vite, Recharts |
| 2 | [Network Packet Analyzer](packet_analyzer/README.md) | Demo/live capture, PCAP inspection, protocol parsing, filtering, and JSON/CSV reporting. | Python, Scapy, raw sockets |
| 3 | [Phishing Awareness Program](phishing_awareness/README.md) | Interactive awareness lessons, email/URL red-flag inspection, checklist, case scenarios, and quiz. | HTML, CSS, JavaScript |
| 4 | [Secure Code Assessment](secure_code_assessment/README.md) | Intentionally vulnerable examples, AST-based checks, safer replacements, and regression tests. | Python, AST, SQLite, pytest |
| 5 | [VaultShare](vaultshare/README.md) | Authenticated file storage, AES-GCM encryption, access-controlled sharing, expiring links, and audit events. | Python, FastAPI, SQLAlchemy, SQLite, AES-GCM, Argon2id, JWT, React |

## Repository layout

```text
codesoft/
├── netshield-ai/                 # Project 1: IDS monitor and dashboard
├── packet_analyzer/              # Project 2: reusable packet analysis package
├── main.py                       # Packet Analyzer CLI entry point
├── tests/                        # Packet Analyzer tests
├── phishing_awareness/           # Project 3: browser-based training
├── secure_code_assessment/       # Project 4: secure coding lab
├── vaultshare/                   # Project 5: encrypted file-sharing app
├── requirements-dev.txt          # Shared test/development tools
├── run_tests.py                  # Runs test suites in separate processes
└── README.md
```

## Prerequisites

- Python **3.10 or newer**.
- Node.js **18 or newer** and npm for the NetShield AI and VaultShare frontends.
- Suricata for live IDS event generation (optional; both projects can be demonstrated with controlled sample events).
- Npcap on Windows for Scapy live capture; elevated privileges are required for live packet capture on supported operating systems.

## Setup Python dependencies

Run these commands from the repository root. Use a virtual environment so project dependencies do not affect other Python projects.

### Windows PowerShell

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
python -m pip install -r packet_analyzer/requirements.txt
python -m pip install -r netshield-ai/backend/requirements.txt
python -m pip install -r vaultshare/backend/requirements.txt
```

### Linux / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
python -m pip install -r packet_analyzer/requirements.txt
python -m pip install -r netshield-ai/backend/requirements.txt
python -m pip install -r vaultshare/backend/requirements.txt
```

Each project README contains the remaining project-specific setup and run commands. The Phishing Awareness Program is a static web page and does not need Python or Node dependencies.

## Run the automated tests

After installing the dependencies above, run this command from the repository root:

```bash
python run_tests.py
```

The runner starts each test suite in a separate Python process. This is intentional: NetShield AI and VaultShare both contain a package named `app`, so combining every test file in one pytest collection can cause Python to import the wrong package.

To run one suite directly:

```bash
python -m pytest tests -v
python -m pytest netshield-ai/backend/tests -v
python -m pytest secure_code_assessment/tests -v
python -m pytest vaultshare/backend/tests -v
```

## Safety, security, and limitations

- **Use only on systems and networks you own or are explicitly authorized to test.** Live packet capture can expose private communications.
- NetShield AI uses transparent heuristic scoring on Suricata events. The current classifier is not a trained machine-learning model. Its response module records simulations or approved pending actions; it does not change the host firewall.
- Packet Analyzer identifies protocols from packet headers and selected payload patterns. It does not decrypt HTTPS/TLS traffic.
- `secure_code_assessment/vulnerable_app.py` is intentionally insecure and exists only as a local training target. Never expose it to a network or use real credentials or untrusted data with it.
- VaultShare is an educational prototype. Keep the service private during initial registration because the first account receives the administrator role. Configure and back up a stable master key before storing files; loss of that key makes encrypted files unrecoverable.
- VaultShare does not provide built-in HTTPS termination, persistent multi-worker token revocation, a malware scanner, or forensic-grade secure erasure. Use a properly configured HTTPS reverse proxy and a production security review before any real deployment.

## Project documentation

Open the individual README linked in the table for architecture, exact startup commands, API details, test instructions, and known limitations.
