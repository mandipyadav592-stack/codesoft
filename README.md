# CodeSoft Cybersecurity Projects

A collection of five independent cybersecurity projects covering network monitoring, packet inspection, phishing awareness, secure coding, and encrypted file sharing.

The projects are organized separately so each can be explored, run, and tested on its own.

## Projects

| # | Project | Overview | Main technologies |
|---|---|---|---|
| 1 | [NetShield AI](netshield-ai/README.md) | Network intrusion detection, Suricata EVE monitoring, alert classification, and a security dashboard. | Suricata, Python, FastAPI, SQLite, React, Vite |
| 2 | [Network Packet Analyzer](packet_analyzer/README.md) | Live/demo/offline packet capture, protocol dissection, filtering, and report export. | Python, Scapy, raw sockets |
| 3 | [Phishing Awareness Program](phishing_awareness/README.md) | Interactive training modules, phishing email inspection, security checklist, case studies, and quiz. | HTML, CSS, JavaScript |
| 4 | [Secure Code Assessment](secure_code_assessment/README.md) | Demonstrates common application vulnerabilities, AST-based scanning, remediation examples, and regression tests. | Python, AST, SQLite, pytest |
| 5 | [VaultShare](vaultshare/README.md) | Encrypted file sharing with authentication, access controls, expiring links, and audit logs. | FastAPI, SQLAlchemy, SQLite, AES-GCM, Argon2id, React |

## Repository layout

```text
codesoft/
├── netshield-ai/              # Project 1: NIDS and monitoring dashboard
├── packet_analyzer/           # Project 2: packet parsing package
├── main.py                    # Packet Analyzer CLI entry point
├── tests/                     # Packet Analyzer tests
├── phishing_awareness/        # Project 3: browser-based training
├── secure_code_assessment/    # Project 4: secure coding assessment
├── vaultshare/                # Project 5: encrypted file sharing
├── run_tests.py               # Runs test suites in isolated processes
└── README.md
```

## Prerequisites

Install only the tools needed for the project you plan to run:

- **Python 3.10 or newer** for the Python projects.
- **Node.js and npm** for the NetShield AI and VaultShare frontends.
- **Scapy** for Packet Analyzer.
- **Suricata** is optional for NetShield live IDS capture; its demo event generator can be used without live capture.
- **pytest** to run automated tests.

Each project's README contains its own installation, configuration, and run instructions.

## Run the automated tests

The repository contains multiple independent Python backends that both use a package named `app`. Running all test files in a single pytest collection can cause Python to import the wrong `app` package. The helper below runs each suite in a separate process to avoid that collision.

Install the relevant dependencies first, then run from the repository root:

```bash
python -m pip install pytest scapy
python -m pip install -r netshield-ai/backend/requirements.txt
python -m pip install -r vaultshare/backend/requirements.txt
python run_tests.py
```

You can also run an individual suite using the commands in its project README.

## Security and usage notes

- These projects are educational and portfolio projects. Review and harden them before any production deployment.
- `secure_code_assessment/vulnerable_app.py` is intentionally insecure and exists only as a local assessment target. Do not expose it to a network or use it with real credentials or untrusted data.
- NetShield AI starts in simulation mode. Its response workflow records simulated or approved actions; it does not automatically change the host firewall.
- VaultShare requires a stable, protected master key for persistent encrypted files. Read its security notes before uploading any data. Its first registered account is assigned the administrator role, so keep the service private during initial setup.
- Use packet capture only on systems and networks you own or are explicitly authorized to monitor.

## Project documentation

For setup instructions, feature details, testing, and known limitations, open the individual README linked in the project table above.
