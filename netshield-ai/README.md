# NetShield AI — Network Intrusion Detection and Monitoring

NetShield AI is a defensive NIDS demonstration that reads Suricata EVE JSON events, scores activity with a transparent heuristic classifier, stores events in SQLite, and presents alerts in a React dashboard.

> **Important:** Despite the name, the current classifier is rule-based; it does not load a trained AI/ML model. The responder simulates blocks and records approved pending actions. It does not modify the host firewall.

## Features

- Incremental EVE JSON monitoring with duplicate-event detection.
- Heuristic scoring using IDS severity, event category, source frequency, ports, and DNS/HTTP indicators.
- Event, alert, watchlist, and response-history persistence through SQLAlchemy and SQLite.
- FastAPI endpoints for health, statistics, events, alerts, watchlist, acknowledgement, and demo injection.
- React/Vite dashboard and custom Suricata local rules.
- Simulation mode enabled by default.

## Architecture

Suricata → EVE JSON → Python log tailer → heuristic classifier → FastAPI/SQLite → React dashboard.

## Requirements

- Python 3.10+
- Node.js 18+ and npm
- Suricata for live events (optional when using demo data)

The supplied Suricata configuration is Linux-oriented and uses AF_PACKET on eth0. Change the interface, log paths, and system rule/config paths for your machine before live capture.

## Run the backend

From the repository root:

Windows PowerShell:

    Set-Location netshield-ai/backend
    python -m venv .venv
    .\.venv\Scripts\Activate.ps1
    python -m pip install -r requirements.txt
    python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000

Linux/macOS:

    cd netshield-ai/backend
    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install -r requirements.txt
    python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000

API docs: http://127.0.0.1:8000/docs. Health: http://127.0.0.1:8000/api/health.

## Run the frontend

In a second terminal from the repository root:

    cd netshield-ai/frontend
    npm install
    npm run dev

Open http://localhost:5173. Vite proxies /api to the backend on port 8000.

## Demo and Suricata

Start both services and choose **Inject Test Traffic** in the dashboard. For file-based sample events, run from the repository root:

    python netshield-ai/suricata/scripts/generate_sample_eve.py

For live monitoring, validate the configuration first, then run Suricata only on an interface you are authorized to monitor:

    suricata -T -c netshield-ai/suricata/suricata.yaml

Adapt the config and command for your OS/interface before starting capture. The local rules are triage indicators, not proof of compromise.

## API overview

| Method | Endpoint | Purpose |
|---|---|---|
| GET | /api/health | Service status and EVE log state |
| GET | /api/stats | Counts and severity/event breakdowns |
| GET | /api/events | Recent, filterable events |
| GET | /api/alerts | Filterable alerts |
| POST | /api/alerts/{id}/acknowledge | Acknowledge an alert |
| GET/POST | /api/watchlist | Read or add watchlist IPs |
| GET | /api/responses | Response audit history |
| POST | /api/responses/simulate-block | Simulate/record a block request |
| POST | /api/demo/inject | Inject controlled demo events |

## Tests

From the repository root: python -m pytest netshield-ai/backend/tests -v

## Limitations and safe use

- There is no API authentication. Keep the API on localhost or behind a secured gateway; never expose it directly to the public internet.
- Scores are heuristics and require analyst review.
- Approved block requests are stored as pending actions; no firewall rule is executed.
- Suricata config and interface settings need environment-specific validation.
- Capture only traffic on networks you own or are authorized to monitor.
