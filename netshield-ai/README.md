# NetShield AI — Real-Time Network Intrusion Detection & Threat Monitoring System

A modular Network Intrusion Detection System (NIDS) combining **Suricata IDS**, a **Python/FastAPI** incremental EVE JSON log processor and threat classification engine, **SQLite/SQLAlchemy** persistence, and a **React + Vite + Tailwind CSS + Recharts** security dashboard.

---

## 1. Architecture

```text
Network Traffic
       │
       ▼
Suricata IDS Engine (suricata/suricata.yaml + suricata/rules/local.rules)
       │
       ▼
EVE JSON Event Logs (logs/eve.json)
       │
       ▼
Python Incremental Log Tailer (backend/app/eve_monitor.py)
       │
       ▼
Threat Classification Engine (backend/app/classifier.py)
       │
       ▼
FastAPI Backend + Safe Responder (backend/app/main.py, responder.py)
       │
       ▼
SQLite Database (netshield.db)
       │
       ▼
React Security Dashboard (frontend/src/App.jsx)
```

---

## 2. Suricata Installation, Configuration & Validation

### Linux (Ubuntu/Debian)
```bash
sudo apt-get update && sudo apt-get install -y suricata
```

### Windows
Install Suricata from the official Open Information Security Foundation (OISF) MSI installer along with Npcap.

### Validate Configuration & Custom Rules
```bash
suricata -T -c suricata/suricata.yaml -S suricata/rules/local.rules -v
```

### Start Suricata (Authorized Interface)
```bash
sudo suricata -c suricata/suricata.yaml -S suricata/rules/local.rules -i eth0 -l ./logs
```

### Custom Rules (`suricata/rules/local.rules`)
- `9000001`: ICMP Echo Request / Ping Sweep indicator
- `9000002`: TCP SYN Port Scan indicator
- `9000003`: Repeated SSH Connection Attempts
- `9000004`: Suspicious HTTP Path Traversal (`../`)
- `9000005`: Automated Web Scanner User-Agent (`sqlmap`)
- `9000006`: Anomalous Long DNS Query Label (`>= 40` chars)
- `9000007`: Controlled Test Indicator (`testmyids.com`)
- `9000008`: Unusual Outbound Connection to Port `4444`
- `9000009`: High-Frequency Repeated TCP Connections

---

## 3. Running the Backend (FastAPI)

```powershell
cd netshield-ai\backend
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

### Key REST Endpoints
- `GET /api/health` — Service health, simulation mode, and EVE log status
- `GET /api/stats` — Aggregated counts, severity breakdown, event types, top source IPs
- `GET /api/events` — Filterable network events (`event_type`, `severity`, `limit`)
- `GET /api/alerts` — Generated IDS alerts (`severity`, `acknowledged`, `limit`)
- `POST /api/alerts/{id}/acknowledge` — Mark an alert as acknowledged
- `GET /api/watchlist` / `POST /api/watchlist` — Manage temporary IP watchlist
- `GET /api/responses` — Audit history of all response actions
- `POST /api/responses/simulate-block` — Safe IP block simulation (never alters host firewall in simulation mode and rejects loopback/protected IPs)
- `POST /api/demo/inject` — Controlled test EVE event injection

---

## 4. Running the Frontend Dashboard (React + Vite)

```powershell
cd netshield-ai\frontend
npm install
npm run dev
```

Open `http://localhost:5173`. Click **Inject Test Traffic** in the header (or run `python suricata/scripts/generate_sample_eve.py`) to test the end-to-end pipeline without live malicious traffic.

---

## 5. Running Tests

### Backend Tests
```powershell
pytest netshield-ai/backend/tests/test_netshield.py -v
```

### Frontend Production Build
```powershell
cd netshield-ai\frontend
npm run build
```
