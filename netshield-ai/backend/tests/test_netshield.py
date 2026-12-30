"""Pytest suite for NetShield AI backend."""

import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

from app.classifier import classify_event
from app.database import Base, get_db
from app.eve_monitor import EveLogTailer
from app.main import app


@pytest.fixture()
def test_db_and_client(tmp_path):
    db_file = tmp_path / "test_netshield.db"
    engine = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False})
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as client:
        yield client, TestingSessionLocal, tmp_path
    app.dependency_overrides.clear()


def test_classifier_differentiates_traffic_types():
    normal = classify_event(event_type="flow")
    assert normal.severity == "INFO"
    assert normal.classification == "Normal traffic"
    assert 0 <= normal.threat_score <= 100

    test_attack = classify_event(
        event_type="alert",
        suricata_severity=2,
        signature="NETSHIELD Controlled Test Indicator (testmyids)",
        http_host="testmyids.com",
    )
    assert test_attack.classification == "Confirmed test attack"
    assert test_attack.threat_score >= 60

    critical_alert = classify_event(
        event_type="alert",
        suricata_severity=1,
        category="A Network Trojan was detected",
        recent_src_count=10,
    )
    assert critical_alert.severity == "CRITICAL"
    assert critical_alert.classification == "IDS alert"
    assert critical_alert.threat_score >= 80


def test_incremental_eve_tailer_handles_malformed_and_dedup(tmp_path, monkeypatch):
    db_file = tmp_path / "tailer.db"
    engine = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False})
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    monkeypatch.setattr("app.eve_monitor.SessionLocal", TestingSessionLocal)

    eve_file = tmp_path / "eve.json"
    ev = {
        "timestamp": "2026-12-30T10:00:00Z",
        "event_type": "alert",
        "src_ip": "203.0.113.10",
        "dest_ip": "192.168.1.10",
        "dest_port": 22,
        "proto": "TCP",
        "alert": {
            "signature": "NETSHIELD Repeated SSH Connection Attempts",
            "signature_id": 9000003,
            "category": "Attempted Administrator Privilege Gain",
            "severity": 1,
        },
    }
    eve_file.write_text(json.dumps(ev) + "\n{malformed-json\n" + json.dumps(ev) + "\n", encoding="utf-8")

    tailer = EveLogTailer(eve_file)
    count = tailer.read_new_lines()
    assert count == 1  # Duplicate skipped and malformed line safely ignored

    # Second read with no new lines processes 0
    assert tailer.read_new_lines() == 0


def test_api_health_inject_acknowledge_watchlist_and_safe_block(test_db_and_client):
    client, _, _ = test_db_and_client

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["simulation_mode"] is True

    # Inject controlled test events
    inject_resp = client.post(
        "/api/demo/inject",
        json={
            "events": [
                {
                    "timestamp": "2026-12-30T10:05:00Z",
                    "event_type": "alert",
                    "src_ip": "198.51.100.77",
                    "dest_ip": "192.168.1.20",
                    "dest_port": 80,
                    "proto": "TCP",
                    "alert": {
                        "signature": "NETSHIELD Suspicious HTTP Path Traversal Attempt",
                        "signature_id": 9000004,
                        "category": "Web Application Attack",
                        "severity": 1,
                    },
                }
            ]
        },
    )
    assert inject_resp.status_code == 200
    assert inject_resp.json()["inserted"] == 1

    alerts = client.get("/api/alerts").json()
    assert len(alerts) == 1
    alert_id = alerts[0]["id"]
    assert alerts[0]["acknowledged"] is False

    # Acknowledge alert
    ack = client.post(f"/api/alerts/{alert_id}/acknowledge", json={"analyst": "mandip"})
    assert ack.status_code == 200
    assert ack.json()["acknowledged"] is True
    assert ack.json()["acknowledged_by"] == "mandip"

    # Add to watchlist
    wl = client.post(
        "/api/watchlist",
        json={"ip_address": "198.51.100.77", "reason": "Repeated path traversal", "analyst": "mandip"},
    )
    assert wl.status_code == 200
    assert wl.json()["ip_address"] == "198.51.100.77"

    # Simulate block (default safe mode)
    sim = client.post(
        "/api/responses/simulate-block",
        json={"ip_address": "198.51.100.77", "alert_id": alert_id, "analyst": "mandip"},
    )
    assert sim.status_code == 200
    assert sim.json()["simulated"] is True
    assert sim.json()["status"] == "SIMULATED"

    # Protected loopback IP must be rejected
    blocked_loopback = client.post(
        "/api/responses/simulate-block",
        json={"ip_address": "127.0.0.1", "analyst": "mandip"},
    )
    assert blocked_loopback.status_code == 400

    stats = client.get("/api/stats").json()
    assert stats["total_events"] == 1
    assert stats["total_alerts"] == 1
    assert stats["unacknowledged_alerts"] == 0
    assert stats["watchlist_count"] == 1
