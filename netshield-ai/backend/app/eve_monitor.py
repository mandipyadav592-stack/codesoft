"""Incremental async Suricata EVE JSON log monitoring engine."""

import asyncio
import hashlib
import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from sqlalchemy.orm import Session

from .classifier import classify_event
from .database import SessionLocal
from .models import Alert, ResponseAction, SecurityEvent

logger = logging.getLogger("netshield.eve_monitor")


def compute_event_hash(raw_line: str) -> str:
    return hashlib.sha256(raw_line.strip().encode("utf-8")).hexdigest()


def process_eve_record(db: Session, record: dict, raw_line: Optional[str] = None) -> Optional[SecurityEvent]:
    """Parse, deduplicate, classify, and persist a single EVE JSON record."""
    if not isinstance(record, dict):
        return None

    serialized = raw_line.strip() if raw_line else json.dumps(record, sort_keys=True)
    ev_hash = compute_event_hash(serialized)

    # Prevent duplicate processing
    if db.query(SecurityEvent.id).filter(SecurityEvent.event_hash == ev_hash).first():
        return None

    event_type = str(record.get("event_type", "unknown"))
    timestamp = str(record.get("timestamp") or datetime.now(timezone.utc).isoformat())
    src_ip = record.get("src_ip")
    dest_ip = record.get("dest_ip")
    src_port = record.get("src_port")
    dest_port = record.get("dest_port")
    protocol = record.get("proto")

    alert_data = record.get("alert") or {}
    signature = alert_data.get("signature")
    signature_id = alert_data.get("signature_id")
    category = alert_data.get("category")
    suricata_severity = alert_data.get("severity")

    http_host = (record.get("http") or {}).get("hostname")
    dns_query = (record.get("dns") or {}).get("rrname")

    # Count recent events from same src_ip in the last 5 minutes
    recent_count = 1
    if src_ip:
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=5)
        recent_count = (
            db.query(SecurityEvent)
            .filter(SecurityEvent.src_ip == src_ip, SecurityEvent.created_at >= cutoff)
            .count()
            + 1
        )

    assessment = classify_event(
        event_type=event_type,
        suricata_severity=suricata_severity,
        category=category,
        signature=signature,
        recent_src_count=recent_count,
        dest_port=dest_port,
        http_host=http_host,
        dns_query=dns_query,
    )

    sec_event = SecurityEvent(
        event_hash=ev_hash,
        timestamp=timestamp,
        event_type=event_type,
        src_ip=src_ip,
        src_port=src_port,
        dest_ip=dest_ip,
        dest_port=dest_port,
        protocol=protocol,
        signature=signature,
        signature_id=signature_id,
        category=category,
        suricata_severity=suricata_severity,
        threat_score=assessment.threat_score,
        severity=assessment.severity,
        classification=assessment.classification,
        score_explanation=assessment.explanation,
        raw_json=serialized,
    )
    db.add(sec_event)
    db.flush()

    # Generate an alert for IDS alert events or suspicious/high-scoring events
    if event_type == "alert" or assessment.threat_score >= 35:
        alert = Alert(
            event_id=sec_event.id,
            src_ip=src_ip,
            dest_ip=dest_ip,
            signature=signature or f"Anomalous {event_type.upper()} Activity",
            category=category or "Behavioral Anomaly",
            severity=assessment.severity,
            threat_score=assessment.threat_score,
            classification=assessment.classification,
            score_explanation=assessment.explanation,
        )
        db.add(alert)
        db.flush()

        db.add(
            ResponseAction(
                action_type="ALERT_GENERATED",
                target_ip=src_ip,
                alert_id=alert.id,
                simulated=False,
                status="RECORDED",
                details=f"Alert #{alert.id} generated ({assessment.severity}, score {assessment.threat_score})",
                performed_by="netshield-engine",
            )
        )

    db.commit()
    db.refresh(sec_event)
    return sec_event


class EveLogTailer:
    """Incrementally tails a Suricata EVE JSON log without reloading the entire file."""

    def __init__(self, log_path: Path, poll_interval: float = 1.0) -> None:
        self.log_path = log_path
        self.poll_interval = poll_interval
        self._offset: int = 0
        self._stop_event = asyncio.Event()

    def stop(self) -> None:
        self._stop_event.set()

    def read_new_lines(self) -> int:
        """Read only newly appended lines since the last offset. Returns count processed."""
        if not self.log_path.exists():
            self._offset = 0
            return 0

        file_size = self.log_path.stat().st_size
        # Handle log rotation or truncation
        if file_size < self._offset:
            self._offset = 0

        if file_size == self._offset:
            return 0

        processed = 0
        with self.log_path.open("r", encoding="utf-8", errors="replace") as f:
            f.seek(self._offset)
            lines = f.readlines()
            self._offset = f.tell()

        if not lines:
            return 0

        db = SessionLocal()
        try:
            for line in lines:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    record = json.loads(stripped)
                except json.JSONDecodeError:
                    logger.warning("Skipping malformed EVE JSON line")
                    continue
                if process_eve_record(db, record, raw_line=stripped) is not None:
                    processed += 1
        finally:
            db.close()

        return processed

    async def run(self) -> None:
        logger.info("Starting incremental EVE log monitor on %s", self.log_path)
        while not self._stop_event.is_set():
            try:
                self.read_new_lines()
            except Exception as exc:  # pragma: no cover - resilience guard
                logger.error("EVE monitor error (will retry): %s", exc)
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self.poll_interval)
            except asyncio.TimeoutError:
                continue
        logger.info("EVE log monitor stopped gracefully.")
