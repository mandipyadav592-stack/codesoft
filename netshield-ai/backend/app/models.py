"""SQLAlchemy ORM models for network events, alerts, watchlist, and response logs."""

from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from .database import Base


def utc_now():
    return datetime.now(timezone.utc)


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    event_hash = Column(String(64), unique=True, index=True, nullable=False)
    timestamp = Column(String(64), index=True, nullable=False)
    event_type = Column(String(32), index=True, nullable=False)
    src_ip = Column(String(64), index=True, nullable=True)
    src_port = Column(Integer, nullable=True)
    dest_ip = Column(String(64), index=True, nullable=True)
    dest_port = Column(Integer, nullable=True)
    protocol = Column(String(16), nullable=True)
    signature = Column(String(255), nullable=True)
    signature_id = Column(Integer, nullable=True)
    category = Column(String(128), nullable=True)
    suricata_severity = Column(Integer, nullable=True)
    threat_score = Column(Integer, default=0, nullable=False)
    severity = Column(String(16), index=True, default="INFO", nullable=False)
    classification = Column(String(64), default="Normal traffic", nullable=False)
    score_explanation = Column(Text, nullable=False)
    raw_json = Column(Text, nullable=False)
    created_at = Column(DateTime, default=utc_now, nullable=False)

    alert = relationship("Alert", back_populates="event", uselist=False)


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(Integer, ForeignKey("security_events.id"), unique=True, nullable=False)
    src_ip = Column(String(64), index=True, nullable=True)
    dest_ip = Column(String(64), index=True, nullable=True)
    signature = Column(String(255), nullable=False)
    category = Column(String(128), nullable=True)
    severity = Column(String(16), index=True, nullable=False)
    threat_score = Column(Integer, nullable=False)
    classification = Column(String(64), nullable=False)
    score_explanation = Column(Text, nullable=False)
    acknowledged = Column(Boolean, default=False, nullable=False)
    acknowledged_by = Column(String(64), nullable=True)
    created_at = Column(DateTime, default=utc_now, nullable=False)

    event = relationship("SecurityEvent", back_populates="alert")


class WatchlistEntry(Base):
    __tablename__ = "watchlist"

    id = Column(Integer, primary_key=True, index=True)
    ip_address = Column(String(64), unique=True, index=True, nullable=False)
    reason = Column(String(255), nullable=False)
    added_by = Column(String(64), default="analyst", nullable=False)
    active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=utc_now, nullable=False)


class ResponseAction(Base):
    __tablename__ = "response_actions"

    id = Column(Integer, primary_key=True, index=True)
    action_type = Column(String(64), nullable=False)
    target_ip = Column(String(64), nullable=True)
    alert_id = Column(Integer, nullable=True)
    simulated = Column(Boolean, default=True, nullable=False)
    status = Column(String(32), nullable=False)
    details = Column(Text, nullable=False)
    performed_by = Column(String(64), default="analyst", nullable=False)
    created_at = Column(DateTime, default=utc_now, nullable=False)
