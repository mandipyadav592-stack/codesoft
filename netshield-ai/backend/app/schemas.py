"""Pydantic schemas for NetShield AI API."""

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


class SecurityEventOut(BaseModel):
    id: int
    timestamp: str
    event_type: str
    src_ip: Optional[str] = None
    src_port: Optional[int] = None
    dest_ip: Optional[str] = None
    dest_port: Optional[int] = None
    protocol: Optional[str] = None
    signature: Optional[str] = None
    category: Optional[str] = None
    threat_score: int
    severity: str
    classification: str
    score_explanation: str

    model_config = {"from_attributes": True}


class AlertOut(BaseModel):
    id: int
    event_id: int
    src_ip: Optional[str] = None
    dest_ip: Optional[str] = None
    signature: str
    category: Optional[str] = None
    severity: str
    threat_score: int
    classification: str
    score_explanation: str
    acknowledged: bool
    acknowledged_by: Optional[str] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class WatchlistOut(BaseModel):
    id: int
    ip_address: str
    reason: str
    added_by: str
    active: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class ResponseActionOut(BaseModel):
    id: int
    action_type: str
    target_ip: Optional[str] = None
    alert_id: Optional[int] = None
    simulated: bool
    status: str
    details: str
    performed_by: str
    created_at: datetime

    model_config = {"from_attributes": True}


class AcknowledgeRequest(BaseModel):
    analyst: str = Field(default="soc-analyst", min_length=1, max_length=64)


class WatchlistRequest(BaseModel):
    ip_address: str = Field(..., min_length=3, max_length=64)
    reason: str = Field(..., min_length=3, max_length=255)
    analyst: str = Field(default="soc-analyst", min_length=1, max_length=64)


class BlockSimulationRequest(BaseModel):
    ip_address: str = Field(..., min_length=3, max_length=64)
    reason: str = Field(default="Suspicious activity threshold exceeded", max_length=255)
    alert_id: Optional[int] = None
    admin_confirmed: bool = False
    analyst: str = Field(default="soc-analyst", min_length=1, max_length=64)


class InjectEveRequest(BaseModel):
    events: list[dict] = Field(default_factory=list)
