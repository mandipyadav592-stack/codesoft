"""FastAPI application for NetShield AI."""

import asyncio
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import func
from sqlalchemy.orm import Session

from .config import settings
from .database import Base, engine, get_db
from .eve_monitor import EveLogTailer, process_eve_record
from .models import Alert, ResponseAction, SecurityEvent, WatchlistEntry
from .responder import acknowledge_alert, add_to_watchlist, simulate_or_execute_block
from .schemas import (
    AcknowledgeRequest,
    AlertOut,
    BlockSimulationRequest,
    InjectEveRequest,
    ResponseActionOut,
    SecurityEventOut,
    WatchlistOut,
    WatchlistRequest,
)

tailer = EveLogTailer(settings.eve_log_path, poll_interval=settings.poll_interval_seconds)


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(bind=engine)
    monitor_task = asyncio.create_task(tailer.run())
    try:
        yield
    finally:
        tailer.stop()
        await monitor_task


app = FastAPI(
    title=settings.app_name,
    version=settings.version,
    description="Real-Time Network Intrusion Detection and Threat Monitoring API",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health_check():
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": settings.version,
        "simulation_mode": settings.simulation_mode,
        "eve_log_path": str(settings.eve_log_path),
        "eve_log_exists": settings.eve_log_path.exists(),
    }


@app.get("/api/stats")
def get_stats(db: Session = Depends(get_db)):
    total_events = db.query(func.count(SecurityEvent.id)).scalar() or 0
    total_alerts = db.query(func.count(Alert.id)).scalar() or 0
    unacknowledged_alerts = (
        db.query(func.count(Alert.id)).filter(Alert.acknowledged.is_(False)).scalar() or 0
    )
    watchlist_count = (
        db.query(func.count(WatchlistEntry.id)).filter(WatchlistEntry.active.is_(True)).scalar() or 0
    )

    severity_rows = (
        db.query(SecurityEvent.severity, func.count(SecurityEvent.id))
        .group_by(SecurityEvent.severity)
        .all()
    )
    severity_breakdown = {sev: cnt for sev, cnt in severity_rows}

    type_rows = (
        db.query(SecurityEvent.event_type, func.count(SecurityEvent.id))
        .group_by(SecurityEvent.event_type)
        .all()
    )
    event_types = {etype: cnt for etype, cnt in type_rows}

    top_sources = (
        db.query(Alert.src_ip, func.count(Alert.id).label("cnt"))
        .filter(Alert.src_ip.isnot(None))
        .group_by(Alert.src_ip)
        .order_by(func.count(Alert.id).desc())
        .limit(5)
        .all()
    )

    return {
        "total_events": total_events,
        "total_alerts": total_alerts,
        "unacknowledged_alerts": unacknowledged_alerts,
        "watchlist_count": watchlist_count,
        "simulation_mode": settings.simulation_mode,
        "severity_breakdown": severity_breakdown,
        "event_types": event_types,
        "top_sources": [{"ip": ip, "count": cnt} for ip, cnt in top_sources],
    }


@app.get("/api/events", response_model=list[SecurityEventOut])
def list_events(
    event_type: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    query = db.query(SecurityEvent)
    if event_type:
        query = query.filter(SecurityEvent.event_type == event_type)
    if severity:
        query = query.filter(SecurityEvent.severity == severity.upper())
    return query.order_by(SecurityEvent.id.desc()).limit(limit).all()


@app.get("/api/alerts", response_model=list[AlertOut])
def list_alerts(
    severity: Optional[str] = Query(default=None),
    acknowledged: Optional[bool] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    query = db.query(Alert)
    if severity:
        query = query.filter(Alert.severity == severity.upper())
    if acknowledged is not None:
        query = query.filter(Alert.acknowledged.is_(acknowledged))
    return query.order_by(Alert.id.desc()).limit(limit).all()


@app.post("/api/alerts/{alert_id}/acknowledge", response_model=AlertOut)
def ack_alert(alert_id: int, body: AcknowledgeRequest, db: Session = Depends(get_db)):
    try:
        return acknowledge_alert(db, alert_id=alert_id, analyst=body.analyst)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/watchlist", response_model=list[WatchlistOut])
def get_watchlist(db: Session = Depends(get_db)):
    return (
        db.query(WatchlistEntry)
        .filter(WatchlistEntry.active.is_(True))
        .order_by(WatchlistEntry.id.desc())
        .all()
    )


@app.post("/api/watchlist", response_model=WatchlistOut)
def create_watchlist_entry(body: WatchlistRequest, db: Session = Depends(get_db)):
    try:
        return add_to_watchlist(db, ip_address=body.ip_address, reason=body.reason, analyst=body.analyst)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/responses", response_model=list[ResponseActionOut])
def list_responses(limit: int = Query(default=50, ge=1, le=200), db: Session = Depends(get_db)):
    return db.query(ResponseAction).order_by(ResponseAction.id.desc()).limit(limit).all()


@app.post("/api/responses/simulate-block", response_model=ResponseActionOut)
def simulate_block(body: BlockSimulationRequest, db: Session = Depends(get_db)):
    try:
        return simulate_or_execute_block(
            db,
            ip_address=body.ip_address,
            reason=body.reason,
            analyst=body.analyst,
            alert_id=body.alert_id,
            admin_confirmed=body.admin_confirmed,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/demo/inject")
def inject_demo_events(body: InjectEveRequest, db: Session = Depends(get_db)):
    """Safely inject controlled test EVE events into the pipeline for demonstration."""
    inserted = 0
    for ev in body.events:
        if process_eve_record(db, ev) is not None:
            inserted += 1
    return {"inserted": inserted}
