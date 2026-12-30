"""Dashboard statistics, charts, and recent activity routes."""

from pathlib import Path

from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import AuditLog, DownloadLink, FileRecord, FileShare, User
from ..schemas import AuditLogOut
from ..security import get_current_user

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/stats")
def dashboard_stats(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    is_admin = current_user.role == "ADMIN"

    file_q = db.query(FileRecord).filter(FileRecord.status == "ACTIVE")
    if not is_admin:
        file_q = file_q.filter(FileRecord.owner_id == current_user.id)

    files = file_q.all()
    total_files = len(files)
    total_storage = sum(f.file_size for f in files)

    share_q = db.query(func.count(FileShare.id)).filter(FileShare.revoked_at.is_(None))
    if not is_admin:
        share_q = share_q.filter(
            (FileShare.owner_id == current_user.id) | (FileShare.recipient_id == current_user.id)
        )
    total_shared = share_q.scalar() or 0

    link_q = db.query(func.count(DownloadLink.id)).filter(DownloadLink.is_revoked.is_(False))
    if not is_admin:
        link_q = link_q.filter(DownloadLink.created_by == current_user.id)
    active_links = link_q.scalar() or 0

    # File type distribution
    type_counts: dict[str, int] = {}
    for f in files:
        ext = Path(f.original_filename).suffix.upper().lstrip(".") or "OTHER"
        type_counts[ext] = type_counts.get(ext, 0) + 1

    # Uploads vs Downloads activity counts
    log_q = db.query(AuditLog.action, func.count(AuditLog.id))
    if not is_admin:
        log_q = log_q.filter(AuditLog.user_id == current_user.id)
    action_rows = log_q.group_by(AuditLog.action).all()
    activity_counts = {act: cnt for act, cnt in action_rows}

    return {
        "total_files": total_files,
        "encrypted_files": total_files,
        "total_shared": total_shared,
        "active_links": active_links,
        "storage_used_bytes": total_storage,
        "file_type_distribution": [{"name": k, "count": v} for k, v in type_counts.items()],
        "activity_distribution": [{"action": k, "count": v} for k, v in activity_counts.items()],
    }


@router.get("/recent-activity", response_model=list[AuditLogOut])
def recent_activity(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    q = db.query(AuditLog)
    if current_user.role != "ADMIN":
        q = q.filter(AuditLog.user_id == current_user.id)
    return q.order_by(AuditLog.timestamp.desc()).limit(25).all()


@router.get("/storage")
def storage_summary(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    q = db.query(FileRecord).filter(FileRecord.status == "ACTIVE")
    if current_user.role != "ADMIN":
        q = q.filter(FileRecord.owner_id == current_user.id)
    files = q.order_by(FileRecord.created_at.asc()).all()

    by_day: dict[str, dict] = {}
    for f in files:
        day = f.created_at.strftime("%Y-%m-%d")
        if day not in by_day:
            by_day[day] = {"date": day, "uploads": 0, "bytes": 0}
        by_day[day]["uploads"] += 1
        by_day[day]["bytes"] += f.file_size

    return {
        "total_bytes": sum(f.file_size for f in files),
        "timeline": list(by_day.values()),
    }
