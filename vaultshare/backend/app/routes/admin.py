"""Administrator routes for user/role management and security audit logs."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import AuditLog, FileRecord, User
from ..schemas import AuditLogOut, RoleUpdateRequest, StatusUpdateRequest, UserOut
from ..security import require_roles
from ..services import record_audit_event

router = APIRouter(prefix="/api/admin", tags=["Administration"])


@router.get("/users", response_model=list[UserOut])
def list_users(
    _: User = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
):
    return db.query(User).order_by(User.id.asc()).all()


@router.patch("/users/{user_id}/role", response_model=UserOut)
def update_user_role(
    user_id: int,
    body: RoleUpdateRequest,
    request: Request,
    admin: User = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    old_role = user.role
    user.role = body.role
    db.commit()
    db.refresh(user)

    ip = request.client.host if request.client else None
    record_audit_event(
        db,
        action="ADMIN_ROLE_CHANGE",
        status="SUCCESS",
        details=f"Admin '{admin.username}' changed '{user.username}' role {old_role} -> {body.role}",
        user_id=admin.id,
        ip_address=ip,
    )
    return user


@router.patch("/users/{user_id}/status", response_model=UserOut)
def update_user_status(
    user_id: int,
    body: StatusUpdateRequest,
    request: Request,
    admin: User = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if user.id == admin.id and not body.is_active:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot deactivate yourself")

    user.is_active = body.is_active
    db.commit()
    db.refresh(user)

    ip = request.client.host if request.client else None
    record_audit_event(
        db,
        action="ADMIN_STATUS_CHANGE",
        status="SUCCESS",
        details=f"Admin '{admin.username}' set '{user.username}' active={body.is_active}",
        user_id=admin.id,
        ip_address=ip,
    )
    return user


@router.get("/audit-logs", response_model=list[AuditLogOut])
def get_audit_logs(
    action: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    _: User = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
):
    q = db.query(AuditLog)
    if action:
        q = q.filter(AuditLog.action == action)
    return q.order_by(AuditLog.timestamp.desc()).limit(limit).all()


@router.get("/summary")
def admin_summary(
    _: User = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
):
    total_users = db.query(func.count(User.id)).scalar() or 0
    active_users = db.query(func.count(User.id)).filter(User.is_active.is_(True)).scalar() or 0
    total_files = db.query(func.count(FileRecord.id)).filter(FileRecord.status == "ACTIVE").scalar() or 0
    total_storage = (
        db.query(func.sum(FileRecord.file_size)).filter(FileRecord.status == "ACTIVE").scalar() or 0
    )
    role_rows = db.query(User.role, func.count(User.id)).group_by(User.role).all()
    return {
        "total_users": total_users,
        "active_users": active_users,
        "total_files": total_files,
        "total_encrypted_storage": total_storage,
        "role_distribution": [{"role": r, "count": c} for r, c in role_rows],
    }
