"""Audit logging service for VaultShare."""

from typing import Optional

from sqlalchemy.orm import Session

from ..models import AuditLog


def record_audit_event(
    db: Session,
    action: str,
    status: str,
    details: str,
    user_id: Optional[int] = None,
    file_id: Optional[int] = None,
    ip_address: Optional[str] = None,
) -> AuditLog:
    entry = AuditLog(
        user_id=user_id,
        file_id=file_id,
        action=action,
        ip_address=ip_address,
        status=status,
        details=details,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry
