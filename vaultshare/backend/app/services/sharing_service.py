"""File sharing and permission management service."""

from datetime import datetime, timezone

from sqlalchemy.orm import Session

from ..models import FileRecord, FileShare, User
from .audit_service import record_audit_event


def create_share(
    db: Session,
    owner: User,
    file_id: int,
    recipient_identifier: str,
    permission: str,
    ip_address: str | None,
) -> FileShare:
    file_record = db.query(FileRecord).filter(FileRecord.id == file_id, FileRecord.status == "ACTIVE").first()
    if not file_record:
        raise LookupError("File not found")
    if file_record.owner_id != owner.id and owner.role != "ADMIN":
        raise PermissionError("Only the file owner can share this file")

    recipient = (
        db.query(User)
        .filter((User.username == recipient_identifier) | (User.email == recipient_identifier.lower()))
        .first()
    )
    if not recipient or not recipient.is_active:
        raise LookupError("Recipient user not found or inactive")
    if recipient.id == file_record.owner_id:
        raise ValueError("Cannot share a file with its own owner")

    existing = (
        db.query(FileShare)
        .filter(FileShare.file_id == file_id, FileShare.recipient_id == recipient.id)
        .first()
    )
    if existing:
        existing.permission = permission
        existing.revoked_at = None
        share = existing
    else:
        share = FileShare(
            file_id=file_id,
            owner_id=file_record.owner_id,
            recipient_id=recipient.id,
            permission=permission,
        )
        db.add(share)

    db.commit()
    db.refresh(share)

    record_audit_event(
        db,
        action="FILE_SHARE",
        status="SUCCESS",
        details=f"Shared '{file_record.original_filename}' with '{recipient.username}' ({permission})",
        user_id=owner.id,
        file_id=file_id,
        ip_address=ip_address,
    )
    return share


def list_sent_shares(db: Session, user: User) -> list[FileShare]:
    return (
        db.query(FileShare)
        .filter(FileShare.owner_id == user.id, FileShare.revoked_at.is_(None))
        .order_by(FileShare.created_at.desc())
        .all()
    )


def list_received_shares(db: Session, user: User) -> list[FileShare]:
    return (
        db.query(FileShare)
        .filter(FileShare.recipient_id == user.id, FileShare.revoked_at.is_(None))
        .order_by(FileShare.created_at.desc())
        .all()
    )


def revoke_share(db: Session, user: User, share_id: int, ip_address: str | None) -> None:
    share = db.query(FileShare).filter(FileShare.id == share_id, FileShare.revoked_at.is_(None)).first()
    if not share:
        raise LookupError("Share record not found")
    if share.owner_id != user.id and user.role != "ADMIN":
        raise PermissionError("Not authorized to revoke this share")

    share.revoked_at = datetime.now(timezone.utc)
    db.commit()

    record_audit_event(
        db,
        action="SHARE_REVOKED",
        status="SUCCESS",
        details=f"Revoked share #{share.id} for file #{share.file_id}",
        user_id=user.id,
        file_id=share.file_id,
        ip_address=ip_address,
    )
