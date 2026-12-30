"""Temporary expiring download link service."""

import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from ..config import settings
from ..models import DownloadLink, FileRecord, User
from .audit_service import record_audit_event
from .encryption_service import decrypt_file


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _as_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def create_temporary_link(
    db: Session,
    user: User,
    file_id: int,
    expires_in_minutes: int,
    max_downloads: int,
    ip_address: str | None,
) -> tuple[DownloadLink, str]:
    file_record = db.query(FileRecord).filter(FileRecord.id == file_id, FileRecord.status == "ACTIVE").first()
    if not file_record:
        raise LookupError("File not found")
    if file_record.owner_id != user.id and user.role not in ("ADMIN", "MANAGER"):
        raise PermissionError("Not authorized to create sharing link for this file")
    if file_record.owner_id != user.id and user.role != "ADMIN":
        raise PermissionError("Only the file owner or admin can create sharing links")

    raw_token = secrets.token_urlsafe(32)
    token_hash = _hash_token(raw_token)
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=expires_in_minutes)

    link = DownloadLink(
        file_id=file_id,
        token_hash=token_hash,
        created_by=user.id,
        expires_at=expires_at,
        max_downloads=max_downloads,
        download_count=0,
        is_revoked=False,
    )
    db.add(link)
    db.commit()
    db.refresh(link)

    record_audit_event(
        db,
        action="LINK_CREATED",
        status="SUCCESS",
        details=f"Created temporary link #{link.id} (max_downloads={max_downloads}, ttl={expires_in_minutes}m)",
        user_id=user.id,
        file_id=file_id,
        ip_address=ip_address,
    )
    return link, raw_token


def list_user_links(db: Session, user: User) -> list[DownloadLink]:
    query = db.query(DownloadLink)
    if user.role != "ADMIN":
        query = query.filter(DownloadLink.created_by == user.id)
    return query.order_by(DownloadLink.created_at.desc()).all()


def revoke_link(db: Session, user: User, link_id: int, ip_address: str | None) -> None:
    link = db.query(DownloadLink).filter(DownloadLink.id == link_id).first()
    if not link:
        raise LookupError("Download link not found")
    if link.created_by != user.id and user.role != "ADMIN":
        raise PermissionError("Not authorized to revoke this link")

    link.is_revoked = True
    db.commit()

    record_audit_event(
        db,
        action="LINK_REVOKED",
        status="SUCCESS",
        details=f"Revoked temporary link #{link.id}",
        user_id=user.id,
        file_id=link.file_id,
        ip_address=ip_address,
    )


def download_via_link(
    db: Session, raw_token: str, ip_address: str | None
) -> tuple[FileRecord, bytes]:
    token_hash = _hash_token(raw_token)
    link = db.query(DownloadLink).filter(DownloadLink.token_hash == token_hash).first()
    if not link:
        record_audit_event(
            db,
            action="LINK_DOWNLOAD",
            status="DENIED",
            details="Attempted download with invalid temporary link token",
            ip_address=ip_address,
        )
        raise LookupError("Invalid download link")

    if link.is_revoked:
        record_audit_event(
            db,
            action="LINK_DOWNLOAD",
            status="DENIED",
            details=f"Attempted download using revoked link #{link.id}",
            file_id=link.file_id,
            ip_address=ip_address,
        )
        raise PermissionError("This download link has been revoked")

    if datetime.now(timezone.utc) > _as_utc(link.expires_at):
        record_audit_event(
            db,
            action="LINK_DOWNLOAD",
            status="DENIED",
            details=f"Attempted download using expired link #{link.id}",
            file_id=link.file_id,
            ip_address=ip_address,
        )
        raise PermissionError("This download link has expired")

    if link.download_count >= link.max_downloads:
        record_audit_event(
            db,
            action="LINK_DOWNLOAD",
            status="DENIED",
            details=f"Download limit reached for link #{link.id}",
            file_id=link.file_id,
            ip_address=ip_address,
        )
        raise PermissionError("Download limit reached for this link")

    file_record = (
        db.query(FileRecord).filter(FileRecord.id == link.file_id, FileRecord.status == "ACTIVE").first()
    )
    if not file_record:
        raise LookupError("Associated file is no longer available")

    storage_dir = settings.storage_dir.resolve()
    target_path = (storage_dir / file_record.encrypted_storage_name).resolve()
    if not target_path.is_relative_to(storage_dir) or not target_path.exists():
        raise LookupError("Encrypted file blob missing on server")

    plaintext = decrypt_file(target_path.read_bytes())
    link.download_count += 1
    db.commit()

    record_audit_event(
        db,
        action="LINK_DOWNLOAD",
        status="SUCCESS",
        details=f"Downloaded '{file_record.original_filename}' via temporary link #{link.id}",
        file_id=file_record.id,
        ip_address=ip_address,
    )
    return file_record, plaintext
