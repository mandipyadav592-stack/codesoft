"""Secure file upload, encrypted storage, authorized download, and secure deletion service."""

import os
import secrets
from pathlib import Path

from fastapi import UploadFile
from sqlalchemy.orm import Session

from ..config import settings
from ..models import FileRecord, FileShare, User
from .audit_service import record_audit_event
from .encryption_service import decrypt_file, encrypt_file

ALLOWED_MIME_TYPES = {
    "application/pdf",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "text/plain",
    "text/csv",
    "image/png",
    "image/jpeg",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/zip",
    "application/x-zip-compressed",
    "application/octet-stream",
}


def _sanitize_filename(raw_name: str) -> str:
    # Strip any directory components to prevent path traversal
    base = Path(raw_name or "unnamed.txt").name
    return base.replace("\x00", "")[:255]


async def upload_and_encrypt_file(
    db: Session,
    owner: User,
    upload: UploadFile,
    ip_address: str | None,
) -> FileRecord:
    clean_name = _sanitize_filename(upload.filename or "")
    ext = Path(clean_name).suffix.lower()
    if ext not in settings.allowed_extensions:
        record_audit_event(
            db,
            action="FILE_UPLOAD",
            status="DENIED",
            details=f"Rejected disallowed file extension '{ext}' for '{clean_name}'",
            user_id=owner.id,
            ip_address=ip_address,
        )
        raise ValueError(f"File extension '{ext}' is not permitted")

    mime_type = (upload.content_type or "application/octet-stream").lower()
    if mime_type not in ALLOWED_MIME_TYPES:
        record_audit_event(
            db,
            action="FILE_UPLOAD",
            status="DENIED",
            details=f"Rejected disallowed MIME type '{mime_type}' for '{clean_name}'",
            user_id=owner.id,
            ip_address=ip_address,
        )
        raise ValueError(f"MIME type '{mime_type}' is not permitted")

    plaintext = await upload.read()
    if len(plaintext) == 0:
        raise ValueError("Empty files cannot be uploaded")
    if len(plaintext) > settings.max_file_size_bytes:
        raise ValueError(f"File exceeds maximum allowed size ({settings.max_file_size_bytes} bytes)")

    storage_name = f"{secrets.token_hex(24)}.enc"
    storage_dir = settings.storage_dir.resolve()
    storage_dir.mkdir(parents=True, exist_ok=True)
    target_path = (storage_dir / storage_name).resolve()
    if not target_path.is_relative_to(storage_dir):
        raise ValueError("Invalid storage path")

    encrypted_blob = encrypt_file(plaintext)
    target_path.write_bytes(encrypted_blob)

    record = FileRecord(
        owner_id=owner.id,
        original_filename=clean_name,
        encrypted_storage_name=storage_name,
        file_size=len(plaintext),
        mime_type=mime_type,
        encryption_algorithm="AES-256-GCM",
        status="ACTIVE",
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    record_audit_event(
        db,
        action="FILE_UPLOAD",
        status="SUCCESS",
        details=f"Uploaded and encrypted '{clean_name}' ({len(plaintext)} bytes)",
        user_id=owner.id,
        file_id=record.id,
        ip_address=ip_address,
    )
    return record


def _user_has_file_access(db: Session, user: User, file_record: FileRecord, required: str = "VIEW") -> bool:
    if file_record.owner_id == user.id:
        return True
    if user.role == "ADMIN" and required == "VIEW":
        return True

    share = (
        db.query(FileShare)
        .filter(
            FileShare.file_id == file_record.id,
            FileShare.recipient_id == user.id,
            FileShare.revoked_at.is_(None),
        )
        .first()
    )
    if not share:
        return False

    hierarchy = {"VIEW": 1, "DOWNLOAD": 2, "EDIT_METADATA": 3, "OWNER": 4}
    return hierarchy.get(share.permission, 0) >= hierarchy.get(required, 1)


def get_authorized_file(
    db: Session, user: User, file_id: int, required: str = "VIEW", ip_address: str | None = None
) -> FileRecord:
    record = db.query(FileRecord).filter(FileRecord.id == file_id, FileRecord.status == "ACTIVE").first()
    if not record:
        raise LookupError("File not found")
    if not _user_has_file_access(db, user, record, required=required):
        record_audit_event(
            db,
            action="FILE_ACCESS",
            status="DENIED",
            details=f"Unauthorized {required} attempt on file #{file_id} by '{user.username}'",
            user_id=user.id,
            file_id=file_id,
            ip_address=ip_address,
        )
        raise PermissionError("You do not have permission to access this file")
    return record


def list_accessible_files(db: Session, user: User, search: str | None = None) -> list[FileRecord]:
    query = db.query(FileRecord).filter(FileRecord.status == "ACTIVE")
    if user.role != "ADMIN":
        shared_ids = (
            db.query(FileShare.file_id)
            .filter(FileShare.recipient_id == user.id, FileShare.revoked_at.is_(None))
        )
        query = query.filter((FileRecord.owner_id == user.id) | (FileRecord.id.in_(shared_ids)))
    if search:
        query = query.filter(FileRecord.original_filename.ilike(f"%{search}%"))
    return query.order_by(FileRecord.created_at.desc()).all()


def download_and_decrypt_file(
    db: Session, user: User, file_id: int, ip_address: str | None
) -> tuple[FileRecord, bytes]:
    record = get_authorized_file(db, user, file_id, required="DOWNLOAD", ip_address=ip_address)
    storage_dir = settings.storage_dir.resolve()
    target_path = (storage_dir / record.encrypted_storage_name).resolve()
    if not target_path.is_relative_to(storage_dir) or not target_path.exists():
        raise LookupError("Encrypted file blob missing on server")

    encrypted_blob = target_path.read_bytes()
    plaintext = decrypt_file(encrypted_blob)

    record_audit_event(
        db,
        action="FILE_DOWNLOAD",
        status="SUCCESS",
        details=f"Decrypted and downloaded '{record.original_filename}'",
        user_id=user.id,
        file_id=record.id,
        ip_address=ip_address,
    )
    return record, plaintext


def delete_user_file(db: Session, user: User, file_id: int, ip_address: str | None) -> None:
    record = db.query(FileRecord).filter(FileRecord.id == file_id, FileRecord.status == "ACTIVE").first()
    if not record:
        raise LookupError("File not found")
    if record.owner_id != user.id and user.role != "ADMIN":
        record_audit_event(
            db,
            action="FILE_DELETE",
            status="DENIED",
            details=f"Unauthorized delete attempt on file #{file_id} by '{user.username}'",
            user_id=user.id,
            file_id=file_id,
            ip_address=ip_address,
        )
        raise PermissionError("Only the file owner or an administrator can delete this file")

    storage_dir = settings.storage_dir.resolve()
    target_path = (storage_dir / record.encrypted_storage_name).resolve()
    if target_path.is_relative_to(storage_dir) and target_path.exists():
        # Overwrite encrypted bytes with random data before unlinking
        size = target_path.stat().st_size
        if size > 0:
            with target_path.open("r+b") as f:
                f.write(os.urandom(size))
                f.flush()
        target_path.unlink()

    record.status = "DELETED"
    db.commit()

    record_audit_event(
        db,
        action="FILE_DELETE",
        status="SUCCESS",
        details=f"Securely deleted '{record.original_filename}'",
        user_id=user.id,
        file_id=record.id,
        ip_address=ip_address,
    )
