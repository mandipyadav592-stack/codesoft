"""File sharing routes."""

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import FileShare, User
from ..schemas import CreateShareRequest, ShareOut
from ..security import get_current_user
from ..services import create_share, list_received_shares, list_sent_shares, revoke_share

router = APIRouter(prefix="/api/shares", tags=["File Sharing"])


def _serialize_share(s: FileShare) -> ShareOut:
    return ShareOut(
        id=s.id,
        file_id=s.file_id,
        owner_id=s.owner_id,
        recipient_id=s.recipient_id,
        permission=s.permission,
        created_at=s.created_at,
        revoked_at=s.revoked_at,
        filename=s.file.original_filename if s.file else None,
        owner_username=s.owner.username if s.owner else None,
        recipient_username=s.recipient.username if s.recipient else None,
    )


@router.post("", response_model=ShareOut, status_code=status.HTTP_201_CREATED)
def share_file(
    body: CreateShareRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ip = request.client.host if request.client else None
    try:
        share = create_share(db, current_user, body.file_id, body.recipient, body.permission, ip)
        return _serialize_share(share)
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/sent", response_model=list[ShareOut])
def get_sent_shares(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return [_serialize_share(s) for s in list_sent_shares(db, current_user)]


@router.get("/received", response_model=list[ShareOut])
def get_received_shares(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return [_serialize_share(s) for s in list_received_shares(db, current_user)]


@router.delete("/{share_id}")
def delete_share(
    share_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ip = request.client.host if request.client else None
    try:
        revoke_share(db, current_user, share_id, ip)
        return {"message": "Share access revoked"}
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
