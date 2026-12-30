"""Temporary expiring download link routes."""

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import Response
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import User
from ..schemas import CreateLinkRequest, DownloadLinkOut
from ..security import get_current_user
from ..services import create_temporary_link, download_via_link, list_user_links, revoke_link

router = APIRouter(prefix="/api/links", tags=["Temporary Links"])


@router.post("/create", response_model=DownloadLinkOut, status_code=status.HTTP_201_CREATED)
def create_link(
    body: CreateLinkRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ip = request.client.host if request.client else None
    try:
        link, raw_token = create_temporary_link(
            db, current_user, body.file_id, body.expires_in_minutes, body.max_downloads, ip
        )
        return DownloadLinkOut(
            id=link.id,
            file_id=link.file_id,
            filename=link.file.original_filename if link.file else None,
            expires_at=link.expires_at,
            max_downloads=link.max_downloads,
            download_count=link.download_count,
            is_revoked=link.is_revoked,
            created_at=link.created_at,
            share_url=f"/api/links/download/{raw_token}",
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc


@router.get("", response_model=list[DownloadLinkOut])
def get_links(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    links = list_user_links(db, current_user)
    return [
        DownloadLinkOut(
            id=l.id,
            file_id=l.file_id,
            filename=l.file.original_filename if l.file else None,
            expires_at=l.expires_at,
            max_downloads=l.max_downloads,
            download_count=l.download_count,
            is_revoked=l.is_revoked,
            created_at=l.created_at,
        )
        for l in links
    ]


@router.get("/download/{token}")
def download_by_token(token: str, request: Request, db: Session = Depends(get_db)):
    ip = request.client.host if request.client else None
    try:
        record, plaintext = download_via_link(db, token, ip)
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc)) from exc

    return Response(
        content=plaintext,
        media_type=record.mime_type or "application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{record.original_filename}"'},
    )


@router.delete("/{link_id}")
def delete_link(
    link_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ip = request.client.host if request.client else None
    try:
        revoke_link(db, current_user, link_id, ip)
        return {"message": "Download link revoked"}
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
