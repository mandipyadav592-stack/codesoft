"""Pydantic schemas for VaultShare API."""

from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    email: str = Field(..., min_length=5, max_length=128)
    password: str = Field(..., min_length=8, max_length=128)


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=128)
    password: str = Field(..., min_length=1, max_length=128)


class UserOut(BaseModel):
    id: int
    username: str
    email: str
    role: str
    is_active: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=8, max_length=128)


class RoleUpdateRequest(BaseModel):
    role: Literal["ADMIN", "MANAGER", "USER"]


class StatusUpdateRequest(BaseModel):
    is_active: bool


class FileOut(BaseModel):
    id: int
    owner_id: int
    original_filename: str
    file_size: int
    mime_type: str
    encryption_algorithm: str
    created_at: datetime
    updated_at: datetime
    status: str

    model_config = {"from_attributes": True}


class CreateShareRequest(BaseModel):
    file_id: int
    recipient: str = Field(..., min_length=1, max_length=128)
    permission: Literal["VIEW", "DOWNLOAD", "EDIT_METADATA", "OWNER"] = "DOWNLOAD"


class ShareOut(BaseModel):
    id: int
    file_id: int
    owner_id: int
    recipient_id: int
    permission: str
    created_at: datetime
    revoked_at: Optional[datetime] = None
    filename: Optional[str] = None
    owner_username: Optional[str] = None
    recipient_username: Optional[str] = None

    model_config = {"from_attributes": True}


class CreateLinkRequest(BaseModel):
    file_id: int
    expires_in_minutes: int = Field(default=60, ge=1, le=10080)
    max_downloads: int = Field(default=1, ge=1, le=1000)


class DownloadLinkOut(BaseModel):
    id: int
    file_id: int
    filename: Optional[str] = None
    expires_at: datetime
    max_downloads: int
    download_count: int
    is_revoked: bool
    created_at: datetime
    share_url: Optional[str] = None

    model_config = {"from_attributes": True}


class AuditLogOut(BaseModel):
    id: int
    user_id: Optional[int] = None
    file_id: Optional[int] = None
    action: str
    ip_address: Optional[str] = None
    timestamp: datetime
    status: str
    details: str

    model_config = {"from_attributes": True}
