"""Authentication routes."""

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import User
from ..schemas import ChangePasswordRequest, LoginRequest, RegisterRequest, TokenResponse, UserOut
from ..security import get_current_user, login_rate_limiter, revoke_token_jti
from ..services import authenticate_user, change_user_password, record_audit_event, register_user

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def register(body: RegisterRequest, request: Request, db: Session = Depends(get_db)):
    ip = request.client.host if request.client else None
    try:
        return register_user(db, body.username, body.email, body.password, ip)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest, request: Request, db: Session = Depends(get_db)):
    ip = request.client.host if request.client else "unknown"
    rate_key = f"{ip}:{body.username.lower()}"
    if not login_rate_limiter.check_and_record(rate_key):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Please try again later.",
        )

    try:
        user, token = authenticate_user(db, body.username, body.password, ip)
        login_rate_limiter.reset(rate_key)
        return TokenResponse(access_token=token, user=UserOut.model_validate(user))
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc


@router.post("/logout")
def logout(request: Request, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    jti = getattr(current_user, "_token_jti", None)
    if jti:
        revoke_token_jti(jti)
    ip = request.client.host if request.client else None
    record_audit_event(
        db,
        action="USER_LOGOUT",
        status="SUCCESS",
        details=f"User '{current_user.username}' logged out",
        user_id=current_user.id,
        ip_address=ip,
    )
    return {"message": "Logged out successfully"}


@router.get("/me", response_model=UserOut)
def me(current_user: User = Depends(get_current_user)):
    return current_user


@router.post("/change-password")
def change_password(
    body: ChangePasswordRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ip = request.client.host if request.client else None
    try:
        change_user_password(db, current_user, body.current_password, body.new_password, ip)
        return {"message": "Password updated successfully"}
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
