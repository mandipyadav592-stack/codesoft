"""Authentication service for user registration, login, and password updates."""

from sqlalchemy.orm import Session

from ..models import User
from ..security import create_access_token, hash_password, verify_password
from .audit_service import record_audit_event


def register_user(db: Session, username: str, email: str, password: str, ip_address: str | None) -> User:
    if db.query(User).filter((User.username == username) | (User.email == email)).first():
        raise ValueError("Username or email already registered")

    # First registered user becomes ADMIN for easy initial setup; subsequent users default to USER
    is_first = db.query(User.id).count() == 0
    role = "ADMIN" if is_first else "USER"

    user = User(
        username=username,
        email=email.lower(),
        password_hash=hash_password(password),
        role=role,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    record_audit_event(
        db,
        action="USER_REGISTER",
        status="SUCCESS",
        details=f"Registered user '{username}' with role {role}",
        user_id=user.id,
        ip_address=ip_address,
    )
    return user


def authenticate_user(db: Session, username: str, password: str, ip_address: str | None) -> tuple[User, str]:
    user = db.query(User).filter((User.username == username) | (User.email == username)).first()
    if not user or not verify_password(password, user.password_hash):
        record_audit_event(
            db,
            action="USER_LOGIN",
            status="DENIED",
            details=f"Failed login attempt for '{username}'",
            user_id=user.id if user else None,
            ip_address=ip_address,
        )
        raise PermissionError("Invalid credentials")

    if not user.is_active:
        record_audit_event(
            db,
            action="USER_LOGIN",
            status="DENIED",
            details=f"Inactive account login attempt for '{username}'",
            user_id=user.id,
            ip_address=ip_address,
        )
        raise PermissionError("Account is disabled")

    token = create_access_token(user)
    record_audit_event(
        db,
        action="USER_LOGIN",
        status="SUCCESS",
        details=f"User '{user.username}' logged in",
        user_id=user.id,
        ip_address=ip_address,
    )
    return user, token


def change_user_password(
    db: Session, user: User, current_password: str, new_password: str, ip_address: str | None
) -> None:
    if not verify_password(current_password, user.password_hash):
        record_audit_event(
            db,
            action="PASSWORD_CHANGE",
            status="DENIED",
            details="Current password verification failed",
            user_id=user.id,
            ip_address=ip_address,
        )
        raise PermissionError("Current password is incorrect")

    user.password_hash = hash_password(new_password)
    db.commit()
    record_audit_event(
        db,
        action="PASSWORD_CHANGE",
        status="SUCCESS",
        details=f"User '{user.username}' changed password",
        user_id=user.id,
        ip_address=ip_address,
    )
