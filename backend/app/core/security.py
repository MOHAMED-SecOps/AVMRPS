from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Optional
from uuid import UUID

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from passlib.context import CryptContext
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.models import User, UserRole
from app.db.session import get_db

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")


def _require_jwt_secret() -> str:
    settings = get_settings()
    if not settings.JWT_SECRET_KEY:
        raise RuntimeError(
            "JWT_SECRET_KEY is not configured. Set it in .env or environment variables."
        )
    return settings.JWT_SECRET_KEY


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)


def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)


def create_access_token(
    subject: str | UUID,
    role: str,
    expires_delta: Optional[timedelta] = None,
) -> str:
    settings = get_settings()
    secret = _require_jwt_secret()
    expire = datetime.now(timezone.utc) + (
        expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    payload: dict[str, Any] = {
        "sub": str(subject),
        "role": role,
        "purpose": "access",
        "exp": expire,
        "iat": datetime.now(timezone.utc),
    }
    return jwt.encode(payload, secret, algorithm=settings.JWT_ALGORITHM)


def create_mfa_token(
    subject: str | UUID,
    expires_minutes: int = 5,
) -> str:
    settings = get_settings()
    secret = _require_jwt_secret()
    expire = datetime.now(timezone.utc) + timedelta(minutes=expires_minutes)
    payload: dict[str, Any] = {
        "sub": str(subject),
        "purpose": "mfa_challenge",
        "exp": expire,
        "iat": datetime.now(timezone.utc),
    }
    return jwt.encode(payload, secret, algorithm=settings.JWT_ALGORITHM)


def create_mfa_setup_token(
    subject: str | UUID,
    expires_minutes: int = 10,
) -> str:
    settings = get_settings()
    secret = _require_jwt_secret()
    expire = datetime.now(timezone.utc) + timedelta(minutes=expires_minutes)
    payload: dict[str, Any] = {
        "sub": str(subject),
        "purpose": "mfa_setup",
        "exp": expire,
        "iat": datetime.now(timezone.utc),
    }
    return jwt.encode(payload, secret, algorithm=settings.JWT_ALGORITHM)


def decode_access_token(token: str) -> dict[str, Any]:
    settings = get_settings()
    secret = _require_jwt_secret()
    return jwt.decode(token, secret, algorithms=[settings.JWT_ALGORITHM])


def decode_mfa_token(token: str) -> UUID:
    payload = decode_access_token(token)
    if payload.get("purpose") != "mfa_challenge":
        raise JWTError("Invalid MFA challenge token purpose")
    sub = payload.get("sub")
    if not sub:
        raise JWTError("Missing subject in MFA challenge token")
    return UUID(sub)


def decode_mfa_setup_token(token: str) -> UUID:
    payload = decode_access_token(token)
    if payload.get("purpose") != "mfa_setup":
        raise JWTError("Invalid MFA setup token purpose")
    sub = payload.get("sub")
    if not sub:
        raise JWTError("Missing subject in MFA setup token")
    return UUID(sub)


def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> User:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate authentication credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = decode_access_token(token)
        if payload.get("purpose") in ("mfa_challenge", "mfa_setup"):
            raise credentials_exception
        sub = payload.get("sub")
        if not sub:
            raise credentials_exception
        user_id = UUID(sub)
    except (JWTError, ValueError, RuntimeError):
        raise credentials_exception

    user = db.scalar(select(User).where(User.id == user_id))
    if user is None or not user.is_active:
        raise credentials_exception
    return user


def require_roles(*allowed_roles: UserRole) -> Callable[[User], User]:
    allowed_values = {role.value for role in allowed_roles}

    def _dependency(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in allowed_values:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this action",
            )
        return current_user

    return _dependency
