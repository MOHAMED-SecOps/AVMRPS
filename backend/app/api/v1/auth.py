import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from jose import JWTError
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.api.v1.schemas import (
    ForgotPasswordRequest,
    LoginRequest,
    MessageOut,
    MfaDisableRequest,
    MfaLoginRequest,
    MfaSetupOut,
    MfaStatusOut,
    MfaVerifySetupOut,
    MfaVerifySetupRequest,
    RegisterRequest,
    ResetPasswordRequest,
    SetupStatusOut,
    TokenOut,
    UserOut,
    UserUpdateRequest,
)
from app.core.config import get_settings
from app.core.mfa import (
    build_otpauth_uri,
    consume_recovery_code,
    decrypt_mfa_secret,
    encrypt_mfa_secret,
    generate_qr_data_url,
    generate_recovery_codes,
    generate_totp_secret,
    get_global_mfa_policy,
    is_mfa_effectively_required,
    rotate_mfa_secret_if_needed,
    verify_totp_code,
)
from app.core.rate_limiter import auth_rate_limit
from app.core.scoping import count_accessible_findings_by_user
from app.core.security import (
    create_access_token,
    create_mfa_setup_token,
    create_mfa_token,
    decode_mfa_setup_token,
    decode_mfa_token,
    get_current_user,
    get_password_hash,
    require_roles,
    verify_password,
)
from app.db.models import AuditLog, PasswordResetToken, User, UserRole
from app.db.session import get_db
from app.tasks.notification_tasks import dispatch_password_reset_email

router = APIRouter(prefix="/auth", tags=["auth"])


def issue_password_reset_token(db: Session, user: User) -> tuple[str, str, int]:
    """Create a cryptographically secure reset token, store its SHA-256 hash, and return (raw_token, reset_url, expires_min)."""
    settings = get_settings()
    expires_minutes = max(5, int(settings.PASSWORD_RESET_TOKEN_EXPIRE_MINUTES))
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=expires_minutes)
    db.add(
        PasswordResetToken(
            user_id=user.id,
            token_hash=token_hash,
            expires_at=expires_at,
        )
    )
    base_url = settings.FRONTEND_URL.rstrip("/")
    reset_url = f"{base_url}/reset-password?token={raw_token}"
    return raw_token, reset_url, expires_minutes


def serialize_user(
    user: User,
    assigned_findings_count: int = 0,
    policy: Optional[dict[str, bool]] = None,
) -> UserOut:
    effective_req = (
        is_mfa_effectively_required(user, policy)
        if policy is not None
        else bool(user.mfa_required)
    )
    return UserOut(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        role=user.role,
        is_active=user.is_active,
        mfa_enabled=bool(user.mfa_enabled),
        mfa_required=bool(user.mfa_required),
        mfa_effectively_required=effective_req,
        assigned_findings_count=assigned_findings_count,
        created_at=user.created_at,
    )


def _authenticate_user(db: Session, email: str, password: str) -> User:
    normalized_email = email.strip().lower()
    user = db.scalar(select(User).where(User.email == normalized_email))
    if user is None or not user.is_active or not verify_password(password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )
    return user


def _build_login_response(db: Session, user: User) -> TokenOut:
    policy = get_global_mfa_policy(db)
    if user.mfa_enabled and user.mfa_secret:
        mfa_token = create_mfa_token(subject=user.id)
        return TokenOut(
            mfa_required=True,
            mfa_setup_required=False,
            mfa_token=mfa_token,
            access_token=None,
            user=None,
        )

    if is_mfa_effectively_required(user, policy):
        raw_secret = generate_totp_secret()
        otpauth_uri = build_otpauth_uri(user.email, raw_secret)
        qr_code_data_url = generate_qr_data_url(otpauth_uri)
        user.mfa_secret = encrypt_mfa_secret(raw_secret)
        db.commit()

        setup_token = create_mfa_setup_token(subject=user.id)
        return TokenOut(
            mfa_required=False,
            mfa_setup_required=True,
            mfa_token=setup_token,
            mfa_setup=MfaSetupOut(
                secret=raw_secret,
                otpauth_uri=otpauth_uri,
                qr_code_data_url=qr_code_data_url,
            ),
            access_token=None,
            user=None,
        )

    token = create_access_token(subject=user.id, role=user.role)
    counts = count_accessible_findings_by_user(db, [user.id])
    return TokenOut(
        access_token=token,
        user=serialize_user(user, counts.get(user.id, 0), policy),
        mfa_required=False,
        mfa_setup_required=False,
    )


@router.get("/setup-status", response_model=SetupStatusOut)
def get_setup_status(db: Session = Depends(get_db)) -> SetupStatusOut:
    user_count = db.scalar(select(func.count()).select_from(User)) or 0
    return SetupStatusOut(needs_setup=(user_count == 0))


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def register_user(
    payload: RegisterRequest,
    db: Session = Depends(get_db),
) -> UserOut:
    """
    Bootstrap the first Admin account when no users exist yet;
    all subsequent registrations require an authenticated Admin via /auth/users.
    """
    user_count = db.scalar(select(func.count()).select_from(User)) or 0
    if user_count > 0:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Initial setup already completed. An Admin must create additional users.",
        )

    normalized_email = payload.email.strip().lower()
    user = User(
        email=normalized_email,
        hashed_password=get_password_hash(payload.password),
        full_name=payload.full_name.strip(),
        role=UserRole.ADMIN.value,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    policy = get_global_mfa_policy(db)
    return serialize_user(user, 0, policy)


@router.post("/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def admin_create_user(
    payload: RegisterRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> UserOut:
    normalized_email = payload.email.strip().lower()
    existing = db.scalar(select(User).where(User.email == normalized_email))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with this email already exists",
        )
    user = User(
        email=normalized_email,
        hashed_password=get_password_hash(payload.password),
        full_name=payload.full_name.strip(),
        role=payload.role.value,
        is_active=True,
    )
    db.add(user)
    db.flush()
    db.add(
        AuditLog(
            ticket_id=None,
            actor_id=admin.id,
            action="USER_CREATED",
            state_before=None,
            state_after={
                "user_id": str(user.id),
                "email": user.email,
                "role": user.role,
            },
        )
    )
    db.commit()
    db.refresh(user)
    policy = get_global_mfa_policy(db)
    return serialize_user(user, 0, policy)


@router.post(
    "/login",
    response_model=TokenOut,
    dependencies=[
        Depends(
            auth_rate_limit(
                "login",
                limit_setting="AUTH_LOGIN_RATE_LIMIT",
                window_setting="AUTH_LOGIN_RATE_WINDOW_SECONDS",
            )
        )
    ],
)
def login_json(payload: LoginRequest, db: Session = Depends(get_db)) -> TokenOut:
    user = _authenticate_user(db, payload.email, payload.password)
    return _build_login_response(db, user)


@router.post(
    "/forgot-password",
    response_model=MessageOut,
    dependencies=[
        Depends(
            auth_rate_limit(
                "forgot_password",
                limit_setting="AUTH_PASSWORD_RESET_RATE_LIMIT",
                window_setting="AUTH_PASSWORD_RESET_RATE_WINDOW_SECONDS",
            )
        )
    ],
)
def forgot_password(
    payload: ForgotPasswordRequest,
    db: Session = Depends(get_db),
) -> MessageOut:
    """Send a password reset link without disclosing whether the email exists."""
    generic_msg = "If an account exists for that email, a password reset link has been sent."
    normalized_email = payload.email.strip().lower()
    user = db.scalar(select(User).where(User.email == normalized_email))
    if user is not None and user.is_active:
        _, reset_url, expires_minutes = issue_password_reset_token(db, user)
        db.commit()
        dispatch_password_reset_email(
            recipient=user.email,
            reset_url=reset_url,
            recipient_name=user.full_name,
            expires_minutes=expires_minutes,
        )
    return MessageOut(message=generic_msg)


@router.post(
    "/reset-password",
    response_model=MessageOut,
    dependencies=[
        Depends(
            auth_rate_limit(
                "reset_password",
                limit_setting="AUTH_PASSWORD_RESET_RATE_LIMIT",
                window_setting="AUTH_PASSWORD_RESET_RATE_WINDOW_SECONDS",
            )
        )
    ],
)
def reset_password(
    payload: ResetPasswordRequest,
    db: Session = Depends(get_db),
) -> MessageOut:
    """Validate SHA-256 reset token, update password, invalidate all unused tokens, and audit log."""
    raw_token = payload.token.strip()
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    record = db.scalar(
        select(PasswordResetToken).where(PasswordResetToken.token_hash == token_hash)
    )
    now = datetime.now(timezone.utc)
    if record is None or record.used_at is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid, expired, or already used password reset link.",
        )

    exp = record.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    if exp < now:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This password reset link has expired. Please request a new one.",
        )

    user = db.scalar(select(User).where(User.id == record.user_id))
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This account is inactive or no longer exists.",
        )

    user.hashed_password = get_password_hash(payload.new_password)
    record.used_at = now

    # Invalidate any other unused reset tokens for this user
    db.execute(
        update(PasswordResetToken)
        .where(
            PasswordResetToken.user_id == user.id,
            PasswordResetToken.used_at.is_(None),
        )
        .values(used_at=now)
    )
    db.add(
        AuditLog(
            ticket_id=None,
            actor_id=user.id,
            action="PASSWORD_RESET_COMPLETED",
            state_before=None,
            state_after={
                "user_id": str(user.id),
                "email": user.email,
                "timestamp": now.isoformat(),
            },
        )
    )
    db.commit()
    return MessageOut(
        message="Your password has been reset successfully. You can now sign in with your new password."
    )


@router.post(
    "/login/mfa",
    response_model=TokenOut,
    dependencies=[
        Depends(
            auth_rate_limit(
                "login_mfa",
                limit_setting="AUTH_MFA_RATE_LIMIT",
                window_setting="AUTH_MFA_RATE_WINDOW_SECONDS",
            )
        )
    ],
)
def login_verify_mfa(payload: MfaLoginRequest, db: Session = Depends(get_db)) -> TokenOut:
    try:
        user_id = decode_mfa_token(payload.mfa_token)
    except (JWTError, ValueError, RuntimeError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="MFA session expired or invalid. Please sign in again.",
        )

    user = db.scalar(select(User).where(User.id == user_id))
    if user is None or not user.is_active or not user.mfa_enabled or not user.mfa_secret:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="MFA verification is not available for this account.",
        )

    raw_secret = decrypt_mfa_secret(user.mfa_secret)
    totp_ok = bool(raw_secret and verify_totp_code(raw_secret, payload.code))

    used_recovery = False
    if not totp_ok:
        matched, remaining = consume_recovery_code(payload.code, list(user.mfa_recovery_codes or []))
        if matched:
            user.mfa_recovery_codes = remaining
            used_recovery = True
        else:
            db.add(
                AuditLog(
                    ticket_id=None,
                    actor_id=user.id,
                    action="MFA_LOGIN_FAILED",
                    state_before=None,
                    state_after={"email": user.email, "reason": "invalid_code"},
                )
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid authenticator or recovery code",
            )

    rotated = rotate_mfa_secret_if_needed(user)
    if used_recovery:
        db.add(
            AuditLog(
                ticket_id=None,
                actor_id=user.id,
                action="MFA_RECOVERY_CODE_USED",
                state_before=None,
                state_after={
                    "email": user.email,
                    "remaining_recovery_codes": len(user.mfa_recovery_codes or []),
                },
            )
        )
        db.commit()
    elif rotated:
        db.commit()

    token = create_access_token(subject=user.id, role=user.role)
    counts = count_accessible_findings_by_user(db, [user.id])
    policy = get_global_mfa_policy(db)
    return TokenOut(
        access_token=token,
        user=serialize_user(user, counts.get(user.id, 0), policy),
        mfa_required=False,
        mfa_setup_required=False,
    )


@router.post(
    "/login/mfa-setup/verify",
    response_model=TokenOut,
    dependencies=[
        Depends(
            auth_rate_limit(
                "login_mfa_setup",
                limit_setting="AUTH_MFA_RATE_LIMIT",
                window_setting="AUTH_MFA_RATE_WINDOW_SECONDS",
            )
        )
    ],
)
def complete_forced_mfa_setup(
    payload: MfaLoginRequest, db: Session = Depends(get_db)
) -> TokenOut:
    """Verify the 6-digit Microsoft Authenticator code during mandatory enrollment at login."""
    try:
        user_id = decode_mfa_setup_token(payload.mfa_token)
    except (JWTError, ValueError, RuntimeError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="MFA enrollment session expired or invalid. Please sign in again.",
        )

    user = db.scalar(select(User).where(User.id == user_id))
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is unavailable.",
        )

    raw_secret = decrypt_mfa_secret(user.mfa_secret)
    if not raw_secret:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="MFA enrollment was not initialized. Please sign in again.",
        )

    if not verify_totp_code(raw_secret, payload.code):
        db.add(
            AuditLog(
                ticket_id=None,
                actor_id=user.id,
                action="MFA_LOGIN_FAILED",
                state_before=None,
                state_after={"email": user.email, "reason": "invalid_enrollment_code"},
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid 6-digit authenticator code. Check your device clock and try again.",
        )

    plain_codes, hashed_codes = generate_recovery_codes(count=8)
    rotate_mfa_secret_if_needed(user)
    user.mfa_enabled = True
    user.mfa_recovery_codes = hashed_codes
    db.add(
        AuditLog(
            ticket_id=None,
            actor_id=user.id,
            action="MFA_ENABLED",
            state_before={"mfa_enabled": False},
            state_after={
                "mfa_enabled": True,
                "email": user.email,
                "enrollment_flow": "forced_login_setup",
            },
        )
    )
    db.commit()
    db.refresh(user)

    token = create_access_token(subject=user.id, role=user.role)
    counts = count_accessible_findings_by_user(db, [user.id])
    policy = get_global_mfa_policy(db)
    return TokenOut(
        access_token=token,
        user=serialize_user(user, counts.get(user.id, 0), policy),
        mfa_required=False,
        mfa_setup_required=False,
        recovery_codes=plain_codes,
    )


@router.post("/mfa/setup", response_model=MfaSetupOut)
def setup_mfa(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> MfaSetupOut:
    if current_user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="MFA is already enabled. Disable it first to reconfigure.",
        )
    raw_secret = generate_totp_secret()
    otpauth_uri = build_otpauth_uri(current_user.email, raw_secret)
    qr_code_data_url = generate_qr_data_url(otpauth_uri)

    current_user.mfa_secret = encrypt_mfa_secret(raw_secret)
    db.commit()

    return MfaSetupOut(
        secret=raw_secret,
        otpauth_uri=otpauth_uri,
        qr_code_data_url=qr_code_data_url,
    )


@router.post("/mfa/verify-setup", response_model=MfaVerifySetupOut)
def verify_mfa_setup(
    payload: MfaVerifySetupRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> MfaVerifySetupOut:
    if current_user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="MFA is already enabled on this account.",
        )
    raw_secret = decrypt_mfa_secret(current_user.mfa_secret)
    if not raw_secret:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="MFA setup has not been initiated. Generate a QR code first.",
        )
    if not verify_totp_code(raw_secret, payload.code):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid 6-digit authenticator code. Check your device clock and try again.",
        )

    plain_codes, hashed_codes = generate_recovery_codes(count=8)
    rotate_mfa_secret_if_needed(current_user)
    current_user.mfa_enabled = True
    current_user.mfa_recovery_codes = hashed_codes
    db.add(
        AuditLog(
            ticket_id=None,
            actor_id=current_user.id,
            action="MFA_ENABLED",
            state_before={"mfa_enabled": False},
            state_after={"mfa_enabled": True, "email": current_user.email},
        )
    )
    db.commit()
    return MfaVerifySetupOut(mfa_enabled=True, recovery_codes=plain_codes)


@router.post("/mfa/disable", response_model=MfaStatusOut)
def disable_mfa(
    payload: MfaDisableRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> MfaStatusOut:
    if not current_user.mfa_enabled:
        return MfaStatusOut(mfa_enabled=False)

    policy = get_global_mfa_policy(db)
    if current_user.role != UserRole.ADMIN.value and is_mfa_effectively_required(
        current_user, policy
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="MFA is enforced for your account by an administrator.",
        )

    verified = False
    if payload.password and verify_password(payload.password, current_user.hashed_password):
        verified = True
    elif payload.code:
        raw_secret = decrypt_mfa_secret(current_user.mfa_secret)
        if raw_secret and verify_totp_code(raw_secret, payload.code):
            verified = True

    if not verified:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Provide your current password or a valid 6-digit authenticator code to disable MFA.",
        )

    current_user.mfa_enabled = False
    current_user.mfa_secret = None
    current_user.mfa_recovery_codes = []
    db.add(
        AuditLog(
            ticket_id=None,
            actor_id=current_user.id,
            action="MFA_DISABLED",
            state_before={"mfa_enabled": True},
            state_after={"mfa_enabled": False, "email": current_user.email},
        )
    )
    db.commit()
    return MfaStatusOut(mfa_enabled=False)


@router.post(
    "/token",
    response_model=TokenOut,
    dependencies=[
        Depends(
            auth_rate_limit(
                "login",
                limit_setting="AUTH_LOGIN_RATE_LIMIT",
                window_setting="AUTH_LOGIN_RATE_WINDOW_SECONDS",
            )
        )
    ],
)
def login_oauth2(
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
) -> TokenOut:
    user = _authenticate_user(db, form_data.username, form_data.password)
    return _build_login_response(db, user)


@router.get("/me", response_model=UserOut)
def get_me(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> UserOut:
    counts = count_accessible_findings_by_user(db, [current_user.id])
    policy = get_global_mfa_policy(db)
    return serialize_user(current_user, counts.get(current_user.id, 0), policy)


@router.get("/users", response_model=list[UserOut])
def list_users(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> list[UserOut]:
    users = list(db.scalars(select(User).order_by(User.created_at.asc())).all())
    counts = count_accessible_findings_by_user(db, [u.id for u in users])
    policy = get_global_mfa_policy(db)
    return [serialize_user(u, counts.get(u.id, 0), policy) for u in users]


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(
    user_id: UUID,
    payload: UserUpdateRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> UserOut:
    user = db.scalar(select(User).where(User.id == user_id))
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    if user.id == admin.id:
        if payload.is_active is False:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Admins cannot disable their own account",
            )
        if payload.role is not None and payload.role != UserRole.ADMIN:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Admins cannot downgrade their own role",
            )

    before = {"role": user.role, "is_active": user.is_active, "full_name": user.full_name}
    if payload.role is not None:
        user.role = payload.role.value
    if payload.is_active is not None:
        user.is_active = payload.is_active
    if payload.full_name is not None:
        user.full_name = payload.full_name.strip()

    after = {"role": user.role, "is_active": user.is_active, "full_name": user.full_name}
    if before != after:
        db.add(
            AuditLog(
                ticket_id=None,
                actor_id=admin.id,
                action="USER_UPDATED",
                state_before=before,
                state_after={"user_id": str(user.id), "email": user.email, **after},
            )
        )
    db.commit()
    db.refresh(user)
    counts = count_accessible_findings_by_user(db, [user.id])
    policy = get_global_mfa_policy(db)
    return serialize_user(user, counts.get(user.id, 0), policy)
