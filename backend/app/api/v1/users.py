from datetime import datetime, timezone
from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Body, Depends, HTTPException, status
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from app.api.v1.auth import issue_password_reset_token, serialize_user
from app.api.v1.schemas import (
    AdminResetMfaRequest,
    AdminTempPasswordRequest,
    GlobalMfaPolicyOut,
    GlobalMfaPolicyUpdateRequest,
    MessageOut,
    UserFindingAccessOut,
    UserFindingAccessUpdateRequest,
    UserMfaPolicyUpdateRequest,
    UserOut,
)
from app.core.mfa import get_global_mfa_policy, save_global_mfa_policy
from app.core.scoping import count_accessible_findings_by_user
from app.core.security import get_password_hash, require_roles
from app.db.models import (
    AuditLog,
    FindingAccess,
    PasswordResetToken,
    RemediationTicket,
    ScanFinding,
    User,
    UserRole,
)
from app.db.session import get_db
from app.tasks.notification_tasks import dispatch_password_reset_email

router = APIRouter(prefix="/users", tags=["users"])


@router.get("/mfa-policy", response_model=GlobalMfaPolicyOut)
def read_global_mfa_policy(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> GlobalMfaPolicyOut:
    policy = get_global_mfa_policy(db)
    return GlobalMfaPolicyOut(**policy)


@router.patch("/mfa-policy", response_model=GlobalMfaPolicyOut)
def update_global_mfa_policy(
    payload: GlobalMfaPolicyUpdateRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> GlobalMfaPolicyOut:
    before = get_global_mfa_policy(db)
    next_all = (
        payload.enforce_mfa_for_all
        if payload.enforce_mfa_for_all is not None
        else before["enforce_mfa_for_all"]
    )
    next_admins = (
        payload.enforce_mfa_for_admins
        if payload.enforce_mfa_for_admins is not None
        else before["enforce_mfa_for_admins"]
    )
    if next_all:
        next_admins = True

    after = save_global_mfa_policy(
        db,
        enforce_mfa_for_admins=next_admins,
        enforce_mfa_for_all=next_all,
    )
    db.add(
        AuditLog(
            ticket_id=None,
            actor_id=admin.id,
            action="MFA_ENFORCED_GLOBAL",
            state_before=before,
            state_after={
                **after,
                "actor_email": admin.email,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
        )
    )
    db.commit()
    return GlobalMfaPolicyOut(**after)


@router.patch("/{user_id}/mfa-policy", response_model=UserOut)
def update_user_mfa_policy(
    user_id: UUID,
    payload: UserMfaPolicyUpdateRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> UserOut:
    """Enforce or waive MFA requirement for any user (including self or another Admin)."""
    user = db.scalar(select(User).where(User.id == user_id))
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    prev_required = bool(user.mfa_required)
    user.mfa_required = bool(payload.mfa_required)
    db.add(
        AuditLog(
            ticket_id=None,
            actor_id=admin.id,
            action="MFA_POLICY_UPDATED",
            state_before={
                "target_user_id": str(user.id),
                "target_email": user.email,
                "mfa_required": prev_required,
            },
            state_after={
                "actor_email": admin.email,
                "target_user_id": str(user.id),
                "target_email": user.email,
                "mfa_required": bool(user.mfa_required),
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
        )
    )
    db.commit()
    db.refresh(user)
    counts = count_accessible_findings_by_user(db, [user.id])
    policy = get_global_mfa_policy(db)
    return serialize_user(user, counts.get(user.id, 0), policy)


@router.post("/{user_id}/reset-mfa", response_model=UserOut)
def admin_reset_user_mfa(
    user_id: UUID,
    payload: Optional[AdminResetMfaRequest] = Body(default=None),
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> UserOut:
    """Clear a user's TOTP secret and recovery codes (supports cross-Admin lockout recovery)."""
    user = db.scalar(select(User).where(User.id == user_id))
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    was_enabled = bool(user.mfa_enabled)
    was_required = bool(user.mfa_required)
    user.mfa_enabled = False
    user.mfa_secret = None
    user.mfa_recovery_codes = []
    if payload is not None and payload.set_required is not None:
        user.mfa_required = bool(payload.set_required)

    db.add(
        AuditLog(
            ticket_id=None,
            actor_id=admin.id,
            action="USER_MFA_RESET",
            state_before={
                "target_user_id": str(user.id),
                "target_email": user.email,
                "mfa_enabled": was_enabled,
                "mfa_required": was_required,
            },
            state_after={
                "actor_email": admin.email,
                "target_user_id": str(user.id),
                "target_email": user.email,
                "mfa_enabled": False,
                "mfa_required": bool(user.mfa_required),
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
        )
    )
    db.commit()
    db.refresh(user)
    counts = count_accessible_findings_by_user(db, [user.id])
    policy = get_global_mfa_policy(db)
    return serialize_user(user, counts.get(user.id, 0), policy)


@router.post("/{user_id}/disable-mfa", response_model=UserOut)
def admin_disable_user_mfa(
    user_id: UUID,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> UserOut:
    """Deactivate MFA and waive per-user requirement so the target user/Admin can log in immediately."""
    user = db.scalar(select(User).where(User.id == user_id))
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    was_enabled = bool(user.mfa_enabled)
    was_required = bool(user.mfa_required)
    user.mfa_enabled = False
    user.mfa_secret = None
    user.mfa_recovery_codes = []
    user.mfa_required = False

    db.add(
        AuditLog(
            ticket_id=None,
            actor_id=admin.id,
            action="USER_MFA_DISABLED",
            state_before={
                "target_user_id": str(user.id),
                "target_email": user.email,
                "mfa_enabled": was_enabled,
                "mfa_required": was_required,
            },
            state_after={
                "actor_email": admin.email,
                "target_user_id": str(user.id),
                "target_email": user.email,
                "mfa_enabled": False,
                "mfa_required": False,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
        )
    )
    db.commit()
    db.refresh(user)
    counts = count_accessible_findings_by_user(db, [user.id])
    policy = get_global_mfa_policy(db)
    return serialize_user(user, counts.get(user.id, 0), policy)


@router.post("/{user_id}/send-password-reset", response_model=MessageOut)
def admin_send_password_reset(
    user_id: UUID,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> MessageOut:
    """Admin-triggered password reset email for any active user (including other Admins)."""
    user = db.scalar(select(User).where(User.id == user_id))
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot send password reset to a disabled account. Re-enable the account first.",
        )

    _, reset_url, expires_minutes = issue_password_reset_token(db, user)
    db.add(
        AuditLog(
            ticket_id=None,
            actor_id=admin.id,
            action="ADMIN_TRIGGERED_PASSWORD_RESET",
            state_before=None,
            state_after={
                "actor_email": admin.email,
                "target_user_id": str(user.id),
                "target_email": user.email,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
        )
    )
    db.commit()

    dispatch_password_reset_email(
        recipient=user.email,
        reset_url=reset_url,
        recipient_name=user.full_name,
        expires_minutes=expires_minutes,
        initiated_by=admin.full_name,
    )
    return MessageOut(
        message=f"Password reset link sent to {user.email}.",
        recipient_email=user.email,
    )


@router.post("/{user_id}/set-temp-password", response_model=MessageOut)
def admin_set_temporary_password(
    user_id: UUID,
    payload: AdminTempPasswordRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> MessageOut:
    """Admin-only direct temporary password assignment for emergency lockout recovery."""
    user = db.scalar(select(User).where(User.id == user_id))
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    now = datetime.now(timezone.utc)
    user.hashed_password = get_password_hash(payload.temporary_password)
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
            actor_id=admin.id,
            action="ADMIN_SET_TEMP_PASSWORD",
            state_before=None,
            state_after={
                "actor_email": admin.email,
                "target_user_id": str(user.id),
                "target_email": user.email,
                "timestamp": now.isoformat(),
            },
        )
    )
    db.commit()
    return MessageOut(
        message=f"Temporary password updated for {user.email}.",
        recipient_email=user.email,
    )


@router.get("/{user_id}/access", response_model=UserFindingAccessOut)
def get_user_finding_access(
    user_id: UUID,
    db: Session = Depends(get_db),
    _admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> UserFindingAccessOut:
    user = db.scalar(select(User).where(User.id == user_id))
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    granted = list(
        db.scalars(select(FindingAccess.finding_id).where(FindingAccess.user_id == user_id)).all()
    )
    assigned = list(
        db.scalars(
            select(RemediationTicket.finding_id).where(
                RemediationTicket.assigned_user_id == user_id
            )
        ).all()
    )
    effective = list(dict.fromkeys([*granted, *assigned]))
    return UserFindingAccessOut(
        user_id=user_id,
        granted_finding_ids=granted,
        assigned_finding_ids=assigned,
        effective_finding_ids=effective,
    )


@router.put("/{user_id}/access", response_model=UserFindingAccessOut)
def update_user_finding_access(
    user_id: UUID,
    payload: UserFindingAccessUpdateRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> UserFindingAccessOut:
    user = db.scalar(select(User).where(User.id == user_id))
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    requested_ids = list(dict.fromkeys(payload.finding_ids))
    if requested_ids:
        valid_ids = set(
            db.scalars(select(ScanFinding.id).where(ScanFinding.id.in_(requested_ids))).all()
        )
        missing = [str(fid) for fid in requested_ids if fid not in valid_ids]
        if missing:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Unknown finding ID(s): {', '.join(missing[:5])}",
            )
    requested_set = set(requested_ids)

    prev_granted = set(
        db.scalars(select(FindingAccess.finding_id).where(FindingAccess.user_id == user_id)).all()
    )
    prev_assigned = set(
        db.scalars(
            select(RemediationTicket.finding_id).where(
                RemediationTicket.assigned_user_id == user_id
            )
        ).all()
    )

    db.execute(delete(FindingAccess).where(FindingAccess.user_id == user_id))
    for fid in requested_ids:
        db.add(
            FindingAccess(
                user_id=user_id,
                finding_id=fid,
                granted_by_user_id=admin.id,
            )
        )

    revoked_assigned = prev_assigned - requested_set
    if revoked_assigned:
        tickets_to_clear = db.scalars(
            select(RemediationTicket).where(
                RemediationTicket.assigned_user_id == user_id,
                RemediationTicket.finding_id.in_(revoked_assigned),
            )
        ).all()
        for t in tickets_to_clear:
            t.assigned_user_id = None

    db.add(
        AuditLog(
            ticket_id=None,
            actor_id=admin.id,
            action="USER_FINDING_ACCESS_UPDATED",
            state_before={
                "user_id": str(user_id),
                "finding_ids": sorted(str(fid) for fid in (prev_granted | prev_assigned)),
            },
            state_after={
                "user_id": str(user_id),
                "email": user.email,
                "finding_ids": sorted(str(fid) for fid in requested_set),
                "granted_count": len(requested_set),
            },
        )
    )
    db.commit()

    assigned_after = list(
        db.scalars(
            select(RemediationTicket.finding_id).where(
                RemediationTicket.assigned_user_id == user_id
            )
        ).all()
    )
    effective = list(dict.fromkeys([*requested_ids, *assigned_after]))
    return UserFindingAccessOut(
        user_id=user_id,
        granted_finding_ids=requested_ids,
        assigned_finding_ids=assigned_after,
        effective_finding_ids=effective,
    )
