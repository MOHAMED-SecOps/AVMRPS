from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import Select, exists, or_, select
from sqlalchemy.orm import Session

from app.db.models import FindingAccess, RemediationTicket, ScanFinding, User, UserRole


def is_scoped_developer(user: User) -> bool:
    return user.role == UserRole.DEVELOPER.value


def accessible_finding_ids_subquery(user_id: UUID) -> Select:
    """Return a SELECT of ScanFinding.id accessible to a scoped Developer user."""
    has_ticket = exists(
        select(RemediationTicket.id).where(
            RemediationTicket.finding_id == ScanFinding.id,
            RemediationTicket.assigned_user_id == user_id,
        )
    )
    has_grant = exists(
        select(FindingAccess.id).where(
            FindingAccess.finding_id == ScanFinding.id,
            FindingAccess.user_id == user_id,
        )
    )
    return select(ScanFinding.id).where(or_(has_ticket, has_grant))


def user_can_access_finding(db: Session, user: User, finding_id: UUID) -> bool:
    if not is_scoped_developer(user):
        return True
    assigned = db.scalar(
        select(RemediationTicket.id).where(
            RemediationTicket.finding_id == finding_id,
            RemediationTicket.assigned_user_id == user.id,
        )
    )
    if assigned is not None:
        return True
    granted = db.scalar(
        select(FindingAccess.id).where(
            FindingAccess.finding_id == finding_id,
            FindingAccess.user_id == user.id,
        )
    )
    return granted is not None


def assert_finding_access(db: Session, user: User, finding_id: UUID) -> None:
    if not user_can_access_finding(db, user, finding_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have access to this vulnerability",
        )


def count_accessible_findings_by_user(db: Session, user_ids: list[UUID]) -> dict[UUID, int]:
    """Compute distinct finding count (ticket assignment OR explicit finding_access) per user."""
    if not user_ids:
        return {}
    grants_by_user: dict[UUID, set[UUID]] = {uid: set() for uid in user_ids}
    for uid, fid in db.execute(
        select(FindingAccess.user_id, FindingAccess.finding_id).where(
            FindingAccess.user_id.in_(user_ids)
        )
    ).all():
        grants_by_user[uid].add(fid)

    for uid, fid in db.execute(
        select(RemediationTicket.assigned_user_id, RemediationTicket.finding_id).where(
            RemediationTicket.assigned_user_id.in_(user_ids)
        )
    ).all():
        if uid is not None:
            grants_by_user[uid].add(fid)

    return {uid: len(fids) for uid, fids in grants_by_user.items()}
