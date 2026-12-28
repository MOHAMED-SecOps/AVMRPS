from datetime import datetime, timezone
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.v1.schemas import (
    ScanScheduleCreate,
    ScanScheduleOut,
    ScanScheduleUpdate,
)
from app.core.security import get_current_user, require_roles
from app.db.models import AuditLog, ScanSchedule, User, UserRole
from app.db.session import get_db
from app.services.scheduler import compute_next_run, resolve_cron_expression

router = APIRouter(prefix="/schedules", tags=["schedules"])


@router.get("", response_model=list[ScanScheduleOut])
def list_scan_schedules(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> list[ScanSchedule]:
    return list(
        db.scalars(select(ScanSchedule).order_by(ScanSchedule.created_at.desc())).all()
    )


@router.post("", response_model=ScanScheduleOut, status_code=status.HTTP_201_CREATED)
def create_scan_schedule(
    payload: ScanScheduleCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECOPS)),
) -> ScanSchedule:
    try:
        cron_expr = resolve_cron_expression(payload.schedule_preset, payload.cron_expression)
        next_run = compute_next_run(cron_expr, after=datetime.now(timezone.utc))
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    schedule = ScanSchedule(
        name=payload.name,
        created_by_user_id=current_user.id,
        scanner_type=payload.scanner_type.value,
        target=payload.target,
        target_hostname=payload.target_hostname,
        schedule_preset=payload.schedule_preset,
        cron_expression=cron_expr,
        is_active=True,
        next_run_at=next_run,
    )
    db.add(schedule)
    db.flush()
    db.add(
        AuditLog(
            ticket_id=None,
            actor_id=current_user.id,
            action="SCAN_SCHEDULE_CREATED",
            state_before=None,
            state_after={
                "schedule_id": str(schedule.id),
                "name": schedule.name,
                "scanner_type": schedule.scanner_type,
                "target": schedule.target,
                "cron_expression": schedule.cron_expression,
                "next_run_at": next_run.isoformat(),
            },
        )
    )
    db.commit()
    db.refresh(schedule)
    return schedule


@router.patch("/{schedule_id}", response_model=ScanScheduleOut)
def update_scan_schedule(
    schedule_id: UUID,
    payload: ScanScheduleUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECOPS)),
) -> ScanSchedule:
    schedule = db.scalar(select(ScanSchedule).where(ScanSchedule.id == schedule_id))
    if schedule is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan schedule not found",
        )

    before = {
        "name": schedule.name,
        "is_active": schedule.is_active,
        "schedule_preset": schedule.schedule_preset,
        "cron_expression": schedule.cron_expression,
    }

    if payload.name is not None:
        schedule.name = payload.name.strip()

    cron_changed = False
    if payload.schedule_preset is not None or payload.cron_expression is not None:
        new_preset = payload.schedule_preset or schedule.schedule_preset
        new_cron_in = (
            payload.cron_expression
            if payload.cron_expression is not None
            else schedule.cron_expression
        )
        try:
            schedule.cron_expression = resolve_cron_expression(new_preset, new_cron_in)
            schedule.schedule_preset = new_preset
            cron_changed = True
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc

    resumed = False
    if payload.is_active is not None:
        resumed = (not schedule.is_active) and bool(payload.is_active)
        schedule.is_active = bool(payload.is_active)

    if schedule.is_active and (cron_changed or resumed or schedule.next_run_at is None):
        schedule.next_run_at = compute_next_run(
            schedule.cron_expression, after=datetime.now(timezone.utc)
        )

    db.add(
        AuditLog(
            ticket_id=None,
            actor_id=current_user.id,
            action="SCAN_SCHEDULE_UPDATED",
            state_before=before,
            state_after={
                "schedule_id": str(schedule.id),
                "name": schedule.name,
                "is_active": schedule.is_active,
                "schedule_preset": schedule.schedule_preset,
                "cron_expression": schedule.cron_expression,
                "next_run_at": schedule.next_run_at.isoformat() if schedule.next_run_at else None,
            },
        )
    )
    db.commit()
    db.refresh(schedule)
    return schedule


@router.delete("/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scan_schedule(
    schedule_id: UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECOPS)),
) -> Response:
    schedule = db.scalar(select(ScanSchedule).where(ScanSchedule.id == schedule_id))
    if schedule is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan schedule not found",
        )
    db.add(
        AuditLog(
            ticket_id=None,
            actor_id=current_user.id,
            action="SCAN_SCHEDULE_DELETED",
            state_before={
                "schedule_id": str(schedule.id),
                "name": schedule.name,
                "scanner_type": schedule.scanner_type,
                "target": schedule.target,
            },
            state_after=None,
        )
    )
    db.delete(schedule)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
