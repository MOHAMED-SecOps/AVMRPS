from pathlib import Path
from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.v1.schemas import (
    ActiveScanRequest,
    OpenvasHealthOut,
    ScanJobOut,
    ScannerCapabilitiesOut,
)
from app.core.cancellation import mark_scan_cancelled
from app.core.celery_app import celery_app
from app.core.config import get_settings
from app.core.security import get_current_user, require_roles
from app.db.models import AuditLog, ScanJob, ScanJobStatus, ScanMode, ScannerType, User, UserRole
from app.db.session import get_db
from app.scanners.openvas_scanner import check_openvas_health, stop_openvas_task
from app.tasks.ingestion_tasks import ingest_scan_task, run_active_scan_task, run_openvas_scan

router = APIRouter(prefix="/scans", tags=["scans"])


def dispatch_scan_ingestion(scan_job_id: str) -> Optional[str]:
    """Enqueue Celery ingestion task (isolated for clean testing)."""
    result = ingest_scan_task.delay(scan_job_id)
    return str(result.id) if getattr(result, "id", None) else None


def dispatch_active_scan(
    scan_job_id: str,
    scanner_type: str,
    target: str,
    target_hostname: Optional[str] = None,
) -> Optional[str]:
    """Enqueue Celery active scan execution task."""
    result = run_active_scan_task.delay(scan_job_id, scanner_type, target, target_hostname)
    return str(result.id) if getattr(result, "id", None) else None


def dispatch_openvas_scan(
    scan_job_id: str,
    target: str,
    scan_profile: str = "Full and fast",
    target_hostname: Optional[str] = None,
) -> Optional[str]:
    """Enqueue Celery OpenVAS (Greenbone GMP) scan task."""
    result = run_openvas_scan.delay(scan_job_id, target, scan_profile, target_hostname)
    return str(result.id) if getattr(result, "id", None) else None


def revoke_celery_task(task_id: str) -> None:
    """Revoke and SIGTERM a queued or running Celery task."""
    celery_app.control.revoke(task_id, terminate=True, signal="SIGTERM")


@router.post("/upload", response_model=ScanJobOut, status_code=status.HTTP_202_ACCEPTED)
async def upload_scan(
    scanner_type: ScannerType = Form(...),
    file: UploadFile = File(...),
    target_hostname: Optional[str] = Form(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECOPS)),
) -> ScanJob:
    settings = get_settings()
    safe_name = Path(file.filename or "scan-report").name
    raw_bytes = await file.read()

    if not raw_bytes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded scan file is empty",
        )
    if len(raw_bytes) > settings.MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Scan file exceeds maximum allowed upload size",
        )

    job = ScanJob(
        user_id=current_user.id,
        original_filename=safe_name[:512],
        scanner_type=scanner_type.value,
        status=ScanJobStatus.QUEUED.value,
        total_findings=0,
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    upload_root = Path(settings.UPLOAD_DIR).resolve()
    upload_root.mkdir(parents=True, exist_ok=True)
    dest_path = (upload_root / f"{job.id}.raw").resolve()
    if upload_root not in dest_path.parents:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid upload path")
    dest_path.write_bytes(raw_bytes)
    if target_hostname and target_hostname.strip():
        import json

        meta_path = (upload_root / f"{job.id}.meta.json").resolve()
        if upload_root in meta_path.parents:
            meta_path.write_text(
                json.dumps({"target_hostname": target_hostname.strip()}),
                encoding="utf-8",
            )

    try:
        task_id = dispatch_scan_ingestion(str(job.id))
        if isinstance(task_id, str) and task_id:
            job.celery_task_id = task_id[:128]
            db.commit()
            db.refresh(job)
    except Exception as exc:
        job.status = ScanJobStatus.FAILED.value
        job.error_message = f"Failed to enqueue scan job: {exc}"
        db.commit()
        db.refresh(job)

    return job


@router.get("/openvas/health", response_model=OpenvasHealthOut)
def get_openvas_health(
    _user: User = Depends(get_current_user),
) -> OpenvasHealthOut:
    return OpenvasHealthOut(**check_openvas_health())


@router.get("/capabilities", response_model=ScannerCapabilitiesOut)
def get_scanner_capabilities(
    _user: User = Depends(get_current_user),
) -> ScannerCapabilitiesOut:
    settings = get_settings()
    openvas = check_openvas_health()
    return ScannerCapabilitiesOut(
        strix_enabled=bool(settings.STRIX_ENABLED),
        strix_llm_configured=settings.is_strix_llm_configured,
        openvas_enabled=bool(openvas["enabled"]),
        openvas_reachable=bool(openvas["reachable"]),
        openvas_feeds_synced=bool(openvas["feeds_synced"]),
        openvas_gvmd_version=openvas.get("gvmd_version"),
        openvas_message=str(openvas.get("message") or ""),
        openvas_start_command=str(
            openvas.get("start_command")
            or "docker compose -f docker-compose.openvas.yml up -d"
        ),
    )


@router.post("/run", response_model=ScanJobOut, status_code=status.HTTP_202_ACCEPTED)
def run_active_scan(
    payload: ActiveScanRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECOPS)),
) -> ScanJob:
    requires_auth = (
        payload.scanner_type == ScannerType.STRIX
        or payload.scan_mode == ScanMode.ACTIVE
    )
    if requires_auth and not payload.authorized:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit authorization confirmation (authorized=true) is required for ACTIVE or STRIX scans",
        )

    job = ScanJob(
        user_id=current_user.id,
        original_filename=f"active:{payload.scanner_type.value.lower()}:{payload.target}"[:512],
        scanner_type=payload.scanner_type.value,
        scan_mode=payload.scan_mode.value,
        target=payload.target,
        target_hostname=payload.target_hostname,
        authorized_by_user_id=current_user.id if requires_auth else None,
        status=ScanJobStatus.QUEUED.value,
        total_findings=0,
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    if requires_auth:
        db.add(
            AuditLog(
                ticket_id=None,
                actor_id=current_user.id,
                action="ACTIVE_SCAN_AUTHORIZED",
                state_before=None,
                state_after={
                    "scan_job_id": str(job.id),
                    "scanner_type": payload.scanner_type.value,
                    "scan_mode": payload.scan_mode.value,
                    "target": payload.target,
                    "target_hostname": payload.target_hostname,
                },
            )
        )
        db.commit()

    try:
        if payload.scanner_type == ScannerType.OPENVAS:
            task_id = dispatch_openvas_scan(
                str(job.id),
                payload.target,
                payload.scan_profile or "Full and fast",
                payload.target_hostname,
            )
        else:
            task_id = dispatch_active_scan(
                str(job.id),
                payload.scanner_type.value,
                payload.target,
                payload.target_hostname,
            )
        if isinstance(task_id, str) and task_id:
            job.celery_task_id = task_id[:128]
            db.commit()
            db.refresh(job)
    except Exception as exc:
        job.status = ScanJobStatus.FAILED.value
        job.error_message = f"Failed to enqueue active scan job: {exc}"
        db.commit()
        db.refresh(job)

    return job


@router.get("", response_model=list[ScanJobOut])
def list_scan_jobs(
    limit: int = 50,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> list[ScanJob]:
    return list(
        db.scalars(
            select(ScanJob).order_by(ScanJob.created_at.desc()).limit(max(1, min(200, limit)))
        ).all()
    )


@router.post("/{job_id}/cancel", response_model=ScanJobOut)
def cancel_scan_job(
    job_id: UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECOPS)),
) -> ScanJob:
    job = db.scalar(select(ScanJob).where(ScanJob.id == job_id))
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan job not found")

    cancellable = {
        ScanJobStatus.QUEUED.value,
        ScanJobStatus.RUNNING.value,
        ScanJobStatus.PROCESSING.value,
    }
    if job.status not in cancellable:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Scan job cannot be cancelled from status '{job.status}'",
        )

    previous_status = job.status
    job.status = ScanJobStatus.CANCELLED.value
    job.error_message = "Scan cancelled by user"

    db.add(
        AuditLog(
            ticket_id=None,
            actor_id=current_user.id,
            action="SCAN_CANCELLED",
            state_before={"scan_job_id": str(job.id), "status": previous_status},
            state_after={
                "scan_job_id": str(job.id),
                "status": ScanJobStatus.CANCELLED.value,
                "scanner_type": job.scanner_type,
                "target": job.target or job.original_filename,
                "celery_task_id": job.celery_task_id,
                "external_task_id": job.external_task_id,
            },
        )
    )
    db.commit()
    db.refresh(job)

    # Set Redis cancellation flag first so polling workers exit cleanly
    mark_scan_cancelled(job.id)

    # Stop external OpenVAS GMP task if one was created
    if job.scanner_type == ScannerType.OPENVAS.value and job.external_task_id:
        stop_openvas_task(job.external_task_id)

    # Revoke queued/running Celery task as a secondary safeguard
    if job.celery_task_id:
        try:
            revoke_celery_task(job.celery_task_id)
        except Exception:
            pass

    return job


@router.get("/{job_id}", response_model=ScanJobOut)
def get_scan_job(
    job_id: UUID,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> ScanJob:
    job = db.scalar(select(ScanJob).where(ScanJob.id == job_id))
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan job not found")
    return job
