from pathlib import Path
from typing import Literal, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.api.v1.schemas import (
    ReportGenerateRequest,
    ReportHistoryOut,
    ReportJobOut,
    ReportPreviewOut,
    ReportRecipientOut,
    SendReportRequest,
    SendReportResponse,
)
from app.core.config import get_settings
from app.core.scoping import is_scoped_developer
from app.core.security import get_current_user, require_roles
from app.db.models import (
    Asset,
    AuditLog,
    ReportJob,
    ReportJobStatus,
    User,
    UserRole,
)
from app.db.session import get_db
from app.services.report_generator import (
    build_report_data,
    generate_csv_report,
    generate_pdf_report,
)
from app.tasks.notification_tasks import (
    dispatch_report_email,
    dispatch_report_generation,
)

router = APIRouter(prefix="/reports", tags=["reports"])


def _serialize_report_job(job: ReportJob) -> ReportJobOut:
    filename = Path(job.file_path).name if job.file_path else None
    download_url = (
        f"/api/v1/reports/jobs/{job.id}/download"
        if job.status == ReportJobStatus.READY.value and job.file_path
        else None
    )
    return ReportJobOut(
        id=job.id,
        requested_by=job.requested_by,
        requested_by_name=job.requester.full_name if job.requester else None,
        format=job.format,
        status=job.status,
        filters=job.filters or {},
        filename=filename,
        download_url=download_url,
        error_message=job.error_message,
        created_at=job.created_at,
        finished_at=job.finished_at,
    )


def _assert_report_job_access(job: ReportJob, current_user: User) -> None:
    if current_user.role in (UserRole.ADMIN.value, UserRole.SECOPS.value):
        return
    if job.requested_by != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have access to this report job",
        )


@router.get("/recipients", response_model=list[ReportRecipientOut])
def list_report_recipients(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> list[ReportRecipientOut]:
    recipients_by_email: dict[str, ReportRecipientOut] = {}

    users = db.scalars(
        select(User).where(User.is_active.is_(True)).order_by(User.full_name.asc())
    ).all()
    for user in users:
        key = user.email.strip().lower()
        recipients_by_email[key] = ReportRecipientOut(
            name=user.full_name,
            email=key,
            role=user.role,
        )

    assets = db.scalars(
        select(Asset).where(Asset.owner_email.is_not(None)).order_by(Asset.hostname.asc())
    ).all()
    for asset in assets:
        if not asset.owner_email:
            continue
        key = asset.owner_email.strip().lower()
        if key not in recipients_by_email:
            recipients_by_email[key] = ReportRecipientOut(
                name=f"{asset.hostname} Owner",
                email=key,
                role="Asset Owner",
            )

    return sorted(recipients_by_email.values(), key=lambda r: (r.name.lower(), r.email))


@router.get("/preview", response_model=ReportPreviewOut)
def preview_report_metrics(
    asset_id: Optional[UUID] = None,
    scan_job_id: Optional[UUID] = None,
    environment: Optional[str] = Query(default=None, max_length=32),
    project_name: Optional[str] = Query(default=None, max_length=128),
    severity: str = Query(default="ALL", max_length=32),
    status_filter: str = Query(default="ALL", alias="status", max_length=32),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ReportPreviewOut:
    report = build_report_data(
        db,
        asset_id=asset_id,
        scan_job_id=scan_job_id,
        environment=environment,
        project_name=project_name,
        severity=severity,
        status=status_filter,
        scoped_user_id=current_user.id if is_scoped_developer(current_user) else None,
        prepared_by=f"{current_user.full_name} ({current_user.email})",
    )
    return ReportPreviewOut(
        total_findings=report.total_findings,
        critical_count=report.critical_count,
        high_count=report.high_count,
        medium_count=report.medium_count,
        low_count=report.low_count,
        open_count=report.open_count,
        remediated_count=report.remediated_count,
        average_risk_score=report.average_risk_score,
        sla_breached_count=report.sla_breached_count,
        sla_compliance_pct=report.sla_compliance_pct,
    )


@router.get("/export")
def export_report(
    format: Literal["pdf", "csv"] = Query(default="pdf"),
    asset_id: Optional[UUID] = None,
    scan_job_id: Optional[UUID] = None,
    environment: Optional[str] = Query(default=None, max_length=32),
    project_name: Optional[str] = Query(default=None, max_length=128),
    severity: str = Query(default="ALL", max_length=32),
    status_filter: str = Query(default="ALL", alias="status", max_length=32),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    report = build_report_data(
        db,
        asset_id=asset_id,
        scan_job_id=scan_job_id,
        environment=environment,
        project_name=project_name,
        severity=severity,
        status=status_filter,
        scoped_user_id=current_user.id if is_scoped_developer(current_user) else None,
        prepared_by=f"{current_user.full_name} ({current_user.email})",
    )
    stamp = report.generated_at.strftime("%Y%m%d-%H%M")
    if format == "csv":
        content = generate_csv_report(report)
        return Response(
            content=content,
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="avmrps-report-{stamp}.csv"'
            },
        )

    content = generate_pdf_report(report)
    return Response(
        content=content,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="avmrps-report-{stamp}.pdf"'},
    )


@router.post("/generate", response_model=ReportJobOut, status_code=status.HTTP_202_ACCEPTED)
def generate_report_async(
    payload: ReportGenerateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ReportJobOut:
    """Queue asynchronous 6-section PDF/CSV report generation on the scans_fast queue."""
    filters_payload = {
        "asset_id": str(payload.asset_id) if payload.asset_id else None,
        "scan_job_id": str(payload.scan_job_id) if payload.scan_job_id else None,
        "environment": payload.environment,
        "project_name": payload.project_name.strip() if payload.project_name and payload.project_name.strip() else None,
        "severity": payload.severity or "ALL",
        "status": payload.status or "ALL",
    }
    job = ReportJob(
        requested_by=current_user.id,
        format=payload.format,
        status=ReportJobStatus.QUEUED.value,
        filters=filters_payload,
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    try:
        dispatch_report_generation(job.id)
    except Exception as exc:
        job.status = ReportJobStatus.FAILED.value
        job.error_message = f"Failed to enqueue report job: {exc}"
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Could not queue async report generation: {exc}",
        ) from exc

    job.requester = current_user
    return _serialize_report_job(job)


@router.get("/jobs", response_model=list[ReportJobOut])
def list_report_jobs(
    limit: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[ReportJobOut]:
    stmt = (
        select(ReportJob)
        .options(joinedload(ReportJob.requester))
        .order_by(ReportJob.created_at.desc())
        .limit(limit)
    )
    if current_user.role not in (UserRole.ADMIN.value, UserRole.SECOPS.value):
        stmt = stmt.where(ReportJob.requested_by == current_user.id)
    jobs = db.scalars(stmt).all()
    return [_serialize_report_job(j) for j in jobs]


@router.get("/jobs/{job_id}", response_model=ReportJobOut)
def get_report_job(
    job_id: UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ReportJobOut:
    job = db.scalar(
        select(ReportJob)
        .options(joinedload(ReportJob.requester))
        .where(ReportJob.id == job_id)
    )
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report job not found")
    _assert_report_job_access(job, current_user)
    return _serialize_report_job(job)


@router.get("/jobs/{job_id}/download")
def download_report_job(
    job_id: UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> FileResponse:
    job = db.scalar(select(ReportJob).where(ReportJob.id == job_id))
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report job not found")
    _assert_report_job_access(job, current_user)

    if job.status != ReportJobStatus.READY.value or not job.file_path:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Report job is not ready for download (current status: {job.status})",
        )

    settings = get_settings()
    reports_root = (Path(settings.UPLOAD_DIR) / "reports").resolve()
    resolved_path = Path(job.file_path).resolve()
    try:
        resolved_path.relative_to(reports_root)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Report artifact path outside allowed storage directory",
        ) from exc

    if not resolved_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report artifact file is no longer available on disk",
        )

    media_type = "text/csv; charset=utf-8" if job.format == "csv" else "application/pdf"
    return FileResponse(
        path=str(resolved_path),
        media_type=media_type,
        filename=resolved_path.name,
    )


@router.post("/send", response_model=SendReportResponse, status_code=status.HTTP_202_ACCEPTED)
def send_report_email(
    payload: SendReportRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECOPS)),
) -> SendReportResponse:
    try:
        dispatch_report_email(
            sender_user_id=current_user.id,
            recipient_email=payload.recipient_email,
            recipient_name=payload.recipient_name,
            asset_id=payload.asset_id,
            scan_job_id=payload.scan_job_id,
            environment=payload.environment,
            project_name=payload.project_name,
            severity=payload.severity,
            status=payload.status,
            report_format=payload.format,
            custom_message=payload.custom_message,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Could not queue report delivery: {exc}",
        ) from exc

    return SendReportResponse(
        status="QUEUED",
        recipient_email=payload.recipient_email,
        format=payload.format,
        message=f"Report queued for delivery to {payload.recipient_email}",
    )


@router.get("/history", response_model=list[ReportHistoryOut])
def list_report_history(
    limit: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> list[ReportHistoryOut]:
    logs = db.scalars(
        select(AuditLog)
        .options(joinedload(AuditLog.actor))
        .where(AuditLog.action == "REPORT_SENT")
        .order_by(AuditLog.created_at.desc())
        .limit(limit)
    ).all()

    history: list[ReportHistoryOut] = []
    for log in logs:
        after = log.state_after or {}
        history.append(
            ReportHistoryOut(
                id=log.id,
                actor_name=log.actor.full_name if log.actor else None,
                recipient_email=str(after.get("recipient_email") or ""),
                recipient_name=after.get("recipient_name"),
                format=str(after.get("format") or "pdf"),
                asset_label=str(after.get("asset_label") or "All Assets"),
                total_findings=int(after.get("total_findings") or 0),
                delivered=bool(after.get("delivered", False)),
                custom_message=after.get("custom_message"),
                created_at=log.created_at,
            )
        )
    return history
