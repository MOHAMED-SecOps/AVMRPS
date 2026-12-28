from typing import Literal, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.api.v1.schemas import (
    ReportHistoryOut,
    ReportPreviewOut,
    ReportRecipientOut,
    SendReportRequest,
    SendReportResponse,
)
from app.core.scoping import is_scoped_developer
from app.core.security import get_current_user, require_roles
from app.db.models import Asset, AuditLog, User, UserRole
from app.db.session import get_db
from app.services.report_generator import (
    build_report_data,
    generate_csv_report,
    generate_pdf_report,
)
from app.tasks.notification_tasks import dispatch_report_email

router = APIRouter(prefix="/reports", tags=["reports"])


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
    severity: str = Query(default="ALL", max_length=32),
    status_filter: str = Query(default="ALL", alias="status", max_length=32),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ReportPreviewOut:
    report = build_report_data(
        db,
        asset_id=asset_id,
        scan_job_id=scan_job_id,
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
    severity: str = Query(default="ALL", max_length=32),
    status_filter: str = Query(default="ALL", alias="status", max_length=32),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    report = build_report_data(
        db,
        asset_id=asset_id,
        scan_job_id=scan_job_id,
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
