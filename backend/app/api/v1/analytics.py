from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, joinedload

from app.api.v1.schemas import (
    AnalyticsChartsOut,
    AnalyticsSummaryOut,
    AuditLogOut,
    NameCountPoint,
    ScanActivityPoint,
    SlaAlertOut,
    TopAssetPoint,
)
from app.core.scoping import accessible_finding_ids_subquery, is_scoped_developer
from app.core.security import get_current_user
from app.db.models import (
    Asset,
    AuditLog,
    FindingStatus,
    RemediationTicket,
    ScanFinding,
    ScanJob,
    ScanJobStatus,
    SeverityLabel,
    User,
    Vulnerability,
)
from app.db.session import get_db

router = APIRouter(prefix="/analytics", tags=["analytics"])

ACTIVE_STATUSES = (
    FindingStatus.OPEN.value,
    FindingStatus.IN_PROGRESS.value,
    FindingStatus.UNDER_VERIFICATION.value,
)


@router.get("/summary", response_model=AnalyticsSummaryOut)
def get_analytics_summary(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AnalyticsSummaryOut:
    now = datetime.now(timezone.utc)
    scoped = is_scoped_developer(current_user)
    allowed_ids = accessible_finding_ids_subquery(current_user.id) if scoped else None

    def _finding_filter(stmt):
        if allowed_ids is not None:
            return stmt.where(ScanFinding.id.in_(allowed_ids))
        return stmt

    total_findings = db.scalar(_finding_filter(select(func.count()).select_from(ScanFinding))) or 0
    open_findings = (
        db.scalar(
            _finding_filter(
                select(func.count())
                .select_from(ScanFinding)
                .where(ScanFinding.status.in_(ACTIVE_STATUSES))
            )
        )
        or 0
    )

    def _count_severity(sev: SeverityLabel) -> int:
        return (
            db.scalar(
                _finding_filter(
                    select(func.count())
                    .select_from(ScanFinding)
                    .where(
                        ScanFinding.status.in_(ACTIVE_STATUSES),
                        ScanFinding.severity_label == sev.value,
                    )
                )
            )
            or 0
        )

    kev_open = (
        db.scalar(
            _finding_filter(
                select(func.count())
                .select_from(ScanFinding)
                .join(Vulnerability, ScanFinding.vuln_id == Vulnerability.id)
                .where(
                    ScanFinding.status.in_(ACTIVE_STATUSES),
                    Vulnerability.in_cisa_kev.is_(True),
                )
            )
        )
        or 0
    )

    sla_stmt = (
        select(func.count())
        .select_from(RemediationTicket)
        .where(
            RemediationTicket.status.in_(ACTIVE_STATUSES),
            RemediationTicket.sla_due_date < now,
        )
    )
    if allowed_ids is not None:
        sla_stmt = sla_stmt.where(RemediationTicket.finding_id.in_(allowed_ids))
    sla_breached = db.scalar(sla_stmt) or 0

    remediated_count = (
        db.scalar(
            _finding_filter(
                select(func.count())
                .select_from(ScanFinding)
                .where(ScanFinding.status == FindingStatus.REMEDIATED.value)
            )
        )
        or 0
    )
    accepted_risk_count = (
        db.scalar(
            _finding_filter(
                select(func.count())
                .select_from(ScanFinding)
                .where(ScanFinding.status == FindingStatus.ACCEPTED_RISK.value)
            )
        )
        or 0
    )
    avg_risk = (
        db.scalar(
            _finding_filter(
                select(func.avg(ScanFinding.calculated_risk)).where(
                    ScanFinding.status.in_(ACTIVE_STATUSES)
                )
            )
        )
        or 0.0
    )

    if allowed_ids is not None:
        total_assets = (
            db.scalar(
                select(func.count(func.distinct(ScanFinding.asset_id))).where(
                    ScanFinding.id.in_(allowed_ids)
                )
            )
            or 0
        )
    else:
        total_assets = db.scalar(select(func.count()).select_from(Asset)) or 0

    return AnalyticsSummaryOut(
        total_findings=int(total_findings),
        open_findings=int(open_findings),
        critical_open=int(_count_severity(SeverityLabel.CRITICAL)),
        high_open=int(_count_severity(SeverityLabel.HIGH)),
        medium_open=int(_count_severity(SeverityLabel.MEDIUM)),
        low_open=int(_count_severity(SeverityLabel.LOW)),
        kev_open=int(kev_open),
        sla_breached=int(sla_breached),
        remediated_count=int(remediated_count),
        accepted_risk_count=int(accepted_risk_count),
        average_risk_score=round(float(avg_risk), 2),
        total_assets=int(total_assets),
    )


@router.get("/charts", response_model=AnalyticsChartsOut)
def get_analytics_charts(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AnalyticsChartsOut:
    scoped = is_scoped_developer(current_user)
    allowed_ids = accessible_finding_ids_subquery(current_user.id) if scoped else None

    sev_stmt = (
        select(ScanFinding.severity_label, func.count())
        .where(ScanFinding.status.in_(ACTIVE_STATUSES))
        .group_by(ScanFinding.severity_label)
    )
    if allowed_ids is not None:
        sev_stmt = sev_stmt.where(ScanFinding.id.in_(allowed_ids))
    sev_rows = db.execute(sev_stmt).all()
    sev_lookup = {row[0]: int(row[1]) for row in sev_rows}
    by_severity = [
        NameCountPoint(name=sev.value, count=sev_lookup.get(sev.value, 0))
        for sev in (
            SeverityLabel.CRITICAL,
            SeverityLabel.HIGH,
            SeverityLabel.MEDIUM,
            SeverityLabel.LOW,
        )
    ]

    status_stmt = select(ScanFinding.status, func.count()).group_by(ScanFinding.status)
    if allowed_ids is not None:
        status_stmt = status_stmt.where(ScanFinding.id.in_(allowed_ids))
    status_rows = db.execute(status_stmt).all()
    status_lookup = {row[0]: int(row[1]) for row in status_rows}
    by_status = [
        NameCountPoint(name=st.value, count=status_lookup.get(st.value, 0))
        for st in FindingStatus
    ]

    asset_stmt = (
        select(
            Asset.id,
            Asset.hostname,
            Asset.ip_address,
            Asset.criticality_tier,
            func.count(ScanFinding.id).label("open_count"),
            func.coalesce(func.max(ScanFinding.calculated_risk), 0.0).label("max_risk"),
            func.coalesce(func.sum(ScanFinding.calculated_risk), 0.0).label("total_risk"),
        )
        .join(ScanFinding, ScanFinding.asset_id == Asset.id)
        .where(ScanFinding.status.in_(ACTIVE_STATUSES))
        .group_by(Asset.id)
        .order_by(func.sum(ScanFinding.calculated_risk).desc())
        .limit(5)
    )
    if allowed_ids is not None:
        asset_stmt = asset_stmt.where(ScanFinding.id.in_(allowed_ids))
    asset_rows = db.execute(asset_stmt).all()
    top_risky_assets = [
        TopAssetPoint(
            asset_id=row[0],
            hostname=row[1],
            ip_address=str(row[2]).split("/")[0] if row[2] is not None else None,
            criticality_tier=row[3],
            open_findings=int(row[4]),
            max_risk_score=round(float(row[5]), 2),
            total_risk_score=round(float(row[6]), 2),
        )
        for row in asset_rows
    ]

    if allowed_ids is not None:
        job_ids_subq = select(ScanFinding.scan_job_id).where(ScanFinding.id.in_(allowed_ids))
        jobs = db.scalars(
            select(ScanJob)
            .where(
                ScanJob.status == ScanJobStatus.COMPLETED.value,
                ScanJob.id.in_(job_ids_subq),
            )
            .order_by(ScanJob.created_at.desc())
            .limit(10)
        ).all()
    else:
        jobs = db.scalars(
            select(ScanJob)
            .where(ScanJob.status == ScanJobStatus.COMPLETED.value)
            .order_by(ScanJob.created_at.desc())
            .limit(10)
        ).all()

    scan_activity = [
        ScanActivityPoint(
            scan_job_id=job.id,
            original_filename=job.original_filename,
            scanner_type=job.scanner_type,
            total_findings=job.total_findings,
            created_at=job.created_at,
        )
        for job in reversed(jobs)
    ]

    return AnalyticsChartsOut(
        by_severity=by_severity,
        by_status=by_status,
        top_risky_assets=top_risky_assets,
        scan_activity=scan_activity,
    )


@router.get("/sla-alerts", response_model=list[SlaAlertOut])
def get_sla_alerts(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[SlaAlertOut]:
    now = datetime.now(timezone.utc)
    horizon = now + timedelta(hours=48)
    stmt = (
        select(RemediationTicket)
        .options(
            joinedload(RemediationTicket.finding).joinedload(ScanFinding.asset),
            joinedload(RemediationTicket.finding).joinedload(ScanFinding.vulnerability),
        )
        .where(
            RemediationTicket.status.in_(ACTIVE_STATUSES),
            RemediationTicket.sla_due_date <= horizon,
        )
        .order_by(RemediationTicket.sla_due_date.asc())
        .limit(20)
    )
    if is_scoped_developer(current_user):
        stmt = stmt.where(
            RemediationTicket.finding_id.in_(accessible_finding_ids_subquery(current_user.id))
        )
    tickets = db.scalars(stmt).all()

    alerts: list[SlaAlertOut] = []
    for ticket in tickets:
        due = ticket.sla_due_date
        if due.tzinfo is None:
            due = due.replace(tzinfo=timezone.utc)
        hours_remaining = round((due - now).total_seconds() / 3600.0, 1)
        finding = ticket.finding
        alerts.append(
            SlaAlertOut(
                ticket_id=ticket.id,
                finding_id=finding.id,
                cve_id=finding.vulnerability.cve_id,
                hostname=finding.asset.hostname,
                severity_label=finding.severity_label,
                calculated_risk=finding.calculated_risk,
                sla_due_date=due,
                hours_remaining=hours_remaining,
                is_breached=(due < now),
            )
        )
    return alerts


@router.get("/audit-logs", response_model=list[AuditLogOut])
def list_recent_audit_logs(
    limit: int = 50,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[AuditLogOut]:
    stmt = (
        select(AuditLog)
        .options(joinedload(AuditLog.actor))
        .order_by(AuditLog.created_at.desc())
        .limit(max(1, min(200, limit)))
    )
    if is_scoped_developer(current_user):
        allowed_tickets = select(RemediationTicket.id).where(
            RemediationTicket.finding_id.in_(accessible_finding_ids_subquery(current_user.id))
        )
        stmt = stmt.where(
            or_(
                AuditLog.ticket_id.in_(allowed_tickets),
                AuditLog.actor_id == current_user.id,
            )
        )
    logs = db.scalars(stmt).all()
    return [
        AuditLogOut(
            id=log.id,
            ticket_id=log.ticket_id,
            actor_id=log.actor_id,
            actor_name=log.actor.full_name if log.actor else None,
            action=log.action,
            state_before=log.state_before,
            state_after=log.state_after,
            created_at=log.created_at,
        )
        for log in logs
    ]
