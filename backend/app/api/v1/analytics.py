from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, joinedload

from app.api.v1.schemas import (
    AnalyticsChartsOut,
    AnalyticsSummaryOut,
    AnalyticsTrendPointOut,
    AnalyticsTrendsOut,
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


def _ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _asset_scope_subquery(
    environment: Optional[str],
    project_name: Optional[str],
):
    env_clean = (environment or "").strip()
    proj_clean = (project_name or "").strip()
    if not env_clean and not proj_clean:
        return None
    stmt = select(Asset.id)
    if env_clean:
        stmt = stmt.where(func.lower(Asset.environment) == env_clean.lower())
    if proj_clean:
        stmt = stmt.where(func.lower(Asset.project_name) == proj_clean.lower())
    return stmt


@router.get("/summary", response_model=AnalyticsSummaryOut)
def get_analytics_summary(
    environment: Optional[str] = Query(default=None, max_length=32),
    project_name: Optional[str] = Query(default=None, max_length=128),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AnalyticsSummaryOut:
    now = datetime.now(timezone.utc)
    scoped = is_scoped_developer(current_user)
    allowed_ids = accessible_finding_ids_subquery(current_user.id) if scoped else None
    asset_scope = _asset_scope_subquery(environment, project_name)

    def _finding_filter(stmt):
        if allowed_ids is not None:
            stmt = stmt.where(ScanFinding.id.in_(allowed_ids))
        if asset_scope is not None:
            stmt = stmt.where(ScanFinding.asset_id.in_(asset_scope))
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
        .join(ScanFinding, RemediationTicket.finding_id == ScanFinding.id)
        .where(
            RemediationTicket.status.in_(ACTIVE_STATUSES),
            RemediationTicket.sla_due_date < now,
        )
    )
    if allowed_ids is not None:
        sla_stmt = sla_stmt.where(RemediationTicket.finding_id.in_(allowed_ids))
    if asset_scope is not None:
        sla_stmt = sla_stmt.where(ScanFinding.asset_id.in_(asset_scope))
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
        asset_count_stmt = select(func.count(func.distinct(ScanFinding.asset_id))).where(
            ScanFinding.id.in_(allowed_ids)
        )
        if asset_scope is not None:
            asset_count_stmt = asset_count_stmt.where(ScanFinding.asset_id.in_(asset_scope))
        total_assets = db.scalar(asset_count_stmt) or 0
    else:
        asset_count_stmt = select(func.count()).select_from(Asset)
        if asset_scope is not None:
            asset_count_stmt = asset_count_stmt.where(Asset.id.in_(asset_scope))
        total_assets = db.scalar(asset_count_stmt) or 0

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


@router.get("/trends", response_model=AnalyticsTrendsOut)
def get_analytics_trends(
    days: int = Query(default=30, ge=7, le=90),
    environment: Optional[str] = Query(default=None, max_length=32),
    project_name: Optional[str] = Query(default=None, max_length=128),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AnalyticsTrendsOut:
    """Compute daily risk burndown, new vs. closed velocity, MTTR, and SLA compliance %."""
    now = datetime.now(timezone.utc)
    today_date = now.date()
    start_date = today_date - timedelta(days=days - 1)

    stmt = select(ScanFinding).options(joinedload(ScanFinding.ticket))
    if is_scoped_developer(current_user):
        stmt = stmt.where(
            ScanFinding.id.in_(accessible_finding_ids_subquery(current_user.id))
        )
    asset_scope = _asset_scope_subquery(environment, project_name)
    if asset_scope is not None:
        stmt = stmt.where(ScanFinding.asset_id.in_(asset_scope))

    findings = list(db.scalars(stmt).all())

    # Pre-normalize timestamps for fast, deterministic daily replay
    normalized: list[dict] = []
    mttr_durations_hours: list[float] = []
    total_closed_in_window = 0

    for f in findings:
        detected_at = _ensure_utc(f.first_detected_at) or now
        resolved_at = _ensure_utc(f.resolved_at)
        last_seen = _ensure_utc(f.last_seen_at) or detected_at

        closed_at: Optional[datetime] = None
        if f.status == FindingStatus.REMEDIATED.value:
            closed_at = resolved_at or last_seen
            if closed_at >= detected_at:
                mttr_durations_hours.append((closed_at - detected_at).total_seconds() / 3600.0)
        elif f.status == FindingStatus.ACCEPTED_RISK.value:
            closed_at = resolved_at or last_seen

        if closed_at is not None and closed_at.date() >= start_date and closed_at.date() <= today_date:
            total_closed_in_window += 1

        sla_due = _ensure_utc(f.ticket.sla_due_date) if f.ticket is not None else None

        normalized.append(
            {
                "detected_at": detected_at,
                "detected_date": detected_at.date(),
                "closed_at": closed_at,
                "closed_date": closed_at.date() if closed_at is not None else None,
                "risk": float(f.calculated_risk or 0.0),
                "sla_due": sla_due,
            }
        )

    points: list[AnalyticsTrendPointOut] = []
    for offset in range(days):
        day = start_date + timedelta(days=offset)
        day_end = datetime(day.year, day.month, day.day, tzinfo=timezone.utc) + timedelta(days=1)

        new_count = 0
        closed_count = 0
        open_risk = 0.0
        open_with_sla = 0
        breached_at_day = 0

        for item in normalized:
            if item["detected_date"] == day:
                new_count += 1
            if item["closed_date"] == day:
                closed_count += 1

            is_open_at_day_end = item["detected_at"] < day_end and (
                item["closed_at"] is None or item["closed_at"] >= day_end
            )
            if is_open_at_day_end:
                open_risk += item["risk"]
                if item["sla_due"] is not None:
                    open_with_sla += 1
                    # Compare against current time on today's point, or end-of-day on historical days
                    ref_ts = now if day == today_date else day_end
                    if item["sla_due"] < ref_ts:
                        breached_at_day += 1

        sla_pct = (
            100.0
            if open_with_sla == 0
            else round(((open_with_sla - breached_at_day) / open_with_sla) * 100.0, 1)
        )
        points.append(
            AnalyticsTrendPointOut(
                date=day.isoformat(),
                open_risk_score=round(open_risk, 2),
                new_findings=new_count,
                closed_findings=closed_count,
                sla_compliance_pct=sla_pct,
            )
        )

    mttr_sample_size = len(mttr_durations_hours)
    mttr_hours = (
        round(sum(mttr_durations_hours) / mttr_sample_size, 2)
        if mttr_sample_size > 0
        else 0.0
    )
    mttr_days = round(mttr_hours / 24.0, 2) if mttr_sample_size > 0 else 0.0

    open_risk_start = points[0].open_risk_score if points else 0.0
    open_risk_end = points[-1].open_risk_score if points else 0.0
    if open_risk_start > 0:
        risk_delta_pct = round(((open_risk_end - open_risk_start) / open_risk_start) * 100.0, 1)
    elif open_risk_end > 0:
        risk_delta_pct = 100.0
    else:
        risk_delta_pct = 0.0

    latest_sla_pct = points[-1].sla_compliance_pct if points else 100.0

    return AnalyticsTrendsOut(
        days=days,
        environment=(environment or "").strip() or None,
        project_name=(project_name or "").strip() or None,
        mttr_hours=mttr_hours,
        mttr_days=mttr_days,
        mttr_sample_size=mttr_sample_size,
        sla_compliance_pct=latest_sla_pct,
        risk_delta_pct=risk_delta_pct,
        open_risk_start=open_risk_start,
        open_risk_end=open_risk_end,
        total_closed_in_window=total_closed_in_window,
        points=points,
    )


@router.get("/charts", response_model=AnalyticsChartsOut)
def get_analytics_charts(
    environment: Optional[str] = Query(default=None, max_length=32),
    project_name: Optional[str] = Query(default=None, max_length=128),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AnalyticsChartsOut:
    scoped = is_scoped_developer(current_user)
    allowed_ids = accessible_finding_ids_subquery(current_user.id) if scoped else None
    asset_scope = _asset_scope_subquery(environment, project_name)

    sev_stmt = (
        select(ScanFinding.severity_label, func.count())
        .where(ScanFinding.status.in_(ACTIVE_STATUSES))
        .group_by(ScanFinding.severity_label)
    )
    if allowed_ids is not None:
        sev_stmt = sev_stmt.where(ScanFinding.id.in_(allowed_ids))
    if asset_scope is not None:
        sev_stmt = sev_stmt.where(ScanFinding.asset_id.in_(asset_scope))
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
    if asset_scope is not None:
        status_stmt = status_stmt.where(ScanFinding.asset_id.in_(asset_scope))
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
    if asset_scope is not None:
        asset_stmt = asset_stmt.where(Asset.id.in_(asset_scope))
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

    if allowed_ids is not None or asset_scope is not None:
        job_ids_subq = select(ScanFinding.scan_job_id)
        if allowed_ids is not None:
            job_ids_subq = job_ids_subq.where(ScanFinding.id.in_(allowed_ids))
        if asset_scope is not None:
            job_ids_subq = job_ids_subq.where(ScanFinding.asset_id.in_(asset_scope))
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
    environment: Optional[str] = Query(default=None, max_length=32),
    project_name: Optional[str] = Query(default=None, max_length=128),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[SlaAlertOut]:
    now = datetime.now(timezone.utc)
    horizon = now + timedelta(hours=48)
    stmt = (
        select(RemediationTicket)
        .join(ScanFinding, RemediationTicket.finding_id == ScanFinding.id)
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
    asset_scope = _asset_scope_subquery(environment, project_name)
    if asset_scope is not None:
        stmt = stmt.where(ScanFinding.asset_id.in_(asset_scope))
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
