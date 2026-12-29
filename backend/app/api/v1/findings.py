from datetime import datetime, timedelta, timezone
from typing import Optional
from urllib.parse import urljoin, urlparse
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, joinedload

from app.api.v1.schemas import (
    AssetSummaryOut,
    AuditLogOut,
    ExceptionDecisionRequest,
    ExceptionRequestCreate,
    FindingDetailOut,
    FindingListResponse,
    FindingOut,
    FindingUpdateRequest,
    FindingValidateRequest,
    TicketOut,
    VulnerabilityOut,
)
from app.core.config import get_settings
from app.core.scoping import (
    accessible_finding_ids_subquery,
    assert_finding_access,
    is_scoped_developer,
)
from app.core.security import get_current_user, require_roles
from app.db.models import (
    Asset,
    AuditLog,
    ExceptionStatus,
    FindingStatus,
    RemediationTicket,
    ScanFinding,
    ScanJob,
    ScanJobStatus,
    ScanMode,
    ScannerType,
    SeverityLabel,
    User,
    UserRole,
    ValidationStatus,
    Vulnerability,
    VulnerabilityComment,
)
from app.db.session import get_db
from app.services.active_scanner import validate_active_scan_target
from app.services.eol_checker import annotate_technologies_with_eol
from app.services.risk_engine import (
    compute_risk_assessment,
    infer_asset_exposure,
    merge_compensating_controls,
    normalize_compensating_controls,
    recalculate_finding_risk,
)
from app.tasks.ingestion_tasks import validate_finding_with_strix_task
from app.tasks.notification_tasks import dispatch_remediation_email

router = APIRouter(prefix="/findings", tags=["findings"])


def dispatch_finding_validation(
    finding_id: str,
    scan_job_id: str,
    target_url: str,
) -> Optional[str]:
    """Enqueue Strix targeted exploit validation onto scans_heavy (isolated for testing)."""
    result = validate_finding_with_strix_task.delay(finding_id, scan_job_id, target_url)
    return str(result.id) if getattr(result, "id", None) else None


def _resolve_validation_target_url(
    finding: ScanFinding,
    override_url: Optional[str],
) -> str:
    if override_url and override_url.strip():
        return override_url.strip()

    ep = (finding.endpoint_url or "").strip()
    if ep.lower().startswith(("http://", "https://")):
        return ep

    job_target = (finding.scan_job.target if finding.scan_job else None) or ""
    job_target = job_target.strip()
    if job_target.lower().startswith(("http://", "https://")):
        if ep.startswith("/"):
            parsed = urlparse(job_target)
            base = f"{parsed.scheme}://{parsed.netloc}"
            return urljoin(base, ep)
        return job_target

    host = (finding.asset.hostname if finding.asset else "").strip()
    if host and not host.startswith("/") and ":" not in host:
        port = int(finding.port or 0)
        if port in (443, 8443):
            return f"https://{host}" + ("" if port == 443 else f":{port}") + (ep if ep.startswith("/") else "")
        if port > 0:
            return f"http://{host}" + ("" if port == 80 else f":{port}") + (ep if ep.startswith("/") else "")

    raise HTTPException(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        detail="No web/API target URL found for this finding. Provide an authorized http(s):// target_url.",
    )

DEVOPS_ALLOWED_STATUSES = {
    FindingStatus.OPEN.value,
    FindingStatus.IN_PROGRESS.value,
    FindingStatus.UNDER_VERIFICATION.value,
}


def _to_ticket_out(ticket: Optional[RemediationTicket]) -> Optional[TicketOut]:
    if ticket is None:
        return None
    now = datetime.now(timezone.utc)
    due = ticket.sla_due_date
    if due.tzinfo is None:
        due = due.replace(tzinfo=timezone.utc)
    is_active = ticket.status in (
        FindingStatus.OPEN.value,
        FindingStatus.IN_PROGRESS.value,
        FindingStatus.UNDER_VERIFICATION.value,
    )
    return TicketOut(
        id=ticket.id,
        finding_id=ticket.finding_id,
        assigned_user_id=ticket.assigned_user_id,
        assigned_user_name=ticket.assigned_user.full_name if ticket.assigned_user else None,
        status=ticket.status,
        sla_due_date=due,
        created_at=ticket.created_at,
        closed_at=ticket.closed_at,
        is_sla_breached=bool(is_active and due < now),
    )


def _compute_blast_radius_map(
    db: Session,
    vuln_ids: set[UUID],
    current_user: User,
) -> dict[UUID, tuple[int, int]]:
    """Return {vuln_id: (distinct_asset_count, high_tier_or_external_count)} respecting RBAC scoping."""
    if not vuln_ids:
        return {}

    stmt = (
        select(
            ScanFinding.vuln_id,
            Asset.id,
            Asset.criticality_tier,
            Asset.ip_address,
            Asset.exposure,
        )
        .join(Asset, ScanFinding.asset_id == Asset.id)
        .where(
            ScanFinding.vuln_id.in_(vuln_ids),
            ScanFinding.status != FindingStatus.REMEDIATED.value,
        )
    )
    if is_scoped_developer(current_user):
        stmt = stmt.where(
            ScanFinding.id.in_(accessible_finding_ids_subquery(current_user.id))
        )

    rows = db.execute(stmt).all()
    assets_by_vuln: dict[UUID, dict[UUID, bool]] = {}
    for vuln_id, asset_id, tier, ip_addr, explicit_exp in rows:
        is_high_or_ext = int(tier or 0) >= 4 or (
            infer_asset_exposure(ip_addr, explicit_exp) == "External"
        )
        assets_by_vuln.setdefault(vuln_id, {})[asset_id] = is_high_or_ext

    return {
        vid: (len(asset_map), sum(1 for flag in asset_map.values() if flag))
        for vid, asset_map in assets_by_vuln.items()
    }


def _to_finding_out(
    finding: ScanFinding,
    blast_radius_map: Optional[dict[UUID, tuple[int, int]]] = None,
) -> FindingOut:
    asset = finding.asset
    ip_str = str(asset.ip_address).split("/")[0] if asset.ip_address is not None else None
    asset_exposure = infer_asset_exposure(ip_str, asset.exposure)
    asset_controls = normalize_compensating_controls(asset.compensating_controls)
    finding_controls = normalize_compensating_controls(finding.compensating_controls)
    merged_controls = merge_compensating_controls(asset_controls, finding_controls)

    scanners = list(finding.detected_by_scanners or [])
    if not scanners and finding.scan_job is not None:
        scanners = [finding.scan_job.scanner_type]
    conf_count = max(int(finding.confirmation_count or 1), len(scanners) or 1)

    breakdown = dict(finding.risk_breakdown or {})
    if not breakdown:
        _, breakdown = compute_risk_assessment(
            finding.vulnerability.cvss_base_score,
            asset.criticality_tier,
            finding.vulnerability.in_cisa_kev,
            finding.vulnerability.epss_probability,
            exposure=asset_exposure,
            first_detected_at=finding.first_detected_at,
            status=finding.status,
            compensating_controls=merged_controls,
        )

    br_total, br_high = (blast_radius_map or {}).get(finding.vuln_id, (0, 0))
    if br_total == 0 and finding.status != FindingStatus.REMEDIATED.value:
        br_total = 1
        br_high = 1 if (asset.criticality_tier >= 4 or asset_exposure == "External") else 0

    return FindingOut(
        id=finding.id,
        asset_id=finding.asset_id,
        vuln_id=finding.vuln_id,
        scan_job_id=finding.scan_job_id,
        scanner_type=finding.scan_job.scanner_type if finding.scan_job else "",
        port=finding.port,
        protocol=finding.protocol,
        cwe_id=finding.cwe_id,
        endpoint_url=finding.endpoint_url,
        http_method=finding.http_method,
        parameter=finding.parameter,
        evidence=finding.evidence,
        confidence=finding.confidence,
        validation_status=finding.validation_status or ValidationStatus.UNVERIFIED.value,
        validation_evidence=finding.validation_evidence,
        exception_status=finding.exception_status or ExceptionStatus.NONE.value,
        exception_reason=finding.exception_reason,
        exception_duration_days=finding.exception_duration_days,
        exception_expires_at=finding.exception_expires_at,
        exception_requested_by=finding.exception_requested_by,
        exception_approved_by=finding.exception_approved_by,
        detected_by_scanners=scanners,
        confirmation_count=conf_count,
        risk_breakdown=breakdown,
        compensating_controls=finding_controls,
        blast_radius_count=br_total,
        blast_radius_high_tier_count=br_high,
        calculated_risk=finding.calculated_risk,
        severity_label=finding.severity_label,
        status=finding.status,
        first_detected_at=finding.first_detected_at,
        last_seen_at=finding.last_seen_at,
        resolved_at=finding.resolved_at,
        asset=AssetSummaryOut(
            id=asset.id,
            hostname=asset.hostname,
            ip_address=ip_str,
            operating_system=asset.operating_system,
            criticality_tier=asset.criticality_tier,
            environment=asset.environment or "Lab",
            project_name=asset.project_name,
            exposure=asset_exposure,
            compensating_controls=asset_controls,
            owner_email=asset.owner_email,
            detected_technologies=annotate_technologies_with_eol(asset.detected_technologies or []),
        ),
        vulnerability=VulnerabilityOut.model_validate(finding.vulnerability),
        ticket=_to_ticket_out(finding.ticket),
    )


@router.get("", response_model=FindingListResponse)
def list_findings(
    severity_label: Optional[SeverityLabel] = None,
    status_filter: Optional[FindingStatus] = Query(default=None, alias="status"),
    asset_id: Optional[UUID] = None,
    scan_job_id: Optional[UUID] = None,
    environment: Optional[str] = Query(default=None, max_length=32),
    project_name: Optional[str] = Query(default=None, max_length=128),
    in_cisa_kev: Optional[bool] = None,
    scanner_type: Optional[ScannerType] = None,
    search: Optional[str] = Query(default=None, max_length=128),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> FindingListResponse:
    base_stmt = (
        select(ScanFinding)
        .join(Asset, ScanFinding.asset_id == Asset.id)
        .join(Vulnerability, ScanFinding.vuln_id == Vulnerability.id)
        .join(ScanJob, ScanFinding.scan_job_id == ScanJob.id)
    )
    if is_scoped_developer(current_user):
        base_stmt = base_stmt.where(
            ScanFinding.id.in_(accessible_finding_ids_subquery(current_user.id))
        )
    if severity_label is not None:
        base_stmt = base_stmt.where(ScanFinding.severity_label == severity_label.value)
    if status_filter is not None:
        base_stmt = base_stmt.where(ScanFinding.status == status_filter.value)
    if asset_id is not None:
        base_stmt = base_stmt.where(ScanFinding.asset_id == asset_id)
    if scan_job_id is not None:
        base_stmt = base_stmt.where(ScanFinding.scan_job_id == scan_job_id)
    if environment and environment.strip():
        base_stmt = base_stmt.where(func.lower(Asset.environment) == environment.strip().lower())
    if project_name and project_name.strip():
        base_stmt = base_stmt.where(func.lower(Asset.project_name) == project_name.strip().lower())
    if in_cisa_kev is not None:
        base_stmt = base_stmt.where(Vulnerability.in_cisa_kev == in_cisa_kev)
    if scanner_type is not None:
        base_stmt = base_stmt.where(ScanJob.scanner_type == scanner_type.value)
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        base_stmt = base_stmt.where(
            or_(
                Vulnerability.cve_id.ilike(pattern),
                Vulnerability.title.ilike(pattern),
                Asset.hostname.ilike(pattern),
            )
        )

    total = db.scalar(select(func.count()).select_from(base_stmt.subquery())) or 0

    rows = db.scalars(
        base_stmt.options(
            joinedload(ScanFinding.asset),
            joinedload(ScanFinding.vulnerability),
            joinedload(ScanFinding.scan_job),
            joinedload(ScanFinding.ticket).joinedload(RemediationTicket.assigned_user),
        )
        .order_by(ScanFinding.calculated_risk.desc(), ScanFinding.last_seen_at.desc())
        .offset(offset)
        .limit(limit)
    ).all()

    blast_radius_map = _compute_blast_radius_map(
        db, {row.vuln_id for row in rows}, current_user
    )

    return FindingListResponse(
        total=int(total),
        items=[_to_finding_out(row, blast_radius_map) for row in rows],
    )


@router.get("/{finding_id}", response_model=FindingDetailOut)
def get_finding_detail(
    finding_id: UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> FindingDetailOut:
    assert_finding_access(db, current_user, finding_id)
    finding = db.scalar(
        select(ScanFinding)
        .options(
            joinedload(ScanFinding.asset),
            joinedload(ScanFinding.vulnerability),
            joinedload(ScanFinding.scan_job),
            joinedload(ScanFinding.ticket).joinedload(RemediationTicket.assigned_user),
            joinedload(ScanFinding.ticket)
            .joinedload(RemediationTicket.audit_logs)
            .joinedload(AuditLog.actor),
        )
        .where(ScanFinding.id == finding_id)
    )
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

    blast_radius_map = _compute_blast_radius_map(db, {finding.vuln_id}, current_user)
    base = _to_finding_out(finding, blast_radius_map)
    logs: list[AuditLogOut] = []
    if finding.ticket is not None:
        for log in finding.ticket.audit_logs:
            logs.append(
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
            )

    comment_count = (
        db.scalar(
            select(func.count(VulnerabilityComment.id)).where(
                VulnerabilityComment.finding_id == finding.id
            )
        )
        or 0
    )

    return FindingDetailOut(
        **base.model_dump(), audit_logs=logs, comment_count=int(comment_count)
    )


@router.patch("/{finding_id}", response_model=FindingDetailOut)
def update_finding_or_ticket(
    finding_id: UUID,
    payload: FindingUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles(
            UserRole.ADMIN,
            UserRole.SECOPS,
            UserRole.DEVOPS_LEAD,
            UserRole.DEVELOPER,
        )
    ),
) -> FindingDetailOut:
    assert_finding_access(db, current_user, finding_id)
    finding = db.scalar(
        select(ScanFinding)
        .options(
            joinedload(ScanFinding.asset),
            joinedload(ScanFinding.vulnerability),
            joinedload(ScanFinding.scan_job),
            joinedload(ScanFinding.ticket).joinedload(RemediationTicket.assigned_user),
        )
        .where(ScanFinding.id == finding_id)
    )
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

    if payload.status is not None:
        if (
            current_user.role in (UserRole.DEVOPS_LEAD.value, UserRole.DEVELOPER.value)
            and payload.status.value not in DEVOPS_ALLOWED_STATUSES
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Developers and DevOps Leads may only set OPEN, IN_PROGRESS, or UNDER_VERIFICATION",
            )

    ticket = finding.ticket
    if ticket is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Finding has no associated remediation ticket",
        )

    if (
        is_scoped_developer(current_user)
        and "assigned_user_id" in payload.model_fields_set
        and payload.assigned_user_id != ticket.assigned_user_id
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Developers cannot reassign finding ownership",
        )

    assignee: Optional[User] = None
    if "assigned_user_id" in payload.model_fields_set and payload.assigned_user_id is not None:
        assignee = db.scalar(select(User).where(User.id == payload.assigned_user_id))
        if assignee is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assignee user not found")

    state_before = {
        "finding_status": finding.status,
        "ticket_status": ticket.status,
        "assigned_user_id": str(ticket.assigned_user_id) if ticket.assigned_user_id else None,
    }

    now = datetime.now(timezone.utc)
    actions: list[str] = []

    if payload.status is not None and payload.status.value != finding.status:
        new_status = payload.status.value
        finding.status = new_status
        ticket.status = new_status
        if new_status in (FindingStatus.REMEDIATED.value, FindingStatus.ACCEPTED_RISK.value):
            finding.resolved_at = now if new_status == FindingStatus.REMEDIATED.value else None
            ticket.closed_at = now
        else:
            finding.resolved_at = None
            ticket.closed_at = None
        actions.append("STATUS_CHANGED")

    if "assigned_user_id" in payload.model_fields_set and payload.assigned_user_id != ticket.assigned_user_id:
        ticket.assigned_user_id = payload.assigned_user_id
        actions.append("TICKET_ASSIGNED")

    controls_changed = False
    if payload.compensating_controls is not None:
        if is_scoped_developer(current_user):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Developers cannot modify compensating controls",
            )
        norm_controls = normalize_compensating_controls(payload.compensating_controls)
        if norm_controls != normalize_compensating_controls(finding.compensating_controls):
            finding.compensating_controls = norm_controls
            controls_changed = True
            actions.append("CONTROLS_UPDATED")

    if actions:
        state_after: dict = {
            "finding_status": finding.status,
            "ticket_status": ticket.status,
            "assigned_user_id": str(ticket.assigned_user_id) if ticket.assigned_user_id else None,
            "compensating_controls": list(finding.compensating_controls or []),
        }
        if payload.comment:
            state_after["comment"] = payload.comment.strip()
        db.add(
            AuditLog(
                ticket_id=ticket.id,
                actor_id=current_user.id,
                action="+".join(actions),
                state_before=state_before,
                state_after=state_after,
            )
        )
        if controls_changed:
            recalculate_finding_risk(db, finding, actor_id=current_user.id)
        db.commit()

        if "TICKET_ASSIGNED" in actions and ticket.assigned_user_id is not None:
            recipient = finding.asset.owner_email or (assignee.email if assignee else None)
            dispatch_remediation_email(
                recipient=recipient,
                event_type="TICKET_ASSIGNED",
                cve_id=finding.vulnerability.cve_id,
                hostname=finding.asset.hostname,
                calculated_risk=finding.calculated_risk,
                severity_label=finding.severity_label,
                sla_due_date=ticket.sla_due_date,
                title=finding.vulnerability.title,
                assignee_name=assignee.full_name if assignee else None,
            )

    return get_finding_detail(finding_id=finding_id, db=db, current_user=current_user)


@router.post(
    "/{finding_id}/validate",
    response_model=FindingDetailOut,
    status_code=status.HTTP_202_ACCEPTED,
)
def validate_finding_with_strix(
    finding_id: UUID,
    payload: FindingValidateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECOPS)),
) -> FindingDetailOut:
    """Dispatch a targeted Strix active exploit validation job on scans_heavy for a specific web/API finding."""
    if not payload.authorized:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit authorization confirmation (authorized=true) is required to run Strix exploit validation.",
        )

    settings = get_settings()
    if not settings.STRIX_ENABLED:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Strix active validation is disabled. Set STRIX_ENABLED=true in .env to enable.",
        )
    if not settings.is_strix_llm_configured:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Strix requires STRIX_LLM and LLM_API_KEY (e.g., OpenRouter key) configured in .env.",
        )

    finding = db.scalar(
        select(ScanFinding)
        .options(
            joinedload(ScanFinding.asset),
            joinedload(ScanFinding.vulnerability),
            joinedload(ScanFinding.scan_job),
            joinedload(ScanFinding.ticket),
        )
        .where(ScanFinding.id == finding_id)
    )
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

    if finding.validation_status == ValidationStatus.VALIDATING.value:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Active Strix exploit validation is already in progress for this finding.",
        )

    raw_target = _resolve_validation_target_url(finding, payload.target_url)
    try:
        validated_url = validate_active_scan_target(ScannerType.STRIX, raw_target)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    job = ScanJob(
        user_id=current_user.id,
        original_filename=f"validate:strix:{finding.vulnerability.cve_id}:{validated_url}"[:512],
        scanner_type=ScannerType.STRIX.value,
        scan_mode=ScanMode.ACTIVE.value,
        target=validated_url,
        target_hostname=finding.asset.hostname,
        authorized_by_user_id=current_user.id,
        status=ScanJobStatus.QUEUED.value,
        total_findings=0,
    )
    db.add(job)
    db.flush()

    prev_validation_status = finding.validation_status or ValidationStatus.UNVERIFIED.value
    finding.validation_status = ValidationStatus.VALIDATING.value

    db.add(
        AuditLog(
            ticket_id=finding.ticket.id if finding.ticket else None,
            actor_id=current_user.id,
            action="VALIDATION_REQUESTED",
            state_before={"validation_status": prev_validation_status},
            state_after={
                "finding_id": str(finding.id),
                "cve_id": finding.vulnerability.cve_id,
                "validation_status": ValidationStatus.VALIDATING.value,
                "target_url": validated_url,
                "scan_job_id": str(job.id),
            },
        )
    )
    db.commit()

    try:
        task_id = dispatch_finding_validation(str(finding.id), str(job.id), validated_url)
        if isinstance(task_id, str) and task_id:
            job.celery_task_id = task_id[:128]
            db.commit()
    except Exception as exc:
        job.status = ScanJobStatus.FAILED.value
        job.error_message = f"Failed to enqueue Strix validation task: {exc}"[:1000]
        finding.validation_status = prev_validation_status
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Could not enqueue Strix validation task: {exc}",
        ) from exc

    return get_finding_detail(finding_id=finding_id, db=db, current_user=current_user)


@router.post(
    "/{finding_id}/exceptions",
    response_model=FindingDetailOut,
    status_code=status.HTTP_202_ACCEPTED,
)
def request_finding_exception(
    finding_id: UUID,
    payload: ExceptionRequestCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles(
            UserRole.ADMIN,
            UserRole.SECOPS,
            UserRole.DEVOPS_LEAD,
            UserRole.DEVELOPER,
        )
    ),
) -> FindingDetailOut:
    """Allow an assigned Developer (or DevOps/SecOps/Admin) to request a 30/60/90-day risk exception."""
    assert_finding_access(db, current_user, finding_id)
    finding = db.scalar(
        select(ScanFinding)
        .options(joinedload(ScanFinding.ticket))
        .where(ScanFinding.id == finding_id)
    )
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    if finding.status == FindingStatus.REMEDIATED.value:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot request a risk exception for an already remediated finding.",
        )

    prev_state = {
        "exception_status": finding.exception_status,
        "exception_reason": finding.exception_reason,
        "exception_duration_days": finding.exception_duration_days,
    }
    finding.exception_status = ExceptionStatus.PENDING.value
    finding.exception_reason = payload.reason.strip()
    finding.exception_duration_days = int(payload.duration_days)
    finding.exception_requested_by = current_user.id
    finding.exception_approved_by = None

    db.add(
        AuditLog(
            ticket_id=finding.ticket.id if finding.ticket else None,
            actor_id=current_user.id,
            action="EXCEPTION_REQUESTED",
            state_before=prev_state,
            state_after={
                "finding_id": str(finding.id),
                "exception_status": finding.exception_status,
                "duration_days": finding.exception_duration_days,
                "reason": finding.exception_reason,
                "requested_by": current_user.email,
            },
        )
    )
    db.commit()
    return get_finding_detail(finding_id=finding_id, db=db, current_user=current_user)


@router.post("/{finding_id}/exceptions/decision", response_model=FindingDetailOut)
def decide_finding_exception(
    finding_id: UUID,
    payload: ExceptionDecisionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECOPS)),
) -> FindingDetailOut:
    """Admin/SecOps approval or rejection of a time-bound ACCEPTED_RISK exception."""
    finding = db.scalar(
        select(ScanFinding)
        .options(joinedload(ScanFinding.ticket))
        .where(ScanFinding.id == finding_id)
    )
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

    if finding.exception_status != ExceptionStatus.PENDING.value:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"No pending exception request to decide (current state: '{finding.exception_status}')",
        )

    now = datetime.now(timezone.utc)
    prev_state = {
        "finding_status": finding.status,
        "exception_status": finding.exception_status,
        "exception_expires_at": (
            finding.exception_expires_at.isoformat() if finding.exception_expires_at else None
        ),
    }

    ticket = finding.ticket
    if payload.decision == "APPROVED":
        days = int(payload.duration_days or finding.exception_duration_days or 30)
        expires_at = now + timedelta(days=days)
        finding.exception_status = ExceptionStatus.APPROVED.value
        finding.exception_duration_days = days
        finding.exception_expires_at = expires_at
        finding.exception_approved_by = current_user.id
        finding.status = FindingStatus.ACCEPTED_RISK.value
        finding.resolved_at = None
        if ticket is not None:
            ticket.status = FindingStatus.ACCEPTED_RISK.value
            ticket.closed_at = now
        action = "EXCEPTION_APPROVED"
    else:
        finding.exception_status = ExceptionStatus.REJECTED.value
        finding.exception_approved_by = current_user.id
        finding.exception_expires_at = None
        action = "EXCEPTION_REJECTED"

    after_state = {
        "finding_id": str(finding.id),
        "finding_status": finding.status,
        "exception_status": finding.exception_status,
        "exception_duration_days": finding.exception_duration_days,
        "exception_expires_at": (
            finding.exception_expires_at.isoformat() if finding.exception_expires_at else None
        ),
        "decided_by": current_user.email,
    }
    if payload.comment and payload.comment.strip():
        after_state["comment"] = payload.comment.strip()

    db.add(
        AuditLog(
            ticket_id=ticket.id if ticket else None,
            actor_id=current_user.id,
            action=action,
            state_before=prev_state,
            state_after=after_state,
        )
    )
    db.commit()
    return get_finding_detail(finding_id=finding_id, db=db, current_user=current_user)
