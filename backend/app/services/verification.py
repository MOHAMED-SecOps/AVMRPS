from datetime import datetime, timezone
from typing import Optional
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.db.models import (
    Asset,
    AuditLog,
    FindingStatus,
    RemediationTicket,
    ScanFinding,
    ScanJob,
)

AUTO_VERIFIABLE_STATUSES = {
    FindingStatus.OPEN.value,
    FindingStatus.IN_PROGRESS.value,
    FindingStatus.UNDER_VERIFICATION.value,
}


def auto_verify_remediations(
    db: Session,
    scan_job: ScanJob,
    scanned_assets: list[Asset],
    detected_keys: set[tuple[UUID, UUID, int, str]],
    actor_id: Optional[UUID] = None,
) -> int:
    """
    Auto-close missing findings scoped strictly to the assets scanned in this job
    AND matching the same scanner_type. ACCEPTED_RISK findings are never auto-closed.
    """
    if not scanned_assets:
        return 0

    asset_ids = [asset.id for asset in scanned_assets]
    candidates = db.scalars(
        select(ScanFinding)
        .join(ScanJob, ScanFinding.scan_job_id == ScanJob.id)
        .options(joinedload(ScanFinding.ticket))
        .where(
            ScanFinding.asset_id.in_(asset_ids),
            ScanJob.scanner_type == scan_job.scanner_type,
            ScanFinding.status.in_(AUTO_VERIFIABLE_STATUSES),
        )
    ).all()

    now = datetime.now(timezone.utc)
    remediated_count = 0

    for finding in candidates:
        key = (finding.asset_id, finding.vuln_id, finding.port, finding.protocol)
        if key in detected_keys:
            continue

        ticket: Optional[RemediationTicket] = finding.ticket
        state_before = {
            "finding_status": finding.status,
            "ticket_status": ticket.status if ticket else None,
            "resolved_at": finding.resolved_at.isoformat() if finding.resolved_at else None,
        }

        finding.status = FindingStatus.REMEDIATED.value
        finding.resolved_at = now

        if ticket is not None:
            ticket.status = FindingStatus.REMEDIATED.value
            ticket.closed_at = now
            state_after = {
                "finding_status": finding.status,
                "ticket_status": ticket.status,
                "resolved_at": now.isoformat(),
                "verified_by_scan_job_id": str(scan_job.id),
            }
            db.add(
                AuditLog(
                    ticket_id=ticket.id,
                    actor_id=actor_id or scan_job.user_id,
                    action="AUTO_REMEDIATED",
                    state_before=state_before,
                    state_after=state_after,
                )
            )
        remediated_count += 1

    if remediated_count > 0:
        from app.tasks.notification_tasks import dispatch_webhook_event

        dispatch_webhook_event(
            "AUTO_REMEDIATED",
            {
                "scan_job_id": str(scan_job.id),
                "scanner_type": scan_job.scanner_type,
                "hostname": ", ".join(a.hostname for a in scanned_assets[:3]),
                "remediated_count": remediated_count,
            },
        )

    return remediated_count
