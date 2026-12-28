from datetime import datetime, timedelta, timezone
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
    SeverityLabel,
)


def compute_asset_weight(tier: int) -> float:
    """Compute asset criticality multiplier clamped between Tier 1 (1.0) and Tier 5 (2.0)."""
    clamped_tier = max(1, min(5, int(tier)))
    return 1.0 + (clamped_tier - 1) * 0.25


def compute_threat_multiplier(in_cisa_kev: bool, epss_probability: Optional[float]) -> float:
    """Return 1.5 when actively exploited in CISA KEV or EPSS >= 0.70, else 1.0."""
    if in_cisa_kev or (epss_probability is not None and epss_probability >= 0.70):
        return 1.5
    return 1.0


def compute_risk_score(
    cvss_base_score: Optional[float],
    tier: int,
    in_cisa_kev: bool,
    epss_probability: Optional[float],
) -> float:
    """Calculate Risk Score = CVSS Base Score * Asset Weight * Threat Multiplier."""
    base = max(0.0, float(cvss_base_score or 0.0))
    weight = compute_asset_weight(tier)
    multiplier = compute_threat_multiplier(in_cisa_kev, epss_probability)
    return round(base * weight * multiplier, 2)


def classify_priority(risk_score: float) -> tuple[SeverityLabel, timedelta]:
    """Map continuous risk score intervals to severity band and SLA window."""
    if risk_score >= 15.0:
        return SeverityLabel.CRITICAL, timedelta(hours=48)
    if risk_score >= 10.0:
        return SeverityLabel.HIGH, timedelta(days=14)
    if risk_score >= 5.0:
        return SeverityLabel.MEDIUM, timedelta(days=30)
    return SeverityLabel.LOW, timedelta(days=90)


def compute_sla_due_date(detected_at: datetime, risk_score: float) -> datetime:
    """Compute SLA deadline from detection timestamp and prioritized risk score."""
    if detected_at.tzinfo is None:
        detected_at = detected_at.replace(tzinfo=timezone.utc)
    _, sla_delta = classify_priority(risk_score)
    return detected_at + sla_delta


def recalculate_asset_findings(
    db: Session,
    asset: Asset,
    actor_id: Optional[UUID] = None,
) -> int:
    """Recalculate risk scores, severity labels, and open SLA deadlines after asset tier changes."""
    findings = db.scalars(
        select(ScanFinding)
        .options(joinedload(ScanFinding.vulnerability), joinedload(ScanFinding.ticket))
        .where(ScanFinding.asset_id == asset.id)
    ).all()

    updated_count = 0
    for finding in findings:
        if finding.status == FindingStatus.REMEDIATED.value:
            continue

        vuln = finding.vulnerability
        new_risk = compute_risk_score(
            vuln.cvss_base_score,
            asset.criticality_tier,
            vuln.in_cisa_kev,
            vuln.epss_probability,
        )
        new_severity, _ = classify_priority(new_risk)
        new_due_date = compute_sla_due_date(finding.first_detected_at, new_risk)

        ticket: Optional[RemediationTicket] = finding.ticket
        existing_due = ticket.sla_due_date if ticket else None
        if existing_due is not None and existing_due.tzinfo is None:
            existing_due = existing_due.replace(tzinfo=timezone.utc)
        old_due = existing_due.isoformat() if existing_due else None
        changed = (
            finding.calculated_risk != new_risk
            or finding.severity_label != new_severity.value
            or (
                ticket is not None
                and finding.status != FindingStatus.ACCEPTED_RISK.value
                and existing_due != new_due_date
            )
        )
        if not changed:
            continue

        state_before = {
            "calculated_risk": finding.calculated_risk,
            "severity_label": finding.severity_label,
            "sla_due_date": old_due,
        }
        finding.calculated_risk = new_risk
        finding.severity_label = new_severity.value

        if ticket is not None and finding.status != FindingStatus.ACCEPTED_RISK.value:
            ticket.sla_due_date = new_due_date

        state_after = {
            "calculated_risk": finding.calculated_risk,
            "severity_label": finding.severity_label,
            "sla_due_date": ticket.sla_due_date.isoformat() if ticket else None,
        }

        if ticket is not None:
            db.add(
                AuditLog(
                    ticket_id=ticket.id,
                    actor_id=actor_id,
                    action="RISK_RECALCULATED",
                    state_before=state_before,
                    state_after=state_after,
                )
            )
        updated_count += 1

    return updated_count
