import ipaddress
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Optional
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

EXPOSURE_EXTERNAL = "External"
EXPOSURE_INTERNAL = "Internal"
EXTERNAL_EXPOSURE_MULTIPLIER = 1.25
INTERNAL_EXPOSURE_MULTIPLIER = 1.00
COMPENSATING_CONTROL_STEP = 0.10
EXPOSURE_FLOOR = 1.00


def infer_asset_exposure(
    ip_address: Optional[str],
    explicit_exposure: Optional[str] = None,
) -> str:
    """Resolve External vs Internal exposure (explicit override wins over IP heuristic)."""
    if explicit_exposure:
        cleaned = explicit_exposure.strip().lower()
        if cleaned == "external":
            return EXPOSURE_EXTERNAL
        if cleaned == "internal":
            return EXPOSURE_INTERNAL
    if not ip_address:
        return EXPOSURE_INTERNAL
    raw_ip = str(ip_address).split("/")[0].strip()
    try:
        ip_obj = ipaddress.ip_address(raw_ip)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
            return EXPOSURE_INTERNAL
        return EXPOSURE_EXTERNAL
    except ValueError:
        return EXPOSURE_INTERNAL


def normalize_compensating_controls(
    controls: Optional[Iterable[str] | dict[str, Any]],
) -> list[str]:
    """Normalize compensating control flags (list of names or {name: bool} map) into sorted unique keys."""
    if not controls:
        return []
    seen: set[str] = set()
    result: list[str] = []
    if isinstance(controls, dict):
        items = [k for k, v in controls.items() if bool(v)]
    else:
        items = list(controls)
    for item in items:
        key = str(item or "").strip().lower().replace(" ", "_")
        if key and key not in seen:
            seen.add(key)
            result.append(key)
    return result


def merge_compensating_controls(
    asset_controls: Optional[Iterable[str] | dict[str, Any]],
    finding_controls: Optional[Iterable[str] | dict[str, Any]],
) -> list[str]:
    """Combine asset-level and finding-level compensating controls without duplicates."""
    combined = normalize_compensating_controls(asset_controls)
    for ctrl in normalize_compensating_controls(finding_controls):
        if ctrl not in combined:
            combined.append(ctrl)
    return combined


def compute_asset_weight(tier: int) -> float:
    """Compute asset criticality multiplier clamped between Tier 1 (1.0) and Tier 5 (2.0)."""
    clamped_tier = max(1, min(5, int(tier)))
    return 1.0 + (clamped_tier - 1) * 0.25


def compute_threat_multiplier(in_cisa_kev: bool, epss_probability: Optional[float]) -> float:
    """Return 1.5 when actively exploited in CISA KEV or EPSS >= 0.70, else 1.0."""
    if in_cisa_kev or (epss_probability is not None and epss_probability >= 0.70):
        return 1.5
    return 1.0


def compute_exposure_multiplier(
    exposure: Optional[str] = EXPOSURE_INTERNAL,
    compensating_controls: Optional[Iterable[str] | dict[str, Any]] = None,
) -> tuple[float, float, list[str], float]:
    """Return (base_exposure_multiplier, effective_exposure_multiplier, active_controls, reduction)."""
    norm_exposure = (
        EXPOSURE_EXTERNAL
        if (exposure or "").strip().lower() == "external"
        else EXPOSURE_INTERNAL
    )
    base_mult = (
        EXTERNAL_EXPOSURE_MULTIPLIER
        if norm_exposure == EXPOSURE_EXTERNAL
        else INTERNAL_EXPOSURE_MULTIPLIER
    )
    active_controls = normalize_compensating_controls(compensating_controls)
    raw_reduction = COMPENSATING_CONTROL_STEP * len(active_controls)
    effective = max(EXPOSURE_FLOOR, round(base_mult - raw_reduction, 2))
    applied_reduction = round(base_mult - effective, 2)
    return base_mult, effective, active_controls, applied_reduction


def compute_age_factor(
    pre_age_risk: float,
    first_detected_at: Optional[datetime],
    *,
    status: Optional[str] = None,
    reference_time: Optional[datetime] = None,
) -> tuple[float, int]:
    """Compute age urgency multiplier (1.10x >14d, 1.20x >30d) for unpatched Critical/High findings."""
    if first_detected_at is None:
        return 1.0, 0
    now = reference_time or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    detected = first_detected_at
    if detected.tzinfo is None:
        detected = detected.replace(tzinfo=timezone.utc)

    age_days = max(0, int((now - detected).total_seconds() // 86400))

    if status in (FindingStatus.REMEDIATED.value, FindingStatus.ACCEPTED_RISK.value):
        return 1.0, age_days
    if pre_age_risk < 10.0:
        return 1.0, age_days
    if age_days > 30:
        return 1.20, age_days
    if age_days > 14:
        return 1.10, age_days
    return 1.0, age_days


def compute_risk_assessment(
    cvss_base_score: Optional[float],
    tier: int,
    in_cisa_kev: bool,
    epss_probability: Optional[float],
    *,
    exposure: Optional[str] = EXPOSURE_INTERNAL,
    first_detected_at: Optional[datetime] = None,
    status: Optional[str] = None,
    compensating_controls: Optional[Iterable[str] | dict[str, Any]] = None,
    reference_time: Optional[datetime] = None,
) -> tuple[float, dict[str, Any]]:
    """Calculate Risk Engine v2 score and full auditable risk_breakdown payload."""
    base = round(max(0.0, float(cvss_base_score or 0.0)), 2)
    clamped_tier = max(1, min(5, int(tier)))
    weight = compute_asset_weight(clamped_tier)
    threat_mult = compute_threat_multiplier(in_cisa_kev, epss_probability)
    norm_exposure = (
        EXPOSURE_EXTERNAL
        if (exposure or "").strip().lower() == "external"
        else EXPOSURE_INTERNAL
    )
    base_exp, eff_exp, active_controls, control_reduction = compute_exposure_multiplier(
        norm_exposure, compensating_controls
    )
    pre_age_risk = base * weight * threat_mult * eff_exp
    age_factor, age_days = compute_age_factor(
        pre_age_risk,
        first_detected_at,
        status=status,
        reference_time=reference_time,
    )
    final_score = round(pre_age_risk * age_factor, 2)

    breakdown: dict[str, Any] = {
        "cvss_base": base,
        "asset_tier": clamped_tier,
        "asset_tier_weight": round(weight, 2),
        "threat_multiplier": round(threat_mult, 2),
        "in_cisa_kev": bool(in_cisa_kev),
        "epss_probability": epss_probability,
        "exposure": norm_exposure,
        "base_exposure_multiplier": round(base_exp, 2),
        "exposure_multiplier": round(eff_exp, 2),
        "age_days": age_days,
        "age_factor": round(age_factor, 2),
        "compensating_controls": active_controls,
        "control_reduction": round(control_reduction, 2),
        "final_score": final_score,
    }
    return final_score, breakdown


def compute_risk_score(
    cvss_base_score: Optional[float],
    tier: int,
    in_cisa_kev: bool,
    epss_probability: Optional[float],
    *,
    exposure: Optional[str] = EXPOSURE_INTERNAL,
    first_detected_at: Optional[datetime] = None,
    status: Optional[str] = None,
    compensating_controls: Optional[Iterable[str] | dict[str, Any]] = None,
    reference_time: Optional[datetime] = None,
) -> float:
    """Calculate Risk Score = CVSS * Asset Weight * Threat * Exposure(controls) * Age."""
    final_score, _ = compute_risk_assessment(
        cvss_base_score,
        tier,
        in_cisa_kev,
        epss_probability,
        exposure=exposure,
        first_detected_at=first_detected_at,
        status=status,
        compensating_controls=compensating_controls,
        reference_time=reference_time,
    )
    return final_score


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


def recalculate_finding_risk(
    db: Session,
    finding: ScanFinding,
    *,
    actor_id: Optional[UUID] = None,
    reference_time: Optional[datetime] = None,
) -> bool:
    """Recalculate a single finding's Risk Engine v2 score, breakdown, severity, and SLA."""
    if finding.status == FindingStatus.REMEDIATED.value:
        return False

    asset = finding.asset
    vuln = finding.vulnerability
    exposure = infer_asset_exposure(asset.ip_address, asset.exposure)
    controls = merge_compensating_controls(
        asset.compensating_controls, finding.compensating_controls
    )
    new_risk, new_breakdown = compute_risk_assessment(
        vuln.cvss_base_score,
        asset.criticality_tier,
        vuln.in_cisa_kev,
        vuln.epss_probability,
        exposure=exposure,
        first_detected_at=finding.first_detected_at,
        status=finding.status,
        compensating_controls=controls,
        reference_time=reference_time,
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
        or finding.risk_breakdown != new_breakdown
        or (
            ticket is not None
            and finding.status != FindingStatus.ACCEPTED_RISK.value
            and existing_due != new_due_date
        )
    )
    if not changed:
        return False

    state_before = {
        "calculated_risk": finding.calculated_risk,
        "severity_label": finding.severity_label,
        "sla_due_date": old_due,
        "risk_breakdown": finding.risk_breakdown,
    }
    finding.calculated_risk = new_risk
    finding.severity_label = new_severity.value
    finding.risk_breakdown = new_breakdown

    if ticket is not None and finding.status != FindingStatus.ACCEPTED_RISK.value:
        ticket.sla_due_date = new_due_date

    state_after = {
        "calculated_risk": finding.calculated_risk,
        "severity_label": finding.severity_label,
        "sla_due_date": ticket.sla_due_date.isoformat() if ticket else None,
        "risk_breakdown": finding.risk_breakdown,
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
    return True


def recalculate_asset_findings(
    db: Session,
    asset: Asset,
    actor_id: Optional[UUID] = None,
) -> int:
    """Recalculate risk scores, breakdowns, severity labels, and open SLA deadlines after asset changes."""
    findings = db.scalars(
        select(ScanFinding)
        .options(
            joinedload(ScanFinding.asset),
            joinedload(ScanFinding.vulnerability),
            joinedload(ScanFinding.ticket),
        )
        .where(ScanFinding.asset_id == asset.id)
    ).all()

    updated_count = 0
    for finding in findings:
        if recalculate_finding_risk(db, finding, actor_id=actor_id):
            updated_count += 1

    return updated_count
