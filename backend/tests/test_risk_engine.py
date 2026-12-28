from datetime import datetime, timedelta, timezone

from app.db.models import SeverityLabel
from app.services.risk_engine import (
    classify_priority,
    compute_asset_weight,
    compute_risk_score,
    compute_sla_due_date,
    compute_threat_multiplier,
)


def test_asset_weight_clamping():
    assert compute_asset_weight(0) == 1.0
    assert compute_asset_weight(1) == 1.0
    assert compute_asset_weight(2) == 1.25
    assert compute_asset_weight(3) == 1.5
    assert compute_asset_weight(4) == 1.75
    assert compute_asset_weight(5) == 2.0
    assert compute_asset_weight(9) == 2.0


def test_threat_multiplier_rules():
    assert compute_threat_multiplier(True, None) == 1.5
    assert compute_threat_multiplier(True, 0.10) == 1.5
    assert compute_threat_multiplier(False, 0.70) == 1.5
    assert compute_threat_multiplier(False, 0.95) == 1.5
    assert compute_threat_multiplier(False, 0.699) == 1.0
    assert compute_threat_multiplier(False, None) == 1.0


def test_risk_score_formula_examples():
    # CVSS 10.0 * Tier 5 (2.0) * KEV (1.5) = 30.0
    assert compute_risk_score(10.0, 5, True, 0.9) == 30.0
    # CVSS 7.5 * Tier 3 (1.5) * Baseline (1.0) = 11.25
    assert compute_risk_score(7.5, 3, False, 0.25) == 11.25
    # CVSS 4.0 * Tier 1 (1.0) * EPSS>=0.70 (1.5) = 6.0
    assert compute_risk_score(4.0, 1, False, 0.70) == 6.0


def test_continuous_priority_bands_and_sla_windows():
    assert classify_priority(15.0) == (SeverityLabel.CRITICAL, timedelta(hours=48))
    assert classify_priority(14.99) == (SeverityLabel.HIGH, timedelta(days=14))
    assert classify_priority(10.0) == (SeverityLabel.HIGH, timedelta(days=14))
    assert classify_priority(9.99) == (SeverityLabel.MEDIUM, timedelta(days=30))
    assert classify_priority(5.0) == (SeverityLabel.MEDIUM, timedelta(days=30))
    assert classify_priority(4.99) == (SeverityLabel.LOW, timedelta(days=90))

    now = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
    assert compute_sla_due_date(now, 15.0) == now + timedelta(hours=48)
    assert compute_sla_due_date(now, 12.0) == now + timedelta(days=14)
    assert compute_sla_due_date(now, 7.5) == now + timedelta(days=30)
    assert compute_sla_due_date(now, 3.0) == now + timedelta(days=90)
