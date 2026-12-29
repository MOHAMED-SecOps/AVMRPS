import json
from datetime import datetime, timedelta, timezone
from uuid import UUID

import httpx
from sqlalchemy import select

from app.api.v1 import scans as scans_api
from app.db.models import Asset, FindingAccess, FindingStatus, ScanFinding, UserRole
from app.services.risk_engine import (
    compute_age_factor,
    compute_exposure_multiplier,
    compute_risk_assessment,
)
from app.services.threat_client import ThreatIntelligenceClient
from app.tasks.ingestion_tasks import process_scan_job
from tests.conftest import create_test_user


def _offline_threat_client() -> ThreatIntelligenceClient:
    transport = httpx.MockTransport(lambda _req: httpx.Response(503))
    return ThreatIntelligenceClient(http_client=httpx.Client(transport=transport))


def test_risk_engine_v2_exposure_age_and_compensating_controls_breakdown():
    """Verify External exposure, age urgency tiers, compensating controls floor, and breakdown fields."""
    now = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)

    # Base exposure & compensating control math (floor 1.00x)
    assert compute_exposure_multiplier("Internal", []) == (1.0, 1.0, [], 0.0)
    assert compute_exposure_multiplier("External", []) == (1.25, 1.25, [], 0.0)
    assert compute_exposure_multiplier("External", ["waf_protected"]) == (
        1.25,
        1.15,
        ["waf_protected"],
        0.10,
    )
    assert compute_exposure_multiplier("External", ["waf_protected", "auth_required"]) == (
        1.25,
        1.05,
        ["waf_protected", "auth_required"],
        0.20,
    )
    assert compute_exposure_multiplier(
        "External", ["waf_protected", "auth_required", "network_segmented"]
    ) == (1.25, 1.0, ["waf_protected", "auth_required", "network_segmented"], 0.25)
    # Internal stays at 1.00x floor (controls never hide the vulnerability)
    assert compute_exposure_multiplier("Internal", ["waf_protected"]) == (
        1.0,
        1.0,
        ["waf_protected"],
        0.0,
    )

    # Age factor rules (Critical/High >= 10.0 only; >14d = 1.10x, >30d = 1.20x cap)
    assert compute_age_factor(12.0, now - timedelta(days=14), reference_time=now) == (1.0, 14)
    assert compute_age_factor(12.0, now - timedelta(days=15), reference_time=now) == (1.10, 15)
    assert compute_age_factor(12.0, now - timedelta(days=30), reference_time=now) == (1.10, 30)
    assert compute_age_factor(12.0, now - timedelta(days=31), reference_time=now) == (1.20, 31)
    assert compute_age_factor(12.0, now - timedelta(days=120), reference_time=now) == (1.20, 120)
    # Medium/Low (< 10.0) and remediated findings do not receive age inflation
    assert compute_age_factor(8.5, now - timedelta(days=45), reference_time=now) == (1.0, 45)
    assert compute_age_factor(
        16.0, now - timedelta(days=45), status=FindingStatus.REMEDIATED.value, reference_time=now
    ) == (1.0, 45)

    # Full Risk Engine v2 calculation & risk_breakdown payload:
    # CVSS 8.0 * Tier 3 (1.5) * Threat 1.0 * External+WAF (1.15) * Age 35d (1.20) = 16.56
    score, breakdown = compute_risk_assessment(
        8.0,
        3,
        False,
        0.2,
        exposure="External",
        first_detected_at=now - timedelta(days=35),
        status=FindingStatus.OPEN.value,
        compensating_controls=["waf_protected"],
        reference_time=now,
    )
    assert score == 16.56
    assert breakdown == {
        "cvss_base": 8.0,
        "asset_tier": 3,
        "asset_tier_weight": 1.5,
        "threat_multiplier": 1.0,
        "in_cisa_kev": False,
        "epss_probability": 0.2,
        "exposure": "External",
        "base_exposure_multiplier": 1.25,
        "exposure_multiplier": 1.15,
        "age_days": 35,
        "age_factor": 1.2,
        "compensating_controls": ["waf_protected"],
        "control_reduction": 0.1,
        "final_score": 16.56,
    }


def test_cross_scanner_correlation_merges_into_one_master_finding(
    client, db_session, monkeypatch
):
    """Same CVE on same asset reported by Trivy + OpenVAS correlates into 1 master finding with confirmation_count=2."""
    _, admin_headers = create_test_user(db_session, "corr-admin@avmrps.local", UserRole.ADMIN)
    monkeypatch.setattr(scans_api, "dispatch_scan_ingestion", lambda _jid: "celery-corr-1")

    # Register target asset
    asset_resp = client.post(
        "/api/v1/assets",
        headers=admin_headers,
        json={
            "hostname": "corr-web.internal",
            "ip_address": "10.20.30.40",
            "criticality_tier": 4,
            "exposure": "External",
        },
    )
    assert asset_resp.status_code == 201
    asset_id = asset_resp.json()["id"]

    # 1) Trivy scan reports CVE-2024-9999 (port 0/tcp)
    trivy_payload = {
        "ArtifactName": "corr-web.internal",
        "Results": [
            {
                "Target": "corr-web.internal",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-9999",
                        "PkgName": "openssl",
                        "InstalledVersion": "3.0.1",
                        "Title": "OpenSSL Critical RCE",
                        "Description": "Remote code execution in OpenSSL",
                        "CVSS": {"nvd": {"V3Score": 8.0}},
                    }
                ],
            }
        ],
    }
    up1 = client.post(
        "/api/v1/scans/upload",
        headers=admin_headers,
        data={"scanner_type": "TRIVY", "target_hostname": "corr-web.internal"},
        files={"file": ("trivy.json", json.dumps(trivy_payload).encode(), "application/json")},
    )
    assert up1.status_code == 202
    offline_client = _offline_threat_client()
    job1 = process_scan_job(db_session, UUID(up1.json()["id"]), threat_client=offline_client)
    assert job1.status == "COMPLETED"

    # 2) OpenVAS XML scan reports the SAME CVE-2024-9999 on the SAME asset (port 443/tcp)
    openvas_xml = b"""\
<report>
  <report>
    <results>
      <result id="r-corr-1">
        <name>OpenSSL Critical RCE</name>
        <host>10.20.30.40<hostname>corr-web.internal</hostname></host>
        <port>443/tcp</port>
        <severity>8.0</severity>
        <nvt oid="1.3.6.1.4.1.25623.1.0.999999">
          <name>OpenSSL Critical RCE</name>
          <refs><ref type="cve" id="CVE-2024-9999"/></refs>
          <tags>cvss_base_vector=CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</tags>
        </nvt>
        <description>Confirmed by OpenVAS active check on 443/tcp.</description>
      </result>
    </results>
  </report>
</report>
"""
    up2 = client.post(
        "/api/v1/scans/upload",
        headers=admin_headers,
        data={"scanner_type": "OPENVAS", "target_hostname": "corr-web.internal"},
        files={"file": ("openvas.xml", openvas_xml, "application/xml")},
    )
    assert up2.status_code == 202
    job2 = process_scan_job(db_session, UUID(up2.json()["id"]), threat_client=offline_client)
    assert job2.status == "COMPLETED"

    # Only ONE master finding should exist for this asset + CVE
    findings_resp = client.get(
        f"/api/v1/findings?asset_id={asset_id}",
        headers=admin_headers,
    )
    assert findings_resp.status_code == 200
    body = findings_resp.json()
    assert body["total"] == 1
    item = body["items"][0]
    assert item["vulnerability"]["cve_id"] == "CVE-2024-9999"
    assert item["detected_by_scanners"] == ["TRIVY", "OPENVAS"]
    assert item["confirmation_count"] == 2
    assert item["confidence"] == "CONFIRMED"
    # CVSS 8.0 * Tier 4 (1.75) * Threat 1.0 * External (1.25) * Age 1.0 = 17.50
    assert item["calculated_risk"] == 17.5
    assert item["risk_breakdown"]["exposure"] == "External"
    assert item["risk_breakdown"]["exposure_multiplier"] == 1.25

    # Detail view includes CROSS_SCANNER_CONFIRMED audit log
    detail_resp = client.get(f"/api/v1/findings/{item['id']}", headers=admin_headers)
    assert detail_resp.status_code == 200
    actions = [log["action"] for log in detail_resp.json()["audit_logs"]]
    assert "CROSS_SCANNER_CONFIRMED" in actions

    # Applying compensating control via PATCH recalculates risk (1.25 -> 1.15 => 8.0 * 1.75 * 1.15 = 16.10)
    patch_resp = client.patch(
        f"/api/v1/findings/{item['id']}",
        headers=admin_headers,
        json={"compensating_controls": ["waf_protected"]},
    )
    assert patch_resp.status_code == 200
    patched = patch_resp.json()
    assert patched["calculated_risk"] == 16.1
    assert patched["risk_breakdown"]["exposure_multiplier"] == 1.15
    assert patched["risk_breakdown"]["compensating_controls"] == ["waf_protected"]


def test_blast_radius_counts_and_developer_rbac_scoping(client, db_session, monkeypatch):
    """Blast radius reflects total & high-tier/external affected assets while strictly respecting Developer scoping."""
    admin, admin_headers = create_test_user(db_session, "br-admin@avmrps.local", UserRole.ADMIN)
    dev, dev_headers = create_test_user(db_session, "br-dev@avmrps.local", UserRole.DEVELOPER)
    monkeypatch.setattr(scans_api, "dispatch_scan_ingestion", lambda _jid: "celery-br-1")
    offline_client = _offline_threat_client()

    # Create 3 distinct assets: Tier 5 Internal (high-tier), Tier 2 External (external), Tier 2 Internal (neither)
    assets_spec = [
        ("br-crown-jewel", "10.0.1.10", 5, "Internal"),
        ("br-edge-gateway", "10.0.1.11", 2, "External"),
        ("br-dev-box", "10.0.1.12", 2, "Internal"),
    ]
    created_asset_ids: list[str] = []
    for host, ip, tier, exp in assets_spec:
        r = client.post(
            "/api/v1/assets",
            headers=admin_headers,
            json={"hostname": host, "ip_address": ip, "criticality_tier": tier, "exposure": exp},
        )
        assert r.status_code == 201
        created_asset_ids.append(r.json()["id"])

        trivy_json = {
            "ArtifactName": host,
            "Results": [
                {
                    "Target": host,
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2024-8888",
                            "PkgName": "libssl",
                            "InstalledVersion": "1.1.1",
                            "Title": "Shared Library Blast Radius CVE",
                            "CVSS": {"nvd": {"V3Score": 7.5}},
                        }
                    ],
                }
            ],
        }
        up = client.post(
            "/api/v1/scans/upload",
            headers=admin_headers,
            data={"scanner_type": "TRIVY", "target_hostname": host},
            files={"file": (f"{host}.json", json.dumps(trivy_json).encode(), "application/json")},
        )
        assert up.status_code == 202
        job = process_scan_job(db_session, UUID(up.json()["id"]), threat_client=offline_client)
        assert job.status == "COMPLETED"

    # Admin sees all 3 assets in blast radius (2 of them Tier 4/5 or External)
    admin_list = client.get("/api/v1/findings", headers=admin_headers)
    assert admin_list.status_code == 200
    items = admin_list.json()["items"]
    assert len(items) == 3
    for item in items:
        assert item["blast_radius_count"] == 3
        assert item["blast_radius_high_tier_count"] == 2

    # Grant Developer access ONLY to the Tier 5 finding
    crown_finding_id = next(
        item["id"] for item in items if item["asset"]["hostname"] == "br-crown-jewel"
    )
    db_session.add(
        FindingAccess(
            user_id=dev.id,
            finding_id=UUID(crown_finding_id),
            granted_by_user_id=admin.id,
        )
    )
    db_session.commit()

    # Developer sees ONLY their scoped blast radius (1 asset, 1 high-tier) — no cross-tenant count leak
    dev_list = client.get("/api/v1/findings", headers=dev_headers)
    assert dev_list.status_code == 200
    assert dev_list.json()["total"] == 1
    dev_item = dev_list.json()["items"][0]
    assert dev_item["blast_radius_count"] == 1
    assert dev_item["blast_radius_high_tier_count"] == 1

    dev_detail = client.get(f"/api/v1/findings/{crown_finding_id}", headers=dev_headers)
    assert dev_detail.status_code == 200
    assert dev_detail.json()["blast_radius_count"] == 1
    assert dev_detail.json()["blast_radius_high_tier_count"] == 1
