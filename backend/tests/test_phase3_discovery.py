import json
from datetime import date, datetime, timedelta, timezone
from uuid import UUID

import httpx
import pytest

from app.api.v1 import scans as scans_api
from app.core.celery_app import QUEUE_SCANS_FAST, celery_app, resolve_task_queue
from app.db.models import Asset, ScanSchedule, UserRole
from app.services.eol_checker import (
    EOL_STATUS_APPROACHING,
    EOL_STATUS_END_OF_LIFE,
    EOL_STATUS_SUPPORTED,
    annotate_technologies_with_eol,
    evaluate_technology_eol,
)
from app.services.report_generator import build_report_data, generate_pdf_report
from app.services.scheduler import compute_next_run, resolve_cron_expression
from app.services.threat_client import ThreatIntelligenceClient
from app.tasks.ingestion_tasks import execute_due_scan_schedules, process_scan_job
from tests.conftest import create_test_user


def _offline_threat_client() -> ThreatIntelligenceClient:
    transport = httpx.MockTransport(lambda _req: httpx.Response(503))
    return ThreatIntelligenceClient(http_client=httpx.Client(transport=transport))


def test_scan_schedules_crud_rbac_and_beat_dispatch(client, db_session):
    """Verify recurring discovery schedules CRUD, RBAC, cron validation, and due dispatch on scans_fast."""
    _, admin_headers = create_test_user(db_session, "sched-admin@avmrps.local", UserRole.ADMIN)
    _, dev_headers = create_test_user(db_session, "sched-dev@avmrps.local", UserRole.DEVELOPER)

    # Beat registration & routing to scans_fast
    assert (
        resolve_task_queue("app.tasks.ingestion_tasks.dispatch_due_scan_schedules_task")
        == QUEUE_SCANS_FAST
    )
    beat_entry = celery_app.conf.beat_schedule["dispatch-due-scan-schedules-every-minute"]
    assert beat_entry["options"]["queue"] == QUEUE_SCANS_FAST

    # Cron calculation sanity
    ref = datetime(2026, 12, 28, 1, 30, tzinfo=timezone.utc)
    daily_cron = resolve_cron_expression("daily", None)
    assert daily_cron == "0 2 * * *"
    assert compute_next_run(daily_cron, after=ref) == datetime(2026, 12, 28, 2, 0, tzinfo=timezone.utc)
    with pytest.raises(ValueError):
        resolve_cron_expression("custom", "bad cron")

    # Developer blocked from creating schedules (403)
    denied = client.post(
        "/api/v1/schedules",
        headers=dev_headers,
        json={
            "name": "Unauthorized Schedule",
            "scanner_type": "NUCLEI",
            "target": "http://127.0.0.1:5000",
            "schedule_preset": "daily",
        },
    )
    assert denied.status_code == 403

    # Admin creates custom cron schedule
    create_resp = client.post(
        "/api/v1/schedules",
        headers=admin_headers,
        json={
            "name": "Lab Nuclei Sweep",
            "scanner_type": "NUCLEI",
            "target": "http://127.0.0.1:5000",
            "target_hostname": "lab-sqli-web",
            "schedule_preset": "custom",
            "cron_expression": "*/15 * * * *",
        },
    )
    assert create_resp.status_code == 201
    sched = create_resp.json()
    sched_id = sched["id"]
    assert sched["is_active"] is True
    assert sched["cron_expression"] == "*/15 * * * *"
    assert sched["next_run_at"] is not None

    # Force schedule due and verify execute_due_scan_schedules dispatches cleanly
    row = db_session.get(ScanSchedule, UUID(sched_id))
    assert row is not None
    due_time = datetime.now(timezone.utc) - timedelta(minutes=2)
    row.next_run_at = due_time
    db_session.commit()

    dispatched_calls: list[tuple] = []
    triggered = execute_due_scan_schedules(
        db_session,
        dispatcher=lambda jid, stype, tgt, host: (
            dispatched_calls.append((jid, stype, tgt, host)) or "celery-sched-1"
        ),
    )
    assert len(triggered) == 1
    assert dispatched_calls[0][1:] == ("NUCLEI", "http://127.0.0.1:5000", "lab-sqli-web")
    db_session.refresh(row)
    assert row.last_run_at is not None
    assert row.last_scan_job_id is not None
    next_dt = row.next_run_at
    if next_dt.tzinfo is None:
        next_dt = next_dt.replace(tzinfo=timezone.utc)
    assert next_dt > datetime.now(timezone.utc)

    # Pause & resume & delete
    pause_resp = client.patch(
        f"/api/v1/schedules/{sched_id}",
        headers=admin_headers,
        json={"is_active": False},
    )
    assert pause_resp.status_code == 200
    assert pause_resp.json()["is_active"] is False

    del_resp = client.delete(f"/api/v1/schedules/{sched_id}", headers=admin_headers)
    assert del_resp.status_code == 204
    assert client.get("/api/v1/schedules", headers=admin_headers).json() == []


def test_asset_attack_surface_diff_ports_technologies_and_cves(client, db_session, monkeypatch):
    """Compare two scans on an asset and verify new ports, new/upgraded technologies, new CVEs, and fixed CVEs."""
    _, admin_headers = create_test_user(db_session, "diff-admin@avmrps.local", UserRole.ADMIN)
    _, dev_headers = create_test_user(db_session, "diff-dev@avmrps.local", UserRole.DEVELOPER)
    monkeypatch.setattr(scans_api, "dispatch_scan_ingestion", lambda _jid: "celery-diff-1")
    offline_client = _offline_threat_client()

    asset_resp = client.post(
        "/api/v1/assets",
        headers=admin_headers,
        json={"hostname": "diff-app.local", "ip_address": "10.99.0.10", "criticality_tier": 4},
    )
    assert asset_resp.status_code == 201
    asset_id = asset_resp.json()["id"]

    # Base scan (Nmap XML): port 80/tcp, nginx 1.24.0, CVE-2024-1111 + CVE-2024-2222
    nmap_base = b"""\
<nmaprun scanner="nmap">
  <host>
    <address addr="10.99.0.10" addrtype="ipv4"/>
    <hostnames><hostname name="diff-app.local"/></hostnames>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="nginx" version="1.24.0"/>
        <script id="vulners" output="&#10;  CVE-2024-1111&#9;7.5&#9;https://vulners.com/cve/CVE-2024-1111&#10;  CVE-2024-2222&#9;6.5&#9;https://vulners.com/cve/CVE-2024-2222"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""
    up1 = client.post(
        "/api/v1/scans/upload",
        headers=admin_headers,
        data={"scanner_type": "NMAP_VULNERS", "target_hostname": "diff-app.local"},
        files={"file": ("nmap-base.xml", nmap_base, "application/xml")},
    )
    assert up1.status_code == 202
    base_job_id = up1.json()["id"]
    j1 = process_scan_job(db_session, UUID(base_job_id), threat_client=offline_client)
    assert j1.status == "COMPLETED"

    # Compare scan (Nmap XML): port 80/tcp + NEW 6379/tcp, nginx upgraded 1.24.0 -> 1.26.2, NEW Redis 6.2.7,
    # FIXED CVE-2024-1111, KEPT CVE-2024-2222, NEW CVE-2024-3333
    nmap_compare = b"""\
<nmaprun scanner="nmap">
  <host>
    <address addr="10.99.0.10" addrtype="ipv4"/>
    <hostnames><hostname name="diff-app.local"/></hostnames>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="nginx" version="1.26.2"/>
        <script id="vulners" output="&#10;  CVE-2024-2222&#9;6.5&#9;https://vulners.com/cve/CVE-2024-2222"/>
      </port>
      <port protocol="tcp" portid="6379">
        <state state="open"/>
        <service name="redis" product="Redis" version="6.2.7"/>
        <script id="vulners" output="&#10;  CVE-2024-3333&#9;8.8&#9;https://vulners.com/cve/CVE-2024-3333"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""
    up2 = client.post(
        "/api/v1/scans/upload",
        headers=admin_headers,
        data={"scanner_type": "NMAP_VULNERS", "target_hostname": "diff-app.local"},
        files={"file": ("nmap-compare.xml", nmap_compare, "application/xml")},
    )
    assert up2.status_code == 202
    compare_job_id = up2.json()["id"]
    j2 = process_scan_job(db_session, UUID(compare_job_id), threat_client=offline_client)
    assert j2.status == "COMPLETED"

    diff_resp = client.get(
        f"/api/v1/assets/{asset_id}/diff?base_scan_id={base_job_id}&compare_scan_id={compare_job_id}",
        headers=admin_headers,
    )
    assert diff_resp.status_code == 200
    diff = diff_resp.json()

    assert [p["label"] for p in diff["new_ports"]] == ["6379/tcp"]
    assert diff["removed_ports"] == []

    # Nginx upgraded 1.24.0 -> 1.26.2; Redis 6.2.7 newly added (and flagged END_OF_LIFE)
    assert len(diff["upgraded_technologies"]) == 1
    assert diff["upgraded_technologies"][0]["name"] == "Nginx"
    assert diff["upgraded_technologies"][0]["from_version"] == "1.24.0"
    assert diff["upgraded_technologies"][0]["to_version"] == "1.26.2"

    new_tech_map = {t["name"]: t for t in diff["new_technologies"]}
    assert "Redis" in new_tech_map
    assert new_tech_map["Redis"]["version"] == "6.2.7"
    assert new_tech_map["Redis"]["eol_status"] == EOL_STATUS_END_OF_LIFE

    assert [c["cve_id"] for c in diff["new_cves"]] == ["CVE-2024-3333"]
    assert [c["cve_id"] for c in diff["fixed_cves"]] == ["CVE-2024-1111"]
    assert diff["summary"]["new_ports_count"] == 1
    assert diff["summary"]["new_cves_count"] == 1
    assert diff["summary"]["fixed_cves_count"] == 1

    # Unassigned developer cannot access asset diff (403)
    dev_denied = client.get(f"/api/v1/assets/{asset_id}/diff", headers=dev_headers)
    assert dev_denied.status_code == 403


def test_eol_catalog_evaluator_asset_api_and_pdf_section_02(client, db_session):
    """Verify EOL & Approaching-EOL detection across stacks, AssetDetail API, and PDF Section 02 with 0 CVEs."""
    ref = date(2026, 12, 28)

    # End-of-Life runtimes
    assert evaluate_technology_eol("Nginx", "1.21.6", reference_date=ref)["eol_status"] == EOL_STATUS_END_OF_LIFE
    assert evaluate_technology_eol("Redis", "6.2.14", reference_date=ref)["eol_status"] == EOL_STATUS_END_OF_LIFE
    assert evaluate_technology_eol("PHP", "8.0.30", reference_date=ref)["eol_status"] == EOL_STATUS_END_OF_LIFE
    assert evaluate_technology_eol("Laravel", "10.1.0", reference_date=ref)["eol_status"] == EOL_STATUS_END_OF_LIFE
    assert evaluate_technology_eol("Node.js", "18.20.0", reference_date=ref)["eol_status"] == EOL_STATUS_END_OF_LIFE
    assert evaluate_technology_eol("Debian Linux", "11.9", reference_date=ref)["eol_status"] == EOL_STATUS_END_OF_LIFE

    # Approaching EOL (< 90 days from 2026-12-28)
    php82 = evaluate_technology_eol("PHP", "8.2.24", reference_date=ref)
    assert php82["eol_status"] == EOL_STATUS_APPROACHING
    assert php82["eol_days_remaining"] == 3
    laravel12 = evaluate_technology_eol("Laravel", "12.0.1", reference_date=ref)
    assert laravel12["eol_status"] == EOL_STATUS_APPROACHING

    # Supported runtimes
    assert evaluate_technology_eol("Python", "3.12.16", reference_date=ref)["eol_status"] == EOL_STATUS_SUPPORTED
    assert evaluate_technology_eol("PostgreSQL", "16.4", reference_date=ref)["eol_status"] == EOL_STATUS_SUPPORTED
    assert evaluate_technology_eol("Ubuntu Linux", "24.04.1", reference_date=ref)["eol_status"] == EOL_STATUS_SUPPORTED

    # Asset with 0 CVEs still surfaces EOL flags in AssetDetail API and PDF Section 02
    _, admin_headers = create_test_user(db_session, "eol-admin@avmrps.local", UserRole.ADMIN)
    asset = Asset(
        hostname="legacy-php-app.internal",
        ip_address="10.50.0.8",
        criticality_tier=4,
        detected_technologies=[
            {
                "name": "PHP",
                "version": "8.0.30",
                "category": "Language / Runtime",
                "source": "NUCLEI",
                "confidence": "HIGH",
                "evidence": "X-Powered-By: PHP/8.0.30",
            },
            {
                "name": "Nginx",
                "version": "1.21.6",
                "category": "Web Server",
                "source": "NUCLEI",
                "confidence": "HIGH",
                "evidence": "Server: nginx/1.21.6",
            },
        ],
    )
    db_session.add(asset)
    db_session.commit()
    db_session.refresh(asset)

    detail_resp = client.get(f"/api/v1/assets/{asset.id}", headers=admin_headers)
    assert detail_resp.status_code == 200
    techs = {t["name"]: t for t in detail_resp.json()["detected_technologies"]}
    assert techs["PHP"]["eol_status"] == EOL_STATUS_END_OF_LIFE
    assert techs["Nginx"]["eol_status"] == EOL_STATUS_END_OF_LIFE

    # PDF Section 02 builds cleanly and flags EOL even when total_findings == 0
    report = build_report_data(db_session, asset_id=asset.id)
    assert report.total_findings == 0
    assert len(report.detected_technologies) == 2
    assert all(t.eol_status == EOL_STATUS_END_OF_LIFE for t in report.detected_technologies)
    pdf_bytes = generate_pdf_report(report)
    assert pdf_bytes.startswith(b"%PDF")
    assert len(pdf_bytes) > 2500
