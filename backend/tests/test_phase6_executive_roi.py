from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.celery_app import QUEUE_SCANS_FAST, resolve_task_queue
from app.db.models import (
    Asset,
    FindingStatus,
    RemediationTicket,
    ReportJob,
    ReportJobStatus,
    ScanFinding,
    ScanJob,
    ScanJobStatus,
    ScannerType,
    SeverityLabel,
    UserRole,
    Vulnerability,
)
from app.tasks.notification_tasks import execute_generate_report_job
from tests.conftest import create_test_user


def _seed_finding(
    db: Session,
    *,
    asset: Asset,
    vuln: Vulnerability,
    scan_job: ScanJob,
    risk: float,
    severity: SeverityLabel,
    status: FindingStatus,
    first_detected_at: datetime,
    resolved_at: datetime | None = None,
    sla_due_date: datetime | None = None,
    assigned_user_id: UUID | None = None,
    port: int = 443,
) -> ScanFinding:
    finding = ScanFinding(
        asset_id=asset.id,
        vuln_id=vuln.id,
        scan_job_id=scan_job.id,
        port=port,
        protocol="tcp",
        calculated_risk=risk,
        severity_label=severity.value,
        status=status.value,
        first_detected_at=first_detected_at,
        last_seen_at=resolved_at or first_detected_at,
        resolved_at=resolved_at,
    )
    db.add(finding)
    db.flush()

    due = sla_due_date or (first_detected_at + timedelta(days=14))
    ticket = RemediationTicket(
        finding_id=finding.id,
        assigned_user_id=assigned_user_id,
        status=status.value,
        sla_due_date=due,
        created_at=first_detected_at,
        closed_at=resolved_at if status == FindingStatus.REMEDIATED else None,
    )
    db.add(ticket)
    db.commit()
    db.refresh(finding)
    return finding


def test_environment_and_project_tagging_filters_and_developer_scoping(
    client: TestClient, db_session: Session
) -> None:
    admin, admin_hdr = create_test_user(db_session, "admin6@avmrps.local", UserRole.ADMIN, "Admin 6")
    dev, dev_hdr = create_test_user(db_session, "dev6@avmrps.local", UserRole.DEVELOPER, "Dev 6")

    # Create Production + Payments asset via API
    r_prod = client.post(
        "/api/v1/assets",
        headers=admin_hdr,
        json={
            "hostname": "payments-api.prod",
            "ip_address": "10.42.1.10",
            "criticality_tier": 5,
            "environment": "Production",
            "project_name": "Payments Core",
        },
    )
    assert r_prod.status_code == 201, r_prod.text
    prod_asset_id = UUID(r_prod.json()["id"])
    assert r_prod.json()["environment"] == "Production"
    assert r_prod.json()["project_name"] == "Payments Core"

    # Create Staging + Portal asset, then patch project_name via API
    r_stg = client.post(
        "/api/v1/assets",
        headers=admin_hdr,
        json={
            "hostname": "portal-web.staging",
            "ip_address": "10.42.2.20",
            "criticality_tier": 2,
            "environment": "Staging",
            "project_name": "Customer Portal",
        },
    )
    assert r_stg.status_code == 201, r_stg.text
    stg_asset_id = UUID(r_stg.json()["id"])

    patch_res = client.patch(
        f"/api/v1/assets/{stg_asset_id}",
        headers=admin_hdr,
        json={"environment": "DMZ", "project_name": "Edge Portal"},
    )
    assert patch_res.status_code == 200
    assert patch_res.json()["environment"] == "DMZ"
    assert patch_res.json()["project_name"] == "Edge Portal"

    # Verify asset detail endpoint includes environment and project_name
    detail_res = client.get(f"/api/v1/assets/{prod_asset_id}", headers=admin_hdr)
    assert detail_res.status_code == 200
    assert detail_res.json()["environment"] == "Production"
    assert detail_res.json()["project_name"] == "Payments Core"

    # Verify GET /api/v1/assets filters by environment & project_name
    env_assets = client.get("/api/v1/assets?environment=Production", headers=admin_hdr).json()
    assert [a["hostname"] for a in env_assets] == ["payments-api.prod"]

    proj_assets = client.get("/api/v1/assets?project_name=Edge%20Portal", headers=admin_hdr).json()
    assert [a["hostname"] for a in proj_assets] == ["portal-web.staging"]

    # Seed findings across both assets; assign only the Production finding to dev
    prod_asset = db_session.get(Asset, prod_asset_id)
    stg_asset = db_session.get(Asset, stg_asset_id)
    assert prod_asset is not None and stg_asset is not None

    job = ScanJob(
        user_id=admin.id,
        original_filename="phase6-seed.json",
        scanner_type=ScannerType.TRIVY.value,
        status=ScanJobStatus.COMPLETED.value,
        total_findings=2,
    )
    v1 = Vulnerability(cve_id="CVE-2026-6001", title="Prod SQLi", cvss_base_score=9.0, in_cisa_kev=True)
    v2 = Vulnerability(cve_id="CVE-2026-6002", title="DMZ XSS", cvss_base_score=6.1, in_cisa_kev=False)
    db_session.add_all([job, v1, v2])
    db_session.commit()

    now = datetime.now(timezone.utc)
    _seed_finding(
        db_session,
        asset=prod_asset,
        vuln=v1,
        scan_job=job,
        risk=27.0,
        severity=SeverityLabel.CRITICAL,
        status=FindingStatus.OPEN,
        first_detected_at=now - timedelta(days=2),
        sla_due_date=now + timedelta(hours=24),
        assigned_user_id=dev.id,
    )
    _seed_finding(
        db_session,
        asset=stg_asset,
        vuln=v2,
        scan_job=job,
        risk=7.6,
        severity=SeverityLabel.MEDIUM,
        status=FindingStatus.OPEN,
        first_detected_at=now - timedelta(days=1),
        sla_due_date=now + timedelta(days=20),
        assigned_user_id=None,
    )

    # Admin filters findings, analytics summary, and report preview by environment/project
    prod_findings = client.get("/api/v1/findings?environment=Production", headers=admin_hdr).json()
    assert prod_findings["total"] == 1
    assert prod_findings["items"][0]["asset"]["environment"] == "Production"
    assert prod_findings["items"][0]["asset"]["project_name"] == "Payments Core"

    dmz_summary = client.get("/api/v1/analytics/summary?environment=DMZ", headers=admin_hdr).json()
    assert dmz_summary["open_findings"] == 1
    assert dmz_summary["critical_open"] == 0
    assert dmz_summary["medium_open"] == 1
    assert dmz_summary["total_assets"] == 1

    proj_preview = client.get(
        "/api/v1/reports/preview?project_name=Payments%20Core", headers=admin_hdr
    ).json()
    assert proj_preview["total_findings"] == 1
    assert proj_preview["critical_count"] == 1

    # Developer RBAC scoping: dev sees Production finding but 0 in DMZ
    dev_dmz = client.get("/api/v1/findings?environment=DMZ", headers=dev_hdr).json()
    assert dev_dmz["total"] == 0
    dev_dmz_summary = client.get("/api/v1/analytics/summary?environment=DMZ", headers=dev_hdr).json()
    assert dev_dmz_summary["total_findings"] == 0
    dev_prod_summary = client.get(
        "/api/v1/analytics/summary?environment=Production", headers=dev_hdr
    ).json()
    assert dev_prod_summary["open_findings"] == 1


def test_analytics_trends_mttr_sla_compliance_and_burndown(
    client: TestClient, db_session: Session
) -> None:
    admin, admin_hdr = create_test_user(db_session, "admin-trends@avmrps.local", UserRole.ADMIN)
    dev, dev_hdr = create_test_user(db_session, "dev-trends@avmrps.local", UserRole.DEVELOPER)

    prod = Asset(
        hostname="core-bank.prod",
        ip_address="10.50.0.10",
        criticality_tier=5,
        environment="Production",
        project_name="Core Banking",
    )
    lab = Asset(
        hostname="sandbox.lab",
        ip_address="10.50.0.99",
        criticality_tier=1,
        environment="Lab",
        project_name="Sandbox",
    )
    job = ScanJob(
        user_id=admin.id,
        original_filename="trends-seed.json",
        scanner_type=ScannerType.NUCLEI.value,
        status=ScanJobStatus.COMPLETED.value,
        total_findings=3,
    )
    v1 = Vulnerability(cve_id="CVE-2026-7001", title="Fixed High", cvss_base_score=8.0)
    v2 = Vulnerability(cve_id="CVE-2026-7002", title="Open Breached", cvss_base_score=9.5)
    v3 = Vulnerability(cve_id="CVE-2026-7003", title="Open Healthy", cvss_base_score=7.0)
    db_session.add_all([prod, lab, job, v1, v2, v3])
    db_session.commit()

    now = datetime.now(timezone.utc)
    # 1) Remediated in exactly 48 hours (2.0 days), detected 10 days ago, closed 8 days ago
    _seed_finding(
        db_session,
        asset=prod,
        vuln=v1,
        scan_job=job,
        risk=16.0,
        severity=SeverityLabel.CRITICAL,
        status=FindingStatus.REMEDIATED,
        first_detected_at=now - timedelta(days=10),
        resolved_at=now - timedelta(days=8),
        sla_due_date=now - timedelta(days=8),
        assigned_user_id=dev.id,
        port=443,
    )
    # 2) Open & SLA breached on prod (detected 20 days ago, due 5 days ago)
    _seed_finding(
        db_session,
        asset=prod,
        vuln=v2,
        scan_job=job,
        risk=20.0,
        severity=SeverityLabel.CRITICAL,
        status=FindingStatus.OPEN,
        first_detected_at=now - timedelta(days=20),
        sla_due_date=now - timedelta(days=5),
        assigned_user_id=dev.id,
        port=8443,
    )
    # 3) Open & within SLA on lab (detected 3 days ago, due in 20 days) — not assigned to dev
    _seed_finding(
        db_session,
        asset=lab,
        vuln=v3,
        scan_job=job,
        risk=7.0,
        severity=SeverityLabel.MEDIUM,
        status=FindingStatus.OPEN,
        first_detected_at=now - timedelta(days=3),
        sla_due_date=now + timedelta(days=20),
        assigned_user_id=None,
        port=8080,
    )

    res_30 = client.get("/api/v1/analytics/trends?days=30", headers=admin_hdr)
    assert res_30.status_code == 200, res_30.text
    data = res_30.json()
    assert data["days"] == 30
    assert len(data["points"]) == 30
    assert data["mttr_sample_size"] == 1
    assert abs(data["mttr_hours"] - 48.0) < 0.05
    assert abs(data["mttr_days"] - 2.0) < 0.01
    # 2 open findings today (1 breached, 1 within SLA) => 50.0% SLA compliance
    assert data["sla_compliance_pct"] == 50.0
    assert data["total_closed_in_window"] == 1
    assert data["open_risk_end"] == 27.0

    # Verify 90d window and environment filter
    res_90 = client.get(
        "/api/v1/analytics/trends?days=90&environment=Production", headers=admin_hdr
    )
    assert res_90.status_code == 200
    d90 = res_90.json()
    assert d90["days"] == 90
    assert len(d90["points"]) == 90
    assert d90["open_risk_end"] == 20.0
    # Only the breached prod finding is open -> 0.0% SLA compliance
    assert d90["sla_compliance_pct"] == 0.0

    # Developer RBAC scoping excludes the unassigned Lab finding
    dev_trends = client.get("/api/v1/analytics/trends?days=30", headers=dev_hdr).json()
    assert dev_trends["open_risk_end"] == 20.0
    assert dev_trends["mttr_sample_size"] == 1


def test_async_pdf_report_job_lifecycle_routing_and_rbac(
    client: TestClient, db_session: Session, test_upload_dir: Path
) -> None:
    # Verify Celery routing sends generate_pdf_report_task to scans_fast
    assert (
        resolve_task_queue("app.tasks.notification_tasks.generate_pdf_report_task")
        == QUEUE_SCANS_FAST
    )

    admin, admin_hdr = create_test_user(db_session, "admin-rep@avmrps.local", UserRole.ADMIN, "Admin Rep")
    dev1, dev1_hdr = create_test_user(db_session, "dev1-rep@avmrps.local", UserRole.DEVELOPER, "Dev One")
    dev2, dev2_hdr = create_test_user(db_session, "dev2-rep@avmrps.local", UserRole.DEVELOPER, "Dev Two")

    asset = Asset(
        hostname="checkout.prod",
        ip_address="10.60.0.5",
        criticality_tier=5,
        environment="Production",
        project_name="Checkout",
    )
    scan_job = ScanJob(
        user_id=admin.id,
        original_filename="checkout.json",
        scanner_type=ScannerType.TRIVY.value,
        status=ScanJobStatus.COMPLETED.value,
        total_findings=1,
    )
    vuln = Vulnerability(cve_id="CVE-2026-8001", title="OpenSSL Overflow", cvss_base_score=9.1)
    db_session.add_all([asset, scan_job, vuln])
    db_session.commit()

    _seed_finding(
        db_session,
        asset=asset,
        vuln=vuln,
        scan_job=scan_job,
        risk=18.2,
        severity=SeverityLabel.CRITICAL,
        status=FindingStatus.OPEN,
        first_detected_at=datetime.now(timezone.utc) - timedelta(hours=4),
        assigned_user_id=dev1.id,
    )

    # 1. Queue async PDF generation -> 202 Accepted (QUEUED)
    gen_res = client.post(
        "/api/v1/reports/generate",
        headers=dev1_hdr,
        json={
            "format": "pdf",
            "environment": "Production",
            "project_name": "Checkout",
            "severity": "ALL",
            "status": "ALL",
        },
    )
    assert gen_res.status_code == 202, gen_res.text
    job_payload = gen_res.json()
    job_id = job_payload["id"]
    assert job_payload["status"] == ReportJobStatus.QUEUED.value
    assert job_payload["filters"]["environment"] == "Production"
    assert job_payload["filters"]["project_name"] == "Checkout"

    # Downloading while QUEUED returns 409 Conflict
    premature = client.get(f"/api/v1/reports/jobs/{job_id}/download", headers=dev1_hdr)
    assert premature.status_code == 409

    # Another developer cannot read or download dev1's report job (403 Forbidden)
    assert client.get(f"/api/v1/reports/jobs/{job_id}", headers=dev2_hdr).status_code == 403
    assert client.get(f"/api/v1/reports/jobs/{job_id}/download", headers=dev2_hdr).status_code == 403
    assert client.get("/api/v1/reports/jobs", headers=dev2_hdr).json() == []

    # 2. Execute worker task (QUEUED -> GENERATING -> READY)
    exec_result = execute_generate_report_job(db_session, UUID(job_id))
    assert exec_result["status"] == ReportJobStatus.READY.value
    assert exec_result["total_findings"] == 1
    out_file = Path(exec_result["file_path"])
    assert out_file.is_file()
    assert str(test_upload_dir) in str(out_file)

    # 3. Poll job status -> READY with download_url
    poll_res = client.get(f"/api/v1/reports/jobs/{job_id}", headers=dev1_hdr)
    assert poll_res.status_code == 200
    polled = poll_res.json()
    assert polled["status"] == ReportJobStatus.READY.value
    assert polled["download_url"] == f"/api/v1/reports/jobs/{job_id}/download"
    assert polled["finished_at"] is not None

    # Admin can also list all jobs
    admin_jobs = client.get("/api/v1/reports/jobs", headers=admin_hdr).json()
    assert any(j["id"] == job_id for j in admin_jobs)

    # 4. Download generated PDF artifact -> valid PDF header
    dl_res = client.get(f"/api/v1/reports/jobs/{job_id}/download", headers=dev1_hdr)
    assert dl_res.status_code == 200
    assert dl_res.headers["content-type"].startswith("application/pdf")
    assert dl_res.content[:5] == b"%PDF-"

    # Verify DB row persisted properly
    db_job = db_session.get(ReportJob, UUID(job_id))
    assert db_job is not None
    assert db_job.status == ReportJobStatus.READY.value
