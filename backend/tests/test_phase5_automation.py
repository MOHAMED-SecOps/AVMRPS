import hashlib
import json
from datetime import datetime, timedelta, timezone
from uuid import UUID

import httpx
import pytest
from sqlalchemy import select

from app.api.v1 import scans as scans_api
from app.core.celery_app import QUEUE_NOTIFICATIONS, celery_app, resolve_task_queue
from app.db.models import (
    ApiToken,
    AuditLog,
    ExceptionStatus,
    FindingAccess,
    FindingStatus,
    ScanFinding,
    UserRole,
    WebhookIntegration,
)
from app.services.threat_client import ThreatIntelligenceClient
from app.tasks.ingestion_tasks import process_scan_job
from app.tasks.notification_tasks import (
    execute_expire_risk_exceptions,
    execute_send_webhook_notification,
)
from tests.conftest import create_test_user


def _offline_threat_client() -> ThreatIntelligenceClient:
    transport = httpx.MockTransport(lambda _req: httpx.Response(503))
    return ThreatIntelligenceClient(http_client=httpx.Client(transport=transport))


def test_time_bound_exception_workflow_rbac_and_automatic_expiry(
    client, db_session, disable_celery_email_dispatch, monkeypatch
):
    """Developer requests 30/60/90d exception, Admin approves/rejects (403 for Dev), and beat task expires it."""
    # Verify Celery routing & beat schedule on notifications queue
    assert (
        resolve_task_queue("app.tasks.notification_tasks.expire_risk_exceptions_task")
        == QUEUE_NOTIFICATIONS
    )
    assert (
        resolve_task_queue("app.tasks.notification_tasks.send_webhook_notification_task")
        == QUEUE_NOTIFICATIONS
    )
    beat_entry = celery_app.conf.beat_schedule["expire-risk-exceptions-hourly"]
    assert beat_entry["options"]["queue"] == QUEUE_NOTIFICATIONS

    admin, admin_headers = create_test_user(db_session, "exc-admin@avmrps.local", UserRole.ADMIN)
    dev, dev_headers = create_test_user(db_session, "exc-dev@avmrps.local", UserRole.DEVELOPER)
    monkeypatch.setattr(scans_api, "dispatch_scan_ingestion", lambda _jid: "celery-exc-1")

    trivy_payload = {
        "ArtifactName": "exc-api-svc",
        "Results": [
            {
                "Target": "exc-api-svc",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-5555",
                        "PkgName": "openssl",
                        "InstalledVersion": "3.0.1",
                        "Title": "OpenSSL DoS",
                        "CVSS": {"nvd": {"V3Score": 7.5}},
                    }
                ],
            }
        ],
    }
    up = client.post(
        "/api/v1/scans/upload",
        headers=admin_headers,
        data={"scanner_type": "TRIVY", "target_hostname": "exc-api-svc"},
        files={"file": ("trivy.json", json.dumps(trivy_payload).encode(), "application/json")},
    )
    assert up.status_code == 202
    job = process_scan_job(db_session, UUID(up.json()["id"]), threat_client=_offline_threat_client())
    assert job.status == "COMPLETED"

    finding_id = client.get("/api/v1/findings", headers=admin_headers).json()["items"][0]["id"]

    # Assign finding to Developer & grant explicit access
    patch_assign = client.patch(
        f"/api/v1/findings/{finding_id}",
        headers=admin_headers,
        json={"assigned_user_id": str(dev.id)},
    )
    assert patch_assign.status_code == 200
    db_session.add(
        FindingAccess(user_id=dev.id, finding_id=UUID(finding_id), granted_by_user_id=admin.id)
    )
    db_session.commit()

    # 1) Developer requests a 60-day exception -> PENDING + EXCEPTION_REQUESTED audit
    req_resp = client.post(
        f"/api/v1/findings/{finding_id}/exceptions",
        headers=dev_headers,
        json={"duration_days": 60, "reason": "Waiting on upstream base image rebuild window."},
    )
    assert req_resp.status_code == 202
    req_body = req_resp.json()
    assert req_body["exception_status"] == ExceptionStatus.PENDING.value
    assert req_body["exception_duration_days"] == 60
    assert "EXCEPTION_REQUESTED" in [log["action"] for log in req_body["audit_logs"]]

    # 2) Developer CANNOT approve their own exception (403)
    dev_approve = client.post(
        f"/api/v1/findings/{finding_id}/exceptions/decision",
        headers=dev_headers,
        json={"decision": "APPROVED"},
    )
    assert dev_approve.status_code == 403

    # 3) Admin rejects -> REJECTED + EXCEPTION_REJECTED audit
    rej_resp = client.post(
        f"/api/v1/findings/{finding_id}/exceptions/decision",
        headers=admin_headers,
        json={"decision": "REJECTED", "comment": "Need compensating control details"},
    )
    assert rej_resp.status_code == 200
    assert rej_resp.json()["exception_status"] == ExceptionStatus.REJECTED.value
    assert rej_resp.json()["status"] == FindingStatus.OPEN.value

    # 4) Developer re-submits for 30 days, Admin approves -> ACCEPTED_RISK + expires_at set
    req2 = client.post(
        f"/api/v1/findings/{finding_id}/exceptions",
        headers=dev_headers,
        json={"duration_days": 30, "reason": "WAF virtual patching active pending next sprint."},
    )
    assert req2.status_code == 202

    app_resp = client.post(
        f"/api/v1/findings/{finding_id}/exceptions/decision",
        headers=admin_headers,
        json={"decision": "APPROVED", "duration_days": 30},
    )
    assert app_resp.status_code == 200
    app_body = app_resp.json()
    assert app_body["status"] == FindingStatus.ACCEPTED_RISK.value
    assert app_body["exception_status"] == ExceptionStatus.APPROVED.value
    assert app_body["exception_expires_at"] is not None

    # 5) Backdate exception_expires_at into the past and execute expiry task
    finding_row = db_session.get(ScanFinding, UUID(finding_id))
    assert finding_row is not None
    finding_row.exception_expires_at = datetime.now(timezone.utc) - timedelta(hours=2)
    db_session.commit()

    disable_celery_email_dispatch.clear()
    reopened = execute_expire_risk_exceptions(db_session)
    assert len(reopened) == 1
    assert reopened[0]["finding_id"] == finding_id
    assert reopened[0]["notified"] == dev.email

    db_session.refresh(finding_row)
    assert finding_row.status == FindingStatus.OPEN.value
    assert finding_row.exception_status == ExceptionStatus.EXPIRED.value
    assert any(d.get("recipient") == dev.email for d in disable_celery_email_dispatch)

    detail_after = client.get(f"/api/v1/findings/{finding_id}", headers=admin_headers).json()
    assert "EXCEPTION_EXPIRED" in [log["action"] for log in detail_after["audit_logs"]]


def test_scoped_api_tokens_and_ci_policy_gate_pass_fail(client, db_session):
    """Verify SHA-256 token hashing, revocation, and POST /api/v1/ci/gate PASS/FAIL verdicts."""
    _, admin_headers = create_test_user(db_session, "ci-admin@avmrps.local", UserRole.ADMIN)
    _, dev_headers = create_test_user(db_session, "ci-dev@avmrps.local", UserRole.DEVELOPER)

    # Developer blocked from creating tokens
    assert (
        client.post("/api/v1/tokens", headers=dev_headers, json={"name": "Dev Token"}).status_code
        == 403
    )

    # Admin creates scoped CI token
    tok_resp = client.post(
        "/api/v1/tokens",
        headers=admin_headers,
        json={"name": "GitHub Actions CI Gate", "scopes": ["scans:upload", "policy:check"], "expires_in_days": 30},
    )
    assert tok_resp.status_code == 201
    created = tok_resp.json()
    raw_token = created["token"]
    assert raw_token.startswith("avmrps_")

    # Verify ONLY SHA-256 hash is stored in DB (never plaintext)
    stored = db_session.get(ApiToken, UUID(created["id"]))
    assert stored is not None
    assert stored.token_hash == hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    assert raw_token not in stored.token_prefix

    # 1) Low/Medium Trivy report -> PASS
    clean_trivy = {
        "ArtifactName": "ci-app:1.0",
        "Results": [
            {
                "Target": "ci-app:1.0",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-1001",
                        "PkgName": "zlib",
                        "InstalledVersion": "1.2.11",
                        "Title": "Low severity buffer check",
                        "CVSS": {"nvd": {"V3Score": 3.5}},
                    }
                ],
            }
        ],
    }
    pass_resp = client.post(
        "/api/v1/ci/gate",
        headers={"X-API-Key": raw_token},
        data={
            "scanner_type": "TRIVY",
            "target_hostname": "ci-app",
            "offline_threat_mode": "true",
        },
        files={"file": ("trivy-clean.json", json.dumps(clean_trivy).encode(), "application/json")},
    )
    assert pass_resp.status_code == 200
    pass_body = pass_resp.json()
    assert pass_body["passed"] is True
    assert pass_body["verdict"] == "PASS"
    assert pass_body["blocking_count"] == 0

    # 2) Critical Trivy report (CVSS 10.0 on Tier 3 -> Risk 15.0 = Critical) -> FAIL
    crit_trivy = {
        "ArtifactName": "ci-app:1.1",
        "Results": [
            {
                "Target": "ci-app:1.1",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-9991",
                        "PkgName": "openssl",
                        "InstalledVersion": "1.0.2",
                        "Title": "Critical Remote Code Execution",
                        "CVSS": {"nvd": {"V3Score": 10.0}},
                    }
                ],
            }
        ],
    }
    fail_resp = client.post(
        "/api/v1/ci/gate",
        headers={"X-API-Key": raw_token},
        data={
            "scanner_type": "TRIVY",
            "target_hostname": "ci-app",
            "offline_threat_mode": "true",
        },
        files={"file": ("trivy-crit.json", json.dumps(crit_trivy).encode(), "application/json")},
    )
    assert fail_resp.status_code == 200
    fail_body = fail_resp.json()
    assert fail_body["passed"] is False
    assert fail_body["verdict"] == "FAIL"
    assert fail_body["blocking_count"] == 1
    assert fail_body["blocking_findings"][0]["cve_id"] == "CVE-2024-9991"

    # 3) Revoke token -> subsequent CI gate calls return 401
    rev_resp = client.delete(f"/api/v1/tokens/{created['id']}", headers=admin_headers)
    assert rev_resp.status_code == 204
    revoked_call = client.post(
        "/api/v1/ci/gate",
        headers={"X-API-Key": raw_token},
        data={"scanner_type": "TRIVY", "offline_threat_mode": "true"},
        files={"file": ("trivy.json", json.dumps(clean_trivy).encode(), "application/json")},
    )
    assert revoked_call.status_code == 401


def test_outbound_webhooks_crud_and_signed_payload_delivery(client, db_session):
    """Verify webhook CRUD, event filtering, and signed Slack/Teams/Jira-ready payload delivery."""
    _, admin_headers = create_test_user(db_session, "wh-admin@avmrps.local", UserRole.ADMIN)
    _, dev_headers = create_test_user(db_session, "wh-dev@avmrps.local", UserRole.DEVELOPER)

    assert client.get("/api/v1/webhooks", headers=dev_headers).status_code == 403

    create_resp = client.post(
        "/api/v1/webhooks",
        headers=admin_headers,
        json={
            "name": "SecOps Slack Alerts",
            "url": "https://hooks.example.test/services/T00/B00/XXX",
            "events": ["CRITICAL_FOUND", "AUTO_REMEDIATED"],
            "secret_header": "super-secret-signing-token",
            "is_active": True,
        },
    )
    assert create_resp.status_code == 201
    hook = create_resp.json()
    assert hook["has_secret"] is True
    assert "secret_header" not in hook

    captured_requests: list[httpx.Request] = []

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        return httpx.Response(200, json={"ok": True})

    mock_http = httpx.Client(transport=httpx.MockTransport(_mock_handler))

    # Matching event delivers signed payload
    results = execute_send_webhook_notification(
        db_session,
        event_type="CRITICAL_FOUND",
        payload={"hostname": "prod-web", "cve_id": "CVE-2024-9991", "calculated_risk": 22.5, "count": 1},
        http_client=mock_http,
    )
    assert len(results) == 1
    assert results[0]["delivered"] is True
    assert results[0]["status_code"] == 200
    assert len(captured_requests) == 1
    req = captured_requests[0]
    assert req.headers["X-AVMRPS-Event"] == "CRITICAL_FOUND"
    assert req.headers["X-AVMRPS-Secret"] == "super-secret-signing-token"
    assert req.headers["X-AVMRPS-Signature-256"].startswith("sha256=")
    parsed_payload = json.loads(req.content.decode("utf-8"))
    assert parsed_payload["source"] == "AVMRPS"
    assert parsed_payload["event"] == "CRITICAL_FOUND"
    assert "prod-web" in parsed_payload["text"]

    # Non-subscribed event (SLA_BREACHED) does NOT deliver
    skipped = execute_send_webhook_notification(
        db_session,
        event_type="SLA_BREACHED",
        payload={"overdue_count": 3},
        http_client=mock_http,
    )
    assert skipped == []

    # Delete webhook cleanly
    assert client.delete(f"/api/v1/webhooks/{hook['id']}", headers=admin_headers).status_code == 204
    assert client.get("/api/v1/webhooks", headers=admin_headers).json() == []
