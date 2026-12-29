import json
import subprocess
from pathlib import Path
from uuid import UUID

import httpx
import pytest

from app.api.v1 import findings as findings_api
from app.api.v1 import scans as scans_api
from app.core.celery_app import QUEUE_SCANS_HEAVY, celery_app, resolve_task_queue
from app.core.config import get_settings
from app.db.models import FindingConfidence, ScanFinding, ScanJob, UserRole, ValidationStatus
from app.services.threat_client import ThreatIntelligenceClient
from app.tasks import ingestion_tasks
from app.tasks.ingestion_tasks import execute_strix_finding_validation, process_scan_job
from tests.conftest import create_test_user


def _offline_threat_client() -> ThreatIntelligenceClient:
    transport = httpx.MockTransport(lambda _req: httpx.Response(503))
    return ThreatIntelligenceClient(http_client=httpx.Client(transport=transport))


def _seed_web_finding(client, db_session, admin_headers, monkeypatch) -> str:
    monkeypatch.setattr(scans_api, "dispatch_scan_ingestion", lambda _jid: "celery-p4-seed")
    nuclei_line = json.dumps(
        {
            "template-id": "sqli-error-based",
            "info": {
                "name": "SQL Injection in /search",
                "severity": "high",
                "description": "Unsanitized SQL query in /search endpoint",
                "classification": {
                    "cve-id": ["CVE-2024-7777"],
                    "cwe-id": ["CWE-89"],
                    "cvss-score": 8.6,
                },
            },
            "matched-at": "http://lab-sqli-web:5000/search?q=test",
            "extracted-results": ["sqlite3.OperationalError: near syntax error"],
        }
    )
    up = client.post(
        "/api/v1/scans/upload",
        headers=admin_headers,
        data={"scanner_type": "NUCLEI", "target_hostname": "lab-sqli-web"},
        files={"file": ("nuclei.jsonl", nuclei_line.encode(), "application/x-ndjson")},
    )
    assert up.status_code == 202
    job = process_scan_job(
        db_session, UUID(up.json()["id"]), threat_client=_offline_threat_client()
    )
    assert job.status == "COMPLETED"

    listed = client.get("/api/v1/findings", headers=admin_headers)
    assert listed.status_code == 200
    assert listed.json()["total"] == 1
    return listed.json()["items"][0]["id"]


def test_strix_validation_routing_rbac_authorization_and_config_guards(
    client, db_session, monkeypatch: pytest.MonkeyPatch
):
    """Verify scans_heavy routing, RBAC, authorized=true requirement, and Strix config guards."""
    assert (
        resolve_task_queue("app.tasks.ingestion_tasks.validate_finding_with_strix_task")
        == QUEUE_SCANS_HEAVY
    )
    routed = celery_app.amqp.router.route(
        {},
        "app.tasks.ingestion_tasks.validate_finding_with_strix_task",
        args=("f-1", "j-1", "http://lab-sqli-web:5000/search"),
        kwargs={},
    )
    assert routed["queue"].name == QUEUE_SCANS_HEAVY

    _, admin_headers = create_test_user(db_session, "val-admin@avmrps.local", UserRole.ADMIN)
    _, dev_headers = create_test_user(db_session, "val-dev@avmrps.local", UserRole.DEVELOPER)
    finding_id = _seed_web_finding(client, db_session, admin_headers, monkeypatch)

    # Developer blocked (403)
    r_dev = client.post(
        f"/api/v1/findings/{finding_id}/validate",
        headers=dev_headers,
        json={"authorized": True},
    )
    assert r_dev.status_code == 403

    # Missing authorized=true rejected (400)
    r_unauth = client.post(
        f"/api/v1/findings/{finding_id}/validate",
        headers=admin_headers,
        json={"authorized": False},
    )
    assert r_unauth.status_code == 400

    # Disabled Strix rejected cleanly (409)
    monkeypatch.setenv("STRIX_ENABLED", "false")
    get_settings.cache_clear()
    r_disabled = client.post(
        f"/api/v1/findings/{finding_id}/validate",
        headers=admin_headers,
        json={"authorized": True},
    )
    assert r_disabled.status_code == 409

    # Enabled Strix without LLM key rejected cleanly (409)
    monkeypatch.setenv("STRIX_ENABLED", "true")
    monkeypatch.setenv("STRIX_LLM", "openrouter/test-model")
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    get_settings.cache_clear()
    r_nokey = client.post(
        f"/api/v1/findings/{finding_id}/validate",
        headers=admin_headers,
        json={"authorized": True},
    )
    assert r_nokey.status_code == 409
    get_settings.cache_clear()


def test_strix_validation_state_transitions_exploitable_and_false_positive(
    client, db_session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Test VALIDATING -> VALIDATED_EXPLOITABLE (with PoC) and VALIDATING -> LIKELY_FALSE_POSITIVE (preserving evidence)."""
    _, secops_headers = create_test_user(db_session, "val-secops@avmrps.local", UserRole.SECOPS)
    _, admin_headers = create_test_user(db_session, "val-admin2@avmrps.local", UserRole.ADMIN)
    finding_id = _seed_web_finding(client, db_session, admin_headers, monkeypatch)

    monkeypatch.setenv("STRIX_ENABLED", "true")
    monkeypatch.setenv("STRIX_LLM", "openrouter/test-model")
    monkeypatch.setenv("LLM_API_KEY", "sk-or-v1-test-placeholder-for-mocked-unit-test")
    monkeypatch.setenv("STRIX_RUNS_DIR", str(tmp_path / "strix_runs"))
    get_settings.cache_clear()

    dispatched: list[tuple[str, str, str]] = []
    monkeypatch.setattr(
        findings_api,
        "dispatch_finding_validation",
        lambda fid, jid, url: (dispatched.append((fid, jid, url)) or "celery-val-task-1"),
    )

    # 1) SecOps requests validation -> 202 Accepted, VALIDATING, VALIDATION_REQUESTED audit log
    req_resp = client.post(
        f"/api/v1/findings/{finding_id}/validate",
        headers=secops_headers,
        json={"authorized": True},
    )
    assert req_resp.status_code == 202
    body = req_resp.json()
    assert body["validation_status"] == ValidationStatus.VALIDATING.value
    assert "VALIDATION_REQUESTED" in [log["action"] for log in body["audit_logs"]]
    assert len(dispatched) == 1
    dispatched_fid, dispatched_jid, dispatched_url = dispatched[0]
    assert dispatched_url == "http://lab-sqli-web:5000/search?q=test"
    original_evidence = body["evidence"]
    assert original_evidence

    # Duplicate validation request while VALIDATING -> 409 Conflict
    dup_resp = client.post(
        f"/api/v1/findings/{finding_id}/validate",
        headers=secops_headers,
        json={"authorized": True},
    )
    assert dup_resp.status_code == 409

    # 2) Mock Strix subprocess reproducing CWE-89 SQLi -> VALIDATED_EXPLOITABLE
    def _fake_strix_exploitable(db, scan_job_id, cmd, *, timeout, cwd=None, env=None):
        assert cmd[:3] == ["strix", "-n", "--target"]
        out_json = Path(cwd) / "vulnerabilities.json"
        out_json.write_text(
            json.dumps(
                [
                    {
                        "id": "STRIX-VAL-0001",
                        "title": "Confirmed SQL Injection in /search",
                        "severity": "high",
                        "cvss_score": 8.6,
                        "cwe": "CWE-89",
                        "endpoint": "http://lab-sqli-web:5000/search?q=' OR 1=1--",
                        "poc": "curl 'http://lab-sqli-web:5000/search?q=%27+OR+1=1--' returned all rows",
                    }
                ]
            ),
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(args=cmd, returncode=2, stdout="PoC verified", stderr="")

    monkeypatch.setattr(ingestion_tasks, "_run_cancellable_subprocess", _fake_strix_exploitable)
    updated_finding = execute_strix_finding_validation(
        db_session, UUID(dispatched_fid), UUID(dispatched_jid), dispatched_url
    )
    assert updated_finding.validation_status == ValidationStatus.VALIDATED_EXPLOITABLE.value
    assert updated_finding.confidence == FindingConfidence.CONFIRMED.value
    assert updated_finding.evidence == original_evidence
    assert updated_finding.validation_evidence["verdict"] == "VALIDATED_EXPLOITABLE"
    assert "OR+1=1" in updated_finding.validation_evidence["poc_evidence"]

    # 3) Re-run validation where Strix finds NO exploitable PoC -> LIKELY_FALSE_POSITIVE (original evidence intact)
    req2 = client.post(
        f"/api/v1/findings/{finding_id}/validate",
        headers=secops_headers,
        json={"authorized": True},
    )
    assert req2.status_code == 202
    _, dispatched_jid2, dispatched_url2 = dispatched[1]

    def _fake_strix_clean(db, scan_job_id, cmd, *, timeout, cwd=None, env=None):
        out_json = Path(cwd) / "findings.json"
        out_json.write_text(json.dumps({"target": dispatched_url2, "findings": []}), encoding="utf-8")
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="No exploit found", stderr="")

    monkeypatch.setattr(ingestion_tasks, "_run_cancellable_subprocess", _fake_strix_clean)
    fp_finding = execute_strix_finding_validation(
        db_session, UUID(finding_id), UUID(dispatched_jid2), dispatched_url2
    )
    assert fp_finding.validation_status == ValidationStatus.LIKELY_FALSE_POSITIVE.value
    assert fp_finding.evidence == original_evidence
    assert fp_finding.status == "OPEN"
    assert "downgrading" in fp_finding.validation_evidence["triage_suggestion"]

    detail_resp = client.get(f"/api/v1/findings/{finding_id}", headers=secops_headers)
    assert detail_resp.status_code == 200
    actions = [log["action"] for log in detail_resp.json()["audit_logs"]]
    assert actions.count("VALIDATION_REQUESTED") == 2
    assert actions.count("VALIDATION_COMPLETED") == 2
    get_settings.cache_clear()
