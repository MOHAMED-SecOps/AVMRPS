import json
import logging
import os
import signal
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.core.cancellation import ScanCancelledError, is_scan_cancelled
from app.core.celery_app import celery_app
from app.core.config import get_settings
from app.db.models import (
    Asset,
    AuditLog,
    FindingConfidence,
    FindingStatus,
    RemediationTicket,
    ScanFinding,
    ScanJob,
    ScanJobStatus,
    ScanMode,
    ScanSchedule,
    ScannerType,
    SeverityLabel,
    ValidationStatus,
)
from app.db.session import SessionLocal
from app.services.active_scanner import build_active_scan_command
from app.services.parser import ParsedAsset, parse_scan_report
from app.services.risk_engine import (
    classify_priority,
    compute_risk_assessment,
    compute_sla_due_date,
    infer_asset_exposure,
    merge_compensating_controls,
)
from app.services.tech_detector import fingerprint_http_target, merge_technologies
from app.services.threat_client import ThreatIntelligenceClient
from app.services.verification import auto_verify_remediations
from app.tasks.notification_tasks import (
    dispatch_critical_batch_email,
    dispatch_remediation_email,
    dispatch_webhook_event,
)

logger = logging.getLogger(__name__)
_ORIG_SUBPROCESS_RUN = subprocess.run


def _is_job_cancelled(db: Session, scan_job_id: UUID) -> bool:
    """Check both the fast Redis flag and persisted DB status for cancellation."""
    if is_scan_cancelled(scan_job_id):
        return True
    db.expire_all()
    current_status = db.scalar(select(ScanJob.status).where(ScanJob.id == scan_job_id))
    return current_status == ScanJobStatus.CANCELLED.value


def _mark_job_cancelled(db: Session, scan_job_id: UUID) -> ScanJob:
    job = db.scalar(select(ScanJob).where(ScanJob.id == scan_job_id))
    if job is None:
        raise ValueError(f"ScanJob {scan_job_id} not found")
    job.status = ScanJobStatus.CANCELLED.value
    job.error_message = "Scan cancelled by user"
    db.commit()
    db.refresh(job)
    return job


def _terminate_process_group(proc: subprocess.Popen, grace_seconds: float = 3.0) -> None:
    """Terminate an entire scanner process group (SIGTERM -> SIGKILL after grace period)."""
    if proc.poll() is not None:
        return
    try:
        if hasattr(os, "killpg"):
            os.killpg(proc.pid, signal.SIGTERM)
        else:
            proc.terminate()
    except ProcessLookupError:
        return
    except Exception:
        try:
            proc.terminate()
        except Exception:
            pass

    deadline = time.monotonic() + grace_seconds
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return
        time.sleep(0.15)

    try:
        if hasattr(os, "killpg"):
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except ProcessLookupError:
        return
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    try:
        proc.wait(timeout=2)
    except Exception:
        pass


def _run_cancellable_subprocess(
    db: Session,
    scan_job_id: UUID,
    cmd: list[str],
    *,
    timeout: int,
    cwd: Optional[str] = None,
    env: Optional[dict[str, str]] = None,
) -> subprocess.CompletedProcess:
    """Execute scanner CLI in its own process group, polling cancellation every 1s."""
    if _is_job_cancelled(db, scan_job_id):
        raise ScanCancelledError("Scan cancelled by user")

    # Preserve compatibility when legacy unit tests monkeypatch subprocess.run directly
    if subprocess.run is not _ORIG_SUBPROCESS_RUN:
        run_kwargs: dict[str, Any] = {}
        if cwd is not None:
            run_kwargs["cwd"] = cwd
        if env is not None:
            run_kwargs["env"] = env
        return subprocess.run(
            cmd,
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            **run_kwargs,
        )

    popen_kwargs: dict[str, Any] = {
        "shell": False,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "start_new_session": True,
    }
    if cwd is not None:
        popen_kwargs["cwd"] = cwd
    if env is not None:
        popen_kwargs["env"] = env

    proc = subprocess.Popen(cmd, **popen_kwargs)
    deadline = time.monotonic() + timeout
    try:
        while True:
            if _is_job_cancelled(db, scan_job_id):
                _terminate_process_group(proc, grace_seconds=3.0)
                raise ScanCancelledError("Scan cancelled by user")

            ret = proc.poll()
            if ret is not None:
                stdout_str, stderr_str = proc.communicate(timeout=5)
                return subprocess.CompletedProcess(
                    args=cmd,
                    returncode=ret,
                    stdout=stdout_str or "",
                    stderr=stderr_str or "",
                )

            if time.monotonic() >= deadline:
                _terminate_process_group(proc, grace_seconds=3.0)
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout)

            time.sleep(min(1.0, max(0.1, deadline - time.monotonic())))
    except (ScanCancelledError, subprocess.TimeoutExpired):
        raise
    except BaseException:
        _terminate_process_group(proc, grace_seconds=2.0)
        raise


def _resolve_or_create_asset(db: Session, parsed: ParsedAsset) -> Asset:
    """Resolve an existing asset by (ip, hostname), IP, or unique hostname; auto-register at Tier 3 if new."""
    asset: Optional[Asset] = None

    if parsed.ip_address is not None:
        asset = db.scalar(
            select(Asset).where(
                Asset.ip_address == parsed.ip_address,
                Asset.hostname == parsed.hostname,
            )
        )
        if asset is None:
            candidates = db.scalars(
                select(Asset).where(Asset.ip_address == parsed.ip_address)
            ).all()
            if len(candidates) == 1:
                asset = candidates[0]
                if parsed.hostname != parsed.ip_address and asset.hostname == parsed.ip_address:
                    conflict = db.scalar(
                        select(Asset).where(
                            Asset.ip_address == parsed.ip_address,
                            Asset.hostname == parsed.hostname,
                        )
                    )
                    if conflict is None:
                        asset.hostname = parsed.hostname
        if asset is None:
            # Correlate with a previously IP-less asset sharing the exact same hostname (e.g., Trivy -> OpenVAS)
            ip_less = db.scalar(
                select(Asset).where(
                    Asset.ip_address.is_(None),
                    Asset.hostname == parsed.hostname,
                )
            )
            if ip_less is not None:
                ip_less.ip_address = parsed.ip_address
                asset = ip_less
    else:
        asset = db.scalar(
            select(Asset).where(
                Asset.ip_address.is_(None),
                Asset.hostname == parsed.hostname,
            )
        )
        if asset is None:
            # Bind IP-less scans (Trivy/Nuclei/Strix) to an existing registered asset with the same hostname
            by_host = db.scalars(
                select(Asset).where(Asset.hostname == parsed.hostname)
            ).all()
            if len(by_host) == 1:
                asset = by_host[0]

    if asset is None:
        asset = Asset(
            hostname=parsed.hostname,
            ip_address=parsed.ip_address,
            operating_system=parsed.operating_system,
            criticality_tier=3,
        )
        db.add(asset)
        db.flush()
    elif parsed.operating_system and not asset.operating_system:
        asset.operating_system = parsed.operating_system

    return asset


def process_scan_job(
    db: Session,
    scan_job_id: UUID,
    threat_client: Optional[ThreatIntelligenceClient] = None,
) -> ScanJob:
    """Parse, enrich, prioritize, ticket, and auto-verify a queued scan job."""
    settings = get_settings()
    scan_job = db.scalar(select(ScanJob).where(ScanJob.id == scan_job_id))
    if scan_job is None:
        raise ValueError(f"ScanJob {scan_job_id} not found")

    if _is_job_cancelled(db, scan_job_id):
        return _mark_job_cancelled(db, scan_job_id)

    scan_job.status = ScanJobStatus.PROCESSING.value
    scan_job.error_message = None
    db.commit()

    upload_root = Path(settings.UPLOAD_DIR).resolve()
    scan_path = (upload_root / f"{scan_job.id}.raw").resolve()
    if upload_root not in scan_path.parents:
        raise ValueError("Resolved scan path escapes upload directory")

    try:
        raw_bytes = scan_path.read_bytes()
        parse_result = parse_scan_report(scan_job.scanner_type, raw_bytes)

        meta_path = (upload_root / f"{scan_job.id}.meta.json").resolve()
        override_host = (scan_job.target_hostname or "").strip()
        extra_technologies: list[dict[str, Any]] = []
        if upload_root in meta_path.parents and meta_path.exists():
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            override_host = (meta.get("target_hostname") or override_host).strip()
            if isinstance(meta.get("detected_technologies"), list):
                extra_technologies = meta["detected_technologies"]

        job_technologies = merge_technologies(
            parse_result.detected_technologies, extra_technologies
        )

        if not parse_result.scanned_assets and (override_host or scan_job.target):
            derived_host = override_host
            if not derived_host and scan_job.target:
                parsed_t = urlparse(scan_job.target)
                derived_host = (parsed_t.hostname or scan_job.target).strip()
            if derived_host:
                parse_result.scanned_assets = [ParsedAsset(hostname=derived_host, ip_address=None)]

        if override_host:
            parse_result.scanned_assets = [
                ParsedAsset(
                    hostname=override_host,
                    ip_address=a.ip_address,
                    operating_system=a.operating_system,
                )
                for a in parse_result.scanned_assets
            ]
            for pf in parse_result.findings:
                pf.hostname = override_host

        asset_lookup: dict[tuple[Optional[str], str], Asset] = {}
        scanned_assets_by_id: dict[UUID, Asset] = {}
        for parsed_asset in parse_result.scanned_assets:
            asset = _resolve_or_create_asset(db, parsed_asset)
            asset_lookup[(parsed_asset.ip_address, parsed_asset.hostname)] = asset
            scanned_assets_by_id[asset.id] = asset

        client = threat_client or ThreatIntelligenceClient()
        vuln_map = client.enrich_findings(db, parse_result.findings)

        now = datetime.now(timezone.utc)
        detected_keys: set[tuple[UUID, UUID, int, str]] = set()
        pending_notifications: list[dict] = []
        snapshot_assets: dict[str, dict[str, Any]] = {}
        for asset_obj in scanned_assets_by_id.values():
            snapshot_assets[str(asset_obj.id)] = {
                "hostname": asset_obj.hostname,
                "ports": set(),
                "cves": {},
            }

        for pf in parse_result.findings:
            asset = asset_lookup.get((pf.ip_address, pf.hostname))
            if asset is None:
                asset = _resolve_or_create_asset(
                    db,
                    ParsedAsset(
                        hostname=pf.hostname,
                        ip_address=pf.ip_address,
                        operating_system=pf.operating_system,
                    ),
                )
                asset_lookup[(pf.ip_address, pf.hostname)] = asset
                scanned_assets_by_id[asset.id] = asset

            vuln = vuln_map[pf.cve_id.upper()]
            current_scanner = str(scan_job.scanner_type)
            asset_exposure = infer_asset_exposure(asset.ip_address, asset.exposure)

            # Capture point-in-time attack surface snapshot for Attack Surface Diff
            snap_bucket = snapshot_assets.setdefault(
                str(asset.id),
                {"hostname": asset.hostname, "ports": set(), "cves": {}},
            )
            if pf.port and int(pf.port) > 0:
                snap_bucket["ports"].add((int(pf.port), str(pf.protocol or "tcp").lower()))
            cve_key = vuln.cve_id.upper()
            if cve_key not in snap_bucket["cves"]:
                snap_bucket["cves"][cve_key] = {
                    "cve_id": vuln.cve_id,
                    "title": vuln.title,
                    "cvss_base_score": float(vuln.cvss_base_score or 0.0),
                    "port": int(pf.port or 0),
                    "protocol": str(pf.protocol or "tcp").lower(),
                }

            # 1) Exact match on (asset, vuln, port, protocol)
            existing = db.scalar(
                select(ScanFinding)
                .options(joinedload(ScanFinding.ticket), joinedload(ScanFinding.scan_job))
                .where(
                    ScanFinding.asset_id == asset.id,
                    ScanFinding.vuln_id == vuln.id,
                    ScanFinding.port == pf.port,
                    ScanFinding.protocol == pf.protocol,
                )
            )

            # 2) Cross-scanner correlation: if another scanner already reported this CVE on this asset,
            # correlate into the master finding instead of creating a duplicate row.
            correlated_cross_scanner = False
            if existing is None:
                candidates = db.scalars(
                    select(ScanFinding)
                    .options(joinedload(ScanFinding.ticket), joinedload(ScanFinding.scan_job))
                    .where(
                        ScanFinding.asset_id == asset.id,
                        ScanFinding.vuln_id == vuln.id,
                    )
                    .order_by(ScanFinding.first_detected_at.asc())
                ).all()
                for cand in candidates:
                    cand_scanners = list(cand.detected_by_scanners or [])
                    if not cand_scanners and cand.scan_job is not None:
                        cand_scanners = [cand.scan_job.scanner_type]
                    if current_scanner not in cand_scanners:
                        existing = cand
                        correlated_cross_scanner = True
                        break

            finding_controls = merge_compensating_controls(
                asset.compensating_controls,
                existing.compensating_controls if existing is not None else [],
            )
            detected_ts = existing.first_detected_at if existing is not None else now
            eval_status = (
                FindingStatus.OPEN.value
                if (existing is None or existing.status == FindingStatus.REMEDIATED.value)
                else existing.status
            )
            risk_score, risk_breakdown = compute_risk_assessment(
                vuln.cvss_base_score,
                asset.criticality_tier,
                vuln.in_cisa_kev,
                vuln.epss_probability,
                exposure=asset_exposure,
                first_detected_at=detected_ts,
                status=eval_status,
                compensating_controls=finding_controls,
                reference_time=now,
            )
            severity_label, _ = classify_priority(risk_score)

            if existing is None:
                finding_key = (asset.id, vuln.id, pf.port, pf.protocol)
                detected_keys.add(finding_key)

                finding = ScanFinding(
                    asset_id=asset.id,
                    vuln_id=vuln.id,
                    scan_job_id=scan_job.id,
                    port=pf.port,
                    protocol=pf.protocol,
                    cwe_id=pf.cwe_id,
                    endpoint_url=pf.endpoint_url,
                    http_method=pf.http_method,
                    parameter=pf.parameter,
                    evidence=pf.evidence,
                    confidence=pf.confidence,
                    detected_by_scanners=[current_scanner],
                    confirmation_count=1,
                    risk_breakdown=risk_breakdown,
                    compensating_controls=[],
                    calculated_risk=risk_score,
                    severity_label=severity_label.value,
                    status=FindingStatus.OPEN.value,
                    first_detected_at=now,
                    last_seen_at=now,
                )
                db.add(finding)
                db.flush()

                sla_due = compute_sla_due_date(now, risk_score)
                ticket = RemediationTicket(
                    finding_id=finding.id,
                    status=FindingStatus.OPEN.value,
                    sla_due_date=sla_due,
                    created_at=now,
                )
                db.add(ticket)
                db.flush()

                db.add(
                    AuditLog(
                        ticket_id=ticket.id,
                        actor_id=scan_job.user_id,
                        action="TICKET_CREATED",
                        state_before=None,
                        state_after={
                            "status": FindingStatus.OPEN.value,
                            "calculated_risk": risk_score,
                            "severity_label": severity_label.value,
                            "sla_due_date": sla_due.isoformat(),
                            "scan_job_id": str(scan_job.id),
                            "detected_by_scanners": [current_scanner],
                        },
                    )
                )
                if severity_label == SeverityLabel.CRITICAL and asset.owner_email:
                    pending_notifications.append(
                        {
                            "recipient": asset.owner_email,
                            "event_type": "CRITICAL_DETECTED",
                            "cve_id": vuln.cve_id,
                            "hostname": asset.hostname,
                            "calculated_risk": risk_score,
                            "severity_label": severity_label.value,
                            "sla_due_date": sla_due,
                            "title": vuln.title,
                        }
                    )
            else:
                detected_keys.add((existing.asset_id, existing.vuln_id, existing.port, existing.protocol))

                scanners_list = list(existing.detected_by_scanners or [])
                if not scanners_list and existing.scan_job is not None:
                    scanners_list = [existing.scan_job.scanner_type]
                added_new_scanner = False
                if current_scanner not in scanners_list:
                    scanners_list.append(current_scanner)
                    added_new_scanner = True

                prev_count = int(existing.confirmation_count or 1)
                existing.detected_by_scanners = scanners_list
                existing.confirmation_count = len(scanners_list)
                existing.scan_job_id = scan_job.id
                existing.last_seen_at = now
                existing.calculated_risk = risk_score
                existing.severity_label = severity_label.value
                existing.risk_breakdown = risk_breakdown
                if pf.cwe_id:
                    existing.cwe_id = pf.cwe_id
                if pf.endpoint_url:
                    existing.endpoint_url = pf.endpoint_url
                if pf.http_method:
                    existing.http_method = pf.http_method
                if pf.parameter:
                    existing.parameter = pf.parameter
                if pf.evidence:
                    existing.evidence = pf.evidence
                if existing.confirmation_count >= 2:
                    existing.confidence = FindingConfidence.CONFIRMED.value
                elif pf.confidence:
                    existing.confidence = pf.confidence

                ticket = existing.ticket
                if (added_new_scanner or correlated_cross_scanner) and ticket is not None:
                    db.add(
                        AuditLog(
                            ticket_id=ticket.id,
                            actor_id=scan_job.user_id,
                            action="CROSS_SCANNER_CONFIRMED",
                            state_before={"confirmation_count": prev_count},
                            state_after={
                                "detected_by_scanners": scanners_list,
                                "confirmation_count": existing.confirmation_count,
                                "confidence": existing.confidence,
                                "scan_job_id": str(scan_job.id),
                            },
                        )
                    )

                if existing.status == FindingStatus.REMEDIATED.value:
                    state_before = {
                        "finding_status": existing.status,
                        "ticket_status": ticket.status if ticket else None,
                        "resolved_at": existing.resolved_at.isoformat() if existing.resolved_at else None,
                    }
                    existing.status = FindingStatus.OPEN.value
                    existing.resolved_at = None
                    fresh_due = compute_sla_due_date(now, risk_score)

                    if ticket is None:
                        ticket = RemediationTicket(
                            finding_id=existing.id,
                            status=FindingStatus.OPEN.value,
                            sla_due_date=fresh_due,
                            created_at=now,
                        )
                        db.add(ticket)
                        db.flush()
                    else:
                        ticket.status = FindingStatus.OPEN.value
                        ticket.closed_at = None
                        ticket.sla_due_date = fresh_due

                    db.add(
                        AuditLog(
                            ticket_id=ticket.id,
                            actor_id=scan_job.user_id,
                            action="REGRESSION_REOPENED",
                            state_before=state_before,
                            state_after={
                                "finding_status": existing.status,
                                "ticket_status": ticket.status,
                                "sla_due_date": fresh_due.isoformat(),
                                "scan_job_id": str(scan_job.id),
                            },
                        )
                    )
                    if severity_label == SeverityLabel.CRITICAL and asset.owner_email:
                        pending_notifications.append(
                            {
                                "recipient": asset.owner_email,
                                "event_type": "CRITICAL_DETECTED",
                                "cve_id": vuln.cve_id,
                                "hostname": asset.hostname,
                                "calculated_risk": risk_score,
                                "severity_label": severity_label.value,
                                "sla_due_date": fresh_due,
                                "title": vuln.title,
                            }
                        )
                elif existing.status != FindingStatus.ACCEPTED_RISK.value and ticket is not None:
                    ticket.sla_due_date = compute_sla_due_date(existing.first_detected_at, risk_score)

        auto_verify_remediations(
            db=db,
            scan_job=scan_job,
            scanned_assets=list(scanned_assets_by_id.values()),
            detected_keys=detected_keys,
            actor_id=scan_job.user_id,
        )

        scan_job.status = ScanJobStatus.COMPLETED.value
        scan_job.total_findings = len(parse_result.findings)
        scan_job.detected_technologies = job_technologies
        serialized_snapshot_assets: dict[str, Any] = {}
        for aid_str, bucket in snapshot_assets.items():
            serialized_snapshot_assets[aid_str] = {
                "hostname": bucket["hostname"],
                "ports": [
                    {"port": p, "protocol": proto}
                    for p, proto in sorted(bucket["ports"])
                ],
                "technologies": list(job_technologies),
                "cves": sorted(bucket["cves"].values(), key=lambda c: c["cve_id"]),
            }
        scan_job.scan_snapshot = {"assets": serialized_snapshot_assets}
        if job_technologies:
            for scanned_asset in scanned_assets_by_id.values():
                scanned_asset.detected_technologies = merge_technologies(
                    scanned_asset.detected_technologies, job_technologies
                )
        db.commit()
        db.refresh(scan_job)

        # Dispatch email notifications after DB commit (group multiple per asset/recipient cleanly)
        grouped: dict[tuple[str, str], list[dict]] = {}
        for notif in sorted(
            pending_notifications, key=lambda n: n["calculated_risk"], reverse=True
        ):
            grouped.setdefault((notif["recipient"], notif["hostname"]), []).append(notif)

        for (recipient, hostname), items in grouped.items():
            if len(items) == 1:
                dispatch_remediation_email(**items[0])
            else:
                summary_rows = [
                    {
                        "cve_id": item["cve_id"],
                        "calculated_risk": item["calculated_risk"],
                        "severity_label": item["severity_label"],
                        "sla_due_date": (
                            item["sla_due_date"].isoformat()
                            if isinstance(item["sla_due_date"], datetime)
                            else str(item["sla_due_date"])
                        ),
                        "title": item.get("title"),
                    }
                    for item in items
                ]
                dispatch_critical_batch_email(
                    recipient=recipient,
                    hostname=hostname,
                    findings_summary=summary_rows,
                )

        if pending_notifications:
            by_host: dict[str, list[dict]] = {}
            for notif in pending_notifications:
                by_host.setdefault(notif["hostname"], []).append(notif)
            for host, host_items in by_host.items():
                top = max(host_items, key=lambda n: n["calculated_risk"])
                dispatch_webhook_event(
                    "CRITICAL_FOUND",
                    {
                        "hostname": host,
                        "scan_job_id": str(scan_job.id),
                        "scanner_type": scan_job.scanner_type,
                        "count": len(host_items),
                        "cve_id": top["cve_id"],
                        "calculated_risk": top["calculated_risk"],
                        "sla_hours": 48,
                    },
                )

        return scan_job
    except Exception as exc:
        logger.exception("Scan ingestion failed for job %s", scan_job_id)
        db.rollback()
        failed_job = db.scalar(select(ScanJob).where(ScanJob.id == scan_job_id))
        if failed_job is not None:
            failed_job.status = ScanJobStatus.FAILED.value
            failed_job.error_message = str(exc)[:1000]
            db.commit()
            db.refresh(failed_job)
            return failed_job
        raise


@celery_app.task(name="app.tasks.ingestion_tasks.ingest_scan_task")
def ingest_scan_task(scan_job_id: str) -> dict:
    """Celery entrypoint for asynchronous scan report ingestion."""
    with SessionLocal() as db:
        job = process_scan_job(db, UUID(scan_job_id))
        return {
            "scan_job_id": str(job.id),
            "status": job.status,
            "total_findings": job.total_findings,
            "error_message": job.error_message,
        }


def _locate_strix_report(run_dir: Path) -> Optional[Path]:
    """Find JSON/JSONL findings artifact produced by a Strix headless run."""
    preferred_names = ("findings.json", "vulnerabilities.json", "report.json", "results.json")
    for name in preferred_names:
        matches = sorted(run_dir.rglob(name))
        if matches:
            return matches[0]
    all_json = sorted(
        list(run_dir.rglob("*.json")) + list(run_dir.rglob("*.jsonl")),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    return all_json[0] if all_json else None


def execute_active_scan(
    db: Session,
    scan_job_id: UUID,
    scanner_type: str,
    target: str,
    target_hostname: Optional[str] = None,
    threat_client: Optional[ThreatIntelligenceClient] = None,
) -> ScanJob:
    """Run Trivy, Nmap-Vulners, Nuclei, or Strix safely (shell=False) and ingest results."""
    settings = get_settings()
    scan_job = db.scalar(select(ScanJob).where(ScanJob.id == scan_job_id))
    if scan_job is None:
        raise ValueError(f"ScanJob {scan_job_id} not found")

    if _is_job_cancelled(db, scan_job_id):
        return _mark_job_cancelled(db, scan_job_id)

    scanner = ScannerType(scanner_type)
    if (scanner == ScannerType.STRIX or scan_job.scan_mode == ScanMode.ACTIVE.value) and (
        scan_job.authorized_by_user_id is None
    ):
        scan_job.status = ScanJobStatus.FAILED.value
        scan_job.error_message = "Active/Strix scan rejected: missing authorization record"
        db.commit()
        db.refresh(scan_job)
        return scan_job

    if scanner == ScannerType.STRIX:
        if not settings.STRIX_ENABLED:
            scan_job.status = ScanJobStatus.FAILED.value
            scan_job.error_message = (
                "Strix autonomous AI pentesting is disabled (set STRIX_ENABLED=true in .env to enable)."
            )
            db.commit()
            db.refresh(scan_job)
            return scan_job
        if not settings.is_strix_llm_configured:
            scan_job.status = ScanJobStatus.FAILED.value
            scan_job.error_message = (
                "Strix requires LLM_API_KEY (and STRIX_LLM) configured in .env."
            )
            db.commit()
            db.refresh(scan_job)
            return scan_job

    scan_job.status = ScanJobStatus.RUNNING.value
    scan_job.error_message = None
    db.commit()

    upload_root = Path(settings.UPLOAD_DIR).resolve()
    upload_root.mkdir(parents=True, exist_ok=True)
    output_path = (upload_root / f"{scan_job.id}.raw").resolve()
    if upload_root not in output_path.parents:
        raise ValueError("Resolved output path escapes upload directory")

    meta_payload: dict[str, Any] = {}
    if target_hostname and target_hostname.strip():
        meta_payload["target_hostname"] = target_hostname.strip()

    # Passive HTTP technology fingerprinting for web/API targets (safe GET against authorized lab target)
    if scanner in (ScannerType.NUCLEI, ScannerType.STRIX) and target.lower().startswith(("http://", "https://")):
        probed_techs = fingerprint_http_target(target, source=scanner.value)
        if probed_techs:
            meta_payload["detected_technologies"] = probed_techs

    if meta_payload:
        meta_path = (upload_root / f"{scan_job.id}.meta.json").resolve()
        if upload_root in meta_path.parents:
            meta_path.write_text(json.dumps(meta_payload), encoding="utf-8")

    run_cwd: Optional[str] = None
    run_env: Optional[dict[str, str]] = None
    run_timeout = settings.ACTIVE_SCAN_TIMEOUT_SECONDS

    if scanner == ScannerType.STRIX:
        strix_root = Path(settings.STRIX_RUNS_DIR).resolve()
        run_dir = (strix_root / str(scan_job.id)).resolve()
        run_dir.mkdir(parents=True, exist_ok=True)
        run_cwd = str(run_dir)
        run_timeout = settings.STRIX_TIMEOUT_SECONDS
        run_env = os.environ.copy()
        run_env["STRIX_LLM"] = settings.STRIX_LLM
        run_env["LLM_API_KEY"] = settings.LLM_API_KEY or ""

    try:
        cmd = build_active_scan_command(scanner_type, target, output_path)
        proc = _run_cancellable_subprocess(
            db,
            scan_job_id,
            cmd,
            timeout=run_timeout,
            cwd=run_cwd,
            env=run_env,
        )
    except ScanCancelledError:
        if output_path.exists():
            try:
                output_path.unlink()
            except OSError:
                pass
        return _mark_job_cancelled(db, scan_job_id)
    except subprocess.TimeoutExpired:
        scan_job.status = ScanJobStatus.FAILED.value
        scan_job.error_message = f"Active scan timed out after {run_timeout}s"
        db.commit()
        db.refresh(scan_job)
        return scan_job
    except Exception as exc:
        scan_job.status = ScanJobStatus.FAILED.value
        scan_job.error_message = f"Failed to execute scanner: {exc}"[:1000]
        db.commit()
        db.refresh(scan_job)
        return scan_job

    if _is_job_cancelled(db, scan_job_id):
        return _mark_job_cancelled(db, scan_job_id)

    # Strix exits with code 2 when verified vulnerabilities are detected in headless mode.
    strix_artifact = (
        _locate_strix_report(Path(run_cwd))
        if scanner == ScannerType.STRIX and run_cwd
        else None
    )
    allowed_codes = {0, 2} if (scanner == ScannerType.STRIX and strix_artifact is not None) else {0}
    if proc.returncode not in allowed_codes:
        err_detail = (
            proc.stderr or proc.stdout or f"Scanner exited with code {proc.returncode}"
        ).strip()
        scan_job.status = ScanJobStatus.FAILED.value
        scan_job.error_message = err_detail[:1000]
        db.commit()
        db.refresh(scan_job)
        return scan_job

    if scanner == ScannerType.STRIX:
        if strix_artifact is not None and strix_artifact.exists():
            output_path.write_bytes(strix_artifact.read_bytes())
        elif not output_path.exists() or output_path.stat().st_size == 0:
            output_path.write_bytes(json.dumps({"target": target, "findings": []}).encode("utf-8"))
    elif scanner == ScannerType.NUCLEI:
        # Clean Nuclei scans with 0 template matches exit 0 with a missing or 0-byte JSONL file
        if not output_path.exists():
            output_path.write_bytes(b"")
    elif not output_path.exists() or output_path.stat().st_size == 0:
        err_detail = (proc.stderr or proc.stdout or "Scanner produced empty output").strip()
        scan_job.status = ScanJobStatus.FAILED.value
        scan_job.error_message = err_detail[:1000]
        db.commit()
        db.refresh(scan_job)
        return scan_job

    return process_scan_job(db, scan_job_id, threat_client=threat_client)


@celery_app.task(name="app.tasks.ingestion_tasks.run_active_scan_task")
def run_active_scan_task(
    scan_job_id: str,
    scanner_type: str,
    target: str,
    target_hostname: Optional[str] = None,
) -> dict:
    """Celery entrypoint for running Trivy, Nmap-Vulners, Nuclei, or Strix and ingesting results."""
    with SessionLocal() as db:
        job = execute_active_scan(
            db=db,
            scan_job_id=UUID(scan_job_id),
            scanner_type=scanner_type,
            target=target,
            target_hostname=target_hostname,
        )
        return {
            "scan_job_id": str(job.id),
            "status": job.status,
            "total_findings": job.total_findings,
            "error_message": job.error_message,
        }


def execute_openvas_scan(
    db: Session,
    scan_job_id: UUID,
    target: str,
    scan_profile: str = "Full and fast",
    target_hostname: Optional[str] = None,
    threat_client: Optional[ThreatIntelligenceClient] = None,
) -> ScanJob:
    """Execute an OpenVAS (Greenbone GMP) scan and feed the XML report into AVMRPS ingestion."""
    from app.scanners.openvas_scanner import run_openvas_gmp_scan
    from app.services.active_scanner import validate_active_scan_target

    settings = get_settings()
    scan_job = db.scalar(select(ScanJob).where(ScanJob.id == scan_job_id))
    if scan_job is None:
        raise ValueError(f"ScanJob {scan_job_id} not found")

    if _is_job_cancelled(db, scan_job_id):
        return _mark_job_cancelled(db, scan_job_id)

    try:
        validated_target = validate_active_scan_target(ScannerType.OPENVAS, target)
    except ValueError as exc:
        scan_job.status = ScanJobStatus.FAILED.value
        scan_job.error_message = str(exc)[:1000]
        db.commit()
        db.refresh(scan_job)
        return scan_job

    scan_job.status = ScanJobStatus.RUNNING.value
    scan_job.error_message = None
    db.commit()

    upload_root = Path(settings.UPLOAD_DIR).resolve()
    upload_root.mkdir(parents=True, exist_ok=True)
    output_path = (upload_root / f"{scan_job.id}.raw").resolve()
    if upload_root not in output_path.parents:
        raise ValueError("Resolved output path escapes upload directory")

    if target_hostname and target_hostname.strip():
        meta_path = (upload_root / f"{scan_job.id}.meta.json").resolve()
        if upload_root in meta_path.parents:
            meta_path.write_text(
                json.dumps({"target_hostname": target_hostname.strip()}),
                encoding="utf-8",
            )

    def _on_progress(progress_pct: int, status_text: str) -> None:
        logger.info(
            "OpenVAS job %s (%s): %s (%d%%)",
            scan_job.id,
            validated_target,
            status_text,
            progress_pct,
        )

    def _on_task_created(external_id: str) -> None:
        job_row = db.scalar(select(ScanJob).where(ScanJob.id == scan_job_id))
        if job_row is not None:
            job_row.external_task_id = external_id[:128]
            db.commit()

    try:
        xml_bytes = run_openvas_gmp_scan(
            target=validated_target,
            scan_profile=scan_profile or "Full and fast",
            on_progress=_on_progress,
            on_task_created=_on_task_created,
            is_cancelled=lambda: _is_job_cancelled(db, scan_job_id),
        )
    except ScanCancelledError:
        return _mark_job_cancelled(db, scan_job_id)
    except Exception as exc:
        if _is_job_cancelled(db, scan_job_id):
            return _mark_job_cancelled(db, scan_job_id)
        logger.warning("OpenVAS scan failed for job %s: %s", scan_job.id, exc)
        scan_job.status = ScanJobStatus.FAILED.value
        scan_job.error_message = str(exc)[:1000]
        db.commit()
        db.refresh(scan_job)
        return scan_job

    if _is_job_cancelled(db, scan_job_id):
        return _mark_job_cancelled(db, scan_job_id)

    if not xml_bytes:
        scan_job.status = ScanJobStatus.FAILED.value
        scan_job.error_message = "OpenVAS produced an empty XML report"
        db.commit()
        db.refresh(scan_job)
        return scan_job

    output_path.write_bytes(xml_bytes)
    return process_scan_job(db, scan_job_id, threat_client=threat_client)


@celery_app.task(name="app.tasks.ingestion_tasks.run_openvas_scan")
def run_openvas_scan(
    scan_job_id: str,
    target: str,
    scan_profile: str = "Full and fast",
    target_hostname: Optional[str] = None,
) -> dict:
    """Celery entrypoint for OpenVAS (Greenbone) GMP scans."""
    with SessionLocal() as db:
        job = execute_openvas_scan(
            db=db,
            scan_job_id=UUID(scan_job_id),
            target=target,
            scan_profile=scan_profile,
            target_hostname=target_hostname,
        )
        return {
            "scan_job_id": str(job.id),
            "status": job.status,
            "total_findings": job.total_findings,
            "error_message": job.error_message,
        }


def execute_due_scan_schedules(
    db: Session,
    *,
    reference_time: Optional[datetime] = None,
    dispatcher=None,
) -> list[dict[str, Any]]:
    """Find active ScanSchedule rows due at or before reference_time and enqueue fast scans."""
    from app.services.scheduler import compute_next_run

    now = reference_time or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)

    due_schedules = list(
        db.scalars(
            select(ScanSchedule)
            .where(
                ScanSchedule.is_active.is_(True),
                ScanSchedule.next_run_at.is_not(None),
                ScanSchedule.next_run_at <= now,
            )
            .order_by(ScanSchedule.next_run_at.asc())
        ).all()
    )

    triggered: list[dict[str, Any]] = []
    for sched in due_schedules:
        job = ScanJob(
            user_id=sched.created_by_user_id,
            original_filename=f"scheduled:{sched.scanner_type.lower()}:{sched.target}"[:512],
            scanner_type=sched.scanner_type,
            scan_mode=ScanMode.SAFE.value,
            target=sched.target,
            target_hostname=sched.target_hostname,
            status=ScanJobStatus.QUEUED.value,
            total_findings=0,
        )
        db.add(job)
        db.flush()

        next_run = compute_next_run(sched.cron_expression, after=now)
        sched.last_run_at = now
        sched.next_run_at = next_run
        sched.last_scan_job_id = job.id

        db.add(
            AuditLog(
                ticket_id=None,
                actor_id=sched.created_by_user_id,
                action="SCHEDULED_SCAN_TRIGGERED",
                state_before=None,
                state_after={
                    "schedule_id": str(sched.id),
                    "schedule_name": sched.name,
                    "scan_job_id": str(job.id),
                    "scanner_type": sched.scanner_type,
                    "target": sched.target,
                    "next_run_at": next_run.isoformat(),
                },
            )
        )
        db.commit()

        try:
            if dispatcher is not None:
                task_id = dispatcher(
                    str(job.id),
                    sched.scanner_type,
                    sched.target,
                    sched.target_hostname,
                )
            else:
                res = run_active_scan_task.delay(
                    str(job.id),
                    sched.scanner_type,
                    sched.target,
                    sched.target_hostname,
                )
                task_id = str(res.id) if getattr(res, "id", None) else None
            if isinstance(task_id, str) and task_id:
                job.celery_task_id = task_id[:128]
                db.commit()
        except Exception as exc:
            logger.exception("Failed to enqueue scheduled scan %s", sched.id)
            job.status = ScanJobStatus.FAILED.value
            job.error_message = f"Failed to enqueue scheduled scan: {exc}"[:1000]
            db.commit()

        triggered.append(
            {
                "schedule_id": str(sched.id),
                "scan_job_id": str(job.id),
                "scanner_type": sched.scanner_type,
                "target": sched.target,
                "next_run_at": next_run.isoformat(),
            }
        )

    return triggered


@celery_app.task(name="app.tasks.ingestion_tasks.dispatch_due_scan_schedules_task")
def dispatch_due_scan_schedules_task() -> dict[str, Any]:
    """Celery-beat periodic runner dispatching due recurring discovery schedules onto scans_fast."""
    with SessionLocal() as db:
        triggered = execute_due_scan_schedules(db)
        if triggered:
            logger.info("Dispatched %d scheduled discovery scan(s)", len(triggered))
        return {"triggered_count": len(triggered), "triggered": triggered}


def _normalize_endpoint_path(url_or_path: Optional[str]) -> str:
    raw = (url_or_path or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urlparse(raw)
        return (parsed.path or "/").rstrip("/").lower() or "/"
    return raw.split("?", 1)[0].rstrip("/").lower()


def _extract_vuln_family(text: str) -> Optional[str]:
    lowered = (text or "").lower()
    if "sql injection" in lowered or "sqli" in lowered or "cwe-89" in lowered:
        return "sqli"
    if "cross-site scripting" in lowered or "xss" in lowered or "cwe-79" in lowered:
        return "xss"
    if "information disclosure" in lowered or "debug" in lowered or "cwe-200" in lowered:
        return "info_disclosure"
    if "ssrf" in lowered or "cwe-918" in lowered:
        return "ssrf"
    if "path traversal" in lowered or "directory traversal" in lowered or "cwe-22" in lowered:
        return "path_traversal"
    if "command injection" in lowered or "rce" in lowered or "cwe-78" in lowered:
        return "cmdi"
    if "authentication bypass" in lowered or "auth bypass" in lowered or "cwe-287" in lowered:
        return "auth_bypass"
    return None


def evaluate_strix_validation_verdict(
    finding: ScanFinding,
    parsed_findings: list[Any],
) -> tuple[ValidationStatus, Optional[Any]]:
    """Match Strix PoC findings against the target ScanFinding to determine exploitability verdict."""
    target_cve = (finding.vulnerability.cve_id if finding.vulnerability else "").strip().upper()
    target_cwe = (finding.cwe_id or "").strip().upper()
    target_path = _normalize_endpoint_path(finding.endpoint_url)
    target_family = _extract_vuln_family(
        f"{target_cwe} {finding.vulnerability.title if finding.vulnerability else ''} {finding.endpoint_url or ''}"
    )

    for pf in parsed_findings:
        pf_cve = (getattr(pf, "cve_id", None) or "").strip().upper()
        pf_cwe = (getattr(pf, "cwe_id", None) or "").strip().upper()
        pf_path = _normalize_endpoint_path(getattr(pf, "endpoint_url", None))
        pf_family = _extract_vuln_family(
            f"{pf_cwe} {getattr(pf, 'title', '')} {getattr(pf, 'description', '')}"
        )

        # 1) Direct CVE match
        if target_cve and pf_cve and target_cve.startswith("CVE-") and pf_cve == target_cve:
            return ValidationStatus.VALIDATED_EXPLOITABLE, pf

        # 2) Same CWE (and compatible path if both specify paths)
        if target_cwe and pf_cwe and target_cwe == pf_cwe:
            if not target_path or not pf_path or target_path == pf_path or target_path in pf_path or pf_path in target_path:
                return ValidationStatus.VALIDATED_EXPLOITABLE, pf

        # 3) Same vulnerability class on same endpoint path
        if target_family and pf_family and target_family == pf_family:
            if not target_path or not pf_path or target_path == pf_path or target_path in pf_path or pf_path in target_path:
                return ValidationStatus.VALIDATED_EXPLOITABLE, pf

        # 4) Confirmed PoC hitting the exact target endpoint
        if (
            target_path
            and pf_path
            and target_path == pf_path
            and (getattr(pf, "confidence", None) or "").upper() == FindingConfidence.CONFIRMED.value
        ):
            return ValidationStatus.VALIDATED_EXPLOITABLE, pf

    return ValidationStatus.LIKELY_FALSE_POSITIVE, None


def execute_strix_finding_validation(
    db: Session,
    finding_id: UUID,
    scan_job_id: UUID,
    target_url: str,
) -> ScanFinding:
    """Execute a targeted Strix active exploit validation run and update finding validation verdict."""
    settings = get_settings()
    finding = db.scalar(
        select(ScanFinding)
        .options(
            joinedload(ScanFinding.asset),
            joinedload(ScanFinding.vulnerability),
            joinedload(ScanFinding.ticket),
        )
        .where(ScanFinding.id == finding_id)
    )
    if finding is None:
        raise ValueError(f"ScanFinding {finding_id} not found")

    scan_job = db.scalar(select(ScanJob).where(ScanJob.id == scan_job_id))
    if scan_job is None:
        raise ValueError(f"ScanJob {scan_job_id} not found")

    if _is_job_cancelled(db, scan_job_id):
        _mark_job_cancelled(db, scan_job_id)
        finding.validation_status = ValidationStatus.UNVERIFIED.value
        db.commit()
        db.refresh(finding)
        return finding

    if not settings.STRIX_ENABLED or not settings.is_strix_llm_configured:
        err_msg = (
            "Strix validation requires STRIX_ENABLED=true, STRIX_LLM, and LLM_API_KEY configured in .env."
        )
        scan_job.status = ScanJobStatus.FAILED.value
        scan_job.error_message = err_msg
        finding.validation_status = ValidationStatus.UNVERIFIED.value
        db.commit()
        db.refresh(finding)
        return finding

    scan_job.status = ScanJobStatus.RUNNING.value
    scan_job.error_message = None
    finding.validation_status = ValidationStatus.VALIDATING.value
    db.commit()

    upload_root = Path(settings.UPLOAD_DIR).resolve()
    upload_root.mkdir(parents=True, exist_ok=True)
    output_path = (upload_root / f"{scan_job.id}.raw").resolve()
    if upload_root not in output_path.parents:
        raise ValueError("Resolved output path escapes upload directory")

    strix_root = Path(settings.STRIX_RUNS_DIR).resolve()
    run_dir = (strix_root / str(scan_job.id)).resolve()
    run_dir.mkdir(parents=True, exist_ok=True)

    run_env = os.environ.copy()
    run_env["STRIX_LLM"] = settings.STRIX_LLM
    run_env["LLM_API_KEY"] = settings.LLM_API_KEY or ""

    try:
        cmd = build_active_scan_command(ScannerType.STRIX.value, target_url, output_path)
        proc = _run_cancellable_subprocess(
            db,
            scan_job_id,
            cmd,
            timeout=settings.STRIX_TIMEOUT_SECONDS,
            cwd=str(run_dir),
            env=run_env,
        )
    except ScanCancelledError:
        _mark_job_cancelled(db, scan_job_id)
        finding.validation_status = ValidationStatus.UNVERIFIED.value
        db.commit()
        db.refresh(finding)
        return finding
    except Exception as exc:
        scan_job.status = ScanJobStatus.FAILED.value
        scan_job.error_message = f"Strix validation failed: {exc}"[:1000]
        finding.validation_status = ValidationStatus.UNVERIFIED.value
        if finding.ticket is not None:
            db.add(
                AuditLog(
                    ticket_id=finding.ticket.id,
                    actor_id=scan_job.authorized_by_user_id or scan_job.user_id,
                    action="VALIDATION_FAILED",
                    state_before={"validation_status": ValidationStatus.VALIDATING.value},
                    state_after={
                        "validation_status": ValidationStatus.UNVERIFIED.value,
                        "error": scan_job.error_message,
                        "scan_job_id": str(scan_job.id),
                    },
                )
            )
        db.commit()
        db.refresh(finding)
        return finding

    strix_artifact = _locate_strix_report(run_dir)
    allowed_codes = {0, 2} if strix_artifact is not None else {0}
    if proc.returncode not in allowed_codes:
        err_detail = (
            proc.stderr or proc.stdout or f"Strix exited with code {proc.returncode}"
        ).strip()
        scan_job.status = ScanJobStatus.FAILED.value
        scan_job.error_message = err_detail[:1000]
        finding.validation_status = ValidationStatus.UNVERIFIED.value
        if finding.ticket is not None:
            db.add(
                AuditLog(
                    ticket_id=finding.ticket.id,
                    actor_id=scan_job.authorized_by_user_id or scan_job.user_id,
                    action="VALIDATION_FAILED",
                    state_before={"validation_status": ValidationStatus.VALIDATING.value},
                    state_after={
                        "validation_status": ValidationStatus.UNVERIFIED.value,
                        "error": scan_job.error_message,
                        "scan_job_id": str(scan_job.id),
                    },
                )
            )
        db.commit()
        db.refresh(finding)
        return finding

    if strix_artifact is not None and strix_artifact.exists():
        raw_bytes = strix_artifact.read_bytes()
        output_path.write_bytes(raw_bytes)
    else:
        raw_bytes = json.dumps({"target": target_url, "findings": []}).encode("utf-8")
        output_path.write_bytes(raw_bytes)

    parse_result = parse_scan_report(ScannerType.STRIX.value, raw_bytes)
    verdict, matched = evaluate_strix_validation_verdict(finding, parse_result.findings)
    now = datetime.now(timezone.utc)

    if verdict == ValidationStatus.VALIDATED_EXPLOITABLE and matched is not None:
        finding.validation_status = ValidationStatus.VALIDATED_EXPLOITABLE.value
        finding.confidence = FindingConfidence.CONFIRMED.value
        finding.validation_evidence = {
            "verdict": ValidationStatus.VALIDATED_EXPLOITABLE.value,
            "summary": (
                f"Strix actively reproduced and confirmed exploitability ({matched.title})."
            ),
            "poc_evidence": matched.evidence or matched.description,
            "matched_title": matched.title,
            "matched_cwe": matched.cwe_id,
            "matched_endpoint": matched.endpoint_url or target_url,
            "target_url": target_url,
            "scan_job_id": str(scan_job.id),
            "validated_at": now.isoformat(),
            "triage_suggestion": (
                "Confirmed exploitable by active PoC — prioritize immediate remediation."
            ),
        }
    else:
        finding.validation_status = ValidationStatus.LIKELY_FALSE_POSITIVE.value
        finding.validation_evidence = {
            "verdict": ValidationStatus.LIKELY_FALSE_POSITIVE.value,
            "summary": (
                "Strix active validation did not reproduce an exploitable condition on the target endpoint."
            ),
            "poc_evidence": None,
            "matched_title": None,
            "matched_cwe": None,
            "matched_endpoint": target_url,
            "target_url": target_url,
            "scan_job_id": str(scan_job.id),
            "validated_at": now.isoformat(),
            "triage_suggestion": (
                "Suggested triage action: review original scanner evidence and consider downgrading "
                "or marking ACCEPTED_RISK if compensating controls prevent exploitation."
            ),
        }

    scan_job.status = ScanJobStatus.COMPLETED.value
    scan_job.total_findings = len(parse_result.findings)

    if finding.ticket is not None:
        db.add(
            AuditLog(
                ticket_id=finding.ticket.id,
                actor_id=scan_job.authorized_by_user_id or scan_job.user_id,
                action="VALIDATION_COMPLETED",
                state_before={"validation_status": ValidationStatus.VALIDATING.value},
                state_after={
                    "validation_status": finding.validation_status,
                    "target_url": target_url,
                    "scan_job_id": str(scan_job.id),
                    "matched_title": (finding.validation_evidence or {}).get("matched_title"),
                },
            )
        )

    db.commit()
    db.refresh(finding)
    return finding


@celery_app.task(name="app.tasks.ingestion_tasks.validate_finding_with_strix_task")
def validate_finding_with_strix_task(
    finding_id: str,
    scan_job_id: str,
    target_url: str,
) -> dict[str, Any]:
    """Celery task on scans_heavy executing targeted Strix exploit validation for a single finding."""
    with SessionLocal() as db:
        finding = execute_strix_finding_validation(
            db,
            finding_id=UUID(finding_id),
            scan_job_id=UUID(scan_job_id),
            target_url=target_url,
        )
        return {
            "finding_id": str(finding.id),
            "validation_status": finding.validation_status,
        }
