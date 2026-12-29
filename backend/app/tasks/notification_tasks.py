import hashlib
import hmac
import html
import json
import logging
import smtplib
import ssl
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Optional
from uuid import UUID

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.core.celery_app import celery_app
from app.core.config import get_settings
from app.core.scoping import is_scoped_developer
from app.db.models import (
    AuditLog,
    ExceptionStatus,
    FindingStatus,
    RemediationTicket,
    ReportJob,
    ReportJobStatus,
    ScanFinding,
    User,
    WebhookIntegration,
)
from app.db.session import SessionLocal
from app.services.report_generator import (
    build_report_data,
    generate_csv_report,
    generate_pdf_report,
)
from app.services.risk_engine import compute_sla_due_date

logger = logging.getLogger(__name__)

ACTIVE_TICKET_STATUSES = (
    FindingStatus.OPEN.value,
    FindingStatus.IN_PROGRESS.value,
    FindingStatus.UNDER_VERIFICATION.value,
)


def build_remediation_email_bodies(
    *,
    event_type: str,
    cve_id: str,
    hostname: str,
    calculated_risk: float,
    severity_label: str,
    sla_due_date: str,
    title: Optional[str] = None,
    assignee_name: Optional[str] = None,
) -> tuple[str, str, str]:
    """Construct subject, plain-text, and HTML remediation notification content."""
    subject = f"[AVMRPS {severity_label.upper()}] {cve_id} on {hostname} (Risk {calculated_risk:.2f})"
    reason = (
        f"Ticket assigned to {assignee_name}"
        if event_type == "TICKET_ASSIGNED" and assignee_name
        else "Critical vulnerability detected"
    )
    summary_title = title or cve_id

    text_body = (
        f"AVMRPS Security Remediation Notice\n"
        f"==================================\n"
        f"Trigger: {reason}\n"
        f"CVE ID: {cve_id}\n"
        f"Advisory: {summary_title}\n"
        f"Asset Hostname: {hostname}\n"
        f"Severity / Risk Score: {severity_label} ({calculated_risk:.2f})\n"
        f"SLA Deadline (UTC): {sla_due_date}\n\n"
        f"Step-by-Step Remediation Instructions:\n"
        f"1. Inspect the affected package or service on '{hostname}' and confirm exposure.\n"
        f"2. Apply the vendor security patch or rebuild the container from an updated base image.\n"
        f"3. Validate service availability and move the AVMRPS ticket to IN_PROGRESS / UNDER_VERIFICATION.\n"
        f"4. Run a follow-up scan and upload it to AVMRPS to automatically verify remediation.\n"
        f"5. If patching is blocked by dependencies, document compensating controls for SecOps review.\n"
    )

    esc_reason = html.escape(reason)
    esc_cve = html.escape(cve_id)
    esc_title = html.escape(summary_title)
    esc_host = html.escape(hostname)
    esc_sev = html.escape(severity_label)
    esc_sla = html.escape(sla_due_date)

    html_body = f"""\
<!doctype html>
<html lang="en">
  <body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background:#0b1013; color:#e4e4e7; padding:24px;">
    <div style="max-width:620px; margin:0 auto; background:#12181c; border:1px solid #27272a; border-radius:12px; padding:24px;">
      <p style="margin:0; font-family:monospace; font-size:11px; letter-spacing:0.08em; color:#34d399; text-transform:uppercase;">
        AVMRPS // REMEDIATION DISPATCH
      </p>
      <h2 style="margin:8px 0 16px; color:#fafafa;">{esc_cve} on {esc_host}</h2>
      <p style="margin:0 0 16px; color:#d4d4d8; font-size:14px;">{esc_reason}: <strong>{esc_title}</strong></p>
      <table style="width:100%; border-collapse:collapse; margin-bottom:20px; font-size:13px;">
        <tr>
          <td style="padding:8px 10px; border:1px solid #27272a; color:#a1a1aa;">CVE ID</td>
          <td style="padding:8px 10px; border:1px solid #27272a; font-family:monospace; color:#34d399;">{esc_cve}</td>
        </tr>
        <tr>
          <td style="padding:8px 10px; border:1px solid #27272a; color:#a1a1aa;">Asset Hostname</td>
          <td style="padding:8px 10px; border:1px solid #27272a; color:#fafafa;">{esc_host}</td>
        </tr>
        <tr>
          <td style="padding:8px 10px; border:1px solid #27272a; color:#a1a1aa;">Calculated Risk Score</td>
          <td style="padding:8px 10px; border:1px solid #27272a; font-family:monospace; color:#fda4af;">{esc_sev} ({calculated_risk:.2f})</td>
        </tr>
        <tr>
          <td style="padding:8px 10px; border:1px solid #27272a; color:#a1a1aa;">SLA Deadline (UTC)</td>
          <td style="padding:8px 10px; border:1px solid #27272a; font-family:monospace; color:#fcd34d;">{esc_sla}</td>
        </tr>
      </table>
      <h3 style="margin:0 0 10px; font-size:14px; color:#fafafa;">Step-by-Step Remediation Instructions</h3>
      <ol style="margin:0; padding-left:20px; color:#d4d4d8; font-size:13px; line-height:1.6;">
        <li>Inspect the affected package or service on <code>{esc_host}</code> and confirm exposure.</li>
        <li>Apply the vendor security patch or rebuild the container image with an updated base tag.</li>
        <li>Update the ticket status to <code>IN_PROGRESS</code> and then <code>UNDER_VERIFICATION</code>.</li>
        <li>Execute a follow-up vulnerability scan and upload it to AVMRPS for automatic closure.</li>
        <li>If immediate patching is not possible, document compensating controls for SecOps review.</li>
      </ol>
    </div>
  </body>
</html>
"""
    return subject, text_body, html_body


def send_email_smtp(
    recipient: str,
    subject: str,
    text_body: str,
    html_body: str,
    attachment_bytes: Optional[bytes] = None,
    attachment_filename: Optional[str] = None,
    attachment_maintype: str = "application",
    attachment_subtype: str = "pdf",
) -> bool:
    """Send an authenticated STARTTLS SMTP email (with optional attachment) and graceful fallback."""
    settings = get_settings()
    if not recipient or not settings.SMTP_HOST:
        logger.info(
            "Skipping SMTP delivery (recipient=%s, smtp_configured=%s)",
            recipient or "<none>",
            bool(settings.SMTP_HOST),
        )
        return False

    sender = settings.SMTP_FROM or settings.SMTP_USER or "avmrps@localhost"
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = recipient
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")
    if attachment_bytes is not None and attachment_filename:
        msg.add_attachment(
            attachment_bytes,
            maintype=attachment_maintype,
            subtype=attachment_subtype,
            filename=attachment_filename,
        )

    try:
        with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=15) as server:
            server.ehlo()
            if settings.SMTP_TLS:
                server.starttls(context=ssl.create_default_context())
                server.ehlo()
            if settings.SMTP_USER and settings.SMTP_PASSWORD:
                server.login(settings.SMTP_USER, settings.SMTP_PASSWORD)
            server.send_message(msg)
        logger.info("SMTP remediation email delivered to %s (%s)", recipient, subject)
        return True
    except Exception as exc:
        logger.warning(
            "SMTP delivery failed for %s (%s), continuing gracefully: %s",
            recipient,
            subject,
            exc,
        )
        return False


@celery_app.task(name="app.tasks.notification_tasks.send_remediation_email_task")
def send_remediation_email_task(
    recipient: str,
    event_type: str,
    cve_id: str,
    hostname: str,
    calculated_risk: float,
    severity_label: str,
    sla_due_date: str,
    title: Optional[str] = None,
    assignee_name: Optional[str] = None,
) -> dict:
    """Celery background task to send remediation email via configured SMTP."""
    subject, text_body, html_body = build_remediation_email_bodies(
        event_type=event_type,
        cve_id=cve_id,
        hostname=hostname,
        calculated_risk=calculated_risk,
        severity_label=severity_label,
        sla_due_date=sla_due_date,
        title=title,
        assignee_name=assignee_name,
    )
    delivered = send_email_smtp(recipient, subject, text_body, html_body)
    return {"recipient": recipient, "cve_id": cve_id, "delivered": delivered}


def build_critical_batch_email_bodies(
    *,
    hostname: str,
    findings_summary: list[dict],
) -> tuple[str, str, str]:
    """Build consolidated Critical alert email when multiple Critical CVEs appear in one scan."""
    top = findings_summary[0]
    count = len(findings_summary)
    subject = (
        f"[AVMRPS CRITICAL] {count} Critical CVEs on {hostname} "
        f"(Top: {top['cve_id']} · Risk {top['calculated_risk']:.2f})"
    )

    lines = [
        "AVMRPS Security Remediation Notice (Consolidated Scan Alert)",
        "==============================================================",
        f"Asset Hostname: {hostname}",
        f"Critical Findings Detected: {count}",
        "",
        "Top Prioritized Findings:",
    ]
    rows_html = []
    for item in findings_summary[:15]:
        lines.append(
            f"- {item['cve_id']} | Risk: {item['calculated_risk']:.2f} | "
            f"SLA Due (UTC): {item['sla_due_date']} | {item.get('title') or item['cve_id']}"
        )
        rows_html.append(
            f"<tr>"
            f"<td style='padding:6px 8px; border:1px solid #27272a; font-family:monospace; color:#34d399;'>{html.escape(item['cve_id'])}</td>"
            f"<td style='padding:6px 8px; border:1px solid #27272a; font-family:monospace; color:#fda4af;'>{item['calculated_risk']:.2f}</td>"
            f"<td style='padding:6px 8px; border:1px solid #27272a; font-family:monospace; color:#fcd34d;'>{html.escape(item['sla_due_date'])}</td>"
            f"</tr>"
        )
    if count > 15:
        lines.append(f"...and {count - 15} additional Critical findings in AVMRPS.")

    lines.extend(
        [
            "",
            "Step-by-Step Remediation Instructions:",
            f"1. Inspect vulnerable packages on '{hostname}' and prioritize CVEs flagged with KEV/high EPSS.",
            "2. Upgrade the base container image or apply vendor security patches.",
            "3. Update assigned AVMRPS tickets to IN_PROGRESS and UNDER_VERIFICATION.",
            "4. Run a follow-up Trivy/scanner check and upload to AVMRPS to auto-verify fixes.",
        ]
    )

    esc_host = html.escape(hostname)
    extra_note = (
        f"<p style='font-size:12px; color:#a1a1aa;'>Showing top 15 of {count} Critical findings. Review the full prioritized queue in AVMRPS.</p>"
        if count > 15
        else ""
    )
    html_body = f"""\
<!doctype html>
<html lang="en">
  <body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background:#0b1013; color:#e4e4e7; padding:24px;">
    <div style="max-width:660px; margin:0 auto; background:#12181c; border:1px solid #27272a; border-radius:12px; padding:24px;">
      <p style="margin:0; font-family:monospace; font-size:11px; letter-spacing:0.08em; color:#34d399; text-transform:uppercase;">
        AVMRPS // CRITICAL SCAN ALERT
      </p>
      <h2 style="margin:8px 0 12px; color:#fafafa;">{count} Critical Vulnerabilities on {esc_host}</h2>
      <p style="margin:0 0 16px; color:#d4d4d8; font-size:14px;">
        Top Risk: <strong style="color:#fda4af;">{html.escape(top['cve_id'])} ({top['calculated_risk']:.2f})</strong>
      </p>
      <table style="width:100%; border-collapse:collapse; margin-bottom:16px; font-size:12px;">
        <thead>
          <tr style="background:#0b1013; color:#a1a1aa; text-align:left;">
            <th style="padding:8px; border:1px solid #27272a;">CVE ID</th>
            <th style="padding:8px; border:1px solid #27272a;">Risk Score</th>
            <th style="padding:8px; border:1px solid #27272a;">SLA Deadline (UTC)</th>
          </tr>
        </thead>
        <tbody>{''.join(rows_html)}</tbody>
      </table>
      {extra_note}
      <h3 style="margin:12px 0 8px; font-size:14px; color:#fafafa;">Step-by-Step Remediation Instructions</h3>
      <ol style="margin:0; padding-left:20px; color:#d4d4d8; font-size:13px; line-height:1.6;">
        <li>Inspect vulnerable packages on <code>{esc_host}</code> and prioritize active KEV/high-EPSS CVEs.</li>
        <li>Upgrade the base container image or apply vendor patches.</li>
        <li>Track remediation status in AVMRPS (<code>IN_PROGRESS</code> → <code>UNDER_VERIFICATION</code>).</li>
        <li>Upload a patched rescan to automatically verify and close remediated findings.</li>
      </ol>
    </div>
  </body>
</html>
"""
    return subject, "\n".join(lines), html_body


@celery_app.task(name="app.tasks.notification_tasks.send_critical_batch_email_task")
def send_critical_batch_email_task(
    recipient: str,
    hostname: str,
    findings_summary: list[dict],
) -> dict:
    """Celery task sending one consolidated Critical remediation email per asset per scan."""
    subject, text_body, html_body = build_critical_batch_email_bodies(
        hostname=hostname,
        findings_summary=findings_summary,
    )
    delivered = send_email_smtp(recipient, subject, text_body, html_body)
    return {"recipient": recipient, "hostname": hostname, "count": len(findings_summary), "delivered": delivered}


def dispatch_critical_batch_email(
    *,
    recipient: Optional[str],
    hostname: str,
    findings_summary: list[dict],
) -> None:
    if not recipient or not findings_summary:
        return
    try:
        send_critical_batch_email_task.delay(
            recipient=recipient,
            hostname=hostname,
            findings_summary=findings_summary,
        )
    except Exception as exc:
        logger.warning(
            "Failed to enqueue consolidated Critical email for %s (%s): %s",
            hostname,
            recipient,
            exc,
        )


def dispatch_remediation_email(
    *,
    recipient: Optional[str],
    event_type: str,
    cve_id: str,
    hostname: str,
    calculated_risk: float,
    severity_label: str,
    sla_due_date: datetime,
    title: Optional[str] = None,
    assignee_name: Optional[str] = None,
) -> None:
    """Queue a remediation email task if recipient is present (never raises on broker error)."""
    if not recipient:
        return
    if sla_due_date.tzinfo is None:
        sla_due_date = sla_due_date.replace(tzinfo=timezone.utc)
    try:
        send_remediation_email_task.delay(
            recipient=recipient,
            event_type=event_type,
            cve_id=cve_id,
            hostname=hostname,
            calculated_risk=calculated_risk,
            severity_label=severity_label,
            sla_due_date=sla_due_date.isoformat(),
            title=title,
            assignee_name=assignee_name,
        )
    except Exception as exc:
        logger.warning(
            "Failed to enqueue remediation email for %s (%s): %s",
            cve_id,
            recipient,
            exc,
        )


def find_overdue_tickets(
    db: Session,
    reference_time: Optional[datetime] = None,
) -> list[dict]:
    """Identify open remediation tickets whose SLA deadline has elapsed."""
    now = reference_time or datetime.now(timezone.utc)
    tickets = db.scalars(
        select(RemediationTicket)
        .options(
            joinedload(RemediationTicket.finding).joinedload(ScanFinding.asset),
            joinedload(RemediationTicket.finding).joinedload(ScanFinding.vulnerability),
        )
        .where(
            RemediationTicket.status.in_(ACTIVE_TICKET_STATUSES),
            RemediationTicket.sla_due_date < now,
        )
        .order_by(RemediationTicket.sla_due_date.asc())
    ).all()

    alerts: list[dict] = []
    for ticket in tickets:
        due = ticket.sla_due_date
        if due.tzinfo is None:
            due = due.replace(tzinfo=timezone.utc)
        hours_overdue = round((now - due).total_seconds() / 3600.0, 1)
        finding = ticket.finding
        alerts.append(
            {
                "ticket_id": str(ticket.id),
                "finding_id": str(finding.id),
                "cve_id": finding.vulnerability.cve_id,
                "hostname": finding.asset.hostname,
                "severity_label": finding.severity_label,
                "calculated_risk": finding.calculated_risk,
                "sla_due_date": due.isoformat(),
                "hours_overdue": hours_overdue,
            }
        )
    return alerts


@celery_app.task(name="app.tasks.notification_tasks.check_overdue_slas_task")
def check_overdue_slas_task() -> dict:
    """Periodic worker task evaluating overdue remediation SLAs."""
    with SessionLocal() as db:
        alerts = find_overdue_tickets(db)
        if alerts:
            logger.warning("Detected %d overdue remediation SLA ticket(s)", len(alerts))
            dispatch_webhook_event(
                "SLA_BREACHED",
                {
                    "overdue_count": len(alerts),
                    "alerts": alerts[:10],
                },
            )
        return {"overdue_count": len(alerts), "alerts": alerts}


def execute_send_report_email(
    db: Session,
    *,
    sender_user_id: Optional[UUID],
    recipient_email: str,
    recipient_name: Optional[str] = None,
    asset_id: Optional[UUID] = None,
    scan_job_id: Optional[UUID] = None,
    environment: Optional[str] = None,
    project_name: Optional[str] = None,
    severity: str = "ALL",
    status: str = "ALL",
    report_format: str = "pdf",
    custom_message: Optional[str] = None,
) -> dict:
    """Generate a PDF/CSV report, email it via STARTTLS SMTP, and log REPORT_SENT."""
    prepared_by = "AVMRPS Security Operations"
    if sender_user_id is not None:
        sender = db.scalar(select(User).where(User.id == sender_user_id))
        if sender is not None:
            prepared_by = f"{sender.full_name} ({sender.email})"

    report = build_report_data(
        db,
        asset_id=asset_id,
        scan_job_id=scan_job_id,
        environment=environment,
        project_name=project_name,
        severity=severity,
        status=status,
        prepared_by=prepared_by,
    )
    fmt = report_format.lower()
    stamp = report.generated_at.strftime("%Y%m%d-%H%M")
    if fmt == "csv":
        payload_bytes = generate_csv_report(report)
        filename = f"avmrps-report-{stamp}.csv"
        maintype, subtype = "text", "csv"
    else:
        payload_bytes = generate_pdf_report(report)
        filename = f"avmrps-report-{stamp}.pdf"
        maintype, subtype = "application", "pdf"

    greeting = f"Hello {recipient_name}," if recipient_name else "Hello,"
    note_section = f"\nNote from SecOps:\n{custom_message.strip()}\n" if custom_message else ""
    subject = f"[AVMRPS Report] {report.asset_label} — {report.total_findings} Finding(s)"
    text_body = (
        f"{greeting}\n\n"
        f"Attached is your AVMRPS vulnerability & remediation report ({fmt.upper()}).\n"
        f"Scope: {report.asset_label} | {report.scan_job_label}\n"
        f"Filters: Severity={report.severity_filter}, Status={report.status_filter}\n"
        f"Summary: Total={report.total_findings}, Critical={report.critical_count}, "
        f"High={report.high_count}, Medium={report.medium_count}, Low={report.low_count}, "
        f"SLA Compliance={report.sla_compliance_pct:.1f}%\n"
        f"{note_section}\n"
        f"Please review the attached report and remediate findings within their assigned SLAs.\n"
    )
    esc_note = (
        f"<div style='margin:14px 0; padding:12px; border-left:3px solid #10b981; background:#0b1013; color:#e4e4e7;'>"
        f"<strong>Note from SecOps:</strong><br/>{html.escape(custom_message.strip())}</div>"
        if custom_message
        else ""
    )
    html_body = f"""\
<!doctype html>
<html lang="en">
  <body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background:#0b1013; color:#e4e4e7; padding:24px;">
    <div style="max-width:620px; margin:0 auto; background:#12181c; border:1px solid #27272a; border-radius:12px; padding:24px;">
      <p style="margin:0; font-family:monospace; font-size:11px; letter-spacing:0.08em; color:#34d399; text-transform:uppercase;">
        AVMRPS // VULNERABILITY REPORT
      </p>
      <h2 style="margin:8px 0 12px; color:#fafafa;">{html.escape(report.asset_label)}</h2>
      <p style="margin:0 0 14px; font-size:13px; color:#d4d4d8;">
        {html.escape(greeting)} Attached is your <strong>{fmt.upper()}</strong> vulnerability &amp; remediation report
        for <strong>{html.escape(report.scan_job_label)}</strong>.
      </p>
      {esc_note}
      <table style="width:100%; border-collapse:collapse; font-size:13px; margin-top:12px;">
        <tr>
          <td style="padding:8px; border:1px solid #27272a; color:#a1a1aa;">Total / Critical / High</td>
          <td style="padding:8px; border:1px solid #27272a; font-family:monospace; color:#fafafa;">{report.total_findings} / {report.critical_count} / {report.high_count}</td>
        </tr>
        <tr>
          <td style="padding:8px; border:1px solid #27272a; color:#a1a1aa;">Average Risk Score</td>
          <td style="padding:8px; border:1px solid #27272a; font-family:monospace; color:#34d399;">{report.average_risk_score:.2f}</td>
        </tr>
        <tr>
          <td style="padding:8px; border:1px solid #27272a; color:#a1a1aa;">SLA Compliance</td>
          <td style="padding:8px; border:1px solid #27272a; font-family:monospace; color:#fcd34d;">{report.sla_compliance_pct:.1f}%</td>
        </tr>
      </table>
    </div>
  </body>
</html>
"""

    delivered = send_email_smtp(
        recipient=recipient_email,
        subject=subject,
        text_body=text_body,
        html_body=html_body,
        attachment_bytes=payload_bytes,
        attachment_filename=filename,
        attachment_maintype=maintype,
        attachment_subtype=subtype,
    )

    db.add(
        AuditLog(
            ticket_id=None,
            actor_id=sender_user_id,
            action="REPORT_SENT",
            state_before=None,
            state_after={
                "recipient_email": recipient_email,
                "recipient_name": recipient_name,
                "format": fmt,
                "asset_id": str(asset_id) if asset_id else None,
                "asset_label": report.asset_label,
                "scan_job_id": str(scan_job_id) if scan_job_id else None,
                "severity": report.severity_filter,
                "status": report.status_filter,
                "total_findings": report.total_findings,
                "delivered": delivered,
                "custom_message": custom_message.strip() if custom_message else None,
            },
        )
    )
    db.commit()

    return {
        "recipient_email": recipient_email,
        "format": fmt,
        "total_findings": report.total_findings,
        "delivered": delivered,
    }


@celery_app.task(name="app.tasks.notification_tasks.send_report_email_task")
def send_report_email_task(
    sender_user_id: Optional[str],
    recipient_email: str,
    recipient_name: Optional[str] = None,
    asset_id: Optional[str] = None,
    scan_job_id: Optional[str] = None,
    environment: Optional[str] = None,
    project_name: Optional[str] = None,
    severity: str = "ALL",
    status: str = "ALL",
    report_format: str = "pdf",
    custom_message: Optional[str] = None,
) -> dict:
    """Celery task generating and emailing a PDF/CSV report."""
    with SessionLocal() as db:
        return execute_send_report_email(
            db,
            sender_user_id=UUID(sender_user_id) if sender_user_id else None,
            recipient_email=recipient_email,
            recipient_name=recipient_name,
            asset_id=UUID(asset_id) if asset_id else None,
            scan_job_id=UUID(scan_job_id) if scan_job_id else None,
            environment=environment,
            project_name=project_name,
            severity=severity,
            status=status,
            report_format=report_format,
            custom_message=custom_message,
        )


def dispatch_report_email(
    *,
    sender_user_id: UUID,
    recipient_email: str,
    recipient_name: Optional[str] = None,
    asset_id: Optional[UUID] = None,
    scan_job_id: Optional[UUID] = None,
    environment: Optional[str] = None,
    project_name: Optional[str] = None,
    severity: str = "ALL",
    status: str = "ALL",
    report_format: str = "pdf",
    custom_message: Optional[str] = None,
) -> None:
    send_report_email_task.delay(
        sender_user_id=str(sender_user_id),
        recipient_email=recipient_email,
        recipient_name=recipient_name,
        asset_id=str(asset_id) if asset_id else None,
        scan_job_id=str(scan_job_id) if scan_job_id else None,
        environment=environment,
        project_name=project_name,
        severity=severity,
        status=status,
        report_format=report_format,
        custom_message=custom_message,
    )


def execute_generate_report_job(db: Session, report_job_id: UUID) -> dict:
    """Generate a PDF/CSV report artifact on disk for an async ReportJob."""
    job = db.scalar(
        select(ReportJob)
        .options(joinedload(ReportJob.requester))
        .where(ReportJob.id == report_job_id)
    )
    if job is None:
        return {"report_job_id": str(report_job_id), "status": "NOT_FOUND"}

    job.status = ReportJobStatus.GENERATING.value
    job.error_message = None
    db.commit()

    try:
        filters = job.filters or {}
        asset_id = UUID(filters["asset_id"]) if filters.get("asset_id") else None
        scan_job_id = UUID(filters["scan_job_id"]) if filters.get("scan_job_id") else None
        environment = filters.get("environment") or None
        project_name = filters.get("project_name") or None
        severity = str(filters.get("severity") or "ALL")
        status_filter = str(filters.get("status") or "ALL")

        requester = job.requester
        prepared_by = (
            f"{requester.full_name} ({requester.email})"
            if requester is not None
            else "AVMRPS Security Operations"
        )
        scoped_user_id = (
            requester.id
            if requester is not None and is_scoped_developer(requester)
            else None
        )

        report = build_report_data(
            db,
            asset_id=asset_id,
            scan_job_id=scan_job_id,
            environment=environment,
            project_name=project_name,
            severity=severity,
            status=status_filter,
            scoped_user_id=scoped_user_id,
            prepared_by=prepared_by,
        )

        fmt = (job.format or "pdf").lower()
        stamp = report.generated_at.strftime("%Y%m%d-%H%M")
        if fmt == "csv":
            payload_bytes = generate_csv_report(report)
            ext = "csv"
        else:
            payload_bytes = generate_pdf_report(report)
            ext = "pdf"

        settings = get_settings()
        reports_dir = Path(settings.UPLOAD_DIR) / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        out_path = reports_dir / f"avmrps-report-{stamp}-{str(job.id)[:8]}.{ext}"
        out_path.write_bytes(payload_bytes)

        job.status = ReportJobStatus.READY.value
        job.file_path = str(out_path)
        job.finished_at = datetime.now(timezone.utc)
        job.error_message = None
        db.commit()

        return {
            "report_job_id": str(job.id),
            "status": job.status,
            "file_path": job.file_path,
            "total_findings": report.total_findings,
        }
    except Exception as exc:
        logger.exception("Async report generation failed for job %s", report_job_id)
        job.status = ReportJobStatus.FAILED.value
        job.error_message = str(exc)[:1000]
        job.finished_at = datetime.now(timezone.utc)
        db.commit()
        return {
            "report_job_id": str(job.id),
            "status": job.status,
            "error_message": job.error_message,
        }


@celery_app.task(name="app.tasks.notification_tasks.generate_pdf_report_task")
def generate_pdf_report_task(report_job_id: str) -> dict:
    """Celery task executing async 6-section PDF/CSV report generation on scans_fast."""
    with SessionLocal() as db:
        return execute_generate_report_job(db, UUID(report_job_id))


def dispatch_report_generation(report_job_id: UUID) -> None:
    """Queue generate_pdf_report_task onto scans_fast."""
    generate_pdf_report_task.delay(str(report_job_id))


def build_comment_notification_email_bodies(
    *,
    cve_id: str,
    hostname: str,
    author_name: str,
    author_role: str,
    reason: str,
    comment_body: str,
    attachment_count: int = 0,
    recipient_name: Optional[str] = None,
) -> tuple[str, str, str]:
    """Construct subject, plain-text, and HTML bodies for finding conversation alerts."""
    subject = f"[AVMRPS Collaboration] {author_name} commented on {cve_id} ({hostname})"
    greeting = f"Hello {recipient_name}," if recipient_name else "Hello,"
    preview = comment_body.strip()
    if len(preview) > 1200:
        preview = preview[:1197] + "..."
    attach_line = (
        f"\nAttachments included: {attachment_count} file(s) (download inside AVMRPS)."
        if attachment_count > 0
        else ""
    )

    text_body = (
        f"{greeting}\n\n"
        f"{reason}.\n\n"
        f"Vulnerability: {cve_id}\n"
        f"Asset: {hostname}\n"
        f"Author: {author_name} ({author_role})\n\n"
        f"Message:\n"
        f"{preview}\n"
        f"{attach_line}\n\n"
        f"Open AVMRPS to review the full thread and reply.\n"
    )

    esc_greeting = html.escape(greeting)
    esc_reason = html.escape(reason)
    esc_cve = html.escape(cve_id)
    esc_host = html.escape(hostname)
    esc_author = html.escape(author_name)
    esc_role = html.escape(author_role)
    esc_preview = html.escape(preview).replace("\n", "<br/>")
    attach_html = (
        f'<p style="margin:12px 0 0; font-family:monospace; font-size:12px; color:#34d399;">'
        f"Attachments: {attachment_count} file(s) available in AVMRPS.</p>"
        if attachment_count > 0
        else ""
    )

    html_body = f"""\
<!doctype html>
<html lang="en">
  <body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background:#0b1013; color:#e4e4e7; padding:24px;">
    <div style="max-width:620px; margin:0 auto; background:#12181c; border:1px solid #27272a; border-radius:12px; padding:24px;">
      <p style="margin:0; font-family:monospace; font-size:11px; letter-spacing:0.08em; color:#34d399; text-transform:uppercase;">
        AVMRPS // FINDING CONVERSATION
      </p>
      <h2 style="margin:8px 0 12px; color:#fafafa;">{esc_cve} on {esc_host}</h2>
      <p style="margin:0 0 14px; color:#d4d4d8; font-size:14px;">{esc_greeting} {esc_reason}.</p>
      <div style="background:#0d1215; border:1px solid #27272a; border-radius:8px; padding:14px;">
        <p style="margin:0 0 8px; font-size:12px; color:#a1a1aa;">
          <strong style="color:#fafafa;">{esc_author}</strong> &middot;
          <span style="font-family:monospace; color:#34d399;">{esc_role}</span>
        </p>
        <p style="margin:0; color:#e4e4e7; font-size:13px; line-height:1.6;">{esc_preview}</p>
        {attach_html}
      </div>
      <p style="margin:16px 0 0; color:#a1a1aa; font-size:12px;">
        Sign in to AVMRPS to inspect evidence, download attachments, and reply.
      </p>
    </div>
  </body>
</html>
"""
    return subject, text_body, html_body


@celery_app.task(name="app.tasks.notification_tasks.send_comment_notification_email_task")
def send_comment_notification_email_task(
    recipient: str,
    cve_id: str,
    hostname: str,
    author_name: str,
    author_role: str,
    reason: str,
    comment_body: str,
    attachment_count: int = 0,
    recipient_name: Optional[str] = None,
) -> dict:
    """Send an asynchronous SMTP notification for a finding comment or @mention."""
    subject, text_body, html_body = build_comment_notification_email_bodies(
        cve_id=cve_id,
        hostname=hostname,
        author_name=author_name,
        author_role=author_role,
        reason=reason,
        comment_body=comment_body,
        attachment_count=attachment_count,
        recipient_name=recipient_name,
    )
    delivered = send_email_smtp(recipient, subject, text_body, html_body)
    return {
        "recipient": recipient,
        "cve_id": cve_id,
        "delivered": delivered,
    }


def dispatch_comment_notification_email(
    *,
    recipient: str,
    cve_id: str,
    hostname: str,
    author_name: str,
    author_role: str,
    reason: str,
    comment_body: str,
    attachment_count: int = 0,
    recipient_name: Optional[str] = None,
) -> None:
    send_comment_notification_email_task.delay(
        recipient=recipient,
        cve_id=cve_id,
        hostname=hostname,
        author_name=author_name,
        author_role=author_role,
        reason=reason,
        comment_body=comment_body,
        attachment_count=attachment_count,
        recipient_name=recipient_name,
    )


def build_password_reset_email_bodies(
    *,
    recipient_name: Optional[str],
    reset_url: str,
    expires_minutes: int = 30,
    initiated_by: Optional[str] = None,
) -> tuple[str, str, str]:
    """Construct subject, plain-text, and Dark Electric Blue HTML bodies for password reset emails."""
    subject = "[AVMRPS Security] Reset Your Account Password"
    greeting = f"Hello {recipient_name}," if recipient_name else "Hello,"
    context_line = (
        f"An AVMRPS administrator ({initiated_by}) initiated a password reset for your account."
        if initiated_by
        else "We received a request to reset the password for your AVMRPS account."
    )

    text_body = (
        f"{greeting}\n\n"
        f"{context_line}\n\n"
        f"Use the link below to set a new password (expires in {expires_minutes} minutes):\n"
        f"{reset_url}\n\n"
        f"If you did not request this password reset, you can safely ignore this email — your password will remain unchanged.\n"
    )

    esc_greeting = html.escape(greeting)
    esc_context = html.escape(context_line)
    esc_url = html.escape(reset_url, quote=True)

    html_body = f"""\
<!doctype html>
<html lang="en">
  <body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background:#0B0F19; color:#F1F5F9; padding:24px;">
    <div style="max-width:580px; margin:0 auto; background:#111827; border:1px solid #1E293B; border-radius:12px; padding:28px;">
      <p style="margin:0; font-family:monospace; font-size:11px; letter-spacing:0.08em; color:#3B82F6; text-transform:uppercase;">
        AVMRPS // ACCOUNT SECURITY
      </p>
      <h2 style="margin:10px 0 14px; color:#F1F5F9; font-size:20px;">Password Reset Request</h2>
      <p style="margin:0 0 12px; color:#94A3B8; font-size:14px; line-height:1.6;">{esc_greeting}</p>
      <p style="margin:0 0 22px; color:#F1F5F9; font-size:14px; line-height:1.6;">{esc_context}</p>
      <div style="margin:24px 0;">
        <a href="{esc_url}" style="display:inline-block; background:#3B82F6; color:#FFFFFF; text-decoration:none; font-weight:600; font-size:14px; padding:12px 22px; border-radius:8px;">
          Reset Password
        </a>
      </div>
      <p style="margin:0 0 8px; color:#94A3B8; font-size:12px;">
        Or copy and paste this link into your browser (expires in {expires_minutes} minutes):
      </p>
      <p style="margin:0 0 20px; padding:10px 12px; background:#0B0F19; border:1px solid #1E293B; border-radius:8px; font-family:monospace; font-size:12px; word-break:break-all; color:#93C5FD;">
        {esc_url}
      </p>
      <p style="margin:0; color:#64748B; font-size:12px; line-height:1.5;">
        If you did not request a password reset, you can safely ignore this email. This link can only be used once.
      </p>
    </div>
  </body>
</html>
"""
    return subject, text_body, html_body


@celery_app.task(name="app.tasks.notification_tasks.send_password_reset_email_task")
def send_password_reset_email_task(
    recipient: str,
    reset_url: str,
    recipient_name: Optional[str] = None,
    expires_minutes: int = 30,
    initiated_by: Optional[str] = None,
) -> dict:
    """Send password reset email via STARTTLS SMTP."""
    subject, text_body, html_body = build_password_reset_email_bodies(
        recipient_name=recipient_name,
        reset_url=reset_url,
        expires_minutes=expires_minutes,
        initiated_by=initiated_by,
    )
    delivered = send_email_smtp(recipient, subject, text_body, html_body)
    return {"recipient": recipient, "delivered": delivered}


def dispatch_password_reset_email(
    *,
    recipient: str,
    reset_url: str,
    recipient_name: Optional[str] = None,
    expires_minutes: int = 30,
    initiated_by: Optional[str] = None,
) -> None:
    try:
        send_password_reset_email_task.delay(
            recipient=recipient,
            reset_url=reset_url,
            recipient_name=recipient_name,
            expires_minutes=expires_minutes,
            initiated_by=initiated_by,
        )
    except Exception as exc:
        logger.warning("Failed to enqueue password reset email for %s: %s", recipient, exc)


def execute_expire_risk_exceptions(
    db: Session,
    *,
    reference_time: Optional[datetime] = None,
) -> list[dict[str, Any]]:
    """Transition expired ACCEPTED_RISK exceptions back to OPEN, log EXCEPTION_EXPIRED, and notify assignee."""
    now = reference_time or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)

    expired_findings = list(
        db.scalars(
            select(ScanFinding)
            .options(
                joinedload(ScanFinding.asset),
                joinedload(ScanFinding.vulnerability),
                joinedload(ScanFinding.ticket).joinedload(RemediationTicket.assigned_user),
            )
            .where(
                ScanFinding.status == FindingStatus.ACCEPTED_RISK.value,
                ScanFinding.exception_expires_at.is_not(None),
                ScanFinding.exception_expires_at <= now,
            )
        ).all()
    )

    reopened: list[dict[str, Any]] = []
    pending_emails: list[dict[str, Any]] = []

    for finding in expired_findings:
        ticket = finding.ticket
        prev_exp = finding.exception_expires_at
        state_before = {
            "finding_status": finding.status,
            "exception_status": finding.exception_status,
            "exception_expires_at": prev_exp.isoformat() if prev_exp else None,
        }

        finding.status = FindingStatus.OPEN.value
        finding.exception_status = ExceptionStatus.EXPIRED.value
        finding.resolved_at = None

        fresh_due = compute_sla_due_date(now, finding.calculated_risk)
        if ticket is not None:
            ticket.status = FindingStatus.OPEN.value
            ticket.closed_at = None
            ticket.sla_due_date = fresh_due

        db.add(
            AuditLog(
                ticket_id=ticket.id if ticket else None,
                actor_id=None,
                action="EXCEPTION_EXPIRED",
                state_before=state_before,
                state_after={
                    "finding_id": str(finding.id),
                    "finding_status": finding.status,
                    "exception_status": finding.exception_status,
                    "new_sla_due_date": fresh_due.isoformat(),
                    "expired_at": now.isoformat(),
                },
            )
        )

        assignee_email: Optional[str] = None
        assignee_name: Optional[str] = None
        if ticket and ticket.assigned_user and ticket.assigned_user.email:
            assignee_email = ticket.assigned_user.email
            assignee_name = ticket.assigned_user.full_name
        elif finding.exception_requested_by:
            req_user = db.scalar(select(User).where(User.id == finding.exception_requested_by))
            if req_user:
                assignee_email = req_user.email
                assignee_name = req_user.full_name
        if not assignee_email and finding.asset and finding.asset.owner_email:
            assignee_email = finding.asset.owner_email

        if assignee_email:
            pending_emails.append(
                {
                    "recipient": assignee_email,
                    "event_type": "EXCEPTION_EXPIRED",
                    "cve_id": finding.vulnerability.cve_id,
                    "hostname": finding.asset.hostname,
                    "calculated_risk": finding.calculated_risk,
                    "severity_label": finding.severity_label,
                    "sla_due_date": fresh_due,
                    "title": f"Risk Exception Expired: {finding.vulnerability.title}",
                    "assignee_name": assignee_name,
                }
            )

        reopened.append(
            {
                "finding_id": str(finding.id),
                "cve_id": finding.vulnerability.cve_id,
                "hostname": finding.asset.hostname,
                "notified": assignee_email,
            }
        )

    if reopened:
        db.commit()
        for item in pending_emails:
            dispatch_remediation_email(**item)

    return reopened


@celery_app.task(name="app.tasks.notification_tasks.expire_risk_exceptions_task")
def expire_risk_exceptions_task() -> dict[str, Any]:
    """Scheduled Celery task reopening findings whose time-bound ACCEPTED_RISK exceptions expired."""
    with SessionLocal() as db:
        reopened = execute_expire_risk_exceptions(db)
        if reopened:
            logger.info("Reopened %d expired ACCEPTED_RISK finding(s)", len(reopened))
        return {"expired_count": len(reopened), "reopened": reopened}


def _format_webhook_summary(event_type: str, data: dict[str, Any]) -> str:
    if event_type == "CRITICAL_FOUND":
        return (
            f"[AVMRPS CRITICAL] {data.get('count', 1)} Critical finding(s) detected on "
            f"{data.get('hostname', 'asset')} (Top: {data.get('cve_id', 'CVE')} · Risk {data.get('calculated_risk', 'N/A')})"
        )
    if event_type == "SLA_BREACHED":
        return f"[AVMRPS SLA BREACH] {data.get('overdue_count', 0)} remediation ticket(s) have exceeded their SLA deadline."
    if event_type == "AUTO_REMEDIATED":
        return (
            f"[AVMRPS AUTO-VERIFIED] {data.get('remediated_count', 1)} finding(s) auto-closed on "
            f"{data.get('hostname', 'asset')} via {data.get('scanner_type', 'rescan')}."
        )
    return f"[AVMRPS] Security notification event: {event_type}"


def deliver_webhook_payload(
    *,
    url: str,
    event_type: str,
    payload: dict[str, Any],
    secret_header: Optional[str] = None,
    http_client: Optional[httpx.Client] = None,
) -> dict[str, Any]:
    """Deliver a signed JSON webhook payload compatible with Slack, Microsoft Teams, and Jira."""
    envelope = {
        "source": "AVMRPS",
        "event": event_type,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "text": _format_webhook_summary(event_type, payload),
        "data": payload,
    }
    raw_body = json.dumps(envelope, default=str).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "AVMRPS-Webhook/2.0",
        "X-AVMRPS-Event": event_type,
    }
    if secret_header and secret_header.strip():
        sec = secret_header.strip()
        sig = hmac.new(sec.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        headers["X-AVMRPS-Secret"] = sec
        headers["X-AVMRPS-Signature-256"] = f"sha256={sig}"

    should_close = http_client is None
    client = http_client or httpx.Client(timeout=10.0)
    try:
        resp = client.post(url, content=raw_body, headers=headers)
        ok = 200 <= resp.status_code < 300
        return {
            "url": url,
            "event": event_type,
            "delivered": ok,
            "status_code": resp.status_code,
            "error": None if ok else f"HTTP {resp.status_code}",
        }
    except Exception as exc:
        logger.warning("Webhook delivery failed for %s (%s): %s", url, event_type, exc)
        return {
            "url": url,
            "event": event_type,
            "delivered": False,
            "status_code": None,
            "error": str(exc)[:300],
        }
    finally:
        if should_close:
            client.close()


def execute_send_webhook_notification(
    db: Session,
    *,
    event_type: str,
    payload: dict[str, Any],
    webhook_id: Optional[UUID] = None,
    http_client: Optional[httpx.Client] = None,
) -> list[dict[str, Any]]:
    """Send event payload to all matching active WebhookIntegration records (or one specific webhook)."""
    stmt = select(WebhookIntegration)
    if webhook_id is not None:
        stmt = stmt.where(WebhookIntegration.id == webhook_id)
    else:
        stmt = stmt.where(WebhookIntegration.is_active.is_(True))

    hooks = list(db.scalars(stmt).all())
    results: list[dict[str, Any]] = []
    for hook in hooks:
        subscribed = {str(ev).upper() for ev in (hook.events or [])}
        if webhook_id is None and event_type.upper() not in subscribed:
            continue
        res = deliver_webhook_payload(
            url=hook.url,
            event_type=event_type,
            payload=payload,
            secret_header=hook.secret_header,
            http_client=http_client,
        )
        res["webhook_id"] = str(hook.id)
        results.append(res)
    return results


@celery_app.task(name="app.tasks.notification_tasks.send_webhook_notification_task")
def send_webhook_notification_task(
    event_type: str,
    payload: dict[str, Any],
    webhook_id: Optional[str] = None,
) -> dict[str, Any]:
    """Celery task on notifications queue delivering outbound webhook events."""
    with SessionLocal() as db:
        results = execute_send_webhook_notification(
            db,
            event_type=event_type,
            payload=payload,
            webhook_id=UUID(webhook_id) if webhook_id else None,
        )
        return {
            "event": event_type,
            "attempted": len(results),
            "delivered": sum(1 for r in results if r.get("delivered")),
            "results": results,
        }


def dispatch_webhook_event(event_type: str, payload: dict[str, Any]) -> None:
    """Enqueue outbound webhook delivery onto notifications queue (non-fatal on broker errors)."""
    try:
        send_webhook_notification_task.delay(event_type=event_type, payload=payload)
    except Exception as exc:
        logger.warning("Failed to enqueue webhook event %s: %s", event_type, exc)
