import csv
import html
import io
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional
from urllib.parse import urlparse
from uuid import UUID

from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import landscape, letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    HRFlowable,
    KeepTogether,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from app.core.scoping import accessible_finding_ids_subquery
from app.db.models import (
    Asset,
    AuditLog,
    FindingStatus,
    RemediationTicket,
    ScanFinding,
    ScanJob,
    SeverityLabel,
)
from app.services.eol_checker import (
    EOL_STATUS_APPROACHING,
    EOL_STATUS_END_OF_LIFE,
    EOL_STATUS_SUPPORTED,
    evaluate_technology_eol,
)

ACTIVE_STATUSES = {
    FindingStatus.OPEN.value,
    FindingStatus.IN_PROGRESS.value,
    FindingStatus.UNDER_VERIFICATION.value,
}

# Brand palette: Dark Electric Blue accents on crisp print-ready white pages
COL_NAVY_DARK = colors.HexColor("#0B0F19")
COL_SLATE_DARK = colors.HexColor("#111827")
COL_SLATE_HDR = colors.HexColor("#1E293B")
COL_ELECTRIC = colors.HexColor("#3B82F6")
COL_ELECTRIC_DARK = colors.HexColor("#1D4ED8")
COL_ELECTRIC_TINT = colors.HexColor("#EFF6FF")
COL_SURFACE_LIGHT = colors.HexColor("#F8FAFC")
COL_CODE_BG = colors.HexColor("#F1F5F9")
COL_BORDER = colors.HexColor("#CBD5E1")
COL_BORDER_LIGHT = colors.HexColor("#E2E8F0")
COL_TEXT_PRIMARY = colors.HexColor("#0F172A")
COL_TEXT_SECONDARY = colors.HexColor("#475569")
COL_TEXT_MUTED = colors.HexColor("#64748B")

SEVERITY_COLORS = {
    "Critical": (colors.HexColor("#DC2626"), colors.HexColor("#FEF2F2")),
    "High": (colors.HexColor("#EA580C"), colors.HexColor("#FFF7ED")),
    "Medium": (colors.HexColor("#CA8A04"), colors.HexColor("#FEFCE8")),
    "Low": (colors.HexColor("#0284C7"), colors.HexColor("#F0F9FF")),
}

SCANNER_DISPLAY_NAMES = {
    "STRIX": "Strix AI Autonomous Pentest",
    "NUCLEI": "Nuclei Web/API Template Scanner",
    "TRIVY": "Trivy Container & SCA Scanner",
    "NMAP_VULNERS": "Nmap Service & Vulners NSE",
    "NESSUS": "Tenable Nessus",
    "OPENVAS": "OpenVAS / Greenbone GVM",
}


@dataclass
class ReportScanTool:
    scan_job_id: str
    scanner_type: str
    scanner_display: str
    scan_mode: str
    target: str
    original_filename: str
    executed_at: datetime
    total_findings: int


@dataclass
class ReportAssetBreakdown:
    asset_name: str
    criticality_tier: int
    exposure: str
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    max_risk: float


@dataclass
class ReportExceptionRow:
    finding_id_label: str
    status: str
    approver: str
    justification: str
    compensating_controls: str
    review_date: str


@dataclass
class ReportVerificationRow:
    finding_id_label: str
    previous_status: str
    current_status: str
    rescan_date: str
    verified_by_notes: str


@dataclass
class ReportTechnologyRow:
    name: str
    version: str
    category: str
    asset_scope: str
    source: str
    confidence: str
    evidence: str
    eol_status: str = "UNKNOWN"
    eol_date: Optional[str] = None
    eol_message: Optional[str] = None


@dataclass
class ReportFindingRow:
    cve_id: str
    title: str
    hostname: str
    display_asset: str
    ip_address: Optional[str]
    criticality_tier: int
    exposure: str
    scanner_type: str
    port: int
    protocol: str
    cvss_base_score: float
    in_cisa_kev: bool
    epss_probability: Optional[float]
    calculated_risk: float
    severity_label: str
    status: str
    sla_due_date: Optional[datetime]
    is_sla_breached: bool
    assigned_user_name: Optional[str]
    assigned_user_email: Optional[str] = None
    cwe_id: Optional[str] = None
    effective_cwe: Optional[str] = None
    endpoint_url: Optional[str] = None
    http_method: Optional[str] = None
    parameter: Optional[str] = None
    confidence: Optional[str] = None
    description: Optional[str] = None
    evidence: Optional[str] = None
    scan_target: Optional[str] = None


@dataclass
class ReportData:
    report_id: str
    generated_at: datetime
    prepared_by: str
    asset_label: str
    scan_job_label: str
    severity_filter: str
    status_filter: str
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    open_count: int
    in_progress_count: int
    under_verification_count: int
    remediated_count: int
    accepted_risk_count: int
    average_risk_score: float
    sla_breached_count: int
    sla_compliance_pct: float
    kev_count: int = 0
    rows: list[ReportFindingRow] = field(default_factory=list)
    scan_tools: list[ReportScanTool] = field(default_factory=list)
    detected_technologies: list[ReportTechnologyRow] = field(default_factory=list)
    asset_breakdown: list[ReportAssetBreakdown] = field(default_factory=list)
    exceptions: list[ReportExceptionRow] = field(default_factory=list)
    verifications: list[ReportVerificationRow] = field(default_factory=list)


def _sanitize_csv_cell(value: object) -> str:
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _extract_host_from_target(scan_target: Optional[str]) -> Optional[str]:
    if not scan_target:
        return None
    raw = scan_target.strip()
    if "://" in raw:
        parsed = urlparse(raw)
        if parsed.hostname:
            return parsed.hostname
    return raw.split("/")[0] if "/" in raw else raw


def format_asset_display(
    hostname: str,
    endpoint_url: Optional[str],
    scan_target: Optional[str],
) -> str:
    """Build a clean, deduplicated Asset + Endpoint label (never '/search /search')."""
    host = (hostname or "").strip()
    ep = (endpoint_url or "").strip()
    target_host = _extract_host_from_target(scan_target)

    # Extract clean path if endpoint_url is a full URL
    ep_path = ep
    ep_host: Optional[str] = None
    if ep and "://" in ep:
        parsed = urlparse(ep)
        ep_host = parsed.hostname
        ep_path = parsed.path or "/"
        if parsed.query:
            ep_path = f"{ep_path}?{parsed.query}"

    # Case 1: hostname itself was stored as an endpoint path (e.g., '/search', '/login')
    if host.startswith("/"):
        base_host = ep_host or target_host
        chosen_path = ep_path if ep_path.startswith("/") else host
        if base_host:
            return f"{base_host} {chosen_path}"
        return chosen_path

    # Case 2: endpoint_url matches hostname exactly (avoid duplication)
    if not ep or ep.lower() == host.lower():
        return host

    # Case 3: endpoint_url is a full URL on the same host -> show "host /path"
    if ep_host and ep_host.lower() == host.lower():
        return f"{host} {ep_path}" if ep_path and ep_path != "/" else host

    # Case 4: endpoint_url is a relative path -> show "host /path"
    if ep.startswith("/"):
        return f"{host} {ep}"

    # Case 5: fallback without duplicating if hostname already appears in ep
    if host.lower() in ep.lower():
        return ep
    return f"{host} ({ep})"


def _classify_exposure(
    hostname: str,
    ip_address: Optional[str],
    scan_target: Optional[str],
) -> str:
    """Classify asset exposure as Internal or Internet-facing based on IP/host indicators."""
    candidate_ip = ip_address
    if candidate_ip:
        try:
            ip_obj = ipaddress.ip_address(candidate_ip.split("/")[0])
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
                return "Internal"
            return "Internet-facing"
        except ValueError:
            pass

    probe = (scan_target or hostname or "").lower()
    internal_markers = (
        "localhost",
        "127.0.0.1",
        "host.docker.internal",
        ".local",
        ".internal",
        ".lan",
        "lab-",
        "dev-",
        "staging",
        "avmrps",
    )
    if any(m in probe for m in internal_markers):
        return "Internal"
    # Container image references (e.g., nginx:1.21-alpine) or single-label Docker service names
    host_only = _extract_host_from_target(probe) or probe
    if "." not in host_only or ":" in hostname:
        return "Internal"
    return "Internet-facing"


def _infer_cwe(
    explicit_cwe: Optional[str],
    title: str,
    description: Optional[str],
    endpoint_url: Optional[str],
) -> Optional[str]:
    if explicit_cwe and explicit_cwe.strip():
        return explicit_cwe.strip().upper()
    hay = f"{title} {description or ''} {endpoint_url or ''}".lower()
    if "sql injection" in hay or "sqli" in hay:
        return "CWE-89"
    if "cross-site scripting" in hay or "xss" in hay:
        return "CWE-79"
    if "information disclosure" in hay or "/debug" in hay or "debug/env" in hay:
        return "CWE-200"
    if "ssrf" in hay or "server-side request forgery" in hay:
        return "CWE-918"
    if "path traversal" in hay or "directory traversal" in hay:
        return "CWE-22"
    if "command injection" in hay or "os command" in hay:
        return "CWE-78"
    if "authentication bypass" in hay or "broken auth" in hay:
        return "CWE-287"
    if "buffer overflow" in hay or "heap" in hay:
        return "CWE-787"
    if "use after free" in hay:
        return "CWE-416"
    if "csrf" in hay or "cross-site request forgery" in hay:
        return "CWE-352"
    if "idor" in hay or "insecure direct object" in hay:
        return "CWE-639"
    return None


def _parse_description_blocks(raw_desc: Optional[str]) -> tuple[str, Optional[str], Optional[str]]:
    """Split structured descriptions (such as Strix output) into root_cause, impact, and remediation."""
    text = (raw_desc or "").strip()
    if not text:
        return "", None, None

    impact: Optional[str] = None
    remediation: Optional[str] = None

    rem_match = re.search(r"(?:^|\n)\s*Remediation\s*:\s*(.+)$", text, flags=re.IGNORECASE | re.DOTALL)
    if rem_match:
        remediation = rem_match.group(1).strip()
        text = text[: rem_match.start()].strip()

    imp_match = re.search(r"(?:^|\n)\s*Impact\s*:\s*(.+)$", text, flags=re.IGNORECASE | re.DOTALL)
    if imp_match:
        impact = imp_match.group(1).strip()
        text = text[: imp_match.start()].strip()

    return text, impact, remediation


def _extract_param_hint(row: ReportFindingRow) -> Optional[str]:
    if row.parameter:
        return row.parameter
    m = re.search(r"`([A-Za-z0-9_.-]+)`\s+parameter", row.description or "")
    if m:
        return m.group(1)
    m2 = re.search(r"in\s+/\S+\s+([A-Za-z0-9_.-]+)\s+parameter", row.title or "", flags=re.IGNORECASE)
    if m2:
        return m2.group(1)
    return None


def build_tailored_remediation_steps(row: ReportFindingRow) -> tuple[list[str], str]:
    """
    Generate finding-specific step-by-step remediation instructions and verification criteria.
    Uses stored remediation text when available and enriches with CWE/endpoint/package-specific steps.
    """
    _, _, stored_rem = _parse_description_blocks(row.description)
    cwe = (row.effective_cwe or row.cwe_id or "").upper()
    ep = (row.endpoint_url or "").strip()
    ep_lower = ep.lower()
    title_lower = (row.title or "").lower()
    param = _extract_param_hint(row)
    method = row.http_method or "HTTP"

    steps: list[str] = []

    # 1. CWE-89 SQL Injection — distinguish login/auth bypass vs search/query extraction
    if cwe == "CWE-89" or "sql injection" in title_lower:
        if "/login" in ep_lower or "login" in title_lower or "authentication" in (row.description or "").lower():
            steps.extend(
                [
                    f"Refactor the {method} {ep or '/login'} handler to use parameterized SQL queries with bound placeholders for `{param or 'username'}` (e.g., `cursor.execute(\"SELECT id, password_hash, role FROM users WHERE username = ?\", (username,))`) and eliminate all string concatenation/f-strings in SQL statements.",
                    "Replace plaintext password comparison with constant-time password hash verification (`bcrypt` or `argon2`) so SQL query logic never directly authorizes a session based on concatenated input.",
                    "Enforce account lockout / per-IP rate limiting on the authentication endpoint and log failed login attempts with anomaly alerting.",
                ]
            )
            verify = (
                f"Submit `{param or 'username'}=admin' OR '1'='1` via {method} {ep or '/login'} and re-run {row.scanner_type}; "
                "verify the server rejects authentication with HTTP 401/403 without SQL syntax errors, while valid credentials still succeed."
            )
        else:
            steps.extend(
                [
                    f"Replace raw SQL string concatenation in {method} {ep or row.display_asset} with parameterized prepared statements binding the `{param or 'q'}` input (e.g., `cursor.execute(\"SELECT id, username, role FROM users WHERE username LIKE ?\", (f\"%{param or 'q'}%\",))`).",
                    f"Validate and constrain `{param or 'q'}` with strict length limits and an allowlist pattern (e.g., alphanumeric/safe search characters) and remove any echoed raw query strings from the response body.",
                    "Run the application database connection under a least-privilege DB account (read-only where write access is unnecessary) and add an automated SQLi regression test.",
                ]
            )
            verify = (
                f"Replay the PoC payload (`' OR '1'='1`) against {method} {ep or '/search'} and re-run {row.scanner_type}; "
                "confirm zero extra records are returned, no SQL error leaks occur, and AVMRPS auto-closes the finding to REMEDIATED."
            )
        if stored_rem and not any(stored_rem[:40].lower() in s.lower() for s in steps):
            steps.append(f"Scanner Advisory Note: {stored_rem}")
        return steps, verify

    # 2. CWE-79 Cross-Site Scripting (XSS)
    if cwe == "CWE-79" or "xss" in title_lower or "cross-site scripting" in title_lower:
        steps.extend(
            [
                f"Apply context-aware HTML output encoding for `{param or 'user input'}` in {method} {ep or row.display_asset} using Jinja2/template auto-escaping (`render_template` with `{{{{ {param or 'name'} }}}}`) or `markupsafe.escape()` instead of raw HTML string interpolation.",
                "Add strict security response headers across all web routes: `Content-Security-Policy: default-src 'self'; script-src 'self'`, `X-Content-Type-Options: nosniff`, and `HttpOnly`/`SameSite` flags on session cookies.",
                f"Validate `{param or 'name'}` against expected character sets and length limits on the server side and add a regression test asserting `<script>` payloads are rendered as escaped text.",
            ]
        )
        verify = (
            f"Send `GET {ep or '/greet'}?{param or 'name'}=%3Cscript%3Ealert(1)%3C/script%3E` and re-run {row.scanner_type}; "
            "verify the raw `<script>` tag is HTML-entity encoded (`&lt;script&gt;`) in the HTTP response and never executes in a browser."
        )
        return steps, verify

    # 3. CWE-200 Information Disclosure / Debug Endpoints
    if cwe == "CWE-200" or "/debug" in ep_lower or "information disclosure" in title_lower:
        steps.extend(
            [
                f"Remove the `{ep or '/debug/env'}` diagnostic route from production builds entirely, or guard it behind an explicit non-production environment flag (`APP_ENV=development`) plus authenticated Admin RBAC and loopback/internal IP allowlisting.",
                "Disable Flask/framework debug mode (`debug=False`), suppress verbose tracebacks, and scrub database file paths, Python/framework versions, and configuration keys from HTTP responses and `Server` headers.",
                "Add an automated deployment smoke check verifying diagnostic routes return HTTP 404 in production containers.",
            ]
        )
        verify = (
            f"Request `{method} {ep or '/debug/env'}` directly and re-run {row.scanner_type}; "
            "confirm the route returns HTTP 404 (or 401/403 when gated) with zero framework versions, file paths, or configuration metadata disclosed."
        )
        return steps, verify

    # 4. Trivy / Container & OS Package CVEs
    if row.scanner_type == "TRIVY":
        pkg_match = re.match(r"^([a-zA-Z0-9._+-]+)\s*:", row.title or "")
        pkg_name = pkg_match.group(1) if pkg_match else "the affected package"
        fix_match = re.search(
            r"(?:fixed in|upgrade to|version)\s+([0-9][0-9A-Za-z._+-]*)",
            f"{row.title or ''} {row.description or ''}",
            flags=re.IGNORECASE,
        )
        fix_hint = f" to version `{fix_match.group(1)}`" if fix_match else " to the latest patched vendor release"
        steps.extend(
            [
                f"Upgrade `{pkg_name}`{fix_hint} in the Dockerfile or dependency manifest for `{row.display_asset}` (or bump the container base image tag to a patched digest resolving {row.cve_id}).",
                "Rebuild the container image cleanly (`docker build --no-cache --pull`) so vulnerable cached OS/library layers are eliminated, and pin the updated base image digest.",
                f"Deploy the updated container image for `{row.hostname}`, run service health checks, and move the AVMRPS ticket to `UNDER_VERIFICATION`.",
            ]
        )
        if stored_rem:
            steps.append(f"Vendor Advisory: {stored_rem}")
        verify = (
            f"Trigger a follow-up Trivy scan on the rebuilt image targeting `{row.hostname}` in AVMRPS; "
            f"confirm {row.cve_id} is absent from the scan output and auto-transitions to REMEDIATED."
        )
        return steps, verify

    # 5. Network / Service Scanners (Nmap Vulners / Nessus / OpenVAS)
    if row.scanner_type in ("NMAP_VULNERS", "NESSUS", "OPENVAS"):
        steps.extend(
            [
                f"Audit the exposed service listening on `{row.hostname}:{row.port}/{row.protocol}` and confirm the installed package/daemon version affected by {row.cve_id}.",
                "Install the official vendor security patch or upgrade the service binary, then restart the daemon during an approved maintenance window.",
                f"Restrict inbound network access to port `{row.port}/{row.protocol}` via firewall/security-group allowlists if external exposure is not required.",
            ]
        )
        if stored_rem:
            steps.append(f"Advisory Guidance: {stored_rem}")
        verify = (
            f"Re-scan `{row.hostname}` with {SCANNER_DISPLAY_NAMES.get(row.scanner_type, row.scanner_type)} and upload/run it in AVMRPS; "
            f"confirm {row.cve_id} on port {row.port}/{row.protocol} no longer appears and auto-closes to REMEDIATED."
        )
        return steps, verify

    # 6. Generic Web / Nuclei / Strix fallback with stored remediation prioritized
    if stored_rem:
        steps.append(stored_rem)
    else:
        steps.append(
            f"Inspect the vulnerable component at `{ep or row.display_asset}` and apply vendor/framework security controls addressing {cwe or row.cve_id}."
        )
    steps.append(
        "Introduce strict server-side input validation, least-privilege execution, and an automated security regression test before deploying to production."
    )
    steps.append(
        f"Update the AVMRPS remediation ticket to `UNDER_VERIFICATION` once the patch is deployed to `{row.hostname}`."
    )
    verify = (
        f"Re-run {SCANNER_DISPLAY_NAMES.get(row.scanner_type, row.scanner_type)} against `{ep or row.display_asset}` "
        f"to confirm {row.cve_id} no longer reproduces and auto-transitions to REMEDIATED."
    )
    return steps, verify


def build_report_data(
    db: Session,
    *,
    asset_id: Optional[UUID] = None,
    scan_job_id: Optional[UUID] = None,
    environment: Optional[str] = None,
    project_name: Optional[str] = None,
    severity: str = "ALL",
    status: str = "ALL",
    scoped_user_id: Optional[UUID] = None,
    prepared_by: str = "AVMRPS Security Operations",
) -> ReportData:
    """Query findings matching the given scope and compute all 6 report sections."""
    norm_sev = (severity or "ALL").strip().upper()
    norm_status = (status or "ALL").strip().upper()

    stmt = (
        select(ScanFinding)
        .join(Asset, ScanFinding.asset_id == Asset.id)
        .join(ScanJob, ScanFinding.scan_job_id == ScanJob.id)
        .options(
            joinedload(ScanFinding.asset),
            joinedload(ScanFinding.vulnerability),
            joinedload(ScanFinding.scan_job),
            joinedload(ScanFinding.ticket).joinedload(RemediationTicket.assigned_user),
            joinedload(ScanFinding.ticket)
            .joinedload(RemediationTicket.audit_logs)
            .joinedload(AuditLog.actor),
        )
    )

    if scoped_user_id is not None:
        stmt = stmt.where(
            ScanFinding.id.in_(accessible_finding_ids_subquery(scoped_user_id))
        )

    asset_label = "All Assets"
    if asset_id is not None:
        stmt = stmt.where(ScanFinding.asset_id == asset_id)
        asset = db.scalar(select(Asset).where(Asset.id == asset_id))
        if asset is not None:
            asset_label = f"{asset.hostname} (Tier {asset.criticality_tier})"

    env_clean = (environment or "").strip()
    proj_clean = (project_name or "").strip()
    if env_clean:
        stmt = stmt.where(func.lower(Asset.environment) == env_clean.lower())
    if proj_clean:
        stmt = stmt.where(func.lower(Asset.project_name) == proj_clean.lower())
    if asset_id is None and (env_clean or proj_clean):
        parts = []
        if env_clean:
            parts.append(f"Env: {env_clean}")
        if proj_clean:
            parts.append(f"Project: {proj_clean}")
        asset_label = " · ".join(parts)

    scan_job_label = "All Scans"
    scoped_job: Optional[ScanJob] = None
    if scan_job_id is not None:
        stmt = stmt.where(ScanFinding.scan_job_id == scan_job_id)
        scoped_job = db.scalar(select(ScanJob).where(ScanJob.id == scan_job_id))
        if scoped_job is not None:
            scan_job_label = f"{scoped_job.original_filename} ({scoped_job.scanner_type})"

    if norm_sev == "CRITICAL":
        stmt = stmt.where(ScanFinding.severity_label == SeverityLabel.CRITICAL.value)
    elif norm_sev == "CRITICAL_HIGH":
        stmt = stmt.where(
            ScanFinding.severity_label.in_(
                (SeverityLabel.CRITICAL.value, SeverityLabel.HIGH.value)
            )
        )
    elif norm_sev in ("HIGH", "MEDIUM", "LOW"):
        stmt = stmt.where(ScanFinding.severity_label == norm_sev.title())

    if norm_status == "ACTIVE":
        stmt = stmt.where(ScanFinding.status.in_(ACTIVE_STATUSES))
    elif norm_status != "ALL":
        stmt = stmt.where(ScanFinding.status == norm_status)

    findings = list(
        db.scalars(
            stmt.order_by(ScanFinding.calculated_risk.desc(), ScanFinding.last_seen_at.desc())
        )
        .unique()
        .all()
    )

    now = datetime.now(timezone.utc)
    rows: list[ReportFindingRow] = []
    crit = high = med = low = 0
    open_c = in_prog_c = under_ver_c = rem_c = acc_c = 0
    breached_c = 0
    kev_c = 0
    risk_sum = 0.0

    jobs_seen: dict[UUID, ScanJob] = {}
    if scoped_job is not None:
        jobs_seen[scoped_job.id] = scoped_job

    asset_stats: dict[str, dict] = {}
    exceptions: list[ReportExceptionRow] = []
    verifications: list[ReportVerificationRow] = []

    for f in findings:
        risk_sum += float(f.calculated_risk or 0.0)
        if f.vulnerability.in_cisa_kev:
            kev_c += 1
        if f.severity_label == SeverityLabel.CRITICAL.value:
            crit += 1
        elif f.severity_label == SeverityLabel.HIGH.value:
            high += 1
        elif f.severity_label == SeverityLabel.MEDIUM.value:
            med += 1
        else:
            low += 1

        if f.status == FindingStatus.OPEN.value:
            open_c += 1
        elif f.status == FindingStatus.IN_PROGRESS.value:
            in_prog_c += 1
        elif f.status == FindingStatus.UNDER_VERIFICATION.value:
            under_ver_c += 1
        elif f.status == FindingStatus.REMEDIATED.value:
            rem_c += 1
        elif f.status == FindingStatus.ACCEPTED_RISK.value:
            acc_c += 1

        if f.scan_job is not None:
            jobs_seen[f.scan_job.id] = f.scan_job

        due: Optional[datetime] = None
        is_breached = False
        assignee_name: Optional[str] = None
        assignee_email: Optional[str] = None
        if f.ticket is not None:
            due = f.ticket.sla_due_date
            if due.tzinfo is None:
                due = due.replace(tzinfo=timezone.utc)
            is_breached = f.status in ACTIVE_STATUSES and due < now
            if is_breached:
                breached_c += 1
            if f.ticket.assigned_user is not None:
                assignee_name = f.ticket.assigned_user.full_name
                assignee_email = f.ticket.assigned_user.email

        ip_str = str(f.asset.ip_address).split("/")[0] if f.asset.ip_address is not None else None
        scan_target = f.scan_job.target if f.scan_job else None
        display_asset = format_asset_display(f.asset.hostname, f.endpoint_url, scan_target)
        exposure = _classify_exposure(f.asset.hostname, ip_str, scan_target)
        effective_cwe = _infer_cwe(
            f.cwe_id,
            f.vulnerability.title,
            f.vulnerability.description,
            f.endpoint_url,
        )

        # Group asset breakdown by logical host (avoid splitting /search, /login into 4 assets when same target host)
        logical_host = (
            _extract_host_from_target(scan_target) or f.asset.hostname
            if f.asset.hostname.startswith("/")
            else f.asset.hostname
        )
        if logical_host not in asset_stats:
            asset_stats[logical_host] = {
                "asset_name": logical_host,
                "criticality_tier": f.asset.criticality_tier,
                "exposure": exposure,
                "total": 0,
                "crit": 0,
                "high": 0,
                "med": 0,
                "low": 0,
                "max_risk": 0.0,
            }
        st = asset_stats[logical_host]
        st["total"] += 1
        st["max_risk"] = max(st["max_risk"], float(f.calculated_risk or 0.0))
        if f.severity_label == SeverityLabel.CRITICAL.value:
            st["crit"] += 1
        elif f.severity_label == SeverityLabel.HIGH.value:
            st["high"] += 1
        elif f.severity_label == SeverityLabel.MEDIUM.value:
            st["med"] += 1
        else:
            st["low"] += 1

        # Build Section 5 (Exceptions & Risk Acceptance)
        if f.status in (FindingStatus.ACCEPTED_RISK.value, "DEFERRED", "FALSE_POSITIVE"):
            approver = "SecOps / Admin"
            justification = "Documented risk exception in AVMRPS."
            controls = "Compensating monitoring & access controls active."
            review_dt = (now + timedelta(days=90)).strftime("%Y-%m-%d")
            if f.ticket and f.ticket.audit_logs:
                for log in f.ticket.audit_logs:
                    after = log.state_after or {}
                    if after.get("finding_status") == f.status or after.get("ticket_status") == f.status:
                        if log.actor:
                            approver = f"{log.actor.full_name} ({log.actor.email})"
                        if after.get("comment"):
                            justification = str(after["comment"])
                        if log.created_at:
                            review_dt = (log.created_at + timedelta(days=90)).strftime("%Y-%m-%d")
                        break
            exceptions.append(
                ReportExceptionRow(
                    finding_id_label=f"{f.vulnerability.cve_id} ({display_asset})",
                    status=f.status,
                    approver=approver,
                    justification=justification,
                    compensating_controls=controls,
                    review_date=review_dt,
                )
            )

        # Build Section 6 (Verification & Closure Log)
        if f.status == FindingStatus.REMEDIATED.value or (
            f.ticket
            and any(
                "AUTO_VERIFIED" in (lg.action or "") or "STATUS_CHANGED" in (lg.action or "")
                for lg in (f.ticket.audit_logs or [])
            )
        ):
            prev_status = "OPEN"
            verified_by = "AVMRPS Rescan Engine"
            rescan_dt = (
                f.resolved_at.strftime("%Y-%m-%d %H:%M UTC")
                if f.resolved_at
                else f.last_seen_at.strftime("%Y-%m-%d %H:%M UTC")
            )
            if f.ticket and f.ticket.audit_logs:
                for log in f.ticket.audit_logs:
                    if "AUTO_VERIFIED" in (log.action or "") or "STATUS_CHANGED" in (log.action or ""):
                        before = log.state_before or {}
                        after = log.state_after or {}
                        prev_status = str(before.get("finding_status") or before.get("ticket_status") or "OPEN")
                        actor_str = log.actor.full_name if log.actor else "AVMRPS Auto-Verification"
                        note = after.get("comment") or (
                            "Auto-verified absent on follow-up scan"
                            if "AUTO_VERIFIED" in (log.action or "")
                            else f"Action: {log.action}"
                        )
                        verified_by = f"{actor_str} — {note}"
                        if log.created_at:
                            rescan_dt = log.created_at.strftime("%Y-%m-%d %H:%M UTC")
                        break
            if f.status == FindingStatus.REMEDIATED.value or prev_status != f.status:
                verifications.append(
                    ReportVerificationRow(
                        finding_id_label=f"{f.vulnerability.cve_id} ({display_asset})",
                        previous_status=prev_status,
                        current_status=f.status,
                        rescan_date=rescan_dt,
                        verified_by_notes=verified_by,
                    )
                )

        rows.append(
            ReportFindingRow(
                cve_id=f.vulnerability.cve_id,
                title=f.vulnerability.title,
                hostname=f.asset.hostname,
                display_asset=display_asset,
                ip_address=ip_str,
                criticality_tier=f.asset.criticality_tier,
                exposure=exposure,
                scanner_type=f.scan_job.scanner_type if f.scan_job else "",
                port=f.port,
                protocol=f.protocol,
                cvss_base_score=float(f.vulnerability.cvss_base_score or 0.0),
                in_cisa_kev=bool(f.vulnerability.in_cisa_kev),
                epss_probability=f.vulnerability.epss_probability,
                calculated_risk=float(f.calculated_risk or 0.0),
                severity_label=f.severity_label,
                status=f.status,
                sla_due_date=due,
                is_sla_breached=is_breached,
                assigned_user_name=assignee_name,
                assigned_user_email=assignee_email,
                cwe_id=f.cwe_id,
                effective_cwe=effective_cwe,
                endpoint_url=f.endpoint_url,
                http_method=f.http_method,
                parameter=f.parameter,
                confidence=f.confidence,
                description=f.vulnerability.description,
                evidence=f.evidence,
                scan_target=scan_target,
            )
        )

    # Derive cleaner asset_label when scoped to a single scan job targeting a URL/host
    if asset_id is None and scoped_job is not None and scoped_job.target:
        asset_label = scoped_job.target_hostname or _extract_host_from_target(scoped_job.target) or asset_label

    scan_tools = [
        ReportScanTool(
            scan_job_id=str(job.id)[:8],
            scanner_type=job.scanner_type,
            scanner_display=SCANNER_DISPLAY_NAMES.get(job.scanner_type, job.scanner_type),
            scan_mode=job.scan_mode or "SAFE",
            target=job.target or job.target_hostname or job.original_filename,
            original_filename=job.original_filename,
            executed_at=job.created_at,
            total_findings=job.total_findings,
        )
        for job in sorted(jobs_seen.values(), key=lambda j: j.created_at, reverse=True)
    ]

    asset_breakdown = [
        ReportAssetBreakdown(
            asset_name=item["asset_name"],
            criticality_tier=item["criticality_tier"],
            exposure=item["exposure"],
            total_findings=item["total"],
            critical_count=item["crit"],
            high_count=item["high"],
            medium_count=item["med"],
            low_count=item["low"],
            max_risk=round(item["max_risk"], 2),
        )
        for item in sorted(asset_stats.values(), key=lambda x: (-x["max_risk"], -x["total"]))
    ]

    # Aggregate detected technologies across scoped scan jobs and assets
    tech_by_key: dict[tuple[str, str], ReportTechnologyRow] = {}
    conf_rank = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}

    def _register_report_tech(raw_tech: dict, scope_name: str) -> None:
        if not isinstance(raw_tech, dict):
            return
        name = str(raw_tech.get("name") or "").strip()
        if not name:
            return
        ver = str(raw_tech.get("version") or "").strip() or "—"
        cat = str(raw_tech.get("category") or "Technology").strip()
        src = str(raw_tech.get("source") or "SCANNER").strip().upper()
        conf = str(raw_tech.get("confidence") or "MEDIUM").strip().upper()
        ev = str(raw_tech.get("evidence") or "Detected during automated scan").strip()
        key = (name.lower(), scope_name.lower())
        existing = tech_by_key.get(key)
        eol_info = evaluate_technology_eol(name, None if ver == "—" else ver)
        if existing is None:
            tech_by_key[key] = ReportTechnologyRow(
                name=name,
                version=ver,
                category=cat,
                asset_scope=scope_name,
                source=src,
                confidence=conf,
                evidence=ev,
                eol_status=str(eol_info.get("eol_status") or "UNKNOWN"),
                eol_date=eol_info.get("eol_date"),
                eol_message=eol_info.get("eol_message"),
            )
            return
        if existing.version == "—" and ver != "—":
            existing.version = ver
            existing.eol_status = str(eol_info.get("eol_status") or "UNKNOWN")
            existing.eol_date = eol_info.get("eol_date")
            existing.eol_message = eol_info.get("eol_message")
        if conf_rank.get(conf, 1) > conf_rank.get(existing.confidence, 1):
            existing.confidence = conf
            existing.source = src

    # Register from concrete assets first so asset hostnames win over raw upload filenames
    seen_asset_ids: set[UUID] = set()
    job_asset_names: dict[UUID, set[str]] = {}
    for f in findings:
        if f.asset:
            scope_nm = (
                _extract_host_from_target(f.scan_job.target if f.scan_job else None) or f.asset.hostname
                if f.asset.hostname.startswith("/")
                else f.asset.hostname
            )
            if f.scan_job_id:
                job_asset_names.setdefault(f.scan_job_id, set()).add(scope_nm)
            if f.asset.id not in seen_asset_ids:
                seen_asset_ids.add(f.asset.id)
                for t in (f.asset.detected_technologies or []):
                    _register_report_tech(t, scope_nm)

    if asset_id is not None and asset_id not in seen_asset_ids:
        direct_asset = db.scalar(select(Asset).where(Asset.id == asset_id))
        if direct_asset is not None:
            for t in (direct_asset.detected_technologies or []):
                _register_report_tech(t, direct_asset.hostname)

    # Supplement from scan jobs (e.g. clean 0-finding scans) using resolved hostname when known
    all_scoped_jobs = list(jobs_seen.values())
    if scoped_job is not None and scoped_job.id not in jobs_seen:
        all_scoped_jobs.append(scoped_job)
    for job in all_scoped_jobs:
        resolved_hosts = sorted(job_asset_names.get(job.id, set()))
        if len(resolved_hosts) == 1:
            scope_nm = resolved_hosts[0]
        elif len(resolved_hosts) > 1:
            scope_nm = job.target_hostname or _extract_host_from_target(job.target) or ", ".join(resolved_hosts[:2])
        else:
            scope_nm = job.target_hostname or _extract_host_from_target(job.target) or job.original_filename
        for t in (job.detected_technologies or []):
            _register_report_tech(t, scope_nm)

    detected_technologies = sorted(
        tech_by_key.values(),
        key=lambda r: (r.category.lower(), r.name.lower(), r.asset_scope.lower()),
    )

    total = len(rows)
    avg_risk = round(risk_sum / total, 2) if total > 0 else 0.0
    sla_compliance = round(100.0 * (total - breached_c) / total, 1) if total > 0 else 100.0
    report_id = f"AVMRPS-RPT-{now.strftime('%Y%m%d-%H%M')}"

    return ReportData(
        report_id=report_id,
        generated_at=now,
        prepared_by=prepared_by,
        asset_label=asset_label,
        scan_job_label=scan_job_label,
        severity_filter=norm_sev,
        status_filter=norm_status,
        total_findings=total,
        critical_count=crit,
        high_count=high,
        medium_count=med,
        low_count=low,
        open_count=open_c,
        in_progress_count=in_prog_c,
        under_verification_count=under_ver_c,
        remediated_count=rem_c,
        accepted_risk_count=acc_c,
        average_risk_score=avg_risk,
        sla_breached_count=breached_c,
        sla_compliance_pct=sla_compliance,
        kev_count=kev_c,
        rows=rows,
        scan_tools=scan_tools,
        detected_technologies=detected_technologies,
        asset_breakdown=asset_breakdown,
        exceptions=exceptions,
        verifications=verifications,
    )


def generate_csv_report(report: ReportData) -> bytes:
    """Serialize ReportData into a UTF-8 CSV document."""
    buf = io.StringIO()
    fieldnames = [
        "CVE ID",
        "Title",
        "Asset Hostname",
        "IP Address",
        "Criticality Tier",
        "Exposure",
        "Scanner",
        "Port",
        "Protocol",
        "CVSS Base",
        "In CISA KEV",
        "EPSS Probability",
        "Calculated Risk",
        "Priority Band",
        "Status",
        "SLA Deadline (UTC)",
        "SLA Breached",
        "Assigned To",
        "CWE ID",
        "Endpoint URL",
        "Confidence",
    ]
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    for r in report.rows:
        writer.writerow(
            {
                "CVE ID": _sanitize_csv_cell(r.cve_id),
                "Title": _sanitize_csv_cell(r.title),
                "Asset Hostname": _sanitize_csv_cell(r.display_asset),
                "IP Address": _sanitize_csv_cell(r.ip_address or "N/A"),
                "Criticality Tier": r.criticality_tier,
                "Exposure": _sanitize_csv_cell(r.exposure),
                "Scanner": _sanitize_csv_cell(r.scanner_type),
                "Port": r.port,
                "Protocol": _sanitize_csv_cell(r.protocol),
                "CVSS Base": f"{r.cvss_base_score:.1f}",
                "In CISA KEV": "YES" if r.in_cisa_kev else "NO",
                "EPSS Probability": (
                    f"{r.epss_probability:.4f}" if r.epss_probability is not None else "N/A"
                ),
                "Calculated Risk": f"{r.calculated_risk:.2f}",
                "Priority Band": _sanitize_csv_cell(r.severity_label),
                "Status": _sanitize_csv_cell(r.status),
                "SLA Deadline (UTC)": (
                    r.sla_due_date.strftime("%Y-%m-%d %H:%M UTC") if r.sla_due_date else "N/A"
                ),
                "SLA Breached": "YES" if r.is_sla_breached else "NO",
                "Assigned To": _sanitize_csv_cell(r.assigned_user_name or "Unassigned"),
                "CWE ID": _sanitize_csv_cell(r.effective_cwe or r.cwe_id or ""),
                "Endpoint URL": _sanitize_csv_cell(r.endpoint_url or ""),
                "Confidence": _sanitize_csv_cell(r.confidence or ""),
            }
        )
    return buf.getvalue().encode("utf-8")


def _build_risk_bar_drawing(report: ReportData, width: float = 9.9 * inch) -> Drawing:
    """Create a crisp horizontal stacked severity distribution bar chart."""
    height = 38
    d = Drawing(width, height)
    total = max(report.total_findings, 1)
    bar_y = 18
    bar_h = 14

    segments = [
        ("Critical", report.critical_count, colors.HexColor("#EF4444")),
        ("High", report.high_count, colors.HexColor("#F97316")),
        ("Medium", report.medium_count, colors.HexColor("#EAB308")),
        ("Low", report.low_count, colors.HexColor("#38BDF8")),
    ]

    # Background track
    d.add(Rect(0, bar_y, width, bar_h, fillColor=COL_CODE_BG, strokeColor=COL_BORDER, strokeWidth=0.5))

    x = 0.0
    if report.total_findings > 0:
        for label, cnt, col in segments:
            if cnt <= 0:
                continue
            seg_w = (cnt / total) * width
            d.add(Rect(x, bar_y, seg_w, bar_h, fillColor=col, strokeColor=None, strokeWidth=0))
            if seg_w >= 46:
                d.add(
                    String(
                        x + seg_w / 2.0,
                        bar_y + 4,
                        f"{cnt} ({int(round(100 * cnt / total))}%)",
                        fontName="Helvetica-Bold",
                        fontSize=7.5,
                        fillColor=colors.white,
                        textAnchor="middle",
                    )
                )
            x += seg_w
    else:
        d.add(
            String(
                width / 2.0,
                bar_y + 4,
                "0 Active Findings",
                fontName="Helvetica-Bold",
                fontSize=7.5,
                fillColor=COL_TEXT_MUTED,
                textAnchor="middle",
            )
        )

    # Legend below bar
    lx = 0.0
    for label, cnt, col in segments:
        d.add(Rect(lx, 4, 8, 8, fillColor=col, strokeColor=None))
        d.add(
            String(
                lx + 11,
                5,
                f"{label}: {cnt}",
                fontName="Helvetica",
                fontSize=7.5,
                fillColor=COL_TEXT_SECONDARY,
            )
        )
        lx += 92

    return d


def _build_executive_narrative(report: ReportData) -> str:
    if report.total_findings == 0:
        return (
            f"No vulnerabilities matched the selected filters for <b>{html.escape(report.asset_label)}</b> "
            f"(Scan Scope: <b>{html.escape(report.scan_job_label)}</b>). "
            "Continue scheduled rescans to maintain verification coverage."
        )

    parts = []
    if report.critical_count:
        parts.append(f"<b>{report.critical_count} Critical</b>")
    if report.high_count:
        parts.append(f"<b>{report.high_count} High</b>")
    if report.medium_count:
        parts.append(f"<b>{report.medium_count} Medium</b>")
    if report.low_count:
        parts.append(f"<b>{report.low_count} Low</b>")

    if len(parts) == 1:
        breakdown = parts[0]
    elif len(parts) == 2:
        breakdown = f"{parts[0]} and {parts[1]}"
    else:
        breakdown = ", ".join(parts[:-1]) + f", and {parts[-1]}"
    active_total = report.open_count + report.in_progress_count + report.under_verification_count
    kev_clause = (
        f" Of these, <b>{report.kev_count}</b> appear in the CISA Known Exploited Vulnerabilities (KEV) catalog and carry a 1.5x threat multiplier."
        if report.kev_count > 0
        else ""
    )
    sla_clause = (
        f"<b>{report.sla_compliance_pct:.1f}%</b> are currently within SLA ({report.sla_breached_count} breached)."
        if report.sla_breached_count > 0
        else f"<b>{report.sla_compliance_pct:.1f}%</b> are currently within their remediation SLA windows."
    )
    return (
        f"This assessment identified {breakdown} priority vulnerabilities across "
        f"<b>{html.escape(report.asset_label)}</b> (average contextual risk score: <b>{report.average_risk_score:.2f}</b>). "
        f"Currently, <b>{active_total}</b> finding(s) remain active and <b>{report.remediated_count}</b> have been verified remediated; "
        f"{sla_clause}{kev_clause}"
    )


def _format_inline_code_html(text: str) -> str:
    """Escape HTML and style backtick-wrapped code spans in Courier for crisp PDF typography."""
    escaped = html.escape(text)
    return re.sub(
        r"`([^`]+)`",
        r"<font name='Courier' color='#0F172A'>\1</font>",
        escaped,
    )


def generate_pdf_report(report: ReportData) -> bytes:
    """Render a 6-section, Dark Electric Blue branded executive & technical PDF report."""
    buf = io.BytesIO()
    page_w, page_h = landscape(letter)
    margin_x = 0.5 * inch
    usable_w = page_w - 2 * margin_x

    doc = SimpleDocTemplate(
        buf,
        pagesize=landscape(letter),
        leftMargin=margin_x,
        rightMargin=margin_x,
        topMargin=0.65 * inch,
        bottomMargin=0.55 * inch,
        title=f"AVMRPS Security Assessment Report — {report.report_id}",
        author=report.prepared_by,
    )

    def _draw_chrome(canvas_obj, doc_obj):
        canvas_obj.saveState()
        # Top Electric Blue hairline + running header on pages > 1
        canvas_obj.setFillColor(COL_ELECTRIC)
        canvas_obj.rect(0, page_h - 4, page_w, 4, stroke=0, fill=1)
        if doc_obj.page > 1:
            canvas_obj.setFont("Helvetica-Bold", 7.5)
            canvas_obj.setFillColor(COL_SLATE_HDR)
            canvas_obj.drawString(margin_x, page_h - 24, f"AVMRPS // SECURITY ASSESSMENT REPORT — {report.report_id}")
            canvas_obj.setFont("Helvetica", 7.5)
            canvas_obj.setFillColor(COL_TEXT_MUTED)
            canvas_obj.drawRightString(page_w - margin_x, page_h - 24, f"Scope: {report.asset_label}")
            canvas_obj.setStrokeColor(COL_BORDER_LIGHT)
            canvas_obj.setLineWidth(0.5)
            canvas_obj.line(margin_x, page_h - 29, page_w - margin_x, page_h - 29)

        # Running footer on every page
        canvas_obj.setStrokeColor(COL_BORDER_LIGHT)
        canvas_obj.setLineWidth(0.5)
        canvas_obj.line(margin_x, 0.42 * inch, page_w - margin_x, 0.42 * inch)
        canvas_obj.setFont("Helvetica", 7.5)
        canvas_obj.setFillColor(COL_TEXT_MUTED)
        canvas_obj.drawString(
            margin_x,
            0.27 * inch,
            f"CONFIDENTIAL — AVMRPS Vulnerability & Risk Prioritization Report  |  Generated {report.generated_at.strftime('%Y-%m-%d %H:%M UTC')}",
        )
        canvas_obj.drawRightString(page_w - margin_x, 0.27 * inch, f"Page {doc_obj.page}")
        canvas_obj.restoreState()

    styles = getSampleStyleSheet()

    def _style(name: str, **kwargs) -> ParagraphStyle:
        return ParagraphStyle(name, parent=styles["Normal"], **kwargs)

    st_kicker = _style("Kicker", fontName="Helvetica-Bold", fontSize=8, textColor=COL_ELECTRIC, spaceAfter=2)
    st_banner_title = _style("BannerTitle", fontName="Helvetica-Bold", fontSize=17, leading=21, textColor=colors.white)
    st_banner_sub = _style("BannerSub", fontName="Helvetica", fontSize=8.5, leading=12, textColor=colors.HexColor("#94A3B8"))
    st_section = _style("SectionHeading", fontName="Helvetica-Bold", fontSize=11.5, leading=15, textColor=COL_NAVY_DARK, spaceBefore=10, spaceAfter=5, keepWithNext=True)
    st_subsection = _style("SubHeading", fontName="Helvetica-Bold", fontSize=9.2, leading=12, textColor=COL_SLATE_HDR, spaceBefore=6, spaceAfter=3, keepWithNext=True)
    st_body = _style("BodyTextClean", fontName="Helvetica", fontSize=8.5, leading=12.5, textColor=COL_TEXT_PRIMARY)
    st_muted = _style("MutedText", fontName="Helvetica", fontSize=8, leading=11.5, textColor=COL_TEXT_SECONDARY)
    st_cell = _style("CellText", fontName="Helvetica", fontSize=7.8, leading=10.5, textColor=COL_TEXT_PRIMARY)
    st_cell_bold = _style("CellBold", fontName="Helvetica-Bold", fontSize=7.8, leading=10.5, textColor=COL_TEXT_PRIMARY)
    st_code = _style("CodeBlock", fontName="Courier", fontSize=7.3, leading=10, textColor=COL_NAVY_DARK)
    st_card_hdr = _style("CardHdr", fontName="Helvetica-Bold", fontSize=9.5, leading=12, textColor=colors.white)
    st_card_meta = _style("CardMeta", fontName="Helvetica", fontSize=7.8, leading=10.5, textColor=colors.HexColor("#CBD5E1"))

    def _section_banner(num: str, title: str) -> Table:
        tbl = Table(
            [[Paragraph(f"<font color='#3B82F6'>0{num}</font>&nbsp;&nbsp;{html.escape(title)}", st_section)]],
            colWidths=[usable_w],
        )
        tbl.setStyle(
            TableStyle(
                [
                    ("LINEBELOW", (0, 0), (-1, -1), 1.2, COL_ELECTRIC),
                    ("LEFTPADDING", (0, 0), (-1, -1), 0),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ]
            )
        )
        return tbl

    def _severity_pill_html(sev: str) -> str:
        fg, _ = SEVERITY_COLORS.get(sev, (COL_TEXT_PRIMARY, COL_SURFACE_LIGHT))
        return f"<b><font color='{fg.hexval()}'>{html.escape(sev.upper())}</font></b>"

    elements: list[object] = []

    # =========================================================================
    # TOP BRAND HEADER BANNER
    # =========================================================================
    banner_tbl = Table(
        [
            [
                Paragraph("AVMRPS // VULNERABILITY &amp; RISK ASSESSMENT REPORT", st_kicker),
                Paragraph(
                    f"<font color='#94A3B8'>REPORT ID:</font> <font color='#FFFFFF'><b>{html.escape(report.report_id)}</b></font>",
                    _style("RightMeta", fontName="Courier", fontSize=8, alignment=2, textColor=colors.white),
                ),
            ],
            [
                Paragraph("Security Vulnerability &amp; Tailored Remediation Report", st_banner_title),
                Paragraph(
                    f"Generated {report.generated_at.strftime('%Y-%m-%d %H:%M UTC')}",
                    _style("RightSub", fontName="Helvetica", fontSize=8, alignment=2, textColor=colors.HexColor("#94A3B8")),
                ),
            ],
            [
                Paragraph(
                    f"Scope: <b>{html.escape(report.asset_label)}</b> &nbsp;|&nbsp; "
                    f"Scan: <b>{html.escape(report.scan_job_label)}</b> &nbsp;|&nbsp; "
                    f"Prepared By: <b>{html.escape(report.prepared_by)}</b>",
                    st_banner_sub,
                ),
                "",
            ],
        ],
        colWidths=[usable_w * 0.72, usable_w * 0.28],
    )
    banner_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), COL_NAVY_DARK),
                ("SPAN", (0, 2), (1, 2)),
                ("LINEABOVE", (0, 0), (-1, 0), 3, COL_ELECTRIC),
                ("LEFTPADDING", (0, 0), (-1, -1), 14),
                ("RIGHTPADDING", (0, 0), (-1, -1), 14),
                ("TOPPADDING", (0, 0), (-1, 0), 10),
                ("BOTTOMPADDING", (0, 2), (-1, 2), 11),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    elements.extend([banner_tbl, Spacer(1, 10)])

    # =========================================================================
    # SECTION 1: EXECUTIVE SUMMARY
    # =========================================================================
    elements.append(_section_banner("1", "Executive Summary"))
    elements.append(Spacer(1, 6))

    active_total = report.open_count + report.in_progress_count + report.under_verification_count
    kpi_headers = [
        "TOTAL",
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
        "AVG RISK",
        "SLA COMPLIANCE",
        "SLA BREACHED",
        "OPEN / RESOLVED",
    ]
    kpi_values = [
        str(report.total_findings),
        str(report.critical_count),
        str(report.high_count),
        str(report.medium_count),
        str(report.low_count),
        f"{report.average_risk_score:.2f}",
        f"{report.sla_compliance_pct:.1f}%",
        str(report.sla_breached_count),
        f"{active_total} / {report.remediated_count}",
    ]
    kpi_tbl = Table([kpi_headers, kpi_values], colWidths=[usable_w / 9.0] * 9)
    kpi_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), COL_SLATE_HDR),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#CBD5E1")),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 7),
                ("BACKGROUND", (0, 1), (-1, 1), COL_SURFACE_LIGHT),
                ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 1), (-1, 1), 11),
                ("TEXTCOLOR", (0, 1), (0, 1), COL_NAVY_DARK),
                ("TEXTCOLOR", (1, 1), (1, 1), colors.HexColor("#DC2626")),
                ("TEXTCOLOR", (2, 1), (2, 1), colors.HexColor("#EA580C")),
                ("TEXTCOLOR", (3, 1), (3, 1), colors.HexColor("#CA8A04")),
                ("TEXTCOLOR", (4, 1), (4, 1), colors.HexColor("#0284C7")),
                ("TEXTCOLOR", (5, 1), (5, 1), COL_ELECTRIC_DARK),
                ("TEXTCOLOR", (6, 1), (6, 1), colors.HexColor("#059669")),
                (
                    "TEXTCOLOR",
                    (7, 1),
                    (7, 1),
                    colors.HexColor("#DC2626") if report.sla_breached_count > 0 else colors.HexColor("#059669"),
                ),
                ("TEXTCOLOR", (8, 1), (8, 1), COL_NAVY_DARK),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("GRID", (0, 0), (-1, -1), 0.5, COL_BORDER),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    elements.extend([kpi_tbl, Spacer(1, 8)])

    # Executive Narrative Callout
    narrative_tbl = Table(
        [[Paragraph(_build_executive_narrative(report), st_body)]],
        colWidths=[usable_w],
    )
    narrative_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), COL_ELECTRIC_TINT),
                ("LINEBEFORE", (0, 0), (0, -1), 3, COL_ELECTRIC),
                ("BOX", (0, 0), (-1, -1), 0.4, colors.HexColor("#BFDBFE")),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    elements.extend([narrative_tbl, Spacer(1, 8)])

    # Risk Distribution Chart
    elements.append(Paragraph("Risk Distribution by Severity Band", st_subsection))
    elements.append(_build_risk_bar_drawing(report, width=usable_w))
    elements.append(Spacer(1, 6))

    # Asset / Tier Breakdown Table
    if report.asset_breakdown:
        elements.append(Paragraph("Breakdown by Asset &amp; Criticality Tier", st_subsection))
        ab_data: list[list[object]] = [
            ["Asset / Target", "Tier", "Exposure", "Total", "Critical", "High", "Medium", "Low", "Peak Risk"]
        ]
        for ab in report.asset_breakdown[:12]:
            ab_data.append(
                [
                    Paragraph(f"<b>{html.escape(ab.asset_name)}</b>", st_cell),
                    f"Tier {ab.criticality_tier}",
                    ab.exposure,
                    str(ab.total_findings),
                    str(ab.critical_count),
                    str(ab.high_count),
                    str(ab.medium_count),
                    str(ab.low_count),
                    f"{ab.max_risk:.2f}",
                ]
            )
        ab_tbl = Table(
            ab_data,
            colWidths=[
                usable_w * 0.30,
                usable_w * 0.08,
                usable_w * 0.12,
                usable_w * 0.08,
                usable_w * 0.08,
                usable_w * 0.08,
                usable_w * 0.08,
                usable_w * 0.08,
                usable_w * 0.10,
            ],
            repeatRows=1,
        )
        ab_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), COL_SLATE_HDR),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.8),
                    ("ALIGN", (1, 0), (-1, -1), "CENTER"),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, COL_SURFACE_LIGHT]),
                    ("GRID", (0, 0), (-1, -1), 0.4, COL_BORDER),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        elements.extend([ab_tbl, Spacer(1, 8)])

    # =========================================================================
    # SECTION 2: SCOPE & METHODOLOGY
    # =========================================================================
    elements.append(_section_banner("2", "Scope & Methodology"))
    elements.append(Spacer(1, 6))

    meta_tbl = Table(
        [
            [
                Paragraph("<b>Report ID</b>", st_cell_bold),
                Paragraph(html.escape(report.report_id), st_cell),
                Paragraph("<b>Generated Date (UTC)</b>", st_cell_bold),
                Paragraph(report.generated_at.strftime("%Y-%m-%d %H:%M UTC"), st_cell),
            ],
            [
                Paragraph("<b>Prepared By</b>", st_cell_bold),
                Paragraph(html.escape(report.prepared_by), st_cell),
                Paragraph("<b>Asset Scope</b>", st_cell_bold),
                Paragraph(html.escape(report.asset_label), st_cell),
            ],
            [
                Paragraph("<b>Scan Run Scope</b>", st_cell_bold),
                Paragraph(html.escape(report.scan_job_label), st_cell),
                Paragraph("<b>Applied Filters</b>", st_cell_bold),
                Paragraph(
                    f"Severity={html.escape(report.severity_filter)} · Status={html.escape(report.status_filter)}",
                    st_cell,
                ),
            ],
            [
                Paragraph("<b>Risk Scoring Model</b>", st_cell_bold),
                Paragraph(
                    "Risk = CVSS Base × Asset Weight (1.00–2.00) × Threat Multiplier (1.50 if CISA KEV or EPSS ≥ 0.70, else 1.00)",
                    st_cell,
                ),
                Paragraph("<b>SLA Policy</b>", st_cell_bold),
                Paragraph("Critical ≥15 (48h) · High 10–14.9 (14d) · Medium 5–9.9 (30d) · Low &lt;5 (90d)", st_cell),
            ],
        ],
        colWidths=[usable_w * 0.15, usable_w * 0.35, usable_w * 0.16, usable_w * 0.34],
    )
    meta_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), COL_SURFACE_LIGHT),
                ("BACKGROUND", (2, 0), (2, -1), COL_SURFACE_LIGHT),
                ("GRID", (0, 0), (-1, -1), 0.4, COL_BORDER),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    elements.extend([meta_tbl, Spacer(1, 8)])

    if report.scan_tools:
        tool_rows: list[list[object]] = [
            ["Engine", "Mode", "Target URL / Image", "Executed (UTC)", "Normalized Findings"]
        ]
        for t in report.scan_tools[:10]:
            tool_rows.append(
                [
                    Paragraph(f"<b>{html.escape(t.scanner_display)}</b>", st_cell),
                    t.scan_mode,
                    Paragraph(html.escape(t.target), st_cell),
                    t.executed_at.strftime("%Y-%m-%d %H:%M UTC"),
                    str(t.total_findings),
                ]
            )
        tools_tbl = Table(
            tool_rows,
            colWidths=[usable_w * 0.25, usable_w * 0.09, usable_w * 0.36, usable_w * 0.17, usable_w * 0.13],
            repeatRows=1,
        )
        tools_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), COL_SLATE_HDR),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.8),
                    ("ALIGN", (1, 0), (1, -1), "CENTER"),
                    ("ALIGN", (4, 0), (4, -1), "CENTER"),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, COL_SURFACE_LIGHT]),
                    ("GRID", (0, 0), (-1, -1), 0.4, COL_BORDER),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        elements.append(
            KeepTogether([Paragraph("Tools &amp; Engines Executed", st_subsection), tools_tbl, Spacer(1, 6)])
        )
    else:
        elements.extend(
            [
                Paragraph("Tools &amp; Engines Executed", st_subsection),
                Paragraph("No scan jobs recorded in the selected scope.", st_muted),
            ]
        )

    if report.detected_technologies:
        tech_rows: list[list[object]] = [
            ["Technology", "Version", "Category", "Support / EOL", "Asset / Scope", "Source & Conf."]
        ]
        eol_flagged: list[ReportTechnologyRow] = []
        for tech in report.detected_technologies[:30]:
            ver_html = (
                f"<font name='Courier' color='#1D4ED8'><b>{html.escape(tech.version)}</b></font>"
                if tech.version and tech.version != "—"
                else "<font color='#64748B'>—</font>"
            )
            if tech.eol_status == EOL_STATUS_END_OF_LIFE:
                eol_flagged.append(tech)
                eol_html = (
                    f"<font color='#DC2626'><b>END OF LIFE</b></font><br/>"
                    f"<font size='6.5' color='#991B1B'>{html.escape(tech.eol_date or '')}</font>"
                )
            elif tech.eol_status == EOL_STATUS_APPROACHING:
                eol_flagged.append(tech)
                eol_html = (
                    f"<font color='#B45309'><b>EOL &lt; 90d</b></font><br/>"
                    f"<font size='6.5' color='#92400E'>{html.escape(tech.eol_date or '')}</font>"
                )
            elif tech.eol_status == EOL_STATUS_SUPPORTED:
                eol_html = (
                    f"<font color='#059669'><b>Supported</b></font><br/>"
                    f"<font size='6.5' color='#64748B'>until {html.escape(tech.eol_date or '')}</font>"
                )
            else:
                eol_html = "<font color='#64748B'>—</font>"

            tech_rows.append(
                [
                    Paragraph(f"<b>{html.escape(tech.name)}</b>", st_cell),
                    Paragraph(ver_html, st_cell),
                    Paragraph(html.escape(tech.category), st_cell),
                    Paragraph(eol_html, st_cell),
                    Paragraph(html.escape(tech.asset_scope), st_cell),
                    Paragraph(
                        f"{html.escape(tech.source)} <font color='#64748B'>({html.escape(tech.confidence)})</font>",
                        st_cell,
                    ),
                ]
            )
        tech_tbl = Table(
            tech_rows,
            colWidths=[
                usable_w * 0.20,
                usable_w * 0.12,
                usable_w * 0.16,
                usable_w * 0.16,
                usable_w * 0.19,
                usable_w * 0.17,
            ],
            repeatRows=1,
        )
        tech_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), COL_SLATE_HDR),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.6),
                    ("ALIGN", (1, 0), (1, -1), "CENTER"),
                    ("ALIGN", (3, 0), (3, -1), "CENTER"),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, COL_SURFACE_LIGHT]),
                    ("GRID", (0, 0), (-1, -1), 0.4, COL_BORDER),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        tech_block: list[object] = [
            Paragraph("Detected Technology Stack &amp; Versioning", st_subsection),
            tech_tbl,
        ]
        if eol_flagged:
            flagged_desc = "; ".join(
                f"{html.escape(t.name)} {html.escape(t.version)} ({html.escape(t.eol_message or t.eol_status)})"
                for t in eol_flagged[:6]
            )
            eol_callout = Table(
                [
                    [
                        Paragraph(
                            f"<font color='#991B1B'><b>End-of-Support / EOL Runtime Warning:</b></font> "
                            f"{flagged_desc}. Unsupported runtimes stop receiving vendor security patches and "
                            f"should be scheduled for upgrade even when no active CVE alerts have fired.",
                            st_cell,
                        )
                    ]
                ],
                colWidths=[usable_w],
            )
            eol_callout.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#FEF2F2")),
                        ("BOX", (0, 0), (-1, -1), 0.7, colors.HexColor("#EF4444")),
                        ("LEFTPADDING", (0, 0), (-1, -1), 8),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                        ("TOPPADDING", (0, 0), (-1, -1), 5),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                    ]
                )
            )
            tech_block.extend([Spacer(1, 4), eol_callout])
        tech_block.append(Spacer(1, 6))
        elements.append(KeepTogether(tech_block))
    else:
        elements.extend(
            [
                Paragraph("Detected Technology Stack &amp; Versioning", st_subsection),
                Paragraph(
                    "No technology stack fingerprints recorded for this assessment scope.",
                    st_muted,
                ),
                Spacer(1, 4),
            ]
        )

    limits_tbl = Table(
        [
            [
                Paragraph(
                    "<b>Limitations &amp; Exclusions:</b> Results reflect point-in-time automated and/or AI-assisted testing strictly within the authorized target scope and authentication state shown above. Absence of findings on unassessed endpoints, out-of-scope hosts, or post-authentication workflows does not imply those systems are free of vulnerabilities.",
                    st_muted,
                )
            ]
        ],
        colWidths=[usable_w],
    )
    limits_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), COL_SURFACE_LIGHT),
                ("BOX", (0, 0), (-1, -1), 0.4, COL_BORDER),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    elements.extend([limits_tbl, Spacer(1, 8)])

    # =========================================================================
    # SECTION 3: PRIORITIZED FINDINGS TABLE
    # =========================================================================
    elements.append(_section_banner("3", "Prioritized Findings Table"))
    elements.append(Spacer(1, 6))

    max_pdf_rows = 250
    display_rows = report.rows[:max_pdf_rows]
    f_table_data: list[list[object]] = [
        [
            "ID / CVE / CWE",
            "Title / Category",
            "Asset & Tier",
            "Exposure",
            "CVSS / Risk",
            "Assigned Owner",
            "Status & SLA (UTC)",
        ]
    ]
    if not display_rows:
        f_table_data.append(["No findings match the selected filters.", "", "", "", "", "", ""])
    else:
        for r in display_rows:
            id_lines = [f"<b><font color='#1D4ED8'>{html.escape(r.cve_id)}</font></b>"]
            if r.effective_cwe:
                id_lines.append(f"<font size='7' color='#475569'>{html.escape(r.effective_cwe)}</font>")
            if r.confidence:
                id_lines.append(f"<font size='6.8' color='#059669'>{html.escape(r.confidence)}</font>")

            cvss_bits = [f"CVSS <b>{r.cvss_base_score:.1f}</b> · Risk <b>{r.calculated_risk:.2f}</b>"]
            intel_tags = [_severity_pill_html(r.severity_label)]
            if r.in_cisa_kev:
                intel_tags.append("<b><font color='#DC2626'>[KEV]</font></b>")
            if r.epss_probability is not None:
                intel_tags.append(f"<font size='7' color='#475569'>EPSS {r.epss_probability * 100:.0f}%</font>")
            cvss_bits.append(" ".join(intel_tags))

            owner_str = (
                f"<b>{html.escape(r.assigned_user_name)}</b><br/><font size='6.8' color='#64748B'>{html.escape(r.assigned_user_email or '')}</font>"
                if r.assigned_user_name
                else "<font color='#64748B'>Unassigned</font>"
            )

            sla_str = (
                r.sla_due_date.strftime("%Y-%m-%d %H:%M")
                + (" <font color='#DC2626'><b>(BREACHED)</b></font>" if r.is_sla_breached else "")
                if r.sla_due_date
                else "N/A"
            )
            status_cell = f"<b>{html.escape(r.status)}</b><br/><font size='7' color='#475569'>{sla_str}</font>"

            f_table_data.append(
                [
                    Paragraph("<br/>".join(id_lines), st_cell),
                    Paragraph(html.escape(r.title), st_cell),
                    Paragraph(
                        f"<b>{html.escape(r.display_asset)}</b><br/><font size='7' color='#64748B'>Tier {r.criticality_tier} · {html.escape(r.scanner_type)}</font>",
                        st_cell,
                    ),
                    Paragraph(html.escape(r.exposure), st_cell),
                    Paragraph("<br/>".join(cvss_bits), st_cell),
                    Paragraph(owner_str, st_cell),
                    Paragraph(status_cell, st_cell),
                ]
            )

    findings_tbl = Table(
        f_table_data,
        colWidths=[
            usable_w * 0.14,
            usable_w * 0.20,
            usable_w * 0.17,
            usable_w * 0.08,
            usable_w * 0.14,
            usable_w * 0.14,
            usable_w * 0.13,
        ],
        repeatRows=1,
    )
    findings_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), COL_NAVY_DARK),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 7.8),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, COL_SURFACE_LIGHT]),
                ("GRID", (0, 0), (-1, -1), 0.4, COL_BORDER),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    elements.append(findings_tbl)
    if len(report.rows) > max_pdf_rows:
        elements.extend(
            [
                Spacer(1, 4),
                Paragraph(
                    f"<i>Showing top {max_pdf_rows} of {len(report.rows)} findings sorted by risk score. Export CSV for the full dataset.</i>",
                    st_muted,
                ),
            ]
        )
    elements.append(Spacer(1, 10))

    # =========================================================================
    # SECTION 4: TECHNICAL DETAILS & TAILORED ACTION PLANS (ONE CARD PER FINDING)
    # =========================================================================
    sec4_banner = _section_banner("4", "Technical Details & Tailored Action Plans")

    max_detail_cards = 40
    if not display_rows:
        elements.append(
            KeepTogether(
                [
                    sec4_banner,
                    Spacer(1, 6),
                    Paragraph("No vulnerability action plans to display for the selected filter scope.", st_muted),
                ]
            )
        )
    else:
        for idx, r in enumerate(display_rows[:max_detail_cards], start=1):
            root_cause, impact, _ = _parse_description_blocks(r.description)
            remediation_steps, verification_text = build_tailored_remediation_steps(r)
            sev_fg, _ = SEVERITY_COLORS.get(r.severity_label, (COL_ELECTRIC, COL_SURFACE_LIGHT))

            owner_label = r.assigned_user_name or "Unassigned"
            sla_label = (
                r.sla_due_date.strftime("%Y-%m-%d %H:%M UTC") if r.sla_due_date else "N/A"
            )
            cwe_suffix = f" · {r.effective_cwe}" if r.effective_cwe else ""

            # Card Header Bar
            card_header = Table(
                [
                    [
                        Paragraph(
                            f"<font color='#60A5FA'>#{idx:02d} {html.escape(r.cve_id)}{html.escape(cwe_suffix)}</font> — {html.escape(r.title)}",
                            st_card_hdr,
                        ),
                        Paragraph(
                            f"<font color='{sev_fg.hexval()}'><b>{html.escape(r.severity_label.upper())}</b></font> · Risk <b>{r.calculated_risk:.2f}</b>",
                            _style("CardSev", fontName="Helvetica-Bold", fontSize=8.2, alignment=2, textColor=colors.white),
                        ),
                    ],
                    [
                        Paragraph(
                            f"Asset: <b>{html.escape(r.display_asset)}</b> (Tier {r.criticality_tier}, {html.escape(r.exposure)}) · Scanner: {html.escape(r.scanner_type)}",
                            st_card_meta,
                        ),
                        Paragraph(
                            f"Owner: {html.escape(owner_label)} · SLA: {html.escape(sla_label)}",
                            _style("CardMetaR", fontName="Helvetica", fontSize=7.6, alignment=2, textColor=colors.HexColor("#CBD5E1")),
                        ),
                    ],
                ],
                colWidths=[usable_w * 0.68, usable_w * 0.32],
            )
            card_header.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, -1), COL_SLATE_DARK),
                        ("LINEABOVE", (0, 0), (-1, 0), 2.5, sev_fg),
                        ("LEFTPADDING", (0, 0), (-1, -1), 10),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                        ("TOPPADDING", (0, 0), (-1, 0), 6),
                        ("BOTTOMPADDING", (0, 1), (-1, 1), 6),
                    ]
                )
            )

            # Card Body Content
            body_parts: list[list[object]] = []

            desc_html = f"<b>Description &amp; Root Cause:</b> {_format_inline_code_html(root_cause or r.title)}"
            if impact:
                desc_html += f"<br/><b>Impact:</b> {_format_inline_code_html(impact)}"
            body_parts.append([Paragraph(desc_html, st_body)])

            # Evidence / PoC block
            ev_lines: list[str] = []
            if r.endpoint_url:
                ev_lines.append(f"Endpoint: {r.http_method or 'HTTP'} {r.endpoint_url}")
            elif r.port:
                ev_lines.append(f"Service: {r.hostname}:{r.port}/{r.protocol}")
            if r.parameter:
                ev_lines.append(f"Parameter: {r.parameter}")
            if r.confidence:
                ev_lines.append(f"Validation Confidence: {r.confidence}")
            if r.evidence:
                trimmed_ev = r.evidence.strip()
                if len(trimmed_ev) > 900:
                    trimmed_ev = trimmed_ev[:897] + "..."
                ev_lines.append(trimmed_ev)
            else:
                ev_lines.append(
                    f"Detected by {SCANNER_DISPLAY_NAMES.get(r.scanner_type, r.scanner_type)} on {r.display_asset} (CVSS {r.cvss_base_score:.1f})."
                )
            ev_html = "<br/>".join(html.escape(line) for line in "\n".join(ev_lines).splitlines())
            ev_box = Table(
                [
                    [Paragraph("<b>Validation Evidence / Proof of Concept</b>", st_cell_bold)],
                    [Paragraph(ev_html, st_code)],
                ],
                colWidths=[usable_w - 20],
            )
            ev_box.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, -1), COL_CODE_BG),
                        ("BOX", (0, 0), (-1, -1), 0.4, COL_BORDER),
                        ("LEFTPADDING", (0, 0), (-1, -1), 8),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                        ("TOPPADDING", (0, 0), (-1, 0), 5),
                        ("BOTTOMPADDING", (0, 1), (-1, 1), 6),
                    ]
                )
            )
            body_parts.append([ev_box])

            # Tailored Step-by-Step Remediation
            rem_lines = ["<b>Tailored Step-by-Step Remediation:</b>"]
            for s_idx, step_txt in enumerate(remediation_steps, start=1):
                rem_lines.append(f"&nbsp;&nbsp;<b>{s_idx}.</b> {_format_inline_code_html(step_txt)}")
            body_parts.append([Paragraph("<br/>".join(rem_lines), st_body)])

            # Verification Criteria
            body_parts.append(
                [
                    Paragraph(
                        f"<b><font color='#1D4ED8'>Verification Criteria:</font></b> {_format_inline_code_html(verification_text)}",
                        st_body,
                    )
                ]
            )

            card_body = Table(body_parts, colWidths=[usable_w])
            card_body.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, -1), colors.white),
                        ("BOX", (0, 0), (-1, -1), 0.6, COL_BORDER),
                        ("LEFTPADDING", (0, 0), (-1, -1), 10),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                        ("TOPPADDING", (0, 0), (-1, -1), 5),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                    ]
                )
            )

            if idx == 1:
                elements.append(KeepTogether([sec4_banner, Spacer(1, 6), card_header, card_body, Spacer(1, 8)]))
            else:
                elements.append(KeepTogether([card_header, card_body, Spacer(1, 8)]))

        if len(display_rows) > max_detail_cards:
            elements.append(
                Paragraph(
                    f"<i>Detailed technical action plans shown for the top {max_detail_cards} prioritized findings. Filter by asset or scan run for granular per-system remediation packets.</i>",
                    st_muted,
                )
            )

    # =========================================================================
    # SECTION 5: EXCEPTIONS & RISK ACCEPTANCE LOG
    # =========================================================================
    elements.append(_section_banner("5", "Exceptions & Risk Acceptance Log"))
    elements.append(Spacer(1, 6))

    if not report.exceptions:
        exc_empty = Table(
            [
                [
                    Paragraph(
                        "No formal risk exceptions or deferred findings recorded for this assessment scope.",
                        st_muted,
                    )
                ]
            ],
            colWidths=[usable_w],
        )
        exc_empty.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), COL_SURFACE_LIGHT),
                    ("BOX", (0, 0), (-1, -1), 0.4, COL_BORDER),
                    ("LEFTPADDING", (0, 0), (-1, -1), 10),
                    ("TOPPADDING", (0, 0), (-1, -1), 7),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                ]
            )
        )
        elements.extend([exc_empty, Spacer(1, 10)])
    else:
        exc_rows: list[list[object]] = [
            ["Finding ID", "Approver", "Business Justification", "Compensating Controls", "Mandatory Review Date"]
        ]
        for ex in report.exceptions:
            exc_rows.append(
                [
                    Paragraph(f"<b>{html.escape(ex.finding_id_label)}</b><br/><font size='7' color='#64748B'>{html.escape(ex.status)}</font>", st_cell),
                    Paragraph(html.escape(ex.approver), st_cell),
                    Paragraph(html.escape(ex.justification), st_cell),
                    Paragraph(html.escape(ex.compensating_controls), st_cell),
                    Paragraph(html.escape(ex.review_date), st_cell),
                ]
            )
        exc_tbl = Table(
            exc_rows,
            colWidths=[usable_w * 0.22, usable_w * 0.18, usable_w * 0.26, usable_w * 0.22, usable_w * 0.12],
            repeatRows=1,
        )
        exc_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), COL_SLATE_HDR),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.8),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, COL_SURFACE_LIGHT]),
                    ("GRID", (0, 0), (-1, -1), 0.4, COL_BORDER),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        elements.extend([exc_tbl, Spacer(1, 10)])

    # =========================================================================
    # SECTION 6: VERIFICATION & CLOSURE LOG
    # =========================================================================
    elements.append(_section_banner("6", "Verification & Closure Log"))
    elements.append(Spacer(1, 6))

    if not report.verifications:
        ver_empty = Table(
            [
                [
                    Paragraph(
                        "Pending verification rescans. Follow-up scans in AVMRPS will automatically populate closure timestamps and evidence here.",
                        st_muted,
                    )
                ]
            ],
            colWidths=[usable_w],
        )
        ver_empty.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), COL_SURFACE_LIGHT),
                    ("BOX", (0, 0), (-1, -1), 0.4, COL_BORDER),
                    ("LEFTPADDING", (0, 0), (-1, -1), 10),
                    ("TOPPADDING", (0, 0), (-1, -1), 7),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                ]
            )
        )
        elements.append(ver_empty)
    else:
        ver_rows: list[list[object]] = [
            ["Finding ID", "Previous Status", "Current Status", "Rescan Job / Date (UTC)", "Verified By / Deployment Notes"]
        ]
        for vr in report.verifications[:50]:
            ver_rows.append(
                [
                    Paragraph(f"<b>{html.escape(vr.finding_id_label)}</b>", st_cell),
                    Paragraph(html.escape(vr.previous_status), st_cell),
                    Paragraph(f"<b><font color='#059669'>{html.escape(vr.current_status)}</font></b>", st_cell),
                    Paragraph(html.escape(vr.rescan_date), st_cell),
                    Paragraph(html.escape(vr.verified_by_notes), st_cell),
                ]
            )
        ver_tbl = Table(
            ver_rows,
            colWidths=[usable_w * 0.24, usable_w * 0.13, usable_w * 0.13, usable_w * 0.18, usable_w * 0.32],
            repeatRows=1,
        )
        ver_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), COL_SLATE_HDR),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.8),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, COL_SURFACE_LIGHT]),
                    ("GRID", (0, 0), (-1, -1), 0.4, COL_BORDER),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        elements.append(ver_tbl)

    elements.extend([Spacer(1, 8), HRFlowable(width="100%", thickness=0.5, color=COL_BORDER_LIGHT)])
    doc.build(elements, onFirstPage=_draw_chrome, onLaterPages=_draw_chrome)
    return buf.getvalue()
