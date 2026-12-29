import re
from datetime import datetime
from typing import Annotated, Any, Literal, Optional
from uuid import UUID

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

from app.db.models import FindingStatus, ScanMode, ScannerType, UserRole
from app.services.active_scanner import validate_active_scan_target

EMAIL_REGEX = re.compile(
    r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$"
)


def _validate_local_email(value: str) -> str:
    cleaned = value.strip().lower()
    if len(cleaned) > 255 or not EMAIL_REGEX.match(cleaned):
        raise ValueError("Invalid email address format")
    return cleaned


LocalEmailStr = Annotated[str, AfterValidator(_validate_local_email)]


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    email: LocalEmailStr
    full_name: str
    role: str
    is_active: bool
    mfa_enabled: bool = False
    mfa_required: bool = False
    mfa_effectively_required: bool = False
    assigned_findings_count: int = 0
    created_at: datetime


class SetupStatusOut(BaseModel):
    needs_setup: bool


class RegisterRequest(BaseModel):
    email: LocalEmailStr
    password: str = Field(min_length=8, max_length=128)
    full_name: str = Field(min_length=1, max_length=255)
    role: UserRole = UserRole.SECOPS


class LoginRequest(BaseModel):
    email: LocalEmailStr
    password: str


class MfaSetupOut(BaseModel):
    secret: str
    otpauth_uri: str
    qr_code_data_url: str


class TokenOut(BaseModel):
    access_token: Optional[str] = None
    token_type: str = "bearer"
    user: Optional[UserOut] = None
    mfa_required: bool = False
    mfa_setup_required: bool = False
    mfa_token: Optional[str] = None
    mfa_setup: Optional[MfaSetupOut] = None
    recovery_codes: Optional[list[str]] = None


class MfaVerifySetupRequest(BaseModel):
    code: str = Field(min_length=6, max_length=16)


class MfaVerifySetupOut(BaseModel):
    mfa_enabled: bool
    recovery_codes: list[str]


class MfaDisableRequest(BaseModel):
    password: Optional[str] = None
    code: Optional[str] = Field(default=None, max_length=32)


class MfaStatusOut(BaseModel):
    mfa_enabled: bool


class MfaLoginRequest(BaseModel):
    mfa_token: str = Field(min_length=10)
    code: str = Field(min_length=6, max_length=32)


class UserMfaPolicyUpdateRequest(BaseModel):
    mfa_required: bool


class AdminResetMfaRequest(BaseModel):
    set_required: Optional[bool] = None


class GlobalMfaPolicyOut(BaseModel):
    enforce_mfa_for_admins: bool = False
    enforce_mfa_for_all: bool = False


class GlobalMfaPolicyUpdateRequest(BaseModel):
    enforce_mfa_for_admins: Optional[bool] = None
    enforce_mfa_for_all: Optional[bool] = None


class ForgotPasswordRequest(BaseModel):
    email: LocalEmailStr


class ResetPasswordRequest(BaseModel):
    token: str = Field(min_length=16, max_length=256)
    new_password: str = Field(min_length=8, max_length=128)


class AdminTempPasswordRequest(BaseModel):
    temporary_password: str = Field(min_length=8, max_length=128)


class MessageOut(BaseModel):
    message: str
    recipient_email: Optional[str] = None


class UserFindingAccessOut(BaseModel):
    user_id: UUID
    granted_finding_ids: list[UUID]
    assigned_finding_ids: list[UUID]
    effective_finding_ids: list[UUID]


class UserFindingAccessUpdateRequest(BaseModel):
    finding_ids: list[UUID] = Field(default_factory=list)


class UserUpdateRequest(BaseModel):
    role: Optional[UserRole] = None
    is_active: Optional[bool] = None
    full_name: Optional[str] = Field(default=None, min_length=1, max_length=255)


class AssetCreate(BaseModel):
    hostname: str = Field(min_length=1, max_length=255)
    ip_address: Optional[str] = None
    operating_system: Optional[str] = Field(default=None, max_length=255)
    criticality_tier: int = Field(default=3, ge=1, le=5)
    environment: Literal["Production", "Staging", "DMZ", "Internal", "Lab"] = "Lab"
    project_name: Optional[str] = Field(default=None, max_length=128)
    exposure: Optional[Literal["Internal", "External"]] = None
    compensating_controls: list[str] = Field(default_factory=list)
    owner_email: Optional[LocalEmailStr] = None


class AssetUpdate(BaseModel):
    hostname: Optional[str] = Field(default=None, min_length=1, max_length=255)
    ip_address: Optional[str] = None
    operating_system: Optional[str] = Field(default=None, max_length=255)
    criticality_tier: Optional[int] = Field(default=None, ge=1, le=5)
    environment: Optional[Literal["Production", "Staging", "DMZ", "Internal", "Lab"]] = None
    project_name: Optional[str] = Field(default=None, max_length=128)
    exposure: Optional[Literal["Internal", "External"]] = None
    compensating_controls: Optional[list[str]] = None
    owner_email: Optional[LocalEmailStr] = None


class DetectedTechnologyOut(BaseModel):
    name: str
    version: Optional[str] = None
    category: str = "Technology"
    source: str = "HTTP_PROBE"
    confidence: str = "MEDIUM"
    evidence: Optional[str] = None
    eol_status: Optional[str] = None
    eol_date: Optional[str] = None
    eol_days_remaining: Optional[int] = None
    eol_cycle: Optional[str] = None
    eol_message: Optional[str] = None


class AssetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    hostname: str
    ip_address: Optional[str]
    operating_system: Optional[str]
    criticality_tier: int
    environment: str = "Lab"
    project_name: Optional[str] = None
    exposure: str = "Internal"
    compensating_controls: list[str] = Field(default_factory=list)
    owner_email: Optional[str]
    detected_technologies: list[DetectedTechnologyOut] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime
    open_findings_count: int = 0
    critical_count: int = 0
    max_risk_score: float = 0.0
    recalculated_findings: int = 0


class AssetFindingsSummaryOut(BaseModel):
    total: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    peak_risk_score: float = 0.0
    open_count: int = 0
    remediated_count: int = 0


class AssetRecentScanOut(BaseModel):
    id: UUID
    original_filename: str
    scanner_type: str
    scan_mode: str = ScanMode.SAFE.value
    target: Optional[str] = None
    status: str
    total_findings: int = 0
    created_at: datetime


class AssetDetailOut(BaseModel):
    id: UUID
    hostname: str
    ip_address: Optional[str]
    asset_type: str
    operating_system: Optional[str]
    os: Optional[str]
    environment: str = "Lab"
    project_name: Optional[str] = None
    exposure: str
    compensating_controls: list[str] = Field(default_factory=list)
    criticality_tier: int
    tier: int
    owner_email: Optional[str]
    created_at: datetime
    updated_at: datetime
    last_scanned_at: Optional[datetime] = None
    detected_technologies: list[DetectedTechnologyOut] = Field(default_factory=list)
    findings_summary: AssetFindingsSummaryOut
    recent_scans: list[AssetRecentScanOut] = Field(default_factory=list)


class DiffScanSummary(BaseModel):
    id: UUID
    scanner_type: str
    original_filename: str
    status: str
    created_at: datetime


class DiffPortItem(BaseModel):
    port: int
    protocol: str
    label: str


class DiffTechUpgradeItem(BaseModel):
    name: str
    category: str
    from_version: Optional[str] = None
    to_version: Optional[str] = None
    eol_status: Optional[str] = None
    eol_date: Optional[str] = None
    eol_message: Optional[str] = None


class DiffCveItem(BaseModel):
    cve_id: str
    title: str
    cvss_base_score: float = 0.0
    port: int = 0
    protocol: str = "tcp"


class AssetDiffSummary(BaseModel):
    new_ports_count: int = 0
    removed_ports_count: int = 0
    new_technologies_count: int = 0
    upgraded_technologies_count: int = 0
    new_cves_count: int = 0
    fixed_cves_count: int = 0


class AssetDiffOut(BaseModel):
    asset_id: UUID
    hostname: str
    base_scan: Optional[DiffScanSummary] = None
    compare_scan: Optional[DiffScanSummary] = None
    new_ports: list[DiffPortItem] = Field(default_factory=list)
    removed_ports: list[DiffPortItem] = Field(default_factory=list)
    new_technologies: list[DetectedTechnologyOut] = Field(default_factory=list)
    upgraded_technologies: list[DiffTechUpgradeItem] = Field(default_factory=list)
    new_cves: list[DiffCveItem] = Field(default_factory=list)
    fixed_cves: list[DiffCveItem] = Field(default_factory=list)
    summary: AssetDiffSummary


class ScanScheduleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    scanner_type: Literal[
        ScannerType.TRIVY,
        ScannerType.NMAP_VULNERS,
        ScannerType.NUCLEI,
    ]
    target: str = Field(min_length=1, max_length=512)
    target_hostname: Optional[str] = Field(default=None, max_length=255)
    schedule_preset: Literal["daily", "weekly", "custom"] = "daily"
    cron_expression: Optional[str] = Field(default=None, max_length=64)

    @model_validator(mode="after")
    def _validate_target(self) -> "ScanScheduleCreate":
        self.target = validate_active_scan_target(self.scanner_type, self.target)
        self.name = self.name.strip()
        if self.target_hostname is not None:
            self.target_hostname = self.target_hostname.strip() or None
        return self


class ScanScheduleUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=160)
    is_active: Optional[bool] = None
    schedule_preset: Optional[Literal["daily", "weekly", "custom"]] = None
    cron_expression: Optional[str] = Field(default=None, max_length=64)


class ScanScheduleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    created_by_user_id: UUID
    scanner_type: str
    target: str
    target_hostname: Optional[str] = None
    schedule_preset: str
    cron_expression: str
    is_active: bool
    last_run_at: Optional[datetime] = None
    next_run_at: Optional[datetime] = None
    last_scan_job_id: Optional[UUID] = None
    created_at: datetime
    updated_at: datetime


class ScanJobOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    user_id: UUID
    original_filename: str
    scanner_type: ScannerType | str
    scan_mode: str = ScanMode.SAFE.value
    target: Optional[str] = None
    target_hostname: Optional[str] = None
    authorized_by_user_id: Optional[UUID] = None
    status: str
    celery_task_id: Optional[str] = None
    external_task_id: Optional[str] = None
    total_findings: int
    detected_technologies: list[DetectedTechnologyOut] = Field(default_factory=list)
    error_message: Optional[str]
    created_at: datetime
    updated_at: datetime


class OpenvasHealthOut(BaseModel):
    enabled: bool
    reachable: bool
    feeds_synced: bool
    gvmd_version: Optional[str] = None
    message: str
    start_command: str


class ScannerCapabilitiesOut(BaseModel):
    strix_enabled: bool
    strix_llm_configured: bool
    openvas_enabled: bool = False
    openvas_reachable: bool = False
    openvas_feeds_synced: bool = False
    openvas_gvmd_version: Optional[str] = None
    openvas_message: str = ""
    openvas_start_command: str = "docker compose -f docker-compose.openvas.yml up -d"


class ActiveScanRequest(BaseModel):
    scanner_type: Literal[
        ScannerType.TRIVY,
        ScannerType.NMAP_VULNERS,
        ScannerType.OPENVAS,
        ScannerType.NUCLEI,
        ScannerType.STRIX,
    ]
    target: str = Field(min_length=1, max_length=512)
    scan_mode: ScanMode = ScanMode.SAFE
    authorized: bool = False
    target_hostname: Optional[str] = Field(default=None, max_length=255)
    scan_profile: Optional[str] = Field(default="Full and fast", max_length=64)

    @model_validator(mode="after")
    def _validate_target(self) -> "ActiveScanRequest":
        self.target = validate_active_scan_target(self.scanner_type, self.target)
        if self.target_hostname is not None:
            cleaned_host = self.target_hostname.strip()
            self.target_hostname = cleaned_host or None
        if self.scan_profile is not None:
            cleaned_profile = self.scan_profile.strip()
            self.scan_profile = cleaned_profile or "Full and fast"
        return self


class VulnerabilityOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    cve_id: str
    title: str
    description: Optional[str]
    cvss_base_score: float
    cvss_vector: Optional[str]
    in_cisa_kev: bool
    epss_probability: Optional[float]
    cached_at: Optional[datetime]


class AssetSummaryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    hostname: str
    ip_address: Optional[str]
    operating_system: Optional[str]
    criticality_tier: int
    environment: str = "Lab"
    project_name: Optional[str] = None
    exposure: str = "Internal"
    compensating_controls: list[str] = Field(default_factory=list)
    owner_email: Optional[str]
    detected_technologies: list[DetectedTechnologyOut] = Field(default_factory=list)


class TicketOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    finding_id: UUID
    assigned_user_id: Optional[UUID]
    assigned_user_name: Optional[str] = None
    status: str
    sla_due_date: datetime
    created_at: datetime
    closed_at: Optional[datetime]
    is_sla_breached: bool = False


class AuditLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    ticket_id: Optional[UUID]
    actor_id: Optional[UUID]
    actor_name: Optional[str] = None
    action: str
    state_before: Optional[dict[str, Any]]
    state_after: Optional[dict[str, Any]]
    created_at: datetime


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    asset_id: UUID
    vuln_id: UUID
    scan_job_id: UUID
    scanner_type: str
    port: int
    protocol: str
    cwe_id: Optional[str] = None
    endpoint_url: Optional[str] = None
    http_method: Optional[str] = None
    parameter: Optional[str] = None
    evidence: Optional[str] = None
    confidence: Optional[str] = None
    validation_status: str = "UNVERIFIED"
    validation_evidence: Optional[dict[str, Any]] = None
    exception_status: str = "NONE"
    exception_reason: Optional[str] = None
    exception_duration_days: Optional[int] = None
    exception_expires_at: Optional[datetime] = None
    exception_requested_by: Optional[UUID] = None
    exception_approved_by: Optional[UUID] = None
    detected_by_scanners: list[str] = Field(default_factory=list)
    confirmation_count: int = 1
    risk_breakdown: dict[str, Any] = Field(default_factory=dict)
    compensating_controls: list[str] = Field(default_factory=list)
    blast_radius_count: int = 1
    blast_radius_high_tier_count: int = 0
    calculated_risk: float
    severity_label: str
    status: str
    first_detected_at: datetime
    last_seen_at: datetime
    resolved_at: Optional[datetime]
    asset: AssetSummaryOut
    vulnerability: VulnerabilityOut
    ticket: Optional[TicketOut] = None


class MentionableUserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    full_name: str
    email: str
    role: str
    initials: str


class CommentAttachmentOut(BaseModel):
    id: UUID
    filename: str
    content_type: str
    size_bytes: int
    uploaded_at: datetime
    download_url: str


class VulnerabilityCommentOut(BaseModel):
    id: UUID
    finding_id: UUID
    author_id: UUID
    author_name: str
    author_email: str
    author_role: str
    author_initials: str
    body: str
    mentioned_users: list[MentionableUserOut] = Field(default_factory=list)
    attachments: list[CommentAttachmentOut] = Field(default_factory=list)
    created_at: datetime


class FindingDetailOut(FindingOut):
    audit_logs: list[AuditLogOut] = Field(default_factory=list)
    comment_count: int = 0


class FindingListResponse(BaseModel):
    total: int
    items: list[FindingOut]


class FindingUpdateRequest(BaseModel):
    status: Optional[FindingStatus] = None
    assigned_user_id: Optional[UUID] = None
    compensating_controls: Optional[list[str]] = None
    comment: Optional[str] = Field(default=None, max_length=500)


class FindingValidateRequest(BaseModel):
    authorized: bool = False
    target_url: Optional[str] = Field(default=None, max_length=512)


class ExceptionRequestCreate(BaseModel):
    duration_days: Literal[30, 60, 90] = 30
    reason: str = Field(min_length=5, max_length=2000)


class ExceptionDecisionRequest(BaseModel):
    decision: Literal["APPROVED", "REJECTED"]
    duration_days: Optional[Literal[30, 60, 90]] = None
    comment: Optional[str] = Field(default=None, max_length=1000)


class ApiTokenCreate(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    scopes: list[Literal["scans:upload", "policy:check"]] = Field(
        default_factory=lambda: ["scans:upload", "policy:check"], min_length=1
    )
    expires_in_days: Optional[int] = Field(default=90, ge=1, le=365)


class ApiTokenOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    token_prefix: str
    scopes: list[str]
    created_by: UUID
    expires_at: Optional[datetime] = None
    last_used_at: Optional[datetime] = None
    revoked_at: Optional[datetime] = None
    created_at: datetime


class ApiTokenCreateOut(ApiTokenOut):
    token: str


class CiGateBlockingFindingOut(BaseModel):
    finding_id: UUID
    cve_id: str
    title: str
    asset: str
    severity_label: str
    calculated_risk: float
    cvss_base_score: float
    in_cisa_kev: bool
    epss_probability: Optional[float] = None
    reasons: list[str] = Field(default_factory=list)


class CiGateVerdictOut(BaseModel):
    passed: bool
    verdict: Literal["PASS", "FAIL"]
    scan_job_id: UUID
    scanner_type: str
    total_findings: int
    blocking_count: int
    policy: dict[str, Any]
    summary: dict[str, int]
    blocking_findings: list[CiGateBlockingFindingOut] = Field(default_factory=list)


class WebhookCreate(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    url: str = Field(min_length=8, max_length=1024)
    events: list[Literal["CRITICAL_FOUND", "SLA_BREACHED", "AUTO_REMEDIATED"]] = Field(
        min_length=1
    )
    secret_header: Optional[str] = Field(default=None, max_length=255)
    is_active: bool = True


class WebhookUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=160)
    url: Optional[str] = Field(default=None, min_length=8, max_length=1024)
    events: Optional[
        list[Literal["CRITICAL_FOUND", "SLA_BREACHED", "AUTO_REMEDIATED"]]
    ] = None
    secret_header: Optional[str] = Field(default=None, max_length=255)
    is_active: Optional[bool] = None


class WebhookOut(BaseModel):
    id: UUID
    name: str
    url: str
    events: list[str]
    has_secret: bool = False
    is_active: bool
    created_at: datetime


class WebhookTestOut(BaseModel):
    webhook_id: UUID
    event: str
    delivered: bool
    status_code: Optional[int] = None
    error: Optional[str] = None


class AnalyticsSummaryOut(BaseModel):
    total_findings: int
    open_findings: int
    critical_open: int
    high_open: int
    medium_open: int
    low_open: int
    kev_open: int
    sla_breached: int
    remediated_count: int
    accepted_risk_count: int
    average_risk_score: float
    total_assets: int


class NameCountPoint(BaseModel):
    name: str
    count: int


class TopAssetPoint(BaseModel):
    asset_id: UUID
    hostname: str
    ip_address: Optional[str]
    criticality_tier: int
    open_findings: int
    max_risk_score: float
    total_risk_score: float


class ScanActivityPoint(BaseModel):
    scan_job_id: UUID
    original_filename: str
    scanner_type: str
    total_findings: int
    created_at: datetime


class AnalyticsChartsOut(BaseModel):
    by_severity: list[NameCountPoint]
    by_status: list[NameCountPoint]
    top_risky_assets: list[TopAssetPoint]
    scan_activity: list[ScanActivityPoint]


class AnalyticsTrendPointOut(BaseModel):
    date: str
    open_risk_score: float
    new_findings: int
    closed_findings: int
    sla_compliance_pct: float


class AnalyticsTrendsOut(BaseModel):
    days: int
    environment: Optional[str] = None
    project_name: Optional[str] = None
    mttr_hours: float = 0.0
    mttr_days: float = 0.0
    mttr_sample_size: int = 0
    sla_compliance_pct: float = 100.0
    risk_delta_pct: float = 0.0
    open_risk_start: float = 0.0
    open_risk_end: float = 0.0
    total_closed_in_window: int = 0
    points: list[AnalyticsTrendPointOut] = Field(default_factory=list)


class SlaAlertOut(BaseModel):
    ticket_id: UUID
    finding_id: UUID
    cve_id: str
    hostname: str
    severity_label: str
    calculated_risk: float
    sla_due_date: datetime
    hours_remaining: float
    is_breached: bool


class ReportRecipientOut(BaseModel):
    name: str
    email: LocalEmailStr
    role: str


class ReportPreviewOut(BaseModel):
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    open_count: int
    remediated_count: int
    average_risk_score: float
    sla_breached_count: int
    sla_compliance_pct: float


class SendReportRequest(BaseModel):
    recipient_email: LocalEmailStr
    recipient_name: Optional[str] = Field(default=None, max_length=255)
    asset_id: Optional[UUID] = None
    scan_job_id: Optional[UUID] = None
    environment: Optional[Literal["Production", "Staging", "DMZ", "Internal", "Lab"]] = None
    project_name: Optional[str] = Field(default=None, max_length=128)
    severity: str = Field(default="ALL", max_length=32)
    status: str = Field(default="ALL", max_length=32)
    format: Literal["pdf", "csv"] = "pdf"
    custom_message: Optional[str] = Field(default=None, max_length=1000)


class ReportGenerateRequest(BaseModel):
    format: Literal["pdf", "csv"] = "pdf"
    asset_id: Optional[UUID] = None
    scan_job_id: Optional[UUID] = None
    environment: Optional[Literal["Production", "Staging", "DMZ", "Internal", "Lab"]] = None
    project_name: Optional[str] = Field(default=None, max_length=128)
    severity: str = Field(default="ALL", max_length=32)
    status: str = Field(default="ALL", max_length=32)


class ReportJobOut(BaseModel):
    id: UUID
    requested_by: UUID
    requested_by_name: Optional[str] = None
    format: str
    status: str
    filters: dict[str, Any] = Field(default_factory=dict)
    filename: Optional[str] = None
    download_url: Optional[str] = None
    error_message: Optional[str] = None
    created_at: datetime
    finished_at: Optional[datetime] = None


class SendReportResponse(BaseModel):
    status: str
    recipient_email: str
    format: str
    message: str


class ReportHistoryOut(BaseModel):
    id: UUID
    actor_name: Optional[str] = None
    recipient_email: str
    recipient_name: Optional[str] = None
    format: str
    asset_label: str
    total_findings: int
    delivered: bool
    custom_message: Optional[str] = None
    created_at: datetime
