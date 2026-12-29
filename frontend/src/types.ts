export type UserRole = "Admin" | "SecOps" | "Developer" | "DevOps_Lead" | "Auditor";

export type ScannerType = "NESSUS" | "OPENVAS" | "TRIVY" | "NMAP_VULNERS" | "NUCLEI" | "STRIX";

export type ActiveScannerType = "TRIVY" | "NMAP_VULNERS" | "OPENVAS" | "NUCLEI" | "STRIX";

export type ScanMode = "SAFE" | "ACTIVE";

export type FindingConfidence = "CONFIRMED" | "HIGH" | "MEDIUM" | "LOW";

export type ValidationStatus =
  | "UNVERIFIED"
  | "VALIDATING"
  | "VALIDATED_EXPLOITABLE"
  | "LIKELY_FALSE_POSITIVE";

export type ExceptionStatus = "NONE" | "PENDING" | "APPROVED" | "REJECTED" | "EXPIRED";

export interface ValidationEvidence {
  verdict: ValidationStatus | string;
  summary: string;
  poc_evidence?: string | null;
  matched_title?: string | null;
  matched_cwe?: string | null;
  matched_endpoint?: string | null;
  target_url?: string | null;
  scan_job_id?: string | null;
  validated_at?: string | null;
  triage_suggestion?: string | null;
}

export interface OpenvasHealth {
  enabled: boolean;
  reachable: boolean;
  feeds_synced: boolean;
  gvmd_version: string | null;
  message: string;
  start_command: string;
}

export interface ScannerCapabilities {
  strix_enabled: boolean;
  strix_llm_configured: boolean;
  openvas_enabled: boolean;
  openvas_reachable: boolean;
  openvas_feeds_synced: boolean;
  openvas_gvmd_version: string | null;
  openvas_message: string;
  openvas_start_command: string;
}

export type ScanJobStatus = "QUEUED" | "RUNNING" | "PROCESSING" | "COMPLETED" | "FAILED" | "CANCELLED";

export type FindingStatus =
  | "OPEN"
  | "IN_PROGRESS"
  | "UNDER_VERIFICATION"
  | "REMEDIATED"
  | "ACCEPTED_RISK";

export type SeverityLabel = "Critical" | "High" | "Medium" | "Low";

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: UserRole;
  is_active: boolean;
  mfa_enabled: boolean;
  mfa_required: boolean;
  mfa_effectively_required: boolean;
  assigned_findings_count: number;
  created_at: string;
}

export interface TokenResponse {
  access_token?: string | null;
  token_type: string;
  user?: User | null;
  mfa_required?: boolean;
  mfa_setup_required?: boolean;
  mfa_token?: string | null;
  mfa_setup?: MfaSetupResponse | null;
  recovery_codes?: string[] | null;
}

export interface GlobalMfaPolicy {
  enforce_mfa_for_admins: boolean;
  enforce_mfa_for_all: boolean;
}

export interface MfaSetupResponse {
  secret: string;
  otpauth_uri: string;
  qr_code_data_url: string;
}

export interface MfaVerifySetupResponse {
  mfa_enabled: boolean;
  recovery_codes: string[];
}

export interface UserFindingAccess {
  user_id: string;
  granted_finding_ids: string[];
  assigned_finding_ids: string[];
  effective_finding_ids: string[];
}

export type EolStatus = "END_OF_LIFE" | "APPROACHING_EOL" | "SUPPORTED" | "UNKNOWN";

export interface DetectedTechnology {
  name: string;
  version: string | null;
  category: string;
  source: string;
  confidence: string;
  evidence: string | null;
  eol_status?: EolStatus | string | null;
  eol_date?: string | null;
  eol_days_remaining?: number | null;
  eol_cycle?: string | null;
  eol_message?: string | null;
}

export type AssetEnvironment = "Production" | "Staging" | "DMZ" | "Internal" | "Lab";

export interface Asset {
  id: string;
  hostname: string;
  ip_address: string | null;
  operating_system: string | null;
  criticality_tier: number;
  environment?: AssetEnvironment | string;
  project_name?: string | null;
  exposure?: "Internal" | "External" | string;
  compensating_controls?: string[];
  owner_email: string | null;
  detected_technologies?: DetectedTechnology[];
  created_at: string;
  updated_at: string;
  open_findings_count: number;
  critical_count: number;
  max_risk_score: number;
  recalculated_findings: number;
}

export interface AssetFindingsSummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  peak_risk_score: number;
  open_count: number;
  remediated_count: number;
}

export interface AssetRecentScan {
  id: string;
  original_filename: string;
  scanner_type: ScannerType | string;
  scan_mode: ScanMode | string;
  target: string | null;
  status: ScanJobStatus | string;
  total_findings: number;
  created_at: string;
}

export interface AssetDetail {
  id: string;
  hostname: string;
  ip_address: string | null;
  asset_type: "Container" | "Host" | "Web App" | string;
  operating_system: string | null;
  os: string | null;
  environment?: AssetEnvironment | string;
  project_name?: string | null;
  exposure: "Internal" | "External" | string;
  compensating_controls?: string[];
  criticality_tier: number;
  tier: number;
  owner_email: string | null;
  created_at: string;
  updated_at: string;
  last_scanned_at: string | null;
  detected_technologies: DetectedTechnology[];
  findings_summary: AssetFindingsSummary;
  recent_scans: AssetRecentScan[];
}

export interface ScanJob {
  id: string;
  user_id: string;
  original_filename: string;
  scanner_type: ScannerType;
  scan_mode?: ScanMode | string;
  target?: string | null;
  target_hostname?: string | null;
  authorized_by_user_id?: string | null;
  status: ScanJobStatus;
  celery_task_id?: string | null;
  external_task_id?: string | null;
  total_findings: number;
  detected_technologies?: DetectedTechnology[];
  error_message: string | null;
  created_at: string;
  updated_at: string;
}

export interface Vulnerability {
  id: string;
  cve_id: string;
  title: string;
  description: string | null;
  cvss_base_score: number;
  cvss_vector: string | null;
  in_cisa_kev: boolean;
  epss_probability: number | null;
  cached_at: string | null;
}

export interface Ticket {
  id: string;
  finding_id: string;
  assigned_user_id: string | null;
  assigned_user_name: string | null;
  status: FindingStatus;
  sla_due_date: string;
  created_at: string;
  closed_at: string | null;
  is_sla_breached: boolean;
}

export interface AuditLog {
  id: string;
  ticket_id: string | null;
  actor_id: string | null;
  actor_name: string | null;
  action: string;
  state_before: Record<string, unknown> | null;
  state_after: Record<string, unknown> | null;
  created_at: string;
}

export interface RiskBreakdown {
  cvss_base: number;
  asset_tier: number;
  asset_tier_weight: number;
  threat_multiplier: number;
  in_cisa_kev?: boolean;
  epss_probability?: number | null;
  exposure: "Internal" | "External" | string;
  base_exposure_multiplier: number;
  exposure_multiplier: number;
  age_days: number;
  age_factor: number;
  compensating_controls: string[];
  control_reduction: number;
  final_score: number;
}

export interface Finding {
  id: string;
  asset_id: string;
  vuln_id: string;
  scan_job_id: string;
  scanner_type: ScannerType;
  port: number;
  protocol: string;
  cwe_id?: string | null;
  endpoint_url?: string | null;
  http_method?: string | null;
  parameter?: string | null;
  evidence?: string | null;
  confidence?: FindingConfidence | string | null;
  validation_status?: ValidationStatus | string;
  validation_evidence?: ValidationEvidence | null;
  exception_status?: ExceptionStatus | string;
  exception_reason?: string | null;
  exception_duration_days?: number | null;
  exception_expires_at?: string | null;
  exception_requested_by?: string | null;
  exception_approved_by?: string | null;
  detected_by_scanners?: string[];
  confirmation_count?: number;
  risk_breakdown?: RiskBreakdown;
  compensating_controls?: string[];
  blast_radius_count?: number;
  blast_radius_high_tier_count?: number;
  calculated_risk: number;
  severity_label: SeverityLabel;
  status: FindingStatus;
  first_detected_at: string;
  last_seen_at: string;
  resolved_at: string | null;
  asset: {
    id: string;
    hostname: string;
    ip_address: string | null;
    operating_system: string | null;
    criticality_tier: number;
    environment?: AssetEnvironment | string;
    project_name?: string | null;
    exposure?: "Internal" | "External" | string;
    compensating_controls?: string[];
    owner_email: string | null;
    detected_technologies?: DetectedTechnology[];
  };
  vulnerability: Vulnerability;
  ticket: Ticket | null;
}

export interface MentionableUser {
  id: string;
  full_name: string;
  email: string;
  role: UserRole | string;
  initials: string;
}

export interface CommentAttachment {
  id: string;
  filename: string;
  content_type: string;
  size_bytes: number;
  uploaded_at: string;
  download_url: string;
}

export interface VulnerabilityComment {
  id: string;
  finding_id: string;
  author_id: string;
  author_name: string;
  author_email: string;
  author_role: UserRole | string;
  author_initials: string;
  body: string;
  mentioned_users: MentionableUser[];
  attachments: CommentAttachment[];
  created_at: string;
}

export interface FindingDetail extends Finding {
  audit_logs: AuditLog[];
  comment_count?: number;
}

export interface FindingListResponse {
  total: number;
  items: Finding[];
}

export interface AnalyticsSummary {
  total_findings: number;
  open_findings: number;
  critical_open: number;
  high_open: number;
  medium_open: number;
  low_open: number;
  kev_open: number;
  sla_breached: number;
  remediated_count: number;
  accepted_risk_count: number;
  average_risk_score: number;
  total_assets: number;
}

export interface NameCountPoint {
  name: string;
  count: number;
}

export interface TopAssetPoint {
  asset_id: string;
  hostname: string;
  ip_address: string | null;
  criticality_tier: number;
  open_findings: number;
  max_risk_score: number;
  total_risk_score: number;
}

export interface ScanActivityPoint {
  scan_job_id: string;
  original_filename: string;
  scanner_type: ScannerType;
  total_findings: number;
  created_at: string;
}

export interface AnalyticsCharts {
  by_severity: NameCountPoint[];
  by_status: NameCountPoint[];
  top_risky_assets: TopAssetPoint[];
  scan_activity: ScanActivityPoint[];
}

export interface AnalyticsTrendPoint {
  date: string;
  open_risk_score: number;
  new_findings: number;
  closed_findings: number;
  sla_compliance_pct: number;
}

export interface AnalyticsTrends {
  days: number;
  environment: string | null;
  project_name: string | null;
  mttr_hours: number;
  mttr_days: number;
  mttr_sample_size: number;
  sla_compliance_pct: number;
  risk_delta_pct: number;
  open_risk_start: number;
  open_risk_end: number;
  total_closed_in_window: number;
  points: AnalyticsTrendPoint[];
}

export type ReportJobStatus = "QUEUED" | "GENERATING" | "READY" | "FAILED";

export interface ReportJob {
  id: string;
  requested_by: string;
  requested_by_name: string | null;
  format: ReportFormat | string;
  status: ReportJobStatus | string;
  filters: Record<string, string | null>;
  filename: string | null;
  download_url: string | null;
  error_message: string | null;
  created_at: string;
  finished_at: string | null;
}

export interface SlaAlert {
  ticket_id: string;
  finding_id: string;
  cve_id: string;
  hostname: string;
  severity_label: SeverityLabel;
  calculated_risk: number;
  sla_due_date: string;
  hours_remaining: number;
  is_breached: boolean;
}

export type ReportFormat = "pdf" | "csv";

export interface ReportRecipient {
  name: string;
  email: string;
  role: string;
}

export interface ReportPreview {
  total_findings: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  open_count: number;
  remediated_count: number;
  average_risk_score: number;
  sla_breached_count: number;
  sla_compliance_pct: number;
}

export interface SendReportResponse {
  status: string;
  recipient_email: string;
  format: ReportFormat;
  message: string;
}

export interface ReportHistory {
  id: string;
  actor_name: string | null;
  recipient_email: string;
  recipient_name: string | null;
  format: string;
  asset_label: string;
  total_findings: number;
  delivered: boolean;
  custom_message: string | null;
  created_at: string;
}

export interface ReportPreset {
  assetId?: string;
  scanJobId?: string;
  severity?: string;
  status?: string;
  focusSend?: boolean;
  nonce: number;
}

export type SchedulePreset = "daily" | "weekly" | "custom";
export type FastScannerType = "TRIVY" | "NMAP_VULNERS" | "NUCLEI";

export interface ScanSchedule {
  id: string;
  name: string;
  created_by_user_id: string;
  scanner_type: FastScannerType | string;
  target: string;
  target_hostname: string | null;
  schedule_preset: SchedulePreset | string;
  cron_expression: string;
  is_active: boolean;
  last_run_at: string | null;
  next_run_at: string | null;
  last_scan_job_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface DiffScanSummary {
  id: string;
  scanner_type: string;
  original_filename: string;
  status: string;
  created_at: string;
}

export interface DiffPortItem {
  port: number;
  protocol: string;
  label: string;
}

export interface DiffTechUpgradeItem {
  name: string;
  category: string;
  from_version: string | null;
  to_version: string | null;
  eol_status?: EolStatus | string | null;
  eol_date?: string | null;
  eol_message?: string | null;
}

export interface DiffCveItem {
  cve_id: string;
  title: string;
  cvss_base_score: number;
  port: number;
  protocol: string;
}

export interface AssetDiffSummary {
  new_ports_count: number;
  removed_ports_count: number;
  new_technologies_count: number;
  upgraded_technologies_count: number;
  new_cves_count: number;
  fixed_cves_count: number;
}

export interface AssetDiff {
  asset_id: string;
  hostname: string;
  base_scan: DiffScanSummary | null;
  compare_scan: DiffScanSummary | null;
  new_ports: DiffPortItem[];
  removed_ports: DiffPortItem[];
  new_technologies: DetectedTechnology[];
  upgraded_technologies: DiffTechUpgradeItem[];
  new_cves: DiffCveItem[];
  fixed_cves: DiffCveItem[];
  summary: AssetDiffSummary;
}

export type ApiTokenScope = "scans:upload" | "policy:check";

export interface ApiToken {
  id: string;
  name: string;
  token_prefix: string;
  scopes: ApiTokenScope[] | string[];
  created_by: string;
  expires_at: string | null;
  last_used_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

export interface ApiTokenCreated extends ApiToken {
  token: string;
}

export type WebhookEventType = "CRITICAL_FOUND" | "SLA_BREACHED" | "AUTO_REMEDIATED";

export interface WebhookIntegration {
  id: string;
  name: string;
  url: string;
  events: WebhookEventType[] | string[];
  has_secret: boolean;
  is_active: boolean;
  created_at: string;
}

export interface WebhookTestResult {
  webhook_id: string;
  event: string;
  delivered: boolean;
  status_code: number | null;
  error: string | null;
}
