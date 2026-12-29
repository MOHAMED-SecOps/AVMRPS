import axios from "axios";
import type {
  AnalyticsCharts,
  AnalyticsSummary,
  AnalyticsTrends,
  ApiToken,
  ApiTokenCreated,
  ApiTokenScope,
  Asset,
  AssetDetail,
  AssetDiff,
  AssetEnvironment,
  AuditLog,
  FastScannerType,
  FindingDetail,
  FindingListResponse,
  FindingStatus,
  GlobalMfaPolicy,
  MentionableUser,
  MfaSetupResponse,
  MfaVerifySetupResponse,
  OpenvasHealth,
  ReportFormat,
  ReportHistory,
  ReportJob,
  ReportPreview,
  ReportRecipient,
  ScanJob,
  ScanSchedule,
  ScannerCapabilities,
  ScannerType,
  SchedulePreset,
  ActiveScannerType,
  ScanMode,
  SendReportResponse,
  SeverityLabel,
  SlaAlert,
  TokenResponse,
  User,
  UserFindingAccess,
  UserRole,
  VulnerabilityComment,
  WebhookEventType,
  WebhookIntegration,
  WebhookTestResult,
} from "../types";

const TOKEN_STORAGE_KEY = "avmrps_token";

const api = axios.create({
  baseURL: import.meta.env.VITE_API_BASE_URL || "/api/v1",
  timeout: 30000,
});

api.interceptors.request.use((config) => {
  const token = localStorage.getItem(TOKEN_STORAGE_KEY);
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      localStorage.removeItem(TOKEN_STORAGE_KEY);
      window.dispatchEvent(new Event("avmrps:unauthorized"));
    }
    return Promise.reject(error);
  }
);

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_STORAGE_KEY);
}

export function setStoredToken(token: string | null): void {
  if (token) {
    localStorage.setItem(TOKEN_STORAGE_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_STORAGE_KEY);
  }
}

export async function fetchSetupStatus(): Promise<{ needs_setup: boolean }> {
  const { data } = await api.get<{ needs_setup: boolean }>("/auth/setup-status");
  return data;
}

export async function registerInitialAdmin(payload: {
  email: string;
  password: string;
  full_name: string;
}): Promise<User> {
  const { data } = await api.post<User>("/auth/register", {
    ...payload,
    role: "Admin",
  });
  return data;
}

export async function login(email: string, password: string): Promise<TokenResponse> {
  const { data } = await api.post<TokenResponse>("/auth/login", { email, password });
  if (data.access_token && !data.mfa_required && !data.mfa_setup_required) {
    setStoredToken(data.access_token);
  }
  return data;
}

export async function loginWithMfa(mfa_token: string, code: string): Promise<TokenResponse> {
  const { data } = await api.post<TokenResponse>("/auth/login/mfa", {
    mfa_token,
    code: code.trim(),
  });
  if (data.access_token) {
    setStoredToken(data.access_token);
  }
  return data;
}

export async function completeForcedMfaSetup(
  mfa_token: string,
  code: string
): Promise<TokenResponse> {
  const { data } = await api.post<TokenResponse>("/auth/login/mfa-setup/verify", {
    mfa_token,
    code: code.trim(),
  });
  if (data.access_token) {
    setStoredToken(data.access_token);
  }
  return data;
}

export async function setupMfa(): Promise<MfaSetupResponse> {
  const { data } = await api.post<MfaSetupResponse>("/auth/mfa/setup");
  return data;
}

export async function verifyMfaSetup(code: string): Promise<MfaVerifySetupResponse> {
  const { data } = await api.post<MfaVerifySetupResponse>("/auth/mfa/verify-setup", {
    code: code.trim(),
  });
  return data;
}

export async function disableMfa(payload: {
  password?: string;
  code?: string;
}): Promise<{ mfa_enabled: boolean }> {
  const { data } = await api.post<{ mfa_enabled: boolean }>("/auth/mfa/disable", payload);
  return data;
}

export async function fetchMe(): Promise<User> {
  const { data } = await api.get<User>("/auth/me");
  return data;
}

export async function fetchUsers(): Promise<User[]> {
  const { data } = await api.get<User[]>("/auth/users");
  return data;
}

export async function createTeamUser(payload: {
  email: string;
  password: string;
  full_name: string;
  role: UserRole;
}): Promise<User> {
  const { data } = await api.post<User>("/auth/users", payload);
  return data;
}

export async function updateTeamUser(
  userId: string,
  payload: Partial<{
    role: UserRole;
    is_active: boolean;
    full_name: string;
  }>
): Promise<User> {
  const { data } = await api.patch<User>(`/auth/users/${userId}`, payload);
  return data;
}

export async function fetchGlobalMfaPolicy(): Promise<GlobalMfaPolicy> {
  const { data } = await api.get<GlobalMfaPolicy>("/users/mfa-policy");
  return data;
}

export async function updateGlobalMfaPolicy(
  payload: Partial<GlobalMfaPolicy>
): Promise<GlobalMfaPolicy> {
  const { data } = await api.patch<GlobalMfaPolicy>("/users/mfa-policy", payload);
  return data;
}

export async function updateUserMfaPolicy(userId: string, mfa_required: boolean): Promise<User> {
  const { data } = await api.patch<User>(`/users/${userId}/mfa-policy`, { mfa_required });
  return data;
}

export async function resetUserMfa(userId: string, set_required?: boolean): Promise<User> {
  const { data } = await api.post<User>(
    `/users/${userId}/reset-mfa`,
    set_required === undefined ? undefined : { set_required }
  );
  return data;
}

export async function disableUserMfa(userId: string): Promise<User> {
  const { data } = await api.post<User>(`/users/${userId}/disable-mfa`);
  return data;
}

export async function forgotPassword(email: string): Promise<{ message: string }> {
  const { data } = await api.post<{ message: string }>("/auth/forgot-password", {
    email: email.trim(),
  });
  return data;
}

export async function resetPassword(
  token: string,
  new_password: string
): Promise<{ message: string }> {
  const { data } = await api.post<{ message: string }>("/auth/reset-password", {
    token: token.trim(),
    new_password,
  });
  return data;
}

export async function adminSendPasswordReset(
  userId: string
): Promise<{ message: string; recipient_email?: string }> {
  const { data } = await api.post<{ message: string; recipient_email?: string }>(
    `/users/${userId}/send-password-reset`
  );
  return data;
}

export async function adminSetTempPassword(
  userId: string,
  temporary_password: string
): Promise<{ message: string; recipient_email?: string }> {
  const { data } = await api.post<{ message: string; recipient_email?: string }>(
    `/users/${userId}/set-temp-password`,
    { temporary_password }
  );
  return data;
}

export async function fetchUserAccess(userId: string): Promise<UserFindingAccess> {
  const { data } = await api.get<UserFindingAccess>(`/users/${userId}/access`);
  return data;
}

export async function updateUserAccess(
  userId: string,
  findingIds: string[]
): Promise<UserFindingAccess> {
  const { data } = await api.put<UserFindingAccess>(`/users/${userId}/access`, {
    finding_ids: findingIds,
  });
  return data;
}

export async function fetchAssets(params?: {
  tier?: number;
  environment?: string;
  project_name?: string;
  search?: string;
}): Promise<Asset[]> {
  const cleaned: Record<string, string | number> = {};
  if (params?.tier !== undefined) cleaned.tier = params.tier;
  if (params?.environment) cleaned.environment = params.environment;
  if (params?.project_name) cleaned.project_name = params.project_name;
  if (params?.search) cleaned.search = params.search;
  const { data } = await api.get<Asset[]>("/assets", { params: cleaned });
  return data;
}

export async function fetchAssetDetail(assetId: string): Promise<AssetDetail> {
  const { data } = await api.get<AssetDetail>(`/assets/${assetId}`);
  return data;
}

export async function fetchAssetDiff(
  assetId: string,
  params?: { base_scan_id?: string; compare_scan_id?: string }
): Promise<AssetDiff> {
  const { data } = await api.get<AssetDiff>(`/assets/${assetId}/diff`, { params });
  return data;
}

export async function fetchScanSchedules(): Promise<ScanSchedule[]> {
  const { data } = await api.get<ScanSchedule[]>("/schedules");
  return data;
}

export async function createScanSchedule(payload: {
  name: string;
  scanner_type: FastScannerType;
  target: string;
  target_hostname?: string | null;
  schedule_preset: SchedulePreset;
  cron_expression?: string | null;
}): Promise<ScanSchedule> {
  const { data } = await api.post<ScanSchedule>("/schedules", payload);
  return data;
}

export async function updateScanSchedule(
  scheduleId: string,
  payload: Partial<{
    name: string;
    is_active: boolean;
    schedule_preset: SchedulePreset;
    cron_expression: string | null;
  }>
): Promise<ScanSchedule> {
  const { data } = await api.patch<ScanSchedule>(`/schedules/${scheduleId}`, payload);
  return data;
}

export async function deleteScanSchedule(scheduleId: string): Promise<void> {
  await api.delete(`/schedules/${scheduleId}`);
}

export async function createAsset(payload: {
  hostname: string;
  ip_address?: string | null;
  operating_system?: string | null;
  criticality_tier: number;
  environment?: AssetEnvironment;
  project_name?: string | null;
  exposure?: "Internal" | "External" | null;
  compensating_controls?: string[];
  owner_email?: string | null;
}): Promise<Asset> {
  const { data } = await api.post<Asset>("/assets", payload);
  return data;
}

export async function updateAsset(
  assetId: string,
  payload: Partial<{
    hostname: string;
    ip_address: string | null;
    operating_system: string | null;
    criticality_tier: number;
    environment: AssetEnvironment;
    project_name: string | null;
    exposure: "Internal" | "External" | null;
    compensating_controls: string[];
    owner_email: string | null;
  }>
): Promise<Asset> {
  const { data } = await api.patch<Asset>(`/assets/${assetId}`, payload);
  return data;
}

export async function deleteAsset(assetId: string): Promise<void> {
  await api.delete(`/assets/${assetId}`);
}

export async function uploadScan(
  file: File,
  scannerType: ScannerType,
  targetHostname?: string
): Promise<ScanJob> {
  const form = new FormData();
  form.append("scanner_type", scannerType);
  form.append("file", file);
  if (targetHostname && targetHostname.trim()) {
    form.append("target_hostname", targetHostname.trim());
  }
  const { data } = await api.post<ScanJob>("/scans/upload", form);
  return data;
}

export async function fetchOpenvasHealth(): Promise<OpenvasHealth> {
  const { data } = await api.get<OpenvasHealth>("/scans/openvas/health");
  return data;
}

export async function fetchScannerCapabilities(): Promise<ScannerCapabilities> {
  const { data } = await api.get<ScannerCapabilities>("/scans/capabilities");
  return data;
}

export async function runActiveScan(payload: {
  scanner_type: ActiveScannerType;
  target: string;
  scan_mode?: ScanMode;
  authorized?: boolean;
  target_hostname?: string;
  scan_profile?: string;
}): Promise<ScanJob> {
  const { data } = await api.post<ScanJob>("/scans/run", {
    scanner_type: payload.scanner_type,
    target: payload.target.trim(),
    scan_mode: payload.scan_mode ?? "SAFE",
    authorized: payload.authorized ?? false,
    target_hostname: payload.target_hostname?.trim() || undefined,
    scan_profile: payload.scan_profile?.trim() || undefined,
  });
  return data;
}

export async function fetchScanJobs(): Promise<ScanJob[]> {
  const { data } = await api.get<ScanJob[]>("/scans");
  return data;
}

export async function fetchScanJob(jobId: string): Promise<ScanJob> {
  const { data } = await api.get<ScanJob>(`/scans/${jobId}`);
  return data;
}

export async function cancelScanJob(jobId: string): Promise<ScanJob> {
  const { data } = await api.post<ScanJob>(`/scans/${jobId}/cancel`);
  return data;
}

export async function fetchFindings(params?: {
  severity_label?: SeverityLabel | "";
  status?: FindingStatus | "";
  asset_id?: string;
  scan_job_id?: string;
  environment?: string;
  project_name?: string;
  in_cisa_kev?: boolean;
  scanner_type?: ScannerType | "";
  search?: string;
  limit?: number;
  offset?: number;
}): Promise<FindingListResponse> {
  const cleaned: Record<string, string | number | boolean> = {};
  if (params?.severity_label) cleaned.severity_label = params.severity_label;
  if (params?.status) cleaned.status = params.status;
  if (params?.asset_id) cleaned.asset_id = params.asset_id;
  if (params?.scan_job_id) cleaned.scan_job_id = params.scan_job_id;
  if (params?.environment) cleaned.environment = params.environment;
  if (params?.project_name) cleaned.project_name = params.project_name;
  if (params?.in_cisa_kev !== undefined) cleaned.in_cisa_kev = params.in_cisa_kev;
  if (params?.scanner_type) cleaned.scanner_type = params.scanner_type;
  if (params?.search) cleaned.search = params.search;
  if (params?.limit) cleaned.limit = params.limit;
  if (params?.offset) cleaned.offset = params.offset;
  const { data } = await api.get<FindingListResponse>("/findings", { params: cleaned });
  return data;
}

export async function fetchFindingDetail(findingId: string): Promise<FindingDetail> {
  const { data } = await api.get<FindingDetail>(`/findings/${findingId}`);
  return data;
}

export async function updateFinding(
  findingId: string,
  payload: {
    status?: FindingStatus;
    assigned_user_id?: string | null;
    compensating_controls?: string[];
    comment?: string;
  }
): Promise<FindingDetail> {
  const { data } = await api.patch<FindingDetail>(`/findings/${findingId}`, payload);
  return data;
}

export async function validateFindingWithStrix(
  findingId: string,
  payload: {
    authorized: boolean;
    target_url?: string | null;
  }
): Promise<FindingDetail> {
  const { data } = await api.post<FindingDetail>(`/findings/${findingId}/validate`, {
    authorized: payload.authorized,
    target_url: payload.target_url?.trim() || undefined,
  });
  return data;
}

export async function requestFindingException(
  findingId: string,
  payload: {
    duration_days: 30 | 60 | 90;
    reason: string;
  }
): Promise<FindingDetail> {
  const { data } = await api.post<FindingDetail>(`/findings/${findingId}/exceptions`, payload);
  return data;
}

export async function decideFindingException(
  findingId: string,
  payload: {
    decision: "APPROVED" | "REJECTED";
    duration_days?: 30 | 60 | 90;
    comment?: string;
  }
): Promise<FindingDetail> {
  const { data } = await api.post<FindingDetail>(
    `/findings/${findingId}/exceptions/decision`,
    payload
  );
  return data;
}

export async function fetchApiTokens(): Promise<ApiToken[]> {
  const { data } = await api.get<ApiToken[]>("/tokens");
  return data;
}

export async function createApiToken(payload: {
  name: string;
  scopes: ApiTokenScope[];
  expires_in_days?: number | null;
}): Promise<ApiTokenCreated> {
  const { data } = await api.post<ApiTokenCreated>("/tokens", payload);
  return data;
}

export async function revokeApiToken(tokenId: string): Promise<void> {
  await api.delete(`/tokens/${tokenId}`);
}

export async function fetchWebhooks(): Promise<WebhookIntegration[]> {
  const { data } = await api.get<WebhookIntegration[]>("/webhooks");
  return data;
}

export async function createWebhook(payload: {
  name: string;
  url: string;
  events: WebhookEventType[];
  secret_header?: string | null;
  is_active?: boolean;
}): Promise<WebhookIntegration> {
  const { data } = await api.post<WebhookIntegration>("/webhooks", payload);
  return data;
}

export async function updateWebhook(
  webhookId: string,
  payload: Partial<{
    name: string;
    url: string;
    events: WebhookEventType[];
    secret_header: string | null;
    is_active: boolean;
  }>
): Promise<WebhookIntegration> {
  const { data } = await api.patch<WebhookIntegration>(`/webhooks/${webhookId}`, payload);
  return data;
}

export async function deleteWebhook(webhookId: string): Promise<void> {
  await api.delete(`/webhooks/${webhookId}`);
}

export async function testWebhook(webhookId: string): Promise<WebhookTestResult> {
  const { data } = await api.post<WebhookTestResult>(`/webhooks/${webhookId}/test`);
  return data;
}

export async function fetchMentionableUsers(): Promise<MentionableUser[]> {
  const { data } = await api.get<MentionableUser[]>("/users/mentionable");
  return data;
}

export async function fetchFindingComments(findingId: string): Promise<VulnerabilityComment[]> {
  const { data } = await api.get<VulnerabilityComment[]>(`/findings/${findingId}/comments`);
  return data;
}

export async function createFindingComment(
  findingId: string,
  payload: {
    body: string;
    mentioned_user_ids: string[];
    files: File[];
  }
): Promise<VulnerabilityComment> {
  const form = new FormData();
  form.append("body", payload.body);
  if (payload.mentioned_user_ids.length > 0) {
    form.append("mentioned_user_ids", JSON.stringify(payload.mentioned_user_ids));
  }
  for (const file of payload.files) {
    form.append("files", file);
  }
  const { data } = await api.post<VulnerabilityComment>(`/findings/${findingId}/comments`, form, {
    headers: { "Content-Type": "multipart/form-data" },
  });
  return data;
}

export async function downloadCommentAttachment(
  attachmentId: string,
  fallbackFilename: string
): Promise<void> {
  const response = await api.get<Blob>(`/comments/attachments/${attachmentId}`, {
    responseType: "blob",
  });
  const disposition = String(response.headers["content-disposition"] || "");
  const match = /filename="([^"]+)"/.exec(disposition);
  const filename = match?.[1] || fallbackFilename;

  const url = URL.createObjectURL(response.data);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

export async function fetchAnalyticsSummary(params?: {
  environment?: string;
  project_name?: string;
}): Promise<AnalyticsSummary> {
  const cleaned: Record<string, string> = {};
  if (params?.environment) cleaned.environment = params.environment;
  if (params?.project_name) cleaned.project_name = params.project_name;
  const { data } = await api.get<AnalyticsSummary>("/analytics/summary", { params: cleaned });
  return data;
}

export async function fetchAnalyticsTrends(params?: {
  days?: number;
  environment?: string;
  project_name?: string;
}): Promise<AnalyticsTrends> {
  const cleaned: Record<string, string | number> = {};
  if (params?.days) cleaned.days = params.days;
  if (params?.environment) cleaned.environment = params.environment;
  if (params?.project_name) cleaned.project_name = params.project_name;
  const { data } = await api.get<AnalyticsTrends>("/analytics/trends", { params: cleaned });
  return data;
}

export async function fetchAnalyticsCharts(params?: {
  environment?: string;
  project_name?: string;
}): Promise<AnalyticsCharts> {
  const cleaned: Record<string, string> = {};
  if (params?.environment) cleaned.environment = params.environment;
  if (params?.project_name) cleaned.project_name = params.project_name;
  const { data } = await api.get<AnalyticsCharts>("/analytics/charts", { params: cleaned });
  return data;
}

export async function fetchSlaAlerts(params?: {
  environment?: string;
  project_name?: string;
}): Promise<SlaAlert[]> {
  const cleaned: Record<string, string> = {};
  if (params?.environment) cleaned.environment = params.environment;
  if (params?.project_name) cleaned.project_name = params.project_name;
  const { data } = await api.get<SlaAlert[]>("/analytics/sla-alerts", { params: cleaned });
  return data;
}

export async function fetchAuditLogs(): Promise<AuditLog[]> {
  const { data } = await api.get<AuditLog[]>("/analytics/audit-logs");
  return data;
}

export async function fetchReportRecipients(): Promise<ReportRecipient[]> {
  const { data } = await api.get<ReportRecipient[]>("/reports/recipients");
  return data;
}

export async function fetchReportPreview(params?: {
  asset_id?: string;
  scan_job_id?: string;
  environment?: string;
  project_name?: string;
  severity?: string;
  status?: string;
}): Promise<ReportPreview> {
  const cleaned: Record<string, string> = {};
  if (params?.asset_id) cleaned.asset_id = params.asset_id;
  if (params?.scan_job_id) cleaned.scan_job_id = params.scan_job_id;
  if (params?.environment) cleaned.environment = params.environment;
  if (params?.project_name) cleaned.project_name = params.project_name;
  if (params?.severity) cleaned.severity = params.severity;
  if (params?.status) cleaned.status = params.status;
  const { data } = await api.get<ReportPreview>("/reports/preview", { params: cleaned });
  return data;
}

export async function downloadReport(params: {
  format: ReportFormat;
  asset_id?: string;
  scan_job_id?: string;
  environment?: string;
  project_name?: string;
  severity?: string;
  status?: string;
}): Promise<void> {
  const cleaned: Record<string, string> = { format: params.format };
  if (params.asset_id) cleaned.asset_id = params.asset_id;
  if (params.scan_job_id) cleaned.scan_job_id = params.scan_job_id;
  if (params.environment) cleaned.environment = params.environment;
  if (params.project_name) cleaned.project_name = params.project_name;
  if (params.severity) cleaned.severity = params.severity;
  if (params.status) cleaned.status = params.status;

  const response = await api.get<Blob>("/reports/export", {
    params: cleaned,
    responseType: "blob",
  });
  const disposition = String(response.headers["content-disposition"] || "");
  const match = /filename="([^"]+)"/.exec(disposition);
  const filename = match?.[1] || `avmrps-report.${params.format}`;

  const url = URL.createObjectURL(response.data);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

export async function generateAsyncReport(payload: {
  format?: ReportFormat;
  asset_id?: string;
  scan_job_id?: string;
  environment?: AssetEnvironment | string;
  project_name?: string;
  severity?: string;
  status?: string;
}): Promise<ReportJob> {
  const { data } = await api.post<ReportJob>("/reports/generate", {
    format: payload.format || "pdf",
    asset_id: payload.asset_id || undefined,
    scan_job_id: payload.scan_job_id || undefined,
    environment: payload.environment || undefined,
    project_name: payload.project_name?.trim() || undefined,
    severity: payload.severity || "ALL",
    status: payload.status || "ALL",
  });
  return data;
}

export async function fetchReportJobs(): Promise<ReportJob[]> {
  const { data } = await api.get<ReportJob[]>("/reports/jobs");
  return data;
}

export async function fetchReportJob(jobId: string): Promise<ReportJob> {
  const { data } = await api.get<ReportJob>(`/reports/jobs/${jobId}`);
  return data;
}

export async function downloadReportJobFile(
  jobId: string,
  fallbackName = "avmrps-report.pdf"
): Promise<void> {
  const response = await api.get<Blob>(`/reports/jobs/${jobId}/download`, {
    responseType: "blob",
  });
  const disposition = String(response.headers["content-disposition"] || "");
  const match = /filename="([^"]+)"/.exec(disposition);
  const filename = match?.[1] || fallbackName;

  const url = URL.createObjectURL(response.data);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

export async function sendReportEmail(payload: {
  recipient_email: string;
  recipient_name?: string;
  asset_id?: string;
  scan_job_id?: string;
  environment?: string;
  project_name?: string;
  severity?: string;
  status?: string;
  format: ReportFormat;
  custom_message?: string;
}): Promise<SendReportResponse> {
  const { data } = await api.post<SendReportResponse>("/reports/send", {
    recipient_email: payload.recipient_email.trim(),
    recipient_name: payload.recipient_name?.trim() || undefined,
    asset_id: payload.asset_id || undefined,
    scan_job_id: payload.scan_job_id || undefined,
    environment: payload.environment || undefined,
    project_name: payload.project_name?.trim() || undefined,
    severity: payload.severity || "ALL",
    status: payload.status || "ALL",
    format: payload.format,
    custom_message: payload.custom_message?.trim() || undefined,
  });
  return data;
}

export async function fetchReportHistory(): Promise<ReportHistory[]> {
  const { data } = await api.get<ReportHistory[]>("/reports/history");
  return data;
}
