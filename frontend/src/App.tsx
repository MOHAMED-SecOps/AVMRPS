import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import {
  Activity,
  ArrowLeft,
  Bell,
  Check,
  CheckCircle2,
  Copy,
  Download,
  FileText,
  History,
  KeyRound,
  LayoutDashboard,
  Loader2,
  LogOut,
  Menu,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Square,
  Users,
  X,
} from "lucide-react";
import { AccessUsersView } from "./components/AccessUsersView";
import { AssetList } from "./components/AssetList";
import { Dashboard } from "./components/Dashboard";
import { FindingsTable } from "./components/FindingsTable";
import { IngestionModal, ScanWorkbench, type ScanMode } from "./components/IngestionModal";
import { ScanSchedulesPanel } from "./components/ScanSchedulesPanel";
import { ReportsView } from "./components/ReportsView";
import { ResetPasswordPage } from "./components/ResetPasswordPage";
import { SecuritySettingsModal } from "./components/SecuritySettingsModal";
import {
  cancelScanJob,
  completeForcedMfaSetup,
  downloadReportJobFile,
  fetchAnalyticsCharts,
  fetchAnalyticsSummary,
  fetchAnalyticsTrends,
  fetchAssets,
  fetchAuditLogs,
  fetchFindings,
  fetchMe,
  fetchReportJob,
  fetchScanJobs,
  fetchScannerCapabilities,
  fetchSetupStatus,
  fetchSlaAlerts,
  fetchUsers,
  forgotPassword,
  generateAsyncReport,
  getStoredToken,
  login,
  loginWithMfa,
  registerInitialAdmin,
  setStoredToken,
} from "./services/api";
import type {
  ActiveScannerType,
  AnalyticsCharts,
  AnalyticsSummary,
  AnalyticsTrends,
  Asset,
  AuditLog,
  Finding,
  FindingDetail,
  FindingStatus,
  MfaSetupResponse,
  ReportFormat,
  ReportJob,
  ReportPreset,
  ScanJob,
  ScannerCapabilities,
  ScannerType,
  SeverityLabel,
  SlaAlert,
  User,
} from "./types";

type NavTab = "dashboard" | "assets" | "findings" | "operations" | "reports" | "access";

interface ScanModalConfig {
  mode: ScanMode;
  scanner?: ActiveScannerType;
  target?: string;
  hostname?: string;
}

function getUserInitials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "U";
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [needsSetup, setNeedsSetup] = useState(false);
  const [authReady, setAuthReady] = useState(false);

  // Auth & MFA 2-step form state
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [mfaChallengeToken, setMfaChallengeToken] = useState<string | null>(null);
  const [mfaSetupToken, setMfaSetupToken] = useState<string | null>(null);
  const [mfaSetupInfo, setMfaSetupInfo] = useState<MfaSetupResponse | null>(null);
  const [forcedRecoveryCodes, setForcedRecoveryCodes] = useState<string[] | null>(null);
  const [pendingEnrolledUser, setPendingEnrolledUser] = useState<User | null>(null);
  const [copiedKey, setCopiedKey] = useState(false);
  const [mfaCode, setMfaCode] = useState("");
  const [useRecoveryCode, setUseRecoveryCode] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [authBusy, setAuthBusy] = useState(false);

  // Forgot / Reset Password routing & state
  const [resetRouteToken, setResetRouteToken] = useState<string | null>(() => {
    if (window.location.pathname === "/reset-password") {
      return new URLSearchParams(window.location.search).get("token") ?? "";
    }
    return null;
  });
  const [forgotMode, setForgotMode] = useState(false);
  const [forgotEmail, setForgotEmail] = useState("");
  const [forgotMessage, setForgotMessage] = useState<string | null>(null);

  // App state
  const [activeTab, setActiveTab] = useState<NavTab>("dashboard");
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [securityModalOpen, setSecurityModalOpen] = useState(false);
  const [summary, setSummary] = useState<AnalyticsSummary | null>(null);
  const [charts, setCharts] = useState<AnalyticsCharts | null>(null);
  const [trends, setTrends] = useState<AnalyticsTrends | null>(null);
  const [trendDays, setTrendDays] = useState<30 | 90>(30);
  const [environmentFilter, setEnvironmentFilter] = useState<string>("");
  const [projectFilter, setProjectFilter] = useState<string>("");
  const [slaAlerts, setSlaAlerts] = useState<SlaAlert[]>([]);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [users, setUsers] = useState<User[]>([]);
  const [scanJobs, setScanJobs] = useState<ScanJob[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [capabilities, setCapabilities] = useState<ScannerCapabilities | null>(null);
  const [activeReportJob, setActiveReportJob] = useState<ReportJob | null>(null);

  // Filters & modals
  const [assetFilter, setAssetFilter] = useState<{ id: string; hostname: string } | null>(null);
  const [severityFilter, setSeverityFilter] = useState<SeverityLabel | "">("");
  const [statusFilter, setStatusFilter] = useState<FindingStatus | "">("");
  const [kevOnly, setKevOnly] = useState(false);
  const [scannerFilter, setScannerFilter] = useState<ScannerType | "">("");
  const [findingSearch, setFindingSearch] = useState("");
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [ingestionOpen, setIngestionOpen] = useState(false);
  const [scanModalConfig, setScanModalConfig] = useState<ScanModalConfig>({ mode: "run" });
  const [reportPreset, setReportPreset] = useState<ReportPreset | null>(null);
  const [cancellingJobId, setCancellingJobId] = useState<string | null>(null);
  const [statusToast, setStatusToast] = useState<string | null>(null);

  useEffect(() => {
    const onUnauthorized = () => {
      setUser(null);
      setMfaChallengeToken(null);
    };
    window.addEventListener("avmrps:unauthorized", onUnauthorized);
    return () => window.removeEventListener("avmrps:unauthorized", onUnauthorized);
  }, []);

  useEffect(() => {
    async function bootstrap() {
      try {
        const setup = await fetchSetupStatus();
        setNeedsSetup(setup.needs_setup);
        if (getStoredToken()) {
          const me = await fetchMe();
          setUser(me);
        }
      } catch (err: unknown) {
        const status = (err as { response?: { status?: number } })?.response?.status;
        if (status === 401 || status === 403) {
          setStoredToken(null);
        } else if (status && status >= 500) {
          setAuthError(
            `Backend API temporarily unavailable (HTTP ${status}). Wait a few seconds and retry.`
          );
        }
      } finally {
        setAuthReady(true);
      }
    }
    bootstrap();
  }, []);

  // Guard non-Admin away from Access & Users tab if role changes
  useEffect(() => {
    if (user && user.role !== "Admin" && activeTab === "access") {
      setActiveTab("dashboard");
    }
  }, [user, activeTab]);

  const availableProjects = useMemo(() => {
    const set = new Set<string>();
    for (const a of assets) {
      if (a.project_name && a.project_name.trim()) set.add(a.project_name.trim());
    }
    return Array.from(set).sort((a, b) => a.localeCompare(b));
  }, [assets]);

  const loadWorkspaceData = useCallback(async () => {
    if (!user) return;
    const scopeParams = {
      environment: environmentFilter || undefined,
      project_name: projectFilter || undefined,
    };
    const [sumRes, chartsRes, trendsRes, slaRes, assetsRes, usersRes, scansRes, logsRes, capsRes] =
      await Promise.all([
        fetchAnalyticsSummary(scopeParams),
        fetchAnalyticsCharts(scopeParams),
        fetchAnalyticsTrends({ days: trendDays, ...scopeParams }),
        fetchSlaAlerts(scopeParams),
        fetchAssets(),
        fetchUsers(),
        fetchScanJobs(),
        fetchAuditLogs(),
        fetchScannerCapabilities().catch(() => ({
          strix_enabled: false,
          strix_llm_configured: false,
          openvas_enabled: false,
          openvas_reachable: false,
          openvas_feeds_synced: false,
          openvas_gvmd_version: null,
          openvas_message:
            "OpenVAS service not reachable — start with `docker compose -f docker-compose.openvas.yml up -d`",
          openvas_start_command: "docker compose -f docker-compose.openvas.yml up -d",
        })),
      ]);
    setSummary(sumRes);
    setCharts(chartsRes);
    setTrends(trendsRes);
    setSlaAlerts(slaRes);
    setAssets(assetsRes);
    setUsers(usersRes);
    setScanJobs(scansRes);
    setAuditLogs(logsRes);
    setCapabilities(capsRes);
  }, [user, environmentFilter, projectFilter, trendDays]);

  const loadFindings = useCallback(async () => {
    if (!user) return;
    const res = await fetchFindings({
      asset_id: assetFilter?.id,
      environment: environmentFilter || undefined,
      project_name: projectFilter || undefined,
      severity_label: severityFilter,
      status: statusFilter,
      in_cisa_kev: kevOnly ? true : undefined,
      scanner_type: scannerFilter,
      search: findingSearch,
      limit: 100,
    });
    setFindings(res.items);
  }, [
    user,
    assetFilter,
    environmentFilter,
    projectFilter,
    severityFilter,
    statusFilter,
    kevOnly,
    scannerFilter,
    findingSearch,
  ]);

  useEffect(() => {
    if (user) {
      loadWorkspaceData();
    }
  }, [user, loadWorkspaceData]);

  useEffect(() => {
    if (user) {
      loadFindings();
    }
  }, [user, loadFindings]);

  const notify = (msg?: string) => {
    if (!msg) return;
    setStatusToast(msg);
    window.setTimeout(() => setStatusToast(null), 5000);
  };

  async function refreshAll(notice?: string) {
    const me = await fetchMe().catch(() => null);
    if (me) setUser(me);
    await Promise.all([loadWorkspaceData(), loadFindings()]);
    notify(notice);
  }

  async function handleAuthSubmit(e: FormEvent) {
    e.preventDefault();
    setAuthError(null);
    setAuthBusy(true);
    try {
      if (needsSetup) {
        await registerInitialAdmin({
          email: email.trim(),
          password,
          full_name: fullName.trim() || "Security Administrator",
        });
        setNeedsSetup(false);
      }
      const res = await login(email.trim(), password);
      if (res.mfa_setup_required && res.mfa_token && res.mfa_setup) {
        setMfaSetupToken(res.mfa_token);
        setMfaSetupInfo(res.mfa_setup);
        setMfaCode("");
        setPassword("");
      } else if (res.mfa_required && res.mfa_token) {
        setMfaChallengeToken(res.mfa_token);
        setMfaCode("");
        setUseRecoveryCode(false);
        setPassword("");
      } else if (res.user) {
        setUser(res.user);
        setPassword("");
      }
    } catch (err: unknown) {
      const resp = (err as { response?: { status?: number; data?: { detail?: string } } })
        ?.response;
      const detail =
        resp?.data?.detail ||
        (resp?.status && resp.status >= 500
          ? `Backend API unavailable (HTTP ${resp.status}). Please retry in a few seconds.`
          : !resp
          ? "Cannot reach backend API. Verify containers are running."
          : "Authentication failed.");
      setAuthError(detail);
    } finally {
      setAuthBusy(false);
    }
  }

  async function handleMfaSubmit(e: FormEvent) {
    e.preventDefault();
    if (!mfaChallengeToken) return;
    setAuthError(null);
    setAuthBusy(true);
    try {
      const res = await loginWithMfa(mfaChallengeToken, mfaCode);
      if (res.user) {
        setUser(res.user);
        setMfaChallengeToken(null);
        setMfaCode("");
        setUseRecoveryCode(false);
      }
    } catch (err: unknown) {
      const resp = (err as { response?: { status?: number; data?: { detail?: string } } })
        ?.response;
      setAuthError(resp?.data?.detail || "Invalid authenticator or recovery code.");
    } finally {
      setAuthBusy(false);
    }
  }

  async function handleForcedMfaSetupSubmit(e: FormEvent) {
    e.preventDefault();
    if (!mfaSetupToken) return;
    setAuthError(null);
    setAuthBusy(true);
    try {
      const res = await completeForcedMfaSetup(mfaSetupToken, mfaCode);
      if (res.user) {
        setMfaSetupToken(null);
        setMfaSetupInfo(null);
        setMfaCode("");
        if (res.recovery_codes && res.recovery_codes.length > 0) {
          setForcedRecoveryCodes(res.recovery_codes);
          setPendingEnrolledUser(res.user);
        } else {
          setUser(res.user);
        }
      }
    } catch (err: unknown) {
      const resp = (err as { response?: { status?: number; data?: { detail?: string } } })
        ?.response;
      setAuthError(resp?.data?.detail || "Invalid 6-digit authenticator code.");
    } finally {
      setAuthBusy(false);
    }
  }

  async function handleForgotSubmit(e: FormEvent) {
    e.preventDefault();
    setAuthError(null);
    setForgotMessage(null);
    setAuthBusy(true);
    try {
      const res = await forgotPassword(forgotEmail.trim());
      setForgotMessage(res.message);
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Could not process password reset request.";
      setAuthError(detail);
    } finally {
      setAuthBusy(false);
    }
  }

  function exitResetPasswordRoute() {
    window.history.replaceState({}, "", "/");
    setResetRouteToken(null);
    setForgotMode(false);
    setForgotMessage(null);
    setAuthError(null);
  }

  function openScanModal(config: ScanModalConfig = { mode: "run" }) {
    setScanModalConfig(config);
    setIngestionOpen(true);
  }

  function handleRequestRescan(finding: FindingDetail) {
    let scanner: ActiveScannerType = "TRIVY";
    let target = finding.asset.hostname;

    if (finding.scanner_type === "NUCLEI" || finding.scanner_type === "STRIX") {
      scanner = finding.scanner_type;
      if (finding.endpoint_url) {
        try {
          const parsed = new URL(finding.endpoint_url);
          target = parsed.origin;
        } catch {
          target = finding.endpoint_url;
        }
      } else {
        target = `http://${finding.asset.hostname}`;
      }
    } else if (finding.scanner_type === "NMAP_VULNERS" || finding.scanner_type === "OPENVAS") {
      scanner = finding.scanner_type;
      target = finding.asset.ip_address || finding.asset.hostname;
    } else {
      scanner = "TRIVY";
      target = finding.asset.hostname;
    }

    setSelectedFindingId(null);
    openScanModal({
      mode: "run",
      scanner,
      target,
      hostname: finding.asset.hostname,
    });
  }

  // Poll active async report job until READY or FAILED
  useEffect(() => {
    if (
      !activeReportJob ||
      (activeReportJob.status !== "QUEUED" && activeReportJob.status !== "GENERATING")
    ) {
      return;
    }
    const timer = window.setInterval(() => {
      fetchReportJob(activeReportJob.id)
        .then((updated) => {
          setActiveReportJob(updated);
        })
        .catch(() => {
          // keep polling if transient error
        });
    }, 1500);
    return () => window.clearInterval(timer);
  }, [activeReportJob]);

  async function handleStartAsyncReport(payload: {
    format?: ReportFormat;
    asset_id?: string;
    scan_job_id?: string;
    environment?: string;
    project_name?: string;
    severity?: string;
    status?: string;
  }): Promise<ReportJob | null> {
    try {
      const job = await generateAsyncReport(payload);
      setActiveReportJob(job);
      return job;
    } catch {
      notify("Could not queue background report generation.");
      return null;
    }
  }

  async function handleQuickDownloadReport() {
    await handleStartAsyncReport({
      format: "pdf",
      environment: environmentFilter || undefined,
      project_name: projectFilter || undefined,
      severity: "ALL",
      status: "ACTIVE",
    });
  }

  function openReportForScan(preset: Omit<ReportPreset, "nonce">) {
    setReportPreset({ ...preset, nonce: Date.now() });
    setActiveTab("reports");
  }

  async function handleCancelScanFromHistory(job: ScanJob) {
    setCancellingJobId(job.id);
    try {
      await cancelScanJob(job.id);
      await refreshAll(`Cancelled scan "${job.original_filename}".`);
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Could not cancel scan job.";
      notify(detail);
    } finally {
      setCancellingJobId(null);
    }
  }

  function handleLogout() {
    setStoredToken(null);
    setUser(null);
    setSelectedFindingId(null);
    setSecurityModalOpen(false);
    setMfaChallengeToken(null);
    setActiveTab("dashboard");
  }

  if (resetRouteToken !== null) {
    return (
      <ResetPasswordPage
        token={resetRouteToken}
        onBackToSignIn={exitResetPasswordRoute}
      />
    );
  }

  if (!authReady) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#0B0F19] text-sm text-[#94A3B8]">
        Initializing AVMRPS control plane...
      </div>
    );
  }

  if (!user) {
    // Forced Enrollment Recovery Codes Step
    if (forcedRecoveryCodes && pendingEnrolledUser) {
      return (
        <div className="flex min-h-screen items-center justify-center bg-[#0B0F19] px-4 py-12">
          <div className="w-full max-w-md rounded-2xl border border-[#1E293B] bg-[#111827] p-7">
            <div className="flex items-start gap-3">
              <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[#10B981]/35 bg-[#10B981]/12 text-[#10B981]">
                <CheckCircle2 className="h-5 w-5" />
              </div>
              <div>
                <p className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#10B981]">
                  MFA ENROLLMENT COMPLETE
                </p>
                <h1 className="text-lg font-semibold text-[#F1F5F9]">Save Your Recovery Codes</h1>
              </div>
            </div>

            <p className="mt-4 text-xs leading-relaxed text-[#94A3B8]">
              Microsoft Authenticator is now active on your account. Store these 8 one-time backup codes safely in case you lose your device.
            </p>

            <div className="mt-4 grid grid-cols-2 gap-2 rounded-xl border border-[#1E293B] bg-[#0B0F19] p-3 font-mono text-xs text-[#F1F5F9]">
              {forcedRecoveryCodes.map((code) => (
                <div
                  key={code}
                  className="rounded border border-[#1E293B] bg-[#111827] px-2.5 py-1.5 text-center tracking-wider"
                >
                  {code}
                </div>
              ))}
            </div>

            <div className="mt-5 flex items-center justify-between gap-3">
              <button
                type="button"
                onClick={() => {
                  navigator.clipboard?.writeText(forcedRecoveryCodes.join("\n")).catch(() => undefined);
                  setCopiedKey(true);
                  window.setTimeout(() => setCopiedKey(false), 2000);
                }}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-xs font-medium text-[#F1F5F9] hover:border-[#3B82F6]/50"
              >
                {copiedKey ? (
                  <Check className="h-3.5 w-3.5 text-[#10B981]" />
                ) : (
                  <Copy className="h-3.5 w-3.5 text-[#3B82F6]" />
                )}
                <span>{copiedKey ? "Copied" : "Copy Codes"}</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  const enrolled = pendingEnrolledUser;
                  setForcedRecoveryCodes(null);
                  setPendingEnrolledUser(null);
                  setUser(enrolled);
                }}
                className="rounded-lg bg-[#3B82F6] px-4 py-2 text-xs font-semibold text-white transition hover:bg-[#2563EB]"
              >
                Continue to Dashboard
              </button>
            </div>
          </div>
        </div>
      );
    }

    // Mandatory MFA Setup Step (mfa_setup_required: true)
    if (mfaSetupToken && mfaSetupInfo) {
      return (
        <div className="flex min-h-screen items-center justify-center bg-[#0B0F19] px-4 py-12">
          <div className="w-full max-w-md rounded-2xl border border-[#1E293B] bg-[#111827] p-7">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[#3B82F6]/35 bg-[#3B82F6]/12 text-[#3B82F6]">
                <Smartphone className="h-5 w-5" />
              </div>
              <div>
                <p className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#3B82F6]">
                  MANDATORY MFA ENROLLMENT
                </p>
                <h1 className="text-lg font-semibold text-[#F1F5F9]">
                  Set up Microsoft Authenticator
                </h1>
              </div>
            </div>

            <p className="mt-3 text-xs leading-relaxed text-[#94A3B8]">
              An administrator requires MFA for your account. Scan this QR code in Microsoft Authenticator and enter the 6-digit code to access AVMRPS.
            </p>

            {authError && (
              <div
                role="alert"
                className="mt-4 rounded-lg border border-[#EF4444]/35 bg-[#EF4444]/12 px-3.5 py-2.5 text-xs text-[#FCA5A5]"
              >
                {authError}
              </div>
            )}

            <div className="mt-4 flex justify-center">
              <div className="rounded-xl border border-[#1E293B] bg-white p-3">
                <img
                  src={mfaSetupInfo.qr_code_data_url}
                  alt="Microsoft Authenticator TOTP QR Code"
                  className="h-44 w-44"
                />
              </div>
            </div>

            <div className="mt-4">
              <p className="font-mono text-[10px] uppercase tracking-[0.08em] text-[#64748B]">
                Manual Setup Key
              </p>
              <div className="mt-1 flex items-center gap-2 rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2">
                <code className="min-w-0 flex-1 break-all font-mono text-xs tracking-wider text-[#93C5FD]">
                  {mfaSetupInfo.secret}
                </code>
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard?.writeText(mfaSetupInfo.secret).catch(() => undefined);
                    setCopiedKey(true);
                    window.setTimeout(() => setCopiedKey(false), 2000);
                  }}
                  className="inline-flex shrink-0 items-center gap-1 rounded border border-[#1E293B] bg-[#111827] px-2 py-1 text-[11px] text-[#F1F5F9] hover:border-[#3B82F6]/50"
                >
                  {copiedKey ? (
                    <Check className="h-3 w-3 text-[#10B981]" />
                  ) : (
                    <Copy className="h-3 w-3 text-[#3B82F6]" />
                  )}
                  <span>{copiedKey ? "Copied" : "Copy"}</span>
                </button>
              </div>
            </div>

            <form onSubmit={handleForcedMfaSetupSubmit} className="mt-4 space-y-4">
              <div>
                <label
                  htmlFor="mfa-forced-code"
                  className="block text-xs font-medium text-[#F1F5F9]"
                >
                  Enter 6-Digit Verification Code
                </label>
                <input
                  id="mfa-forced-code"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  autoFocus
                  required
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value)}
                  placeholder="123456"
                  className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2.5 text-center font-mono text-lg tracking-[0.25em] text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
                />
              </div>

              <button
                type="submit"
                disabled={authBusy || mfaCode.trim().length < 6}
                className="w-full rounded-lg bg-[#3B82F6] px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-[#2563EB] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#93C5FD] disabled:opacity-50"
              >
                {authBusy ? "Verifying..." : "Verify & Complete Setup"}
              </button>

              <div className="flex justify-end">
                <button
                  type="button"
                  onClick={() => {
                    setMfaSetupToken(null);
                    setMfaSetupInfo(null);
                    setMfaCode("");
                    setAuthError(null);
                  }}
                  className="inline-flex items-center gap-1 text-xs text-[#94A3B8] hover:text-[#F1F5F9]"
                >
                  <ArrowLeft className="h-3.5 w-3.5" />
                  <span>Back to Sign In</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      );
    }

    // Second step: TOTP MFA / Recovery Code Challenge
    if (mfaChallengeToken) {
      return (
        <div className="flex min-h-screen items-center justify-center bg-[#0B0F19] px-4 py-12">
          <div className="w-full max-w-md rounded-2xl border border-[#1E293B] bg-[#111827] p-7">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-[#3B82F6]/35 bg-[#3B82F6]/12 text-[#3B82F6]">
                <KeyRound className="h-5 w-5" />
              </div>
              <div>
                <p className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#3B82F6]">
                  AVMRPS // TWO-FACTOR AUTHENTICATION
                </p>
                <h1 className="text-lg font-semibold text-[#F1F5F9]">Verify Your Identity</h1>
              </div>
            </div>

            <p className="mt-4 text-xs leading-relaxed text-[#94A3B8]">
              {useRecoveryCode
                ? "Enter one of your 8-character one-time recovery codes (e.g. ABCD-EF12)."
                : "Enter the 6-digit code from Microsoft Authenticator."}
            </p>

            {authError && (
              <div
                role="alert"
                className="mt-4 rounded-lg border border-[#EF4444]/35 bg-[#EF4444]/12 px-3.5 py-2.5 text-xs text-[#FCA5A5]"
              >
                {authError}
              </div>
            )}

            <form onSubmit={handleMfaSubmit} className="mt-5 space-y-4">
              <div>
                <label htmlFor="mfa-login-code" className="block text-xs font-medium text-[#F1F5F9]">
                  {useRecoveryCode ? "Recovery Code" : "6-Digit Authenticator Code"}
                </label>
                <input
                  id="mfa-login-code"
                  type="text"
                  inputMode={useRecoveryCode ? "text" : "numeric"}
                  autoComplete="one-time-code"
                  autoFocus
                  required
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value)}
                  placeholder={useRecoveryCode ? "XXXX-XXXX" : "123456"}
                  className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2.5 text-center font-mono text-lg tracking-[0.25em] text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
                />
              </div>

              <button
                type="submit"
                disabled={authBusy || mfaCode.trim().length < 6}
                className="w-full rounded-lg bg-[#3B82F6] px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-[#2563EB] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#93C5FD] disabled:opacity-50"
              >
                {authBusy ? "Verifying..." : "Verify & Sign In"}
              </button>

              <div className="flex items-center justify-between pt-1 text-xs">
                <button
                  type="button"
                  onClick={() => {
                    setUseRecoveryCode((prev) => !prev);
                    setMfaCode("");
                    setAuthError(null);
                  }}
                  className="text-[#60A5FA] hover:text-[#93C5FD] hover:underline"
                >
                  {useRecoveryCode ? "Use 6-digit authenticator code" : "Use a recovery code"}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMfaChallengeToken(null);
                    setMfaCode("");
                    setAuthError(null);
                  }}
                  className="inline-flex items-center gap-1 text-[#94A3B8] hover:text-[#F1F5F9]"
                >
                  <ArrowLeft className="h-3.5 w-3.5" />
                  <span>Back</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      );
    }

    // Forgot Password View
    if (forgotMode) {
      return (
        <div className="flex min-h-screen items-center justify-center bg-[#0B0F19] px-4 py-12">
          <div className="w-full max-w-md rounded-2xl border border-[#1E293B] bg-[#111827] p-7">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-[#3B82F6]/35 bg-[#3B82F6]/12 text-[#3B82F6]">
                <KeyRound className="h-5 w-5" />
              </div>
              <div>
                <p className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#3B82F6]">
                  AVMRPS // PASSWORD RECOVERY
                </p>
                <h1 className="text-lg font-semibold text-[#F1F5F9]">Forgot Your Password?</h1>
              </div>
            </div>

            <p className="mt-4 text-xs leading-relaxed text-[#94A3B8]">
              Enter your AVMRPS account email address and we will send a single-use password reset link valid for 30 minutes.
            </p>

            {authError && (
              <div
                role="alert"
                className="mt-4 rounded-lg border border-[#EF4444]/35 bg-[#EF4444]/12 px-3.5 py-2.5 text-xs text-[#FCA5A5]"
              >
                {authError}
              </div>
            )}

            {forgotMessage && (
              <div
                role="status"
                className="mt-4 flex items-start gap-2 rounded-lg border border-[#10B981]/35 bg-[#10B981]/12 px-3.5 py-2.5 text-xs text-[#6EE7B7]"
              >
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#10B981]" />
                <span>{forgotMessage}</span>
              </div>
            )}

            <form onSubmit={handleForgotSubmit} className="mt-5 space-y-4">
              <div>
                <label htmlFor="forgot-email" className="block text-xs font-medium text-[#F1F5F9]">
                  Email Address
                </label>
                <input
                  id="forgot-email"
                  type="email"
                  autoComplete="email"
                  autoFocus
                  required
                  value={forgotEmail}
                  onChange={(e) => setForgotEmail(e.target.value)}
                  placeholder="secops@local.dev"
                  className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-base text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none sm:text-sm"
                />
              </div>

              <button
                type="submit"
                disabled={authBusy}
                className="w-full rounded-lg bg-[#3B82F6] px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-[#2563EB] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#93C5FD] disabled:opacity-50"
              >
                {authBusy ? "Sending..." : "Send Reset Link"}
              </button>

              <div className="flex justify-center pt-1">
                <button
                  type="button"
                  onClick={() => {
                    setForgotMode(false);
                    setForgotMessage(null);
                    setAuthError(null);
                  }}
                  className="inline-flex items-center gap-1.5 text-xs text-[#94A3B8] hover:text-[#F1F5F9]"
                >
                  <ArrowLeft className="h-3.5 w-3.5" />
                  <span>Back to Sign In</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      );
    }

    return (
      <div className="flex min-h-screen items-center justify-center bg-[#0B0F19] px-4 py-12">
        <div className="w-full max-w-md rounded-2xl border border-[#1E293B] bg-[#111827] p-7">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-[#3B82F6]/35 bg-[#3B82F6]/12 text-[#3B82F6]">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <p className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#3B82F6]">
                AVMRPS // LOCAL SECURITY OPS
              </p>
              <h1 className="text-lg font-semibold text-[#F1F5F9]">
                {needsSetup ? "Create Initial Admin Account" : "Sign In to AVMRPS"}
              </h1>
            </div>
          </div>

          <p className="mt-4 text-xs leading-relaxed text-[#94A3B8]">
            {needsSetup
              ? "No user accounts exist yet. Configure your initial local Admin operator to unlock scan ingestion and risk triage."
              : "Authenticate with your local AVMRPS credentials to inspect prioritized vulnerabilities and remediation SLAs."}
          </p>

          {authError && (
            <div
              role="alert"
              className="mt-4 rounded-lg border border-[#EF4444]/35 bg-[#EF4444]/12 px-3.5 py-2.5 text-xs text-[#FCA5A5]"
            >
              {authError}
            </div>
          )}

          <form onSubmit={handleAuthSubmit} className="mt-5 space-y-4">
            {needsSetup && (
              <div>
                <label htmlFor="auth-fullname" className="block text-xs font-medium text-[#F1F5F9]">
                  Full Name
                </label>
                <input
                  id="auth-fullname"
                  type="text"
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Alex Rivera"
                  className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-base text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none sm:text-sm"
                />
              </div>
            )}

            <div>
              <label htmlFor="auth-email" className="block text-xs font-medium text-[#F1F5F9]">
                Email Address
              </label>
              <input
                id="auth-email"
                type="email"
                autoComplete="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="secops@local.dev"
                className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-base text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none sm:text-sm"
              />
            </div>

            <div>
              <div className="flex items-center justify-between gap-2">
                <label htmlFor="auth-password" className="block text-xs font-medium text-[#F1F5F9]">
                  Password
                </label>
                {!needsSetup && (
                  <button
                    type="button"
                    onClick={() => {
                      setForgotEmail(email);
                      setForgotMessage(null);
                      setAuthError(null);
                      setForgotMode(true);
                    }}
                    className="text-xs font-medium text-[#60A5FA] transition hover:text-[#93C5FD] hover:underline focus-visible:outline-none focus-visible:underline"
                  >
                    Forgot password?
                  </button>
                )}
              </div>
              <input
                id="auth-password"
                type="password"
                autoComplete={needsSetup ? "new-password" : "current-password"}
                required
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Minimum 8 characters"
                className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-base text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none sm:text-sm"
              />
            </div>

            <button
              type="submit"
              disabled={authBusy}
              className="w-full rounded-lg bg-[#3B82F6] px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-[#2563EB] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#93C5FD] disabled:opacity-50"
            >
              {authBusy
                ? "Authenticating..."
                : needsSetup
                ? "Initialize Admin & Sign In"
                : "Sign In"}
            </button>
          </form>
        </div>
      </div>
    );
  }

  const canRunScan = user.role === "Admin" || user.role === "SecOps";
  const isAdmin = user.role === "Admin";
  const alertCount = slaAlerts.length;

  const navItems: { id: NavTab; label: string; icon: typeof LayoutDashboard; badge?: number }[] = [
    { id: "dashboard", label: "Overview", icon: LayoutDashboard },
    { id: "assets", label: "Assets", icon: Server },
    {
      id: "findings",
      label: "Vulnerabilities",
      icon: ShieldAlert,
      badge: summary?.open_findings || undefined,
    },
    { id: "operations", label: "Scans & Audit", icon: History },
    { id: "reports", label: "Reports", icon: FileText },
    ...(isAdmin ? [{ id: "access" as NavTab, label: "Access & Users", icon: Users }] : []),
  ];

  const sidebarContent = (
    <div className="flex h-full flex-col justify-between bg-[#111827]">
      <div>
        {/* Brand */}
        <div className="flex items-center justify-between border-b border-[#1E293B] px-5 py-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[#3B82F6]/35 bg-[#3B82F6]/12 text-[#3B82F6]">
              <Shield className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <p className="font-mono text-sm font-semibold tracking-wider text-[#F1F5F9]">
                AVMRPS
              </p>
              <p className="font-mono text-[10px] uppercase tracking-[0.06em] text-[#64748B]">
                Risk Control Plane
              </p>
            </div>
          </div>
          <button
            type="button"
            aria-label="Close navigation"
            onClick={() => setMobileNavOpen(false)}
            className="rounded-lg p-1 text-[#94A3B8] hover:text-[#F1F5F9] lg:hidden"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Navigation Links */}
        <nav aria-label="Primary navigation" className="space-y-1 px-3 py-4">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActiveTab(item.id);
                  setMobileNavOpen(false);
                }}
                className={`flex w-full items-center justify-between rounded-lg border-l-[3px] px-3 py-2.5 text-left text-sm font-medium transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6] ${
                  active
                    ? "border-[#3B82F6] bg-[#3B82F6]/12 text-[#F1F5F9]"
                    : "border-transparent text-[#94A3B8] hover:bg-[#172033] hover:text-[#F1F5F9]"
                }`}
              >
                <span className="flex items-center gap-3">
                  <Icon
                    className={`h-4 w-4 shrink-0 ${active ? "text-[#3B82F6]" : "text-[#64748B]"}`}
                  />
                  <span>{item.label}</span>
                </span>
                {item.badge !== undefined && item.badge > 0 && (
                  <span className="rounded-full border border-[#1E293B] bg-[#0B0F19] px-2 py-0.5 font-mono text-[10px] tabular-nums text-[#94A3B8]">
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      </div>

      {/* Bottom User & Notifications Section */}
      <div className="space-y-3 border-t border-[#1E293B] p-3">
        <button
          type="button"
          onClick={() => {
            setSeverityFilter("Critical");
            setStatusFilter("OPEN");
            setActiveTab("findings");
            setMobileNavOpen(false);
          }}
          className="flex w-full items-center justify-between rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-xs transition hover:border-[#3B82F6]/40 hover:bg-[#172033] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6]"
        >
          <span className="flex items-center gap-2 text-[#94A3B8]">
            <Bell className="h-3.5 w-3.5 text-[#3B82F6]" />
            <span>SLA Alerts</span>
          </span>
          <span
            className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold tabular-nums ${
              alertCount > 0
                ? "bg-[#EF4444]/15 text-[#FCA5A5]"
                : "bg-[#10B981]/15 text-[#6EE7B7]"
            }`}
          >
            {alertCount}
          </span>
        </button>

        <div className="flex items-center justify-between gap-2 rounded-lg border border-[#1E293B] bg-[#0B0F19] p-2">
          <button
            type="button"
            title="Profile & Security Settings (MFA)"
            onClick={() => setSecurityModalOpen(true)}
            className="flex min-w-0 flex-1 items-center gap-2.5 rounded-md p-1 text-left transition hover:bg-[#172033] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6]"
          >
            <span className="relative flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-[#3B82F6]/40 bg-[#3B82F6]/15 font-mono text-xs font-semibold text-[#93C5FD]">
              {getUserInitials(user.full_name)}
              {user.mfa_enabled && (
                <span
                  title="MFA Enabled"
                  className="absolute -bottom-0.5 -right-0.5 flex h-3.5 w-3.5 items-center justify-center rounded-full bg-[#10B981] text-[#0B0F19]"
                >
                  <ShieldCheck className="h-2.5 w-2.5" />
                </span>
              )}
            </span>
            <div className="min-w-0">
              <p className="truncate text-xs font-semibold text-[#F1F5F9]">{user.full_name}</p>
              <p className="truncate font-mono text-[10px] text-[#64748B]">
                {user.role} · {user.mfa_enabled ? "MFA On" : "Set MFA"}
              </p>
            </div>
          </button>

          <button
            type="button"
            aria-label="Sign out"
            title="Sign out"
            onClick={handleLogout}
            className="shrink-0 rounded-lg p-1.5 text-[#64748B] transition hover:bg-[#172033] hover:text-[#F1F5F9] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6]"
          >
            <LogOut className="h-4 w-4" />
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-[#0B0F19] text-[#F1F5F9]">
      {/* Fixed Desktop Left Sidebar (240px) */}
      <aside className="hidden w-[240px] shrink-0 border-r border-[#1E293B] lg:sticky lg:top-0 lg:block lg:h-screen">
        {sidebarContent}
      </aside>

      {/* Mobile Sidebar Overlay */}
      {mobileNavOpen && (
        <div
          className="fixed inset-0 z-50 flex bg-[#0B0F19]/80 backdrop-blur-sm lg:hidden"
          onClick={() => setMobileNavOpen(false)}
        >
          <aside
            className="h-full w-[240px] border-r border-[#1E293B]"
            onClick={(e) => e.stopPropagation()}
          >
            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Main Content Shell */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Mobile Top Bar */}
        <header className="flex items-center justify-between border-b border-[#1E293B] bg-[#111827] px-4 py-3 lg:hidden">
          <div className="flex items-center gap-2.5">
            <button
              type="button"
              aria-label="Open navigation"
              onClick={() => setMobileNavOpen(true)}
              className="rounded-lg border border-[#1E293B] bg-[#0B0F19] p-1.5 text-[#94A3B8]"
            >
              <Menu className="h-4 w-4" />
            </button>
            <Shield className="h-4 w-4 text-[#3B82F6]" />
            <span className="font-mono text-sm font-semibold text-[#F1F5F9]">AVMRPS</span>
          </div>
          <span className="font-mono text-[11px] text-[#94A3B8]">{user.role}</span>
        </header>

        {/* Polite Status Region */}
        <div role="status" aria-live="polite" className="mx-auto w-full max-w-[1440px] px-6 pt-4">
          {statusToast && (
            <div className="rounded-lg border border-[#3B82F6]/40 bg-[#3B82F6]/12 px-4 py-2.5 text-xs text-[#93C5FD]">
              {statusToast}
            </div>
          )}
        </div>

        {/* Active Page Canvas */}
        <main className="mx-auto w-full max-w-[1440px] flex-1 px-6 py-6">
          {activeTab === "dashboard" && (
            <Dashboard
              summary={summary}
              charts={charts}
              trends={trends}
              trendDays={trendDays}
              environmentFilter={environmentFilter}
              projectFilter={projectFilter}
              availableProjects={availableProjects}
              slaAlerts={slaAlerts}
              findings={findings}
              scanJobs={scanJobs}
              capabilities={capabilities}
              canRunScan={canRunScan}
              onTrendDaysChange={setTrendDays}
              onEnvironmentFilterChange={setEnvironmentFilter}
              onProjectFilterChange={setProjectFilter}
              onStartScan={(scanner) => openScanModal({ mode: "run", scanner })}
              onDownloadReport={handleQuickDownloadReport}
              onInspectFinding={(findingId) => {
                setSelectedFindingId(findingId);
                setActiveTab("findings");
              }}
              onOpenVulnerabilities={() => setActiveTab("findings")}
            />
          )}

          {activeTab === "assets" && (
            <AssetList
              assets={assets}
              userRole={user.role}
              onChanged={refreshAll}
              onViewVulnerabilities={(assetId, hostname) => {
                setAssetFilter({ id: assetId, hostname });
                setSeverityFilter("");
                setStatusFilter("");
                setKevOnly(false);
                setScannerFilter("");
                setFindingSearch("");
                setSelectedFindingId(null);
                setActiveTab("findings");
              }}
              onExportReport={(assetId) => {
                handleStartAsyncReport({
                  format: "pdf",
                  asset_id: assetId,
                  severity: "ALL",
                  status: "ALL",
                });
              }}
            />
          )}

          {activeTab === "findings" && (
            <FindingsTable
              findings={findings}
              users={users}
              userRole={user.role}
              canRunScan={canRunScan}
              selectedFindingId={selectedFindingId}
              assetFilter={assetFilter}
              environmentFilter={environmentFilter}
              projectFilter={projectFilter}
              availableProjects={availableProjects}
              severityFilter={severityFilter}
              statusFilter={statusFilter}
              kevOnly={kevOnly}
              scannerFilter={scannerFilter}
              search={findingSearch}
              onClearAssetFilter={() => setAssetFilter(null)}
              onEnvironmentFilterChange={setEnvironmentFilter}
              onProjectFilterChange={setProjectFilter}
              onSeverityFilterChange={setSeverityFilter}
              onStatusFilterChange={setStatusFilter}
              onKevOnlyChange={setKevOnly}
              onScannerFilterChange={setScannerFilter}
              onSearchChange={setFindingSearch}
              onSelectFinding={setSelectedFindingId}
              onStartScan={() => openScanModal({ mode: "run" })}
              onRequestRescan={handleRequestRescan}
              onUpdated={refreshAll}
            />
          )}

          {activeTab === "operations" && (
            <div className="space-y-6">
              <div className="border-b border-[#1E293B] pb-5">
                <p className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#3B82F6]">
                  PIPELINE // INGESTION &amp; AUDIT
                </p>
                <h1 className="mt-1 text-2xl font-semibold tracking-tight text-[#F1F5F9]">
                  Scans &amp; Audit
                </h1>
                <p className="mt-1 text-xs text-[#94A3B8]">
                  Launch active Trivy, Nuclei, Nmap Vulners, or Strix scans, upload reports, and review audit logs.
                </p>
              </div>

              {canRunScan && (
                <section className="rounded-xl border border-[#1E293B] bg-[#111827] p-5">
                  <div className="mb-4">
                    <p className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#3B82F6]">
                      ACTIVE ORCHESTRATION
                    </p>
                    <h2 className="mt-1 text-sm font-semibold text-[#F1F5F9]">
                      Run Active Scan or Upload Report
                    </h2>
                  </div>
                  <ScanWorkbench
                    initialMode="run"
                    onJobQueued={async () => {
                      await loadWorkspaceData();
                    }}
                    onOpenReport={openReportForScan}
                    onCompleted={async (completedJob) => {
                      await refreshAll(
                        `Scan "${completedJob.original_filename}" completed with ${completedJob.total_findings} finding(s).`
                      );
                    }}
                  />
                </section>
              )}

              <ScanSchedulesPanel
                canManage={canRunScan}
                onChanged={async () => {
                  await loadWorkspaceData();
                }}
              />

              <div className="grid gap-6 lg:grid-cols-2">
                <section className="rounded-xl border border-[#1E293B] bg-[#111827] p-5">
                  <div className="mb-3 flex items-center justify-between">
                    <h2 className="flex items-center gap-2 text-sm font-semibold text-[#F1F5F9]">
                      <Activity className="h-4 w-4 text-[#3B82F6]" />
                      Recent Scan Jobs
                    </h2>
                    <span className="font-mono text-xs text-[#64748B]">
                      {scanJobs.length} job(s)
                    </span>
                  </div>
                  <div className="space-y-2.5">
                    {scanJobs.length === 0 ? (
                      <p className="text-xs text-[#64748B]">No scans uploaded yet.</p>
                    ) : (
                      scanJobs.map((job) => (
                        <div
                          key={job.id}
                          className="flex items-center justify-between gap-3 rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3.5 py-2.5 text-xs"
                        >
                          <div className="min-w-0">
                            <p className="truncate font-mono font-medium text-[#F1F5F9]">
                              {job.original_filename}
                            </p>
                            <p className="text-[11px] text-[#94A3B8]">
                              {job.scanner_type} · {new Date(job.created_at).toLocaleString()}
                            </p>
                            {job.error_message && (
                              <p className="mt-1 text-[11px] text-[#FCA5A5]">{job.error_message}</p>
                            )}
                          </div>
                          <div className="shrink-0 text-right font-mono">
                            <div className="flex items-center justify-end gap-2">
                              {canRunScan &&
                                (job.status === "QUEUED" ||
                                  job.status === "RUNNING" ||
                                  job.status === "PROCESSING") && (
                                  <button
                                    type="button"
                                    disabled={cancellingJobId === job.id}
                                    onClick={() => handleCancelScanFromHistory(job)}
                                    className="inline-flex items-center gap-1 rounded border border-[#EF4444]/40 bg-[#EF4444]/15 px-2 py-0.5 text-[10px] font-semibold text-[#FCA5A5] transition hover:bg-[#EF4444]/25 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[#EF4444] disabled:opacity-50"
                                  >
                                    <Square className="h-2.5 w-2.5 shrink-0 fill-current" />
                                    <span>{cancellingJobId === job.id ? "..." : "Stop"}</span>
                                  </button>
                                )}
                              <span
                                className={`rounded border px-2 py-0.5 text-[11px] ${
                                  job.status === "COMPLETED"
                                    ? "border-[#10B981]/35 bg-[#10B981]/12 text-[#6EE7B7]"
                                    : job.status === "FAILED"
                                    ? "border-[#EF4444]/35 bg-[#EF4444]/12 text-[#FCA5A5]"
                                    : job.status === "CANCELLED"
                                    ? "border-[#EAB308]/35 bg-[#1E293B] text-[#FDE047]"
                                    : job.status === "RUNNING" || job.status === "PROCESSING"
                                    ? "border-[#3B82F6]/35 bg-[#3B82F6]/12 text-[#93C5FD]"
                                    : "border-[#EAB308]/35 bg-[#EAB308]/12 text-[#FDE047]"
                                }`}
                              >
                                {job.status}
                              </span>
                            </div>
                            <p className="mt-1 text-[11px] tabular-nums text-[#64748B]">
                              {job.total_findings} findings
                            </p>
                          </div>
                        </div>
                      ))
                    )}
                  </div>
                </section>

                <section className="rounded-xl border border-[#1E293B] bg-[#111827] p-5">
                  <div className="mb-3 flex items-center justify-between">
                    <h2 className="flex items-center gap-2 text-sm font-semibold text-[#F1F5F9]">
                      <History className="h-4 w-4 text-[#3B82F6]" />
                      Latest Audit Events
                    </h2>
                    <span className="font-mono text-xs text-[#64748B]">IMMUTABLE LOG</span>
                  </div>
                  <div className="max-h-96 space-y-2 overflow-y-auto pr-1">
                    {auditLogs.length === 0 ? (
                      <p className="text-xs text-[#64748B]">No audit events recorded yet.</p>
                    ) : (
                      auditLogs.map((log) => (
                        <div
                          key={log.id}
                          className="rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3.5 py-2.5 text-xs"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono font-semibold text-[#60A5FA]">
                              {log.action}
                            </span>
                            <span className="font-mono text-[11px] text-[#64748B]">
                              {new Date(log.created_at).toLocaleString()}
                            </span>
                          </div>
                          <p className="mt-1 text-[11px] text-[#94A3B8]">
                            Actor: {log.actor_name || "System"}
                          </p>
                        </div>
                      ))
                    )}
                  </div>
                </section>
              </div>
            </div>
          )}

          {activeTab === "reports" && (
            <ReportsView
              assets={assets}
              scanJobs={scanJobs}
              userRole={user.role}
              preset={reportPreset}
              onStartAsyncReport={handleStartAsyncReport}
              activeReportJob={activeReportJob}
            />
          )}

          {activeTab === "access" && isAdmin && (
            <AccessUsersView
              users={users}
              currentUser={user}
              onChanged={refreshAll}
              onOpenMyMfaSetup={() => setSecurityModalOpen(true)}
            />
          )}
        </main>
      </div>

      <IngestionModal
        isOpen={ingestionOpen}
        initialMode={scanModalConfig.mode}
        initialScanner={scanModalConfig.scanner}
        initialTarget={scanModalConfig.target}
        initialHostname={scanModalConfig.hostname}
        onClose={() => setIngestionOpen(false)}
        onOpenReport={openReportForScan}
        onCompleted={async (completedJob) => {
          await refreshAll(
            `Scan "${completedJob.original_filename}" completed with ${completedJob.total_findings} finding(s).`
          );
        }}
      />

      <SecuritySettingsModal
        isOpen={securityModalOpen}
        user={user}
        onClose={() => setSecurityModalOpen(false)}
        onMfaChanged={refreshAll}
      />

      {/* Compact Floating Async Report Generation Status Toast */}
      {activeReportJob && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-5 right-5 z-50 w-80 rounded-xl border border-[#3B82F6]/40 bg-[#172033] p-4 shadow-lg"
        >
          <div className="flex items-start justify-between gap-2">
            <div className="flex items-center gap-2">
              {activeReportJob.status === "READY" ? (
                <CheckCircle2 className="h-4 w-4 shrink-0 text-[#10B981]" />
              ) : activeReportJob.status === "FAILED" ? (
                <ShieldAlert className="h-4 w-4 shrink-0 text-[#EF4444]" />
              ) : (
                <Loader2 className="h-4 w-4 shrink-0 animate-spin text-[#3B82F6]" />
              )}
              <div>
                <p className="font-mono text-[10px] uppercase tracking-[0.08em] text-[#93C5FD]">
                  ASYNC REPORT // {activeReportJob.format.toUpperCase()}
                </p>
                <p className="mt-0.5 text-xs font-semibold text-[#F1F5F9]">
                  {activeReportJob.status === "QUEUED" && "Queued on scans_fast..."}
                  {activeReportJob.status === "GENERATING" && "Generating 6-section report..."}
                  {activeReportJob.status === "READY" && "Report Ready for Download"}
                  {activeReportJob.status === "FAILED" && "Report Generation Failed"}
                </p>
              </div>
            </div>
            <button
              type="button"
              aria-label="Dismiss report status"
              onClick={() => setActiveReportJob(null)}
              className="rounded p-1 text-[#64748B] hover:bg-[#111827] hover:text-[#F1F5F9]"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="mt-2.5 flex items-center gap-1.5 font-mono text-[10px]">
            <span
              className={
                activeReportJob.status === "QUEUED" || activeReportJob.status === "GENERATING"
                  ? "text-[#93C5FD]"
                  : "text-[#6EE7B7]"
              }
            >
              Generating
            </span>
            <span className="text-[#64748B]">→</span>
            <span
              className={
                activeReportJob.status === "READY"
                  ? "text-[#6EE7B7]"
                  : activeReportJob.status === "FAILED"
                  ? "text-[#FCA5A5]"
                  : "text-[#64748B]"
              }
            >
              {activeReportJob.status === "FAILED" ? "Failed" : "Ready"}
            </span>
            <span className="text-[#64748B]">→</span>
            <span
              className={activeReportJob.status === "READY" ? "text-[#93C5FD]" : "text-[#64748B]"}
            >
              Download
            </span>
          </div>

          {activeReportJob.error_message && (
            <p className="mt-2 text-[11px] text-[#FCA5A5]">{activeReportJob.error_message}</p>
          )}

          {activeReportJob.status === "READY" && (
            <div className="mt-3 flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() =>
                  downloadReportJobFile(
                    activeReportJob.id,
                    activeReportJob.filename || `avmrps-report.${activeReportJob.format}`
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-lg bg-[#3B82F6] px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-[#2563EB]"
              >
                <Download className="h-3.5 w-3.5 shrink-0" />
                <span>Download {activeReportJob.format.toUpperCase()}</span>
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
