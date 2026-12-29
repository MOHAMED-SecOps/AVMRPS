import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertOctagon,
  AlertTriangle,
  BookOpen,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Cpu,
  FileSearch,
  Flame,
  History,
  Layers,
  Loader2,
  MessageSquare,
  Play,
  Radar,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  UserCircle2,
  X,
  Zap,
} from "lucide-react";
import type {
  Finding,
  FindingDetail,
  FindingStatus,
  ScannerCapabilities,
  ScannerType,
  SeverityLabel,
  User,
  UserRole,
  ValidationStatus,
} from "../types";
import {
  decideFindingException,
  fetchFindingDetail,
  fetchScannerCapabilities,
  requestFindingException,
  updateFinding,
  validateFindingWithStrix,
} from "../services/api";
import { FindingConversation } from "./FindingConversation";

type DrawerTab = "details" | "evidence" | "runbook" | "conversation";

type GroupKey = "open" | "in_progress" | "under_review" | "resolved";

interface FindingsTableProps {
  findings: Finding[];
  users: User[];
  userRole: UserRole;
  canRunScan: boolean;
  selectedFindingId: string | null;
  assetFilter?: { id: string; hostname: string } | null;
  environmentFilter?: string;
  projectFilter?: string;
  availableProjects?: string[];
  severityFilter: SeverityLabel | "";
  statusFilter: FindingStatus | "";
  kevOnly: boolean;
  scannerFilter: ScannerType | "";
  search: string;
  onClearAssetFilter?: () => void;
  onEnvironmentFilterChange?: (v: string) => void;
  onProjectFilterChange?: (v: string) => void;
  onSeverityFilterChange: (v: SeverityLabel | "") => void;
  onStatusFilterChange: (v: FindingStatus | "") => void;
  onKevOnlyChange: (v: boolean) => void;
  onScannerFilterChange: (v: ScannerType | "") => void;
  onSearchChange: (v: string) => void;
  onSelectFinding: (id: string | null) => void;
  onStartScan: () => void;
  onRequestRescan: (finding: FindingDetail) => void;
  onUpdated: (notice?: string) => Promise<void>;
}

const SEVERITY_BADGE: Record<SeverityLabel, string> = {
  Critical: "border-[#EF4444]/35 bg-[#EF4444]/12 text-[#FCA5A5]",
  High: "border-[#F97316]/35 bg-[#F97316]/12 text-[#FDBA74]",
  Medium: "border-[#EAB308]/35 bg-[#EAB308]/12 text-[#FDE047]",
  Low: "border-[#38BDF8]/35 bg-[#38BDF8]/12 text-[#7DD3FC]",
};

const SCANNER_TAG: Record<ScannerType, string> = {
  STRIX: "border-[#3B82F6]/40 bg-[#3B82F6]/12 text-[#93C5FD]",
  NUCLEI: "border-[#38BDF8]/35 bg-[#38BDF8]/12 text-[#7DD3FC]",
  TRIVY: "border-[#1E293B] bg-[#0B0F19] text-[#94A3B8]",
  NMAP_VULNERS: "border-[#1E293B] bg-[#0B0F19] text-[#94A3B8]",
  NESSUS: "border-[#1E293B] bg-[#0B0F19] text-[#94A3B8]",
  OPENVAS: "border-[#1E293B] bg-[#0B0F19] text-[#94A3B8]",
};

const GROUP_DEFS: {
  key: GroupKey;
  label: string;
  dotColor: string;
  statuses: FindingStatus[];
}[] = [
  { key: "open", label: "Open", dotColor: "#EF4444", statuses: ["OPEN"] },
  { key: "in_progress", label: "In Progress", dotColor: "#F97316", statuses: ["IN_PROGRESS"] },
  {
    key: "under_review",
    label: "Under Review",
    dotColor: "#38BDF8",
    statuses: ["UNDER_VERIFICATION"],
  },
  {
    key: "resolved",
    label: "Resolved",
    dotColor: "#10B981",
    statuses: ["REMEDIATED", "ACCEPTED_RISK"],
  },
];

function formatScannerName(scanner: ScannerType | string): string {
  switch (scanner) {
    case "STRIX":
      return "Strix";
    case "NUCLEI":
      return "Nuclei";
    case "TRIVY":
      return "Trivy";
    case "NMAP_VULNERS":
      return "Nmap";
    case "NESSUS":
      return "Nessus";
    case "OPENVAS":
      return "OpenVAS";
    default:
      return scanner;
  }
}

const COMPENSATING_CONTROL_OPTIONS: { key: string; label: string }[] = [
  { key: "waf_protected", label: "WAF Protected" },
  { key: "auth_required", label: "Auth Required" },
  { key: "network_segmented", label: "Network Segmented" },
];

function formatControlLabel(key: string): string {
  const hit = COMPENSATING_CONTROL_OPTIONS.find((c) => c.key === key);
  if (hit) return hit.label;
  return key
    .replace(/_/g, " ")
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

function renderValidationBadge(status: ValidationStatus | string | undefined) {
  if (status === "VALIDATED_EXPLOITABLE") {
    return (
      <span
        title="Strix active exploit validation reproduced an exploitable PoC"
        className="inline-flex items-center gap-1 rounded border border-[#EF4444]/45 bg-[#EF4444]/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#FCA5A5]"
      >
        <Zap className="h-2.5 w-2.5 shrink-0 text-[#EF4444]" />
        <span>Exploit Validated</span>
      </span>
    );
  }
  if (status === "VALIDATING") {
    return (
      <span
        title="Strix active validation is currently running on scans_heavy"
        className="inline-flex items-center gap-1 rounded border border-[#3B82F6]/45 bg-[#3B82F6]/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#93C5FD]"
      >
        <Loader2 className="h-2.5 w-2.5 shrink-0 animate-spin text-[#3B82F6]" />
        <span>Validating...</span>
      </span>
    );
  }
  if (status === "LIKELY_FALSE_POSITIVE") {
    return (
      <span
        title="Strix could not reproduce exploitation — review for downgrade while original evidence stays preserved"
        className="inline-flex items-center gap-1 rounded border border-[#EAB308]/40 bg-[#EAB308]/12 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#FDE047]"
      >
        <AlertTriangle className="h-2.5 w-2.5 shrink-0 text-[#EAB308]" />
        <span>Likely False Positive</span>
      </span>
    );
  }
  return null;
}

function renderExceptionBadge(
  status: string | undefined,
  expiresAt: string | null | undefined
) {
  if (status === "PENDING") {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-[#EAB308]/40 bg-[#EAB308]/12 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#FDE047]">
        <Clock className="h-2.5 w-2.5 shrink-0" />
        <span>Exception Pending</span>
      </span>
    );
  }
  if (status === "APPROVED") {
    let label = "Exception Approved";
    if (expiresAt) {
      const daysLeft = Math.ceil((new Date(expiresAt).getTime() - Date.now()) / 86400000);
      label = daysLeft > 0 ? `Expires in ${daysLeft}d` : "Expiring today";
    }
    return (
      <span className="inline-flex items-center gap-1 rounded border border-[#3B82F6]/40 bg-[#3B82F6]/12 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#93C5FD]">
        <Shield className="h-2.5 w-2.5 shrink-0" />
        <span>{label}</span>
      </span>
    );
  }
  if (status === "EXPIRED") {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-[#EF4444]/40 bg-[#EF4444]/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#FCA5A5]">
        <AlertTriangle className="h-2.5 w-2.5 shrink-0" />
        <span>EXPIRED</span>
      </span>
    );
  }
  if (status === "REJECTED") {
    return (
      <span className="inline-flex rounded border border-[#1E293B] bg-[#0B0F19] px-1.5 py-0.5 font-mono text-[10px] text-[#94A3B8]">
        Exception Rejected
      </span>
    );
  }
  return null;
}

function inferDefaultValidationUrl(detail: FindingDetail): string {
  if (detail.endpoint_url && /^https?:\/\//i.test(detail.endpoint_url)) {
    return detail.endpoint_url;
  }
  const host = detail.asset.hostname || "";
  if (host && !host.startsWith("/") && !host.includes(":")) {
    const port = detail.port || 0;
    const path = detail.endpoint_url?.startsWith("/") ? detail.endpoint_url : "";
    if (port === 443) return `https://${host}${path}`;
    if (port === 80) return `http://${host}${path}`;
    if (port > 0) return `http://${host}:${port}${path}`;
  }
  return "";
}

function getInitials(name: string | null | undefined): string {
  if (!name) return "—";
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "—";
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}

function formatSlaCountdown(dueIso: string, status: FindingStatus): string {
  if (status === "REMEDIATED") return "Verified";
  if (status === "ACCEPTED_RISK") return "Accepted";
  const diffHours = (new Date(dueIso).getTime() - Date.now()) / 3600000;
  if (diffHours < 0) return `${Math.abs(Math.round(diffHours))}h overdue`;
  if (diffHours < 48) return `${Math.round(diffHours)}h left`;
  return `${Math.round(diffHours / 24)}d left`;
}

function buildRunbookSteps(detail: FindingDetail): { title: string; body: string }[] {
  const cve = detail.vulnerability.cve_id;
  const host = detail.asset.hostname;
  const cwe = detail.cwe_id;

  if (detail.scanner_type === "STRIX" || detail.scanner_type === "NUCLEI") {
    const endpoint = detail.endpoint_url || `http://${host}`;
    const cweGuidance =
      cwe === "CWE-89"
        ? "Replace concatenated SQL statements with parameterized queries or prepared statements, and validate input types strictly."
        : cwe === "CWE-79"
        ? "Apply context-aware output encoding (HTML/attribute/JS escaping) and enforce a strict Content-Security-Policy header."
        : cwe === "CWE-200"
        ? "Disable debug/diagnostic endpoints in production and strip framework/version metadata from HTTP responses."
        : "Validate and sanitize untrusted request inputs at the route boundary and enforce least-privilege access controls.";

    return [
      {
        title: "Reproduce & Scope the Vulnerable Endpoint",
        body: `Confirm behavior against ${detail.http_method ? `${detail.http_method} ` : ""}${endpoint}${
          detail.parameter ? ` (parameter: ${detail.parameter})` : ""
        } using the captured PoC in the Evidence tab.`,
      },
      {
        title: `Apply Code-Level Remediation (${cwe || cve})`,
        body: cweGuidance,
      },
      {
        title: "Add Regression Security Test",
        body: "Introduce an automated unit or integration test asserting malicious payloads are neutralized before merging.",
      },
      {
        title: "Request Re-Scan for Auto-Verification",
        body: `Move ticket to UNDER_VERIFICATION and click "Request Re-Scan" above targeting ${host}. AVMRPS will automatically transition the finding to REMEDIATED once verified clean.`,
      },
    ];
  }

  if (detail.scanner_type === "TRIVY") {
    return [
      {
        title: `Identify Affected Base Image / Package (${cve})`,
        body: `Review the Dockerfile and dependency lockfiles for ${host} to locate the vulnerable OS package or library.`,
      },
      {
        title: "Upgrade Base Image & Rebuild Container",
        body: "Bump the base image digest or patched package version (e.g. Alpine/Debian security update) and rebuild cleanly without cached vulnerable layers.",
      },
      {
        title: "Deploy & Verify Service Health",
        body: `Roll out the patched container image for ${host} and run smoke checks before closing the change window.`,
      },
      {
        title: "Trigger Follow-Up Trivy Rescan",
        body: `Click "Request Re-Scan" above with Target Hostname set to "${host}" so AVMRPS automatically verifies and closes ${cve}.`,
      },
    ];
  }

  return [
    {
      title: `Confirm Exposed Service on ${host}:${detail.port}/${detail.protocol}`,
      body: `Verify the running service banner and package version associated with ${cve}.`,
    },
    {
      title: "Apply Vendor Security Patch or Restrict Exposure",
      body: "Install the vendor advisory patch or restrict network exposure on the affected port via firewall/security group rules.",
    },
    {
      title: "Update Ticket & Run Verification Scan",
      body: `Set ticket status to UNDER_VERIFICATION and click "Request Re-Scan" targeting ${host} to automatically verify remediation.`,
    },
  ];
}

export function FindingsTable({
  findings,
  users,
  userRole,
  canRunScan,
  selectedFindingId,
  assetFilter,
  environmentFilter = "",
  projectFilter = "",
  availableProjects = [],
  severityFilter,
  statusFilter,
  kevOnly,
  scannerFilter,
  search,
  onClearAssetFilter,
  onEnvironmentFilterChange,
  onProjectFilterChange,
  onSeverityFilterChange,
  onStatusFilterChange,
  onKevOnlyChange,
  onScannerFilterChange,
  onSearchChange,
  onSelectFinding,
  onStartScan,
  onRequestRescan,
  onUpdated,
}: FindingsTableProps) {
  const [assigneeFilter, setAssigneeFilter] = useState<string>("");
  const [expandedGroups, setExpandedGroups] = useState<Record<GroupKey, boolean>>({
    open: true,
    in_progress: true,
    under_review: true,
    resolved: false,
  });

  const [detail, setDetail] = useState<FindingDetail | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [nextStatus, setNextStatus] = useState<FindingStatus>("OPEN");
  const [assigneeId, setAssigneeId] = useState<string>("");
  const [comment, setComment] = useState("");
  const [saving, setSaving] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [drawerTab, setDrawerTab] = useState<DrawerTab>("details");
  const [commentCount, setCommentCount] = useState<number>(0);

  // Phase 4: Strix active exploit validation state
  const [capabilities, setCapabilities] = useState<ScannerCapabilities | null>(null);
  const [showValidateConfirm, setShowValidateConfirm] = useState(false);
  const [validateUrl, setValidateUrl] = useState("");
  const [validateAuthorized, setValidateAuthorized] = useState(false);
  const [validatingReq, setValidatingReq] = useState(false);

  // Phase 5: Time-bound ACCEPTED_RISK exception workflow state
  const [excDuration, setExcDuration] = useState<30 | 60 | 90>(30);
  const [excReason, setExcReason] = useState("");
  const [excSubmitting, setExcSubmitting] = useState(false);

  const canMutate = userRole !== "Auditor";
  const canValidate = userRole === "Admin" || userRole === "SecOps";
  const canReassign = userRole === "Admin" || userRole === "SecOps" || userRole === "DevOps_Lead";
  const strixReady = Boolean(capabilities?.strix_enabled && capabilities?.strix_llm_configured);

  useEffect(() => {
    if (!canValidate) return;
    fetchScannerCapabilities()
      .then((caps) => setCapabilities(caps))
      .catch(() => setCapabilities(null));
  }, [canValidate]);
  const allowedStatuses: FindingStatus[] =
    userRole === "DevOps_Lead" || userRole === "Developer"
      ? ["OPEN", "IN_PROGRESS", "UNDER_VERIFICATION"]
      : ["OPEN", "IN_PROGRESS", "UNDER_VERIFICATION", "REMEDIATED", "ACCEPTED_RISK"];

  const visibleFindings = useMemo(() => {
    if (!assigneeFilter) return findings;
    if (assigneeFilter === "__unassigned__") {
      return findings.filter((f) => !f.ticket?.assigned_user_id);
    }
    return findings.filter((f) => f.ticket?.assigned_user_id === assigneeFilter);
  }, [findings, assigneeFilter]);

  const grouped = useMemo(() => {
    return GROUP_DEFS.map((g) => ({
      ...g,
      items: visibleFindings.filter((f) => g.statuses.includes(f.status)),
    }));
  }, [visibleFindings]);

  // If the user explicitly filters by REMEDIATED / ACCEPTED_RISK, auto-expand Resolved
  useEffect(() => {
    if (statusFilter === "REMEDIATED" || statusFilter === "ACCEPTED_RISK") {
      setExpandedGroups((prev) => ({ ...prev, resolved: true }));
    }
  }, [statusFilter]);

  useEffect(() => {
    if (!selectedFindingId) {
      setDetail(null);
      setCommentCount(0);
      return;
    }
    let cancelled = false;
    setDrawerTab("details");
    setLoadingDetail(true);
    setErrorMsg(null);
    fetchFindingDetail(selectedFindingId)
      .then((data) => {
        if (!cancelled) {
          setDetail(data);
          setNextStatus(data.status);
          setAssigneeId(data.ticket?.assigned_user_id || "");
          setComment("");
          setCommentCount(data.comment_count ?? 0);
          setShowValidateConfirm(false);
          setValidateAuthorized(false);
          setValidateUrl(inferDefaultValidationUrl(data));
        }
      })
      .catch(() => {
        if (!cancelled) setErrorMsg("Could not load finding details.");
      })
      .finally(() => {
        if (!cancelled) setLoadingDetail(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedFindingId]);

  const handleCommentCountChange = useCallback((count: number) => {
    setCommentCount(count);
  }, []);

  const handleCommentPosted = useCallback(async () => {
    if (!selectedFindingId) return;
    try {
      const refreshed = await fetchFindingDetail(selectedFindingId);
      setDetail(refreshed);
      setCommentCount(refreshed.comment_count ?? 0);
    } catch {
      // keep existing drawer state if background refresh fails
    }
  }, [selectedFindingId]);

  useEffect(() => {
    if (!selectedFindingId) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onSelectFinding(null);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [selectedFindingId, onSelectFinding]);

  async function handleSaveUpdate(overrides?: {
    status?: FindingStatus;
    assigned_user_id?: string | null;
    compensating_controls?: string[];
  }) {
    if (!detail) return;
    setSaving(true);
    setErrorMsg(null);
    try {
      const targetStatus = overrides?.status ?? nextStatus;
      const targetAssignee =
        overrides && "assigned_user_id" in overrides
          ? overrides.assigned_user_id
          : assigneeId || null;

      const updated = await updateFinding(detail.id, {
        status: targetStatus,
        ...(canReassign ? { assigned_user_id: targetAssignee } : {}),
        ...(overrides?.compensating_controls !== undefined
          ? { compensating_controls: overrides.compensating_controls }
          : {}),
        comment: comment.trim() || undefined,
      });
      setDetail(updated);
      setNextStatus(updated.status);
      setAssigneeId(updated.ticket?.assigned_user_id || "");
      setComment("");
      await onUpdated(`Updated ${updated.vulnerability.cve_id} ticket state.`);
    } catch (err: unknown) {
      const msg =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Failed to update finding.";
      setErrorMsg(msg);
    } finally {
      setSaving(false);
    }
  }

  useEffect(() => {
    if (!detail || detail.validation_status !== "VALIDATING") return;
    const timer = window.setInterval(() => {
      fetchFindingDetail(detail.id)
        .then((refreshed) => {
          setDetail(refreshed);
          if (refreshed.validation_status !== "VALIDATING") {
            onUpdated(`Strix validation finished: ${refreshed.validation_status}.`).catch(() => {});
          }
        })
        .catch(() => {});
    }, 4000);
    return () => window.clearInterval(timer);
  }, [detail, onUpdated]);

  async function handleTriggerStrixValidation() {
    if (!detail || !validateAuthorized || validatingReq) return;
    setValidatingReq(true);
    setErrorMsg(null);
    try {
      const updated = await validateFindingWithStrix(detail.id, {
        authorized: true,
        target_url: validateUrl.trim() || undefined,
      });
      setDetail(updated);
      setShowValidateConfirm(false);
      setValidateAuthorized(false);
      await onUpdated(
        `Dispatched Strix exploit validation for ${updated.vulnerability.cve_id} on scans_heavy.`
      );
    } catch (err: unknown) {
      const msg =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Failed to start Strix active exploit validation.";
      setErrorMsg(msg);
    } finally {
      setValidatingReq(false);
    }
  }

  async function handleRequestException() {
    if (!detail || !excReason.trim() || excSubmitting) return;
    setExcSubmitting(true);
    setErrorMsg(null);
    try {
      const updated = await requestFindingException(detail.id, {
        duration_days: excDuration,
        reason: excReason.trim(),
      });
      setDetail(updated);
      setExcReason("");
      await onUpdated(
        `Submitted ${excDuration}-day risk exception request for ${updated.vulnerability.cve_id}.`
      );
    } catch (err: unknown) {
      const msg =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Failed to submit exception request.";
      setErrorMsg(msg);
    } finally {
      setExcSubmitting(false);
    }
  }

  async function handleDecideException(decision: "APPROVED" | "REJECTED") {
    if (!detail || excSubmitting) return;
    setExcSubmitting(true);
    setErrorMsg(null);
    try {
      const updated = await decideFindingException(detail.id, {
        decision,
        duration_days: (detail.exception_duration_days as 30 | 60 | 90 | undefined) || excDuration,
      });
      setDetail(updated);
      setNextStatus(updated.status);
      await onUpdated(
        `${decision === "APPROVED" ? "Approved" : "Rejected"} risk exception for ${
          updated.vulnerability.cve_id
        }.`
      );
    } catch (err: unknown) {
      const msg =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Failed to record exception decision.";
      setErrorMsg(msg);
    } finally {
      setExcSubmitting(false);
    }
  }

  async function handleToggleFindingControl(controlKey: string) {
    if (!detail || !canReassign || saving) return;
    const current = detail.compensating_controls || [];
    const next = current.includes(controlKey)
      ? current.filter((c) => c !== controlKey)
      : [...current, controlKey];
    await handleSaveUpdate({ compensating_controls: next });
  }

  function toggleGroup(key: GroupKey) {
    setExpandedGroups((prev) => ({ ...prev, [key]: !prev[key] }));
  }

  const runbookSteps = useMemo(() => (detail ? buildRunbookSteps(detail) : []), [detail]);

  return (
    <div className="space-y-5">
      {/* Page Header */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[#1E293B] pb-5">
        <div>
          <p className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#3B82F6]">
            TRIAGE WORKSPACE // GROUPED RISK QUEUE
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-[#F1F5F9]">
            Vulnerabilities
          </h1>
          <p className="mt-1 text-xs text-[#94A3B8]">
            {visibleFindings.length} finding(s) organized by remediation lifecycle stage.
          </p>
        </div>

        {canRunScan && (
          <button
            type="button"
            onClick={onStartScan}
            className="inline-flex items-center gap-2 rounded-lg bg-[#3B82F6] px-4 py-2 text-xs font-semibold text-white transition hover:bg-[#2563EB] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#93C5FD]"
          >
            <Play className="h-3.5 w-3.5 shrink-0" />
            <span>Start a Scan</span>
          </button>
        )}
      </div>

      {/* Top Filter Bar */}
      <div className="flex flex-wrap items-center gap-2.5 rounded-xl border border-[#1E293B] bg-[#111827] p-3">
        {assetFilter && (
          <span className="inline-flex items-center gap-1.5 rounded-lg border border-[#3B82F6]/45 bg-[#3B82F6]/15 px-2.5 py-1.5 font-mono text-xs text-[#93C5FD]">
            <span>Asset: {assetFilter.hostname}</span>
            {onClearAssetFilter && (
              <button
                type="button"
                aria-label="Clear asset filter"
                onClick={onClearAssetFilter}
                className="rounded p-0.5 text-[#93C5FD] transition hover:bg-[#3B82F6]/25 hover:text-white focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[#93C5FD]"
              >
                <X className="h-3 w-3" />
              </button>
            )}
          </span>
        )}

        <div className="relative min-w-[220px] flex-1">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-[#64748B]" />
          <label htmlFor="finding-search" className="sr-only">
            Search vulnerabilities
          </label>
          <input
            id="finding-search"
            type="search"
            value={search}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Search CVE, CWE, title, or asset..."
            className="w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] py-2 pl-9 pr-3 text-base text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none sm:text-sm"
          />
        </div>

        <div>
          <label htmlFor="filter-status" className="sr-only">
            Status
          </label>
          <select
            id="filter-status"
            value={statusFilter}
            onChange={(e) => onStatusFilterChange(e.target.value as FindingStatus | "")}
            className="rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-xs font-medium text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
          >
            <option value="">Status: All</option>
            <option value="OPEN">Open</option>
            <option value="IN_PROGRESS">In Progress</option>
            <option value="UNDER_VERIFICATION">Under Review</option>
            <option value="REMEDIATED">Resolved</option>
            <option value="ACCEPTED_RISK">Accepted Risk</option>
          </select>
        </div>

        <div>
          <label htmlFor="filter-severity" className="sr-only">
            Severity
          </label>
          <select
            id="filter-severity"
            value={severityFilter}
            onChange={(e) => onSeverityFilterChange(e.target.value as SeverityLabel | "")}
            className="rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-xs font-medium text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
          >
            <option value="">Severity: All</option>
            <option value="Critical">Critical (≥ 15.0)</option>
            <option value="High">High (10.0–14.9)</option>
            <option value="Medium">Medium (5.0–9.9)</option>
            <option value="Low">Low (&lt; 5.0)</option>
          </select>
        </div>

        <div>
          <label htmlFor="filter-scanner" className="sr-only">
            Scanner
          </label>
          <select
            id="filter-scanner"
            value={scannerFilter}
            onChange={(e) => onScannerFilterChange(e.target.value as ScannerType | "")}
            className="rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-xs font-medium text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
          >
            <option value="">Scanner: All</option>
            <option value="STRIX">Strix AI</option>
            <option value="NUCLEI">Nuclei</option>
            <option value="TRIVY">Trivy</option>
            <option value="NMAP_VULNERS">Nmap Vulners</option>
            <option value="NESSUS">Nessus</option>
            <option value="OPENVAS">OpenVAS</option>
          </select>
        </div>

        {onEnvironmentFilterChange && (
          <div>
            <label htmlFor="filter-environment" className="sr-only">
              Environment
            </label>
            <select
              id="filter-environment"
              value={environmentFilter}
              onChange={(e) => onEnvironmentFilterChange(e.target.value)}
              className="rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-xs font-medium text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
            >
              <option value="">Env: All</option>
              <option value="Production">Production</option>
              <option value="Staging">Staging</option>
              <option value="DMZ">DMZ</option>
              <option value="Internal">Internal</option>
              <option value="Lab">Lab</option>
            </select>
          </div>
        )}

        {onProjectFilterChange && availableProjects.length > 0 && (
          <div>
            <label htmlFor="filter-project" className="sr-only">
              Project
            </label>
            <select
              id="filter-project"
              value={projectFilter}
              onChange={(e) => onProjectFilterChange(e.target.value)}
              className="rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-xs font-medium text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
            >
              <option value="">Project: All</option>
              {availableProjects.map((proj) => (
                <option key={proj} value={proj}>
                  {proj}
                </option>
              ))}
            </select>
          </div>
        )}

        <div>
          <label htmlFor="filter-assignee" className="sr-only">
            Assigned To
          </label>
          <select
            id="filter-assignee"
            value={assigneeFilter}
            onChange={(e) => setAssigneeFilter(e.target.value)}
            className="rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-xs font-medium text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
          >
            <option value="">Assigned To: Anyone</option>
            <option value="__unassigned__">Unassigned</option>
            {users.map((u) => (
              <option key={u.id} value={u.id}>
                {u.full_name}
              </option>
            ))}
          </select>
        </div>

        <button
          type="button"
          onClick={() => onKevOnlyChange(!kevOnly)}
          className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-medium transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6] ${
            kevOnly
              ? "border-[#EF4444]/40 bg-[#EF4444]/12 text-[#FCA5A5]"
              : "border-[#1E293B] bg-[#0B0F19] text-[#94A3B8] hover:text-[#F1F5F9]"
          }`}
        >
          <Flame className="h-3.5 w-3.5 text-[#EF4444]" />
          <span>KEV Only</span>
        </button>
      </div>

      {/* Grouped Collapsible Sections */}
      {visibleFindings.length === 0 ? (
        <div className="rounded-xl border border-[#1E293B] bg-[#111827] px-6 py-14 text-center">
          <ShieldAlert className="mx-auto h-7 w-7 text-[#64748B]" />
          <p className="mt-2.5 text-sm font-medium text-[#F1F5F9]">No matching vulnerabilities</p>
          <p className="mt-1 text-xs text-[#94A3B8]">
            Adjust your active filters or run a new scan to discover exposures.
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          {grouped.map((group) => {
            const isOpen = expandedGroups[group.key];
            if (statusFilter && group.items.length === 0) return null;

            return (
              <section
                key={group.key}
                className="overflow-hidden rounded-xl border border-[#1E293B] bg-[#111827]"
              >
                <button
                  type="button"
                  aria-expanded={isOpen}
                  onClick={() => toggleGroup(group.key)}
                  className="flex w-full items-center justify-between gap-3 bg-[#111827] px-4 py-3 text-left transition hover:bg-[#172033] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-[#3B82F6]"
                >
                  <div className="flex items-center gap-2.5">
                    {isOpen ? (
                      <ChevronDown className="h-4 w-4 text-[#64748B]" />
                    ) : (
                      <ChevronRight className="h-4 w-4 text-[#64748B]" />
                    )}
                    <span
                      className="h-2 w-2 rounded-full"
                      style={{ backgroundColor: group.dotColor }}
                    />
                    <span className="text-sm font-semibold text-[#F1F5F9]">{group.label}</span>
                    <span className="rounded-full border border-[#1E293B] bg-[#0B0F19] px-2 py-0.5 font-mono text-[11px] tabular-nums text-[#94A3B8]">
                      {group.items.length}
                    </span>
                  </div>
                  <span className="font-mono text-[11px] text-[#64748B]">
                    {isOpen ? "Collapse" : "Expand"}
                  </span>
                </button>

                {isOpen && (
                  <div className="border-t border-[#1E293B]">
                    {group.items.length === 0 ? (
                      <div className="px-5 py-6 text-center text-xs text-[#64748B]">
                        No vulnerabilities in {group.label}.
                      </div>
                    ) : (
                      <div className="divide-y divide-[#1E293B]">
                        {group.items.map((f) => {
                          const assigneeName = f.ticket?.assigned_user_name;
                          return (
                            <div
                              key={f.id}
                              role="button"
                              tabIndex={0}
                              onClick={() => onSelectFinding(f.id)}
                              onKeyDown={(e) => {
                                if (e.key === "Enter" || e.key === " ") {
                                  e.preventDefault();
                                  onSelectFinding(f.id);
                                }
                              }}
                              className="grid cursor-pointer grid-cols-12 items-center gap-3 px-4 py-3 text-left transition hover:bg-[#172033] focus-visible:bg-[#172033] focus-visible:outline-none"
                            >
                              {/* ID + Severity */}
                              <div className="col-span-12 flex items-center gap-2.5 lg:col-span-3">
                                <span
                                  className={`w-[70px] shrink-0 rounded-md border px-2 py-0.5 text-center font-mono text-[11px] font-medium ${
                                    SEVERITY_BADGE[f.severity_label]
                                  }`}
                                >
                                  {f.severity_label}
                                </span>
                                <div className="min-w-0">
                                  <p className="truncate font-mono text-xs font-semibold text-[#60A5FA]">
                                    {f.vulnerability.cve_id}
                                  </p>
                                  <div className="mt-0.5 flex items-center gap-1.5 font-mono text-[10px] text-[#64748B]">
                                    {f.cwe_id && <span>{f.cwe_id}</span>}
                                    {f.vulnerability.in_cisa_kev && (
                                      <span className="inline-flex items-center gap-0.5 text-[#FCA5A5]">
                                        <Flame className="h-2.5 w-2.5 text-[#EF4444]" />
                                        KEV
                                      </span>
                                    )}
                                    {f.confidence === "CONFIRMED" && (
                                      <span className="text-[#6EE7B7]">CONFIRMED</span>
                                    )}
                                  </div>
                                </div>
                              </div>

                              {/* Title + Target/Asset + Risk Engine v2 Correlation & Blast Radius */}
                              <div className="col-span-12 min-w-0 lg:col-span-4">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <p className="truncate text-sm font-medium text-[#F1F5F9]">
                                    {f.vulnerability.title}
                                  </p>
                                </div>
                                <p className="mt-0.5 truncate font-mono text-[11px] text-[#94A3B8]">
                                  <span>{f.asset.hostname}</span>
                                  <span className="mx-1.5 text-[#64748B]">·</span>
                                  <span>T{f.asset.criticality_tier}</span>
                                  {f.endpoint_url ? (
                                    <>
                                      <span className="mx-1.5 text-[#64748B]">·</span>
                                      <span className="text-[#7DD3FC]">{f.endpoint_url}</span>
                                    </>
                                  ) : (
                                    <>
                                      <span className="mx-1.5 text-[#64748B]">·</span>
                                      <span>
                                        {f.port}/{f.protocol}
                                      </span>
                                    </>
                                  )}
                                </p>
                                {((f.confirmation_count ?? 1) >= 2 ||
                                  (f.blast_radius_count ?? 1) >= 2 ||
                                  (f.validation_status && f.validation_status !== "UNVERIFIED") ||
                                  (f.exception_status && f.exception_status !== "NONE")) && (
                                  <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                                    {renderValidationBadge(f.validation_status)}
                                    {renderExceptionBadge(f.exception_status, f.exception_expires_at)}
                                    {(f.confirmation_count ?? 1) >= 2 && (
                                      <span
                                        title={`Correlated across: ${(f.detected_by_scanners || [])
                                          .map(formatScannerName)
                                          .join(", ")}`}
                                        className="inline-flex items-center gap-1 rounded border border-[#10B981]/35 bg-[#10B981]/12 px-1.5 py-0.5 font-mono text-[10px] font-medium text-[#6EE7B7]"
                                      >
                                        <Layers className="h-2.5 w-2.5 shrink-0" />
                                        <span>
                                          Confirmed by {f.confirmation_count} Scanners
                                        </span>
                                      </span>
                                    )}
                                    {(f.blast_radius_count ?? 1) >= 2 && (
                                      <span
                                        title={`Shared across ${f.blast_radius_count} assets (${
                                          f.blast_radius_high_tier_count ?? 0
                                        } Tier 4–5 / External)`}
                                        className="inline-flex items-center gap-1 rounded border border-[#F97316]/35 bg-[#F97316]/12 px-1.5 py-0.5 font-mono text-[10px] font-medium tabular-nums text-[#FDBA74]"
                                      >
                                        <Radar className="h-2.5 w-2.5 shrink-0" />
                                        <span>{f.blast_radius_count} assets</span>
                                        {(f.blast_radius_high_tier_count ?? 0) > 0 && (
                                          <span className="text-[#FCA5A5]">
                                            · {f.blast_radius_high_tier_count} high-tier
                                          </span>
                                        )}
                                      </span>
                                    )}
                                  </div>
                                )}
                              </div>

                              {/* Scanner Tag */}
                              <div className="col-span-4 lg:col-span-1">
                                <span
                                  className={`inline-flex rounded border px-2 py-0.5 font-mono text-[10px] font-medium ${
                                    SCANNER_TAG[f.scanner_type]
                                  }`}
                                >
                                  {formatScannerName(f.scanner_type)}
                                </span>
                              </div>

                              {/* CVSS / Risk Score */}
                              <div className="col-span-4 font-mono tabular-nums lg:col-span-2 lg:text-right">
                                <span className="text-xs font-semibold text-[#F1F5F9]">
                                  {f.calculated_risk.toFixed(1)}
                                </span>
                                <span className="ml-1.5 text-[11px] text-[#64748B]">
                                  CVSS {f.vulnerability.cvss_base_score.toFixed(1)}
                                </span>
                              </div>

                              {/* Assignee Avatar + SLA Indicator */}
                              <div className="col-span-4 flex items-center justify-end gap-2.5 lg:col-span-2">
                                {f.ticket ? (
                                  <span
                                    className={`inline-flex items-center gap-1 font-mono text-[11px] tabular-nums ${
                                      f.ticket.is_sla_breached
                                        ? "text-[#FCA5A5]"
                                        : f.status === "REMEDIATED"
                                        ? "text-[#6EE7B7]"
                                        : "text-[#94A3B8]"
                                    }`}
                                  >
                                    {f.ticket.is_sla_breached ? (
                                      <AlertOctagon className="h-3.5 w-3.5 shrink-0 text-[#EF4444]" />
                                    ) : f.status === "REMEDIATED" ? (
                                      <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-[#10B981]" />
                                    ) : (
                                      <Clock className="h-3.5 w-3.5 shrink-0 text-[#64748B]" />
                                    )}
                                    <span className="whitespace-nowrap">
                                      {formatSlaCountdown(f.ticket.sla_due_date, f.status)}
                                    </span>
                                  </span>
                                ) : (
                                  <span className="font-mono text-[11px] text-[#64748B]">—</span>
                                )}

                                <span
                                  title={assigneeName || "Unassigned"}
                                  className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-full border font-mono text-[10px] font-semibold ${
                                    assigneeName
                                      ? "border-[#3B82F6]/40 bg-[#3B82F6]/12 text-[#93C5FD]"
                                      : "border-[#1E293B] bg-[#0B0F19] text-[#64748B]"
                                  }`}
                                >
                                  {assigneeName ? (
                                    getInitials(assigneeName)
                                  ) : (
                                    <UserCircle2 className="h-3.5 w-3.5" />
                                  )}
                                </span>
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </div>
                )}
              </section>
            );
          })}
        </div>
      )}

      {/* Right-Side Slide-Over Finding Drawer */}
      {selectedFindingId && (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-[#0B0F19]/80 backdrop-blur-sm"
          onClick={() => onSelectFinding(null)}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Finding remediation drawer"
            onClick={(e) => e.stopPropagation()}
            className="flex h-full w-full max-w-2xl flex-col overflow-y-auto overscroll-contain border-l border-[#1E293B] bg-[#111827]"
          >
            {/* Sticky Drawer Header */}
            <div className="sticky top-0 z-10 border-b border-[#1E293B] bg-[#172033] px-6 py-4">
              <div className="flex items-start justify-between gap-4">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    {detail && (
                      <>
                        <span
                          className={`rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold ${
                            SEVERITY_BADGE[detail.severity_label]
                          }`}
                        >
                          {detail.severity_label}
                        </span>
                        <span className="rounded-md border border-[#1E293B] bg-[#0B0F19] px-2 py-0.5 font-mono text-[11px] font-semibold tabular-nums text-[#F1F5F9]">
                          Risk {detail.calculated_risk.toFixed(2)}
                        </span>
                        <span className="rounded-md border border-[#1E293B] bg-[#0B0F19] px-2 py-0.5 font-mono text-[10px] text-[#94A3B8]">
                          {formatScannerName(detail.scanner_type)}
                        </span>
                        {renderValidationBadge(detail.validation_status)}
                        {renderExceptionBadge(detail.exception_status, detail.exception_expires_at)}
                      </>
                    )}
                  </div>
                  <h2 className="mt-2 truncate text-lg font-semibold text-[#F1F5F9]">
                    {detail?.vulnerability.title || "Loading finding..."}
                  </h2>
                  {detail && (
                    <p className="mt-0.5 font-mono text-xs text-[#94A3B8]">
                      <span className="text-[#60A5FA]">{detail.vulnerability.cve_id}</span>
                      {detail.cwe_id ? ` · ${detail.cwe_id}` : ""}
                      {` · ${detail.asset.hostname} (Tier ${detail.asset.criticality_tier})`}
                    </p>
                  )}
                </div>

                <button
                  type="button"
                  aria-label="Close drawer"
                  onClick={() => onSelectFinding(null)}
                  className="rounded-lg border border-[#1E293B] bg-[#111827] p-1.5 text-[#94A3B8] transition hover:text-[#F1F5F9] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6]"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              {/* Quick Controls: Status, Assignee, Request Re-Scan */}
              {detail && (
                <div className="mt-4 flex flex-wrap items-center gap-2">
                  <label htmlFor="drawer-header-status" className="sr-only">
                    Status
                  </label>
                  <select
                    id="drawer-header-status"
                    disabled={!canMutate || saving}
                    value={nextStatus}
                    onChange={(e) => {
                      const val = e.target.value as FindingStatus;
                      setNextStatus(val);
                      handleSaveUpdate({ status: val });
                    }}
                    className="rounded-lg border border-[#1E293B] bg-[#0B0F19] px-2.5 py-1.5 text-xs font-medium text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none disabled:opacity-50"
                  >
                    {allowedStatuses.map((st) => (
                      <option key={st} value={st}>
                        {st}
                      </option>
                    ))}
                  </select>

                  <label htmlFor="drawer-header-assignee" className="sr-only">
                    Assignee
                  </label>
                  <select
                    id="drawer-header-assignee"
                    disabled={!canReassign || saving}
                    value={assigneeId}
                    onChange={(e) => {
                      const val = e.target.value;
                      setAssigneeId(val);
                      handleSaveUpdate({ assigned_user_id: val || null });
                    }}
                    className="rounded-lg border border-[#1E293B] bg-[#0B0F19] px-2.5 py-1.5 text-xs font-medium text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none disabled:opacity-50"
                  >
                    <option value="">Unassigned</option>
                    {users.map((u) => (
                      <option key={u.id} value={u.id}>
                        {u.full_name} ({u.role})
                      </option>
                    ))}
                  </select>

                  {canRunScan && (
                    <div className="ml-auto flex flex-wrap items-center gap-2">
                      {canValidate && (
                        <button
                          type="button"
                          disabled={
                            !strixReady ||
                            detail.validation_status === "VALIDATING" ||
                            validatingReq
                          }
                          title={
                            !strixReady
                              ? "Configure STRIX_ENABLED=true, STRIX_LLM, and LLM_API_KEY (OpenRouter/BYOK) in .env to enable Strix exploit validation"
                              : "Run targeted Strix active exploit validation on scans_heavy"
                          }
                          onClick={() => setShowValidateConfirm((prev) => !prev)}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-[#3B82F6]/45 bg-[#3B82F6]/12 px-3 py-1.5 text-xs font-semibold text-[#93C5FD] transition hover:bg-[#3B82F6]/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#93C5FD] disabled:cursor-not-allowed disabled:opacity-45"
                        >
                          {detail.validation_status === "VALIDATING" ? (
                            <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin" />
                          ) : (
                            <Bot className="h-3.5 w-3.5 shrink-0" />
                          )}
                          <span>
                            {detail.validation_status === "VALIDATING"
                              ? "Validating..."
                              : "Validate with Strix"}
                          </span>
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => onRequestRescan(detail)}
                        className="inline-flex items-center gap-1.5 rounded-lg bg-[#3B82F6] px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-[#2563EB] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#93C5FD]"
                      >
                        <RefreshCw className="h-3.5 w-3.5 shrink-0" />
                        <span>Request Re-Scan</span>
                      </button>
                    </div>
                  )}
                </div>
              )}

              {detail && canValidate && !strixReady && (
                <p className="mt-2 font-mono text-[10px] text-[#64748B]">
                  Strix validation disabled: set <code className="text-[#94A3B8]">STRIX_ENABLED=true</code>{" "}
                  and <code className="text-[#94A3B8]">LLM_API_KEY</code> in <code className="text-[#94A3B8]">.env</code>.
                </p>
              )}

              {detail && showValidateConfirm && strixReady && (
                <div className="mt-3 space-y-2.5 rounded-xl border border-[#F97316]/40 bg-[#0B0F19] p-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[10px] font-semibold uppercase tracking-[0.06em] text-[#FDBA74]">
                      Authorized Strix Active Exploit Validation (scans_heavy)
                    </span>
                    <button
                      type="button"
                      onClick={() => setShowValidateConfirm(false)}
                      className="text-[11px] text-[#64748B] hover:text-[#F1F5F9]"
                    >
                      Cancel
                    </button>
                  </div>
                  <div>
                    <label
                      htmlFor="strix-validate-url"
                      className="block text-[11px] text-[#94A3B8]"
                    >
                      Target Web / API Endpoint URL
                    </label>
                    <input
                      id="strix-validate-url"
                      type="text"
                      value={validateUrl}
                      onChange={(e) => setValidateUrl(e.target.value)}
                      placeholder="http://lab-sqli-web:5000/search?q=test"
                      className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#111827] px-2.5 py-1.5 font-mono text-xs text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
                    />
                  </div>
                  <label
                    htmlFor="strix-validate-auth-check"
                    className="flex cursor-pointer items-start gap-2 text-xs text-[#F1F5F9]"
                  >
                    <input
                      id="strix-validate-auth-check"
                      type="checkbox"
                      checked={validateAuthorized}
                      onChange={(e) => setValidateAuthorized(e.target.checked)}
                      className="mt-0.5 h-3.5 w-3.5 shrink-0 rounded border-[#F97316]/60 bg-[#111827] text-[#3B82F6]"
                    />
                    <span>
                      I confirm explicit authorization to actively validate this finding with Strix
                      (logged as <code className="font-mono text-[#93C5FD]">VALIDATION_REQUESTED</code>).
                    </span>
                  </label>
                  <div className="flex justify-end">
                    <button
                      type="button"
                      disabled={!validateAuthorized || validatingReq}
                      onClick={handleTriggerStrixValidation}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-[#3B82F6] px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-[#2563EB] disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      <Zap className="h-3.5 w-3.5" />
                      <span>{validatingReq ? "Dispatching..." : "Confirm & Validate"}</span>
                    </button>
                  </div>
                </div>
              )}

              {/* Drawer Tab Bar */}
              {detail && (
                <div
                  role="tablist"
                  aria-label="Finding detail sections"
                  className="mt-4 flex items-center gap-1 border-t border-[#1E293B] pt-3"
                >
                  {(
                    [
                      { id: "details", label: "Details", icon: ShieldCheck },
                      { id: "evidence", label: "Evidence / PoC", icon: FileSearch },
                      { id: "runbook", label: "Fix / Runbook", icon: BookOpen },
                      {
                        id: "conversation",
                        label: `Conversation (${commentCount})`,
                        icon: MessageSquare,
                      },
                    ] as { id: DrawerTab; label: string; icon: typeof ShieldCheck }[]
                  ).map((tab) => {
                    const Icon = tab.icon;
                    const active = drawerTab === tab.id;
                    return (
                      <button
                        key={tab.id}
                        type="button"
                        role="tab"
                        aria-selected={active}
                        onClick={() => setDrawerTab(tab.id)}
                        className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6] ${
                          active
                            ? "bg-[#3B82F6]/15 text-[#93C5FD]"
                            : "text-[#94A3B8] hover:bg-[#111827] hover:text-[#F1F5F9]"
                        }`}
                      >
                        <Icon className="h-3.5 w-3.5 shrink-0" />
                        <span className="tabular-nums">{tab.label}</span>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Drawer Body */}
            <div className="flex-1 p-6">
              {loadingDetail && !detail ? (
                <div className="py-12 text-center text-sm text-[#94A3B8]">
                  Loading finding telemetry and audit history...
                </div>
              ) : detail ? (
                <div className="space-y-5">
                  {errorMsg && (
                    <div
                      role="alert"
                      className="rounded-lg border border-[#EF4444]/35 bg-[#EF4444]/12 px-4 py-2.5 text-xs text-[#FCA5A5]"
                    >
                      {errorMsg}
                    </div>
                  )}

                  {drawerTab === "details" && (
                    <div className="space-y-5">
                      {/* Phase 4: Strix Active Validation Verdict Card */}
                      {detail.validation_status && detail.validation_status !== "UNVERIFIED" && (
                        <div
                          className={`rounded-xl border p-4 ${
                            detail.validation_status === "VALIDATED_EXPLOITABLE"
                              ? "border-[#EF4444]/40 bg-[#EF4444]/10"
                              : detail.validation_status === "LIKELY_FALSE_POSITIVE"
                              ? "border-[#EAB308]/35 bg-[#EAB308]/10"
                              : "border-[#3B82F6]/35 bg-[#3B82F6]/10"
                          }`}
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="inline-flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-[0.08em] text-[#F1F5F9]">
                              <Bot className="h-3.5 w-3.5 text-[#3B82F6]" />
                              Strix Active Exploit Validation
                            </span>
                            {renderValidationBadge(detail.validation_status)}
                          </div>
                          {detail.validation_status === "VALIDATING" ? (
                            <p className="mt-2 text-xs text-[#93C5FD]">
                              Strix is actively testing the target endpoint on the{" "}
                              <code className="font-mono">scans_heavy</code> queue. This panel will
                              update automatically when the verdict arrives.
                            </p>
                          ) : detail.validation_evidence ? (
                            <div className="mt-2 space-y-2 text-xs">
                              <p className="text-[#F1F5F9]">{detail.validation_evidence.summary}</p>
                              {detail.validation_evidence.triage_suggestion && (
                                <p className="text-[11px] text-[#94A3B8]">
                                  {detail.validation_evidence.triage_suggestion}
                                </p>
                              )}
                              {detail.validation_evidence.poc_evidence && (
                                <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-[#1E293B] bg-[#0B0F19] p-2.5 font-mono text-[11px] text-[#F1F5F9]">
                                  {detail.validation_evidence.poc_evidence}
                                </pre>
                              )}
                            </div>
                          ) : null}
                        </div>
                      )}

                      {/* Risk Engine v2 Formula Breakdown */}
                      {(() => {
                        const rb = detail.risk_breakdown;
                        const cvssBase = rb?.cvss_base ?? detail.vulnerability.cvss_base_score;
                        const tierWeight =
                          rb?.asset_tier_weight ??
                          1.0 + (detail.asset.criticality_tier - 1) * 0.25;
                        const threatMult =
                          rb?.threat_multiplier ??
                          (detail.vulnerability.in_cisa_kev ||
                          (detail.vulnerability.epss_probability ?? 0) >= 0.7
                            ? 1.5
                            : 1.0);
                        const exposureLabel = rb?.exposure ?? detail.asset.exposure ?? "Internal";
                        const exposureMult =
                          rb?.exposure_multiplier ?? (exposureLabel === "External" ? 1.25 : 1.0);
                        const ageFactor = rb?.age_factor ?? 1.0;
                        const ageDays = rb?.age_days ?? 0;
                        const activeControls = rb?.compensating_controls ?? [];
                        const controlReduction = rb?.control_reduction ?? 0;
                        const confirmingScanners =
                          detail.detected_by_scanners && detail.detected_by_scanners.length > 0
                            ? detail.detected_by_scanners
                            : [detail.scanner_type];
                        const confirmCount = Math.max(
                          detail.confirmation_count ?? 1,
                          confirmingScanners.length
                        );
                        const blastTotal = detail.blast_radius_count ?? 1;
                        const blastHigh = detail.blast_radius_high_tier_count ?? 0;

                        return (
                          <>
                            <div className="rounded-xl border border-[#1E293B] bg-[#0B0F19] p-4">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <span className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#3B82F6]">
                                  Risk Score Breakdown (Engine v2)
                                </span>
                                {detail.ticket && (
                                  <span className="font-mono text-[11px] text-[#94A3B8]">
                                    SLA Due: {new Date(detail.ticket.sla_due_date).toLocaleString()}
                                  </span>
                                )}
                              </div>

                              <div className="mt-3 grid grid-cols-2 gap-2.5 text-center font-mono text-xs tabular-nums sm:grid-cols-5">
                                <div className="rounded-lg border border-[#1E293B] bg-[#111827] p-2.5">
                                  <p className="text-[10px] text-[#64748B]">CVSS BASE</p>
                                  <p className="mt-1 text-sm font-semibold text-[#F1F5F9]">
                                    {cvssBase.toFixed(1)}
                                  </p>
                                </div>
                                <div className="rounded-lg border border-[#1E293B] bg-[#111827] p-2.5">
                                  <p className="text-[10px] text-[#64748B]">
                                    TIER {detail.asset.criticality_tier}
                                  </p>
                                  <p className="mt-1 text-sm font-semibold text-[#F1F5F9]">
                                    {tierWeight.toFixed(2)}×
                                  </p>
                                </div>
                                <div className="rounded-lg border border-[#1E293B] bg-[#111827] p-2.5">
                                  <p className="text-[10px] text-[#64748B]">THREAT</p>
                                  <p
                                    className={`mt-1 text-sm font-semibold ${
                                      threatMult > 1 ? "text-[#FCA5A5]" : "text-[#94A3B8]"
                                    }`}
                                  >
                                    {threatMult.toFixed(2)}×
                                  </p>
                                </div>
                                <div className="rounded-lg border border-[#1E293B] bg-[#111827] p-2.5">
                                  <p className="text-[10px] text-[#64748B]">
                                    {exposureLabel.toUpperCase()}
                                  </p>
                                  <p
                                    className={`mt-1 text-sm font-semibold ${
                                      exposureMult > 1 ? "text-[#FDBA74]" : "text-[#7DD3FC]"
                                    }`}
                                  >
                                    {exposureMult.toFixed(2)}×
                                  </p>
                                </div>
                                <div className="rounded-lg border border-[#1E293B] bg-[#111827] p-2.5">
                                  <p className="text-[10px] text-[#64748B]">
                                    AGE ({ageDays}D)
                                  </p>
                                  <p
                                    className={`mt-1 text-sm font-semibold ${
                                      ageFactor > 1 ? "text-[#FDE047]" : "text-[#94A3B8]"
                                    }`}
                                  >
                                    {ageFactor.toFixed(2)}×
                                  </p>
                                </div>
                              </div>

                              <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-2 font-mono text-[11px] tabular-nums">
                                <span className="text-[#94A3B8]">
                                  {cvssBase.toFixed(1)} × {tierWeight.toFixed(2)} ×{" "}
                                  {threatMult.toFixed(2)} × {exposureMult.toFixed(2)} ×{" "}
                                  {ageFactor.toFixed(2)}
                                </span>
                                <span className="font-semibold text-[#60A5FA]">
                                  = {detail.calculated_risk.toFixed(2)} ({detail.severity_label})
                                </span>
                              </div>

                              {/* Compensating Controls */}
                              <div className="mt-3 rounded-lg border border-[#1E293B] bg-[#111827] p-3">
                                <div className="flex flex-wrap items-center justify-between gap-2">
                                  <span className="inline-flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-[0.06em] text-[#94A3B8]">
                                    <Shield className="h-3 w-3 text-[#3B82F6]" />
                                    Compensating Controls
                                  </span>
                                  <span className="font-mono text-[10px] text-[#64748B]">
                                    {controlReduction > 0
                                      ? `Exposure reduced by -${controlReduction.toFixed(2)}× (floor 1.00×)`
                                      : activeControls.length > 0
                                      ? "Active (exposure at 1.00× floor)"
                                      : "None active"}
                                  </span>
                                </div>

                                <div className="mt-2 flex flex-wrap gap-1.5">
                                  {COMPENSATING_CONTROL_OPTIONS.map((opt) => {
                                    const onFinding = (detail.compensating_controls || []).includes(
                                      opt.key
                                    );
                                    const onAsset = (
                                      detail.asset.compensating_controls || []
                                    ).includes(opt.key);
                                    const isActive = onFinding || onAsset;
                                    return (
                                      <button
                                        key={opt.key}
                                        type="button"
                                        disabled={!canReassign || saving}
                                        onClick={() => handleToggleFindingControl(opt.key)}
                                        title={
                                          onAsset && !onFinding
                                            ? "Inherited from asset compensating controls"
                                            : canReassign
                                            ? "Click to toggle compensating control on this finding"
                                            : opt.label
                                        }
                                        className={`rounded-md border px-2 py-1 font-mono text-[10px] font-medium transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6] disabled:cursor-default ${
                                          isActive
                                            ? "border-[#10B981]/40 bg-[#10B981]/12 text-[#6EE7B7]"
                                            : "border-[#1E293B] bg-[#0B0F19] text-[#64748B] hover:border-[#3B82F6]/40 hover:text-[#94A3B8]"
                                        }`}
                                      >
                                        {isActive ? "✓ " : "+ "}
                                        {opt.label}
                                        {onAsset && !onFinding ? " (asset)" : ""}
                                      </button>
                                    );
                                  })}
                                  {activeControls
                                    .filter(
                                      (c) =>
                                        !COMPENSATING_CONTROL_OPTIONS.some((opt) => opt.key === c)
                                    )
                                    .map((extra) => (
                                      <span
                                        key={extra}
                                        className="rounded-md border border-[#10B981]/40 bg-[#10B981]/12 px-2 py-1 font-mono text-[10px] font-medium text-[#6EE7B7]"
                                      >
                                        ✓ {formatControlLabel(extra)}
                                      </span>
                                    ))}
                                </div>
                              </div>

                              <p className="mt-3.5 text-xs leading-relaxed text-[#94A3B8]">
                                {detail.vulnerability.description || detail.vulnerability.title}
                              </p>
                              {detail.vulnerability.cvss_vector && (
                                <p className="mt-2 font-mono text-[11px] text-[#64748B]">
                                  {detail.vulnerability.cvss_vector}
                                </p>
                              )}
                            </div>

                            {/* Cross-Scanner Correlation & Blast Radius */}
                            <div className="grid gap-3 sm:grid-cols-2">
                              <div className="rounded-xl border border-[#1E293B] bg-[#0B0F19] p-4">
                                <div className="flex items-center justify-between gap-2">
                                  <span className="inline-flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-[0.08em] text-[#94A3B8]">
                                    <Layers className="h-3.5 w-3.5 text-[#3B82F6]" />
                                    Correlated Scanners
                                  </span>
                                  {confirmCount >= 2 && (
                                    <span className="rounded border border-[#10B981]/35 bg-[#10B981]/12 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#6EE7B7]">
                                      Confirmed by {confirmCount} Scanners
                                    </span>
                                  )}
                                </div>
                                <div className="mt-2.5 flex flex-wrap gap-1.5">
                                  {confirmingScanners.map((sc) => (
                                    <span
                                      key={sc}
                                      className="rounded-md border border-[#3B82F6]/35 bg-[#3B82F6]/12 px-2 py-1 font-mono text-[11px] font-medium text-[#93C5FD]"
                                    >
                                      {formatScannerName(sc)}
                                    </span>
                                  ))}
                                </div>
                                <p className="mt-2 text-[11px] text-[#64748B]">
                                  {confirmCount >= 2
                                    ? "Multi-engine correlation elevated finding confidence to CONFIRMED."
                                    : "Reported by 1 scanner so far; matching CVEs from other engines merge here automatically."}
                                </p>
                              </div>

                              <div className="rounded-xl border border-[#1E293B] bg-[#0B0F19] p-4">
                                <div className="flex items-center justify-between gap-2">
                                  <span className="inline-flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-[0.08em] text-[#94A3B8]">
                                    <Radar className="h-3.5 w-3.5 text-[#F97316]" />
                                    CVE Blast Radius
                                  </span>
                                  <span className="font-mono text-[11px] font-semibold tabular-nums text-[#FDBA74]">
                                    {blastTotal} asset{blastTotal === 1 ? "" : "s"}
                                  </span>
                                </div>
                                <div className="mt-2.5 grid grid-cols-2 gap-2 font-mono text-xs tabular-nums">
                                  <div className="rounded-lg border border-[#1E293B] bg-[#111827] px-2.5 py-2">
                                    <p className="text-[10px] text-[#64748B]">AFFECTED ASSETS</p>
                                    <p className="mt-0.5 text-sm font-semibold text-[#F1F5F9]">
                                      {blastTotal}
                                    </p>
                                  </div>
                                  <div className="rounded-lg border border-[#1E293B] bg-[#111827] px-2.5 py-2">
                                    <p className="text-[10px] text-[#64748B]">T4–5 / EXTERNAL</p>
                                    <p
                                      className={`mt-0.5 text-sm font-semibold ${
                                        blastHigh > 0 ? "text-[#FCA5A5]" : "text-[#94A3B8]"
                                      }`}
                                    >
                                      {blastHigh}
                                    </p>
                                  </div>
                                </div>
                              </div>
                            </div>
                          </>
                        );
                      })()}

                      {/* Detected Technology Stack on Target Asset */}
                      {detail.asset.detected_technologies &&
                        detail.asset.detected_technologies.length > 0 && (
                          <div className="rounded-xl border border-[#1E293B] bg-[#0B0F19] p-4">
                            <div className="flex items-center justify-between gap-2">
                              <span className="inline-flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-[0.08em] text-[#94A3B8]">
                                <Cpu className="h-3.5 w-3.5 text-[#3B82F6]" />
                                Detected Technology Stack
                              </span>
                              <span className="font-mono text-[10px] text-[#64748B]">
                                {detail.asset.detected_technologies.length} fingerprinted
                              </span>
                            </div>
                            <div className="mt-3 flex flex-wrap gap-1.5">
                              {detail.asset.detected_technologies.map((tech) => (
                                <span
                                  key={`${tech.name}-${tech.version || ""}`}
                                  title={`${tech.category} · ${tech.source} (${tech.confidence})${tech.evidence ? ` — ${tech.evidence}` : ""}`}
                                  className="inline-flex items-center gap-1.5 rounded-md border border-[#3B82F6]/30 bg-[#111827] px-2 py-1 font-mono text-[11px] text-[#F1F5F9]"
                                >
                                  <span>{tech.name}</span>
                                  {tech.version && (
                                    <span className="rounded bg-[#3B82F6]/15 px-1 py-0.5 text-[10px] font-semibold text-[#93C5FD]">
                                      {tech.version}
                                    </span>
                                  )}
                                  <span className="text-[10px] text-[#64748B]">
                                    {tech.category}
                                  </span>
                                </span>
                              ))}
                            </div>
                          </div>
                        )}

                      {/* Phase 5: Time-Bound Exception / Risk Acceptance Workflow */}
                      <div className="rounded-xl border border-[#1E293B] bg-[#0B0F19] p-4">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="inline-flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-[0.08em] text-[#94A3B8]">
                            <Clock className="h-3.5 w-3.5 text-[#3B82F6]" />
                            Exception / Risk Acceptance
                          </span>
                          {renderExceptionBadge(
                            detail.exception_status,
                            detail.exception_expires_at
                          ) || (
                            <span className="font-mono text-[10px] text-[#64748B]">
                              No active exception
                            </span>
                          )}
                        </div>

                        {detail.exception_reason && (
                          <div className="mt-2.5 rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-2 text-xs text-[#F1F5F9]">
                            <p className="font-mono text-[10px] uppercase text-[#64748B]">
                              Justification ({detail.exception_duration_days || 30} days)
                              {detail.exception_expires_at
                                ? ` · Expires ${new Date(
                                    detail.exception_expires_at
                                  ).toLocaleDateString()}`
                                : ""}
                            </p>
                            <p className="mt-1 text-xs text-[#94A3B8]">
                              {detail.exception_reason}
                            </p>
                          </div>
                        )}

                        {detail.exception_status === "PENDING" && canValidate && (
                          <div className="mt-3 flex flex-wrap items-center gap-2">
                            <button
                              type="button"
                              disabled={excSubmitting}
                              onClick={() => handleDecideException("APPROVED")}
                              className="inline-flex items-center gap-1.5 rounded-lg bg-[#10B981] px-3 py-1.5 text-xs font-semibold text-[#0B0F19] transition hover:bg-[#34D399] disabled:opacity-50"
                            >
                              <CheckCircle2 className="h-3.5 w-3.5" />
                              <span>
                                Approve ({detail.exception_duration_days || 30}d Accepted Risk)
                              </span>
                            </button>
                            <button
                              type="button"
                              disabled={excSubmitting}
                              onClick={() => handleDecideException("REJECTED")}
                              className="inline-flex items-center gap-1.5 rounded-lg border border-[#EF4444]/40 bg-[#EF4444]/12 px-3 py-1.5 text-xs font-semibold text-[#FCA5A5] transition hover:bg-[#EF4444]/20 disabled:opacity-50"
                            >
                              <span>Reject</span>
                            </button>
                          </div>
                        )}

                        {canMutate &&
                          detail.status !== "REMEDIATED" &&
                          detail.exception_status !== "PENDING" &&
                          detail.exception_status !== "APPROVED" && (
                            <div className="mt-3 space-y-2.5">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-mono text-[10px] uppercase text-[#64748B]">
                                  Duration:
                                </span>
                                {([30, 60, 90] as const).map((days) => (
                                  <button
                                    key={days}
                                    type="button"
                                    onClick={() => setExcDuration(days)}
                                    className={`rounded-md border px-2 py-0.5 font-mono text-[11px] font-medium ${
                                      excDuration === days
                                        ? "border-[#3B82F6] bg-[#3B82F6]/15 text-[#93C5FD]"
                                        : "border-[#1E293B] bg-[#111827] text-[#94A3B8]"
                                    }`}
                                  >
                                    {days} days
                                  </button>
                                ))}
                              </div>
                              <div className="flex gap-2">
                                <input
                                  type="text"
                                  value={excReason}
                                  onChange={(e) => setExcReason(e.target.value)}
                                  placeholder="Business justification & compensating controls for temporary exception..."
                                  className="min-w-0 flex-1 rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-1.5 text-xs text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
                                />
                                <button
                                  type="button"
                                  disabled={excSubmitting || excReason.trim().length < 5}
                                  onClick={handleRequestException}
                                  className="shrink-0 rounded-lg border border-[#3B82F6]/45 bg-[#3B82F6]/15 px-3 py-1.5 text-xs font-semibold text-[#93C5FD] transition hover:bg-[#3B82F6]/25 disabled:cursor-not-allowed disabled:opacity-50"
                                >
                                  {excSubmitting ? "Submitting..." : "Request Exception"}
                                </button>
                              </div>
                            </div>
                          )}
                      </div>

                      {/* Audit Note Save Block */}
                      {canMutate && (
                        <div className="space-y-3 rounded-xl border border-[#1E293B] bg-[#0B0F19] p-4">
                          <label htmlFor="ticket-comment" className="block text-xs font-medium text-[#F1F5F9]">
                            Record Status Note to Audit Trail
                          </label>
                          <div className="flex gap-2">
                            <input
                              id="ticket-comment"
                              type="text"
                              value={comment}
                              onChange={(e) => setComment(e.target.value)}
                              placeholder="e.g., Patch PR #412 deployed, awaiting follow-up scan"
                              className="min-w-0 flex-1 rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-2 text-base text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none sm:text-sm"
                            />
                            <button
                              type="button"
                              disabled={saving}
                              onClick={() => handleSaveUpdate()}
                              className="shrink-0 rounded-lg bg-[#3B82F6] px-4 py-2 text-xs font-semibold text-white transition hover:bg-[#2563EB] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#93C5FD] disabled:opacity-50"
                            >
                              {saving ? "Saving..." : "Log Update"}
                            </button>
                          </div>
                        </div>
                      )}

                      {/* Immutable Audit Trail */}
                      <div className="space-y-3">
                        <div className="flex items-center justify-between">
                          <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.06em] text-[#94A3B8]">
                            <History className="h-3.5 w-3.5 text-[#3B82F6]" />
                            Audit Trail ({detail.audit_logs.length})
                          </h3>
                        </div>

                        {detail.audit_logs.length === 0 ? (
                          <p className="text-xs text-[#64748B]">No audit records yet.</p>
                        ) : (
                          <ol className="space-y-2">
                            {detail.audit_logs.map((log) => (
                              <li
                                key={log.id}
                                className="rounded-lg border border-[#1E293B] bg-[#0B0F19] p-3 text-xs"
                              >
                                <div className="flex flex-wrap items-center justify-between gap-2">
                                  <span className="font-mono font-semibold text-[#60A5FA]">
                                    {log.action}
                                  </span>
                                  <span className="font-mono text-[11px] text-[#64748B]">
                                    {new Date(log.created_at).toLocaleString()}
                                  </span>
                                </div>
                                <p className="mt-1 text-[#94A3B8]">
                                  Actor: {log.actor_name || "System"}
                                </p>
                                {log.state_after && (
                                  <pre className="mt-2 overflow-x-auto rounded border border-[#1E293B] bg-[#111827] p-2 font-mono text-[11px] text-[#94A3B8]">
                                    {JSON.stringify(log.state_after, null, 2)}
                                  </pre>
                                )}
                              </li>
                            ))}
                          </ol>
                        )}
                      </div>
                    </div>
                  )}

                  {drawerTab === "evidence" && (
                    <div className="space-y-4">
                      {detail.endpoint_url ||
                      detail.cwe_id ||
                      detail.confidence ||
                      detail.parameter ||
                      detail.evidence ? (
                        <div className="space-y-3.5 rounded-xl border border-[#1E293B] bg-[#0B0F19] p-4">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#94A3B8]">
                              DAST Endpoint &amp; Verification Proof
                            </span>
                            <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                              {detail.cwe_id && (
                                <span className="rounded border border-[#1E293B] bg-[#111827] px-2 py-0.5 text-[#F1F5F9]">
                                  {detail.cwe_id}
                                </span>
                              )}
                              {detail.confidence && (
                                <span
                                  className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 ${
                                    detail.confidence === "CONFIRMED"
                                      ? "border-[#10B981]/35 bg-[#10B981]/12 text-[#6EE7B7]"
                                      : "border-[#1E293B] bg-[#111827] text-[#94A3B8]"
                                  }`}
                                >
                                  {detail.confidence === "CONFIRMED" && (
                                    <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
                                  )}
                                  {detail.confidence}
                                </span>
                              )}
                            </div>
                          </div>

                          {detail.endpoint_url && (
                            <div className="rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-2 font-mono text-xs text-[#7DD3FC]">
                              <span className="text-[#64748B]">ENDPOINT: </span>
                              {detail.http_method ? `${detail.http_method} ` : ""}
                              <span className="break-all">{detail.endpoint_url}</span>
                            </div>
                          )}

                          {detail.parameter && (
                            <p className="font-mono text-xs text-[#F1F5F9]">
                              <span className="text-[#64748B]">PARAMETER: </span>
                              {detail.parameter}
                            </p>
                          )}

                          {detail.evidence && (
                            <div>
                              <p className="mb-1.5 font-mono text-[10px] uppercase tracking-[0.08em] text-[#64748B]">
                                Matched / Proof-of-Concept Evidence
                              </p>
                              <pre className="max-h-72 overflow-auto overscroll-contain whitespace-pre-wrap break-all rounded-lg border border-[#1E293B] bg-[#111827] p-3 font-mono text-[11px] leading-relaxed text-[#F1F5F9]">
                                {detail.evidence}
                              </pre>
                            </div>
                          )}
                        </div>
                      ) : (
                        <div className="rounded-xl border border-dashed border-[#1E293B] bg-[#0B0F19] py-12 text-center">
                          <FileSearch className="mx-auto h-6 w-6 text-[#64748B]" />
                          <p className="mt-2 text-xs text-[#94A3B8]">
                            No DAST endpoint or PoC snippet captured for this {detail.scanner_type}{" "}
                            finding.
                          </p>
                        </div>
                      )}
                    </div>
                  )}

                  {drawerTab === "runbook" && (
                    <div className="space-y-4">
                      <div className="rounded-xl border border-[#1E293B] bg-[#0B0F19] p-4">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#3B82F6]">
                            REMEDIATION RUNBOOK // {formatScannerName(detail.scanner_type)}
                          </span>
                          <span className="font-mono text-[11px] text-[#94A3B8]">
                            {detail.vulnerability.cve_id}
                          </span>
                        </div>
                        <ol className="mt-4 space-y-3">
                          {runbookSteps.map((step, i) => (
                            <li
                              key={step.title}
                              className="flex gap-3 rounded-lg border border-[#1E293B] bg-[#111827] p-3.5"
                            >
                              <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full border border-[#3B82F6]/35 bg-[#3B82F6]/12 font-mono text-xs font-semibold text-[#93C5FD]">
                                {i + 1}
                              </span>
                              <div className="min-w-0">
                                <p className="text-xs font-semibold text-[#F1F5F9]">{step.title}</p>
                                <p className="mt-1 text-xs leading-relaxed text-[#94A3B8]">
                                  {step.body}
                                </p>
                              </div>
                            </li>
                          ))}
                        </ol>
                      </div>
                    </div>
                  )}

                  {drawerTab === "conversation" && (
                    <FindingConversation
                      findingId={detail.id}
                      onCountChange={handleCommentCountChange}
                      onCommentPosted={handleCommentPosted}
                    />
                  )}
                </div>
              ) : null}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
