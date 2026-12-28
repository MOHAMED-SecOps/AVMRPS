import { useEffect, useState, type ChangeEvent, type FormEvent } from "react";
import {
  AlertTriangle,
  Ban,
  Bot,
  CheckCircle2,
  Container,
  Cpu,
  Download,
  FileCode2,
  FileText,
  Globe,
  Loader2,
  Mail,
  Network,
  Play,
  Server,
  ShieldCheck,
  Square,
  Upload,
  X,
  XCircle,
} from "lucide-react";
import type {
  ActiveScannerType,
  Finding,
  ReportPreset,
  ScanJob,
  ScannerCapabilities,
  ScannerType,
  SeverityLabel,
} from "../types";
import {
  cancelScanJob,
  downloadReport,
  fetchFindings,
  fetchScanJob,
  fetchScannerCapabilities,
  runActiveScan,
  uploadScan,
} from "../services/api";

export type ScanMode = "run" | "upload";

interface ScanWorkbenchProps {
  initialMode?: ScanMode;
  initialScanner?: ActiveScannerType;
  initialTarget?: string;
  initialHostname?: string;
  onCompleted: (job: ScanJob) => Promise<void>;
  onJobQueued?: () => Promise<void>;
  onOpenReport?: (preset: Omit<ReportPreset, "nonce">) => void;
  onClose?: () => void;
}

interface IngestionModalProps {
  isOpen: boolean;
  initialMode?: ScanMode;
  initialScanner?: ActiveScannerType;
  initialTarget?: string;
  initialHostname?: string;
  onClose: () => void;
  onCompleted: (job: ScanJob) => Promise<void>;
  onOpenReport?: (preset: Omit<ReportPreset, "nonce">) => void;
}

const UPLOAD_SCANNERS: { value: ScannerType; label: string; hint: string }[] = [
  { value: "NESSUS", label: "Nessus", hint: ".nessus / XML" },
  { value: "OPENVAS", label: "OpenVAS / GVM", hint: "XML Report" },
  { value: "TRIVY", label: "Trivy", hint: "JSON Report" },
  { value: "NMAP_VULNERS", label: "Nmap Vulners", hint: "-oX XML" },
  { value: "NUCLEI", label: "Nuclei", hint: "-jsonl Report" },
  { value: "STRIX", label: "Strix AI", hint: "JSON Findings" },
];

const OPENVAS_SCAN_PROFILES = [
  "Full and fast",
  "Full and fast ultimate",
  "System Discovery",
  "Host Discovery",
  "Base",
] as const;

const ACTIVE_ENGINE_GROUPS: {
  groupLabel: string;
  engines: {
    value: ActiveScannerType;
    label: string;
    hint: string;
    placeholder: string;
    targetLabel: string;
    badge: "SAFE" | "INFRA" | "ACTIVE";
    isOptIn?: boolean;
  }[];
}[] = [
  {
    groupLabel: "Container & Network Infrastructure",
    engines: [
      {
        value: "TRIVY",
        label: "Trivy",
        hint: "Container / SCA · pulls & scans OCI images",
        placeholder: "nginx:1.21-alpine",
        targetLabel: "Container Image Reference",
        badge: "SAFE",
      },
      {
        value: "NMAP_VULNERS",
        label: "Nmap Vulners",
        hint: "Network / Services · -sV --script vulners (lab only)",
        placeholder: "192.168.1.10",
        targetLabel: "Authorized Lab IP / Hostname",
        badge: "SAFE",
      },
      {
        value: "OPENVAS",
        label: "OpenVAS (Greenbone)",
        hint: "Servers / VMs · deep network & OS CVE scan",
        placeholder: "192.168.1.50 or 192.168.1.0/24",
        targetLabel: "Target IP / Hostname / CIDR",
        badge: "INFRA",
      },
    ],
  },
  {
    groupLabel: "Web & API Security Testing",
    engines: [
      {
        value: "NUCLEI",
        label: "Nuclei",
        hint: "Web / API (Safe Default) · fast template scan",
        placeholder: "http://lab-sqli-web:5000",
        targetLabel: "Authorized Web / API URL",
        badge: "SAFE",
      },
      {
        value: "STRIX",
        label: "Strix (Opt-In)",
        hint: "Web / API (Deep AI Pentest) · autonomous PoC",
        placeholder: "http://lab-sqli-web:5000",
        targetLabel: "Authorized Target URL",
        badge: "ACTIVE",
        isOptIn: true,
      },
    ],
  },
];

function normalizeOpenvasTargetPreview(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const u = new URL(trimmed);
      if (u.hostname) return u.hostname;
    } catch {
      return null;
    }
  }
  if (trimmed.includes(":") && !trimmed.includes("/") && !trimmed.includes("::")) {
    const idx = trimmed.lastIndexOf(":");
    const hostPart = trimmed.slice(0, idx).trim();
    const portPart = trimmed.slice(idx + 1).trim();
    if (hostPart && /^\d+$/.test(portPart)) {
      return hostPart;
    }
  }
  return null;
}

const SEVERITY_BADGE: Record<SeverityLabel, string> = {
  Critical: "border-[#EF4444]/35 bg-[#EF4444]/12 text-[#FCA5A5]",
  High: "border-[#F97316]/35 bg-[#F97316]/12 text-[#FDBA74]",
  Medium: "border-[#EAB308]/35 bg-[#EAB308]/12 text-[#FDE047]",
  Low: "border-[#38BDF8]/35 bg-[#38BDF8]/12 text-[#7DD3FC]",
};

export function ScanWorkbench({
  initialMode = "run",
  initialScanner,
  initialTarget,
  initialHostname,
  onCompleted,
  onJobQueued,
  onOpenReport,
  onClose,
}: ScanWorkbenchProps) {
  const [mode, setMode] = useState<ScanMode>(initialMode);

  // Active scan state
  const [activeScanner, setActiveScanner] = useState<ActiveScannerType>(initialScanner ?? "TRIVY");
  const [target, setTarget] = useState(initialTarget ?? "");
  const [runTargetHostname, setRunTargetHostname] = useState(initialHostname ?? "");
  const [scanProfile, setScanProfile] = useState<string>("Full and fast");
  const [authorized, setAuthorized] = useState(false);
  const [capabilities, setCapabilities] = useState<ScannerCapabilities | null>(null);

  // Upload scan state
  const [uploadScanner, setUploadScanner] = useState<ScannerType>("NESSUS");
  const [file, setFile] = useState<File | null>(null);
  const [uploadTargetHostname, setUploadTargetHostname] = useState(initialHostname ?? "");

  const [job, setJob] = useState<ScanJob | null>(null);
  const [scanFindings, setScanFindings] = useState<Finding[]>([]);
  const [loadingFindings, setLoadingFindings] = useState(false);
  const [downloadingPdf, setDownloadingPdf] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    setMode(initialMode);
  }, [initialMode]);

  useEffect(() => {
    if (initialScanner) setActiveScanner(initialScanner);
    if (initialTarget !== undefined) setTarget(initialTarget);
    if (initialHostname !== undefined) {
      setRunTargetHostname(initialHostname);
      setUploadTargetHostname(initialHostname);
    }
  }, [initialScanner, initialTarget, initialHostname]);

  useEffect(() => {
    let active = true;
    fetchScannerCapabilities()
      .then((caps) => {
        if (active) setCapabilities(caps);
      })
      .catch(() => {
        if (active) {
          setCapabilities({
            strix_enabled: false,
            strix_llm_configured: false,
            openvas_enabled: false,
            openvas_reachable: false,
            openvas_feeds_synced: false,
            openvas_gvmd_version: null,
            openvas_message:
              "OpenVAS service not reachable — start with `docker compose -f docker-compose.openvas.yml up -d`",
            openvas_start_command: "docker compose -f docker-compose.openvas.yml up -d",
          });
        }
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!job || job.status === "COMPLETED" || job.status === "FAILED" || job.status === "CANCELLED") {
      return;
    }

    const timer = window.setInterval(async () => {
      try {
        const latest = await fetchScanJob(job.id);
        setJob(latest);
        if (latest.status === "COMPLETED") {
          setLoadingFindings(true);
          try {
            const res = await fetchFindings({ scan_job_id: latest.id, limit: 100 });
            setScanFindings(res.items);
          } finally {
            setLoadingFindings(false);
          }
          await onCompleted(latest);
        } else if ((latest.status === "FAILED" || latest.status === "CANCELLED") && onJobQueued) {
          await onJobQueued();
        }
      } catch {
        window.clearInterval(timer);
      }
    }, 1500);

    return () => window.clearInterval(timer);
  }, [job, onCompleted, onJobQueued]);

  async function handleStopScan() {
    if (!job) return;
    setCancelling(true);
    setErrorMsg(null);
    try {
      const stopped = await cancelScanJob(job.id);
      setJob(stopped);
      if (onJobQueued) await onJobQueued();
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Could not stop scan job.";
      setErrorMsg(detail);
    } finally {
      setCancelling(false);
    }
  }

  function handleFileSelect(e: ChangeEvent<HTMLInputElement>) {
    const picked = e.target.files?.[0] ?? null;
    setFile(picked);
    setErrorMsg(null);
    setJob(null);
    setScanFindings([]);
  }

  const activeEngineMeta =
    ACTIVE_ENGINE_GROUPS.flatMap((g) => g.engines).find((e) => e.value === activeScanner) ??
    ACTIVE_ENGINE_GROUPS[0].engines[0];
  const requiresAuthorization = activeScanner === "STRIX";

  function selectActiveEngine(next: ActiveScannerType) {
    setActiveScanner(next);
    setAuthorized(false);
    setErrorMsg(null);
  }

  async function handleRunSubmit(e: FormEvent) {
    e.preventDefault();
    if (!target.trim()) {
      setErrorMsg("Enter a container image, authorized lab IP/hostname, or local HTTP(S) URL.");
      return;
    }
    if (requiresAuthorization && !authorized) {
      setErrorMsg("Explicit target authorization confirmation is required for Strix AI scans.");
      return;
    }
    setSubmitting(true);
    setErrorMsg(null);
    setJob(null);
    setScanFindings([]);
    try {
      const openvasNormalized =
        activeScanner === "OPENVAS" ? normalizeOpenvasTargetPreview(target) : null;
      const effectiveTarget = openvasNormalized ?? target.trim();
      if (openvasNormalized) {
        setTarget(openvasNormalized);
      }
      const queued = await runActiveScan({
        scanner_type: activeScanner,
        target: effectiveTarget,
        scan_mode: activeScanner === "STRIX" ? "ACTIVE" : "SAFE",
        authorized: requiresAuthorization ? authorized : false,
        target_hostname: runTargetHostname.trim() || undefined,
        scan_profile: activeScanner === "OPENVAS" ? scanProfile : undefined,
      });
      setJob(queued);
      if (onJobQueued) await onJobQueued();
      if (queued.status === "COMPLETED") {
        const res = await fetchFindings({ scan_job_id: queued.id, limit: 100 });
        setScanFindings(res.items);
        await onCompleted(queued);
      }
    } catch (err: unknown) {
      const data = (err as { response?: { data?: { detail?: unknown } } })?.response?.data;
      const detail =
        typeof data?.detail === "string"
          ? data.detail
          : Array.isArray(data?.detail) && data.detail[0]?.msg
          ? String(data.detail[0].msg)
          : "Active scan request failed validation.";
      setErrorMsg(detail);
    } finally {
      setSubmitting(false);
    }
  }

  async function handleUploadSubmit(e: FormEvent) {
    e.preventDefault();
    if (!file) {
      setErrorMsg("Select a scan export file to ingest.");
      return;
    }
    setSubmitting(true);
    setErrorMsg(null);
    setScanFindings([]);
    try {
      const queued = await uploadScan(file, uploadScanner, uploadTargetHostname.trim() || undefined);
      setJob(queued);
      if (onJobQueued) await onJobQueued();
      if (queued.status === "COMPLETED") {
        const res = await fetchFindings({ scan_job_id: queued.id, limit: 100 });
        setScanFindings(res.items);
        await onCompleted(queued);
      }
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Scan upload failed.";
      setErrorMsg(detail);
    } finally {
      setSubmitting(false);
    }
  }

  const isPolling =
    job !== null &&
    (job.status === "QUEUED" || job.status === "RUNNING" || job.status === "PROCESSING");

  const uniqueAssetIds = Array.from(new Set(scanFindings.map((f) => f.asset_id)));
  const singleAssetId = uniqueAssetIds.length === 1 ? uniqueAssetIds[0] : undefined;

  const counts = {
    total: scanFindings.length,
    Critical: scanFindings.filter((f) => f.severity_label === "Critical").length,
    High: scanFindings.filter((f) => f.severity_label === "High").length,
    Medium: scanFindings.filter((f) => f.severity_label === "Medium").length,
    Low: scanFindings.filter((f) => f.severity_label === "Low").length,
  };

  async function handleImmediatePdf() {
    if (!job) return;
    setDownloadingPdf(true);
    try {
      await downloadReport({
        format: "pdf",
        scan_job_id: job.id,
        asset_id: singleAssetId,
      });
    } finally {
      setDownloadingPdf(false);
    }
  }

  function triggerReportNavigation(focusSend: boolean) {
    if (!job || !onOpenReport) return;
    onOpenReport({
      scanJobId: job.id,
      assetId: singleAssetId,
      severity: "ALL",
      status: "ALL",
      focusSend,
    });
    if (onClose) onClose();
  }

  return (
    <div className="space-y-5">
      <div
        role="tablist"
        aria-label="Scan execution mode"
        className="grid grid-cols-2 gap-1.5 rounded-xl border border-[#1E293B] bg-[#0B0F19] p-1"
      >
        <button
          type="button"
          role="tab"
          aria-selected={mode === "run"}
          onClick={() => {
            setMode("run");
            setErrorMsg(null);
          }}
          className={`inline-flex items-center justify-center gap-2 rounded-lg px-3 py-2 text-xs font-semibold transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6] ${
            mode === "run" ? "bg-[#3B82F6] text-white" : "text-[#94A3B8] hover:bg-[#172033] hover:text-[#F1F5F9]"
          }`}
        >
          <Play className="h-3.5 w-3.5 shrink-0" />
          <span>Run Scan</span>
        </button>

        <button
          type="button"
          role="tab"
          aria-selected={mode === "upload"}
          onClick={() => {
            setMode("upload");
            setErrorMsg(null);
          }}
          className={`inline-flex items-center justify-center gap-2 rounded-lg px-3 py-2 text-xs font-semibold transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6] ${
            mode === "upload"
              ? "bg-[#3B82F6] text-white"
              : "text-[#94A3B8] hover:bg-[#172033] hover:text-[#F1F5F9]"
          }`}
        >
          <Upload className="h-3.5 w-3.5 shrink-0" />
          <span>Upload Scan</span>
        </button>
      </div>

      {mode === "run" ? (
        <form onSubmit={handleRunSubmit} className="space-y-4">
          <div className="space-y-3">
            {ACTIVE_ENGINE_GROUPS.map((group) => (
              <div key={group.groupLabel}>
                <span className="block font-mono text-[10px] uppercase tracking-[0.08em] text-[#64748B]">
                  {group.groupLabel}
                </span>
                <div
                  className={`mt-1.5 grid gap-2.5 ${
                    group.engines.length === 3 ? "sm:grid-cols-3" : "sm:grid-cols-2"
                  }`}
                >
                  {group.engines.map((eng) => {
                    const selected = activeScanner === eng.value;
                    const Icon =
                      eng.value === "TRIVY"
                        ? Container
                        : eng.value === "NMAP_VULNERS"
                        ? Network
                        : eng.value === "OPENVAS"
                        ? Server
                        : eng.value === "NUCLEI"
                        ? Globe
                        : Bot;
                    const badgeClasses =
                      eng.badge === "ACTIVE"
                        ? "border-[#F97316]/40 bg-[#F97316]/12 text-[#FDBA74]"
                        : eng.badge === "INFRA"
                        ? "border-[#38BDF8]/40 bg-[#38BDF8]/12 text-[#7DD3FC]"
                        : "border-[#3B82F6]/35 bg-[#3B82F6]/12 text-[#93C5FD]";
                    return (
                      <button
                        key={eng.value}
                        type="button"
                        onClick={() => selectActiveEngine(eng.value)}
                        className={`rounded-xl border px-3.5 py-2.5 text-left transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6] ${
                          selected
                            ? eng.isOptIn
                              ? "border-[#F97316]/60 bg-[#F97316]/12 text-[#F1F5F9]"
                              : "border-[#3B82F6] bg-[#3B82F6]/12 text-[#F1F5F9]"
                            : "border-[#1E293B] bg-[#0B0F19] text-[#94A3B8] hover:border-[#3B82F6]/40 hover:bg-[#172033]"
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex min-w-0 items-center gap-2">
                            <Icon
                              className={`h-4 w-4 shrink-0 ${
                                eng.isOptIn
                                  ? "text-[#F97316]"
                                  : eng.badge === "INFRA"
                                  ? "text-[#38BDF8]"
                                  : "text-[#3B82F6]"
                              }`}
                            />
                            <span className="truncate text-xs font-semibold text-[#F1F5F9]">
                              {eng.label}
                            </span>
                          </div>
                          <span
                            className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[9px] uppercase ${badgeClasses}`}
                          >
                            {eng.badge}
                          </span>
                        </div>
                        <p className="mt-1 font-mono text-[11px] text-[#94A3B8]">{eng.hint}</p>
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
          </div>

          {activeScanner === "OPENVAS" && (
            <div
              className={`rounded-xl border p-3.5 ${
                capabilities?.openvas_reachable && capabilities?.openvas_feeds_synced
                  ? "border-[#10B981]/35 bg-[#10B981]/10"
                  : capabilities?.openvas_reachable
                  ? "border-[#EAB308]/35 bg-[#EAB308]/10"
                  : "border-[#38BDF8]/30 bg-[#172033]"
              }`}
            >
              <div className="flex items-start gap-2.5 text-xs">
                {capabilities?.openvas_reachable && capabilities?.openvas_feeds_synced ? (
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#10B981]" />
                ) : (
                  <AlertTriangle
                    className={`mt-0.5 h-4 w-4 shrink-0 ${
                      capabilities?.openvas_reachable ? "text-[#EAB308]" : "text-[#38BDF8]"
                    }`}
                  />
                )}
                <div className="min-w-0 space-y-1">
                  <p className="font-medium text-[#F1F5F9]">
                    {capabilities?.openvas_reachable && capabilities?.openvas_feeds_synced
                      ? `OpenVAS gvmd ${capabilities.openvas_gvmd_version || ""} connected · NVT/SCAP feeds synced`
                      : capabilities?.openvas_reachable
                      ? capabilities.openvas_message
                      : "OpenVAS service not reachable"}
                  </p>
                  {!capabilities?.openvas_reachable && (
                    <p className="text-[11px] leading-relaxed text-[#94A3B8]">
                      Start the opt-in Greenbone stack with{" "}
                      <code className="rounded bg-[#0B0F19] px-1.5 py-0.5 font-mono text-[#7DD3FC]">
                        {capabilities?.openvas_start_command ||
                          "docker compose -f docker-compose.openvas.yml up -d"}
                      </code>{" "}
                      (and set <code className="font-mono text-[#F1F5F9]">OPENVAS_ENABLED=true</code>{" "}
                      in <code className="font-mono">.env</code>). You can also import an existing
                      OpenVAS XML report via the{" "}
                      <button
                        type="button"
                        onClick={() => {
                          setUploadScanner("OPENVAS");
                          setMode("upload");
                        }}
                        className="font-medium text-[#60A5FA] underline hover:text-[#93C5FD]"
                      >
                        Upload Scan
                      </button>{" "}
                      tab.
                    </p>
                  )}
                </div>
              </div>
            </div>
          )}

          <div
            className={`grid gap-3 ${
              activeScanner === "OPENVAS" ? "sm:grid-cols-3" : "sm:grid-cols-2"
            }`}
          >
            <div>
              <label htmlFor="active-scan-target" className="block text-xs font-medium text-[#F1F5F9]">
                {activeEngineMeta.targetLabel}
              </label>
              <input
                id="active-scan-target"
                type="text"
                required
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder={activeEngineMeta.placeholder}
                className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 font-mono text-base text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none sm:text-sm"
              />
              {activeScanner === "OPENVAS" && normalizeOpenvasTargetPreview(target) && (
                <p className="mt-1 text-[11px] text-[#7DD3FC]">
                  Use a hostname, IP, or CIDR without <code className="font-mono">http://</code> or{" "}
                  <code className="font-mono">:port</code> — will auto-normalize to{" "}
                  <code className="rounded bg-[#0B0F19] px-1 py-0.5 font-mono text-[#F1F5F9]">
                    {normalizeOpenvasTargetPreview(target)}
                  </code>
                  .
                </p>
              )}
            </div>

            {activeScanner === "OPENVAS" && (
              <div>
                <label
                  htmlFor="openvas-scan-profile"
                  className="block text-xs font-medium text-[#F1F5F9]"
                >
                  Scan Profile
                </label>
                <select
                  id="openvas-scan-profile"
                  value={scanProfile}
                  onChange={(e) => setScanProfile(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-base text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none sm:text-sm"
                >
                  {OPENVAS_SCAN_PROFILES.map((profile) => (
                    <option key={profile} value={profile}>
                      {profile}
                    </option>
                  ))}
                </select>
              </div>
            )}

            <div>
              <label
                htmlFor="active-scan-hostname"
                className="block text-xs font-medium text-[#F1F5F9]"
              >
                {activeScanner === "OPENVAS"
                  ? "Target Hostname / Asset Label (optional)"
                  : "Target Hostname (optional)"}
              </label>
              <input
                id="active-scan-hostname"
                type="text"
                value={runTargetHostname}
                onChange={(e) => setRunTargetHostname(e.target.value)}
                placeholder={
                  activeScanner === "OPENVAS"
                    ? "e.g. prod-vm-01 (for rescan verify)"
                    : "e.g. lab-prod-web (for rescan verify)"
                }
                className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 font-mono text-base text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none sm:text-sm"
              />
            </div>
          </div>

          {activeScanner === "STRIX" && (
            <div className="space-y-2.5 rounded-xl border border-[#F97316]/35 bg-[#F97316]/10 p-3.5">
              {capabilities && !capabilities.strix_enabled ? (
                <div className="flex items-start gap-2 text-xs text-[#FDBA74]">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#F97316]" />
                  <p>
                    <span className="font-mono font-semibold">STRIX_ENABLED=false</span> in{" "}
                    <code className="font-mono">.env</code>. Strix is opt-in and requires BYOK LLM
                    credentials (<code className="font-mono">STRIX_LLM</code>,{" "}
                    <code className="font-mono">LLM_API_KEY</code>) plus a dedicated runner or
                    Docker sandbox access.
                  </p>
                </div>
              ) : capabilities && !capabilities.strix_llm_configured ? (
                <div className="flex items-start gap-2 text-xs text-[#FDBA74]">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#F97316]" />
                  <p>
                    Strix is enabled, but <code className="font-mono">LLM_API_KEY</code> is not set
                    in <code className="font-mono">.env</code> (BYOK LLM required).
                  </p>
                </div>
              ) : null}

              <label
                htmlFor="strix-authorization-checkbox"
                className="flex cursor-pointer items-start gap-2.5 text-xs text-[#F1F5F9]"
              >
                <input
                  id="strix-authorization-checkbox"
                  type="checkbox"
                  checked={authorized}
                  onChange={(e) => setAuthorized(e.target.checked)}
                  className="mt-0.5 h-4 w-4 shrink-0 rounded border-[#F97316]/60 bg-[#0B0F19] text-[#3B82F6] focus:ring-[#3B82F6]"
                />
                <span>
                  I confirm I own or have explicit written permission to actively test this target
                </span>
              </label>
            </div>
          )}

          {errorMsg && (
            <div
              role="alert"
              className="rounded-lg border border-[#EF4444]/35 bg-[#EF4444]/12 px-3.5 py-2.5 text-xs text-[#FCA5A5]"
            >
              {errorMsg}
            </div>
          )}

          {job && (
            <ScanJobStatusCard
              job={job}
              isPolling={isPolling}
              cancelling={cancelling}
              onStop={handleStopScan}
            />
          )}

          <div className="flex items-center justify-end gap-3 pt-1">
            {onClose && (
              <button
                type="button"
                onClick={onClose}
                className="rounded-lg border border-[#1E293B] bg-[#0B0F19] px-4 py-2 text-xs font-medium text-[#94A3B8] hover:text-[#F1F5F9] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6]"
              >
                Close
              </button>
            )}
            <button
              type="submit"
              disabled={submitting || isPolling || (requiresAuthorization && !authorized)}
              className="inline-flex items-center gap-2 rounded-lg bg-[#3B82F6] px-4 py-2 text-xs font-semibold text-white transition hover:bg-[#2563EB] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#93C5FD] disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isPolling ? (
                <Loader2 className="h-4 w-4 shrink-0 animate-spin" />
              ) : (
                <Play className="h-4 w-4 shrink-0" />
              )}
              <span>{submitting ? "Dispatching..." : isPolling ? "Scanning..." : "Run Scan"}</span>
            </button>
          </div>
        </form>
      ) : (
        <form onSubmit={handleUploadSubmit} className="space-y-4">
          <div>
            <span className="block text-xs font-medium text-[#F1F5F9]">Scanner Format</span>
            <div className="mt-2 grid grid-cols-2 gap-2.5 sm:grid-cols-3">
              {UPLOAD_SCANNERS.map((sc) => {
                const active = uploadScanner === sc.value;
                return (
                  <button
                    key={sc.value}
                    type="button"
                    onClick={() => setUploadScanner(sc.value)}
                    className={`rounded-xl border px-3.5 py-2.5 text-left transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6] ${
                      active
                        ? "border-[#3B82F6] bg-[#3B82F6]/12 text-[#F1F5F9]"
                        : "border-[#1E293B] bg-[#0B0F19] text-[#94A3B8] hover:border-[#3B82F6]/40 hover:bg-[#172033]"
                    }`}
                  >
                    <p className="text-xs font-semibold text-[#F1F5F9]">{sc.label}</p>
                    <p className="font-mono text-[11px] text-[#94A3B8]">{sc.hint}</p>
                  </button>
                );
              })}
            </div>
          </div>

          <div>
            <label
              htmlFor="scan-file-input"
              className="flex cursor-pointer flex-col items-center justify-center gap-2 rounded-xl border border-dashed border-[#1E293B] bg-[#0B0F19] px-4 py-6 text-center transition hover:border-[#3B82F6]/60"
            >
              <FileCode2 className="h-7 w-7 text-[#3B82F6]" />
              {file ? (
                <div>
                  <p className="font-mono text-xs font-medium text-[#F1F5F9]">{file.name}</p>
                  <p className="text-[11px] text-[#94A3B8]">
                    {(file.size / 1024).toFixed(1)} KB · Click to replace
                  </p>
                </div>
              ) : (
                <div>
                  <p className="text-xs font-medium text-[#F1F5F9]">
                    Choose a .nessus, .xml, .json, or .jsonl scan file
                  </p>
                  <p className="mt-1 text-[11px] text-[#64748B]">
                    Follow-up scans automatically verify and close patched findings
                  </p>
                </div>
              )}
              <input
                id="scan-file-input"
                type="file"
                accept=".nessus,.xml,.json,.jsonl"
                onChange={handleFileSelect}
                className="sr-only"
              />
            </label>
          </div>

          <div>
            <label
              htmlFor="upload-target-hostname"
              className="block text-xs font-medium text-[#F1F5F9]"
            >
              Target Hostname Override (optional)
            </label>
            <input
              id="upload-target-hostname"
              type="text"
              value={uploadTargetHostname}
              onChange={(e) => setUploadTargetHostname(e.target.value)}
              placeholder="e.g. lab-prod-web (binds Trivy image scans to a named asset)"
              className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 font-mono text-base text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none sm:text-sm"
            />
          </div>

          {errorMsg && (
            <div
              role="alert"
              className="rounded-lg border border-[#EF4444]/35 bg-[#EF4444]/12 px-3.5 py-2.5 text-xs text-[#FCA5A5]"
            >
              {errorMsg}
            </div>
          )}

          {job && (
            <ScanJobStatusCard
              job={job}
              isPolling={isPolling}
              cancelling={cancelling}
              onStop={handleStopScan}
            />
          )}

          <div className="flex items-center justify-end gap-3 pt-1">
            {onClose && (
              <button
                type="button"
                onClick={onClose}
                className="rounded-lg border border-[#1E293B] bg-[#0B0F19] px-4 py-2 text-xs font-medium text-[#94A3B8] hover:text-[#F1F5F9] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6]"
              >
                Close
              </button>
            )}
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center gap-2 rounded-lg bg-[#3B82F6] px-4 py-2 text-xs font-semibold text-white transition hover:bg-[#2563EB] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#93C5FD] disabled:opacity-50"
            >
              <Upload className="h-4 w-4 shrink-0" />
              <span>{submitting ? "Uploading..." : "Ingest & Enrich"}</span>
            </button>
          </div>
        </form>
      )}

      {/* Scan Complete — Vulnerabilities Found & Report Prompt */}
      {job?.status === "COMPLETED" && (
        <div className="space-y-4 rounded-xl border border-[#3B82F6]/35 bg-[#0B0F19] p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <p className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#60A5FA]">
                SCAN COMPLETE — VULNERABILITIES FOUND
              </p>
              <p className="mt-0.5 text-xs text-[#94A3B8]">
                Results normalized and prioritized for{" "}
                <span className="font-mono text-[#F1F5F9]">{job.original_filename}</span>
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px] tabular-nums">
              <span className="rounded border border-[#1E293B] bg-[#111827] px-2 py-0.5 text-[#F1F5F9]">
                Total {counts.total}
              </span>
              <span className="rounded border border-[#EF4444]/35 bg-[#EF4444]/12 px-2 py-0.5 text-[#FCA5A5]">
                Critical {counts.Critical}
              </span>
              <span className="rounded border border-[#F97316]/35 bg-[#F97316]/12 px-2 py-0.5 text-[#FDBA74]">
                High {counts.High}
              </span>
              <span className="rounded border border-[#EAB308]/35 bg-[#EAB308]/12 px-2 py-0.5 text-[#FDE047]">
                Medium {counts.Medium}
              </span>
              <span className="rounded border border-[#38BDF8]/35 bg-[#38BDF8]/12 px-2 py-0.5 text-[#7DD3FC]">
                Low {counts.Low}
              </span>
            </div>
          </div>

          {job.detected_technologies && job.detected_technologies.length > 0 && (
            <div className="rounded-lg border border-[#1E293B] bg-[#111827] p-3">
              <div className="flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-[0.08em] text-[#94A3B8]">
                <Cpu className="h-3.5 w-3.5 text-[#3B82F6]" />
                <span>Detected Technology Stack ({job.detected_technologies.length})</span>
              </div>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {job.detected_technologies.map((tech) => (
                  <span
                    key={`${tech.name}-${tech.version || ""}`}
                    title={`${tech.category} · ${tech.source} (${tech.confidence})${tech.evidence ? ` — ${tech.evidence}` : ""}`}
                    className="inline-flex items-center gap-1 rounded border border-[#3B82F6]/35 bg-[#3B82F6]/10 px-2 py-0.5 font-mono text-[11px] text-[#F1F5F9]"
                  >
                    <span>{tech.name}</span>
                    {tech.version && (
                      <span className="font-semibold text-[#93C5FD]">{tech.version}</span>
                    )}
                    <span className="text-[10px] text-[#64748B]">· {tech.category}</span>
                  </span>
                ))}
              </div>
            </div>
          )}

          {loadingFindings ? (
            <p className="py-4 text-center text-xs text-[#94A3B8]">
              Loading prioritized findings...
            </p>
          ) : scanFindings.length === 0 ? (
            <p className="rounded-lg border border-dashed border-[#1E293B] py-4 text-center text-xs text-[#94A3B8]">
              Zero active vulnerabilities detected in this scan.
            </p>
          ) : (
            <div className="max-h-56 overflow-y-auto overscroll-contain rounded-lg border border-[#1E293B] bg-[#111827]">
              <table className="w-full border-collapse text-left text-xs">
                <thead className="sticky top-0 border-b border-[#1E293B] bg-[#172033] font-mono text-[10px] uppercase text-[#94A3B8]">
                  <tr>
                    <th className="px-3 py-2">CVE ID</th>
                    <th className="px-3 py-2">Priority</th>
                    <th className="px-3 py-2">CVSS</th>
                    <th className="px-3 py-2">Risk</th>
                    <th className="px-3 py-2">Asset</th>
                    <th className="px-3 py-2">Status</th>
                    <th className="px-3 py-2">SLA Deadline</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1E293B]">
                  {scanFindings.map((f) => (
                    <tr key={f.id}>
                      <td className="px-3 py-2 align-top">
                        <div className="font-mono font-semibold text-[#60A5FA]">
                          {f.vulnerability.cve_id}
                        </div>
                        {(f.cwe_id || f.confidence) && (
                          <div className="mt-1 flex flex-wrap items-center gap-1 font-mono text-[10px]">
                            {f.cwe_id && (
                              <span className="rounded border border-[#1E293B] bg-[#0B0F19] px-1 py-0.5 text-[#94A3B8]">
                                {f.cwe_id}
                              </span>
                            )}
                            {f.confidence && (
                              <span
                                className={`inline-flex items-center gap-1 rounded border px-1 py-0.5 ${
                                  f.confidence === "CONFIRMED"
                                    ? "border-[#10B981]/35 bg-[#10B981]/12 text-[#6EE7B7]"
                                    : "border-[#1E293B] bg-[#0B0F19] text-[#94A3B8]"
                                }`}
                              >
                                {f.confidence === "CONFIRMED" && (
                                  <ShieldCheck className="h-2.5 w-2.5 shrink-0" />
                                )}
                                {f.confidence}
                              </span>
                            )}
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-2 align-top">
                        <span
                          className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${
                            SEVERITY_BADGE[f.severity_label]
                          }`}
                        >
                          {f.severity_label}
                        </span>
                      </td>
                      <td className="px-3 py-2 align-top tabular-nums font-mono text-[#94A3B8]">
                        {f.vulnerability.cvss_base_score.toFixed(1)}
                      </td>
                      <td className="px-3 py-2 align-top tabular-nums font-mono font-semibold text-[#F1F5F9]">
                        {f.calculated_risk.toFixed(2)}
                      </td>
                      <td className="max-w-[220px] px-3 py-2 align-top text-[#F1F5F9]">
                        <div>{f.asset.hostname}</div>
                        {f.endpoint_url && (
                          <p
                            title={f.endpoint_url}
                            className="mt-0.5 truncate font-mono text-[10px] text-[#7DD3FC]"
                          >
                            {f.http_method ? `${f.http_method} ` : ""}
                            {f.endpoint_url}
                          </p>
                        )}
                        {f.evidence && (
                          <p
                            title={f.evidence}
                            className="mt-0.5 truncate font-mono text-[10px] text-[#64748B]"
                          >
                            PoC: {f.evidence}
                          </p>
                        )}
                      </td>
                      <td className="px-3 py-2 align-top font-mono text-[11px] text-[#94A3B8]">
                        {f.status}
                      </td>
                      <td className="px-3 py-2 align-top font-mono text-[11px] text-[#64748B]">
                        {f.ticket ? new Date(f.ticket.sla_due_date).toLocaleDateString() : "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#1E293B] pt-3">
            <p className="text-xs font-medium text-[#F1F5F9]">
              Would you like to view or send the report for this scan?
            </p>
            <div className="flex flex-wrap items-center gap-2">
              {onOpenReport && (
                <button
                  type="button"
                  onClick={() => triggerReportNavigation(false)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-1.5 text-xs font-medium text-[#F1F5F9] hover:border-[#3B82F6]/50"
                >
                  <FileText className="h-3.5 w-3.5 shrink-0 text-[#3B82F6]" />
                  <span>View / Generate Report</span>
                </button>
              )}
              <button
                type="button"
                disabled={downloadingPdf}
                onClick={handleImmediatePdf}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[#3B82F6]/40 bg-[#3B82F6]/12 px-3 py-1.5 text-xs font-semibold text-[#93C5FD] hover:bg-[#3B82F6]/20 disabled:opacity-50"
              >
                <Download className="h-3.5 w-3.5 shrink-0" />
                <span>{downloadingPdf ? "Downloading..." : "Download PDF"}</span>
              </button>
              {onOpenReport && (
                <button
                  type="button"
                  onClick={() => triggerReportNavigation(true)}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-[#3B82F6] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#2563EB]"
                >
                  <Mail className="h-3.5 w-3.5 shrink-0" />
                  <span>Send Report via Email</span>
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function ScanJobStatusCard({
  job,
  isPolling,
  cancelling,
  onStop,
}: {
  job: ScanJob;
  isPolling: boolean;
  cancelling: boolean;
  onStop: () => void;
}) {
  const isCancelled = job.status === "CANCELLED";
  return (
    <div
      className={`rounded-xl border p-4 ${
        isCancelled
          ? "border-[#EAB308]/35 bg-[#1E293B]/60"
          : "border-[#1E293B] bg-[#0B0F19]"
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          {isPolling && <Loader2 className="h-4 w-4 animate-spin text-[#3B82F6]" />}
          {job.status === "COMPLETED" && <CheckCircle2 className="h-4 w-4 text-[#10B981]" />}
          {job.status === "FAILED" && <XCircle className="h-4 w-4 text-[#EF4444]" />}
          {isCancelled && <Ban className="h-4 w-4 text-[#FDE047]" />}
          <span
            className={`font-mono text-xs font-semibold ${
              isCancelled ? "text-[#FDE047]" : "text-[#F1F5F9]"
            }`}
          >
            JOB {job.status}
          </span>
        </div>

        <div className="flex items-center gap-3">
          <span className="tabular-nums font-mono text-xs text-[#94A3B8]">
            {job.total_findings} normalized finding(s)
          </span>
          {isPolling && (
            <button
              type="button"
              disabled={cancelling}
              onClick={onStop}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#EF4444]/40 bg-[#EF4444]/15 px-2.5 py-1 text-xs font-semibold text-[#FCA5A5] transition hover:bg-[#EF4444]/25 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#EF4444] disabled:opacity-50"
            >
              <Square className="h-3 w-3 shrink-0 fill-current" />
              <span>{cancelling ? "Stopping..." : "Stop Scan"}</span>
            </button>
          )}
        </div>
      </div>
      {job.error_message && (
        <p className={`mt-2 text-xs ${isCancelled ? "text-[#FDE047]" : "text-[#FCA5A5]"}`}>
          {job.error_message}
        </p>
      )}
    </div>
  );
}

export function IngestionModal({
  isOpen,
  initialMode = "upload",
  initialScanner,
  initialTarget,
  initialHostname,
  onClose,
  onCompleted,
  onOpenReport,
}: IngestionModalProps) {
  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#0B0F19]/80 p-4 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Run or upload vulnerability scan"
        onClick={(e) => e.stopPropagation()}
        className="max-h-[90vh] w-full max-w-3xl overflow-y-auto overscroll-contain rounded-2xl border border-[#1E293B] bg-[#111827] p-6"
      >
        <div className="mb-5 flex items-start justify-between gap-4 border-b border-[#1E293B] pb-4">
          <div>
            <p className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#3B82F6]">
              SCANNER PIPELINE // CELERY WORKER
            </p>
            <h2 className="mt-1 text-lg font-semibold text-[#F1F5F9]">
              Vulnerability Scan &amp; Ingestion
            </h2>
          </div>
          <button
            type="button"
            aria-label="Close modal"
            onClick={onClose}
            className="rounded-lg border border-[#1E293B] bg-[#0B0F19] p-1.5 text-[#94A3B8] hover:text-[#F1F5F9] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <ScanWorkbench
          initialMode={initialMode}
          initialScanner={initialScanner}
          initialTarget={initialTarget}
          initialHostname={initialHostname}
          onCompleted={onCompleted}
          onOpenReport={onOpenReport}
          onClose={onClose}
        />
      </div>
    </div>
  );
}
