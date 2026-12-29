import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Box,
  CheckCircle2,
  Clock,
  Cpu,
  FileText,
  GitCompare,
  Globe,
  Network,
  Server,
  ShieldAlert,
  X,
} from "lucide-react";
import type {
  AssetDetail,
  AssetDiff,
  AssetEnvironment,
  DetectedTechnology,
  UserRole,
} from "../types";
import { fetchAssetDetail, fetchAssetDiff, updateAsset } from "../services/api";

interface AssetDetailDrawerProps {
  assetId: string | null;
  userRole: UserRole;
  onClose: () => void;
  onChanged: (notice?: string) => Promise<void>;
  onViewVulnerabilities: (assetId: string, hostname: string) => void;
  onExportReport: (assetId: string) => void;
}

const TIER_OPTIONS: Record<number, string> = {
  1: "Tier 1 · Low (1.00×)",
  2: "Tier 2 · Internal (1.25×)",
  3: "Tier 3 · Standard (1.50×)",
  4: "Tier 4 · High (1.75×)",
  5: "Tier 5 · Crown Jewel (2.00×)",
};

function getCategoryPillClass(category: string): string {
  const norm = category.toLowerCase();
  if (norm.includes("web server")) {
    return "border-[#3B82F6]/35 bg-[#3B82F6]/12 text-[#93C5FD]";
  }
  if (norm.includes("framework") || norm.includes("cms")) {
    return "border-[#A855F7]/35 bg-[#A855F7]/12 text-[#D8B4FE]";
  }
  if (norm.includes("language") || norm.includes("runtime") || norm.includes("frontend")) {
    return "border-[#38BDF8]/35 bg-[#38BDF8]/12 text-[#7DD3FC]";
  }
  if (norm.includes("database")) {
    return "border-[#10B981]/35 bg-[#10B981]/12 text-[#6EE7B7]";
  }
  if (norm.includes("os") || norm.includes("base image")) {
    return "border-[#F97316]/35 bg-[#F97316]/12 text-[#FDBA74]";
  }
  if (norm.includes("tls") || norm.includes("crypto") || norm.includes("proxy")) {
    return "border-[#EAB308]/35 bg-[#EAB308]/12 text-[#FDE047]";
  }
  return "border-[#1E293B] bg-[#111827] text-[#94A3B8]";
}

function getScanStatusBadgeClass(status: string): string {
  if (status === "COMPLETED") {
    return "border-[#10B981]/35 bg-[#10B981]/12 text-[#6EE7B7]";
  }
  if (status === "FAILED") {
    return "border-[#EF4444]/35 bg-[#EF4444]/12 text-[#FCA5A5]";
  }
  if (status === "CANCELLED") {
    return "border-[#EAB308]/35 bg-[#1E293B] text-[#FDE047]";
  }
  if (status === "RUNNING" || status === "PROCESSING") {
    return "border-[#3B82F6]/35 bg-[#3B82F6]/12 text-[#93C5FD]";
  }
  return "border-[#EAB308]/35 bg-[#EAB308]/12 text-[#FDE047]";
}

function formatUtcTimestamp(iso: string | null): string {
  if (!iso) return "Never";
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return iso;
  return dt.toISOString().replace("T", " ").slice(0, 16) + " UTC";
}

function renderEolBadge(tech: Pick<DetectedTechnology, "eol_status" | "eol_date" | "eol_message">) {
  if (tech.eol_status === "END_OF_LIFE") {
    return (
      <span
        title={tech.eol_message || "End-of-Life"}
        className="inline-flex items-center gap-1 rounded border border-[#EF4444]/40 bg-[#EF4444]/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#FCA5A5]"
      >
        <AlertTriangle className="h-2.5 w-2.5 shrink-0 text-[#EF4444]" />
        <span>End-of-Life</span>
      </span>
    );
  }
  if (tech.eol_status === "APPROACHING_EOL") {
    return (
      <span
        title={tech.eol_message || "Approaching EOL (< 90 days)"}
        className="inline-flex items-center gap-1 rounded border border-[#EAB308]/40 bg-[#EAB308]/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#FDE047]"
      >
        <Clock className="h-2.5 w-2.5 shrink-0 text-[#EAB308]" />
        <span>EOL &lt; 90d</span>
      </span>
    );
  }
  if (tech.eol_status === "SUPPORTED") {
    return (
      <span
        title={tech.eol_message || "Supported"}
        className="inline-flex rounded border border-[#10B981]/30 bg-[#10B981]/10 px-1.5 py-0.5 font-mono text-[10px] text-[#6EE7B7]"
      >
        Supported
      </span>
    );
  }
  return <span className="font-mono text-[10px] text-[#64748B]">—</span>;
}

type AssetDrawerTab = "overview" | "diff";

const ASSET_ENVIRONMENTS: AssetEnvironment[] = [
  "Production",
  "Staging",
  "DMZ",
  "Internal",
  "Lab",
];

function getEnvBadgeClass(env?: string): string {
  switch (env) {
    case "Production":
      return "border-[#EF4444]/35 bg-[#EF4444]/12 text-[#FCA5A5]";
    case "DMZ":
      return "border-[#F97316]/35 bg-[#F97316]/12 text-[#FDBA74]";
    case "Staging":
      return "border-[#EAB308]/35 bg-[#EAB308]/12 text-[#FDE047]";
    case "Internal":
      return "border-[#38BDF8]/35 bg-[#38BDF8]/12 text-[#7DD3FC]";
    default:
      return "border-[#3B82F6]/30 bg-[#3B82F6]/10 text-[#93C5FD]";
  }
}

const ASSET_CONTROL_OPTIONS: { key: string; label: string }[] = [
  { key: "waf_protected", label: "WAF Protected" },
  { key: "auth_required", label: "Auth Required" },
  { key: "network_segmented", label: "Network Segmented" },
];

export function AssetDetailDrawer({
  assetId,
  userRole,
  onClose,
  onChanged,
  onViewVulnerabilities,
  onExportReport,
}: AssetDetailDrawerProps) {
  const canEdit = userRole === "Admin" || userRole === "SecOps";
  const [detail, setDetail] = useState<AssetDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [savingTier, setSavingTier] = useState(false);
  const [projectDraft, setProjectDraft] = useState("");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<AssetDrawerTab>("overview");

  const [baseScanId, setBaseScanId] = useState<string>("");
  const [compareScanId, setCompareScanId] = useState<string>("");
  const [diffData, setDiffData] = useState<AssetDiff | null>(null);
  const [loadingDiff, setLoadingDiff] = useState(false);
  const [diffError, setDiffError] = useState<string | null>(null);

  const completedScans = useMemo(
    () => (detail?.recent_scans || []).filter((s) => s.status === "COMPLETED"),
    [detail]
  );

  const eolFlaggedTechs = useMemo(
    () =>
      (detail?.detected_technologies || []).filter(
        (t) => t.eol_status === "END_OF_LIFE" || t.eol_status === "APPROACHING_EOL"
      ),
    [detail]
  );

  const loadDetail = useCallback(async (id: string) => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const data = await fetchAssetDetail(id);
      setDetail(data);
      setProjectDraft(data.project_name || "");
    } catch (err: unknown) {
      const msg =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Could not load asset telemetry.";
      setErrorMsg(msg);
      setDetail(null);
    } finally {
      setLoading(false);
    }
  }, []);

  const loadDiff = useCallback(
    async (id: string, baseId?: string, compareId?: string) => {
      setLoadingDiff(true);
      setDiffError(null);
      try {
        const data = await fetchAssetDiff(id, {
          base_scan_id: baseId || undefined,
          compare_scan_id: compareId || undefined,
        });
        setDiffData(data);
        if (!baseId && data.base_scan) setBaseScanId(data.base_scan.id);
        if (!compareId && data.compare_scan) setCompareScanId(data.compare_scan.id);
      } catch (err: unknown) {
        const msg =
          (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
          "Could not compute attack surface diff.";
        setDiffError(msg);
      } finally {
        setLoadingDiff(false);
      }
    },
    []
  );

  useEffect(() => {
    if (!assetId) {
      setDetail(null);
      setErrorMsg(null);
      setActiveTab("overview");
      setDiffData(null);
      setBaseScanId("");
      setCompareScanId("");
      return;
    }
    setActiveTab("overview");
    setDiffData(null);
    setBaseScanId("");
    setCompareScanId("");
    loadDetail(assetId);
  }, [assetId, loadDetail]);

  useEffect(() => {
    if (activeTab === "diff" && assetId && !diffData && !loadingDiff) {
      loadDiff(assetId, baseScanId || undefined, compareScanId || undefined);
    }
  }, [activeTab, assetId, diffData, loadingDiff, baseScanId, compareScanId, loadDiff]);

  useEffect(() => {
    if (!assetId) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [assetId, onClose]);

  async function handleTierChange(newTier: number) {
    if (!detail) return;
    setSavingTier(true);
    setErrorMsg(null);
    try {
      const updated = await updateAsset(detail.id, { criticality_tier: newTier });
      await Promise.all([
        loadDetail(detail.id),
        onChanged(
          `Updated ${updated.hostname} to Tier ${newTier}; recalculated ${updated.recalculated_findings} finding(s).`
        ),
      ]);
    } catch (err: unknown) {
      const msg =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Failed to update criticality tier.";
      setErrorMsg(msg);
    } finally {
      setSavingTier(false);
    }
  }

  async function handleExposureChange(newExposure: "Internal" | "External") {
    if (!detail || !canEdit || savingTier) return;
    setSavingTier(true);
    setErrorMsg(null);
    try {
      const updated = await updateAsset(detail.id, { exposure: newExposure });
      await Promise.all([
        loadDetail(detail.id),
        onChanged(
          `Updated ${updated.hostname} exposure to ${newExposure}; recalculated ${updated.recalculated_findings} finding(s).`
        ),
      ]);
    } catch (err: unknown) {
      const msg =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Failed to update exposure level.";
      setErrorMsg(msg);
    } finally {
      setSavingTier(false);
    }
  }

  async function handleEnvironmentChange(newEnv: AssetEnvironment) {
    if (!detail || !canEdit || savingTier) return;
    setSavingTier(true);
    setErrorMsg(null);
    try {
      await updateAsset(detail.id, { environment: newEnv });
      await Promise.all([
        loadDetail(detail.id),
        onChanged(`Updated ${detail.hostname} environment to ${newEnv}.`),
      ]);
    } catch (err: unknown) {
      const msg =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Failed to update asset environment.";
      setErrorMsg(msg);
    } finally {
      setSavingTier(false);
    }
  }

  async function handleProjectSave() {
    if (!detail || !canEdit || savingTier) return;
    const normalized = projectDraft.trim() || null;
    if (normalized === (detail.project_name || null)) return;
    setSavingTier(true);
    setErrorMsg(null);
    try {
      await updateAsset(detail.id, { project_name: normalized });
      await Promise.all([
        loadDetail(detail.id),
        onChanged(
          normalized
            ? `Tagged ${detail.hostname} under project "${normalized}".`
            : `Cleared project tag on ${detail.hostname}.`
        ),
      ]);
    } catch (err: unknown) {
      const msg =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Failed to update project name.";
      setErrorMsg(msg);
    } finally {
      setSavingTier(false);
    }
  }

  async function handleToggleControl(controlKey: string) {
    if (!detail || !canEdit || savingTier) return;
    const current = detail.compensating_controls || [];
    const next = current.includes(controlKey)
      ? current.filter((c) => c !== controlKey)
      : [...current, controlKey];
    setSavingTier(true);
    setErrorMsg(null);
    try {
      const updated = await updateAsset(detail.id, { compensating_controls: next });
      await Promise.all([
        loadDetail(detail.id),
        onChanged(
          `Updated compensating controls on ${updated.hostname}; recalculated ${updated.recalculated_findings} finding(s).`
        ),
      ]);
    } catch (err: unknown) {
      const msg =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Failed to update compensating controls.";
      setErrorMsg(msg);
    } finally {
      setSavingTier(false);
    }
  }

  if (!assetId) return null;

  const AssetTypeIcon =
    detail?.asset_type === "Container"
      ? Box
      : detail?.asset_type === "Web App"
      ? Globe
      : Server;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-[#0B0F19]/75 backdrop-blur-xs"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={detail ? `Asset details for ${detail.hostname}` : "Asset details"}
        onClick={(e) => e.stopPropagation()}
        className="flex h-full w-full max-w-3xl flex-col overflow-y-auto overscroll-contain border-l border-[#1E293B] bg-[#172033]"
      >
        {/* Sticky Drawer Header */}
        <div className="sticky top-0 z-10 border-b border-[#1E293B] bg-[#172033]/95 px-6 py-4 backdrop-blur-sm">
          <div className="flex items-start justify-between gap-4">
            <div className="min-w-0">
              {detail ? (
                <>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="inline-flex items-center gap-1.5 rounded-md border border-[#3B82F6]/35 bg-[#3B82F6]/12 px-2 py-0.5 font-mono text-[11px] font-semibold text-[#93C5FD]">
                      <AssetTypeIcon className="h-3 w-3 shrink-0" />
                      {detail.asset_type}
                    </span>
                    <span
                      className={`rounded-md border px-2 py-0.5 font-mono text-[11px] ${
                        detail.exposure === "External"
                          ? "border-[#F97316]/35 bg-[#F97316]/12 text-[#FDBA74]"
                          : "border-[#1E293B] bg-[#0B0F19] text-[#94A3B8]"
                      }`}
                    >
                      {detail.exposure}
                    </span>
                    <span
                      className={`rounded-md border px-2 py-0.5 font-mono text-[11px] ${getEnvBadgeClass(
                        detail.environment
                      )}`}
                    >
                      {detail.environment || "Lab"}
                    </span>
                    {detail.project_name && (
                      <span className="rounded-md border border-[#1E293B] bg-[#0B0F19] px-2 py-0.5 font-mono text-[11px] text-[#93C5FD]">
                        {detail.project_name}
                      </span>
                    )}
                    <span className="font-mono text-[11px] text-[#64748B]">
                      Peak Risk {detail.findings_summary.peak_risk_score.toFixed(2)}
                    </span>
                  </div>
                  <h2 className="mt-2 truncate text-lg font-semibold text-[#F1F5F9]">
                    {detail.hostname}
                  </h2>
                </>
              ) : (
                <h2 className="text-base font-semibold text-[#F1F5F9]">Loading asset...</h2>
              )}
            </div>

            <button
              type="button"
              aria-label="Close asset drawer"
              onClick={onClose}
              className="rounded-lg border border-[#1E293B] bg-[#0B0F19] p-1.5 text-[#94A3B8] hover:text-[#F1F5F9] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6]"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          {detail && (
            <div className="mt-4 flex flex-wrap items-center gap-2.5">
              <div className="flex items-center gap-2">
                <label htmlFor="drawer-asset-tier" className="sr-only">
                  Criticality Tier
                </label>
                {canEdit ? (
                  <select
                    id="drawer-asset-tier"
                    disabled={savingTier}
                    value={detail.criticality_tier}
                    onChange={(e) => handleTierChange(Number(e.target.value))}
                    className="rounded-lg border border-[#1E293B] bg-[#0B0F19] px-2.5 py-1.5 text-xs font-medium text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none disabled:opacity-50"
                  >
                    {[1, 2, 3, 4, 5].map((t) => (
                      <option key={t} value={t}>
                        {TIER_OPTIONS[t]}
                      </option>
                    ))}
                  </select>
                ) : (
                  <span className="rounded-lg border border-[#1E293B] bg-[#0B0F19] px-2.5 py-1.5 font-mono text-xs text-[#F1F5F9]">
                    {TIER_OPTIONS[detail.criticality_tier]}
                  </span>
                )}
              </div>

              <div className="ml-auto flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    onClose();
                    onExportReport(detail.id);
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-1.5 text-xs font-medium text-[#F1F5F9] transition hover:border-[#3B82F6]/50 hover:bg-[#111827] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6]"
                >
                  <FileText className="h-3.5 w-3.5 shrink-0 text-[#3B82F6]" />
                  <span>Export PDF Report</span>
                </button>

                <button
                  type="button"
                  onClick={() => {
                    onClose();
                    onViewVulnerabilities(detail.id, detail.hostname);
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-[#3B82F6] px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-[#2563EB] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#93C5FD]"
                >
                  <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
                  <span>View Vulnerabilities</span>
                </button>
              </div>
            </div>
          )}

          {detail && (
            <div
              role="tablist"
              aria-label="Asset detail sections"
              className="mt-4 flex items-center gap-1 border-t border-[#1E293B] pt-3"
            >
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "overview"}
                onClick={() => setActiveTab("overview")}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6] ${
                  activeTab === "overview"
                    ? "bg-[#3B82F6]/15 text-[#93C5FD]"
                    : "text-[#94A3B8] hover:bg-[#111827] hover:text-[#F1F5F9]"
                }`}
              >
                <Cpu className="h-3.5 w-3.5 shrink-0" />
                <span>Overview &amp; Stack</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "diff"}
                onClick={() => setActiveTab("diff")}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6] ${
                  activeTab === "diff"
                    ? "bg-[#3B82F6]/15 text-[#93C5FD]"
                    : "text-[#94A3B8] hover:bg-[#111827] hover:text-[#F1F5F9]"
                }`}
              >
                <GitCompare className="h-3.5 w-3.5 shrink-0" />
                <span>Compare Scans (Diff)</span>
              </button>
            </div>
          )}
        </div>

        {/* Drawer Body */}
        <div className="flex-1 space-y-5 p-6">
          {errorMsg && (
            <div
              role="alert"
              className="rounded-lg border border-[#EF4444]/35 bg-[#EF4444]/12 px-4 py-2.5 text-xs text-[#FCA5A5]"
            >
              {errorMsg}
            </div>
          )}

          {loading && !detail ? (
            <div className="py-12 text-center text-sm text-[#94A3B8]">
              Loading asset metadata, technology stack, and scan telemetry...
            </div>
          ) : detail && activeTab === "diff" ? (
            <div className="space-y-4">
              {/* Scan Selector Bar */}
              <section className="rounded-xl border border-[#1E293B] bg-[#0B0F19] p-4">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <GitCompare className="h-4 w-4 text-[#3B82F6]" />
                    <h3 className="font-mono text-[11px] font-semibold uppercase tracking-[0.08em] text-[#94A3B8]">
                      Attack Surface Diff Comparison
                    </h3>
                  </div>
                  <span className="font-mono text-[10px] text-[#64748B]">
                    {completedScans.length} completed scan(s)
                  </span>
                </div>

                {completedScans.length < 2 ? (
                  <p className="mt-3 rounded-lg border border-dashed border-[#1E293B] bg-[#111827]/60 px-4 py-6 text-center text-xs text-[#94A3B8]">
                    Run or upload at least 2 completed scans on <strong>{detail.hostname}</strong>{" "}
                    to compare ports, upgraded technologies, and new/fixed CVEs.
                  </p>
                ) : (
                  <div className="mt-3 grid gap-3 sm:grid-cols-12">
                    <div className="sm:col-span-5">
                      <label
                        htmlFor="diff-base-scan"
                        className="block font-mono text-[10px] uppercase text-[#64748B]"
                      >
                        Base Scan (Before)
                      </label>
                      <select
                        id="diff-base-scan"
                        value={baseScanId}
                        onChange={(e) => {
                          const nextBase = e.target.value;
                          setBaseScanId(nextBase);
                          loadDiff(detail.id, nextBase, compareScanId || undefined);
                        }}
                        className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#111827] px-2.5 py-1.5 font-mono text-xs text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
                      >
                        {completedScans.map((s) => (
                          <option key={s.id} value={s.id}>
                            {s.scanner_type} · {formatUtcTimestamp(s.created_at)} ({s.total_findings})
                          </option>
                        ))}
                      </select>
                    </div>

                    <div className="sm:col-span-5">
                      <label
                        htmlFor="diff-compare-scan"
                        className="block font-mono text-[10px] uppercase text-[#64748B]"
                      >
                        Compare Scan (After)
                      </label>
                      <select
                        id="diff-compare-scan"
                        value={compareScanId}
                        onChange={(e) => {
                          const nextComp = e.target.value;
                          setCompareScanId(nextComp);
                          loadDiff(detail.id, baseScanId || undefined, nextComp);
                        }}
                        className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#111827] px-2.5 py-1.5 font-mono text-xs text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
                      >
                        {completedScans.map((s) => (
                          <option key={s.id} value={s.id}>
                            {s.scanner_type} · {formatUtcTimestamp(s.created_at)} ({s.total_findings})
                          </option>
                        ))}
                      </select>
                    </div>

                    <div className="flex items-end sm:col-span-2">
                      <button
                        type="button"
                        disabled={loadingDiff}
                        onClick={() =>
                          loadDiff(detail.id, baseScanId || undefined, compareScanId || undefined)
                        }
                        className="w-full rounded-lg bg-[#3B82F6] px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-[#2563EB] disabled:opacity-50"
                      >
                        {loadingDiff ? "..." : "Compare"}
                      </button>
                    </div>
                  </div>
                )}
              </section>

              {diffError && (
                <div
                  role="alert"
                  className="rounded-lg border border-[#EF4444]/35 bg-[#EF4444]/12 px-4 py-2.5 text-xs text-[#FCA5A5]"
                >
                  {diffError}
                </div>
              )}

              {loadingDiff && !diffData ? (
                <div className="py-10 text-center text-xs text-[#94A3B8]">
                  Computing attack surface delta...
                </div>
              ) : diffData && diffData.base_scan && diffData.compare_scan ? (
                <>
                  {/* Diff Summary Strip */}
                  <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                    <div className="rounded-lg border border-[#3B82F6]/30 bg-[#0B0F19] p-3 text-center">
                      <p className="font-mono text-[10px] uppercase text-[#94A3B8]">New Ports</p>
                      <p className="mt-1 font-mono text-lg font-semibold tabular-nums text-[#60A5FA]">
                        +{diffData.summary.new_ports_count}
                      </p>
                    </div>
                    <div className="rounded-lg border border-[#38BDF8]/30 bg-[#0B0F19] p-3 text-center">
                      <p className="font-mono text-[10px] uppercase text-[#94A3B8]">
                        Tech Changes
                      </p>
                      <p className="mt-1 font-mono text-lg font-semibold tabular-nums text-[#7DD3FC]">
                        {diffData.summary.new_technologies_count +
                          diffData.summary.upgraded_technologies_count}
                      </p>
                    </div>
                    <div className="rounded-lg border border-[#EF4444]/30 bg-[#0B0F19] p-3 text-center">
                      <p className="font-mono text-[10px] uppercase text-[#FCA5A5]">New CVEs</p>
                      <p className="mt-1 font-mono text-lg font-semibold tabular-nums text-[#FCA5A5]">
                        +{diffData.summary.new_cves_count}
                      </p>
                    </div>
                    <div className="rounded-lg border border-[#10B981]/30 bg-[#0B0F19] p-3 text-center">
                      <p className="font-mono text-[10px] uppercase text-[#6EE7B7]">Fixed CVEs</p>
                      <p className="mt-1 font-mono text-lg font-semibold tabular-nums text-[#6EE7B7]">
                        -{diffData.summary.fixed_cves_count}
                      </p>
                    </div>
                  </div>

                  {/* New Ports / Services */}
                  <section className="rounded-xl border border-[#1E293B] bg-[#0B0F19] p-4">
                    <h4 className="font-mono text-[11px] font-semibold uppercase tracking-[0.08em] text-[#94A3B8]">
                      New Ports / Services
                    </h4>
                    {diffData.new_ports.length === 0 && diffData.removed_ports.length === 0 ? (
                      <p className="mt-2 text-xs text-[#64748B]">
                        No port or service exposure changes between the selected scans.
                      </p>
                    ) : (
                      <div className="mt-2.5 flex flex-wrap gap-2">
                        {diffData.new_ports.map((p) => (
                          <span
                            key={`new-${p.label}`}
                            className="rounded border border-[#F97316]/40 bg-[#F97316]/12 px-2 py-0.5 font-mono text-xs text-[#FDBA74]"
                          >
                            + {p.label}
                          </span>
                        ))}
                        {diffData.removed_ports.map((p) => (
                          <span
                            key={`rem-${p.label}`}
                            className="rounded border border-[#10B981]/35 bg-[#10B981]/10 px-2 py-0.5 font-mono text-xs text-[#6EE7B7] line-through"
                          >
                            - {p.label}
                          </span>
                        ))}
                      </div>
                    )}
                  </section>

                  {/* New & Upgraded Technologies */}
                  <section className="rounded-xl border border-[#1E293B] bg-[#0B0F19] p-4">
                    <h4 className="font-mono text-[11px] font-semibold uppercase tracking-[0.08em] text-[#94A3B8]">
                      New &amp; Upgraded Technologies
                    </h4>
                    {diffData.new_technologies.length === 0 &&
                    diffData.upgraded_technologies.length === 0 ? (
                      <p className="mt-2 text-xs text-[#64748B]">
                        No new or version-changed technologies between the selected scans.
                      </p>
                    ) : (
                      <div className="mt-2.5 space-y-2">
                        {diffData.upgraded_technologies.map((u) => (
                          <div
                            key={`upg-${u.name}`}
                            className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#3B82F6]/30 bg-[#111827] px-3 py-2 text-xs"
                          >
                            <div className="flex items-center gap-2">
                              <span className="font-medium text-[#F1F5F9]">{u.name}</span>
                              <span className="font-mono text-[11px] text-[#94A3B8]">
                                {u.from_version || "unknown"} →{" "}
                                <strong className="text-[#93C5FD]">
                                  {u.to_version || "unknown"}
                                </strong>
                              </span>
                            </div>
                            {renderEolBadge(u)}
                          </div>
                        ))}
                        {diffData.new_technologies.map((t) => (
                          <div
                            key={`nt-${t.name}-${t.version || ""}`}
                            className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-2 text-xs"
                          >
                            <div className="flex items-center gap-2">
                              <span className="rounded bg-[#3B82F6]/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#93C5FD]">
                                NEW
                              </span>
                              <span className="font-medium text-[#F1F5F9]">{t.name}</span>
                              {t.version && (
                                <span className="font-mono text-[11px] text-[#7DD3FC]">
                                  {t.version}
                                </span>
                              )}
                            </div>
                            {renderEolBadge(t)}
                          </div>
                        ))}
                      </div>
                    )}
                  </section>

                  {/* New CVEs vs Fixed CVEs */}
                  <div className="grid gap-4 sm:grid-cols-2">
                    <section className="rounded-xl border border-[#EF4444]/30 bg-[#0B0F19] p-4">
                      <h4 className="font-mono text-[11px] font-semibold uppercase tracking-[0.08em] text-[#FCA5A5]">
                        New CVEs ({diffData.new_cves.length})
                      </h4>
                      {diffData.new_cves.length === 0 ? (
                        <p className="mt-2 text-xs text-[#64748B]">No new CVEs introduced.</p>
                      ) : (
                        <ul className="mt-2.5 space-y-2">
                          {diffData.new_cves.map((c) => (
                            <li
                              key={`new-cve-${c.cve_id}`}
                              className="rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-2 text-xs"
                            >
                              <div className="flex items-center justify-between gap-2 font-mono">
                                <span className="font-semibold text-[#FCA5A5]">{c.cve_id}</span>
                                <span className="text-[11px] text-[#94A3B8]">
                                  CVSS {c.cvss_base_score.toFixed(1)}
                                </span>
                              </div>
                              <p className="mt-0.5 truncate text-[11px] text-[#94A3B8]">
                                {c.title}
                              </p>
                            </li>
                          ))}
                        </ul>
                      )}
                    </section>

                    <section className="rounded-xl border border-[#10B981]/30 bg-[#0B0F19] p-4">
                      <h4 className="flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-[0.08em] text-[#6EE7B7]">
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        <span>Fixed / Disappeared CVEs ({diffData.fixed_cves.length})</span>
                      </h4>
                      {diffData.fixed_cves.length === 0 ? (
                        <p className="mt-2 text-xs text-[#64748B]">
                          No CVEs resolved between these scans.
                        </p>
                      ) : (
                        <ul className="mt-2.5 space-y-2">
                          {diffData.fixed_cves.map((c) => (
                            <li
                              key={`fix-cve-${c.cve_id}`}
                              className="rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-2 text-xs"
                            >
                              <div className="flex items-center justify-between gap-2 font-mono">
                                <span className="font-semibold text-[#6EE7B7] line-through">
                                  {c.cve_id}
                                </span>
                                <span className="text-[11px] text-[#64748B]">
                                  CVSS {c.cvss_base_score.toFixed(1)}
                                </span>
                              </div>
                              <p className="mt-0.5 truncate text-[11px] text-[#94A3B8]">
                                {c.title}
                              </p>
                            </li>
                          ))}
                        </ul>
                      )}
                    </section>
                  </div>
                </>
              ) : null}
            </div>
          ) : detail ? (
            <>
              {/* 1. Network & Identity Metadata Card */}
              <section className="rounded-xl border border-[#1E293B] bg-[#0B0F19] p-4">
                <div className="flex items-center gap-2">
                  <Network className="h-4 w-4 text-[#3B82F6]" />
                  <h3 className="font-mono text-[11px] font-semibold uppercase tracking-[0.08em] text-[#94A3B8]">
                    Network &amp; Identity Metadata
                  </h3>
                </div>

                <dl className="mt-3.5 grid gap-3 sm:grid-cols-2">
                  <div className="rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-2.5">
                    <dt className="font-mono text-[10px] uppercase tracking-[0.06em] text-[#64748B]">
                      IP Address
                    </dt>
                    <dd className="mt-1 font-mono text-xs text-[#F1F5F9]">
                      {detail.ip_address ? (
                        detail.ip_address
                      ) : (
                        <span className="inline-flex rounded border border-[#1E293B] bg-[#0B0F19] px-2 py-0.5 text-[11px] text-[#94A3B8]">
                          Container / No IP
                        </span>
                      )}
                    </dd>
                  </div>

                  <div className="rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-2.5">
                    <dt className="font-mono text-[10px] uppercase tracking-[0.06em] text-[#64748B]">
                      Hostname / Target URI
                    </dt>
                    <dd className="mt-1 truncate font-mono text-xs text-[#F1F5F9]" title={detail.hostname}>
                      {detail.hostname}
                    </dd>
                  </div>

                  <div className="rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-2.5">
                    <dt className="font-mono text-[10px] uppercase tracking-[0.06em] text-[#64748B]">
                      Environment
                    </dt>
                    <dd className="mt-1">
                      {canEdit ? (
                        <select
                          aria-label="Asset Environment"
                          disabled={savingTier}
                          value={(detail.environment as AssetEnvironment) || "Lab"}
                          onChange={(e) =>
                            handleEnvironmentChange(e.target.value as AssetEnvironment)
                          }
                          className="w-full rounded-md border border-[#1E293B] bg-[#0B0F19] px-2 py-1 font-mono text-xs text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none disabled:opacity-50"
                        >
                          {ASSET_ENVIRONMENTS.map((env) => (
                            <option key={env} value={env}>
                              {env}
                            </option>
                          ))}
                        </select>
                      ) : (
                        <span
                          className={`inline-flex rounded border px-2 py-0.5 font-mono text-[11px] ${getEnvBadgeClass(
                            detail.environment
                          )}`}
                        >
                          {detail.environment || "Lab"}
                        </span>
                      )}
                    </dd>
                  </div>

                  <div className="rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-2.5">
                    <dt className="font-mono text-[10px] uppercase tracking-[0.06em] text-[#64748B]">
                      Project / Business Unit
                    </dt>
                    <dd className="mt-1">
                      {canEdit ? (
                        <div className="flex items-center gap-1.5">
                          <input
                            type="text"
                            aria-label="Project Name"
                            value={projectDraft}
                            onChange={(e) => setProjectDraft(e.target.value)}
                            onKeyDown={(e) => {
                              if (e.key === "Enter") {
                                e.preventDefault();
                                handleProjectSave();
                              }
                            }}
                            placeholder="e.g. Payments Core"
                            className="min-w-0 flex-1 rounded-md border border-[#1E293B] bg-[#0B0F19] px-2 py-1 text-xs text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
                          />
                          <button
                            type="button"
                            disabled={
                              savingTier ||
                              (projectDraft.trim() || "") === (detail.project_name || "")
                            }
                            onClick={handleProjectSave}
                            className="shrink-0 rounded-md bg-[#3B82F6] px-2.5 py-1 text-[11px] font-semibold text-white transition hover:bg-[#2563EB] disabled:opacity-40"
                          >
                            Save
                          </button>
                        </div>
                      ) : (
                        <span className="text-xs text-[#F1F5F9]">
                          {detail.project_name || (
                            <span className="italic text-[#64748B]">Unassigned</span>
                          )}
                        </span>
                      )}
                    </dd>
                  </div>

                  <div className="rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-2.5">
                    <dt className="font-mono text-[10px] uppercase tracking-[0.06em] text-[#64748B]">
                      Operating System &amp; Version
                    </dt>
                    <dd className="mt-1 text-xs text-[#F1F5F9]">
                      {detail.operating_system || (
                        <span className="italic text-[#64748B]">Not detected</span>
                      )}
                    </dd>
                  </div>

                  <div className="rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-2.5">
                    <dt className="font-mono text-[10px] uppercase tracking-[0.06em] text-[#64748B]">
                      Exposure Level
                    </dt>
                    <dd className="mt-1 flex flex-wrap items-center gap-2 text-xs text-[#F1F5F9]">
                      {canEdit ? (
                        <select
                          aria-label="Exposure Level"
                          disabled={savingTier}
                          value={detail.exposure === "External" ? "External" : "Internal"}
                          onChange={(e) =>
                            handleExposureChange(e.target.value as "Internal" | "External")
                          }
                          className="rounded border border-[#1E293B] bg-[#0B0F19] px-2 py-0.5 font-mono text-[11px] text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none disabled:opacity-50"
                        >
                          <option value="Internal">Internal (1.00×)</option>
                          <option value="External">External (1.25×)</option>
                        </select>
                      ) : (
                        <span
                          className={`inline-flex rounded border px-2 py-0.5 font-mono text-[11px] ${
                            detail.exposure === "External"
                              ? "border-[#F97316]/35 bg-[#F97316]/12 text-[#FDBA74]"
                              : "border-[#38BDF8]/30 bg-[#38BDF8]/10 text-[#7DD3FC]"
                          }`}
                        >
                          {detail.exposure}
                        </span>
                      )}
                      {detail.owner_email && (
                        <span className="truncate font-mono text-[11px] text-[#64748B]">
                          · {detail.owner_email}
                        </span>
                      )}
                    </dd>
                  </div>

                  <div className="rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-2.5 sm:col-span-2">
                    <dt className="font-mono text-[10px] uppercase tracking-[0.06em] text-[#64748B]">
                      Compensating Controls (Reduces External Exposure, Floor 1.00×)
                    </dt>
                    <dd className="mt-1.5 flex flex-wrap gap-1.5">
                      {ASSET_CONTROL_OPTIONS.map((opt) => {
                        const active = (detail.compensating_controls || []).includes(opt.key);
                        return (
                          <button
                            key={opt.key}
                            type="button"
                            disabled={!canEdit || savingTier}
                            onClick={() => handleToggleControl(opt.key)}
                            className={`rounded-md border px-2 py-1 font-mono text-[10px] font-medium transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6] disabled:cursor-default ${
                              active
                                ? "border-[#10B981]/40 bg-[#10B981]/12 text-[#6EE7B7]"
                                : "border-[#1E293B] bg-[#0B0F19] text-[#64748B] hover:border-[#3B82F6]/40 hover:text-[#94A3B8]"
                            }`}
                          >
                            {active ? "✓ " : "+ "}
                            {opt.label}
                          </button>
                        );
                      })}
                    </dd>
                  </div>

                  <div className="rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-2.5">
                    <dt className="font-mono text-[10px] uppercase tracking-[0.06em] text-[#64748B]">
                      First Seen (UTC)
                    </dt>
                    <dd className="mt-1 font-mono text-xs tabular-nums text-[#94A3B8]">
                      {formatUtcTimestamp(detail.created_at)}
                    </dd>
                  </div>

                  <div className="rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-2.5">
                    <dt className="font-mono text-[10px] uppercase tracking-[0.06em] text-[#64748B]">
                      Last Scanned (UTC)
                    </dt>
                    <dd className="mt-1 font-mono text-xs tabular-nums text-[#94A3B8]">
                      {formatUtcTimestamp(detail.last_scanned_at)}
                    </dd>
                  </div>
                </dl>
              </section>

              {/* 2. Risk & Findings Summary */}
              <section className="rounded-xl border border-[#1E293B] bg-[#0B0F19] p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <ShieldAlert className="h-4 w-4 text-[#3B82F6]" />
                    <h3 className="font-mono text-[11px] font-semibold uppercase tracking-[0.08em] text-[#94A3B8]">
                      Risk &amp; Findings Summary
                    </h3>
                  </div>

                  <button
                    type="button"
                    onClick={() => {
                      onClose();
                      onViewVulnerabilities(detail.id, detail.hostname);
                    }}
                    className="inline-flex items-center gap-1 text-xs font-medium text-[#60A5FA] hover:text-[#93C5FD] focus-visible:outline-none focus-visible:underline"
                  >
                    <span>Open filtered findings</span>
                    <ArrowRight className="h-3.5 w-3.5" />
                  </button>
                </div>

                <div className="mt-3.5 grid grid-cols-3 gap-2.5 sm:grid-cols-6">
                  <div className="rounded-lg border border-[#1E293B] bg-[#111827] p-2.5 text-center">
                    <p className="font-mono text-[10px] uppercase text-[#64748B]">Total</p>
                    <p className="mt-1 font-mono text-base font-semibold tabular-nums text-[#F1F5F9]">
                      {detail.findings_summary.total}
                    </p>
                  </div>
                  <div className="rounded-lg border border-[#EF4444]/30 bg-[#EF4444]/10 p-2.5 text-center">
                    <p className="font-mono text-[10px] uppercase text-[#FCA5A5]">Critical</p>
                    <p className="mt-1 font-mono text-base font-semibold tabular-nums text-[#FCA5A5]">
                      {detail.findings_summary.critical}
                    </p>
                  </div>
                  <div className="rounded-lg border border-[#F97316]/30 bg-[#F97316]/10 p-2.5 text-center">
                    <p className="font-mono text-[10px] uppercase text-[#FDBA74]">High</p>
                    <p className="mt-1 font-mono text-base font-semibold tabular-nums text-[#FDBA74]">
                      {detail.findings_summary.high}
                    </p>
                  </div>
                  <div className="rounded-lg border border-[#EAB308]/30 bg-[#EAB308]/10 p-2.5 text-center">
                    <p className="font-mono text-[10px] uppercase text-[#FDE047]">Medium</p>
                    <p className="mt-1 font-mono text-base font-semibold tabular-nums text-[#FDE047]">
                      {detail.findings_summary.medium}
                    </p>
                  </div>
                  <div className="rounded-lg border border-[#38BDF8]/30 bg-[#38BDF8]/10 p-2.5 text-center">
                    <p className="font-mono text-[10px] uppercase text-[#7DD3FC]">Low</p>
                    <p className="mt-1 font-mono text-base font-semibold tabular-nums text-[#7DD3FC]">
                      {detail.findings_summary.low}
                    </p>
                  </div>
                  <div className="rounded-lg border border-[#3B82F6]/35 bg-[#3B82F6]/12 p-2.5 text-center">
                    <p className="font-mono text-[10px] uppercase text-[#93C5FD]">Peak Risk</p>
                    <p className="mt-1 font-mono text-base font-semibold tabular-nums text-[#93C5FD]">
                      {detail.findings_summary.peak_risk_score.toFixed(1)}
                    </p>
                  </div>
                </div>

                <div className="mt-2.5 flex flex-wrap items-center gap-3 font-mono text-[11px] text-[#64748B]">
                  <span>
                    Active Open:{" "}
                    <strong className="text-[#F1F5F9]">{detail.findings_summary.open_count}</strong>
                  </span>
                  <span>·</span>
                  <span>
                    Verified Remediated:{" "}
                    <strong className="text-[#6EE7B7]">
                      {detail.findings_summary.remediated_count}
                    </strong>
                  </span>
                </div>
              </section>

              {/* 3. Detected Technology Stack & Versions (Full Table) */}
              <section className="rounded-xl border border-[#1E293B] bg-[#0B0F19] p-4">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Cpu className="h-4 w-4 text-[#3B82F6]" />
                    <h3 className="font-mono text-[11px] font-semibold uppercase tracking-[0.08em] text-[#94A3B8]">
                      Detected Technology Stack &amp; Versions
                    </h3>
                  </div>
                  <span className="rounded-full border border-[#1E293B] bg-[#111827] px-2 py-0.5 font-mono text-[10px] tabular-nums text-[#94A3B8]">
                    {detail.detected_technologies.length} detected
                  </span>
                </div>

                {eolFlaggedTechs.length > 0 && (
                  <div className="mt-3 flex items-start gap-2.5 rounded-lg border border-[#EF4444]/35 bg-[#EF4444]/10 px-3.5 py-2.5 text-xs text-[#FCA5A5]">
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#EF4444]" />
                    <div>
                      <p className="font-semibold text-[#FCA5A5]">
                        End-of-Support / EOL Runtime Detected ({eolFlaggedTechs.length})
                      </p>
                      <p className="mt-0.5 text-[11px] text-[#F1F5F9]/85">
                        {eolFlaggedTechs
                          .map(
                            (t) =>
                              `${t.name} ${t.version || ""} (${t.eol_message || t.eol_status})`
                          )
                          .join(" · ")}
                      </p>
                    </div>
                  </div>
                )}

                {detail.detected_technologies.length === 0 ? (
                  <div className="mt-3 rounded-lg border border-dashed border-[#1E293B] bg-[#111827]/60 px-4 py-6 text-center text-xs text-[#94A3B8]">
                    No technology fingerprints recorded yet. Run a Nuclei, Nmap, Trivy, or OpenVAS
                    scan to populate.
                  </div>
                ) : (
                  <div className="mt-3 overflow-x-auto rounded-lg border border-[#1E293B] bg-[#111827]">
                    <table className="w-full border-collapse text-left text-xs">
                      <thead className="border-b border-[#1E293B] bg-[#172033] font-mono text-[10px] uppercase tracking-[0.05em] text-[#94A3B8]">
                        <tr>
                          <th className="px-3 py-2">Technology</th>
                          <th className="px-3 py-2">Version</th>
                          <th className="px-3 py-2">Support / EOL</th>
                          <th className="px-3 py-2">Category</th>
                          <th className="px-3 py-2">Source</th>
                          <th className="px-3 py-2">Evidence</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#1E293B]">
                        {detail.detected_technologies.map((tech, idx) => (
                          <tr key={`${tech.name}-${tech.version || "none"}-${idx}`}>
                            <td className="whitespace-nowrap px-3 py-2.5 font-medium text-[#F1F5F9]">
                              {tech.name}
                            </td>
                            <td className="whitespace-nowrap px-3 py-2.5 font-mono">
                              {tech.version ? (
                                <span className="rounded border border-[#3B82F6]/35 bg-[#3B82F6]/12 px-1.5 py-0.5 text-[11px] font-semibold text-[#93C5FD]">
                                  {tech.version}
                                </span>
                              ) : (
                                <span className="italic text-[#64748B]">Not disclosed</span>
                              )}
                            </td>
                            <td className="whitespace-nowrap px-3 py-2.5">
                              {renderEolBadge(tech)}
                            </td>
                            <td className="whitespace-nowrap px-3 py-2.5">
                              <span
                                className={`inline-flex rounded border px-1.5 py-0.5 font-mono text-[10px] ${getCategoryPillClass(
                                  tech.category
                                )}`}
                              >
                                {tech.category}
                              </span>
                            </td>
                            <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] text-[#94A3B8]">
                              {tech.source}
                            </td>
                            <td
                              className="max-w-[200px] truncate px-3 py-2.5 font-mono text-[11px] text-[#64748B]"
                              title={tech.evidence || ""}
                            >
                              {tech.evidence || "—"}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>

              {/* 4. Recent Scans for This Asset */}
              <section className="rounded-xl border border-[#1E293B] bg-[#0B0F19] p-4">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Activity className="h-4 w-4 text-[#3B82F6]" />
                    <h3 className="font-mono text-[11px] font-semibold uppercase tracking-[0.08em] text-[#94A3B8]">
                      Recent Scans for This Asset
                    </h3>
                  </div>
                  <span className="font-mono text-[10px] text-[#64748B]">
                    Latest {detail.recent_scans.length} run(s)
                  </span>
                </div>

                {detail.recent_scans.length === 0 ? (
                  <p className="mt-3 rounded-lg border border-dashed border-[#1E293B] bg-[#111827]/60 px-4 py-5 text-center text-xs text-[#64748B]">
                    No scan jobs recorded for this asset yet.
                  </p>
                ) : (
                  <div className="mt-3 space-y-2">
                    {detail.recent_scans.map((scan) => (
                      <div
                        key={scan.id}
                        className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#1E293B] bg-[#111827] px-3.5 py-2.5 text-xs"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-2">
                            <span className="rounded border border-[#3B82F6]/35 bg-[#3B82F6]/12 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#93C5FD]">
                              {scan.scanner_type}
                            </span>
                            <p
                              className="truncate font-mono text-xs text-[#F1F5F9]"
                              title={scan.original_filename}
                            >
                              {scan.original_filename}
                            </p>
                          </div>
                          <p className="mt-1 inline-flex items-center gap-1.5 font-mono text-[11px] text-[#64748B]">
                            <Clock className="h-3 w-3 shrink-0" />
                            <span>{formatUtcTimestamp(scan.created_at)}</span>
                          </p>
                        </div>

                        <div className="flex shrink-0 items-center gap-2.5 font-mono">
                          <span className="tabular-nums text-[11px] text-[#94A3B8]">
                            {scan.total_findings} finding(s)
                          </span>
                          <span
                            className={`rounded border px-2 py-0.5 text-[10px] font-semibold ${getScanStatusBadgeClass(
                              scan.status
                            )}`}
                          >
                            {scan.status}
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            </>
          ) : null}
        </div>
      </div>
    </div>
  );
}
