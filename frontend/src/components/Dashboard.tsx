import { useMemo, useState } from "react";
import {
  Activity,
  ArrowRight,
  Bot,
  Clock,
  Container,
  Download,
  Flame,
  Globe,
  Network,
  Play,
  Server,
  ShieldAlert,
} from "lucide-react";
import { Area, AreaChart, ResponsiveContainer } from "recharts";
import type {
  ActiveScannerType,
  AnalyticsCharts,
  AnalyticsSummary,
  Finding,
  ScanJob,
  ScannerCapabilities,
  SeverityLabel,
  SlaAlert,
} from "../types";

interface DashboardProps {
  summary: AnalyticsSummary | null;
  charts: AnalyticsCharts | null;
  slaAlerts: SlaAlert[];
  findings: Finding[];
  scanJobs: ScanJob[];
  capabilities: ScannerCapabilities | null;
  canRunScan: boolean;
  onStartScan: (scanner?: ActiveScannerType) => void;
  onDownloadReport: () => void;
  onInspectFinding: (findingId: string) => void;
  onOpenVulnerabilities: () => void;
}

type TimeframeOption = "7d" | "30d" | "all";

const SEVERITY_PILL: Record<SeverityLabel, string> = {
  Critical: "border-[#EF4444]/35 bg-[#EF4444]/12 text-[#FCA5A5]",
  High: "border-[#F97316]/35 bg-[#F97316]/12 text-[#FDBA74]",
  Medium: "border-[#EAB308]/35 bg-[#EAB308]/12 text-[#FDE047]",
  Low: "border-[#38BDF8]/35 bg-[#38BDF8]/12 text-[#7DD3FC]",
};

const STATUS_PILL: Record<string, string> = {
  OPEN: "border-[#EF4444]/30 bg-[#EF4444]/12 text-[#FCA5A5]",
  IN_PROGRESS: "border-[#F97316]/30 bg-[#F97316]/12 text-[#FDBA74]",
  UNDER_VERIFICATION: "border-[#38BDF8]/30 bg-[#38BDF8]/12 text-[#7DD3FC]",
  REMEDIATED: "border-[#10B981]/30 bg-[#10B981]/12 text-[#6EE7B7]",
  ACCEPTED_RISK: "border-[#64748B]/40 bg-[#172033] text-[#94A3B8]",
};

function formatStatusLabel(status: string): string {
  switch (status) {
    case "OPEN":
      return "Open";
    case "IN_PROGRESS":
      return "In Progress";
    case "UNDER_VERIFICATION":
      return "Under Review";
    case "REMEDIATED":
      return "Resolved";
    case "ACCEPTED_RISK":
      return "Accepted";
    default:
      return status;
  }
}

function formatRelativeTime(iso: string | null): string {
  if (!iso) return "Never run";
  const diffMs = Date.now() - new Date(iso).getTime();
  const mins = Math.max(0, Math.floor(diffMs / 60000));
  if (mins < 1) return "Just now";
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  return `${days}d ago`;
}

function MiniSparkline({
  data,
  stroke,
  gradId,
}: {
  data: { v: number }[];
  stroke: string;
  gradId: string;
}) {
  const safeData = data.length >= 2 ? data : [{ v: 0 }, { v: data[0]?.v ?? 0 }];
  return (
    <div className="h-10 w-20 shrink-0">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={safeData} margin={{ top: 4, right: 2, left: 2, bottom: 2 }}>
          <defs>
            <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor={stroke} stopOpacity={0.28} />
              <stop offset="100%" stopColor={stroke} stopOpacity={0} />
            </linearGradient>
          </defs>
          <Area
            type="monotone"
            dataKey="v"
            stroke={stroke}
            strokeWidth={1.75}
            fill={`url(#${gradId})`}
            isAnimationActive={false}
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

export function Dashboard({
  summary,
  charts,
  slaAlerts,
  findings,
  scanJobs,
  capabilities,
  canRunScan,
  onStartScan,
  onDownloadReport,
  onInspectFinding,
  onOpenVulnerabilities,
}: DashboardProps) {
  const [timeframe, setTimeframe] = useState<TimeframeOption>("30d");

  const s: AnalyticsSummary = summary ?? {
    total_findings: 0,
    open_findings: 0,
    critical_open: 0,
    high_open: 0,
    medium_open: 0,
    low_open: 0,
    kev_open: 0,
    sla_breached: 0,
    remediated_count: 0,
    accepted_risk_count: 0,
    average_risk_score: 0,
    total_assets: 0,
  };

  const cutoffMs = useMemo(() => {
    if (timeframe === "7d") return Date.now() - 7 * 24 * 3600 * 1000;
    if (timeframe === "30d") return Date.now() - 30 * 24 * 3600 * 1000;
    return 0;
  }, [timeframe]);

  const scopedFindings = useMemo(() => {
    if (cutoffMs === 0) return findings;
    const recent = findings.filter(
      (f) => new Date(f.last_seen_at || f.first_detected_at).getTime() >= cutoffMs
    );
    return recent.length > 0 ? recent : findings;
  }, [findings, cutoffMs]);

  const topPriorityFindings = useMemo(() => {
    return [...scopedFindings]
      .filter((f) => f.status !== "REMEDIATED" && f.status !== "ACCEPTED_RISK")
      .sort((a, b) => b.calculated_risk - a.calculated_risk)
      .slice(0, 8);
  }, [scopedFindings]);

  const affectedAssetCount = useMemo(() => {
    const ids = new Set(
      findings
        .filter((f) => f.status !== "REMEDIATED" && f.status !== "ACCEPTED_RISK")
        .map((f) => f.asset_id)
    );
    return ids.size || s.total_assets;
  }, [findings, s.total_assets]);

  const slaDueSoonOrBreached = useMemo(() => {
    const dueSoonCount = slaAlerts.filter((a) => a.hours_remaining <= 72).length;
    return Math.max(s.sla_breached, dueSoonCount);
  }, [slaAlerts, s.sla_breached]);

  const scanSeries = useMemo(() => {
    const activity = charts?.scan_activity ?? [];
    if (activity.length >= 2) {
      return activity.slice(-8).map((a) => ({ v: a.total_findings }));
    }
    return [
      { v: Math.max(0, s.low_open) },
      { v: Math.max(0, s.medium_open) },
      { v: Math.max(0, s.high_open) },
      { v: Math.max(0, s.critical_open) },
      { v: Math.max(0, s.open_findings) },
    ];
  }, [charts, s]);

  const severityTrend = useMemo(
    () => [
      { v: s.low_open },
      { v: s.medium_open },
      { v: s.high_open },
      { v: s.critical_open },
    ],
    [s]
  );

  const assetTrend = useMemo(() => {
    const assets = charts?.top_risky_assets ?? [];
    if (assets.length >= 2) {
      return assets.map((a) => ({ v: a.open_findings }));
    }
    return [{ v: 0 }, { v: affectedAssetCount }];
  }, [charts, affectedAssetCount]);

  const slaTrend = useMemo(() => {
    if (slaAlerts.length >= 2) {
      return slaAlerts.slice(0, 6).map((a) => ({ v: Math.round(a.calculated_risk) }));
    }
    return [{ v: 0 }, { v: slaDueSoonOrBreached }];
  }, [slaAlerts, slaDueSoonOrBreached]);

  const scannerCards = useMemo(() => {
    const defs: {
      type: ActiveScannerType;
      name: string;
      subtitle: string;
      icon: typeof Container;
      optIn?: boolean;
    }[] = [
      {
        type: "TRIVY",
        name: "Trivy",
        subtitle: "Container & SCA",
        icon: Container,
      },
      {
        type: "NUCLEI",
        name: "Nuclei",
        subtitle: "Web & API Templates",
        icon: Globe,
      },
      {
        type: "NMAP_VULNERS",
        name: "Nmap Vulners",
        subtitle: "Network & Services",
        icon: Network,
      },
      {
        type: "OPENVAS",
        name: "OpenVAS",
        subtitle: "Greenbone Infra & OS",
        icon: Server,
      },
      {
        type: "STRIX",
        name: "Strix (Opt-In)",
        subtitle: "Autonomous AI Pentest",
        icon: Bot,
        optIn: true,
      },
    ];

    return defs.map((def) => {
      const jobsForEngine = scanJobs.filter((j) => j.scanner_type === def.type);
      const latest = jobsForEngine[0] ?? null;
      const completedCount = jobsForEngine.filter((j) => j.status === "COMPLETED").length;
      const totalFindingsFound = jobsForEngine
        .filter((j) => j.status === "COMPLETED")
        .reduce((acc, j) => acc + j.total_findings, 0);

      let healthColor = "#64748B";
      let healthLabel = "Idle";
      if (latest?.status === "RUNNING" || latest?.status === "PROCESSING" || latest?.status === "QUEUED") {
        healthColor = "#3B82F6";
        healthLabel = "Running";
      } else if (def.type === "OPENVAS" && capabilities && !capabilities.openvas_reachable) {
        healthColor = "#EAB308";
        healthLabel = capabilities.openvas_enabled ? "Offline" : "Standby";
      } else if (latest?.status === "COMPLETED") {
        healthColor = "#10B981";
        healthLabel = "Healthy";
      } else if (latest?.status === "FAILED") {
        healthColor = "#EF4444";
        healthLabel = "Last Failed";
      } else if (def.type === "OPENVAS" && capabilities) {
        if (capabilities.openvas_reachable && capabilities.openvas_feeds_synced) {
          healthColor = "#10B981";
          healthLabel = "Ready";
        } else if (capabilities.openvas_reachable) {
          healthColor = "#EAB308";
          healthLabel = "Syncing";
        }
      } else if (def.optIn && capabilities) {
        if (capabilities.strix_enabled && capabilities.strix_llm_configured) {
          healthColor = "#10B981";
          healthLabel = "Ready";
        } else {
          healthColor = "#EAB308";
          healthLabel = capabilities.strix_enabled ? "Key Needed" : "Disabled";
        }
      }

      return {
        ...def,
        latest,
        completedCount,
        totalFindingsFound,
        healthColor,
        healthLabel,
      };
    });
  }, [scanJobs, capabilities]);

  return (
    <div className="space-y-6">
      {/* Executive Header */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[#1E293B] pb-5">
        <div>
          <p className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#3B82F6]">
            SECURITY POSTURE // EXECUTIVE OVERVIEW
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-[#F1F5F9]">
            Vulnerability Command Center
          </h1>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {/* Timeframe Selector */}
          <div
            role="group"
            aria-label="Timeframe"
            className="inline-flex items-center rounded-lg border border-[#1E293B] bg-[#111827] p-0.5"
          >
            {(
              [
                { id: "7d", label: "7D" },
                { id: "30d", label: "30D" },
                { id: "all", label: "All" },
              ] as { id: TimeframeOption; label: string }[]
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setTimeframe(opt.id)}
                className={`rounded-md px-2.5 py-1.5 font-mono text-[11px] font-medium transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6] ${
                  timeframe === opt.id
                    ? "bg-[#3B82F6]/15 text-[#93C5FD]"
                    : "text-[#94A3B8] hover:text-[#F1F5F9]"
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={onDownloadReport}
            className="inline-flex items-center gap-2 rounded-lg border border-[#1E293B] bg-[#111827] px-3.5 py-2 text-xs font-medium text-[#F1F5F9] transition hover:border-[#3B82F6]/50 hover:bg-[#172033] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6]"
          >
            <Download className="h-3.5 w-3.5 shrink-0 text-[#94A3B8]" />
            <span>Download Report</span>
          </button>

          {canRunScan && (
            <button
              type="button"
              onClick={() => onStartScan()}
              className="inline-flex items-center gap-2 rounded-lg bg-[#3B82F6] px-4 py-2 text-xs font-semibold text-white transition hover:bg-[#2563EB] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#93C5FD]"
            >
              <Play className="h-3.5 w-3.5 shrink-0" />
              <span>Start a Scan</span>
            </button>
          )}
        </div>
      </div>

      {/* Top KPI Row (4 flat cards with subtle trend sparklines) */}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-xl border border-[#1E293B] bg-[#111827] p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[#94A3B8]">Open Vulnerabilities</span>
            <ShieldAlert className="h-4 w-4 text-[#3B82F6]" />
          </div>
          <div className="mt-3 flex items-end justify-between gap-2">
            <div>
              <p className="tabular-nums text-3xl font-semibold tracking-tight text-[#F1F5F9]">
                {s.open_findings}
              </p>
              <p className="mt-1 font-mono text-[11px] tabular-nums text-[#64748B]">
                {s.critical_open} Crit · {s.high_open} High · Avg {s.average_risk_score.toFixed(1)}
              </p>
            </div>
            <MiniSparkline data={scanSeries} stroke="#3B82F6" gradId="spark-open" />
          </div>
        </div>

        <div className="rounded-xl border border-[#1E293B] bg-[#111827] p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[#94A3B8]">Exploitable / KEV</span>
            <Flame className="h-4 w-4 text-[#EF4444]" />
          </div>
          <div className="mt-3 flex items-end justify-between gap-2">
            <div>
              <p className="tabular-nums text-3xl font-semibold tracking-tight text-[#F1F5F9]">
                {s.kev_open}
              </p>
              <p className="mt-1 font-mono text-[11px] text-[#64748B]">
                CISA KEV · 1.5× Risk Weight
              </p>
            </div>
            <MiniSparkline data={severityTrend} stroke="#EF4444" gradId="spark-kev" />
          </div>
        </div>

        <div className="rounded-xl border border-[#1E293B] bg-[#111827] p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[#94A3B8]">Assets Affected</span>
            <Server className="h-4 w-4 text-[#38BDF8]" />
          </div>
          <div className="mt-3 flex items-end justify-between gap-2">
            <div>
              <p className="tabular-nums text-3xl font-semibold tracking-tight text-[#F1F5F9]">
                {affectedAssetCount}
                <span className="ml-1 text-sm font-normal text-[#64748B]">/ {s.total_assets}</span>
              </p>
              <p className="mt-1 font-mono text-[11px] text-[#64748B]">
                {s.remediated_count} Verified Resolved
              </p>
            </div>
            <MiniSparkline data={assetTrend} stroke="#38BDF8" gradId="spark-assets" />
          </div>
        </div>

        <div className="rounded-xl border border-[#1E293B] bg-[#111827] p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[#94A3B8]">SLA Due Soon / Breached</span>
            <Clock className="h-4 w-4 text-[#F97316]" />
          </div>
          <div className="mt-3 flex items-end justify-between gap-2">
            <div>
              <p className="tabular-nums text-3xl font-semibold tracking-tight text-[#F1F5F9]">
                {slaDueSoonOrBreached}
              </p>
              <p className="mt-1 font-mono text-[11px] tabular-nums text-[#64748B]">
                {s.sla_breached} Breached · 48h–90d Policy
              </p>
            </div>
            <MiniSparkline data={slaTrend} stroke="#F97316" gradId="spark-sla" />
          </div>
        </div>
      </div>

      {/* Main 2-Column Executive Grid (Left 2/3, Right 1/3) */}
      <div className="grid gap-6 lg:grid-cols-12">
        {/* Left (2/3): Top Priority Findings */}
        <section className="flex flex-col rounded-xl border border-[#1E293B] bg-[#111827] lg:col-span-8">
          <div className="flex items-center justify-between gap-3 border-b border-[#1E293B] px-5 py-4">
            <div>
              <h2 className="text-sm font-semibold text-[#F1F5F9]">Top Priority Findings</h2>
              <p className="mt-0.5 text-xs text-[#94A3B8]">
                Highest contextual risk exposures ranked by CVSS × Asset Tier × Threat Intel
              </p>
            </div>
            <button
              type="button"
              onClick={onOpenVulnerabilities}
              className="inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium text-[#60A5FA] transition hover:bg-[#3B82F6]/12 hover:text-[#93C5FD] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6]"
            >
              <span>View all</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>

          {topPriorityFindings.length === 0 ? (
            <div className="flex flex-1 flex-col items-center justify-center px-6 py-14 text-center">
              <Activity className="h-7 w-7 text-[#64748B]" />
              <p className="mt-2.5 text-sm font-medium text-[#F1F5F9]">No open findings</p>
              <p className="mt-1 text-xs text-[#94A3B8]">
                Start a Trivy, Nuclei, Nmap, or Strix scan to populate prioritized risks.
              </p>
            </div>
          ) : (
            <div className="divide-y divide-[#1E293B]">
              {topPriorityFindings.map((f) => (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => onInspectFinding(f.id)}
                  className="flex w-full items-center justify-between gap-4 px-5 py-3.5 text-left transition hover:bg-[#172033] focus-visible:bg-[#172033] focus-visible:outline-none"
                >
                  <div className="flex min-w-0 items-center gap-3.5">
                    <span
                      className={`inline-flex w-14 shrink-0 items-center justify-center rounded-md border px-2 py-1 font-mono text-xs font-semibold tabular-nums ${
                        SEVERITY_PILL[f.severity_label]
                      }`}
                    >
                      {f.calculated_risk.toFixed(1)}
                    </span>

                    <div className="min-w-0">
                      <p className="truncate text-sm font-medium text-[#F1F5F9]">
                        {f.vulnerability.title}
                      </p>
                      <div className="mt-0.5 flex flex-wrap items-center gap-2 font-mono text-[11px] text-[#94A3B8]">
                        <span className="text-[#60A5FA]">{f.vulnerability.cve_id}</span>
                        {f.cwe_id && (
                          <>
                            <span className="text-[#64748B]">·</span>
                            <span>{f.cwe_id}</span>
                          </>
                        )}
                        <span className="text-[#64748B]">·</span>
                        <span className="truncate">{f.asset.hostname}</span>
                      </div>
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-2.5">
                    <span className="hidden rounded border border-[#1E293B] bg-[#0B0F19] px-2 py-0.5 font-mono text-[10px] text-[#94A3B8] sm:inline-block">
                      {f.scanner_type}
                    </span>
                    <span
                      className={`rounded-md border px-2 py-0.5 font-mono text-[11px] font-medium ${
                        STATUS_PILL[f.status] || STATUS_PILL.OPEN
                      }`}
                    >
                      {formatStatusLabel(f.status)}
                    </span>
                  </div>
                </button>
              ))}
            </div>
          )}
        </section>

        {/* Right (1/3): Scanner Freshness & Health */}
        <section className="flex flex-col rounded-xl border border-[#1E293B] bg-[#111827] lg:col-span-4">
          <div className="border-b border-[#1E293B] px-5 py-4">
            <h2 className="text-sm font-semibold text-[#F1F5F9]">Scanner Freshness &amp; Health</h2>
            <p className="mt-0.5 text-xs text-[#94A3B8]">
              Last execution telemetry across integrated engines
            </p>
          </div>

          <div className="space-y-3 p-4">
            {scannerCards.map((sc) => {
              const Icon = sc.icon;
              return (
                <div
                  key={sc.type}
                  className="rounded-lg border border-[#1E293B] bg-[#0B0F19] p-3.5 transition hover:border-[#3B82F6]/40"
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex min-w-0 items-center gap-2.5">
                      <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[#1E293B] bg-[#111827] text-[#3B82F6]">
                        <Icon className="h-4 w-4" />
                      </div>
                      <div className="min-w-0">
                        <p className="truncate text-xs font-semibold text-[#F1F5F9]">{sc.name}</p>
                        <p className="truncate text-[11px] text-[#64748B]">{sc.subtitle}</p>
                      </div>
                    </div>

                    <span className="inline-flex shrink-0 items-center gap-1.5 rounded-full border border-[#1E293B] bg-[#111827] px-2 py-0.5 font-mono text-[10px] text-[#94A3B8]">
                      <span
                        className="h-1.5 w-1.5 rounded-full"
                        style={{ backgroundColor: sc.healthColor }}
                      />
                      {sc.healthLabel}
                    </span>
                  </div>

                  <div className="mt-3 flex items-center justify-between border-t border-[#1E293B] pt-2.5 font-mono text-[11px]">
                    <span className="text-[#64748B]">
                      {formatRelativeTime(sc.latest?.created_at ?? null)}
                    </span>
                    <div className="flex items-center gap-3">
                      <span className="tabular-nums text-[#94A3B8]">
                        {sc.latest ? `${sc.latest.total_findings} found` : `${totalSafe(sc.totalFindingsFound)} found`}
                      </span>
                      {canRunScan && (
                        <button
                          type="button"
                          onClick={() => onStartScan(sc.type)}
                          className="text-[#60A5FA] hover:text-[#93C5FD] focus-visible:outline-none focus-visible:underline"
                        >
                          Run
                        </button>
                      )}
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      </div>
    </div>
  );
}

function totalSafe(n: number): number {
  return Number.isFinite(n) ? n : 0;
}
