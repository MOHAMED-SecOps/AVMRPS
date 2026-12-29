import { useMemo, useState, type FormEvent } from "react";
import { ChevronRight, Cpu, Plus, Search, Server, Trash2 } from "lucide-react";
import type { Asset, AssetEnvironment, UserRole } from "../types";
import { createAsset, deleteAsset, updateAsset } from "../services/api";
import { AssetDetailDrawer } from "./AssetDetailDrawer";

const ASSET_ENVIRONMENTS: AssetEnvironment[] = [
  "Production",
  "Staging",
  "DMZ",
  "Internal",
  "Lab",
];

function getEnvPillClass(env?: string): string {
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

interface AssetListProps {
  assets: Asset[];
  userRole: UserRole;
  onChanged: (notice?: string) => Promise<void>;
  onViewVulnerabilities: (assetId: string, hostname: string) => void;
  onExportReport: (assetId: string) => void;
}

const TIER_WEIGHT_MAP: Record<number, string> = {
  1: "Tier 1 · Low (1.00×)",
  2: "Tier 2 · Internal (1.25×)",
  3: "Tier 3 · Standard (1.50×)",
  4: "Tier 4 · High (1.75×)",
  5: "Tier 5 · Crown Jewel (2.00×)",
};

export function AssetList({
  assets,
  userRole,
  onChanged,
  onViewVulnerabilities,
  onExportReport,
}: AssetListProps) {
  const canEdit = userRole === "Admin" || userRole === "SecOps";
  const canDelete = userRole === "Admin";

  const [selectedAssetId, setSelectedAssetId] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [tierFilter, setTierFilter] = useState<string>("");
  const [envFilter, setEnvFilter] = useState<string>("");
  const [projectFilter, setProjectFilter] = useState<string>("");
  const [showAddForm, setShowAddForm] = useState(false);

  const [hostname, setHostname] = useState("");
  const [ipAddress, setIpAddress] = useState("");
  const [operatingSystem, setOperatingSystem] = useState("");
  const [tier, setTier] = useState(3);
  const [environment, setEnvironment] = useState<AssetEnvironment>("Lab");
  const [projectName, setProjectName] = useState("");
  const [ownerEmail, setOwnerEmail] = useState("");
  const [busyId, setBusyId] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const availableProjects = useMemo(() => {
    const set = new Set<string>();
    for (const a of assets) {
      if (a.project_name && a.project_name.trim()) set.add(a.project_name.trim());
    }
    return Array.from(set).sort((a, b) => a.localeCompare(b));
  }, [assets]);

  const filtered = assets.filter((a) => {
    const q = search.trim().toLowerCase();
    const matchesSearch =
      !q ||
      a.hostname.toLowerCase().includes(q) ||
      (a.ip_address || "").toLowerCase().includes(q) ||
      (a.operating_system || "").toLowerCase().includes(q) ||
      (a.project_name || "").toLowerCase().includes(q) ||
      (a.environment || "").toLowerCase().includes(q) ||
      (a.detected_technologies || []).some(
        (t) =>
          t.name.toLowerCase().includes(q) ||
          (t.version || "").toLowerCase().includes(q) ||
          t.category.toLowerCase().includes(q)
      );
    const matchesTier = !tierFilter || a.criticality_tier === Number(tierFilter);
    const matchesEnv =
      !envFilter || (a.environment || "Lab").toLowerCase() === envFilter.toLowerCase();
    const matchesProject =
      !projectFilter ||
      (a.project_name || "").toLowerCase() === projectFilter.toLowerCase();
    return matchesSearch && matchesTier && matchesEnv && matchesProject;
  });

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    if (!hostname.trim()) {
      setErrorMsg("Hostname is required.");
      return;
    }
    try {
      await createAsset({
        hostname: hostname.trim(),
        ip_address: ipAddress.trim() || null,
        operating_system: operatingSystem.trim() || null,
        criticality_tier: tier,
        environment,
        project_name: projectName.trim() || null,
        owner_email: ownerEmail.trim() || null,
      });
      setHostname("");
      setIpAddress("");
      setOperatingSystem("");
      setTier(3);
      setEnvironment("Lab");
      setProjectName("");
      setOwnerEmail("");
      setShowAddForm(false);
      await onChanged("Asset registered in inventory.");
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Failed to create asset.";
      setErrorMsg(detail);
    }
  }

  async function handleTierChange(assetId: string, newTier: number) {
    setBusyId(assetId);
    setErrorMsg(null);
    try {
      const updated = await updateAsset(assetId, { criticality_tier: newTier });
      await onChanged(
        `Updated ${updated.hostname} to Tier ${newTier}; recalculated ${updated.recalculated_findings} finding(s).`
      );
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Failed to update asset tier.";
      setErrorMsg(detail);
    } finally {
      setBusyId(null);
    }
  }

  async function handleDelete(asset: Asset) {
    setBusyId(asset.id);
    setErrorMsg(null);
    try {
      await deleteAsset(asset.id);
      if (selectedAssetId === asset.id) {
        setSelectedAssetId(null);
      }
      await onChanged(`Removed asset ${asset.hostname}.`);
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Failed to delete asset.";
      setErrorMsg(detail);
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-[#1E293B] pb-5">
        <div>
          <p className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#3B82F6]">
            INVENTORY // CRITICALITY WEIGHTS
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-[#F1F5F9]">
            Assets
          </h1>
          <p className="mt-1 text-xs text-[#94A3B8]">
            Adjusting an asset tier immediately recalculates risk scores and SLA deadlines for open findings.
          </p>
        </div>

        {canEdit && (
          <button
            type="button"
            onClick={() => setShowAddForm((prev) => !prev)}
            className="inline-flex items-center gap-2 rounded-lg bg-[#3B82F6] px-4 py-2 text-xs font-semibold text-white transition hover:bg-[#2563EB] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#93C5FD]"
          >
            <Plus className="h-4 w-4 shrink-0" />
            <span>{showAddForm ? "Close Form" : "Register Asset"}</span>
          </button>
        )}
      </div>

      {errorMsg && (
        <div
          role="alert"
          className="rounded-lg border border-[#EF4444]/35 bg-[#EF4444]/12 px-4 py-3 text-xs text-[#FCA5A5]"
        >
          {errorMsg}
        </div>
      )}

      {showAddForm && canEdit && (
        <form
          onSubmit={handleCreate}
          className="grid gap-4 rounded-xl border border-[#3B82F6]/35 bg-[#111827] p-5 sm:grid-cols-2 lg:grid-cols-5"
        >
          <div>
            <label htmlFor="asset-hostname" className="block text-xs font-medium text-[#F1F5F9]">
              Hostname / Image
            </label>
            <input
              id="asset-hostname"
              type="text"
              required
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
              placeholder="payments-api.internal"
              className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-base text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none sm:text-sm"
            />
          </div>

          <div>
            <label htmlFor="asset-ip" className="block text-xs font-medium text-[#F1F5F9]">
              IP Address (optional)
            </label>
            <input
              id="asset-ip"
              type="text"
              value={ipAddress}
              onChange={(e) => setIpAddress(e.target.value)}
              placeholder="10.10.1.10"
              className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 font-mono text-base text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none sm:text-sm"
            />
          </div>

          <div>
            <label htmlFor="asset-os" className="block text-xs font-medium text-[#F1F5F9]">
              Operating System
            </label>
            <input
              id="asset-os"
              type="text"
              value={operatingSystem}
              onChange={(e) => setOperatingSystem(e.target.value)}
              placeholder="Ubuntu 22.04 LTS"
              className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-base text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none sm:text-sm"
            />
          </div>

          <div>
            <label htmlFor="asset-tier" className="block text-xs font-medium text-[#F1F5F9]">
              Criticality Tier
            </label>
            <select
              id="asset-tier"
              value={tier}
              onChange={(e) => setTier(Number(e.target.value))}
              className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-base text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none sm:text-sm"
            >
              {[1, 2, 3, 4, 5].map((t) => (
                <option key={t} value={t}>
                  {TIER_WEIGHT_MAP[t]}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="asset-env" className="block text-xs font-medium text-[#F1F5F9]">
              Environment
            </label>
            <select
              id="asset-env"
              value={environment}
              onChange={(e) => setEnvironment(e.target.value as AssetEnvironment)}
              className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-base text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none sm:text-sm"
            >
              {ASSET_ENVIRONMENTS.map((env) => (
                <option key={env} value={env}>
                  {env}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="asset-project" className="block text-xs font-medium text-[#F1F5F9]">
              Project Name (optional)
            </label>
            <input
              id="asset-project"
              type="text"
              value={projectName}
              onChange={(e) => setProjectName(e.target.value)}
              placeholder="Payments Core"
              className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-base text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none sm:text-sm"
            />
          </div>

          <div className="flex items-end gap-2">
            <div className="min-w-0 flex-1">
              <label htmlFor="asset-owner" className="block text-xs font-medium text-[#F1F5F9]">
                Owner Email
              </label>
              <input
                id="asset-owner"
                type="email"
                value={ownerEmail}
                onChange={(e) => setOwnerEmail(e.target.value)}
                placeholder="platform@acme.local"
                className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-base text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none sm:text-sm"
              />
            </div>
            <button
              type="submit"
              className="shrink-0 rounded-lg bg-[#3B82F6] px-4 py-2 text-xs font-semibold text-white hover:bg-[#2563EB] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#93C5FD]"
            >
              Save
            </button>
          </div>
        </form>
      )}

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-[#1E293B] bg-[#111827] p-3">
        <div className="relative min-w-[220px] flex-1">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-[#64748B]" />
          <label htmlFor="asset-search" className="sr-only">
            Search assets
          </label>
          <input
            id="asset-search"
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by hostname, IP, OS, or detected technology (e.g. Nginx, Flask, OpenSSL)..."
            className="w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] py-2 pl-9 pr-3 text-base text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none sm:text-sm"
          />
        </div>

        <label htmlFor="asset-tier-filter" className="sr-only">
          Filter by tier
        </label>
        <select
          id="asset-tier-filter"
          value={tierFilter}
          onChange={(e) => setTierFilter(e.target.value)}
          className="rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-xs font-medium text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
        >
          <option value="">All Tiers</option>
          {[5, 4, 3, 2, 1].map((t) => (
            <option key={t} value={t}>
              Tier {t}
            </option>
          ))}
        </select>

        <label htmlFor="asset-env-filter" className="sr-only">
          Filter by environment
        </label>
        <select
          id="asset-env-filter"
          value={envFilter}
          onChange={(e) => setEnvFilter(e.target.value)}
          className="rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-xs font-medium text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
        >
          <option value="">All Environments</option>
          {ASSET_ENVIRONMENTS.map((env) => (
            <option key={env} value={env}>
              {env}
            </option>
          ))}
        </select>

        {availableProjects.length > 0 && (
          <>
            <label htmlFor="asset-project-filter" className="sr-only">
              Filter by project
            </label>
            <select
              id="asset-project-filter"
              value={projectFilter}
              onChange={(e) => setProjectFilter(e.target.value)}
              className="rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-xs font-medium text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
            >
              <option value="">All Projects</option>
              {availableProjects.map((proj) => (
                <option key={proj} value={proj}>
                  {proj}
                </option>
              ))}
            </select>
          </>
        )}
      </div>

      {/* Table */}
      <div className="overflow-x-auto rounded-xl border border-[#1E293B] bg-[#111827]">
        <table className="w-full border-collapse text-left text-sm">
          <thead className="border-b border-[#1E293B] bg-[#172033] font-mono text-[11px] uppercase tracking-[0.06em] text-[#94A3B8]">
            <tr>
              <th className="px-4 py-3">Asset</th>
              <th className="px-4 py-3">IP Address</th>
              <th className="px-4 py-3">OS &amp; Technology Stack</th>
              <th className="px-4 py-3">Criticality Tier</th>
              <th className="px-4 py-3 text-right">Open</th>
              <th className="px-4 py-3 text-right">Max Risk</th>
              {canDelete && <th className="px-4 py-3 text-right">Actions</th>}
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1E293B]">
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={canDelete ? 7 : 6} className="px-4 py-10 text-center text-[#64748B]">
                  No assets match the current filter. Run a scan or register an asset above.
                </td>
              </tr>
            ) : (
              filtered.map((asset) => (
                <tr
                  key={asset.id}
                  tabIndex={0}
                  onClick={() => setSelectedAssetId(asset.id)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      setSelectedAssetId(asset.id);
                    }
                  }}
                  className="cursor-pointer transition hover:bg-[#172033] focus-visible:bg-[#172033] focus-visible:outline-none"
                >
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2.5">
                      <Server className="h-4 w-4 shrink-0 text-[#3B82F6]" />
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-1.5">
                          <p className="truncate font-medium text-[#F1F5F9]">{asset.hostname}</p>
                          <ChevronRight className="h-3.5 w-3.5 shrink-0 text-[#64748B]" />
                        </div>
                        <div className="mt-1 flex flex-wrap items-center gap-1.5">
                          <span
                            className={`inline-flex rounded border px-1.5 py-0.5 font-mono text-[10px] ${getEnvPillClass(
                              asset.environment
                            )}`}
                          >
                            {asset.environment || "Lab"}
                          </span>
                          {asset.project_name && (
                            <span className="inline-flex rounded border border-[#1E293B] bg-[#0B0F19] px-1.5 py-0.5 font-mono text-[10px] text-[#93C5FD]">
                              {asset.project_name}
                            </span>
                          )}
                          {asset.owner_email && (
                            <span className="truncate text-[11px] text-[#64748B]">
                              {asset.owner_email}
                            </span>
                          )}
                        </div>
                      </div>
                    </div>
                  </td>
                  <td className="px-4 py-3 font-mono text-xs tabular-nums text-[#94A3B8]">
                    {asset.ip_address ? (
                      asset.ip_address
                    ) : (
                      <span className="rounded border border-[#1E293B] bg-[#0B0F19] px-2 py-0.5 text-[11px] text-[#94A3B8]">
                        Container / No IP
                      </span>
                    )}
                  </td>
                  <td className="max-w-[300px] px-4 py-3 text-xs text-[#94A3B8]">
                    <div>{asset.operating_system || "—"}</div>
                    {asset.detected_technologies && asset.detected_technologies.length > 0 && (
                      <div className="mt-1.5 flex flex-wrap items-center gap-1">
                        {asset.detected_technologies.slice(0, 5).map((tech) => (
                          <span
                            key={`${tech.name}-${tech.version || ""}`}
                            title={`${tech.category} · ${tech.source} (${tech.confidence})${tech.evidence ? ` — ${tech.evidence}` : ""}`}
                            className="inline-flex items-center gap-1 rounded border border-[#3B82F6]/30 bg-[#3B82F6]/10 px-1.5 py-0.5 font-mono text-[10px] text-[#F1F5F9]"
                          >
                            <Cpu className="h-2.5 w-2.5 shrink-0 text-[#3B82F6]" />
                            <span>{tech.name}</span>
                            {tech.version && (
                              <span className="text-[#93C5FD]">{tech.version}</span>
                            )}
                          </span>
                        ))}
                        {asset.detected_technologies.length > 5 && (
                          <span className="rounded border border-[#1E293B] bg-[#0B0F19] px-1.5 py-0.5 font-mono text-[10px] text-[#64748B]">
                            +{asset.detected_technologies.length - 5} more
                          </span>
                        )}
                      </div>
                    )}
                  </td>
                  <td
                    className="px-4 py-3"
                    onClick={(e) => e.stopPropagation()}
                    onKeyDown={(e) => e.stopPropagation()}
                  >
                    {canEdit ? (
                      <select
                        aria-label={`Criticality tier for ${asset.hostname}`}
                        disabled={busyId === asset.id}
                        value={asset.criticality_tier}
                        onClick={(e) => e.stopPropagation()}
                        onChange={(e) => {
                          e.stopPropagation();
                          handleTierChange(asset.id, Number(e.target.value));
                        }}
                        className="rounded-lg border border-[#1E293B] bg-[#0B0F19] px-2.5 py-1.5 text-xs text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none disabled:opacity-50"
                      >
                        {[1, 2, 3, 4, 5].map((t) => (
                          <option key={t} value={t}>
                            {TIER_WEIGHT_MAP[t]}
                          </option>
                        ))}
                      </select>
                    ) : (
                      <span className="font-mono text-xs text-[#F1F5F9]">
                        {TIER_WEIGHT_MAP[asset.criticality_tier]}
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-right tabular-nums">
                    <span className="font-mono text-xs text-[#F1F5F9]">
                      {asset.open_findings_count}
                    </span>
                    {asset.critical_count > 0 && (
                      <span className="ml-2 rounded border border-[#EF4444]/35 bg-[#EF4444]/12 px-1.5 py-0.5 font-mono text-[10px] text-[#FCA5A5]">
                        {asset.critical_count} crit
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-right font-mono text-xs font-semibold tabular-nums text-[#60A5FA]">
                    {asset.max_risk_score.toFixed(2)}
                  </td>
                  {canDelete && (
                    <td
                      className="px-4 py-3 text-right"
                      onClick={(e) => e.stopPropagation()}
                      onKeyDown={(e) => e.stopPropagation()}
                    >
                      <button
                        type="button"
                        aria-label={`Delete ${asset.hostname}`}
                        disabled={busyId === asset.id}
                        onClick={(e) => {
                          e.stopPropagation();
                          handleDelete(asset);
                        }}
                        className="rounded-lg p-1.5 text-[#94A3B8] transition hover:bg-[#EF4444]/12 hover:text-[#FCA5A5] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#EF4444] disabled:opacity-40"
                      >
                        <Trash2 className="h-4 w-4" />
                      </button>
                    </td>
                  )}
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      <AssetDetailDrawer
        assetId={selectedAssetId}
        userRole={userRole}
        onClose={() => setSelectedAssetId(null)}
        onChanged={onChanged}
        onViewVulnerabilities={onViewVulnerabilities}
        onExportReport={onExportReport}
      />
    </div>
  );
}
