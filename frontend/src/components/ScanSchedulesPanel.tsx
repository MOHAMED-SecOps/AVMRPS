import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  CalendarClock,
  Pause,
  Play,
  Plus,
  Trash2,
} from "lucide-react";
import type { FastScannerType, ScanSchedule, SchedulePreset } from "../types";
import {
  createScanSchedule,
  deleteScanSchedule,
  fetchScanSchedules,
  updateScanSchedule,
} from "../services/api";

interface ScanSchedulesPanelProps {
  canManage: boolean;
  onChanged?: () => Promise<void>;
}

const PRESET_HINTS: Record<SchedulePreset, string> = {
  daily: "0 2 * * * (02:00 UTC daily)",
  weekly: "0 3 * * 1 (03:00 UTC every Monday)",
  custom: "5-field UTC cron: min hour day month weekday",
};

function formatUtc(iso: string | null): string {
  if (!iso) return "—";
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return iso;
  return dt.toISOString().replace("T", " ").slice(0, 16) + " UTC";
}

export function ScanSchedulesPanel({ canManage, onChanged }: ScanSchedulesPanelProps) {
  const [schedules, setSchedules] = useState<ScanSchedule[]>([]);
  const [loading, setLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [noticeMsg, setNoticeMsg] = useState<string | null>(null);

  const [name, setName] = useState("");
  const [scannerType, setScannerType] = useState<FastScannerType>("NUCLEI");
  const [target, setTarget] = useState("");
  const [targetHostname, setTargetHostname] = useState("");
  const [preset, setPreset] = useState<SchedulePreset>("daily");
  const [cronExpr, setCronExpr] = useState("0 */6 * * *");

  const loadSchedules = useCallback(async () => {
    setLoading(true);
    try {
      const data = await fetchScanSchedules();
      setSchedules(data);
    } catch {
      setErrorMsg("Unable to load scan schedules.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadSchedules();
  }, [loadSchedules]);

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    if (!name.trim() || !target.trim()) return;
    setSubmitting(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const created = await createScanSchedule({
        name: name.trim(),
        scanner_type: scannerType,
        target: target.trim(),
        target_hostname: targetHostname.trim() || null,
        schedule_preset: preset,
        cron_expression: preset === "custom" ? cronExpr.trim() : null,
      });
      setName("");
      setTarget("");
      setTargetHostname("");
      setNoticeMsg(
        `Scheduled "${created.name}" (${created.cron_expression}) — next run ${formatUtc(
          created.next_run_at
        )}.`
      );
      await loadSchedules();
      if (onChanged) await onChanged();
    } catch (err: unknown) {
      const detail = (err as { response?: { data?: { detail?: unknown } } })?.response?.data
        ?.detail;
      const msg =
        typeof detail === "string"
          ? detail
          : Array.isArray(detail) && detail[0]?.msg
          ? String(detail[0].msg)
          : "Failed to create scan schedule.";
      setErrorMsg(msg);
    } finally {
      setSubmitting(false);
    }
  }

  async function handleTogglePause(sched: ScanSchedule) {
    setBusyId(sched.id);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      await updateScanSchedule(sched.id, { is_active: !sched.is_active });
      await loadSchedules();
      if (onChanged) await onChanged();
    } catch {
      setErrorMsg("Failed to update schedule state.");
    } finally {
      setBusyId(null);
    }
  }

  async function handleDelete(sched: ScanSchedule) {
    setBusyId(sched.id);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      await deleteScanSchedule(sched.id);
      setNoticeMsg(`Deleted schedule "${sched.name}".`);
      await loadSchedules();
      if (onChanged) await onChanged();
    } catch {
      setErrorMsg("Failed to delete schedule.");
    } finally {
      setBusyId(null);
    }
  }

  return (
    <section className="rounded-xl border border-[#1E293B] bg-[#111827] p-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <p className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#3B82F6]">
            CONTINUOUS DISCOVERY // CELERY-BEAT (SCANS_FAST)
          </p>
          <h2 className="mt-1 flex items-center gap-2 text-sm font-semibold text-[#F1F5F9]">
            <CalendarClock className="h-4 w-4 text-[#3B82F6]" />
            Recurring Scan Schedules
          </h2>
        </div>
        <span className="rounded-full border border-[#1E293B] bg-[#0B0F19] px-2.5 py-0.5 font-mono text-[11px] tabular-nums text-[#94A3B8]">
          {schedules.filter((s) => s.is_active).length} active / {schedules.length} total
        </span>
      </div>

      {canManage && (
        <form
          onSubmit={handleCreate}
          className="mt-4 grid gap-3 rounded-xl border border-[#1E293B] bg-[#0B0F19] p-4 md:grid-cols-12"
        >
          <div className="md:col-span-3">
            <label htmlFor="sched-name" className="block text-[11px] font-medium text-[#94A3B8]">
              Policy Name
            </label>
            <input
              id="sched-name"
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Nightly lab-sqli-web Nuclei"
              className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-1.5 text-xs text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
            />
          </div>

          <div className="md:col-span-2">
            <label htmlFor="sched-scanner" className="block text-[11px] font-medium text-[#94A3B8]">
              Fast Engine
            </label>
            <select
              id="sched-scanner"
              value={scannerType}
              onChange={(e) => setScannerType(e.target.value as FastScannerType)}
              className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#111827] px-2.5 py-1.5 text-xs text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
            >
              <option value="NUCLEI">Nuclei (Web/API)</option>
              <option value="TRIVY">Trivy (Container)</option>
              <option value="NMAP_VULNERS">Nmap Vulners</option>
            </select>
          </div>

          <div className="md:col-span-3">
            <label htmlFor="sched-target" className="block text-[11px] font-medium text-[#94A3B8]">
              Authorized Target
            </label>
            <input
              id="sched-target"
              type="text"
              required
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder={
                scannerType === "TRIVY"
                  ? "nginx:1.21-alpine"
                  : scannerType === "NMAP_VULNERS"
                  ? "192.168.1.10"
                  : "http://lab-sqli-web:5000"
              }
              className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-1.5 font-mono text-xs text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
            />
          </div>

          <div className="md:col-span-2">
            <label htmlFor="sched-preset" className="block text-[11px] font-medium text-[#94A3B8]">
              Cadence
            </label>
            <select
              id="sched-preset"
              value={preset}
              onChange={(e) => setPreset(e.target.value as SchedulePreset)}
              className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#111827] px-2.5 py-1.5 text-xs text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
            >
              <option value="daily">Daily (02:00 UTC)</option>
              <option value="weekly">Weekly (Mon 03:00)</option>
              <option value="custom">Custom Cron</option>
            </select>
          </div>

          <div className="flex items-end md:col-span-2">
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-[#3B82F6] px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-[#2563EB] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#93C5FD] disabled:opacity-50"
            >
              <Plus className="h-3.5 w-3.5 shrink-0" />
              <span>{submitting ? "Saving..." : "Add Schedule"}</span>
            </button>
          </div>

          {preset === "custom" && (
            <div className="md:col-span-6">
              <label htmlFor="sched-cron" className="block text-[11px] font-medium text-[#94A3B8]">
                Custom 5-Field Cron (UTC)
              </label>
              <input
                id="sched-cron"
                type="text"
                required
                value={cronExpr}
                onChange={(e) => setCronExpr(e.target.value)}
                placeholder="0 */6 * * *"
                className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-1.5 font-mono text-xs text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
              />
            </div>
          )}

          <div className={preset === "custom" ? "md:col-span-6" : "md:col-span-12"}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-1 items-center gap-2">
                <label htmlFor="sched-host" className="whitespace-nowrap text-[11px] text-[#64748B]">
                  Asset Label (optional):
                </label>
                <input
                  id="sched-host"
                  type="text"
                  value={targetHostname}
                  onChange={(e) => setTargetHostname(e.target.value)}
                  placeholder="e.g. lab-sqli-web"
                  className="max-w-xs flex-1 rounded-lg border border-[#1E293B] bg-[#111827] px-2.5 py-1 font-mono text-xs text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
                />
              </div>
              <span className="font-mono text-[10px] text-[#64748B]">{PRESET_HINTS[preset]}</span>
            </div>
          </div>
        </form>
      )}

      {errorMsg && (
        <div
          role="alert"
          className="mt-3 rounded-lg border border-[#EF4444]/35 bg-[#EF4444]/12 px-3.5 py-2 text-xs text-[#FCA5A5]"
        >
          {errorMsg}
        </div>
      )}
      {noticeMsg && (
        <div className="mt-3 rounded-lg border border-[#10B981]/35 bg-[#10B981]/12 px-3.5 py-2 text-xs text-[#6EE7B7]">
          {noticeMsg}
        </div>
      )}

      <div className="mt-4">
        {loading && schedules.length === 0 ? (
          <p className="text-xs text-[#64748B]">Loading discovery schedules...</p>
        ) : schedules.length === 0 ? (
          <p className="rounded-lg border border-dashed border-[#1E293B] bg-[#0B0F19] px-4 py-5 text-center text-xs text-[#64748B]">
            No recurring discovery policies configured yet. Add a daily, weekly, or custom cron
            policy above.
          </p>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-[#1E293B] bg-[#0B0F19]">
            <table className="w-full border-collapse text-left text-xs">
              <thead className="border-b border-[#1E293B] bg-[#172033] font-mono text-[10px] uppercase tracking-[0.05em] text-[#94A3B8]">
                <tr>
                  <th className="px-3.5 py-2.5">Policy &amp; Target</th>
                  <th className="px-3.5 py-2.5">Engine</th>
                  <th className="px-3.5 py-2.5">Schedule (UTC)</th>
                  <th className="px-3.5 py-2.5">Next Run</th>
                  <th className="px-3.5 py-2.5">Status</th>
                  {canManage && <th className="px-3.5 py-2.5 text-right">Actions</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E293B]">
                {schedules.map((sched) => (
                  <tr key={sched.id} className="hover:bg-[#111827]">
                    <td className="px-3.5 py-2.5">
                      <p className="font-medium text-[#F1F5F9]">{sched.name}</p>
                      <p className="mt-0.5 font-mono text-[11px] text-[#94A3B8]">
                        {sched.target}
                        {sched.target_hostname ? ` → ${sched.target_hostname}` : ""}
                      </p>
                    </td>
                    <td className="whitespace-nowrap px-3.5 py-2.5 font-mono">
                      <span className="rounded border border-[#3B82F6]/35 bg-[#3B82F6]/12 px-2 py-0.5 text-[10px] font-semibold text-[#93C5FD]">
                        {sched.scanner_type}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-3.5 py-2.5 font-mono text-[11px] text-[#94A3B8]">
                      <span className="text-[#F1F5F9]">{sched.cron_expression}</span>
                      <span className="ml-1.5 text-[10px] uppercase text-[#64748B]">
                        ({sched.schedule_preset})
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-3.5 py-2.5 font-mono text-[11px] tabular-nums text-[#7DD3FC]">
                      {sched.is_active ? formatUtc(sched.next_run_at) : "Paused"}
                      {sched.last_run_at && (
                        <p className="text-[10px] text-[#64748B]">
                          Last: {formatUtc(sched.last_run_at)}
                        </p>
                      )}
                    </td>
                    <td className="whitespace-nowrap px-3.5 py-2.5 font-mono">
                      <span
                        className={`rounded border px-2 py-0.5 text-[10px] font-semibold ${
                          sched.is_active
                            ? "border-[#10B981]/35 bg-[#10B981]/12 text-[#6EE7B7]"
                            : "border-[#EAB308]/35 bg-[#EAB308]/12 text-[#FDE047]"
                        }`}
                      >
                        {sched.is_active ? "ACTIVE" : "PAUSED"}
                      </span>
                    </td>
                    {canManage && (
                      <td className="whitespace-nowrap px-3.5 py-2.5 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            disabled={busyId === sched.id}
                            onClick={() => handleTogglePause(sched)}
                            className="inline-flex items-center gap-1 rounded border border-[#1E293B] bg-[#111827] px-2 py-1 text-[11px] font-medium text-[#F1F5F9] transition hover:border-[#3B82F6]/50 disabled:opacity-50"
                          >
                            {sched.is_active ? (
                              <>
                                <Pause className="h-3 w-3 text-[#FDE047]" />
                                <span>Pause</span>
                              </>
                            ) : (
                              <>
                                <Play className="h-3 w-3 text-[#6EE7B7]" />
                                <span>Resume</span>
                              </>
                            )}
                          </button>
                          <button
                            type="button"
                            aria-label={`Delete schedule ${sched.name}`}
                            disabled={busyId === sched.id}
                            onClick={() => handleDelete(sched)}
                            className="rounded border border-[#1E293B] bg-[#111827] p-1 text-[#94A3B8] transition hover:border-[#EF4444]/40 hover:text-[#FCA5A5] disabled:opacity-50"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}
