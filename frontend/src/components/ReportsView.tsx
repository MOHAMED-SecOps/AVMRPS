import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import {
  CheckCircle2,
  Download,
  FileText,
  History,
  Mail,
  Send,
  XCircle,
} from "lucide-react";
import type {
  Asset,
  ReportFormat,
  ReportHistory,
  ReportPreset,
  ReportPreview,
  ReportRecipient,
  ScanJob,
  UserRole,
} from "../types";
import {
  downloadReport,
  fetchReportHistory,
  fetchReportPreview,
  fetchReportRecipients,
  sendReportEmail,
} from "../services/api";

interface ReportsViewProps {
  assets: Asset[];
  scanJobs: ScanJob[];
  userRole: UserRole;
  preset: ReportPreset | null;
}

export function ReportsView({ assets, scanJobs, userRole, preset }: ReportsViewProps) {
  const canSend = userRole === "Admin" || userRole === "SecOps";
  const emailSectionRef = useRef<HTMLFormElement | null>(null);

  const [assetId, setAssetId] = useState("");
  const [scanJobId, setScanJobId] = useState("");
  const [severity, setSeverity] = useState("ALL");
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [format, setFormat] = useState<ReportFormat>("pdf");

  const [preview, setPreview] = useState<ReportPreview | null>(null);
  const [recipients, setRecipients] = useState<ReportRecipient[]>([]);
  const [selectedRecipient, setSelectedRecipient] = useState("");
  const [customEmail, setCustomEmail] = useState("");
  const [customMessage, setCustomMessage] = useState("");
  const [history, setHistory] = useState<ReportHistory[]>([]);

  const [downloading, setDownloading] = useState(false);
  const [sending, setSending] = useState(false);
  const [banner, setBanner] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  useEffect(() => {
    if (!preset) return;
    setAssetId(preset.assetId || "");
    setScanJobId(preset.scanJobId || "");
    setSeverity(preset.severity || "ALL");
    setStatusFilter(preset.status || "ALL");
    if (preset.focusSend) {
      window.setTimeout(() => {
        emailSectionRef.current?.scrollIntoView({ behavior: "smooth", block: "center" });
      }, 100);
    }
  }, [preset]);

  const loadPreview = useCallback(async () => {
    try {
      const data = await fetchReportPreview({
        asset_id: assetId || undefined,
        scan_job_id: scanJobId || undefined,
        severity,
        status: statusFilter,
      });
      setPreview(data);
    } catch {
      setPreview(null);
    }
  }, [assetId, scanJobId, severity, statusFilter]);

  const loadRecipientsAndHistory = useCallback(async () => {
    const [recList, histList] = await Promise.all([
      fetchReportRecipients(),
      fetchReportHistory(),
    ]);
    setRecipients(recList);
    setHistory(histList);
    setSelectedRecipient((prev) => prev || recList[0]?.email || "__custom__");
  }, []);

  useEffect(() => {
    loadPreview();
  }, [loadPreview]);

  useEffect(() => {
    loadRecipientsAndHistory();
  }, [loadRecipientsAndHistory]);

  async function handleDownload() {
    setDownloading(true);
    setBanner(null);
    try {
      await downloadReport({
        format,
        asset_id: assetId || undefined,
        scan_job_id: scanJobId || undefined,
        severity,
        status: statusFilter,
      });
    } catch {
      setBanner({ kind: "err", text: "Failed to generate report download." });
    } finally {
      setDownloading(false);
    }
  }

  async function handleSendEmail(e: FormEvent) {
    e.preventDefault();
    setBanner(null);

    const isCustom = selectedRecipient === "__custom__";
    const targetEmail = (isCustom ? customEmail : selectedRecipient).trim();
    const matched = recipients.find((r) => r.email === targetEmail);

    if (!targetEmail) {
      setBanner({ kind: "err", text: "Select or enter a recipient email address." });
      return;
    }

    setSending(true);
    try {
      await sendReportEmail({
        recipient_email: targetEmail,
        recipient_name: matched?.name,
        asset_id: assetId || undefined,
        scan_job_id: scanJobId || undefined,
        severity,
        status: statusFilter,
        format,
        custom_message: customMessage.trim() || undefined,
      });
      setBanner({ kind: "ok", text: `Report sent to ${targetEmail}` });
      setCustomMessage("");
      window.setTimeout(() => {
        fetchReportHistory().then(setHistory).catch(() => undefined);
      }, 1500);
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Failed to send report email.";
      setBanner({ kind: "err", text: detail });
    } finally {
      setSending(false);
    }
  }

  const completedJobs = scanJobs.filter((j) => j.status === "COMPLETED");

  return (
    <div className="space-y-6">
      <div className="border-b border-[#1E293B] pb-5">
        <p className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#3B82F6]">
          REPORTING // EXECUTIVE &amp; REMEDIATION EXPORTS
        </p>
        <h1 className="mt-1 text-2xl font-semibold tracking-tight text-[#F1F5F9]">
          Reports
        </h1>
        <p className="mt-1 text-xs text-[#94A3B8]">
          Export prioritized PDF/CSV remediation reports or dispatch them directly to asset owners and engineering leads.
        </p>
      </div>

      {banner && (
        <div
          role={banner.kind === "err" ? "alert" : "status"}
          className={`flex items-center gap-2 rounded-lg border px-4 py-3 text-xs ${
            banner.kind === "ok"
              ? "border-[#10B981]/35 bg-[#10B981]/12 text-[#6EE7B7]"
              : "border-[#EF4444]/35 bg-[#EF4444]/12 text-[#FCA5A5]"
          }`}
        >
          {banner.kind === "ok" ? (
            <CheckCircle2 className="h-4 w-4 shrink-0 text-[#10B981]" />
          ) : (
            <XCircle className="h-4 w-4 shrink-0 text-[#EF4444]" />
          )}
          <span>{banner.text}</span>
        </div>
      )}

      {/* Filters + Live Preview + Download */}
      <section className="space-y-5 rounded-xl border border-[#1E293B] bg-[#111827] p-5">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <div>
            <label htmlFor="report-asset" className="block text-xs font-medium text-[#F1F5F9]">
              Asset Scope
            </label>
            <select
              id="report-asset"
              value={assetId}
              onChange={(e) => setAssetId(e.target.value)}
              className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-sm text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
            >
              <option value="">All Assets</option>
              {assets.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.hostname} (Tier {a.criticality_tier})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="report-scan-job" className="block text-xs font-medium text-[#F1F5F9]">
              Scan Run Scope
            </label>
            <select
              id="report-scan-job"
              value={scanJobId}
              onChange={(e) => setScanJobId(e.target.value)}
              className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-sm text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
            >
              <option value="">All Scans</option>
              {completedJobs.map((j) => (
                <option key={j.id} value={j.id}>
                  {j.original_filename} ({j.total_findings})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="report-severity" className="block text-xs font-medium text-[#F1F5F9]">
              Priority / Severity
            </label>
            <select
              id="report-severity"
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
              className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-sm text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
            >
              <option value="ALL">All Priorities</option>
              <option value="CRITICAL_HIGH">Critical &amp; High</option>
              <option value="CRITICAL">Critical Only (≥ 15.0)</option>
              <option value="HIGH">High Only (10.0–14.9)</option>
              <option value="MEDIUM">Medium Only (5.0–9.9)</option>
              <option value="LOW">Low Only (&lt; 5.0)</option>
            </select>
          </div>

          <div>
            <label htmlFor="report-status" className="block text-xs font-medium text-[#F1F5F9]">
              Ticket Status
            </label>
            <select
              id="report-status"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-sm text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
            >
              <option value="ALL">All Statuses</option>
              <option value="ACTIVE">Active (Open / In Progress / Verify)</option>
              <option value="OPEN">OPEN</option>
              <option value="IN_PROGRESS">IN_PROGRESS</option>
              <option value="UNDER_VERIFICATION">UNDER_VERIFICATION</option>
              <option value="REMEDIATED">REMEDIATED</option>
              <option value="ACCEPTED_RISK">ACCEPTED_RISK</option>
            </select>
          </div>

          <div>
            <label htmlFor="report-format" className="block text-xs font-medium text-[#F1F5F9]">
              Export Format
            </label>
            <select
              id="report-format"
              value={format}
              onChange={(e) => setFormat(e.target.value as ReportFormat)}
              className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-sm text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
            >
              <option value="pdf">PDF Executive Report</option>
              <option value="csv">CSV Spreadsheet</option>
            </select>
          </div>
        </div>

        {/* Live Preview Summary */}
        <div className="rounded-xl border border-[#1E293B] bg-[#0B0F19] p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <p className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#3B82F6]">
                LIVE PREVIEW SUMMARY
              </p>
              <p className="mt-0.5 text-xs text-[#94A3B8]">
                Matching findings included in this report export
              </p>
            </div>
            <button
              type="button"
              disabled={downloading}
              onClick={handleDownload}
              className="inline-flex items-center gap-2 rounded-lg border border-[#3B82F6]/40 bg-[#3B82F6]/12 px-4 py-2 text-xs font-semibold text-[#93C5FD] transition hover:bg-[#3B82F6]/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6] disabled:opacity-50"
            >
              <Download className="h-4 w-4 shrink-0" />
              <span>{downloading ? "Generating..." : `Download ${format.toUpperCase()}`}</span>
            </button>
          </div>

          <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-6">
            <div className="rounded-lg border border-[#1E293B] bg-[#111827] p-3 text-center">
              <p className="font-mono text-[10px] text-[#94A3B8]">TOTAL</p>
              <p className="mt-1 tabular-nums font-mono text-xl font-semibold text-[#F1F5F9]">
                {preview?.total_findings ?? 0}
              </p>
            </div>
            <div className="rounded-lg border border-[#EF4444]/30 bg-[#EF4444]/12 p-3 text-center">
              <p className="font-mono text-[10px] text-[#FCA5A5]">CRITICAL</p>
              <p className="mt-1 tabular-nums font-mono text-xl font-semibold text-[#FCA5A5]">
                {preview?.critical_count ?? 0}
              </p>
            </div>
            <div className="rounded-lg border border-[#F97316]/30 bg-[#F97316]/12 p-3 text-center">
              <p className="font-mono text-[10px] text-[#FDBA74]">HIGH</p>
              <p className="mt-1 tabular-nums font-mono text-xl font-semibold text-[#FDBA74]">
                {preview?.high_count ?? 0}
              </p>
            </div>
            <div className="rounded-lg border border-[#EAB308]/30 bg-[#EAB308]/12 p-3 text-center">
              <p className="font-mono text-[10px] text-[#FDE047]">MEDIUM</p>
              <p className="mt-1 tabular-nums font-mono text-xl font-semibold text-[#FDE047]">
                {preview?.medium_count ?? 0}
              </p>
            </div>
            <div className="rounded-lg border border-[#38BDF8]/30 bg-[#38BDF8]/12 p-3 text-center">
              <p className="font-mono text-[10px] text-[#7DD3FC]">LOW</p>
              <p className="mt-1 tabular-nums font-mono text-xl font-semibold text-[#7DD3FC]">
                {preview?.low_count ?? 0}
              </p>
            </div>
            <div className="rounded-lg border border-[#10B981]/30 bg-[#10B981]/12 p-3 text-center">
              <p className="font-mono text-[10px] text-[#6EE7B7]">SLA HEALTH</p>
              <p className="mt-1 tabular-nums font-mono text-xl font-semibold text-[#6EE7B7]">
                {(preview?.sla_compliance_pct ?? 100).toFixed(0)}%
              </p>
            </div>
          </div>
        </div>
      </section>

      <div className="grid gap-6 lg:grid-cols-2">
        {/* Send to Responsible Person */}
        <form
          ref={emailSectionRef}
          onSubmit={handleSendEmail}
          className="space-y-4 rounded-xl border border-[#1E293B] bg-[#111827] p-5"
        >
          <div className="flex items-center gap-2">
            <Mail className="h-4 w-4 text-[#3B82F6]" />
            <h2 className="text-sm font-semibold text-[#F1F5F9]">
              Send to Responsible Person
            </h2>
          </div>

          {!canSend ? (
            <p className="rounded-lg border border-[#1E293B] bg-[#0B0F19] p-3 text-xs text-[#94A3B8]">
              Only Admin or SecOps users can dispatch remediation report emails. You can download PDF/CSV copies directly above.
            </p>
          ) : (
            <>
              <div>
                <label htmlFor="report-recipient" className="block text-xs font-medium text-[#F1F5F9]">
                  Recipient
                </label>
                <select
                  id="report-recipient"
                  value={selectedRecipient}
                  onChange={(e) => setSelectedRecipient(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-sm text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
                >
                  {recipients.map((r) => (
                    <option key={r.email} value={r.email}>
                      {r.name} — {r.email} ({r.role})
                    </option>
                  ))}
                  <option value="__custom__">Custom email address...</option>
                </select>
              </div>

              {selectedRecipient === "__custom__" && (
                <div>
                  <label htmlFor="report-custom-email" className="block text-xs font-medium text-[#F1F5F9]">
                    Custom Email Address
                  </label>
                  <input
                    id="report-custom-email"
                    type="email"
                    required
                    value={customEmail}
                    onChange={(e) => setCustomEmail(e.target.value)}
                    placeholder="owner@company.com"
                    className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-base text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none sm:text-sm"
                  />
                </div>
              )}

              <div>
                <label htmlFor="report-note" className="block text-xs font-medium text-[#F1F5F9]">
                  Note / Remediation Instructions (optional)
                </label>
                <textarea
                  id="report-note"
                  rows={3}
                  value={customMessage}
                  onChange={(e) => setCustomMessage(e.target.value)}
                  placeholder="Please prioritize the Critical CVEs before Friday's release window and upload a follow-up scan once patched."
                  className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-base text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none sm:text-sm"
                />
              </div>

              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={sending}
                  className="inline-flex items-center gap-2 rounded-lg bg-[#3B82F6] px-4 py-2 text-xs font-semibold text-white transition hover:bg-[#2563EB] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#93C5FD] disabled:opacity-50"
                >
                  <Send className="h-3.5 w-3.5 shrink-0" />
                  <span>{sending ? "Sending..." : "Send Report via Email"}</span>
                </button>
              </div>
            </>
          )}
        </form>

        {/* Report History */}
        <section className="space-y-3 rounded-xl border border-[#1E293B] bg-[#111827] p-5">
          <div className="flex items-center justify-between">
            <h2 className="flex items-center gap-2 text-sm font-semibold text-[#F1F5F9]">
              <History className="h-4 w-4 text-[#3B82F6]" />
              Report History
            </h2>
            <span className="font-mono text-xs text-[#64748B]">AUDIT TRAIL</span>
          </div>

          {history.length === 0 ? (
            <div className="flex h-44 items-center justify-center rounded-lg border border-dashed border-[#1E293B] text-xs text-[#64748B]">
              No emailed reports recorded yet.
            </div>
          ) : (
            <div className="max-h-72 space-y-2.5 overflow-y-auto pr-1">
              {history.map((item) => (
                <div
                  key={item.id}
                  className="rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3.5 py-2.5 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 font-mono font-semibold text-[#60A5FA]">
                      <FileText className="h-3.5 w-3.5 shrink-0" />
                      {item.format.toUpperCase()} → {item.recipient_email}
                    </span>
                    <span
                      className={`rounded border px-2 py-0.5 font-mono text-[10px] ${
                        item.delivered
                          ? "border-[#10B981]/35 bg-[#10B981]/12 text-[#6EE7B7]"
                          : "border-[#EAB308]/35 bg-[#EAB308]/12 text-[#FDE047]"
                      }`}
                    >
                      {item.delivered ? "DELIVERED" : "QUEUED/FALLBACK"}
                    </span>
                  </div>
                  <p className="mt-1 text-[11px] text-[#94A3B8]">
                    Scope: {item.asset_label} · {item.total_findings} finding(s) · By{" "}
                    {item.actor_name || "SecOps"}
                  </p>
                  <p className="mt-0.5 font-mono text-[10px] text-[#64748B]">
                    {new Date(item.created_at).toLocaleString()}
                  </p>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
