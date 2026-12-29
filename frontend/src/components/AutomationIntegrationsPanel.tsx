import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  Check,
  Copy,
  KeyRound,
  Loader2,
  Plus,
  Send,
  ShieldCheck,
  Trash2,
  Webhook,
} from "lucide-react";
import type {
  ApiToken,
  ApiTokenCreated,
  ApiTokenScope,
  WebhookEventType,
  WebhookIntegration,
  WebhookTestResult,
} from "../types";
import {
  createApiToken,
  createWebhook,
  deleteWebhook,
  fetchApiTokens,
  fetchWebhooks,
  revokeApiToken,
  testWebhook,
  updateWebhook,
} from "../services/api";

const GITHUB_ACTIONS_SNIPPET = `name: AVMRPS Security Gate
on: [push, pull_request]

jobs:
  avmrps-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run Trivy image scan
        uses: aquasecurity/trivy-action@0.28.0
        with:
          image-ref: 'myapp:\${{ github.sha }}'
          format: 'json'
          output: 'trivy-report.json'
      - name: Enforce AVMRPS Risk Policy Gate
        run: |
          VERDICT=$(curl -sf -X POST "\${{ secrets.AVMRPS_URL }}/api/v1/ci/gate" \\
            -H "X-API-Key: \${{ secrets.AVMRPS_API_KEY }}" \\
            -F "scanner_type=TRIVY" \\
            -F "target_hostname=myapp-prod" \\
            -F "fail_on_severities=Critical" \\
            -F "fail_on_kev=true" \\
            -F "fail_on_epss_gte=0.70" \\
            -F "file=@trivy-report.json")
          echo "$VERDICT"
          echo "$VERDICT" | grep -q '"passed":true'`;

const WEBHOOK_EVENT_OPTIONS: { value: WebhookEventType; label: string; desc: string }[] = [
  { value: "CRITICAL_FOUND", label: "CRITICAL_FOUND", desc: "New Critical (48h SLA) finding" },
  { value: "SLA_BREACHED", label: "SLA_BREACHED", desc: "Overdue remediation SLA alert" },
  { value: "AUTO_REMEDIATED", label: "AUTO_REMEDIATED", desc: "Rescan auto-verified closure" },
];

function formatUtc(iso: string | null): string {
  if (!iso) return "—";
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return iso;
  return dt.toISOString().replace("T", " ").slice(0, 16) + " UTC";
}

export function CiTokensPanel() {
  const [tokens, setTokens] = useState<ApiToken[]>([]);
  const [loading, setLoading] = useState(false);
  const [creating, setCreating] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [newlyCreated, setNewlyCreated] = useState<ApiTokenCreated | null>(null);
  const [copiedToken, setCopiedToken] = useState(false);
  const [copiedYaml, setCopiedYaml] = useState(false);

  const [name, setName] = useState("");
  const [scopes, setScopes] = useState<ApiTokenScope[]>(["scans:upload", "policy:check"]);
  const [expiresInDays, setExpiresInDays] = useState<number>(90);

  const loadTokens = useCallback(async () => {
    setLoading(true);
    try {
      setTokens(await fetchApiTokens());
    } catch {
      setErrorMsg("Unable to load API tokens.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadTokens();
  }, [loadTokens]);

  function toggleScope(scope: ApiTokenScope) {
    setScopes((prev) =>
      prev.includes(scope)
        ? prev.length > 1
          ? prev.filter((s) => s !== scope)
          : prev
        : [...prev, scope]
    );
  }

  async function handleCreateToken(e: FormEvent) {
    e.preventDefault();
    if (!name.trim()) return;
    setCreating(true);
    setErrorMsg(null);
    try {
      const created = await createApiToken({
        name: name.trim(),
        scopes,
        expires_in_days: expiresInDays,
      });
      setNewlyCreated(created);
      setName("");
      await loadTokens();
    } catch (err: unknown) {
      const msg =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Failed to create API token.";
      setErrorMsg(msg);
    } finally {
      setCreating(false);
    }
  }

  async function handleRevoke(token: ApiToken) {
    setBusyId(token.id);
    setErrorMsg(null);
    try {
      await revokeApiToken(token.id);
      await loadTokens();
    } catch {
      setErrorMsg("Failed to revoke API token.");
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-[#1E293B] bg-[#111827] p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <p className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#3B82F6]">
              CI/CD POLICY GATE // SCOPED X-API-KEY TOKENS
            </p>
            <h2 className="mt-1 flex items-center gap-2 text-sm font-semibold text-[#F1F5F9]">
              <KeyRound className="h-4 w-4 text-[#3B82F6]" />
              Generate Scoped API Token
            </h2>
          </div>
          <span className="font-mono text-[11px] text-[#64748B]">
            SHA-256 hashed at rest · shown once
          </span>
        </div>

        <form
          onSubmit={handleCreateToken}
          className="mt-4 grid gap-3 rounded-xl border border-[#1E293B] bg-[#0B0F19] p-4 md:grid-cols-12"
        >
          <div className="md:col-span-4">
            <label htmlFor="api-token-name" className="block text-[11px] font-medium text-[#94A3B8]">
              Token Label
            </label>
            <input
              id="api-token-name"
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="GitHub Actions — Main CI Gate"
              className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-1.5 text-xs text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
            />
          </div>

          <div className="md:col-span-4">
            <span className="block text-[11px] font-medium text-[#94A3B8]">Scopes</span>
            <div className="mt-1.5 flex flex-wrap gap-2">
              {(["scans:upload", "policy:check"] as ApiTokenScope[]).map((sc) => {
                const active = scopes.includes(sc);
                return (
                  <button
                    key={sc}
                    type="button"
                    onClick={() => toggleScope(sc)}
                    className={`rounded-md border px-2.5 py-1 font-mono text-[11px] font-medium transition ${
                      active
                        ? "border-[#3B82F6]/50 bg-[#3B82F6]/15 text-[#93C5FD]"
                        : "border-[#1E293B] bg-[#111827] text-[#64748B]"
                    }`}
                  >
                    {active ? "✓ " : "+ "}
                    {sc}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="md:col-span-2">
            <label htmlFor="api-token-exp" className="block text-[11px] font-medium text-[#94A3B8]">
              Expiry (Days)
            </label>
            <select
              id="api-token-exp"
              value={expiresInDays}
              onChange={(e) => setExpiresInDays(Number(e.target.value))}
              className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#111827] px-2.5 py-1.5 font-mono text-xs text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
            >
              <option value={30}>30 days</option>
              <option value={90}>90 days</option>
              <option value={180}>180 days</option>
              <option value={365}>365 days</option>
            </select>
          </div>

          <div className="flex items-end md:col-span-2">
            <button
              type="submit"
              disabled={creating}
              className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-[#3B82F6] px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-[#2563EB] disabled:opacity-50"
            >
              <Plus className="h-3.5 w-3.5" />
              <span>{creating ? "Creating..." : "Create Token"}</span>
            </button>
          </div>
        </form>

        {errorMsg && (
          <div
            role="alert"
            className="mt-3 rounded-lg border border-[#EF4444]/35 bg-[#EF4444]/12 px-3.5 py-2 text-xs text-[#FCA5A5]"
          >
            {errorMsg}
          </div>
        )}

        {newlyCreated && (
          <div className="mt-4 rounded-xl border border-[#10B981]/40 bg-[#10B981]/10 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono text-[11px] font-semibold uppercase tracking-[0.06em] text-[#6EE7B7]">
                Copy Your New API Token Now (Shown Once)
              </span>
              <button
                type="button"
                onClick={() => {
                  navigator.clipboard.writeText(newlyCreated.token);
                  setCopiedToken(true);
                  setTimeout(() => setCopiedToken(false), 2000);
                }}
                className="inline-flex items-center gap-1 rounded-lg border border-[#10B981]/40 bg-[#0B0F19] px-2.5 py-1 font-mono text-[11px] text-[#6EE7B7] hover:bg-[#111827]"
              >
                {copiedToken ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                <span>{copiedToken ? "Copied" : "Copy Token"}</span>
              </button>
            </div>
            <pre className="mt-2 overflow-x-auto rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 font-mono text-xs text-[#F1F5F9]">
              {newlyCreated.token}
            </pre>
          </div>
        )}

        <div className="mt-4 overflow-x-auto rounded-lg border border-[#1E293B] bg-[#0B0F19]">
          <table className="w-full border-collapse text-left text-xs">
            <thead className="border-b border-[#1E293B] bg-[#172033] font-mono text-[10px] uppercase tracking-[0.05em] text-[#94A3B8]">
              <tr>
                <th className="px-3.5 py-2.5">Name &amp; Prefix</th>
                <th className="px-3.5 py-2.5">Scopes</th>
                <th className="px-3.5 py-2.5">Expires</th>
                <th className="px-3.5 py-2.5">Last Used</th>
                <th className="px-3.5 py-2.5">Status</th>
                <th className="px-3.5 py-2.5 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E293B]">
              {loading && tokens.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-[#64748B]">
                    Loading API tokens...
                  </td>
                </tr>
              ) : tokens.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-[#64748B]">
                    No CI/CD API tokens created yet.
                  </td>
                </tr>
              ) : (
                tokens.map((tok) => {
                  const revoked = Boolean(tok.revoked_at);
                  return (
                    <tr key={tok.id} className="hover:bg-[#111827]">
                      <td className="px-3.5 py-2.5">
                        <p className="font-medium text-[#F1F5F9]">{tok.name}</p>
                        <p className="font-mono text-[11px] text-[#64748B]">
                          {tok.token_prefix}••••••••
                        </p>
                      </td>
                      <td className="px-3.5 py-2.5">
                        <div className="flex flex-wrap gap-1">
                          {tok.scopes.map((sc) => (
                            <span
                              key={sc}
                              className="rounded border border-[#3B82F6]/35 bg-[#3B82F6]/12 px-1.5 py-0.5 font-mono text-[10px] text-[#93C5FD]"
                            >
                              {sc}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-3.5 py-2.5 font-mono text-[11px] text-[#94A3B8]">
                        {formatUtc(tok.expires_at)}
                      </td>
                      <td className="whitespace-nowrap px-3.5 py-2.5 font-mono text-[11px] text-[#94A3B8]">
                        {formatUtc(tok.last_used_at)}
                      </td>
                      <td className="whitespace-nowrap px-3.5 py-2.5 font-mono">
                        <span
                          className={`rounded border px-2 py-0.5 text-[10px] font-semibold ${
                            revoked
                              ? "border-[#EF4444]/35 bg-[#EF4444]/12 text-[#FCA5A5]"
                              : "border-[#10B981]/35 bg-[#10B981]/12 text-[#6EE7B7]"
                          }`}
                        >
                          {revoked ? "REVOKED" : "ACTIVE"}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-3.5 py-2.5 text-right">
                        <button
                          type="button"
                          disabled={revoked || busyId === tok.id}
                          onClick={() => handleRevoke(tok)}
                          className="inline-flex items-center gap-1 rounded border border-[#1E293B] bg-[#111827] px-2.5 py-1 text-[11px] text-[#FCA5A5] hover:border-[#EF4444]/40 disabled:cursor-not-allowed disabled:opacity-40"
                        >
                          <Trash2 className="h-3 w-3" />
                          <span>Revoke</span>
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* GitHub Actions Policy Gate YAML Snippet */}
      <section className="rounded-xl border border-[#1E293B] bg-[#111827] p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <p className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#3B82F6]">
              GITHUB ACTIONS INTEGRATION // POST /api/v1/ci/gate
            </p>
            <h3 className="mt-1 flex items-center gap-2 text-sm font-semibold text-[#F1F5F9]">
              <ShieldCheck className="h-4 w-4 text-[#3B82F6]" />
              Copyable CI/CD Security Gate Workflow
            </h3>
          </div>
          <button
            type="button"
            onClick={() => {
              navigator.clipboard.writeText(GITHUB_ACTIONS_SNIPPET);
              setCopiedYaml(true);
              setTimeout(() => setCopiedYaml(false), 2000);
            }}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#3B82F6]/40 bg-[#3B82F6]/12 px-3 py-1.5 font-mono text-xs text-[#93C5FD] hover:bg-[#3B82F6]/20"
          >
            {copiedYaml ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
            <span>{copiedYaml ? "Copied YAML" : "Copy YAML"}</span>
          </button>
        </div>
        <pre className="mt-3 overflow-x-auto rounded-lg border border-[#1E293B] bg-[#0B0F19] p-4 font-mono text-[11px] leading-relaxed text-[#93C5FD]">
          {GITHUB_ACTIONS_SNIPPET}
        </pre>
      </section>
    </div>
  );
}

export function WebhooksPanel() {
  const [webhooks, setWebhooks] = useState<WebhookIntegration[]>([]);
  const [loading, setLoading] = useState(false);
  const [creating, setCreating] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<WebhookTestResult | null>(null);

  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [secretHeader, setSecretHeader] = useState("");
  const [events, setEvents] = useState<WebhookEventType[]>([
    "CRITICAL_FOUND",
    "SLA_BREACHED",
    "AUTO_REMEDIATED",
  ]);

  const loadWebhooks = useCallback(async () => {
    setLoading(true);
    try {
      setWebhooks(await fetchWebhooks());
    } catch {
      setErrorMsg("Unable to load outbound webhooks.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadWebhooks();
  }, [loadWebhooks]);

  function toggleEvent(ev: WebhookEventType) {
    setEvents((prev) =>
      prev.includes(ev)
        ? prev.length > 1
          ? prev.filter((e) => e !== ev)
          : prev
        : [...prev, ev]
    );
  }

  async function handleCreateWebhook(e: FormEvent) {
    e.preventDefault();
    if (!name.trim() || !url.trim()) return;
    setCreating(true);
    setErrorMsg(null);
    setTestResult(null);
    try {
      await createWebhook({
        name: name.trim(),
        url: url.trim(),
        events,
        secret_header: secretHeader.trim() || null,
        is_active: true,
      });
      setName("");
      setUrl("");
      setSecretHeader("");
      await loadWebhooks();
    } catch (err: unknown) {
      const msg =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Failed to create webhook.";
      setErrorMsg(msg);
    } finally {
      setCreating(false);
    }
  }

  async function handleTest(hook: WebhookIntegration) {
    setBusyId(hook.id);
    setErrorMsg(null);
    setTestResult(null);
    try {
      const res = await testWebhook(hook.id);
      setTestResult(res);
    } catch {
      setErrorMsg("Failed to trigger webhook test.");
    } finally {
      setBusyId(null);
    }
  }

  async function handleToggle(hook: WebhookIntegration) {
    setBusyId(hook.id);
    try {
      await updateWebhook(hook.id, { is_active: !hook.is_active });
      await loadWebhooks();
    } finally {
      setBusyId(null);
    }
  }

  async function handleDelete(hook: WebhookIntegration) {
    setBusyId(hook.id);
    try {
      await deleteWebhook(hook.id);
      await loadWebhooks();
    } finally {
      setBusyId(null);
    }
  }

  return (
    <section className="rounded-xl border border-[#1E293B] bg-[#111827] p-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <p className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#3B82F6]">
            OUTBOUND MOBILIZATION // SLACK · TEAMS · JIRA READY
          </p>
          <h2 className="mt-1 flex items-center gap-2 text-sm font-semibold text-[#F1F5F9]">
            <Webhook className="h-4 w-4 text-[#3B82F6]" />
            Outbound Webhook Integrations
          </h2>
        </div>
        <span className="font-mono text-[11px] text-[#64748B]">
          Dispatched via notifications queue
        </span>
      </div>

      <form
        onSubmit={handleCreateWebhook}
        className="mt-4 grid gap-3 rounded-xl border border-[#1E293B] bg-[#0B0F19] p-4 md:grid-cols-12"
      >
        <div className="md:col-span-3">
          <label htmlFor="wh-name" className="block text-[11px] font-medium text-[#94A3B8]">
            Integration Name
          </label>
          <input
            id="wh-name"
            type="text"
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="SecOps Slack #vuln-alerts"
            className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-1.5 text-xs text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
          />
        </div>

        <div className="md:col-span-5">
          <label htmlFor="wh-url" className="block text-[11px] font-medium text-[#94A3B8]">
            Endpoint URL
          </label>
          <input
            id="wh-url"
            type="url"
            required
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://hooks.slack.com/services/..."
            className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-1.5 font-mono text-xs text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
          />
        </div>

        <div className="md:col-span-2">
          <label htmlFor="wh-secret" className="block text-[11px] font-medium text-[#94A3B8]">
            Secret Header (opt)
          </label>
          <input
            id="wh-secret"
            type="password"
            value={secretHeader}
            onChange={(e) => setSecretHeader(e.target.value)}
            placeholder="HMAC secret"
            className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-1.5 font-mono text-xs text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
          />
        </div>

        <div className="flex items-end md:col-span-2">
          <button
            type="submit"
            disabled={creating}
            className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-[#3B82F6] px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-[#2563EB] disabled:opacity-50"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>{creating ? "Saving..." : "Add Webhook"}</span>
          </button>
        </div>

        <div className="md:col-span-12">
          <span className="block text-[11px] font-medium text-[#94A3B8]">Subscribed Events</span>
          <div className="mt-1.5 flex flex-wrap gap-2">
            {WEBHOOK_EVENT_OPTIONS.map((ev) => {
              const active = events.includes(ev.value);
              return (
                <button
                  key={ev.value}
                  type="button"
                  title={ev.desc}
                  onClick={() => toggleEvent(ev.value)}
                  className={`rounded-md border px-2.5 py-1 font-mono text-[11px] font-medium transition ${
                    active
                      ? "border-[#3B82F6]/50 bg-[#3B82F6]/15 text-[#93C5FD]"
                      : "border-[#1E293B] bg-[#111827] text-[#64748B]"
                  }`}
                >
                  {active ? "✓ " : "+ "}
                  {ev.label}
                </button>
              );
            })}
          </div>
        </div>
      </form>

      {errorMsg && (
        <div
          role="alert"
          className="mt-3 rounded-lg border border-[#EF4444]/35 bg-[#EF4444]/12 px-3.5 py-2 text-xs text-[#FCA5A5]"
        >
          {errorMsg}
        </div>
      )}

      {testResult && (
        <div
          className={`mt-3 rounded-lg border px-3.5 py-2 text-xs ${
            testResult.delivered
              ? "border-[#10B981]/35 bg-[#10B981]/12 text-[#6EE7B7]"
              : "border-[#EF4444]/35 bg-[#EF4444]/12 text-[#FCA5A5]"
          }`}
        >
          {testResult.delivered
            ? `Test webhook delivered successfully (HTTP ${testResult.status_code}).`
            : `Test webhook delivery failed (${testResult.error || "unreachable"}).`}
        </div>
      )}

      <div className="mt-4 overflow-x-auto rounded-lg border border-[#1E293B] bg-[#0B0F19]">
        <table className="w-full border-collapse text-left text-xs">
          <thead className="border-b border-[#1E293B] bg-[#172033] font-mono text-[10px] uppercase tracking-[0.05em] text-[#94A3B8]">
            <tr>
              <th className="px-3.5 py-2.5">Integration</th>
              <th className="px-3.5 py-2.5">Events</th>
              <th className="px-3.5 py-2.5">Status</th>
              <th className="px-3.5 py-2.5 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1E293B]">
            {loading && webhooks.length === 0 ? (
              <tr>
                <td colSpan={4} className="px-4 py-6 text-center text-[#64748B]">
                  Loading webhooks...
                </td>
              </tr>
            ) : webhooks.length === 0 ? (
              <tr>
                <td colSpan={4} className="px-4 py-6 text-center text-[#64748B]">
                  No outbound webhooks configured yet.
                </td>
              </tr>
            ) : (
              webhooks.map((hook) => (
                <tr key={hook.id} className="hover:bg-[#111827]">
                  <td className="px-3.5 py-2.5">
                    <p className="font-medium text-[#F1F5F9]">{hook.name}</p>
                    <p className="max-w-xs truncate font-mono text-[11px] text-[#94A3B8]">
                      {hook.url}
                    </p>
                  </td>
                  <td className="px-3.5 py-2.5">
                    <div className="flex flex-wrap gap-1">
                      {hook.events.map((ev) => (
                        <span
                          key={ev}
                          className="rounded border border-[#1E293B] bg-[#111827] px-1.5 py-0.5 font-mono text-[10px] text-[#7DD3FC]"
                        >
                          {ev}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td className="whitespace-nowrap px-3.5 py-2.5 font-mono">
                    <button
                      type="button"
                      disabled={busyId === hook.id}
                      onClick={() => handleToggle(hook)}
                      className={`rounded border px-2 py-0.5 text-[10px] font-semibold ${
                        hook.is_active
                          ? "border-[#10B981]/35 bg-[#10B981]/12 text-[#6EE7B7]"
                          : "border-[#EAB308]/35 bg-[#EAB308]/12 text-[#FDE047]"
                      }`}
                    >
                      {hook.is_active ? "ACTIVE" : "PAUSED"}
                    </button>
                  </td>
                  <td className="whitespace-nowrap px-3.5 py-2.5 text-right">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        disabled={busyId === hook.id}
                        onClick={() => handleTest(hook)}
                        className="inline-flex items-center gap-1 rounded border border-[#3B82F6]/40 bg-[#3B82F6]/12 px-2.5 py-1 text-[11px] font-medium text-[#93C5FD] hover:bg-[#3B82F6]/20 disabled:opacity-50"
                      >
                        {busyId === hook.id ? (
                          <Loader2 className="h-3 w-3 animate-spin" />
                        ) : (
                          <Send className="h-3 w-3" />
                        )}
                        <span>Test Webhook</span>
                      </button>
                      <button
                        type="button"
                        aria-label={`Delete webhook ${hook.name}`}
                        disabled={busyId === hook.id}
                        onClick={() => handleDelete(hook)}
                        className="rounded border border-[#1E293B] bg-[#111827] p-1 text-[#94A3B8] hover:border-[#EF4444]/40 hover:text-[#FCA5A5] disabled:opacity-50"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
