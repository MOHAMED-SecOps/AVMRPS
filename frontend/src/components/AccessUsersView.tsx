import { useEffect, useMemo, useState, type FormEvent } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  Clock,
  KeyRound,
  Loader2,
  Lock,
  Mail,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  SlidersHorizontal,
  Smartphone,
  UserCheck,
  UserPlus,
  UserX,
  Webhook,
  X,
} from "lucide-react";
import type { Finding, GlobalMfaPolicy, SeverityLabel, User, UserRole } from "../types";
import { CiTokensPanel, WebhooksPanel } from "./AutomationIntegrationsPanel";
import {
  adminSendPasswordReset,
  adminSetTempPassword,
  createTeamUser,
  disableUserMfa,
  fetchFindings,
  fetchGlobalMfaPolicy,
  fetchUserAccess,
  resetUserMfa,
  updateGlobalMfaPolicy,
  updateTeamUser,
  updateUserAccess,
  updateUserMfaPolicy,
} from "../services/api";

interface AccessUsersViewProps {
  users: User[];
  currentUser: User;
  onChanged: (notice?: string) => Promise<void>;
  onOpenMyMfaSetup: () => void;
}

const ROLE_OPTIONS: { value: UserRole; label: string }[] = [
  { value: "Admin", label: "Admin" },
  { value: "SecOps", label: "SecOps" },
  { value: "Developer", label: "Developer (Scoped)" },
  { value: "DevOps_Lead", label: "DevOps Lead" },
  { value: "Auditor", label: "Auditor" },
];

const SEVERITY_BADGE: Record<SeverityLabel, string> = {
  Critical: "border-[#EF4444]/35 bg-[#EF4444]/12 text-[#FCA5A5]",
  High: "border-[#F97316]/35 bg-[#F97316]/12 text-[#FDBA74]",
  Medium: "border-[#EAB308]/35 bg-[#EAB308]/12 text-[#FDE047]",
  Low: "border-[#38BDF8]/35 bg-[#38BDF8]/12 text-[#7DD3FC]",
};

function getInitials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "U";
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}

export function AccessUsersView({
  users,
  currentUser,
  onChanged,
  onOpenMyMfaSetup,
}: AccessUsersViewProps) {
  // Add User form
  const [newName, setNewName] = useState("");
  const [newEmail, setNewEmail] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newRole, setNewRole] = useState<UserRole>("Developer");
  const [creating, setCreating] = useState(false);

  // Global MFA policy bar
  const [globalPolicy, setGlobalPolicy] = useState<GlobalMfaPolicy>({
    enforce_mfa_for_admins: false,
    enforce_mfa_for_all: false,
  });
  const [savingGlobalPolicy, setSavingGlobalPolicy] = useState(false);

  // Per-row action state & MFA menu / confirmation modal
  const [busyUserId, setBusyUserId] = useState<string | null>(null);
  const [openMfaMenuUserId, setOpenMfaMenuUserId] = useState<string | null>(null);
  const [resetTargetUser, setResetTargetUser] = useState<User | null>(null);
  const [pwResetUser, setPwResetUser] = useState<User | null>(null);
  const [showTempPwForm, setShowTempPwForm] = useState(false);
  const [tempPassword, setTempPassword] = useState("");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Manage Access Drawer state
  const [accessUser, setAccessUser] = useState<User | null>(null);
  const [allFindings, setAllFindings] = useState<Finding[]>([]);
  const [selectedFindingIds, setSelectedFindingIds] = useState<Set<string>>(new Set());
  const [loadingAccess, setLoadingAccess] = useState(false);
  const [savingAccess, setSavingAccess] = useState(false);
  const [accessSearch, setAccessSearch] = useState("");
  const [showSelectedOnly, setShowSelectedOnly] = useState(false);
  const [activeSection, setActiveSection] = useState<"team" | "tokens" | "webhooks">("team");

  useEffect(() => {
    fetchGlobalMfaPolicy()
      .then(setGlobalPolicy)
      .catch(() => undefined);
  }, []);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setAccessUser(null);
        setResetTargetUser(null);
        setPwResetUser(null);
        setOpenMfaMenuUserId(null);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  useEffect(() => {
    if (!openMfaMenuUserId) return;
    const onDocClick = () => setOpenMfaMenuUserId(null);
    window.addEventListener("click", onDocClick);
    return () => window.removeEventListener("click", onDocClick);
  }, [openMfaMenuUserId]);

  async function handleGlobalPolicyToggle(field: keyof GlobalMfaPolicy) {
    setSavingGlobalPolicy(true);
    setErrorMsg(null);
    const nextVal = !globalPolicy[field];
    const patch: Partial<GlobalMfaPolicy> = { [field]: nextVal };
    if (field === "enforce_mfa_for_all" && nextVal) {
      patch.enforce_mfa_for_admins = true;
    }
    if (field === "enforce_mfa_for_admins" && !nextVal && globalPolicy.enforce_mfa_for_all) {
      patch.enforce_mfa_for_all = false;
    }
    try {
      const updated = await updateGlobalMfaPolicy(patch);
      setGlobalPolicy(updated);
      await onChanged("Global MFA enforcement policy updated.");
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Could not update global MFA policy.";
      setErrorMsg(detail);
    } finally {
      setSavingGlobalPolicy(false);
    }
  }

  async function handleCreateUser(e: FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    setCreating(true);
    try {
      const created = await createTeamUser({
        full_name: newName.trim(),
        email: newEmail.trim(),
        password: newPassword,
        role: newRole,
      });
      setNewName("");
      setNewEmail("");
      setNewPassword("");
      setNewRole("Developer");
      await onChanged(`Provisioned ${created.role} account for ${created.email}.`);
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Could not create user.";
      setErrorMsg(detail);
    } finally {
      setCreating(false);
    }
  }

  async function handleRoleChange(target: User, nextRole: UserRole) {
    setBusyUserId(target.id);
    setErrorMsg(null);
    try {
      await updateTeamUser(target.id, { role: nextRole });
      await onChanged(`Updated ${target.full_name} role to ${nextRole}.`);
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Could not update role.";
      setErrorMsg(detail);
    } finally {
      setBusyUserId(null);
    }
  }

  async function handleToggleActive(target: User) {
    setBusyUserId(target.id);
    setErrorMsg(null);
    try {
      const updated = await updateTeamUser(target.id, { is_active: !target.is_active });
      await onChanged(
        `${updated.is_active ? "Enabled" : "Disabled"} account for ${updated.email}.`
      );
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Could not change account status.";
      setErrorMsg(detail);
    } finally {
      setBusyUserId(null);
    }
  }

  async function handleToggleUserMfaRequired(target: User, nextRequired: boolean) {
    setOpenMfaMenuUserId(null);
    setBusyUserId(target.id);
    setErrorMsg(null);
    try {
      await updateUserMfaPolicy(target.id, nextRequired);
      await onChanged(
        nextRequired
          ? `MFA requirement enforced for ${target.email}.`
          : `MFA requirement removed for ${target.email}.`
      );
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Could not update user MFA requirement.";
      setErrorMsg(detail);
    } finally {
      setBusyUserId(null);
    }
  }

  async function handleConfirmResetOrDisable(mode: "reset_keep_required" | "disable_completely") {
    if (!resetTargetUser) return;
    const target = resetTargetUser;
    setBusyUserId(target.id);
    setErrorMsg(null);
    try {
      if (mode === "disable_completely") {
        await disableUserMfa(target.id);
        setResetTargetUser(null);
        await onChanged(
          `MFA deactivated for ${target.email} — they can log in immediately without MFA.`
        );
      } else {
        await resetUserMfa(target.id, true);
        setResetTargetUser(null);
        await onChanged(
          `MFA key cleared for ${target.email} — they will re-enroll Microsoft Authenticator at next login.`
        );
      }
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Could not reset or disable user MFA.";
      setErrorMsg(detail);
    } finally {
      setBusyUserId(null);
    }
  }

  async function handleConfirmSendPasswordReset() {
    if (!pwResetUser) return;
    const target = pwResetUser;
    setBusyUserId(target.id);
    setErrorMsg(null);
    try {
      const res = await adminSendPasswordReset(target.id);
      setPwResetUser(null);
      setShowTempPwForm(false);
      setTempPassword("");
      await onChanged(res.message);
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Could not send password reset email.";
      setErrorMsg(detail);
    } finally {
      setBusyUserId(null);
    }
  }

  async function handleSetTempPasswordSubmit(e: FormEvent) {
    e.preventDefault();
    if (!pwResetUser || tempPassword.length < 8) return;
    const target = pwResetUser;
    setBusyUserId(target.id);
    setErrorMsg(null);
    try {
      const res = await adminSetTempPassword(target.id, tempPassword);
      setPwResetUser(null);
      setShowTempPwForm(false);
      setTempPassword("");
      await onChanged(res.message);
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Could not update temporary password.";
      setErrorMsg(detail);
    } finally {
      setBusyUserId(null);
    }
  }

  async function openManageAccess(target: User) {
    setAccessUser(target);
    setAccessSearch("");
    setShowSelectedOnly(false);
    setLoadingAccess(true);
    setErrorMsg(null);
    try {
      const [accessData, findingsRes] = await Promise.all([
        fetchUserAccess(target.id),
        fetchFindings({ limit: 200 }),
      ]);
      setAllFindings(findingsRes.items);
      setSelectedFindingIds(new Set(accessData.effective_finding_ids));
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Failed to load vulnerability access grants.";
      setErrorMsg(detail);
    } finally {
      setLoadingAccess(false);
    }
  }

  function toggleFindingSelection(findingId: string) {
    setSelectedFindingIds((prev) => {
      const next = new Set(prev);
      if (next.has(findingId)) {
        next.delete(findingId);
      } else {
        next.add(findingId);
      }
      return next;
    });
  }

  async function handleSaveAccess() {
    if (!accessUser) return;
    setSavingAccess(true);
    setErrorMsg(null);
    try {
      const ids = Array.from(selectedFindingIds);
      await updateUserAccess(accessUser.id, ids);
      const userLabel = accessUser.full_name;
      setAccessUser(null);
      await onChanged(
        `Updated vulnerability access for ${userLabel} (${ids.length} finding(s) granted).`
      );
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Could not save access grants.";
      setErrorMsg(detail);
    } finally {
      setSavingAccess(false);
    }
  }

  const filteredAccessFindings = useMemo(() => {
    const q = accessSearch.trim().toLowerCase();
    return allFindings.filter((f) => {
      if (showSelectedOnly && !selectedFindingIds.has(f.id)) return false;
      if (!q) return true;
      return (
        f.vulnerability.cve_id.toLowerCase().includes(q) ||
        f.vulnerability.title.toLowerCase().includes(q) ||
        (f.cwe_id || "").toLowerCase().includes(q) ||
        f.asset.hostname.toLowerCase().includes(q) ||
        f.scanner_type.toLowerCase().includes(q)
      );
    });
  }, [allFindings, accessSearch, showSelectedOnly, selectedFindingIds]);

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="border-b border-[#1E293B] pb-5">
        <p className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#3B82F6]">
          IDENTITY &amp; GOVERNANCE // RBAC, SCOPED AUTHORIZATION &amp; MFA
        </p>
        <h1 className="mt-1 text-2xl font-semibold tracking-tight text-[#F1F5F9]">
          Access &amp; Users
        </h1>
        <p className="mt-1 text-xs text-[#94A3B8]">
          Provision accounts, enforce per-vulnerability access for Developer roles, manage Microsoft Authenticator MFA, scoped CI/CD API tokens, and outbound webhooks.
        </p>

        <div
          role="tablist"
          aria-label="Governance sections"
          className="mt-4 flex flex-wrap items-center gap-1.5"
        >
          <button
            type="button"
            role="tab"
            aria-selected={activeSection === "team"}
            onClick={() => setActiveSection("team")}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
              activeSection === "team"
                ? "border-[#3B82F6]/45 bg-[#3B82F6]/15 text-[#93C5FD]"
                : "border-[#1E293B] bg-[#111827] text-[#94A3B8] hover:text-[#F1F5F9]"
            }`}
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            <span>Team &amp; MFA</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeSection === "tokens"}
            onClick={() => setActiveSection("tokens")}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
              activeSection === "tokens"
                ? "border-[#3B82F6]/45 bg-[#3B82F6]/15 text-[#93C5FD]"
                : "border-[#1E293B] bg-[#111827] text-[#94A3B8] hover:text-[#F1F5F9]"
            }`}
          >
            <KeyRound className="h-3.5 w-3.5" />
            <span>CI/CD API Tokens &amp; Gate</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeSection === "webhooks"}
            onClick={() => setActiveSection("webhooks")}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
              activeSection === "webhooks"
                ? "border-[#3B82F6]/45 bg-[#3B82F6]/15 text-[#93C5FD]"
                : "border-[#1E293B] bg-[#111827] text-[#94A3B8] hover:text-[#F1F5F9]"
            }`}
          >
            <Webhook className="h-3.5 w-3.5" />
            <span>Outbound Webhooks</span>
          </button>
        </div>
      </div>

      {activeSection === "tokens" && <CiTokensPanel />}
      {activeSection === "webhooks" && <WebhooksPanel />}

      {activeSection === "team" && (
        <>
          {errorMsg && (
            <div
              role="alert"
              className="rounded-lg border border-[#EF4444]/35 bg-[#EF4444]/12 px-4 py-3 text-xs text-[#FCA5A5]"
            >
              {errorMsg}
            </div>
          )}

          {/* Add User Bar */}
      <section className="rounded-xl border border-[#1E293B] bg-[#111827] p-5">
        <div className="mb-3 flex items-center gap-2">
          <UserPlus className="h-4 w-4 text-[#3B82F6]" />
          <h2 className="text-sm font-semibold text-[#F1F5F9]">Add User</h2>
        </div>

        <form onSubmit={handleCreateUser} className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <div>
            <label htmlFor="access-new-name" className="sr-only">
              Full name
            </label>
            <input
              id="access-new-name"
              type="text"
              required
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="Full name (e.g. Dev1)"
              className="w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-base text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none sm:text-sm"
            />
          </div>

          <div>
            <label htmlFor="access-new-email" className="sr-only">
              Email address
            </label>
            <input
              id="access-new-email"
              type="email"
              required
              value={newEmail}
              onChange={(e) => setNewEmail(e.target.value)}
              placeholder="Email address"
              className="w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-base text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none sm:text-sm"
            />
          </div>

          <div>
            <label htmlFor="access-new-password" className="sr-only">
              Temporary password
            </label>
            <input
              id="access-new-password"
              type="password"
              required
              minLength={8}
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              placeholder="Password (min 8 chars)"
              className="w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-base text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none sm:text-sm"
            />
          </div>

          <div>
            <label htmlFor="access-new-role" className="sr-only">
              Role
            </label>
            <select
              id="access-new-role"
              value={newRole}
              onChange={(e) => setNewRole(e.target.value as UserRole)}
              className="w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-sm text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
            >
              {ROLE_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <button
            type="submit"
            disabled={creating}
            className="inline-flex items-center justify-center gap-2 rounded-lg bg-[#3B82F6] px-4 py-2 text-xs font-semibold text-white transition hover:bg-[#2563EB] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#93C5FD] disabled:opacity-50"
          >
            {creating ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <UserPlus className="h-4 w-4 shrink-0" />
            )}
            <span>{creating ? "Creating..." : "Add User"}</span>
          </button>
        </form>
      </section>

      {/* Top MFA Policy Bar */}
      <section className="rounded-xl border border-[#1E293B] bg-[#111827] px-5 py-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[#3B82F6]/35 bg-[#3B82F6]/12 text-[#3B82F6]">
              <ShieldAlert className="h-4 w-4" />
            </div>
            <div>
              <h2 className="text-sm font-semibold text-[#F1F5F9]">Global MFA Enforcement Policy</h2>
              <p className="mt-0.5 text-xs text-[#94A3B8]">
                Users without MFA will be prompted to set up Microsoft Authenticator at next login.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-5">
            <label className="flex cursor-pointer items-center gap-2.5 text-xs font-medium text-[#F1F5F9]">
              <button
                type="button"
                role="switch"
                aria-checked={globalPolicy.enforce_mfa_for_admins}
                disabled={savingGlobalPolicy}
                onClick={() => handleGlobalPolicyToggle("enforce_mfa_for_admins")}
                className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6] disabled:opacity-50 ${
                  globalPolicy.enforce_mfa_for_admins
                    ? "border-[#3B82F6] bg-[#3B82F6]"
                    : "border-[#1E293B] bg-[#0B0F19]"
                }`}
              >
                <span
                  className={`inline-block h-3.5 w-3.5 rounded-full bg-white transition-transform ${
                    globalPolicy.enforce_mfa_for_admins ? "translate-x-4" : "translate-x-0.5"
                  }`}
                />
              </button>
              <span>Enforce MFA for all Admins</span>
            </label>

            <label className="flex cursor-pointer items-center gap-2.5 text-xs font-medium text-[#F1F5F9]">
              <button
                type="button"
                role="switch"
                aria-checked={globalPolicy.enforce_mfa_for_all}
                disabled={savingGlobalPolicy}
                onClick={() => handleGlobalPolicyToggle("enforce_mfa_for_all")}
                className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6] disabled:opacity-50 ${
                  globalPolicy.enforce_mfa_for_all
                    ? "border-[#3B82F6] bg-[#3B82F6]"
                    : "border-[#1E293B] bg-[#0B0F19]"
                }`}
              >
                <span
                  className={`inline-block h-3.5 w-3.5 rounded-full bg-white transition-transform ${
                    globalPolicy.enforce_mfa_for_all ? "translate-x-4" : "translate-x-0.5"
                  }`}
                />
              </button>
              <span>Enforce MFA for all Users</span>
            </label>
          </div>
        </div>
      </section>

      {/* Full Users & Access Table */}
      <section className="rounded-xl border border-[#1E293B] bg-[#111827]">
        <div className="flex items-center justify-between border-b border-[#1E293B] px-5 py-4">
          <div>
            <h2 className="text-sm font-semibold text-[#F1F5F9]">Users &amp; Access</h2>
            <p className="mt-0.5 text-xs text-[#94A3B8]">
              {users.length} registered account(s) · Admins can enforce, reset, or deactivate MFA on any account including other Admins.
            </p>
          </div>
        </div>

        <div className="overflow-x-visible">
          <table className="w-full border-collapse text-left text-sm">
            <thead className="border-b border-[#1E293B] bg-[#172033] font-mono text-[11px] uppercase tracking-[0.06em] text-[#94A3B8]">
              <tr>
                <th className="px-4 py-3">User</th>
                <th className="px-4 py-3">Role</th>
                <th className="px-4 py-3">MFA Status</th>
                <th className="px-4 py-3">Assigned Findings</th>
                <th className="px-4 py-3">Account Status</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E293B]">
              {users.map((u) => {
                const isSelf = u.id === currentUser.id;
                const isBusy = busyUserId === u.id;
                const isPending = !u.mfa_enabled && (u.mfa_required || u.mfa_effectively_required);
                const canResetOrDisable = u.mfa_enabled || u.mfa_required;
                const menuOpen = openMfaMenuUserId === u.id;

                return (
                  <tr key={u.id} className="transition hover:bg-[#172033]">
                    {/* User Name & Email */}
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-3">
                        <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-[#3B82F6]/35 bg-[#3B82F6]/12 font-mono text-xs font-semibold text-[#93C5FD]">
                          {getInitials(u.full_name)}
                        </span>
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <p className="truncate text-sm font-medium text-[#F1F5F9]">
                              {u.full_name}
                            </p>
                            {isSelf && (
                              <span className="rounded border border-[#3B82F6]/35 bg-[#3B82F6]/12 px-1.5 py-0.5 font-mono text-[10px] text-[#93C5FD]">
                                You
                              </span>
                            )}
                          </div>
                          <p className="truncate font-mono text-xs text-[#64748B]">{u.email}</p>
                        </div>
                      </div>
                    </td>

                    {/* Inline Role Dropdown */}
                    <td className="px-4 py-3">
                      <select
                        aria-label={`Role for ${u.full_name}`}
                        disabled={isSelf || isBusy}
                        value={u.role}
                        onChange={(e) => handleRoleChange(u, e.target.value as UserRole)}
                        className="rounded-lg border border-[#1E293B] bg-[#0B0F19] px-2.5 py-1.5 text-xs font-medium text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none disabled:opacity-50"
                      >
                        {ROLE_OPTIONS.map((opt) => (
                          <option key={opt.value} value={opt.value}>
                            {opt.label}
                          </option>
                        ))}
                      </select>
                    </td>

                    {/* MFA Status (3 clear states) */}
                    <td className="px-4 py-3">
                      {u.mfa_enabled ? (
                        <span className="inline-flex items-center gap-1.5 rounded-md border border-[#10B981]/35 bg-[#10B981]/12 px-2 py-0.5 font-mono text-[11px] text-[#6EE7B7]">
                          <ShieldCheck className="h-3 w-3 shrink-0" />
                          Enabled
                        </span>
                      ) : isPending ? (
                        <span className="inline-flex items-center gap-1.5 rounded-md border border-[#EAB308]/35 bg-[#EAB308]/12 px-2 py-0.5 font-mono text-[11px] text-[#FDE047]">
                          <Clock className="h-3 w-3 shrink-0" />
                          Required (Pending)
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 rounded-md border border-[#1E293B] bg-[#0B0F19] px-2 py-0.5 font-mono text-[11px] text-[#64748B]">
                          <ShieldOff className="h-3 w-3 shrink-0" />
                          Not Set
                        </span>
                      )}
                    </td>

                    {/* Assigned Findings Count Pill */}
                    <td className="px-4 py-3">
                      <span className="inline-flex items-center gap-1.5 rounded-full border border-[#1E293B] bg-[#0B0F19] px-2.5 py-0.5 font-mono text-xs tabular-nums text-[#F1F5F9]">
                        {u.role === "Developer" ? (
                          <>
                            <Lock className="h-3 w-3 text-[#3B82F6]" />
                            {u.assigned_findings_count} scoped
                          </>
                        ) : (
                          <span>{u.assigned_findings_count} assigned</span>
                        )}
                      </span>
                    </td>

                    {/* Account Status */}
                    <td className="px-4 py-3">
                      {u.is_active ? (
                        <span className="inline-flex items-center gap-1.5 rounded-md border border-[#10B981]/30 bg-[#10B981]/12 px-2 py-0.5 font-mono text-[11px] text-[#6EE7B7]">
                          <CheckCircle2 className="h-3 w-3 shrink-0" />
                          Active
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 rounded-md border border-[#EF4444]/35 bg-[#EF4444]/12 px-2 py-0.5 font-mono text-[11px] text-[#FCA5A5]">
                          Disabled
                        </span>
                      )}
                    </td>

                    {/* Actions */}
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap items-center justify-end gap-1.5">
                        {isSelf && !u.mfa_enabled && (
                          <button
                            type="button"
                            onClick={onOpenMyMfaSetup}
                            className="inline-flex items-center gap-1.5 rounded-lg bg-[#3B82F6] px-2.5 py-1.5 text-xs font-semibold text-white transition hover:bg-[#2563EB] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#93C5FD]"
                          >
                            <Smartphone className="h-3.5 w-3.5 shrink-0" />
                            <span>Set up My MFA</span>
                          </button>
                        )}

                        <button
                          type="button"
                          onClick={() => openManageAccess(u)}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-[#3B82F6]/40 bg-[#3B82F6]/12 px-2.5 py-1.5 text-xs font-medium text-[#93C5FD] transition hover:bg-[#3B82F6]/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6]"
                        >
                          <SlidersHorizontal className="h-3.5 w-3.5 shrink-0" />
                          <span>Manage Access</span>
                        </button>

                        {/* MFA Actions Dropdown */}
                        <div className="relative" onClick={(e) => e.stopPropagation()}>
                          <button
                            type="button"
                            disabled={isBusy}
                            aria-haspopup="menu"
                            aria-expanded={menuOpen}
                            onClick={() =>
                              setOpenMfaMenuUserId((prev) => (prev === u.id ? null : u.id))
                            }
                            className="inline-flex items-center gap-1 rounded-lg border border-[#1E293B] bg-[#0B0F19] px-2.5 py-1.5 text-xs font-medium text-[#F1F5F9] transition hover:border-[#3B82F6]/50 hover:bg-[#172033] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6] disabled:opacity-50"
                          >
                            <KeyRound className="h-3.5 w-3.5 shrink-0 text-[#3B82F6]" />
                            <span>MFA</span>
                            <ChevronDown className="h-3 w-3 text-[#64748B]" />
                          </button>

                          {menuOpen && (
                            <div
                              role="menu"
                              aria-label={`MFA actions for ${u.full_name}`}
                              className="absolute right-0 top-full z-30 mt-1.5 w-56 rounded-xl border border-[#1E293B] bg-[#172033] p-1.5 shadow-xl"
                            >
                              {u.mfa_required ? (
                                <button
                                  type="button"
                                  role="menuitem"
                                  onClick={() => handleToggleUserMfaRequired(u, false)}
                                  className="flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left text-xs text-[#F1F5F9] transition hover:bg-[#111827]"
                                >
                                  <ShieldOff className="h-3.5 w-3.5 shrink-0 text-[#94A3B8]" />
                                  <span>Remove MFA Requirement</span>
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  role="menuitem"
                                  onClick={() => handleToggleUserMfaRequired(u, true)}
                                  className="flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left text-xs text-[#F1F5F9] transition hover:bg-[#111827]"
                                >
                                  <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-[#EAB308]" />
                                  <span>Require / Enforce MFA</span>
                                </button>
                              )}

                              {isSelf && !u.mfa_enabled && (
                                <button
                                  type="button"
                                  role="menuitem"
                                  onClick={() => {
                                    setOpenMfaMenuUserId(null);
                                    onOpenMyMfaSetup();
                                  }}
                                  className="flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left text-xs text-[#93C5FD] transition hover:bg-[#111827]"
                                >
                                  <Smartphone className="h-3.5 w-3.5 shrink-0 text-[#3B82F6]" />
                                  <span>Set up My MFA Now</span>
                                </button>
                              )}

                              <div className="my-1 border-t border-[#1E293B]" />

                              <button
                                type="button"
                                role="menuitem"
                                disabled={!canResetOrDisable}
                                onClick={() => {
                                  setOpenMfaMenuUserId(null);
                                  setResetTargetUser(u);
                                }}
                                className="flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left text-xs text-[#FCA5A5] transition hover:bg-[#EF4444]/12 disabled:cursor-not-allowed disabled:opacity-40"
                              >
                                <KeyRound className="h-3.5 w-3.5 shrink-0 text-[#EF4444]" />
                                <span>Reset / Disable MFA...</span>
                              </button>
                            </div>
                          )}
                        </div>

                        <button
                          type="button"
                          disabled={isBusy || !u.is_active}
                          onClick={() => {
                            setPwResetUser(u);
                            setShowTempPwForm(false);
                            setTempPassword("");
                          }}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-[#1E293B] bg-[#0B0F19] px-2.5 py-1.5 text-xs font-medium text-[#F1F5F9] transition hover:border-[#3B82F6]/50 hover:bg-[#172033] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6] disabled:cursor-not-allowed disabled:opacity-40"
                        >
                          <Mail className="h-3.5 w-3.5 shrink-0 text-[#3B82F6]" />
                          <span>Reset Password</span>
                        </button>

                        <button
                          type="button"
                          disabled={isSelf || isBusy}
                          onClick={() => handleToggleActive(u)}
                          className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6] disabled:cursor-not-allowed disabled:opacity-40 ${
                            u.is_active
                              ? "border-[#1E293B] bg-[#0B0F19] text-[#94A3B8] hover:border-[#EF4444]/40 hover:text-[#FCA5A5]"
                              : "border-[#10B981]/35 bg-[#10B981]/12 text-[#6EE7B7] hover:bg-[#10B981]/20"
                          }`}
                        >
                          {u.is_active ? (
                            <>
                              <UserX className="h-3.5 w-3.5 shrink-0" />
                              <span>Disable</span>
                            </>
                          ) : (
                            <>
                              <UserCheck className="h-3.5 w-3.5 shrink-0" />
                              <span>Enable</span>
                            </>
                          )}
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
        </>
      )}

      {/* Admin Password Reset Confirmation Modal */}
      {pwResetUser && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-[#0B0F19]/80 p-4 backdrop-blur-sm"
          onClick={() => setPwResetUser(null)}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Send password reset link confirmation"
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-md rounded-2xl border border-[#1E293B] bg-[#111827] p-6"
          >
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-start gap-3">
                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[#3B82F6]/35 bg-[#3B82F6]/12 text-[#3B82F6]">
                  <Mail className="h-5 w-5" />
                </div>
                <div>
                  <h3 className="text-base font-semibold text-[#F1F5F9]">Reset User Password</h3>
                  <p className="mt-0.5 font-mono text-xs text-[#94A3B8]">
                    {pwResetUser.full_name} ({pwResetUser.role})
                  </p>
                </div>
              </div>
              <button
                type="button"
                aria-label="Close password reset modal"
                onClick={() => setPwResetUser(null)}
                className="rounded-lg border border-[#1E293B] bg-[#0B0F19] p-1 text-[#94A3B8] hover:text-[#F1F5F9]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <p className="mt-4 rounded-lg border border-[#1E293B] bg-[#0B0F19] p-3.5 text-xs leading-relaxed text-[#F1F5F9]">
              Send a password reset link to{" "}
              <span className="font-mono font-semibold text-[#93C5FD]">{pwResetUser.email}</span>?
              The single-use link expires in 30 minutes and is delivered via configured Gmail SMTP.
            </p>

            <div className="mt-5 space-y-2.5">
              <button
                type="button"
                disabled={busyUserId === pwResetUser.id}
                onClick={handleConfirmSendPasswordReset}
                className="flex w-full items-center justify-center gap-2 rounded-lg bg-[#3B82F6] px-4 py-2.5 text-xs font-semibold text-white transition hover:bg-[#2563EB] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#93C5FD] disabled:opacity-50"
              >
                {busyUserId === pwResetUser.id ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <Mail className="h-4 w-4 shrink-0" />
                )}
                <span>Send Link</span>
              </button>

              {!showTempPwForm ? (
                <button
                  type="button"
                  onClick={() => setShowTempPwForm(true)}
                  className="w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-4 py-2 text-xs font-medium text-[#94A3B8] hover:border-[#3B82F6]/40 hover:text-[#F1F5F9]"
                >
                  Or set a temporary password directly
                </button>
              ) : (
                <form
                  onSubmit={handleSetTempPasswordSubmit}
                  className="space-y-2.5 rounded-xl border border-[#1E293B] bg-[#0B0F19] p-3.5"
                >
                  <label
                    htmlFor="admin-temp-password"
                    className="block text-xs font-medium text-[#F1F5F9]"
                  >
                    Temporary Password (min 8 chars)
                  </label>
                  <input
                    id="admin-temp-password"
                    type="password"
                    required
                    minLength={8}
                    value={tempPassword}
                    onChange={(e) => setTempPassword(e.target.value)}
                    placeholder="Enter temporary password"
                    className="w-full rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-2 text-xs text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
                  />
                  <button
                    type="submit"
                    disabled={busyUserId === pwResetUser.id || tempPassword.length < 8}
                    className="w-full rounded-lg border border-[#3B82F6]/45 bg-[#3B82F6]/12 px-3 py-2 text-xs font-semibold text-[#93C5FD] hover:bg-[#3B82F6]/20 disabled:opacity-50"
                  >
                    Set Temporary Password
                  </button>
                </form>
              )}

              <button
                type="button"
                onClick={() => setPwResetUser(null)}
                className="w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-4 py-2 text-xs font-medium text-[#94A3B8] hover:text-[#F1F5F9]"
              >
                Cancel
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Reset / Disable MFA Confirmation Modal */}
      {resetTargetUser && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-[#0B0F19]/80 p-4 backdrop-blur-sm"
          onClick={() => setResetTargetUser(null)}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Reset or Disable MFA confirmation"
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-md rounded-2xl border border-[#1E293B] bg-[#111827] p-6"
          >
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-start gap-3">
                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[#F97316]/35 bg-[#F97316]/12 text-[#F97316]">
                  <AlertTriangle className="h-5 w-5" />
                </div>
                <div>
                  <h3 className="text-base font-semibold text-[#F1F5F9]">
                    Reset / Disable MFA
                  </h3>
                  <p className="mt-0.5 font-mono text-xs text-[#94A3B8]">
                    {resetTargetUser.full_name} ({resetTargetUser.email})
                  </p>
                </div>
              </div>
              <button
                type="button"
                aria-label="Close modal"
                onClick={() => setResetTargetUser(null)}
                className="rounded-lg border border-[#1E293B] bg-[#0B0F19] p-1 text-[#94A3B8] hover:text-[#F1F5F9]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <p className="mt-4 rounded-lg border border-[#1E293B] bg-[#0B0F19] p-3.5 text-xs leading-relaxed text-[#F1F5F9]">
              This clears the user&apos;s Microsoft Authenticator key so they can regain access.
              Choose whether to allow immediate password-only login or require fresh MFA enrollment at next sign-in.
            </p>

            <div className="mt-5 space-y-2.5">
              <button
                type="button"
                disabled={busyUserId === resetTargetUser.id}
                onClick={() => handleConfirmResetOrDisable("disable_completely")}
                className="flex w-full items-center justify-center gap-2 rounded-lg bg-[#EF4444] px-4 py-2.5 text-xs font-semibold text-white transition hover:bg-[#DC2626] disabled:opacity-50"
              >
                <ShieldOff className="h-4 w-4 shrink-0" />
                <span>Disable MFA &amp; Waive Requirement (Immediate Login)</span>
              </button>

              <button
                type="button"
                disabled={busyUserId === resetTargetUser.id}
                onClick={() => handleConfirmResetOrDisable("reset_keep_required")}
                className="flex w-full items-center justify-center gap-2 rounded-lg border border-[#3B82F6]/45 bg-[#3B82F6]/12 px-4 py-2.5 text-xs font-semibold text-[#93C5FD] transition hover:bg-[#3B82F6]/20 disabled:opacity-50"
              >
                <KeyRound className="h-4 w-4 shrink-0" />
                <span>Reset Key Only (Require New QR Setup on Login)</span>
              </button>

              <button
                type="button"
                onClick={() => setResetTargetUser(null)}
                className="w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-4 py-2 text-xs font-medium text-[#94A3B8] hover:text-[#F1F5F9]"
              >
                Cancel
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Manage Access Slide-Over Drawer */}
      {accessUser && (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-[#0B0F19]/80 backdrop-blur-sm"
          onClick={() => setAccessUser(null)}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label={`Manage vulnerability access for ${accessUser.full_name}`}
            onClick={(e) => e.stopPropagation()}
            className="flex h-full w-full max-w-2xl flex-col border-l border-[#1E293B] bg-[#111827]"
          >
            {/* Header */}
            <div className="border-b border-[#1E293B] bg-[#172033] px-6 py-4">
              <div className="flex items-start justify-between gap-4">
                <div>
                  <p className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#3B82F6]">
                    VULNERABILITY-SCOPED AUTHORIZATION
                  </p>
                  <h2 className="mt-1 text-lg font-semibold text-[#F1F5F9]">
                    Manage Access — {accessUser.full_name}
                  </h2>
                  <p className="mt-0.5 font-mono text-xs text-[#94A3B8]">
                    {accessUser.email} · {accessUser.role}
                  </p>
                </div>
                <button
                  type="button"
                  aria-label="Close access drawer"
                  onClick={() => setAccessUser(null)}
                  className="rounded-lg border border-[#1E293B] bg-[#111827] p-1.5 text-[#94A3B8] hover:text-[#F1F5F9]"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              <p className="mt-3 rounded-lg border border-[#3B82F6]/30 bg-[#3B82F6]/10 px-3 py-2 text-xs text-[#93C5FD]">
                {accessUser.role === "Developer"
                  ? "Strict scoping active: this Developer can only view, comment on, and update vulnerabilities checked below. All other finding IDs return 403 Forbidden."
                  : "Grant specific vulnerabilities below. Note: strict hiding only applies when the user's role is set to Developer."}
              </p>

              {/* Search & Selection Controls */}
              <div className="mt-3 flex flex-wrap items-center gap-2">
                <div className="relative min-w-[200px] flex-1">
                  <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-[#64748B]" />
                  <input
                    type="search"
                    value={accessSearch}
                    onChange={(e) => setAccessSearch(e.target.value)}
                    placeholder="Filter by CVE, CWE-89, title, or host (e.g. lab-sqli-web)..."
                    className="w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] py-2 pl-9 pr-3 text-xs text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
                  />
                </div>
                <button
                  type="button"
                  onClick={() => setShowSelectedOnly((prev) => !prev)}
                  className={`rounded-lg border px-3 py-2 text-xs font-medium transition ${
                    showSelectedOnly
                      ? "border-[#3B82F6] bg-[#3B82F6]/15 text-[#93C5FD]"
                      : "border-[#1E293B] bg-[#0B0F19] text-[#94A3B8] hover:text-[#F1F5F9]"
                  }`}
                >
                  Selected ({selectedFindingIds.size})
                </button>
                <button
                  type="button"
                  onClick={() => setSelectedFindingIds(new Set())}
                  className="rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-xs font-medium text-[#94A3B8] hover:text-[#F1F5F9]"
                >
                  Clear All
                </button>
              </div>
            </div>

            {/* Checkbox Findings List */}
            <div className="flex-1 overflow-y-auto overscroll-contain p-4">
              {loadingAccess ? (
                <div className="flex items-center justify-center py-12 text-xs text-[#94A3B8]">
                  <Loader2 className="mr-2 h-4 w-4 animate-spin text-[#3B82F6]" />
                  Loading vulnerabilities...
                </div>
              ) : filteredAccessFindings.length === 0 ? (
                <div className="py-12 text-center text-xs text-[#64748B]">
                  No findings match your search filter.
                </div>
              ) : (
                <div className="space-y-2">
                  {filteredAccessFindings.map((f) => {
                    const checked = selectedFindingIds.has(f.id);
                    return (
                      <label
                        key={f.id}
                        className={`flex cursor-pointer items-start gap-3 rounded-xl border p-3 transition ${
                          checked
                            ? "border-[#3B82F6]/60 bg-[#3B82F6]/10"
                            : "border-[#1E293B] bg-[#0B0F19] hover:bg-[#172033]"
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleFindingSelection(f.id)}
                          className="mt-0.5 h-4 w-4 shrink-0 rounded border-[#1E293B] bg-[#111827] text-[#3B82F6] focus:ring-[#3B82F6]"
                        />
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span
                              className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                                SEVERITY_BADGE[f.severity_label]
                              }`}
                            >
                              {f.severity_label}
                            </span>
                            <span className="font-mono text-xs font-semibold text-[#60A5FA]">
                              {f.vulnerability.cve_id}
                            </span>
                            {f.cwe_id && (
                              <span className="rounded border border-[#1E293B] bg-[#111827] px-1.5 py-0.5 font-mono text-[10px] text-[#94A3B8]">
                                {f.cwe_id}
                              </span>
                            )}
                            <span className="ml-auto font-mono text-[11px] tabular-nums text-[#94A3B8]">
                              Risk {f.calculated_risk.toFixed(1)}
                            </span>
                          </div>
                          <p className="mt-1 truncate text-xs font-medium text-[#F1F5F9]">
                            {f.vulnerability.title}
                          </p>
                          <p className="mt-0.5 truncate font-mono text-[11px] text-[#64748B]">
                            {f.asset.hostname} · {f.scanner_type}
                            {f.endpoint_url ? ` · ${f.endpoint_url}` : ""}
                          </p>
                        </div>
                      </label>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Footer */}
            <div className="flex items-center justify-between gap-3 border-t border-[#1E293B] bg-[#172033] px-6 py-4">
              <span className="font-mono text-xs tabular-nums text-[#94A3B8]">
                {selectedFindingIds.size} finding(s) granted
              </span>
              <div className="flex items-center gap-2.5">
                <button
                  type="button"
                  onClick={() => setAccessUser(null)}
                  className="rounded-lg border border-[#1E293B] bg-[#0B0F19] px-4 py-2 text-xs font-medium text-[#94A3B8] hover:text-[#F1F5F9]"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  disabled={savingAccess || loadingAccess}
                  onClick={handleSaveAccess}
                  className="inline-flex items-center gap-2 rounded-lg bg-[#3B82F6] px-4 py-2 text-xs font-semibold text-white transition hover:bg-[#2563EB] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#93C5FD] disabled:opacity-50"
                >
                  {savingAccess && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                  <span>{savingAccess ? "Saving..." : "Save Access"}</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
