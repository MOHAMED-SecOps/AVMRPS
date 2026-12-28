import { useEffect, useState, type FormEvent } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  KeyRound,
  Loader2,
  ShieldCheck,
  Smartphone,
  X,
} from "lucide-react";
import type { MfaSetupResponse, User } from "../types";
import { disableMfa, setupMfa, verifyMfaSetup } from "../services/api";

interface SecuritySettingsModalProps {
  isOpen: boolean;
  user: User;
  onClose: () => void;
  onMfaChanged: (notice?: string) => Promise<void>;
}

export function SecuritySettingsModal({
  isOpen,
  user,
  onClose,
  onMfaChanged,
}: SecuritySettingsModalProps) {
  const [setupData, setSetupData] = useState<MfaSetupResponse | null>(null);
  const [verifyCode, setVerifyCode] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [copiedSecret, setCopiedSecret] = useState(false);
  const [copiedRecovery, setCopiedRecovery] = useState(false);

  const [showDisableForm, setShowDisableForm] = useState(false);
  const [disablePassword, setDisablePassword] = useState("");
  const [disableCode, setDisableCode] = useState("");

  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    setSetupData(null);
    setVerifyCode("");
    setRecoveryCodes(null);
    setShowDisableForm(false);
    setDisablePassword("");
    setDisableCode("");
    setErrorMsg(null);
    setCopiedSecret(false);
    setCopiedRecovery(false);
  }, [isOpen]);

  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  async function handleStartSetup() {
    setBusy(true);
    setErrorMsg(null);
    try {
      const data = await setupMfa();
      setSetupData(data);
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Could not start MFA setup.";
      setErrorMsg(detail);
    } finally {
      setBusy(false);
    }
  }

  async function handleVerifySetup(e: FormEvent) {
    e.preventDefault();
    if (!verifyCode.trim()) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await verifyMfaSetup(verifyCode);
      setRecoveryCodes(res.recovery_codes);
      setSetupData(null);
      setVerifyCode("");
      await onMfaChanged("Microsoft Authenticator MFA enabled on your account.");
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Invalid 6-digit verification code.";
      setErrorMsg(detail);
    } finally {
      setBusy(false);
    }
  }

  async function handleDisableMfa(e: FormEvent) {
    e.preventDefault();
    if (!disablePassword.trim() && !disableCode.trim()) {
      setErrorMsg("Enter your current password or a 6-digit authenticator code.");
      return;
    }
    setBusy(true);
    setErrorMsg(null);
    try {
      await disableMfa({
        password: disablePassword.trim() || undefined,
        code: disableCode.trim() || undefined,
      });
      setShowDisableForm(false);
      setDisablePassword("");
      setDisableCode("");
      await onMfaChanged("Two-factor authentication has been disabled.");
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Verification failed. Could not disable MFA.";
      setErrorMsg(detail);
    } finally {
      setBusy(false);
    }
  }

  async function copyText(text: string, which: "secret" | "recovery") {
    try {
      await navigator.clipboard.writeText(text);
      if (which === "secret") {
        setCopiedSecret(true);
        window.setTimeout(() => setCopiedSecret(false), 2000);
      } else {
        setCopiedRecovery(true);
        window.setTimeout(() => setCopiedRecovery(false), 2000);
      }
    } catch {
      // clipboard API fallback ignored
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#0B0F19]/80 p-4 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Profile and Security Settings"
        onClick={(e) => e.stopPropagation()}
        className="max-h-[90vh] w-full max-w-lg overflow-y-auto overscroll-contain rounded-2xl border border-[#1E293B] bg-[#111827] p-6"
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-4 border-b border-[#1E293B] pb-4">
          <div>
            <p className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#3B82F6]">
              ACCOUNT // SECURITY SETTINGS
            </p>
            <h2 className="mt-1 text-lg font-semibold text-[#F1F5F9]">
              Profile &amp; Multi-Factor Authentication
            </h2>
          </div>
          <button
            type="button"
            aria-label="Close security settings"
            onClick={onClose}
            className="rounded-lg border border-[#1E293B] bg-[#0B0F19] p-1.5 text-[#94A3B8] hover:text-[#F1F5F9]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Profile Summary */}
        <div className="mt-4 rounded-xl border border-[#1E293B] bg-[#0B0F19] p-4">
          <div className="flex items-center justify-between gap-3">
            <div className="min-w-0">
              <p className="truncate text-sm font-semibold text-[#F1F5F9]">{user.full_name}</p>
              <p className="truncate font-mono text-xs text-[#94A3B8]">{user.email}</p>
            </div>
            <span className="shrink-0 rounded-md border border-[#3B82F6]/35 bg-[#3B82F6]/12 px-2.5 py-1 font-mono text-[11px] text-[#93C5FD]">
              {user.role}
            </span>
          </div>
        </div>

        {errorMsg && (
          <div
            role="alert"
            className="mt-4 rounded-lg border border-[#EF4444]/35 bg-[#EF4444]/12 px-3.5 py-2.5 text-xs text-[#FCA5A5]"
          >
            {errorMsg}
          </div>
        )}

        {/* Recovery Codes Screen (immediately after verify-setup) */}
        {recoveryCodes ? (
          <div className="mt-5 space-y-4 rounded-xl border border-[#10B981]/35 bg-[#10B981]/10 p-4">
            <div className="flex items-start gap-2.5">
              <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-[#10B981]" />
              <div>
                <h3 className="text-sm font-semibold text-[#F1F5F9]">
                  Microsoft Authenticator Enabled
                </h3>
                <p className="mt-1 text-xs leading-relaxed text-[#94A3B8]">
                  Save these 8 one-time recovery codes in a password manager. Each code can be used once if you lose access to your phone.
                </p>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2 rounded-lg border border-[#1E293B] bg-[#0B0F19] p-3 font-mono text-xs text-[#F1F5F9]">
              {recoveryCodes.map((code) => (
                <div
                  key={code}
                  className="rounded border border-[#1E293B] bg-[#111827] px-2.5 py-1.5 text-center tracking-wider"
                >
                  {code}
                </div>
              ))}
            </div>

            <div className="flex items-center justify-between gap-2">
              <button
                type="button"
                onClick={() => copyText(recoveryCodes.join("\n"), "recovery")}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-1.5 text-xs font-medium text-[#F1F5F9] hover:border-[#3B82F6]/50"
              >
                {copiedRecovery ? (
                  <Check className="h-3.5 w-3.5 text-[#10B981]" />
                ) : (
                  <Copy className="h-3.5 w-3.5 text-[#3B82F6]" />
                )}
                <span>{copiedRecovery ? "Copied Codes" : "Copy All Codes"}</span>
              </button>
              <button
                type="button"
                onClick={() => setRecoveryCodes(null)}
                className="rounded-lg bg-[#3B82F6] px-4 py-1.5 text-xs font-semibold text-white hover:bg-[#2563EB]"
              >
                Done
              </button>
            </div>
          </div>
        ) : user.mfa_enabled ? (
          /* MFA Enabled State */
          <div className="mt-5 space-y-4 rounded-xl border border-[#1E293B] bg-[#0B0F19] p-4">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-start gap-3">
                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[#10B981]/35 bg-[#10B981]/12 text-[#10B981]">
                  <ShieldCheck className="h-5 w-5" />
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-[#F1F5F9]">
                    TOTP Authenticator Active
                  </h3>
                  <p className="mt-0.5 text-xs text-[#94A3B8]">
                    Your account requires a 6-digit Microsoft Authenticator code on every sign-in.
                  </p>
                </div>
              </div>
              <span className="shrink-0 rounded-md border border-[#10B981]/35 bg-[#10B981]/12 px-2 py-0.5 font-mono text-[10px] text-[#6EE7B7]">
                ENABLED
              </span>
            </div>

            {!showDisableForm ? (
              <div className="flex justify-end border-t border-[#1E293B] pt-3">
                <button
                  type="button"
                  onClick={() => setShowDisableForm(true)}
                  className="rounded-lg border border-[#EF4444]/40 bg-[#EF4444]/12 px-3 py-1.5 text-xs font-medium text-[#FCA5A5] hover:bg-[#EF4444]/20"
                >
                  Disable MFA
                </button>
              </div>
            ) : (
              <form
                onSubmit={handleDisableMfa}
                className="space-y-3 border-t border-[#1E293B] pt-3"
              >
                <p className="flex items-center gap-1.5 text-xs text-[#FDBA74]">
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-[#F97316]" />
                  Confirm with your current password or 6-digit authenticator code:
                </p>
                <div className="grid gap-2.5 sm:grid-cols-2">
                  <input
                    type="password"
                    value={disablePassword}
                    onChange={(e) => setDisablePassword(e.target.value)}
                    placeholder="Current password"
                    className="rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-2 text-xs text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
                  />
                  <input
                    type="text"
                    inputMode="numeric"
                    value={disableCode}
                    onChange={(e) => setDisableCode(e.target.value)}
                    placeholder="Or 6-digit TOTP code"
                    className="rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-2 font-mono text-xs text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
                  />
                </div>
                <div className="flex justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => setShowDisableForm(false)}
                    className="rounded-lg border border-[#1E293B] px-3 py-1.5 text-xs text-[#94A3B8] hover:text-[#F1F5F9]"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={busy}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-[#EF4444] px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-[#DC2626] disabled:opacity-50"
                  >
                    {busy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                    <span>Confirm Disable</span>
                  </button>
                </div>
              </form>
            )}
          </div>
        ) : setupData ? (
          /* MFA QR Enrollment Step */
          <form
            onSubmit={handleVerifySetup}
            className="mt-5 space-y-4 rounded-xl border border-[#3B82F6]/35 bg-[#0B0F19] p-4"
          >
            <div>
              <h3 className="text-sm font-semibold text-[#F1F5F9]">
                1. Scan QR Code in Microsoft Authenticator
              </h3>
              <p className="mt-1 text-xs text-[#94A3B8]">
                Open Microsoft Authenticator (or Google Authenticator / Authy), tap <strong className="text-[#F1F5F9]">+ → Other account</strong>, and scan this code.
              </p>
            </div>

            <div className="flex justify-center">
              <div className="rounded-xl border border-[#1E293B] bg-white p-3">
                <img
                  src={setupData.qr_code_data_url}
                  alt="Microsoft Authenticator TOTP QR Code"
                  className="h-48 w-48"
                />
              </div>
            </div>

            <div>
              <p className="font-mono text-[10px] uppercase tracking-[0.08em] text-[#64748B]">
                Manual Setup Key
              </p>
              <div className="mt-1 flex items-center gap-2 rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-2">
                <code className="min-w-0 flex-1 break-all font-mono text-xs tracking-wider text-[#93C5FD]">
                  {setupData.secret}
                </code>
                <button
                  type="button"
                  onClick={() => copyText(setupData.secret, "secret")}
                  className="inline-flex shrink-0 items-center gap-1 rounded border border-[#1E293B] bg-[#0B0F19] px-2 py-1 text-[11px] text-[#F1F5F9] hover:border-[#3B82F6]/50"
                >
                  {copiedSecret ? (
                    <Check className="h-3 w-3 text-[#10B981]" />
                  ) : (
                    <Copy className="h-3 w-3 text-[#3B82F6]" />
                  )}
                  <span>{copiedSecret ? "Copied" : "Copy"}</span>
                </button>
              </div>
            </div>

            <div>
              <label
                htmlFor="mfa-verify-code"
                className="block text-xs font-medium text-[#F1F5F9]"
              >
                2. Enter 6-Digit Verification Code
              </label>
              <input
                id="mfa-verify-code"
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                required
                maxLength={10}
                value={verifyCode}
                onChange={(e) => setVerifyCode(e.target.value)}
                placeholder="123456"
                className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-2.5 text-center font-mono text-lg tracking-[0.3em] text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
              />
            </div>

            <div className="flex items-center justify-end gap-2.5">
              <button
                type="button"
                onClick={() => setSetupData(null)}
                className="rounded-lg border border-[#1E293B] bg-[#111827] px-3.5 py-2 text-xs text-[#94A3B8] hover:text-[#F1F5F9]"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={busy || verifyCode.trim().length < 6}
                className="inline-flex items-center gap-2 rounded-lg bg-[#3B82F6] px-4 py-2 text-xs font-semibold text-white transition hover:bg-[#2563EB] disabled:opacity-50"
              >
                {busy ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <KeyRound className="h-3.5 w-3.5" />
                )}
                <span>{busy ? "Verifying..." : "Verify & Enable MFA"}</span>
              </button>
            </div>
          </form>
        ) : (
          /* MFA Not Yet Enabled */
          <div className="mt-5 space-y-4 rounded-xl border border-[#1E293B] bg-[#0B0F19] p-4">
            <div className="flex items-start gap-3">
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[#3B82F6]/35 bg-[#3B82F6]/12 text-[#3B82F6]">
                <Smartphone className="h-5 w-5" />
              </div>
              <div>
                <h3 className="text-sm font-semibold text-[#F1F5F9]">
                  Protect Your Account with TOTP MFA
                </h3>
                <p className="mt-1 text-xs leading-relaxed text-[#94A3B8]">
                  Link <strong className="text-[#F1F5F9]">Microsoft Authenticator</strong>, Google Authenticator, or Authy to require a 6-digit code whenever you sign in to AVMRPS.
                </p>
              </div>
            </div>

            <button
              type="button"
              disabled={busy}
              onClick={handleStartSetup}
              className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-[#3B82F6] px-4 py-2.5 text-xs font-semibold text-white transition hover:bg-[#2563EB] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#93C5FD] disabled:opacity-50"
            >
              {busy ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <ShieldCheck className="h-4 w-4 shrink-0" />
              )}
              <span>{busy ? "Generating QR Code..." : "Set up Microsoft Authenticator"}</span>
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
