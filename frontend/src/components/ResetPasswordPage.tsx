import { useState, type FormEvent } from "react";
import { AlertTriangle, ArrowLeft, CheckCircle2, KeyRound, Loader2 } from "lucide-react";
import { resetPassword } from "../services/api";

interface ResetPasswordPageProps {
  token: string;
  onBackToSignIn: () => void;
}

export function ResetPasswordPage({ token, onBackToSignIn }: ResetPasswordPageProps) {
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const missingToken = !token || token.trim().length < 16;

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setErrorMsg(null);

    if (newPassword.length < 8) {
      setErrorMsg("Password must be at least 8 characters long.");
      return;
    }
    if (newPassword !== confirmPassword) {
      setErrorMsg("Passwords do not match.");
      return;
    }

    setBusy(true);
    try {
      const res = await resetPassword(token, newPassword);
      setSuccessMsg(res.message);
      setNewPassword("");
      setConfirmPassword("");
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "This password reset link is invalid, expired, or has already been used.";
      setErrorMsg(detail);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#0B0F19] px-4 py-12">
      <div className="w-full max-w-md rounded-2xl border border-[#1E293B] bg-[#111827] p-7">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[#3B82F6]/35 bg-[#3B82F6]/12 text-[#3B82F6]">
            <KeyRound className="h-5 w-5" />
          </div>
          <div>
            <p className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#3B82F6]">
              AVMRPS // ACCOUNT RECOVERY
            </p>
            <h1 className="text-lg font-semibold text-[#F1F5F9]">Reset Your Password</h1>
          </div>
        </div>

        {successMsg ? (
          <div className="mt-5 space-y-4">
            <div className="flex items-start gap-2.5 rounded-xl border border-[#10B981]/35 bg-[#10B981]/12 p-4 text-xs text-[#6EE7B7]">
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#10B981]" />
              <p className="leading-relaxed">{successMsg}</p>
            </div>
            <button
              type="button"
              onClick={onBackToSignIn}
              className="w-full rounded-lg bg-[#3B82F6] px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-[#2563EB] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#93C5FD]"
            >
              Back to Sign In
            </button>
          </div>
        ) : missingToken ? (
          <div className="mt-5 space-y-4">
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-xl border border-[#EF4444]/35 bg-[#EF4444]/12 p-4 text-xs text-[#FCA5A5]"
            >
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#EF4444]" />
              <p className="leading-relaxed">
                This password reset link is missing a valid token. Request a new reset email from the Sign In page.
              </p>
            </div>
            <button
              type="button"
              onClick={onBackToSignIn}
              className="inline-flex w-full items-center justify-center gap-2 rounded-lg border border-[#1E293B] bg-[#0B0F19] px-4 py-2.5 text-xs font-medium text-[#F1F5F9] hover:border-[#3B82F6]/50"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              <span>Back to Sign In</span>
            </button>
          </div>
        ) : (
          <>
            <p className="mt-4 text-xs leading-relaxed text-[#94A3B8]">
              Enter a new password for your AVMRPS account. Reset links are single-use and expire after 30 minutes.
            </p>

            {errorMsg && (
              <div
                role="alert"
                className="mt-4 rounded-lg border border-[#EF4444]/35 bg-[#EF4444]/12 px-3.5 py-2.5 text-xs text-[#FCA5A5]"
              >
                {errorMsg}
              </div>
            )}

            <form onSubmit={handleSubmit} className="mt-5 space-y-4">
              <div>
                <label
                  htmlFor="reset-new-password"
                  className="block text-xs font-medium text-[#F1F5F9]"
                >
                  New Password
                </label>
                <input
                  id="reset-new-password"
                  type="password"
                  autoComplete="new-password"
                  required
                  minLength={8}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="Minimum 8 characters"
                  className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-base text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none sm:text-sm"
                />
              </div>

              <div>
                <label
                  htmlFor="reset-confirm-password"
                  className="block text-xs font-medium text-[#F1F5F9]"
                >
                  Confirm New Password
                </label>
                <input
                  id="reset-confirm-password"
                  type="password"
                  autoComplete="new-password"
                  required
                  minLength={8}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Re-enter new password"
                  className="mt-1 w-full rounded-lg border border-[#1E293B] bg-[#0B0F19] px-3 py-2 text-base text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none sm:text-sm"
                />
              </div>

              <button
                type="submit"
                disabled={busy}
                className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-[#3B82F6] px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-[#2563EB] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#93C5FD] disabled:opacity-50"
              >
                {busy && <Loader2 className="h-4 w-4 animate-spin" />}
                <span>{busy ? "Updating Password..." : "Reset Password"}</span>
              </button>

              <div className="flex justify-center pt-1">
                <button
                  type="button"
                  onClick={onBackToSignIn}
                  className="inline-flex items-center gap-1.5 text-xs text-[#94A3B8] hover:text-[#F1F5F9]"
                >
                  <ArrowLeft className="h-3.5 w-3.5" />
                  <span>Back to Sign In</span>
                </button>
              </div>
            </form>
          </>
        )}
      </div>
    </div>
  );
}
