import { useState, type FormEvent } from "react";

type StepUpFormProps = {
  busy: boolean;
  error: string;
  onSubmit: (password: string, code: string) => void | Promise<void>;
  onCancel: () => void;
};

// StepUpForm collects the password + TOTP code needed to mint a short-lived
// step-up token for a privileged action that returned step_up_required.
export function StepUpForm({ busy, error, onSubmit, onCancel }: StepUpFormProps) {
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");

  const submit = (event: FormEvent) => {
    event.preventDefault();
    void onSubmit(password, code);
  };

  return (
    <form
      onSubmit={submit}
      aria-label="Step-up authentication"
      className="mt-2 grid gap-2 rounded border border-[#f0d8a8] bg-[#fff8e8] p-3 text-xs dark:border-[#5a4720] dark:bg-[#2b2413] sm:grid-cols-3"
    >
      <div className="sm:col-span-3">
        <p className="font-semibold text-[#725600] dark:text-[#fbbf24]">Step-up authentication required</p>
        <p className="mt-0.5 text-[11px] text-[#6b4e0a] dark:text-[#d9b45a]">
          Enter your account password and authenticator code. Multi-factor authentication must be enabled on your local account.
        </p>
      </div>
      {error && (
        <p role="alert" className="sm:col-span-3 rounded border border-[#efb7a5] bg-[#fff4ee] px-2 py-1 text-[11px] text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">
          {error}
        </p>
      )}
      <label className="flex flex-col gap-1">
        <span>Account password</span>
        <input
          aria-label="Step-up password"
          type="password"
          autoComplete="current-password"
          className="h-8 rounded border border-[#dfe5dc] bg-white px-2 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
          value={password}
          onChange={event => setPassword(event.target.value)}
          required
        />
      </label>
      <label className="flex flex-col gap-1">
        <span>Authenticator code</span>
        <input
          aria-label="Step-up authenticator code"
          inputMode="numeric"
          autoComplete="one-time-code"
          className="h-8 rounded border border-[#dfe5dc] bg-white px-2 text-xs font-mono dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
          value={code}
          onChange={event => setCode(event.target.value)}
          required
        />
      </label>
      <div className="flex items-end gap-2">
        <button
          type="submit"
          disabled={busy}
          className="inline-flex h-8 items-center gap-1.5 rounded bg-[#17211c] px-3 text-xs font-medium text-white hover:bg-[#25342c] disabled:opacity-50 dark:bg-[#2a3a32]"
        >
          {busy ? "Verifying..." : "Confirm step-up"}
        </button>
        <button
          type="button"
          onClick={onCancel}
          disabled={busy}
          className="inline-flex h-8 items-center gap-1.5 rounded border border-[#dfe5dc] bg-white px-3 text-xs font-medium hover:bg-[#edf1ea] disabled:opacity-50 dark:border-[#2a3a30] dark:bg-[#1a2620] dark:hover:bg-[#22302a]"
        >
          Cancel
        </button>
      </div>
    </form>
  );
}
