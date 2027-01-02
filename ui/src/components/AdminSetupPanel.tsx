import { useCallback, useEffect, useState } from "react";
import { CheckCircle2, RefreshCw } from "lucide-react";
import { errorMessage } from "../apiError";
import { useFormat, useI18n } from "../i18n";

type OnboardingStep = {
  id: string;
  title: string;
  status: string;
  detail: string;
  action?: string;
  optional?: boolean;
};

type OnboardingStatus = {
  tenant_id: string;
  ready: boolean;
  completed: number;
  total: number;
  steps: OnboardingStep[];
};

function authHeaders(): Record<string, string> {
  const token = localStorage.getItem("janus_token");
  return token ? { Authorization: `Bearer ${token}` } : {};
}

const statusClass: Record<string, string> = {
  complete: "bg-[#e7f4ec] text-[#17603a] dark:bg-[#143022] dark:text-[#4ade80]",
  attention: "bg-[#fdecec] text-[#8b1d27] dark:bg-[#3a181c] dark:text-[#f87171]",
  pending: "bg-[#f5f0dd] text-[#725600] dark:bg-[#382f14] dark:text-[#fbbf24]",
  optional: "bg-[#edf1ea] text-[#4d594f] dark:bg-[#22302a] dark:text-[#a8bbab]",
};

export function AdminSetupPanel() {
  const { formatNumber } = useFormat();
  const { t, tf } = useI18n();
  const [status, setStatus] = useState<OnboardingStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const response = await fetch("/api/admin/onboarding-status", { headers: authHeaders() });
      if (!response.ok) throw new Error(await errorMessage(response));
      const data = (await response.json()) as OnboardingStatus;
      if (!data || !Array.isArray(data.steps)) throw new Error(t("admin_setup.unexpected"));
      setStatus(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : t("admin_setup.load_failed"));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]" aria-labelledby="admin-setup-heading">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h3 id="admin-setup-heading" className="flex items-center gap-2 text-sm font-semibold dark:text-[#e8ede9]">
            <CheckCircle2 size={15} aria-hidden="true" />
            {t("admin_setup.title")}
          </h3>
          <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">
            {t("admin_setup.description")}
          </p>
        </div>
        <div className="flex items-center gap-2">
          {status && (
            <span
              className={`rounded px-2 py-0.5 text-[11px] font-semibold ${
                status.ready
                  ? "bg-[#e7f4ec] text-[#17603a] dark:bg-[#143022] dark:text-[#4ade80]"
                  : "bg-[#f5f0dd] text-[#725600] dark:bg-[#382f14] dark:text-[#fbbf24]"
              }`}
            >
              {status.ready ? t("admin_setup.ready") : t("admin_setup.in_progress")}
            </span>
          )}
          <button
            type="button"
            className="inline-flex h-8 items-center gap-1.5 rounded border border-[#dfe5dc] bg-white px-3 text-xs font-medium hover:bg-[#edf1ea] disabled:opacity-50 dark:border-[#2a3a30] dark:bg-[#1a2620] dark:hover:bg-[#22302a]"
            onClick={() => void load()}
            disabled={loading}
          >
            <RefreshCw size={13} aria-hidden="true" />
            {t("admin_setup.refresh")}
          </button>
        </div>
      </div>

      {loading && !status && <p className="mt-3 text-xs text-[#697469] dark:text-[#8fa991]">{t("admin_setup.loading")}</p>}
      {error && (
        <div role="alert" className="mt-3 rounded bg-[#fdecec] px-3 py-2 text-xs text-[#8b1d27] dark:bg-[#3a181c] dark:text-[#f87171]">
          {error}
        </div>
      )}
      {status && (
        <>
          <p className="mt-3 text-xs text-[#4d594f] dark:text-[#a8bbab]">
            {tf("admin_setup.progress", { completed: formatNumber(status.completed), total: formatNumber(status.total), tenant: status.tenant_id })}
          </p>
          <ol className="mt-3 space-y-2" aria-label={t("admin_setup.steps_aria")}>
            {status.steps.map(step => (
              <li
                key={step.id}
                className="flex flex-wrap items-start justify-between gap-2 rounded border border-[#edf1ea] px-3 py-2 text-xs dark:border-[#22302a]"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium dark:text-[#e8ede9]">{step.title}</span>
                    <span className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${statusClass[step.status] || statusClass.optional}`}>
                      {t(`admin_setup.status_${step.status}`, step.status)}
                    </span>
                    {step.optional && step.status !== "optional" && (
                      <span className="rounded bg-[#edf1ea] px-1.5 py-0.5 text-[10px] text-[#4d594f] dark:bg-[#22302a] dark:text-[#a8bbab]">
                        {t("admin_setup.status_optional")}
                      </span>
                    )}
                  </div>
                  <p className="mt-1 text-[#697469] dark:text-[#8fa991]">{step.detail}</p>
                </div>
                {step.action && (
                  <a
                    className="shrink-0 font-medium text-[#17603a] underline dark:text-[#4ade80]"
                    href={step.action}
                    aria-label={tf("admin_setup.go_to", { title: step.title })}
                  >
                    {t("admin_setup.open_section")}
                  </a>
                )}
              </li>
            ))}
          </ol>
        </>
      )}
    </div>
  );
}
