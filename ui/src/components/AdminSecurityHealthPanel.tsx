import { useCallback, useEffect, useState } from "react";
import { KeyRound, RefreshCw, ShieldAlert } from "lucide-react";
import { errorMessage } from "../apiError";
import { useI18n } from "../i18n";

type SecurityCheck = {
  key: string;
  label: string;
  status: string;
  configured: boolean;
  detail: string;
};

type RotationGuideItem = {
  key: string;
  environment: string;
  notes: string;
};

type SecurityHealth = {
  status: string;
  checks: SecurityCheck[];
  warnings: string[];
  rotation_guide: RotationGuideItem[];
};

function authHeaders(): Record<string, string> {
  const token = localStorage.getItem("janus_token");
  return token ? { Authorization: `Bearer ${token}` } : {};
}

function statusPill(status: string): string {
  switch (status) {
    case "ok":
      return "bg-[#e7f4ec] text-[#17603a] dark:bg-[#143022] dark:text-[#4ade80]";
    case "warning":
      return "bg-[#f5f0dd] text-[#725600] dark:bg-[#382f14] dark:text-[#fbbf24]";
    case "critical":
      return "bg-[#fdecec] text-[#8b1d27] dark:bg-[#3a181c] dark:text-[#f87171]";
    default:
      return "bg-[#edf1ea] text-[#4d594f] dark:bg-[#22302a] dark:text-[#a8bbab]";
  }
}

export function AdminSecurityHealthPanel() {
  const { t, tf } = useI18n();
  const [health, setHealth] = useState<SecurityHealth | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const response = await fetch("/api/admin/security-health", { headers: authHeaders() });
      if (!response.ok) throw new Error(await errorMessage(response));
      const data = (await response.json()) as SecurityHealth;
      if (!data || !Array.isArray(data.checks)) throw new Error(t("admin_security.unexpected"));
      setHealth({
        status: data.status || "ok",
        checks: data.checks,
        warnings: Array.isArray(data.warnings) ? data.warnings : [],
        rotation_guide: Array.isArray(data.rotation_guide) ? data.rotation_guide : [],
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : t("admin_security.load_failed"));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]" aria-labelledby="admin-security-health-heading">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h3 id="admin-security-health-heading" className="flex items-center gap-2 text-sm font-semibold dark:text-[#e8ede9]">
            <KeyRound size={15} aria-hidden="true" />
            {t("admin_security.title")}
          </h3>
          <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">
            {t("admin_security.description")}
          </p>
        </div>
        <div className="flex items-center gap-2">
          {health && (
            <span className={`rounded px-2 py-0.5 text-[11px] font-semibold ${statusPill(health.status === "ok" ? "ok" : "warning")}`}>
              {health.status === "ok" ? t("admin_security.healthy") : t("admin_security.attention")}
            </span>
          )}
          <button
            type="button"
            className="inline-flex h-8 items-center gap-1.5 rounded border border-[#dfe5dc] bg-white px-3 text-xs font-medium hover:bg-[#edf1ea] disabled:opacity-50 dark:border-[#2a3a30] dark:bg-[#1a2620] dark:hover:bg-[#22302a]"
            onClick={() => void load()}
            disabled={loading}
          >
            <RefreshCw size={13} aria-hidden="true" />
            {t("admin_security.refresh")}
          </button>
        </div>
      </div>

      {error && <div role="alert" className="mt-2 rounded border border-[#efd2c8] bg-[#fff4ee] px-3 py-2 text-xs text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">{error}</div>}
      {loading && !health ? (
        <p className="mt-3 text-xs text-[#697469] dark:text-[#8fa991]">{t("admin_security.checking")}</p>
      ) : health ? (
        <div className="mt-3 space-y-4 text-xs">
          {health.warnings.length > 0 && (
            <div className="rounded border border-[#f0d8a8] bg-[#fff8e8] p-3 text-[#725600] dark:border-[#5a4720] dark:bg-[#2b2413] dark:text-[#fbbf24]">
              <p className="flex items-center gap-1.5 font-semibold">
                <ShieldAlert size={14} aria-hidden="true" />
                {t("admin_security.warnings")}
              </p>
              <ul className="mt-1 list-disc space-y-1 pl-5">
                {health.warnings.map((warning, index) => <li key={index}>{warning}</li>)}
              </ul>
            </div>
          )}

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs" aria-label={t("admin_security.checks_table")}>
              <caption className="sr-only">{t("admin_security.checks_table")}</caption>
              <thead className="text-[#4d594f] dark:text-[#a8bbab]">
                <tr><th scope="col" className="py-1 pr-3">{t("admin_security.col_check")}</th><th scope="col" className="py-1 pr-3">{t("admin_security.col_status")}</th><th scope="col" className="py-1 pr-3">{t("admin_security.col_detail")}</th></tr>
              </thead>
              <tbody className="text-[#17211c] dark:text-[#e8ede9]">
                {health.checks.map(check => (
                  <tr key={check.key} className="border-t border-[#edf1ea] dark:border-[#2a3a30]">
                    <td className="py-1.5 pr-3 font-medium">{check.label}</td>
                    <td className="py-1.5 pr-3">
                      <span className={`rounded px-1.5 py-0.5 text-[11px] font-medium ${statusPill(check.status)}`}>{t(`admin_security.check_${check.status}`, check.status)}</span>
                    </td>
                    <td className="py-1.5 pr-3 text-[#4d594f] dark:text-[#a8bbab]">{check.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div>
            <p className="font-semibold text-[#17211c] dark:text-[#e8ede9]">{t("admin_security.rotation_heading")}</p>
            <div className="mt-2 overflow-x-auto">
              <table className="w-full text-left text-xs" aria-label={t("admin_security.rotation_table")}>
                <caption className="sr-only">{t("admin_security.rotation_table")}</caption>
                <thead className="text-[#4d594f] dark:text-[#a8bbab]">
                  <tr><th scope="col" className="py-1 pr-3">{t("admin_security.col_secret")}</th><th scope="col" className="py-1 pr-3">{t("admin_security.col_environment")}</th><th scope="col" className="py-1 pr-3">{t("admin_security.col_notes")}</th></tr>
                </thead>
                <tbody className="text-[#17211c] dark:text-[#e8ede9]">
                  {health.rotation_guide.map(item => (
                    <tr key={item.key} className="border-t border-[#edf1ea] dark:border-[#2a3a30]">
                      <td className="py-1.5 pr-3 font-mono">{item.key}</td>
                      <td className="py-1.5 pr-3 font-mono text-[11px]">{item.environment}</td>
                      <td className="py-1.5 pr-3 text-[#4d594f] dark:text-[#a8bbab]">{item.notes}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}
