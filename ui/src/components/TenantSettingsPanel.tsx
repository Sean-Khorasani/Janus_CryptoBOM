import { useEffect, useState } from "react";
import { useI18n } from "../i18n";

type TenantSettings = {
  tenant_id?: string;
  display_name: string;
  primary_color: string;
  support_email: string;
  support_url: string;
  max_api_tokens: number;
  max_local_users: number;
  api_rate_limit_per_minute?: number;
  legal_hold: boolean;
  legal_hold_reason?: string;
  data_region?: string;
  consent_llm_processing: boolean;
  consent_binary_analysis: boolean;
  consent_memory_scraping: boolean;
  enforce_maintenance_windows?: boolean;
  require_change_ticket?: boolean;
  updated_by?: string;
};

function authHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

async function responseError(response: Response): Promise<string> {
  try {
    const body = await response.json();
    if (body && typeof body.error === "string") return body.error;
  } catch {
    // ignore non-JSON error bodies
  }
  return `HTTP ${response.status}`;
}

export function TenantSettingsPanel() {
  const { t, tf } = useI18n();
  const role = (typeof localStorage !== "undefined" && localStorage.getItem("janus_role")) || "";
  const canManage = role === "admin";
  const [displayName, setDisplayName] = useState("");
  const [primaryColor, setPrimaryColor] = useState("#11845b");
  const [supportEmail, setSupportEmail] = useState("");
  const [supportUrl, setSupportUrl] = useState("");
  const [maxApiTokens, setMaxApiTokens] = useState(0);
  const [maxLocalUsers, setMaxLocalUsers] = useState(0);
  const [apiRateLimit, setApiRateLimit] = useState(0);
  const [legalHold, setLegalHold] = useState(false);
  const [legalHoldReason, setLegalHoldReason] = useState("");
  const [dataRegion, setDataRegion] = useState("");
  const [consentLLM, setConsentLLM] = useState(true);
  const [consentBinary, setConsentBinary] = useState(true);
  const [consentMemory, setConsentMemory] = useState(true);
  const [enforceMaintenance, setEnforceMaintenance] = useState(false);
  const [requireChangeTicket, setRequireChangeTicket] = useState(false);
  const [updatedBy, setUpdatedBy] = useState("");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [status, setStatus] = useState("");

  const apply = (settings: TenantSettings) => {
    setDisplayName(settings.display_name || "");
    setPrimaryColor(settings.primary_color || "#11845b");
    setSupportEmail(settings.support_email || "");
    setSupportUrl(settings.support_url || "");
    setMaxApiTokens(settings.max_api_tokens || 0);
    setMaxLocalUsers(settings.max_local_users || 0);
    setApiRateLimit(settings.api_rate_limit_per_minute || 0);
    setLegalHold(Boolean(settings.legal_hold));
    setLegalHoldReason(settings.legal_hold_reason || "");
    setDataRegion(settings.data_region || "");
    setConsentLLM(settings.consent_llm_processing !== false);
    setConsentBinary(settings.consent_binary_analysis !== false);
    setConsentMemory(settings.consent_memory_scraping !== false);
    setEnforceMaintenance(Boolean(settings.enforce_maintenance_windows));
    setRequireChangeTicket(Boolean(settings.require_change_ticket));
    setUpdatedBy(settings.updated_by || "");
  };

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    fetch("/api/tenant/settings", { headers: authHeaders() })
      .then(async response => {
        if (!response.ok) throw new Error(await responseError(response));
        const settings = (await response.json()) as TenantSettings;
        if (!cancelled) apply(settings);
      })
      .catch(error => {
        if (!cancelled) setStatus(tf("tenant_settings.unavailable", { detail: error instanceof Error ? error.message : t("common.request_failed") }));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => { cancelled = true; };
  }, []);

  const save = async () => {
    setSaving(true);
    setStatus("");
    try {
      const response = await fetch("/api/tenant/settings", {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          display_name: displayName,
          primary_color: primaryColor,
          support_email: supportEmail,
          support_url: supportUrl,
          max_api_tokens: Number(maxApiTokens),
          max_local_users: Number(maxLocalUsers),
          api_rate_limit_per_minute: Number(apiRateLimit),
          legal_hold: legalHold,
          legal_hold_reason: legalHoldReason,
          data_region: dataRegion,
          consent_llm_processing: consentLLM,
          consent_binary_analysis: consentBinary,
          consent_memory_scraping: consentMemory,
          enforce_maintenance_windows: enforceMaintenance,
          require_change_ticket: requireChangeTicket,
        }),
      });
      if (!response.ok) throw new Error(await responseError(response));
      const saved = (await response.json()) as TenantSettings;
      apply(saved);
      setStatus(t("tenant_settings.saved"));
    } catch (error) {
      setStatus(tf("tenant_settings.save_failed", { detail: error instanceof Error ? error.message : t("common.request_failed") }));
    } finally {
      setSaving(false);
    }
  };

  return (
    <section className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]" aria-labelledby="tenant-settings-heading">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 id="tenant-settings-heading" className="text-base font-semibold dark:text-[#e8ede9]">{t("tenant_settings.title")}</h2>
          <p className="mt-0.5 text-xs text-[#697469] dark:text-[#8fa991]">
            {t("tenant_settings.description")}
          </p>
        </div>
        {updatedBy && <span className="text-[11px] text-[#697469] dark:text-[#8fa991]">{tf("tenant_settings.updated_by", { user: updatedBy })}</span>}
      </div>

      {loading ? (
        <p className="mt-3 text-xs text-[#697469] dark:text-[#8fa991]">{t("tenant_settings.loading")}</p>
      ) : (
        <div className="mt-3 grid gap-3 text-xs sm:grid-cols-2 lg:grid-cols-3">
          <label className="flex flex-col gap-1">
            <span className="font-medium">{t("tenant_settings.display_name")}</span>
            <input aria-label={t("tenant_settings.display_name")} value={displayName} maxLength={120} disabled={!canManage} onChange={event => setDisplayName(event.target.value)} className="h-8 rounded border border-[#dfe5dc] px-2 disabled:opacity-60 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label className="flex flex-col gap-1">
            <span className="font-medium">{t("tenant_settings.primary_color")}</span>
            <input aria-label={t("tenant_settings.primary_color")} value={primaryColor} disabled={!canManage} onChange={event => setPrimaryColor(event.target.value)} placeholder="#11845b" className="h-8 rounded border border-[#dfe5dc] px-2 font-mono disabled:opacity-60 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label className="flex flex-col gap-1">
            <span className="font-medium">{t("tenant_settings.support_email")}</span>
            <input aria-label={t("tenant_settings.support_email")} type="email" value={supportEmail} disabled={!canManage} onChange={event => setSupportEmail(event.target.value)} className="h-8 rounded border border-[#dfe5dc] px-2 disabled:opacity-60 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label className="flex flex-col gap-1">
            <span className="font-medium">{t("tenant_settings.support_url")}</span>
            <input aria-label={t("tenant_settings.support_url")} value={supportUrl} disabled={!canManage} onChange={event => setSupportUrl(event.target.value)} placeholder="https://support.example" className="h-8 rounded border border-[#dfe5dc] px-2 disabled:opacity-60 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label className="flex flex-col gap-1">
            <span className="font-medium">{t("tenant_settings.max_api_tokens")}</span>
            <input aria-label={t("tenant_settings.max_api_tokens_aria")} type="number" min={0} max={10000} value={maxApiTokens} disabled={!canManage} onChange={event => setMaxApiTokens(Number(event.target.value))} className="h-8 rounded border border-[#dfe5dc] px-2 disabled:opacity-60 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label className="flex flex-col gap-1">
            <span className="font-medium">{t("tenant_settings.max_local_users")}</span>
            <input aria-label={t("tenant_settings.max_local_users_aria")} type="number" min={0} max={10000} value={maxLocalUsers} disabled={!canManage} onChange={event => setMaxLocalUsers(Number(event.target.value))} className="h-8 rounded border border-[#dfe5dc] px-2 disabled:opacity-60 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label className="flex flex-col gap-1">
            <span className="font-medium">{t("tenant_settings.api_rate_limit")}</span>
            <input aria-label={t("tenant_settings.api_rate_limit_aria")} type="number" min={0} max={100000} value={apiRateLimit} disabled={!canManage} onChange={event => setApiRateLimit(Number(event.target.value))} className="h-8 rounded border border-[#dfe5dc] px-2 disabled:opacity-60 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label className="flex flex-col gap-1">
            <span className="font-medium">{t("tenant_settings.data_region")}</span>
            <input aria-label={t("tenant_settings.data_region")} value={dataRegion} maxLength={64} disabled={!canManage} onChange={event => setDataRegion(event.target.value)} placeholder={t("tenant_settings.data_region_placeholder")} className="h-8 rounded border border-[#dfe5dc] px-2 disabled:opacity-60 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label className="flex items-center gap-2 sm:col-span-2 lg:col-span-3">
            <input aria-label={t("tenant_settings.consent_llm_aria")} type="checkbox" checked={consentLLM} disabled={!canManage} onChange={event => setConsentLLM(event.target.checked)} />
            <span>{t("tenant_settings.consent_llm")}</span>
          </label>
          <label className="flex items-center gap-2">
            <input aria-label={t("tenant_settings.consent_binary")} type="checkbox" checked={consentBinary} disabled={!canManage} onChange={event => setConsentBinary(event.target.checked)} />
            <span>{t("tenant_settings.consent_binary")}</span>
          </label>
          <label className="flex items-center gap-2">
            <input aria-label={t("tenant_settings.consent_memory")} type="checkbox" checked={consentMemory} disabled={!canManage} onChange={event => setConsentMemory(event.target.checked)} />
            <span>{t("tenant_settings.consent_memory")}</span>
          </label>
          <label className="flex items-center gap-2 sm:col-span-2 lg:col-span-3">
            <input aria-label={t("tenant_settings.enforce_maintenance_aria")} type="checkbox" checked={enforceMaintenance} disabled={!canManage} onChange={event => setEnforceMaintenance(event.target.checked)} />
            <span>{t("tenant_settings.enforce_maintenance")}</span>
          </label>
          <label className="flex items-center gap-2 sm:col-span-2 lg:col-span-3">
            <input aria-label={t("tenant_settings.require_change_ticket_aria")} type="checkbox" checked={requireChangeTicket} disabled={!canManage} onChange={event => setRequireChangeTicket(event.target.checked)} />
            <span>{t("tenant_settings.require_change_ticket")}</span>
          </label>
          <label className="flex items-center gap-2 sm:col-span-2 lg:col-span-3">
            <input aria-label={t("tenant_settings.legal_hold_aria")} type="checkbox" checked={legalHold} disabled={!canManage} onChange={event => setLegalHold(event.target.checked)} />
            <span>{t("tenant_settings.legal_hold")}</span>
          </label>
          <label className="flex flex-col gap-1 sm:col-span-2 lg:col-span-3">
            <span className="font-medium">{t("tenant_settings.legal_hold_reason")}</span>
            <input aria-label={t("tenant_settings.legal_hold_reason")} value={legalHoldReason} maxLength={256} disabled={!canManage || !legalHold} onChange={event => setLegalHoldReason(event.target.value)} placeholder={t("tenant_settings.legal_hold_reason_placeholder")} className="h-8 rounded border border-[#dfe5dc] px-2 disabled:opacity-60 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <div className="flex items-center gap-2 sm:col-span-2 lg:col-span-3">
            <button type="button" disabled={!canManage || saving} onClick={() => void save()} className="rounded bg-[#17211c] px-3 py-1.5 font-medium text-white disabled:opacity-50 dark:bg-[#2a3a32]">{t("tenant_settings.save")}</button>
            {!canManage && <span className="text-[#697469] dark:text-[#8fa991]">{t("tenant_settings.admin_required")}</span>}
          </div>
        </div>
      )}
      {status && <div role="status" className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">{status}</div>}
    </section>
  );
}
