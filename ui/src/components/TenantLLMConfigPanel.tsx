import { useEffect, useState } from "react";
import { useI18n } from "../i18n";

type TenantLLMConfig = {
  tenant_id?: string;
  enabled: boolean;
  capability_mode: string;
  base_url: string;
  model_analysis: string;
  model_remediation: string;
  max_requests_per_minute: number;
  max_tokens_per_request: number;
  max_tokens_per_day?: number;
  max_tokens_per_user_per_day?: number;
  input_cost_per_million_usd?: number;
  output_cost_per_million_usd?: number;
  max_cost_usd_per_day?: number;
  max_cost_usd_per_user_per_day?: number;
  air_gapped?: boolean;
  provider_region?: string;
  timeout_seconds: number;
  api_key_configured: boolean;
  config_source: string;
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

export function TenantLLMConfigPanel() {
  const { t, tf } = useI18n();
  const role = (typeof localStorage !== "undefined" && localStorage.getItem("janus_role")) || "";
  const canManage = role === "admin";
  const [enabled, setEnabled] = useState(false);
  const [mode, setMode] = useState("disabled");
  const [baseUrl, setBaseUrl] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [clearApiKey, setClearApiKey] = useState(false);
  const [modelAnalysis, setModelAnalysis] = useState("");
  const [modelRemediation, setModelRemediation] = useState("");
  const [maxRpm, setMaxRpm] = useState(0);
  const [maxTokens, setMaxTokens] = useState(0);
  const [maxTokensPerDay, setMaxTokensPerDay] = useState(0);
  const [maxTokensPerUserPerDay, setMaxTokensPerUserPerDay] = useState(0);
  const [inputCostPerMillion, setInputCostPerMillion] = useState(0);
  const [outputCostPerMillion, setOutputCostPerMillion] = useState(0);
  const [maxCostPerDay, setMaxCostPerDay] = useState(0);
  const [maxCostPerUserDay, setMaxCostPerUserDay] = useState(0);
  const [airGapped, setAirGapped] = useState(false);
  const [providerRegion, setProviderRegion] = useState("");
  const [timeoutSeconds, setTimeoutSeconds] = useState(30);
  const [apiKeyConfigured, setApiKeyConfigured] = useState(false);
  const [source, setSource] = useState("env");
  const [updatedBy, setUpdatedBy] = useState("");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [status, setStatus] = useState("");

  const apply = (cfg: TenantLLMConfig) => {
    setEnabled(Boolean(cfg.enabled));
    setMode(cfg.capability_mode || "disabled");
    setBaseUrl(cfg.base_url || "");
    setModelAnalysis(cfg.model_analysis || "");
    setModelRemediation(cfg.model_remediation || "");
    setMaxRpm(cfg.max_requests_per_minute || 0);
    setMaxTokens(cfg.max_tokens_per_request || 0);
    setMaxTokensPerDay(cfg.max_tokens_per_day || 0);
    setMaxTokensPerUserPerDay(cfg.max_tokens_per_user_per_day || 0);
    setInputCostPerMillion(cfg.input_cost_per_million_usd || 0);
    setOutputCostPerMillion(cfg.output_cost_per_million_usd || 0);
    setMaxCostPerDay(cfg.max_cost_usd_per_day || 0);
    setMaxCostPerUserDay(cfg.max_cost_usd_per_user_per_day || 0);
    setAirGapped(Boolean(cfg.air_gapped));
    setProviderRegion(cfg.provider_region || "");
    setTimeoutSeconds(cfg.timeout_seconds || 30);
    setApiKeyConfigured(Boolean(cfg.api_key_configured));
    setSource(cfg.config_source || "env");
    setUpdatedBy(cfg.updated_by || "");
    setApiKey("");
    setClearApiKey(false);
  };

  const load = async () => {
    setLoading(true);
    try {
      const response = await fetch("/api/tenant/llm-config", { headers: authHeaders() });
      if (!response.ok) throw new Error(await responseError(response));
      apply((await response.json()) as TenantLLMConfig);
    } catch (error) {
      setStatus(tf("llm_config.unavailable", { detail: error instanceof Error ? error.message : t("common.request_failed") }));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const save = async () => {
    setSaving(true);
    setStatus("");
    try {
      const response = await fetch("/api/tenant/llm-config", {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          enabled,
          capability_mode: mode,
          base_url: baseUrl,
          api_key: apiKey.trim(),
          clear_api_key: clearApiKey,
          model_analysis: modelAnalysis,
          model_remediation: modelRemediation,
          max_requests_per_minute: Number(maxRpm),
          max_tokens_per_request: Number(maxTokens),
          max_tokens_per_day: Number(maxTokensPerDay),
          max_tokens_per_user_per_day: Number(maxTokensPerUserPerDay),
          input_cost_per_million_usd: Number(inputCostPerMillion),
          output_cost_per_million_usd: Number(outputCostPerMillion),
          max_cost_usd_per_day: Number(maxCostPerDay),
          max_cost_usd_per_user_per_day: Number(maxCostPerUserDay),
          air_gapped: airGapped,
          provider_region: providerRegion.trim(),
          timeout_seconds: Number(timeoutSeconds),
        }),
      });
      if (!response.ok) throw new Error(await responseError(response));
      apply((await response.json()) as TenantLLMConfig);
      setStatus(t("llm_config.saved"));
    } catch (error) {
      setStatus(tf("llm_config.save_failed", { detail: error instanceof Error ? error.message : t("common.request_failed") }));
    } finally {
      setSaving(false);
    }
  };

  const removeOverride = async () => {
    setSaving(true);
    setStatus("");
    try {
      const response = await fetch("/api/tenant/llm-config", {
        method: "DELETE",
        headers: authHeaders(),
      });
      if (!response.ok) throw new Error(await responseError(response));
      await load();
      setStatus(t("llm_config.removed"));
    } catch (error) {
      setStatus(tf("llm_config.remove_failed", { detail: error instanceof Error ? error.message : t("common.request_failed") }));
    } finally {
      setSaving(false);
    }
  };

  const inputClass =
    "mt-1 w-full rounded border border-[#dfe5dc] bg-white px-2 py-1.5 text-xs text-[#17211c] disabled:opacity-60 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]";

  return (
    <section
      aria-labelledby="tenant-llm-heading"
      className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 id="tenant-llm-heading" className="text-base font-semibold text-[#17211c] dark:text-[#e8ede9]">
            {t("llm_config.title")}
          </h2>
          <p className="mt-0.5 text-xs text-[#4d594f] dark:text-[#a8bbab]">
            {t("llm_config.description")}
          </p>
        </div>
        <span className="rounded bg-[#edf1ea] px-2 py-0.5 text-[11px] font-medium text-[#4d594f] dark:bg-[#22302a] dark:text-[#a8bbab]">
          {source === "tenant" ? t("llm_config.source_tenant") : t("llm_config.source_env")}
        </span>
      </div>

      {!canManage && (
        <p className="mt-3 rounded border border-[#f0d8a8] bg-[#fff8e8] px-3 py-2 text-xs text-[#6b4e0a] dark:border-[#5a4720] dark:bg-[#2b2413] dark:text-[#fbbf24]">
          {t("llm_config.admin_required")}
        </p>
      )}

      {loading ? (
        <p className="mt-3 text-xs text-[#4d594f] dark:text-[#a8bbab]">{t("llm_config.loading")}</p>
      ) : (
        <div className="mt-4 space-y-4">
          <div className="flex flex-wrap items-center gap-4 text-xs text-[#17211c] dark:text-[#e8ede9]">
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={enabled}
                disabled={!canManage}
                onChange={event => setEnabled(event.target.checked)}
                aria-label={t("llm_config.enable")}
              />
              {t("llm_config.enable")}
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={airGapped}
                disabled={!canManage}
                onChange={event => setAirGapped(event.target.checked)}
                aria-label={t("llm_config.air_gapped_aria")}
              />
              {t("llm_config.air_gapped_label")}
            </label>
            <span className="text-[#4d594f] dark:text-[#a8bbab]">
              {t("llm_config.api_key")} {apiKeyConfigured ? t("llm_config.api_key_configured") : t("llm_config.api_key_not_configured")}
            </span>
            {updatedBy && <span className="text-[#4d594f] dark:text-[#a8bbab]">{tf("llm_config.updated_by", { user: updatedBy })}</span>}
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              {t("llm_config.capability_mode")}
              <select
                value={mode}
                disabled={!canManage}
                onChange={event => setMode(event.target.value)}
                className={inputClass}
                aria-label={t("llm_config.capability_mode_aria")}
              >
                <option value="disabled">{t("llm_config.mode_disabled")}</option>
                <option value="analysis_only">{t("llm_config.mode_analysis_only")}</option>
                <option value="suggest_remediation">{t("llm_config.mode_suggest_remediation")}</option>
              </select>
            </label>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              {t("llm_config.base_url")}
              <input
                type="url"
                value={baseUrl}
                disabled={!canManage}
                onChange={event => setBaseUrl(event.target.value)}
                placeholder="https://api.openai.com/v1"
                className={inputClass}
                aria-label={t("llm_config.base_url_aria")}
              />
            </label>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              {t("llm_config.api_key_input")}
              <input
                type="password"
                value={apiKey}
                disabled={!canManage}
                onChange={event => setApiKey(event.target.value)}
                autoComplete="new-password"
                className={inputClass}
                aria-label={t("llm_config.api_key_aria")}
              />
            </label>
            <div className="flex flex-col justify-end gap-2 text-xs text-[#17211c] dark:text-[#e8ede9]">
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={clearApiKey}
                  disabled={!canManage || apiKey.length > 0}
                  onChange={event => setClearApiKey(event.target.checked)}
                  aria-label={t("llm_config.clear_key_aria")}
                />
                {t("llm_config.clear_key")}
              </label>
              <span className="text-[11px] text-[#4d594f] dark:text-[#a8bbab]">
                {t("llm_config.keys_help")}
              </span>
            </div>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              {t("llm_config.provider_region")}
              <input
                type="text"
                value={providerRegion}
                disabled={!canManage}
                onChange={event => setProviderRegion(event.target.value)}
                placeholder={t("llm_config.provider_region_placeholder")}
                maxLength={64}
                className={inputClass}
                aria-label={t("llm_config.provider_region_aria")}
              />
            </label>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              {t("llm_config.model_analysis")}
              <input
                type="text"
                value={modelAnalysis}
                disabled={!canManage}
                onChange={event => setModelAnalysis(event.target.value)}
                className={inputClass}
                aria-label={t("llm_config.model_analysis_aria")}
              />
            </label>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              {t("llm_config.model_remediation")}
              <input
                type="text"
                value={modelRemediation}
                disabled={!canManage}
                onChange={event => setModelRemediation(event.target.value)}
                className={inputClass}
                aria-label={t("llm_config.model_remediation_aria")}
              />
            </label>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              {t("llm_config.max_rpm")}
              <input
                type="number"
                min={0}
                max={10000}
                value={maxRpm}
                disabled={!canManage}
                onChange={event => setMaxRpm(Number(event.target.value))}
                className={inputClass}
                aria-label={t("llm_config.max_rpm_aria")}
              />
            </label>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              {t("llm_config.max_tokens")}
              <input
                type="number"
                min={0}
                max={1000000}
                value={maxTokens}
                disabled={!canManage}
                onChange={event => setMaxTokens(Number(event.target.value))}
                className={inputClass}
                aria-label={t("llm_config.max_tokens_aria")}
              />
            </label>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              {t("llm_config.max_tokens_day")}
              <input
                type="number"
                min={0}
                max={100000000}
                value={maxTokensPerDay}
                disabled={!canManage}
                onChange={event => setMaxTokensPerDay(Number(event.target.value))}
                className={inputClass}
                aria-label={t("llm_config.max_tokens_day_aria")}
              />
            </label>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              {t("llm_config.max_tokens_user_day")}
              <input
                type="number"
                min={0}
                max={100000000}
                value={maxTokensPerUserPerDay}
                disabled={!canManage}
                onChange={event => setMaxTokensPerUserPerDay(Number(event.target.value))}
                className={inputClass}
                aria-label={t("llm_config.max_tokens_user_aria")}
              />
            </label>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              {t("llm_config.input_cost")}
              <input
                type="number"
                min={0}
                max={1000000}
                step="0.01"
                value={inputCostPerMillion}
                disabled={!canManage}
                onChange={event => setInputCostPerMillion(Number(event.target.value))}
                className={inputClass}
                aria-label={t("llm_config.input_cost_aria")}
              />
            </label>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              {t("llm_config.output_cost")}
              <input
                type="number"
                min={0}
                max={1000000}
                step="0.01"
                value={outputCostPerMillion}
                disabled={!canManage}
                onChange={event => setOutputCostPerMillion(Number(event.target.value))}
                className={inputClass}
                aria-label={t("llm_config.output_cost_aria")}
              />
            </label>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              {t("llm_config.max_daily_cost")}
              <input
                type="number"
                min={0}
                max={1000000}
                step="0.01"
                value={maxCostPerDay}
                disabled={!canManage}
                onChange={event => setMaxCostPerDay(Number(event.target.value))}
                className={inputClass}
                aria-label={t("llm_config.max_daily_cost_aria")}
              />
            </label>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              {t("llm_config.max_user_daily_cost")}
              <input
                type="number"
                min={0}
                max={1000000}
                step="0.01"
                value={maxCostPerUserDay}
                disabled={!canManage}
                onChange={event => setMaxCostPerUserDay(Number(event.target.value))}
                className={inputClass}
                aria-label={t("llm_config.max_user_daily_cost_aria")}
              />
            </label>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              {t("llm_config.timeout")}
              <input
                type="number"
                min={5}
                max={300}
                value={timeoutSeconds}
                disabled={!canManage}
                onChange={event => setTimeoutSeconds(Number(event.target.value))}
                className={inputClass}
                aria-label={t("llm_config.timeout_aria")}
              />
            </label>
          </div>

          {canManage && (
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={saving}
                onClick={() => void save()}
                className="rounded bg-[#17211c] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#25342c] disabled:opacity-50 dark:bg-[#2a3a32]"
              >
                {t("llm_config.save")}
              </button>
              <button
                type="button"
                disabled={saving}
                onClick={() => void removeOverride()}
                className="rounded border border-[#dfe5dc] px-3 py-1.5 text-xs font-medium text-[#4d594f] hover:bg-[#edf1ea] disabled:opacity-50 dark:border-[#2a3a30] dark:text-[#a8bbab] dark:hover:bg-[#22302a]"
              >
                {t("llm_config.remove")}
              </button>
            </div>
          )}
          {status && (
            <p role="status" className="rounded border border-[#dfe5dc] bg-[#f7f8f5] px-3 py-2 text-xs text-[#17211c] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]">
              {status}
            </p>
          )}
        </div>
      )}
    </section>
  );
}
