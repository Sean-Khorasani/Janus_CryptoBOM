import { useEffect, useState } from "react";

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
      setStatus(`Tenant LLM config unavailable: ${error instanceof Error ? error.message : "request failed"}`);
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
      setStatus("Tenant LLM configuration saved");
    } catch (error) {
      setStatus(`Save failed: ${error instanceof Error ? error.message : "request failed"}`);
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
      setStatus("Tenant LLM override removed (using server env configuration)");
    } catch (error) {
      setStatus(`Remove failed: ${error instanceof Error ? error.message : "request failed"}`);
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
            Tenant LLM Configuration
          </h2>
          <p className="mt-0.5 text-xs text-[#4d594f] dark:text-[#a8bbab]">
            Tenant-scoped provider URL, encrypted API key, models and request/token/cost budgets. Enable air-gapped mode to restrict calls to loopback/private endpoints (no API key required). Falls back to server env when no override exists.
          </p>
        </div>
        <span className="rounded bg-[#edf1ea] px-2 py-0.5 text-[11px] font-medium text-[#4d594f] dark:bg-[#22302a] dark:text-[#a8bbab]">
          {source === "tenant" ? "Tenant override" : "Server env"}
        </span>
      </div>

      {!canManage && (
        <p className="mt-3 rounded border border-[#f0d8a8] bg-[#fff8e8] px-3 py-2 text-xs text-[#6b4e0a] dark:border-[#5a4720] dark:bg-[#2b2413] dark:text-[#fbbf24]">
          Admin role required to change tenant LLM configuration.
        </p>
      )}

      {loading ? (
        <p className="mt-3 text-xs text-[#4d594f] dark:text-[#a8bbab]">Loading LLM configuration...</p>
      ) : (
        <div className="mt-4 space-y-4">
          <div className="flex flex-wrap items-center gap-4 text-xs text-[#17211c] dark:text-[#e8ede9]">
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={enabled}
                disabled={!canManage}
                onChange={event => setEnabled(event.target.checked)}
                aria-label="Enable tenant LLM"
              />
              Enable tenant LLM
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={airGapped}
                disabled={!canManage}
                onChange={event => setAirGapped(event.target.checked)}
                aria-label="Air-gapped LLM provider"
              />
              Air-gapped (local/private provider only)
            </label>
            <span className="text-[#4d594f] dark:text-[#a8bbab]">
              API key: {apiKeyConfigured ? "configured (hidden)" : "not configured"}
            </span>
            {updatedBy && <span className="text-[#4d594f] dark:text-[#a8bbab]">Updated by {updatedBy}</span>}
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Capability mode
              <select
                value={mode}
                disabled={!canManage}
                onChange={event => setMode(event.target.value)}
                className={inputClass}
                aria-label="Tenant LLM capability mode"
              >
                <option value="disabled">Disabled</option>
                <option value="analysis_only">Analysis only</option>
                <option value="suggest_remediation">Suggest remediation</option>
              </select>
            </label>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Provider base URL
              <input
                type="url"
                value={baseUrl}
                disabled={!canManage}
                onChange={event => setBaseUrl(event.target.value)}
                placeholder="https://api.openai.com/v1"
                className={inputClass}
                aria-label="Tenant LLM base URL"
              />
            </label>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              API key (leave blank to keep)
              <input
                type="password"
                value={apiKey}
                disabled={!canManage}
                onChange={event => setApiKey(event.target.value)}
                autoComplete="new-password"
                className={inputClass}
                aria-label="Tenant LLM API key"
              />
            </label>
            <div className="flex flex-col justify-end gap-2 text-xs text-[#17211c] dark:text-[#e8ede9]">
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={clearApiKey}
                  disabled={!canManage || apiKey.length > 0}
                  onChange={event => setClearApiKey(event.target.checked)}
                  aria-label="Clear stored tenant LLM API key"
                />
                Clear stored API key
              </label>
              <span className="text-[11px] text-[#4d594f] dark:text-[#a8bbab]">
                Keys are encrypted at rest and never returned by the API.
              </span>
            </div>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Provider region (data residency)
              <input
                type="text"
                value={providerRegion}
                disabled={!canManage}
                onChange={event => setProviderRegion(event.target.value)}
                placeholder="e.g. eu-central-1"
                maxLength={64}
                className={inputClass}
                aria-label="Tenant LLM provider region"
              />
            </label>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Analysis model
              <input
                type="text"
                value={modelAnalysis}
                disabled={!canManage}
                onChange={event => setModelAnalysis(event.target.value)}
                className={inputClass}
                aria-label="Tenant analysis model"
              />
            </label>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Remediation model
              <input
                type="text"
                value={modelRemediation}
                disabled={!canManage}
                onChange={event => setModelRemediation(event.target.value)}
                className={inputClass}
                aria-label="Tenant remediation model"
              />
            </label>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Max requests per minute (0 = unlimited)
              <input
                type="number"
                min={0}
                max={10000}
                value={maxRpm}
                disabled={!canManage}
                onChange={event => setMaxRpm(Number(event.target.value))}
                className={inputClass}
                aria-label="Tenant LLM max requests per minute"
              />
            </label>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Max output tokens per request (0 = default)
              <input
                type="number"
                min={0}
                max={1000000}
                value={maxTokens}
                disabled={!canManage}
                onChange={event => setMaxTokens(Number(event.target.value))}
                className={inputClass}
                aria-label="Tenant LLM max tokens per request"
              />
            </label>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Max tokens per day - tenant (0 = unlimited)
              <input
                type="number"
                min={0}
                max={100000000}
                value={maxTokensPerDay}
                disabled={!canManage}
                onChange={event => setMaxTokensPerDay(Number(event.target.value))}
                className={inputClass}
                aria-label="Tenant LLM max tokens per day"
              />
            </label>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Max tokens per day - per user (0 = unlimited)
              <input
                type="number"
                min={0}
                max={100000000}
                value={maxTokensPerUserPerDay}
                disabled={!canManage}
                onChange={event => setMaxTokensPerUserPerDay(Number(event.target.value))}
                className={inputClass}
                aria-label="Tenant LLM max tokens per user per day"
              />
            </label>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Input cost per 1M tokens (USD)
              <input
                type="number"
                min={0}
                max={1000000}
                step="0.01"
                value={inputCostPerMillion}
                disabled={!canManage}
                onChange={event => setInputCostPerMillion(Number(event.target.value))}
                className={inputClass}
                aria-label="Tenant LLM input cost per million USD"
              />
            </label>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Output cost per 1M tokens (USD)
              <input
                type="number"
                min={0}
                max={1000000}
                step="0.01"
                value={outputCostPerMillion}
                disabled={!canManage}
                onChange={event => setOutputCostPerMillion(Number(event.target.value))}
                className={inputClass}
                aria-label="Tenant LLM output cost per million USD"
              />
            </label>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Max daily cost (USD, 0 = unlimited)
              <input
                type="number"
                min={0}
                max={1000000}
                step="0.01"
                value={maxCostPerDay}
                disabled={!canManage}
                onChange={event => setMaxCostPerDay(Number(event.target.value))}
                className={inputClass}
                aria-label="Tenant LLM max cost USD per day"
              />
            </label>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Max daily cost per user (USD, 0 = unlimited)
              <input
                type="number"
                min={0}
                max={1000000}
                step="0.01"
                value={maxCostPerUserDay}
                disabled={!canManage}
                onChange={event => setMaxCostPerUserDay(Number(event.target.value))}
                className={inputClass}
                aria-label="Tenant LLM max cost USD per user per day"
              />
            </label>
            <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Timeout seconds
              <input
                type="number"
                min={5}
                max={300}
                value={timeoutSeconds}
                disabled={!canManage}
                onChange={event => setTimeoutSeconds(Number(event.target.value))}
                className={inputClass}
                aria-label="Tenant LLM timeout seconds"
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
                Save LLM config
              </button>
              <button
                type="button"
                disabled={saving}
                onClick={() => void removeOverride()}
                className="rounded border border-[#dfe5dc] px-3 py-1.5 text-xs font-medium text-[#4d594f] hover:bg-[#edf1ea] disabled:opacity-50 dark:border-[#2a3a30] dark:text-[#a8bbab] dark:hover:bg-[#22302a]"
              >
                Remove override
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
