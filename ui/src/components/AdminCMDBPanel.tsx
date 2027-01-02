import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Database, RefreshCw, Save, Trash2 } from "lucide-react";
import { errorMessage } from "../apiError";
import { useFormat, useI18n } from "../i18n";

type CMDBConfig = {
  configured: boolean;
  tenant_id?: string;
  provider?: string;
  base_url?: string;
  resource?: string;
  query?: string;
  username?: string;
  password_configured?: boolean;
  field_mapping?: Record<string, string>;
  updated_by?: string;
  updated_at?: string;
  last_synced_at?: string;
  last_sync_status?: string;
  last_sync_error?: string;
  last_matched?: number;
  last_updated?: number;
  last_unmatched?: number;
  last_skipped?: number;
};

type CMDBSyncResult = {
  status?: string;
  provider?: string;
  matched?: number;
  updated?: number;
  unmatched?: number;
  skipped?: number;
};

function authHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}


const cardClass = "rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]";
const inputClass = "h-8 rounded border border-[#dfe5dc] bg-white px-2 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]";
const buttonClass = "inline-flex h-8 items-center gap-1.5 rounded border border-[#dfe5dc] bg-white px-3 text-xs font-medium hover:bg-[#edf1ea] disabled:opacity-50 dark:border-[#2a3a30] dark:bg-[#1a2620] dark:hover:bg-[#22302a]";
const primaryClass = "inline-flex h-8 items-center gap-1.5 rounded bg-[#17211c] px-3 text-xs font-medium text-white hover:bg-[#25342c] disabled:opacity-50 dark:bg-[#2a3a32]";

export function AdminCMDBPanel() {
  const { formatDateTime: formatTime, formatNumber } = useFormat();
  const { t, tf } = useI18n();
  const [config, setConfig] = useState<CMDBConfig>({ configured: false });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");
  const [saving, setSaving] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [form, setForm] = useState({
    provider: "servicenow",
    base_url: "",
    resource: "",
    query: "",
    username: "",
    password: "",
    clear_password: false,
    field_mapping: ""
  });

  const applyConfig = useCallback((view: CMDBConfig) => {
    setConfig(view);
    if (!view.configured) {
      setForm({
        provider: "servicenow", base_url: "", resource: "", query: "", username: "",
        password: "", clear_password: false, field_mapping: ""
      });
      return;
    }
    setForm({
      provider: view.provider || "servicenow",
      base_url: view.base_url || "",
      resource: view.resource || "",
      query: view.query || "",
      username: view.username || "",
      password: "",
      clear_password: false,
      field_mapping: view.field_mapping ? JSON.stringify(view.field_mapping, null, 2) : ""
    });
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const response = await fetch("/api/admin/cmdb", { headers: authHeaders() });
      if (!response.ok) throw new Error(await errorMessage(response));
      const data = await response.json() as CMDBConfig;
      if (data && typeof data === "object" && !Array.isArray(data)) {
        applyConfig({ ...data, configured: Boolean(data.configured) });
      } else {
        applyConfig({ configured: false });
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : t("cmdb.load_failed"));
    } finally {
      setLoading(false);
    }
  }, [applyConfig]);

  useEffect(() => {
    void load();
  }, [load]);

  const save = async (event: FormEvent) => {
    event.preventDefault();
    setSaving(true);
    setError("");
    setStatus("");
    try {
      let mapping: Record<string, string> = {};
      if (form.field_mapping.trim()) {
        const parsed = JSON.parse(form.field_mapping) as unknown;
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          throw new Error(t("cmdb.invalid_mapping"));
        }
        mapping = Object.fromEntries(Object.entries(parsed as Record<string, unknown>).map(([k, v]) => [k, String(v ?? "")]));
      }
      const response = await fetch("/api/admin/cmdb", {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          provider: form.provider,
          base_url: form.base_url.trim(),
          resource: form.resource.trim(),
          query: form.provider === "servicenow" ? form.query.trim() : "",
          username: form.username.trim(),
          password: form.password,
          clear_password: form.clear_password,
          field_mapping: mapping
        })
      });
      if (!response.ok) throw new Error(await errorMessage(response));
      const saved = await response.json() as CMDBConfig;
      applyConfig(saved);
      setStatus(t("cmdb.saved"));
    } catch (err) {
      setError(err instanceof Error ? err.message : t("cmdb.save_failed"));
    } finally {
      setSaving(false);
    }
  };

  const syncNow = async () => {
    setSyncing(true);
    setError("");
    setStatus("");
    try {
      const response = await fetch("/api/admin/cmdb/sync", {
        method: "POST",
        headers: authHeaders()
      });
      if (!response.ok) throw new Error(await errorMessage(response));
      const result = await response.json() as CMDBSyncResult;
      setStatus(tf("cmdb.sync_complete", { matched: formatNumber(result.matched ?? 0), updated: formatNumber(result.updated ?? 0), unmatched: formatNumber(result.unmatched ?? 0), skipped: formatNumber(result.skipped ?? 0) }));
      const refresh = await fetch("/api/admin/cmdb", { headers: authHeaders() });
      if (refresh.ok) {
        const refreshed = await refresh.json() as CMDBConfig;
        if (refreshed && typeof refreshed === "object" && !Array.isArray(refreshed)) {
          setConfig({ ...refreshed, configured: Boolean(refreshed.configured) });
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : t("cmdb.sync_failed"));
    } finally {
      setSyncing(false);
    }
  };

  const removeConfig = async () => {
    setSaving(true);
    setError("");
    setStatus("");
    try {
      const response = await fetch("/api/admin/cmdb", {
        method: "DELETE",
        headers: authHeaders()
      });
      if (!response.ok) throw new Error(await errorMessage(response));
      applyConfig({ configured: false });
      setStatus(t("cmdb.deleted"));
    } catch (err) {
      setError(err instanceof Error ? err.message : t("cmdb.delete_failed"));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className={cardClass} aria-labelledby="admin-cmdb-heading">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h3 id="admin-cmdb-heading" className="flex items-center gap-2 text-sm font-semibold dark:text-[#e8ede9]">
            <Database size={16} aria-hidden="true" /> {t("cmdb.title")}
          </h3>
          <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">
            {t("cmdb.description")}
          </p>
        </div>
        <button type="button" className={buttonClass} onClick={() => void load()} disabled={loading}>
          <RefreshCw size={13} aria-hidden="true" /> {t("cmdb.refresh")}
        </button>
      </div>
      {error && <div role="alert" className="mt-2 rounded border border-[#efd2c8] bg-[#fff4ee] px-3 py-2 text-xs text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">{error}</div>}
      {status && <div role="status" className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">{status}</div>}
      {loading ? (
        <p className="mt-3 text-xs text-[#697469] dark:text-[#8fa991]">{t("cmdb.loading")}</p>
      ) : (
        <>
          {!config.configured && (
            <p className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">{t("cmdb.not_configured")}</p>
          )}
          {config.configured && (
            <div className="mt-2 grid gap-1 rounded border border-[#edf1ea] p-2 text-[11px] dark:border-[#2a3a30] sm:grid-cols-2">
              <div>{tf("cmdb.last_sync", { status: config.last_sync_status || "-", at: config.last_synced_at ? ` (${formatTime(config.last_synced_at)})` : "" })}</div>
              <div>{tf("cmdb.counts", { matched: formatNumber(config.last_matched ?? 0), updated: formatNumber(config.last_updated ?? 0), unmatched: formatNumber(config.last_unmatched ?? 0), skipped: formatNumber(config.last_skipped ?? 0) })}</div>
              <div>{t("cmdb.password")} {config.password_configured ? t("cmdb.password_masked") : t("cmdb.password_not_set")}</div>
              {config.last_sync_error && <div className="sm:col-span-2 text-[#8b2d16] dark:text-[#f87171]">{t("cmdb.last_error")} {config.last_sync_error}</div>}
            </div>
          )}
          <form className="mt-3 grid gap-2 text-xs sm:grid-cols-3" onSubmit={event => void save(event)} aria-label={t("cmdb.form_aria")}>
            <label className="flex flex-col gap-1">
              <span>{t("cmdb.provider")}</span>
              <select aria-label={t("cmdb.provider_aria")} className={inputClass} value={form.provider} onChange={event => setForm({ ...form, provider: event.target.value })}>
                <option value="servicenow">servicenow</option>
                <option value="device42">device42</option>
              </select>
            </label>
            <label className="flex flex-col gap-1">
              <span>{t("cmdb.base_url")}</span>
              <input aria-label={t("cmdb.base_url_aria")} className={inputClass} required value={form.base_url} onChange={event => setForm({ ...form, base_url: event.target.value })} placeholder={form.provider === "servicenow" ? "https://instance.service-now.com" : "https://cmdb.example"} />
            </label>
            <label className="flex flex-col gap-1">
              <span>{t("cmdb.resource")}</span>
              <input aria-label={t("cmdb.resource_aria")} className={inputClass} value={form.resource} onChange={event => setForm({ ...form, resource: event.target.value })} placeholder={form.provider === "servicenow" ? "cmdb_ci" : "/api/1.0/devices/"} />
            </label>
            <label className="flex flex-col gap-1">
              <span>{t("cmdb.query")}</span>
              <input aria-label={t("cmdb.query_aria")} className={inputClass} value={form.query} disabled={form.provider !== "servicenow"} onChange={event => setForm({ ...form, query: event.target.value })} placeholder="install_status=1" />
            </label>
            <label className="flex flex-col gap-1">
              <span>{t("cmdb.username")}</span>
              <input aria-label={t("cmdb.username_aria")} className={inputClass} required value={form.username} onChange={event => setForm({ ...form, username: event.target.value })} placeholder="svc-janus" />
            </label>
            <label className="flex flex-col gap-1">
              <span>{t("cmdb.password_label")}</span>
              <input aria-label={t("cmdb.password_aria")} type="password" autoComplete="new-password" className={`${inputClass} font-mono`} value={form.password} onChange={event => setForm({ ...form, password: event.target.value })} placeholder={config.password_configured ? t("cmdb.password_placeholder_configured") : t("cmdb.password_placeholder")} />
            </label>
            <label className="flex flex-col gap-1 sm:col-span-3">
              <span>{t("cmdb.field_mapping")}</span>
              <textarea
                aria-label={t("cmdb.field_mapping_aria")}
                rows={3}
                className="rounded border border-[#dfe5dc] bg-white p-2 font-mono text-[11px] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                value={form.field_mapping}
                onChange={event => setForm({ ...form, field_mapping: event.target.value })}
                placeholder='{"hostname":"name","owner":"assigned_to","business_service":"business_service","criticality":"u_criticality","tags":"u_tags"}'
              />
            </label>
            {config.password_configured && (
              <label className="flex items-center gap-2 sm:col-span-3">
                <input type="checkbox" aria-label={t("cmdb.clear_password_aria")} checked={form.clear_password} onChange={event => setForm({ ...form, clear_password: event.target.checked })} />
                <span>{t("cmdb.clear_password")}</span>
              </label>
            )}
            <div className="flex flex-wrap items-end gap-2 sm:col-span-3">
              <button type="submit" className={primaryClass} disabled={saving}>
                <Save size={13} aria-hidden="true" /> {saving ? t("cmdb.saving") : t("cmdb.save")}
              </button>
              <button type="button" className={buttonClass} disabled={!config.configured || syncing} onClick={() => void syncNow()}>
                <RefreshCw size={13} aria-hidden="true" /> {syncing ? t("cmdb.syncing") : t("cmdb.sync")}
              </button>
              {config.configured && (
                <button type="button" className={buttonClass} disabled={saving} onClick={() => void removeConfig()}>
                  <Trash2 size={13} aria-hidden="true" /> {t("cmdb.delete")}
                </button>
              )}
            </div>
          </form>
        </>
      )}
    </div>
  );
}
