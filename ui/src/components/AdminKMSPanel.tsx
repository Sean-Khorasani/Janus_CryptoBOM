import { useCallback, useEffect, useState, type FormEvent } from "react";
import { KeyRound, RefreshCw, Save, Trash2 } from "lucide-react";
import { errorMessage } from "../apiError";
import { useFormat, useI18n } from "../i18n";

type KMSConfig = {
  configured: boolean;
  tenant_id?: string;
  provider?: string;
  base_url?: string;
  region?: string;
  access_key_id?: string;
  mount?: string;
  namespace?: string;
  secret_configured?: boolean;
  token_configured?: boolean;
  session_token_configured?: boolean;
  updated_by?: string;
  updated_at?: string;
  last_sync_at?: string;
  last_sync_status?: string;
  last_sync_error?: string;
  last_sync_count?: number;
};

type KMSKey = {
  key_id: string;
  provider?: string;
  arn?: string;
  account_id?: string;
  description?: string;
  key_manager?: string;
  key_state?: string;
  key_spec?: string;
  key_usage?: string;
  origin?: string;
  enabled?: boolean;
  multi_region?: boolean;
  latest_version?: number;
  creation_date?: string;
  deletion_date?: string;
  synced_at?: string;
};

function authHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}


const cardClass = "rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]";
const inputClass = "h-8 rounded border border-[#dfe5dc] bg-white px-2 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]";
const buttonClass = "inline-flex h-8 items-center gap-1.5 rounded border border-[#dfe5dc] bg-white px-3 text-xs font-medium hover:bg-[#edf1ea] disabled:opacity-50 dark:border-[#2a3a30] dark:bg-[#1a2620] dark:hover:bg-[#22302a]";
const primaryClass = "inline-flex h-8 items-center gap-1.5 rounded bg-[#17211c] px-3 text-xs font-medium text-white hover:bg-[#25342c] disabled:opacity-50 dark:bg-[#2a3a32]";

const emptyForm = {
  provider: "aws_kms",
  base_url: "",
  region: "",
  access_key_id: "",
  secret_access_key: "",
  session_token: "",
  mount: "transit",
  namespace: "",
  token: "",
  clear_secret: false,
  clear_session_token: false,
  clear_token: false
};

export function AdminKMSPanel() {
  const { formatDateTime: formatTime, formatNumber } = useFormat();
  const { t, tf } = useI18n();
  const [config, setConfig] = useState<KMSConfig>({ configured: false });
  const [keys, setKeys] = useState<KMSKey[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [inventoryError, setInventoryError] = useState("");
  const [status, setStatus] = useState("");
  const [saving, setSaving] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [form, setForm] = useState(emptyForm);

  const applyConfig = useCallback((view: KMSConfig) => {
    setConfig(view);
    if (!view.configured) {
      setForm(emptyForm);
      return;
    }
    setForm({
      provider: view.provider || "aws_kms",
      base_url: view.base_url || "",
      region: view.region || "",
      access_key_id: view.access_key_id || "",
      secret_access_key: "",
      session_token: "",
      mount: view.mount || "transit",
      namespace: view.namespace || "",
      token: "",
      clear_secret: false,
      clear_session_token: false,
      clear_token: false
    });
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    setInventoryError("");
    try {
      const [response, keysResponse] = await Promise.all([
        fetch("/api/admin/kms", { headers: authHeaders() }),
        fetch("/api/kms/keys", { headers: authHeaders() }),
      ]);
      if (!response.ok) throw new Error(await errorMessage(response));
      const data = await response.json() as KMSConfig;
      if (data && typeof data === "object" && !Array.isArray(data)) {
        applyConfig({ ...data, configured: Boolean(data.configured) });
      } else {
        applyConfig({ configured: false });
      }
      if (keysResponse.ok) {
        const loaded = await keysResponse.json() as KMSKey[];
        setKeys(Array.isArray(loaded) ? loaded : []);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : t("kms.load_failed"));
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
      const payload = form.provider === "vault_transit"
        ? {
            provider: form.provider,
            base_url: form.base_url.trim(),
            mount: form.mount.trim(),
            namespace: form.namespace.trim(),
            token: form.token,
            clear_token: form.clear_token
          }
        : {
            provider: form.provider,
            base_url: form.base_url.trim(),
            region: form.region.trim(),
            access_key_id: form.access_key_id.trim(),
            secret_access_key: form.secret_access_key,
            session_token: form.session_token,
            clear_secret: form.clear_secret,
            clear_session_token: form.clear_session_token
          };
      const response = await fetch("/api/admin/kms", {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(payload)
      });
      if (!response.ok) throw new Error(await errorMessage(response));
      const saved = await response.json() as KMSConfig;
      applyConfig(saved);
      setStatus(t("kms.saved"));
    } catch (err) {
      setError(err instanceof Error ? err.message : t("kms.save_failed"));
    } finally {
      setSaving(false);
    }
  };

  const removeConfig = async () => {
    setSaving(true);
    setError("");
    setStatus("");
    try {
      const response = await fetch("/api/admin/kms", { method: "DELETE", headers: authHeaders() });
      if (!response.ok) throw new Error(await errorMessage(response));
      applyConfig({ configured: false });
      setStatus(t("kms.deleted"));
    } catch (err) {
      setError(err instanceof Error ? err.message : t("kms.delete_failed"));
    } finally {
      setSaving(false);
    }
  };

  const syncInventory = async () => {
    setSyncing(true);
    setError("");
    setInventoryError("");
    setStatus("");
    try {
      const response = await fetch("/api/admin/kms/sync", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({})
      });
      if (!response.ok) throw new Error(await errorMessage(response));
      const result = await response.json() as { provider?: string; count?: number; total_keys?: number; truncated?: boolean };
      const statusKey = result.provider === "vault_transit" ? "kms.synced_vault" : "kms.synced_aws";
      const truncated = result.truncated ? tf("kms.truncated", { total: formatNumber(result.total_keys ?? 0) }) : "";
      setStatus(tf(statusKey, { count: formatNumber(result.count ?? 0), truncated }));
      await load();
    } catch (err) {
      setInventoryError(err instanceof Error ? err.message : t("kms.sync_failed"));
    } finally {
      setSyncing(false);
    }
  };

  const isVault = form.provider === "vault_transit";

  return (
    <div className={cardClass} aria-labelledby="admin-kms-heading">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h3 id="admin-kms-heading" className="flex items-center gap-2 text-sm font-semibold dark:text-[#e8ede9]">
            <KeyRound size={16} aria-hidden="true" /> {t("kms.title")}
          </h3>
          <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">
            {t("kms.description")}
          </p>
        </div>
        <button type="button" className={buttonClass} onClick={() => void load()} disabled={loading}>
          <RefreshCw size={13} aria-hidden="true" /> {t("kms.refresh")}
        </button>
      </div>
      {error && <div role="alert" className="mt-2 rounded border border-[#efd2c8] bg-[#fff4ee] px-3 py-2 text-xs text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">{error}</div>}
      {status && <div role="status" className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">{status}</div>}
      {loading ? (
        <p className="mt-3 text-xs text-[#697469] dark:text-[#8fa991]">{t("kms.loading")}</p>
      ) : (
        <>
          {!config.configured && (
            <p className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">{t("kms.not_configured")}</p>
          )}
          {config.configured && (
            <div className="mt-2 grid gap-1 rounded border border-[#edf1ea] p-2 text-[11px] dark:border-[#2a3a30] sm:grid-cols-2">
              {config.provider === "vault_transit" ? (
                <>
                  <div>{t("kms.provider_label")} {config.provider} ({config.mount || "transit"}{config.namespace ? ` / ${config.namespace}` : ""})</div>
                  <div>{t("kms.endpoint_label")} {config.base_url || "-"}</div>
                  <div>{t("kms.token_label")} {config.token_configured ? t("kms.masked") : t("kms.not_set")}</div>
                </>
              ) : (
                <>
                  <div>{t("kms.provider_label")} {config.provider || "-"} ({config.region || "-"})</div>
                  <div>{t("kms.endpoint_label")} {config.base_url || `default (${config.region || "-"})`}</div>
                  <div>{t("kms.access_key_label")} <span className="font-mono">{config.access_key_id || "-"}</span></div>
                  <div>{t("kms.secret_label")} {config.secret_configured ? t("kms.masked") : t("kms.not_set")} · {t("kms.session_token_label")} {config.session_token_configured ? t("kms.masked") : t("kms.not_set")}</div>
                </>
              )}
              <div>{tf("kms.last_sync", { status: config.last_sync_status || "-", at: config.last_sync_at ? ` (${formatTime(config.last_sync_at)})` : "", count: formatNumber(config.last_sync_count ?? 0) })}</div>
              {config.last_sync_error && <div className="text-[#8b2d16] dark:text-[#f87171] sm:col-span-2">{t("kms.sync_error")} {config.last_sync_error}</div>}
            </div>
          )}
          <form className="mt-3 grid gap-2 text-xs sm:grid-cols-3" onSubmit={event => void save(event)} aria-label={t("kms.form_aria")}>
            <label className="flex flex-col gap-1">
              <span>{t("kms.provider")}</span>
              <select aria-label={t("kms.provider_aria")} className={inputClass} value={form.provider} onChange={event => setForm({ ...form, provider: event.target.value, clear_secret: false, clear_session_token: false, clear_token: false })}>
                <option value="aws_kms">aws_kms</option>
                <option value="vault_transit">vault_transit</option>
              </select>
            </label>
            {isVault ? (
              <>
                <label className="flex flex-col gap-1">
                  <span>{t("kms.vault_base_url")}</span>
                  <input aria-label={t("kms.vault_base_aria")} className={inputClass} required value={form.base_url} onChange={event => setForm({ ...form, base_url: event.target.value })} placeholder="https://vault.example:8200" />
                </label>
                <label className="flex flex-col gap-1">
                  <span>{t("kms.transit_mount")}</span>
                  <input aria-label={t("kms.vault_mount_aria")} className={inputClass} value={form.mount} onChange={event => setForm({ ...form, mount: event.target.value })} placeholder="transit" />
                </label>
                <label className="flex flex-col gap-1">
                  <span>{t("kms.namespace")}</span>
                  <input aria-label={t("kms.vault_namespace_aria")} className={inputClass} value={form.namespace} onChange={event => setForm({ ...form, namespace: event.target.value })} placeholder="team-a" />
                </label>
                <label className="flex flex-col gap-1">
                  <span>{t("kms.vault_token")}</span>
                  <input aria-label={t("kms.vault_token_aria")} type="password" autoComplete="new-password" className={`${inputClass} font-mono`} value={form.token} onChange={event => setForm({ ...form, token: event.target.value })} placeholder={config.token_configured ? t("kms.token_placeholder_configured") : t("kms.token_placeholder")} />
                </label>
                {config.token_configured && (
                  <label className="flex items-center gap-2">
                    <input type="checkbox" aria-label={t("kms.clear_vault_token_aria")} checked={form.clear_token} onChange={event => setForm({ ...form, clear_token: event.target.checked })} />
                    <span>{t("kms.clear_vault_token")}</span>
                  </label>
                )}
              </>
            ) : (
              <>
                <label className="flex flex-col gap-1">
                  <span>{t("kms.region")}</span>
                  <input aria-label={t("kms.region_aria")} className={inputClass} required value={form.region} onChange={event => setForm({ ...form, region: event.target.value })} placeholder="us-east-1" />
                </label>
                <label className="flex flex-col gap-1">
                  <span>{t("kms.endpoint_url")}</span>
                  <input aria-label={t("kms.endpoint_aria")} className={inputClass} value={form.base_url} onChange={event => setForm({ ...form, base_url: event.target.value })} placeholder="https://kms.us-east-1.amazonaws.com" />
                </label>
                <label className="flex flex-col gap-1">
                  <span>{t("kms.access_key")}</span>
                  <input aria-label={t("kms.access_key_aria")} className={`${inputClass} font-mono`} required value={form.access_key_id} onChange={event => setForm({ ...form, access_key_id: event.target.value })} placeholder="AKIA..." />
                </label>
                <label className="flex flex-col gap-1">
                  <span>{t("kms.secret_access")}</span>
                  <input aria-label={t("kms.secret_access_aria")} type="password" autoComplete="new-password" className={`${inputClass} font-mono`} value={form.secret_access_key} onChange={event => setForm({ ...form, secret_access_key: event.target.value })} placeholder={config.secret_configured ? t("kms.token_placeholder_configured") : t("kms.secret_access_placeholder")} />
                </label>
                <label className="flex flex-col gap-1">
                  <span>{t("kms.session_token")}</span>
                  <input aria-label={t("kms.session_token_aria")} type="password" autoComplete="new-password" className={`${inputClass} font-mono`} value={form.session_token} onChange={event => setForm({ ...form, session_token: event.target.value })} placeholder={config.session_token_configured ? t("kms.token_placeholder_configured") : t("kms.session_token_placeholder")} />
                </label>
                {config.secret_configured && (
                  <label className="flex items-center gap-2">
                    <input type="checkbox" aria-label={t("kms.clear_secret_aria")} checked={form.clear_secret} onChange={event => setForm({ ...form, clear_secret: event.target.checked })} />
                    <span>{t("kms.clear_secret")}</span>
                  </label>
                )}
                {config.session_token_configured && (
                  <label className="flex items-center gap-2">
                    <input type="checkbox" aria-label={t("kms.clear_session_aria")} checked={form.clear_session_token} onChange={event => setForm({ ...form, clear_session_token: event.target.checked })} />
                    <span>{t("kms.clear_session")}</span>
                  </label>
                )}
              </>
            )}
            <div className="flex flex-wrap items-end gap-2 sm:col-span-3">
              <button type="submit" className={primaryClass} disabled={saving}>
                <Save size={13} aria-hidden="true" /> {saving ? t("kms.saving") : t("kms.save")}
              </button>
              <button type="button" className={buttonClass} disabled={!config.configured || syncing} onClick={() => void syncInventory()}>
                <RefreshCw size={13} aria-hidden="true" /> {syncing ? t("kms.syncing") : t("kms.sync")}
              </button>
              {config.configured && (
                <button type="button" className={buttonClass} disabled={saving} onClick={() => void removeConfig()}>
                  <Trash2 size={13} aria-hidden="true" /> {t("kms.delete")}
                </button>
              )}
            </div>
          </form>

          <div className="mt-4 border-t border-[#edf1ea] pt-3 text-xs dark:border-[#22302a]">
            <p className="font-semibold dark:text-[#e8ede9]">{tf("kms.inventory_heading", { count: formatNumber(keys.length) })}</p>
            {inventoryError && <p role="alert" className="mt-2 rounded border border-[#efb7a5] bg-[#fff4ee] px-2 py-1 text-[11px] text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">{inventoryError}</p>}
            {keys.length === 0 ? (
              <p className="mt-2 text-[#697469] dark:text-[#8fa991]">{t("kms.inventory_empty")}</p>
            ) : (
              <div className="mt-2 overflow-x-auto">
                <table className="w-full text-left text-[11px]" aria-label={t("kms.table_aria")}>
                  <thead className="text-[#697469] dark:text-[#8fa991]">
                    <tr><th className="py-1">{t("kms.col_key_id")}</th><th>{t("kms.col_spec")}</th><th>{t("kms.col_usage")}</th><th>{t("kms.col_state")}</th><th>{t("kms.col_manager")}</th><th>{t("kms.col_enabled")}</th><th>{t("kms.col_latest_version")}</th><th>{t("kms.col_created")}</th></tr>
                  </thead>
                  <tbody>
                    {keys.map(key => (
                      <tr key={`${key.provider || "kms"}:${key.key_id}`} className="border-t border-[#edf1ea] dark:border-[#22302a]">
                        <td className="py-1">
                          <div className="font-mono">{key.key_id}</div>
                          {key.provider && <div className="text-[10px] text-[#697469] dark:text-[#8fa991]">{key.provider}</div>}
                          {key.arn && <div className="max-w-72 truncate text-[10px] text-[#697469] dark:text-[#8fa991]" title={key.arn}>{key.arn}</div>}
                        </td>
                        <td>{key.key_spec || "-"}</td>
                        <td>{key.key_usage || "-"}</td>
                        <td>{key.key_state || "-"}{key.multi_region ? t("kms.multi_region") : ""}</td>
                        <td>{key.key_manager || "-"}</td>
                        <td>{key.enabled ? t("kms.yes") : t("kms.no")}</td>
                        <td>{key.latest_version ? `v${key.latest_version}` : "-"}</td>
                        <td>{formatTime(key.creation_date)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
