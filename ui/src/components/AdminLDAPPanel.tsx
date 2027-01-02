import { useCallback, useEffect, useState, type FormEvent } from "react";
import { errorMessage } from "../apiError";
import { useFormat, useI18n } from "../i18n";

type LDAPConfig = {
  configured?: boolean;
  enabled?: boolean;
  url?: string;
  start_tls?: boolean;
  bind_dn?: string;
  bind_password?: string;
  bind_password_configured?: boolean;
  base_dn?: string;
  user_filter?: string;
  username_attribute?: string;
  email_attribute?: string;
  display_name_attribute?: string;
  group_attribute?: string;
  default_role?: string;
  group_role_mappings?: Record<string, string>;
  updated_by?: string;
  updated_at?: string;
  last_sync_at?: string;
  last_sync_status?: string;
  last_sync_error?: string;
  last_sync_created?: number;
  last_sync_updated?: number;
  last_sync_disabled?: number;
  last_sync_skipped?: number;
  last_sync_seen?: number;
};

const defaultUserFilter = "(|(uid={username})(sAMAccountName={username})(mail={username}))";

function authHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}


function mappingsToText(mappings?: Record<string, string>): string {
  if (!mappings) return "";
  return Object.entries(mappings).map(([group, role]) => `${group}=${role}`).join("\n");
}

function parseMappings(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const idx = line.lastIndexOf("=");
    if (idx <= 0) continue;
    const group = line.slice(0, idx).trim();
    const role = line.slice(idx + 1).trim();
    if (group && role) out[group] = role;
  }
  return out;
}

const inputClass = "mt-1 w-full rounded border border-[#dfe5dc] bg-white px-2 py-1.5 text-xs text-[#17211c] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]";
const buttonClass = "inline-flex h-8 items-center gap-1.5 rounded border border-[#dfe5dc] bg-white px-3 text-xs font-medium hover:bg-[#edf1ea] disabled:opacity-50 dark:border-[#2a3a30] dark:bg-[#1a2620] dark:hover:bg-[#22302a]";
const primaryClass = "inline-flex h-8 items-center gap-1.5 rounded bg-[#17211c] px-3 text-xs font-medium text-white hover:bg-[#25342c] disabled:opacity-50 dark:bg-[#2a3a32]";

export function AdminLDAPPanel() {
  const { formatDateTime: formatTime, formatNumber } = useFormat();
  const { t, tf } = useI18n();
  const [config, setConfig] = useState<LDAPConfig>({ configured: false });
  const [enabled, setEnabled] = useState(false);
  const [url, setUrl] = useState("");
  const [startTls, setStartTls] = useState(false);
  const [bindDN, setBindDN] = useState("");
  const [bindPassword, setBindPassword] = useState("");
  const [baseDN, setBaseDN] = useState("");
  const [userFilter, setUserFilter] = useState(defaultUserFilter);
  const [usernameAttribute, setUsernameAttribute] = useState("uid");
  const [emailAttribute, setEmailAttribute] = useState("mail");
  const [displayNameAttribute, setDisplayNameAttribute] = useState("cn");
  const [groupAttribute, setGroupAttribute] = useState("memberOf");
  const [defaultRole, setDefaultRole] = useState("viewer");
  const [mappingsText, setMappingsText] = useState("");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");

  const apply = useCallback((cfg: LDAPConfig) => {
    setConfig(cfg);
    setEnabled(Boolean(cfg.enabled));
    setUrl(cfg.url || "");
    setStartTls(Boolean(cfg.start_tls));
    setBindDN(cfg.bind_dn || "");
    setBindPassword("");
    setBaseDN(cfg.base_dn || "");
    setUserFilter(cfg.user_filter || defaultUserFilter);
    setUsernameAttribute(cfg.username_attribute || "uid");
    setEmailAttribute(cfg.email_attribute || "mail");
    setDisplayNameAttribute(cfg.display_name_attribute || "cn");
    setGroupAttribute(cfg.group_attribute || "memberOf");
    setDefaultRole(cfg.default_role || "viewer");
    setMappingsText(mappingsToText(cfg.group_role_mappings));
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const response = await fetch("/api/admin/ldap-config", { headers: authHeaders() });
      if (!response.ok) throw new Error(await errorMessage(response));
      const data = await response.json() as LDAPConfig | unknown[];
      if (!data || Array.isArray(data) || typeof data !== "object") {
        apply({ configured: false });
        return;
      }
      apply(data as LDAPConfig);
    } catch (err) {
      setError(err instanceof Error ? err.message : t("ldap.load_failed"));
    } finally {
      setLoading(false);
    }
  }, [apply]);

  useEffect(() => {
    void load();
  }, [load]);

  const save = async (event: FormEvent) => {
    event.preventDefault();
    setSaving(true);
    setStatus("");
    setError("");
    try {
      const response = await fetch("/api/admin/ldap-config", {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          enabled,
          url: url.trim(),
          start_tls: startTls,
          bind_dn: bindDN.trim(),
          bind_password: bindPassword,
          base_dn: baseDN.trim(),
          user_filter: userFilter.trim(),
          username_attribute: usernameAttribute.trim(),
          email_attribute: emailAttribute.trim(),
          display_name_attribute: displayNameAttribute.trim(),
          group_attribute: groupAttribute.trim(),
          default_role: defaultRole,
          group_role_mappings: parseMappings(mappingsText)
        })
      });
      if (!response.ok) throw new Error(await errorMessage(response));
      const saved = await response.json() as LDAPConfig;
      apply({ ...saved, configured: true });
      setStatus(t("ldap.saved"));
    } catch (err) {
      setError(err instanceof Error ? err.message : t("ldap.save_failed"));
    } finally {
      setSaving(false);
    }
  };

  const sync = async () => {
    setSyncing(true);
    setStatus("");
    setError("");
    try {
      const response = await fetch("/api/admin/ldap/sync", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({})
      });
      if (!response.ok) throw new Error(await errorMessage(response));
      const result = await response.json() as { created?: number; updated?: number; disabled?: number; skipped?: number };
      setStatus(tf("ldap.synced", { created: formatNumber(result.created ?? 0), updated: formatNumber(result.updated ?? 0), disabled: formatNumber(result.disabled ?? 0), skipped: formatNumber(result.skipped ?? 0) }));
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : t("ldap.sync_failed"));
    } finally {
      setSyncing(false);
    }
  };

  const remove = async () => {
    setSaving(true);
    setStatus("");
    setError("");
    try {
      const response = await fetch("/api/admin/ldap-config", { method: "DELETE", headers: authHeaders() });
      if (!response.ok) throw new Error(await errorMessage(response));
      apply({ configured: false });
      setStatus(t("ldap.deleted"));
    } catch (err) {
      setError(err instanceof Error ? err.message : t("ldap.delete_failed"));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]" aria-labelledby="admin-ldap-heading" data-testid="admin-ldap-panel">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h3 id="admin-ldap-heading" className="text-sm font-semibold dark:text-[#e8ede9]">{t("ldap.title")}</h3>
          <p className="mt-0.5 text-xs text-[#697469] dark:text-[#8fa991]">
            {t("ldap.description")}
          </p>
        </div>
        <span className="text-xs text-[#697469] dark:text-[#8fa991]">
          {config.configured ? t("ldap.setup") : t("ldap.not_setup")}
          {config.updated_by ? tf("ldap.updated_by", { user: config.updated_by }) : ""}
        </span>
      </div>
      {error && <div role="alert" className="mt-2 text-xs text-[#8b1d27] dark:text-[#f87171]">{error}</div>}
      {status && <div role="status" className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">{status}</div>}
      {loading ? (
        <p className="mt-3 text-xs text-[#697469] dark:text-[#8fa991]">{t("ldap.loading")}</p>
      ) : (
        <>
          {config.configured && (
            <div className="mt-2 grid gap-1 rounded border border-[#edf1ea] p-2 text-[11px] dark:border-[#2a3a30] sm:grid-cols-2">
              <div>{t("ldap.bind_password")} {config.bind_password_configured ? t("ldap.bind_password_masked") : t("ldap.bind_password_not_set")}</div>
              <div>{tf("ldap.last_sync", { status: config.last_sync_status || "-", at: config.last_sync_at ? ` (${formatTime(config.last_sync_at)})` : "" })}</div>
              <div>{tf("ldap.sync_counts", { seen: formatNumber(config.last_sync_seen ?? 0), created: formatNumber(config.last_sync_created ?? 0), updated: formatNumber(config.last_sync_updated ?? 0), disabled: formatNumber(config.last_sync_disabled ?? 0), skipped: formatNumber(config.last_sync_skipped ?? 0) })}</div>
              {config.last_sync_error && <div className="text-[#8b2d16] dark:text-[#f87171] sm:col-span-2">{t("ldap.sync_error")} {config.last_sync_error}</div>}
            </div>
          )}
          <form className="mt-3 space-y-3" onSubmit={event => void save(event)} aria-label={t("ldap.form_aria")}>
            <label className="flex items-center gap-2 text-xs text-[#17211c] dark:text-[#e8ede9]">
              <input type="checkbox" checked={enabled} onChange={event => setEnabled(event.target.checked)} aria-label={t("ldap.enable_aria")} />
              {t("ldap.enable_label")}
            </label>
            <div className="grid gap-3 text-xs sm:grid-cols-2">
              <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
                {t("ldap.url")}
                <input aria-label={t("ldap.url_aria")} className={inputClass} value={url} onChange={event => setUrl(event.target.value)} placeholder="ldaps://ldap.example.com:636" />
              </label>
              <label className="flex items-center gap-2 self-end text-xs text-[#17211c] dark:text-[#e8ede9]">
                <input type="checkbox" checked={startTls} onChange={event => setStartTls(event.target.checked)} aria-label={t("ldap.start_tls_aria")} />
                {t("ldap.start_tls")}
              </label>
              <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
                {t("ldap.bind_dn")}
                <input aria-label={t("ldap.bind_dn_aria")} className={inputClass} value={bindDN} onChange={event => setBindDN(event.target.value)} placeholder="cn=svc,dc=example,dc=com" />
              </label>
              <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
                {t("ldap.bind_password_label")}{config.bind_password_configured ? t("ldap.bind_password_configured") : ""}
                <input aria-label={t("ldap.bind_password_aria")} type="password" autoComplete="new-password" className={inputClass} value={bindPassword} onChange={event => setBindPassword(event.target.value)} />
              </label>
              <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
                {t("ldap.base_dn")}
                <input aria-label={t("ldap.base_dn_aria")} className={inputClass} value={baseDN} onChange={event => setBaseDN(event.target.value)} placeholder="dc=example,dc=com" />
              </label>
              <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
                {t("ldap.user_filter")}
                <input aria-label={t("ldap.user_filter_aria")} className={inputClass} value={userFilter} onChange={event => setUserFilter(event.target.value)} />
              </label>
              <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
                {t("ldap.username_attr")}
                <input aria-label={t("ldap.username_attr_aria")} className={inputClass} value={usernameAttribute} onChange={event => setUsernameAttribute(event.target.value)} />
              </label>
              <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
                {t("ldap.email_attr")}
                <input aria-label={t("ldap.email_attr_aria")} className={inputClass} value={emailAttribute} onChange={event => setEmailAttribute(event.target.value)} />
              </label>
              <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
                {t("ldap.display_attr")}
                <input aria-label={t("ldap.display_attr_aria")} className={inputClass} value={displayNameAttribute} onChange={event => setDisplayNameAttribute(event.target.value)} />
              </label>
              <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
                {t("ldap.group_attr")}
                <input aria-label={t("ldap.group_attr_aria")} className={inputClass} value={groupAttribute} onChange={event => setGroupAttribute(event.target.value)} />
              </label>
              <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
                {t("ldap.default_role")}
                <select aria-label={t("ldap.default_role_aria")} className={inputClass} value={defaultRole} onChange={event => setDefaultRole(event.target.value)}>
                  <option value="viewer">viewer</option>
                  <option value="operator">operator</option>
                  <option value="admin">admin</option>
                </select>
              </label>
            </div>
            <label className="block text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
              {t("ldap.mappings")}
              <textarea
                aria-label={t("ldap.mappings_aria")}
                rows={3}
                className="mt-1 w-full rounded border border-[#dfe5dc] bg-white p-2 font-mono text-[11px] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                value={mappingsText}
                onChange={event => setMappingsText(event.target.value)}
                placeholder="CN=SOC Admins,DC=example,DC=com=admin"
              />
            </label>
            <div className="flex flex-wrap gap-2">
              <button type="submit" className={primaryClass} disabled={saving}>
                {saving ? t("ldap.saving") : t("ldap.save")}
              </button>
              <button type="button" className={buttonClass} disabled={!config.configured || syncing} onClick={() => void sync()}>
                {syncing ? t("ldap.syncing") : t("ldap.sync")}
              </button>
              {config.configured && (
                <button type="button" className={buttonClass} disabled={saving} onClick={() => void remove()}>
                  {t("ldap.delete")}
                </button>
              )}
            </div>
          </form>
        </>
      )}
    </div>
  );
}
