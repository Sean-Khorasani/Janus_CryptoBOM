import { useCallback, useEffect, useState, type FormEvent } from "react";
import { GitBranch, RefreshCw, Save, Trash2 } from "lucide-react";
import { errorMessage } from "../apiError";
import { useFormat, useI18n } from "../i18n";

type PolicyGitConfig = {
  configured: boolean;
  tenant_id?: string;
  provider?: string;
  base_url?: string;
  repository?: string;
  branch?: string;
  path?: string;
  token_configured?: boolean;
  updated_by?: string;
  updated_at?: string;
  last_synced_at?: string;
  last_sync_status?: string;
  last_sync_error?: string;
  last_commit_sha?: string;
  last_proposal_id?: string;
  write_back_status?: boolean;
  status_context?: string;
  last_writeback_at?: string;
  last_writeback_state?: string;
  last_writeback_context?: string;
  last_writeback_sha?: string;
  last_writeback_error?: string;
};

type PolicyGitSyncResponse = {
  status?: string;
  proposal?: { proposal_id?: string; version?: string; action?: string };
  git?: { provider?: string; repository?: string; branch?: string; path?: string; revision?: string; synced_at?: string };
};

function authHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}


const cardClass = "rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]";
const inputClass = "h-8 rounded border border-[#dfe5dc] bg-white px-2 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]";
const buttonClass = "inline-flex h-8 items-center gap-1.5 rounded border border-[#dfe5dc] bg-white px-3 text-xs font-medium hover:bg-[#edf1ea] disabled:opacity-50 dark:border-[#2a3a30] dark:bg-[#1a2620] dark:hover:bg-[#22302a]";
const primaryClass = "inline-flex h-8 items-center gap-1.5 rounded bg-[#17211c] px-3 text-xs font-medium text-white hover:bg-[#25342c] disabled:opacity-50 dark:bg-[#2a3a32]";

export function AdminPolicyGitPanel() {
  const { formatDateTime: formatTime } = useFormat();
  const { t, tf } = useI18n();
  const [config, setConfig] = useState<PolicyGitConfig>({ configured: false });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");
  const [saving, setSaving] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [form, setForm] = useState({
    provider: "github",
    base_url: "",
    repository: "",
    branch: "main",
    path: "",
    token: "",
    clear_token: false,
    write_back_status: false,
    status_context: "janus/policy-sync"
  });

  const applyConfig = useCallback((view: PolicyGitConfig) => {
    setConfig(view);
    if (!view.configured) {
      setForm({ provider: "github", base_url: "", repository: "", branch: "main", path: "", token: "", clear_token: false, write_back_status: false, status_context: "janus/policy-sync" });
      return;
    }
    setForm({
      provider: view.provider || "github",
      base_url: view.base_url || "",
      repository: view.repository || "",
      branch: view.branch || "main",
      path: view.path || "",
      token: "",
      clear_token: false,
      write_back_status: Boolean(view.write_back_status),
      status_context: view.status_context || "janus/policy-sync"
    });
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const response = await fetch("/api/admin/policy-git", { headers: authHeaders() });
      if (!response.ok) throw new Error(await errorMessage(response));
      const data = await response.json() as PolicyGitConfig;
      if (data && typeof data === "object" && !Array.isArray(data)) {
        applyConfig({ ...data, configured: Boolean(data.configured) });
      } else {
        applyConfig({ configured: false });
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : t("policy_git.load_failed"));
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
      const response = await fetch("/api/admin/policy-git", {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          provider: form.provider,
          base_url: form.base_url.trim(),
          repository: form.repository.trim(),
          branch: form.branch.trim() || "main",
          path: form.path.trim(),
          token: form.token,
          clear_token: form.clear_token,
          write_back_status: form.write_back_status,
          status_context: form.status_context.trim() || "janus/policy-sync"
        })
      });
      if (!response.ok) throw new Error(await errorMessage(response));
      const saved = await response.json() as PolicyGitConfig;
      applyConfig(saved);
      setStatus(t("policy_git.saved"));
    } catch (err) {
      setError(err instanceof Error ? err.message : t("policy_git.save_failed"));
    } finally {
      setSaving(false);
    }
  };

  const syncNow = async () => {
    setSyncing(true);
    setError("");
    setStatus("");
    try {
      const response = await fetch("/api/admin/policy-git/sync", {
        method: "POST",
        headers: authHeaders()
      });
      if (!response.ok) throw new Error(await errorMessage(response));
      const result = await response.json() as PolicyGitSyncResponse;
      const proposal = result.proposal || {};
      const git = result.git || {};
      setStatus(tf("policy_git.staged", {
        proposal: proposal.proposal_id || "-",
        action: proposal.action || "proposal",
        version: proposal.version || "-",
        provider: git.provider || form.provider,
        repository: git.repository || form.repository,
        branch: git.branch || form.branch,
        path: git.path || form.path,
      }));
      const refresh = await fetch("/api/admin/policy-git", { headers: authHeaders() });
      if (refresh.ok) {
        const refreshed = await refresh.json() as PolicyGitConfig;
        if (refreshed && typeof refreshed === "object" && !Array.isArray(refreshed)) {
          setConfig({ ...refreshed, configured: Boolean(refreshed.configured) });
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : t("policy_git.sync_failed"));
    } finally {
      setSyncing(false);
    }
  };

  const removeConfig = async () => {
    setSaving(true);
    setError("");
    setStatus("");
    try {
      const response = await fetch("/api/admin/policy-git", {
        method: "DELETE",
        headers: authHeaders()
      });
      if (!response.ok) throw new Error(await errorMessage(response));
      applyConfig({ configured: false });
      setStatus(t("policy_git.deleted"));
    } catch (err) {
      setError(err instanceof Error ? err.message : t("policy_git.delete_failed"));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className={cardClass} aria-labelledby="admin-policy-git-heading">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h3 id="admin-policy-git-heading" className="flex items-center gap-2 text-sm font-semibold dark:text-[#e8ede9]">
            <GitBranch size={16} aria-hidden="true" /> {t("policy_git.title")}
          </h3>
          <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">
            {t("policy_git.description")}
          </p>
        </div>
        <button type="button" className={buttonClass} onClick={() => void load()} disabled={loading}>
          <RefreshCw size={13} aria-hidden="true" /> {t("policy_git.refresh")}
        </button>
      </div>
      {error && <div role="alert" className="mt-2 rounded border border-[#efd2c8] bg-[#fff4ee] px-3 py-2 text-xs text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">{error}</div>}
      {status && <div role="status" className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">{status}</div>}
      {loading ? (
        <p className="mt-3 text-xs text-[#697469] dark:text-[#8fa991]">{t("policy_git.loading")}</p>
      ) : (
        <>
          {!config.configured && (
            <p className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">{t("policy_git.not_configured")}</p>
          )}
          {config.configured && (
            <div className="mt-2 grid gap-1 rounded border border-[#edf1ea] p-2 text-[11px] dark:border-[#2a3a30] sm:grid-cols-2">
              <div>{tf("policy_git.last_sync", { status: config.last_sync_status || "-", at: config.last_synced_at ? ` (${formatTime(config.last_synced_at)})` : "" })}</div>
              <div>{t("policy_git.revision")} <span className="font-mono">{config.last_commit_sha || "-"}</span></div>
              <div>{t("policy_git.proposal")} <span className="font-mono">{config.last_proposal_id || "-"}</span></div>
              <div>{t("policy_git.token")} {config.token_configured ? t("policy_git.token_masked") : t("policy_git.token_not_set")}</div>
              <div>{t("policy_git.writeback")} {config.write_back_status ? tf("policy_git.writeback_enabled", { context: config.status_context || "janus/policy-sync" }) : t("policy_git.writeback_disabled")}</div>
              <div>
                {t("policy_git.last_writeback")} {config.last_writeback_state || "-"}
                {config.last_writeback_sha ? ` · ${config.last_writeback_sha.slice(0, 12)}` : ""}
                {config.last_writeback_context ? ` (${config.last_writeback_context})` : ""}
                {config.last_writeback_at ? ` · ${formatTime(config.last_writeback_at)}` : ""}
              </div>
              {config.last_sync_error && <div className="sm:col-span-2 text-[#8b2d16] dark:text-[#f87171]">{t("policy_git.last_error")} {config.last_sync_error}</div>}
              {config.last_writeback_error && <div className="sm:col-span-2 text-[#8b2d16] dark:text-[#f87171]">{t("policy_git.writeback_error")} {config.last_writeback_error}</div>}
            </div>
          )}
          <form className="mt-3 grid gap-2 text-xs sm:grid-cols-3" onSubmit={event => void save(event)} aria-label={t("policy_git.form_aria")}>
            <label className="flex flex-col gap-1">
              <span>{t("policy_git.provider")}</span>
              <select aria-label={t("policy_git.provider_aria")} className={inputClass} value={form.provider} onChange={event => setForm({ ...form, provider: event.target.value })}>
                <option value="github">github</option>
                <option value="gitlab">gitlab</option>
              </select>
            </label>
            <label className="flex flex-col gap-1">
              <span>{t("policy_git.repository")}</span>
              <input aria-label={t("policy_git.repository_aria")} className={inputClass} required value={form.repository} onChange={event => setForm({ ...form, repository: event.target.value })} placeholder="acme/policies" />
            </label>
            <label className="flex flex-col gap-1">
              <span>{t("policy_git.branch")}</span>
              <input aria-label={t("policy_git.branch_aria")} className={inputClass} value={form.branch} onChange={event => setForm({ ...form, branch: event.target.value })} placeholder="main" />
            </label>
            <label className="flex flex-col gap-1">
              <span>{t("policy_git.path")}</span>
              <input aria-label={t("policy_git.path_aria")} className={inputClass} required value={form.path} onChange={event => setForm({ ...form, path: event.target.value })} placeholder="policies/security.yaml" />
            </label>
            <label className="flex flex-col gap-1">
              <span>{t("policy_git.base_url")}</span>
              <input aria-label={t("policy_git.base_url_aria")} className={inputClass} value={form.base_url} onChange={event => setForm({ ...form, base_url: event.target.value })} placeholder={form.provider === "github" ? "https://api.github.com" : "https://gitlab.com"} />
            </label>
            <label className="flex flex-col gap-1">
              <span>{t("policy_git.token_label")}</span>
              <input aria-label={t("policy_git.token_aria")} type="password" autoComplete="new-password" className={`${inputClass} font-mono`} value={form.token} onChange={event => setForm({ ...form, token: event.target.value })} placeholder={config.token_configured ? t("policy_git.token_placeholder_configured") : t("policy_git.token_placeholder")} />
            </label>
            {config.token_configured && (
              <label className="flex items-center gap-2 sm:col-span-3">
                <input type="checkbox" aria-label={t("policy_git.clear_token_aria")} checked={form.clear_token} onChange={event => setForm({ ...form, clear_token: event.target.checked })} />
                <span>{t("policy_git.clear_token")}</span>
              </label>
            )}
            <div className="grid gap-2 rounded border border-[#edf1ea] p-2 dark:border-[#2a3a30] sm:col-span-3 sm:grid-cols-2">
              <label className="flex items-center gap-2">
                <input type="checkbox" aria-label={t("policy_git.writeback_aria")} checked={form.write_back_status} onChange={event => setForm({ ...form, write_back_status: event.target.checked })} />
                <span>{t("policy_git.writeback_label")}</span>
              </label>
              <label className="flex flex-col gap-1">
                <span>{t("policy_git.status_context")}</span>
                <input aria-label={t("policy_git.status_context_aria")} className={inputClass} maxLength={100} value={form.status_context} onChange={event => setForm({ ...form, status_context: event.target.value })} placeholder="janus/policy-sync" />
              </label>
            </div>
            <div className="flex flex-wrap items-end gap-2 sm:col-span-3">
              <button type="submit" className={primaryClass} disabled={saving}>
                <Save size={13} aria-hidden="true" /> {saving ? t("policy_git.saving") : t("policy_git.save")}
              </button>
              <button type="button" className={buttonClass} disabled={!config.configured || syncing} onClick={() => void syncNow()}>
                <RefreshCw size={13} aria-hidden="true" /> {syncing ? t("policy_git.syncing") : t("policy_git.sync")}
              </button>
              {config.configured && (
                <button type="button" className={buttonClass} disabled={saving} onClick={() => void removeConfig()}>
                  <Trash2 size={13} aria-hidden="true" /> {t("policy_git.delete")}
                </button>
              )}
            </div>
          </form>
        </>
      )}
    </div>
  );
}
