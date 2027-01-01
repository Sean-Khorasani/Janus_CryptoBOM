import { useCallback, useEffect, useState, type FormEvent } from "react";
import { GitBranch, RefreshCw, Save, Trash2 } from "lucide-react";
import { errorMessage } from "../apiError";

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

function formatTime(value?: string): string {
  if (!value) return "-";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

const cardClass = "rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]";
const inputClass = "h-8 rounded border border-[#dfe5dc] bg-white px-2 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]";
const buttonClass = "inline-flex h-8 items-center gap-1.5 rounded border border-[#dfe5dc] bg-white px-3 text-xs font-medium hover:bg-[#edf1ea] disabled:opacity-50 dark:border-[#2a3a30] dark:bg-[#1a2620] dark:hover:bg-[#22302a]";
const primaryClass = "inline-flex h-8 items-center gap-1.5 rounded bg-[#17211c] px-3 text-xs font-medium text-white hover:bg-[#25342c] disabled:opacity-50 dark:bg-[#2a3a32]";

export function AdminPolicyGitPanel() {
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
      setError(err instanceof Error ? err.message : "Could not load policy Git sync configuration");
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
      setStatus("Policy Git sync configuration saved.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Policy Git sync configuration save failed");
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
      setStatus(
        `Staged policy proposal ${proposal.proposal_id || "-"} (${proposal.action || "proposal"}) for ${proposal.version || "-"} from ${git.provider || form.provider} ${git.repository || form.repository}@${git.branch || form.branch}:${git.path || form.path}`
      );
      const refresh = await fetch("/api/admin/policy-git", { headers: authHeaders() });
      if (refresh.ok) {
        const refreshed = await refresh.json() as PolicyGitConfig;
        if (refreshed && typeof refreshed === "object" && !Array.isArray(refreshed)) {
          setConfig({ ...refreshed, configured: Boolean(refreshed.configured) });
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Policy Git sync failed");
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
      setStatus("Policy Git sync configuration deleted.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Policy Git sync configuration delete failed");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className={cardClass} aria-labelledby="admin-policy-git-heading">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h3 id="admin-policy-git-heading" className="flex items-center gap-2 text-sm font-semibold dark:text-[#e8ede9]">
            <GitBranch size={16} aria-hidden="true" /> Policy Git sync
          </h3>
          <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">
            Fetch a tenant policy profile from a GitHub or GitLab repository and stage it as a pending maker-checker proposal for separate admin approval. Tokens are masked after saving.
          </p>
        </div>
        <button type="button" className={buttonClass} onClick={() => void load()} disabled={loading}>
          <RefreshCw size={13} aria-hidden="true" /> Refresh policy Git
        </button>
      </div>
      {error && <div role="alert" className="mt-2 rounded border border-[#efd2c8] bg-[#fff4ee] px-3 py-2 text-xs text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">{error}</div>}
      {status && <div role="status" className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">{status}</div>}
      {loading ? (
        <p className="mt-3 text-xs text-[#697469] dark:text-[#8fa991]">Loading policy Git sync configuration...</p>
      ) : (
        <>
          {!config.configured && (
            <p className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">No Policy Git sync configuration yet.</p>
          )}
          {config.configured && (
            <div className="mt-2 grid gap-1 rounded border border-[#edf1ea] p-2 text-[11px] dark:border-[#2a3a30] sm:grid-cols-2">
              <div>Last sync: {config.last_sync_status || "-"} {config.last_synced_at ? `(${formatTime(config.last_synced_at)})` : ""}</div>
              <div>Revision: <span className="font-mono">{config.last_commit_sha || "-"}</span></div>
              <div>Proposal: <span className="font-mono">{config.last_proposal_id || "-"}</span></div>
              <div>Token: {config.token_configured ? "configured (masked)" : "not set"}</div>
              <div>Commit status write-back: {config.write_back_status ? `enabled (${config.status_context || "janus/policy-sync"})` : "disabled"}</div>
              <div>
                Last write-back: {config.last_writeback_state || "-"}
                {config.last_writeback_sha ? ` · ${config.last_writeback_sha.slice(0, 12)}` : ""}
                {config.last_writeback_context ? ` (${config.last_writeback_context})` : ""}
                {config.last_writeback_at ? ` · ${formatTime(config.last_writeback_at)}` : ""}
              </div>
              {config.last_sync_error && <div className="sm:col-span-2 text-[#8b2d16] dark:text-[#f87171]">Last error: {config.last_sync_error}</div>}
              {config.last_writeback_error && <div className="sm:col-span-2 text-[#8b2d16] dark:text-[#f87171]">Write-back error: {config.last_writeback_error}</div>}
            </div>
          )}
          <form className="mt-3 grid gap-2 text-xs sm:grid-cols-3" onSubmit={event => void save(event)} aria-label="Policy Git sync configuration">
            <label className="flex flex-col gap-1">
              <span>Provider</span>
              <select aria-label="Policy Git provider" className={inputClass} value={form.provider} onChange={event => setForm({ ...form, provider: event.target.value })}>
                <option value="github">github</option>
                <option value="gitlab">gitlab</option>
              </select>
            </label>
            <label className="flex flex-col gap-1">
              <span>Repository (owner/repo)</span>
              <input aria-label="Policy Git repository" className={inputClass} required value={form.repository} onChange={event => setForm({ ...form, repository: event.target.value })} placeholder="acme/policies" />
            </label>
            <label className="flex flex-col gap-1">
              <span>Branch</span>
              <input aria-label="Policy Git branch" className={inputClass} value={form.branch} onChange={event => setForm({ ...form, branch: event.target.value })} placeholder="main" />
            </label>
            <label className="flex flex-col gap-1">
              <span>Policy file path</span>
              <input aria-label="Policy Git path" className={inputClass} required value={form.path} onChange={event => setForm({ ...form, path: event.target.value })} placeholder="policies/security.yaml" />
            </label>
            <label className="flex flex-col gap-1">
              <span>Base URL (optional)</span>
              <input aria-label="Policy Git base URL" className={inputClass} value={form.base_url} onChange={event => setForm({ ...form, base_url: event.target.value })} placeholder={form.provider === "github" ? "https://api.github.com" : "https://gitlab.com"} />
            </label>
            <label className="flex flex-col gap-1">
              <span>Access token (optional, masked)</span>
              <input aria-label="Policy Git token" type="password" autoComplete="new-password" className={`${inputClass} font-mono`} value={form.token} onChange={event => setForm({ ...form, token: event.target.value })} placeholder={config.token_configured ? "configured — leave blank to keep" : "token"} />
            </label>
            {config.token_configured && (
              <label className="flex items-center gap-2 sm:col-span-3">
                <input type="checkbox" aria-label="Clear Policy Git token" checked={form.clear_token} onChange={event => setForm({ ...form, clear_token: event.target.checked })} />
                <span>Clear stored access token</span>
              </label>
            )}
            <div className="grid gap-2 rounded border border-[#edf1ea] p-2 dark:border-[#2a3a30] sm:col-span-3 sm:grid-cols-2">
              <label className="flex items-center gap-2">
                <input type="checkbox" aria-label="Policy Git write-back status" checked={form.write_back_status} onChange={event => setForm({ ...form, write_back_status: event.target.checked })} />
                <span>Write commit status after policy sync (GitHub/GitLab)</span>
              </label>
              <label className="flex flex-col gap-1">
                <span>Status context / check name</span>
                <input aria-label="Policy Git status context" className={inputClass} maxLength={100} value={form.status_context} onChange={event => setForm({ ...form, status_context: event.target.value })} placeholder="janus/policy-sync" />
              </label>
            </div>
            <div className="flex flex-wrap items-end gap-2 sm:col-span-3">
              <button type="submit" className={primaryClass} disabled={saving}>
                <Save size={13} aria-hidden="true" /> {saving ? "Saving..." : "Save policy Git config"}
              </button>
              <button type="button" className={buttonClass} disabled={!config.configured || syncing} onClick={() => void syncNow()}>
                <RefreshCw size={13} aria-hidden="true" /> {syncing ? "Syncing..." : "Sync policy Git now"}
              </button>
              {config.configured && (
                <button type="button" className={buttonClass} disabled={saving} onClick={() => void removeConfig()}>
                  <Trash2 size={13} aria-hidden="true" /> Delete policy Git config
                </button>
              )}
            </div>
          </form>
        </>
      )}
    </div>
  );
}
