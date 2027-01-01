import { useCallback, useEffect, useState, type FormEvent } from "react";
import { KeyRound, RefreshCw, Save, ShieldCheck, Trash2 } from "lucide-react";
import { errorMessage } from "../apiError";

type PKIConfig = {
  configured: boolean;
  tenant_id?: string;
  provider?: string;
  base_url?: string;
  mount?: string;
  role?: string;
  username?: string;
  namespace?: string;
  token_configured?: boolean;
  updated_by?: string;
  updated_at?: string;
  last_issued_at?: string;
  last_issued_serial?: string;
  last_issued_common_name?: string;
  last_issue_status?: string;
  last_issue_error?: string;
  last_inventory_synced_at?: string;
  last_inventory_status?: string;
  last_inventory_error?: string;
  last_inventory_count?: number;
};

type PKICertificate = {
  serial_number: string;
  provider?: string;
  common_name?: string;
  subject?: string;
  issuer?: string;
  not_before?: string;
  not_after?: string;
  revoked_at?: string;
  synced_at?: string;
};

type IssueResult = {
  certificate?: string;
  issuing_ca?: string;
  ca_chain?: string[];
  serial_number?: string;
  common_name?: string;
  not_before?: string;
  not_after?: string;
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

export function AdminPKIPanel() {
  const [config, setConfig] = useState<PKIConfig>({ configured: false });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");
  const [saving, setSaving] = useState(false);
  const [issuing, setIssuing] = useState(false);
  const [syncingInventory, setSyncingInventory] = useState(false);
  const [certificates, setCertificates] = useState<PKICertificate[]>([]);
  const [inventoryError, setInventoryError] = useState("");
  const [issued, setIssued] = useState<IssueResult | null>(null);
  const [issueError, setIssueError] = useState("");
  const [csrPem, setCsrPem] = useState("");
  const [form, setForm] = useState({
    provider: "vault",
    base_url: "",
    mount: "pki",
    role: "",
    username: "",
    namespace: "",
    token: "",
    clear_token: false,
    clear_username: false
  });

  const applyConfig = useCallback((view: PKIConfig) => {
    setConfig(view);
    if (!view.configured) {
      setForm({ provider: "vault", base_url: "", mount: "pki", role: "", username: "", namespace: "", token: "", clear_token: false, clear_username: false });
      return;
    }
    const provider = view.provider || "vault";
    setForm({
      provider,
      base_url: view.base_url || "",
      mount: view.mount || (provider === "vault" ? "pki" : ""),
      role: view.role || "",
      username: view.username || "",
      namespace: view.namespace || "",
      token: "",
      clear_token: false,
      clear_username: false
    });
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    setInventoryError("");
    try {
      const [response, certsResponse] = await Promise.all([
        fetch("/api/admin/pki", { headers: authHeaders() }),
        fetch("/api/pki/certificates", { headers: authHeaders() }),
      ]);
      if (!response.ok) throw new Error(await errorMessage(response));
      const data = await response.json() as PKIConfig;
      if (data && typeof data === "object" && !Array.isArray(data)) {
        applyConfig({ ...data, configured: Boolean(data.configured) });
      } else {
        applyConfig({ configured: false });
      }
      if (certsResponse.ok) {
        const certs = await certsResponse.json() as PKICertificate[];
        setCertificates(Array.isArray(certs) ? certs : []);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load PKI configuration");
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
      const payload = form.provider === "venafi"
        ? {
            provider: form.provider,
            base_url: form.base_url.trim(),
            token: form.token,
            clear_token: form.clear_token
          }
        : form.provider === "keyfactor"
        ? {
            provider: form.provider,
            base_url: form.base_url.trim(),
            username: form.username.trim(),
            token: form.token,
            clear_token: form.clear_token,
            clear_username: form.clear_username
          }
        : {
            provider: form.provider,
            base_url: form.base_url.trim(),
            mount: form.mount.trim(),
            role: form.role.trim(),
            namespace: form.namespace.trim(),
            token: form.token,
            clear_token: form.clear_token
          };
      const response = await fetch("/api/admin/pki", {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(payload)
      });
      if (!response.ok) throw new Error(await errorMessage(response));
      const saved = await response.json() as PKIConfig;
      applyConfig(saved);
      setStatus("External PKI configuration saved.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "PKI configuration save failed");
    } finally {
      setSaving(false);
    }
  };

  const removeConfig = async () => {
    setSaving(true);
    setError("");
    setStatus("");
    try {
      const response = await fetch("/api/admin/pki", { method: "DELETE", headers: authHeaders() });
      if (!response.ok) throw new Error(await errorMessage(response));
      applyConfig({ configured: false });
      setIssued(null);
      setStatus("External PKI configuration deleted.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "PKI configuration delete failed");
    } finally {
      setSaving(false);
    }
  };

  const syncInventory = async () => {
    setSyncingInventory(true);
    setError("");
    setInventoryError("");
    setStatus("");
    try {
      const response = await fetch("/api/admin/pki/sync", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({})
      });
      if (!response.ok) throw new Error(await errorMessage(response));
      const result = await response.json() as { provider?: string; count?: number; total_keys?: number; truncated?: boolean };
      const providerLabel = result.provider === "venafi" ? "Venafi" : result.provider === "keyfactor" ? "Keyfactor" : "Vault";
      setStatus(`Synced ${result.count ?? 0} ${providerLabel} certificate(s)${result.truncated ? ` (truncated from ${result.total_keys ?? 0})` : ""}.`);
      await load();
    } catch (err) {
      setInventoryError(err instanceof Error ? err.message : "PKI inventory sync failed");
    } finally {
      setSyncingInventory(false);
    }
  };

  const issueCertificate = async (event: FormEvent) => {
    event.preventDefault();
    setIssuing(true);
    setIssueError("");
    setStatus("");
    setIssued(null);
    try {
      const response = await fetch("/api/certificates/issue", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ csr_pem: csrPem })
      });
      if (!response.ok) throw new Error(await errorMessage(response));
      const result = await response.json() as IssueResult;
      setIssued(result);
      setStatus(`Issued certificate ${result.serial_number || "-"} for ${result.common_name || "-"} via Vault PKI.`);
      const refresh = await fetch("/api/admin/pki", { headers: authHeaders() });
      if (refresh.ok) {
        const refreshed = await refresh.json() as PKIConfig;
        if (refreshed && typeof refreshed === "object" && !Array.isArray(refreshed)) {
          setConfig({ ...refreshed, configured: Boolean(refreshed.configured) });
        }
      }
    } catch (err) {
      setIssueError(err instanceof Error ? err.message : "Certificate issuance failed");
    } finally {
      setIssuing(false);
    }
  };

  return (
    <div className={cardClass} aria-labelledby="admin-pki-heading">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h3 id="admin-pki-heading" className="flex items-center gap-2 text-sm font-semibold dark:text-[#e8ede9]">
            <ShieldCheck size={16} aria-hidden="true" /> External PKI (Vault / Venafi / Keyfactor)
          </h3>
          <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">
            Sign certificate requests and sync inventory through a tenant HashiCorp Vault PKI mount/role, or sync certificate inventory from Venafi TLS Protect Cloud or Keyfactor Command. Tokens, passwords and API keys are encrypted at rest and masked after saving.
          </p>
        </div>
        <button type="button" className={buttonClass} onClick={() => void load()} disabled={loading}>
          <RefreshCw size={13} aria-hidden="true" /> Refresh PKI
        </button>
      </div>
      {error && <div role="alert" className="mt-2 rounded border border-[#efd2c8] bg-[#fff4ee] px-3 py-2 text-xs text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">{error}</div>}
      {status && <div role="status" className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">{status}</div>}
      {loading ? (
        <p className="mt-3 text-xs text-[#697469] dark:text-[#8fa991]">Loading PKI configuration...</p>
      ) : (
        <>
          {!config.configured && (
            <p className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">No external PKI configuration yet.</p>
          )}
          {config.configured && (
            <div className="mt-2 grid gap-1 rounded border border-[#edf1ea] p-2 text-[11px] dark:border-[#2a3a30] sm:grid-cols-2">
              {config.provider === "keyfactor" ? (
                <>
                  <div>Provider: keyfactor ({config.base_url || "-"})</div>
                  <div>Username: {config.username || "(bearer token)"}</div>
                  <div>Token: {config.token_configured ? "configured (masked)" : "not set"}</div>
                </>
              ) : config.provider === "venafi" ? (
                <>
                  <div>Provider: venafi ({config.base_url || "https://api.venafi.cloud"})</div>
                  <div>Token: {config.token_configured ? "configured (masked)" : "not set"}</div>
                </>
              ) : (
                <>
                  <div>Provider: {config.provider || "-"} ({config.mount || "pki"} / {config.role || "-"})</div>
                  <div>Token: {config.token_configured ? "configured (masked)" : "not set"}</div>
                  <div>Last issue: {config.last_issue_status || "-"} {config.last_issued_at ? `(${formatTime(config.last_issued_at)})` : ""}</div>
                  <div>Last serial: <span className="font-mono">{config.last_issued_serial || "-"}</span> {config.last_issued_common_name ? `(${config.last_issued_common_name})` : ""}</div>
                  {config.last_issue_error && <div className="sm:col-span-2 text-[#8b2d16] dark:text-[#f87171]">Last error: {config.last_issue_error}</div>}
                </>
              )}
              <div>Last inventory: {config.last_inventory_status || "-"} {config.last_inventory_synced_at ? `(${formatTime(config.last_inventory_synced_at)})` : ""} · {config.last_inventory_count ?? 0} certificate(s)</div>
              {config.last_inventory_error && <div className="sm:col-span-2 text-[#8b2d16] dark:text-[#f87171]">Inventory error: {config.last_inventory_error}</div>}
            </div>
          )}
          <form className="mt-3 grid gap-2 text-xs sm:grid-cols-3" onSubmit={event => void save(event)} aria-label="External PKI configuration">
            <label className="flex flex-col gap-1">
              <span>Provider</span>
              <select aria-label="PKI provider" className={inputClass} value={form.provider} onChange={event => setForm({ ...form, provider: event.target.value })}>
                <option value="vault">vault</option>
                <option value="venafi">venafi</option>
                <option value="keyfactor">keyfactor</option>
              </select>
            </label>
            <label className="flex flex-col gap-1">
              <span>{form.provider === "venafi" ? "Venafi base URL (optional)" : form.provider === "keyfactor" ? "Keyfactor base URL" : "Vault base URL"}</span>
              <input aria-label="PKI base URL" className={inputClass} required={form.provider === "vault" || form.provider === "keyfactor"} value={form.base_url} onChange={event => setForm({ ...form, base_url: event.target.value })} placeholder={form.provider === "venafi" ? "https://api.venafi.cloud" : form.provider === "keyfactor" ? "https://keyfactor.example.com" : "https://vault.example:8200"} />
            </label>
            {form.provider === "vault" && (
              <>
                <label className="flex flex-col gap-1">
                  <span>Mount</span>
                  <input aria-label="PKI mount" className={inputClass} value={form.mount} onChange={event => setForm({ ...form, mount: event.target.value })} placeholder="pki" />
                </label>
                <label className="flex flex-col gap-1">
                  <span>Role</span>
                  <input aria-label="PKI role" className={inputClass} required value={form.role} onChange={event => setForm({ ...form, role: event.target.value })} placeholder="web-server" />
                </label>
                <label className="flex flex-col gap-1">
                  <span>Namespace (optional)</span>
                  <input aria-label="PKI namespace" className={inputClass} value={form.namespace} onChange={event => setForm({ ...form, namespace: event.target.value })} placeholder="team-a" />
                </label>
              </>
            )}
            {form.provider === "keyfactor" && (
              <>
                <label className="flex flex-col gap-1">
                  <span>Username (optional, Basic auth)</span>
                  <input aria-label="Keyfactor username" className={inputClass} value={form.username} onChange={event => setForm({ ...form, username: event.target.value })} placeholder="domain\\service-account" />
                </label>
                {config.username && (
                  <label className="flex items-center gap-2">
                    <input type="checkbox" aria-label="Clear stored Keyfactor username" checked={form.clear_username} onChange={event => setForm({ ...form, clear_username: event.target.checked })} />
                    <span>Clear stored Keyfactor username</span>
                  </label>
                )}
              </>
            )}
            <label className="flex flex-col gap-1">
              <span>{form.provider === "venafi" ? "Venafi API key (masked)" : form.provider === "keyfactor" ? "Keyfactor API token / password (masked)" : "Vault token (masked)"}</span>
              <input aria-label="PKI token" type="password" autoComplete="new-password" className={`${inputClass} font-mono`} value={form.token} onChange={event => setForm({ ...form, token: event.target.value })} placeholder={config.token_configured ? "configured — leave blank to keep" : form.provider === "venafi" ? "API key" : form.provider === "keyfactor" ? "token or password" : "token"} />
            </label>
            {config.token_configured && (
              <label className="flex items-center gap-2 sm:col-span-3">
                <input type="checkbox" aria-label="Clear PKI token" checked={form.clear_token} onChange={event => setForm({ ...form, clear_token: event.target.checked })} />
                <span>Clear stored {form.provider === "venafi" ? "Venafi API key" : form.provider === "keyfactor" ? "Keyfactor token" : "Vault token"}</span>
              </label>
            )}
            <div className="flex flex-wrap items-end gap-2 sm:col-span-3">
              <button type="submit" className={primaryClass} disabled={saving}>
                <Save size={13} aria-hidden="true" /> {saving ? "Saving..." : "Save PKI config"}
              </button>
              <button type="button" className={buttonClass} disabled={!config.configured || syncingInventory} onClick={() => void syncInventory()}>
                <RefreshCw size={13} aria-hidden="true" /> {syncingInventory ? "Syncing..." : "Sync PKI inventory"}
              </button>
              {config.configured && (
                <button type="button" className={buttonClass} disabled={saving} onClick={() => void removeConfig()}>
                  <Trash2 size={13} aria-hidden="true" /> Delete PKI config
                </button>
              )}
            </div>
          </form>

          {config.provider !== "venafi" && config.provider !== "keyfactor" && (
          <form className="mt-4 grid gap-2 border-t border-[#edf1ea] pt-3 text-xs dark:border-[#22302a]" onSubmit={event => void issueCertificate(event)} aria-label="Issue certificate via Vault PKI">
            <p className="flex items-center gap-1.5 font-semibold dark:text-[#e8ede9]"><KeyRound size={14} aria-hidden="true" /> Issue certificate from CSR</p>
            {issueError && <p role="alert" className="rounded border border-[#efb7a5] bg-[#fff4ee] px-2 py-1 text-[11px] text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">{issueError}</p>}
            <label className="flex flex-col gap-1">
              <span>PEM certificate request (CSR)</span>
              <textarea
                aria-label="PKI CSR PEM"
                rows={4}
                required
                className="rounded border border-[#dfe5dc] bg-white p-2 font-mono text-[11px] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                value={csrPem}
                onChange={event => setCsrPem(event.target.value)}
                placeholder="-----BEGIN CERTIFICATE REQUEST-----"
              />
            </label>
            <div>
              <button type="submit" className={primaryClass} disabled={!config.configured || issuing}>
                {issuing ? "Issuing..." : "Issue certificate"}
              </button>
            </div>
            {issued && (
              <div className="grid gap-1 rounded border border-[#edf1ea] p-2 text-[11px] dark:border-[#2a3a30]">
                <div>Serial: <span className="font-mono">{issued.serial_number || "-"}</span></div>
                <div>Common name: {issued.common_name || "-"}</div>
                <div>Expires: {formatTime(issued.not_after)}</div>
                <code className="mt-1 block max-h-40 overflow-auto break-all rounded bg-[#f7f8f5] p-2 font-mono dark:bg-[#0d1210]">{issued.certificate || ""}</code>
                {issued.issuing_ca && <code className="block max-h-24 overflow-auto break-all rounded bg-[#f7f8f5] p-2 font-mono dark:bg-[#0d1210]">{issued.issuing_ca}</code>}
              </div>
            )}
          </form>
          )}

          <div className="mt-4 border-t border-[#edf1ea] pt-3 text-xs dark:border-[#22302a]">
            <p className="font-semibold dark:text-[#e8ede9]">Synced certificate inventory ({certificates.length})</p>
            {inventoryError && <p role="alert" className="mt-2 rounded border border-[#efb7a5] bg-[#fff4ee] px-2 py-1 text-[11px] text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">{inventoryError}</p>}
            {certificates.length === 0 ? (
              <p className="mt-2 text-[#697469] dark:text-[#8fa991]">No synced certificates yet.</p>
            ) : (
              <div className="mt-2 overflow-x-auto">
                <table className="w-full text-left text-[11px]" aria-label="PKI certificate inventory">
                  <thead className="text-[#697469] dark:text-[#8fa991]">
                    <tr><th className="py-1">Serial</th><th>Provider</th><th>Common name</th><th>Issuer</th><th>Not after</th><th>Status</th></tr>
                  </thead>
                  <tbody>
                    {certificates.map(cert => {
                      const status = cert.revoked_at ? "revoked" : (cert.not_after && new Date(cert.not_after).getTime() < Date.now() ? "expired" : "valid");
                      return (
                        <tr key={`${cert.provider || "pki"}:${cert.serial_number}`} className="border-t border-[#edf1ea] dark:border-[#22302a]">
                          <td className="py-1 font-mono">{cert.serial_number}</td>
                          <td>{cert.provider || "-"}</td>
                          <td>{cert.common_name || "-"}</td>
                          <td className="max-w-64 truncate" title={cert.issuer}>{cert.issuer || "-"}</td>
                          <td>{formatTime(cert.not_after)}</td>
                          <td>{status}</td>
                        </tr>
                      );
                    })}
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
