import { useCallback, useEffect, useState, type FormEvent } from "react";
import { errorMessage } from "../apiError";

type OIDCConfig = {
  enabled: boolean;
  issuer_url: string;
  client_id: string;
  client_secret?: string;
  redirect_url: string;
  scopes?: string[];
  allowed_domains?: string[];
  group_claim?: string;
  admin_group?: string;
  operator_group?: string;
  default_role?: string;
  updated_by?: string;
};

const emptyOIDC: OIDCConfig = {
  enabled: true,
  issuer_url: "",
  client_id: "",
  client_secret: "",
  redirect_url: "",
  scopes: ["openid", "profile", "email"],
  allowed_domains: [],
  group_claim: "groups",
  admin_group: "",
  operator_group: "",
  default_role: "viewer",
};

function authHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

const inputClass = "mt-1 w-full rounded border border-[#dfe5dc] bg-white px-2 py-1.5 text-xs text-[#17211c] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]";

export function AdminOIDCPanel() {
  const [enabled, setEnabled] = useState(true);
  const [issuerUrl, setIssuerUrl] = useState("");
  const [clientId, setClientId] = useState("");
  const [clientSecret, setClientSecret] = useState("");
  const [secretConfigured, setSecretConfigured] = useState(false);
  const [redirectUrl, setRedirectUrl] = useState("");
  const [scopes, setScopes] = useState("openid, profile, email");
  const [allowedDomains, setAllowedDomains] = useState("");
  const [groupClaim, setGroupClaim] = useState("groups");
  const [adminGroup, setAdminGroup] = useState("");
  const [operatorGroup, setOperatorGroup] = useState("");
  const [defaultRole, setDefaultRole] = useState("viewer");
  const [updatedBy, setUpdatedBy] = useState("");
  const [configured, setConfigured] = useState(false);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");

  const apply = (cfg: OIDCConfig) => {
    setEnabled(cfg.enabled !== false);
    setIssuerUrl(cfg.issuer_url || "");
    setClientId(cfg.client_id || "");
    setSecretConfigured(Boolean(cfg.client_secret));
    setClientSecret("");
    setRedirectUrl(cfg.redirect_url || "");
    setScopes((cfg.scopes && cfg.scopes.length > 0 ? cfg.scopes : emptyOIDC.scopes || []).join(", "));
    setAllowedDomains((cfg.allowed_domains || []).join(", "));
    setGroupClaim(cfg.group_claim || "groups");
    setAdminGroup(cfg.admin_group || "");
    setOperatorGroup(cfg.operator_group || "");
    setDefaultRole(cfg.default_role || "viewer");
    setUpdatedBy(cfg.updated_by || "");
  };

  const load = useCallback(async () => {
    setError("");
    try {
      const response = await fetch("/api/admin/oidc-config", { headers: authHeaders() });
      if (response.status === 404) {
        setConfigured(false);
        apply(emptyOIDC);
        return;
      }
      if (!response.ok) throw new Error(await errorMessage(response));
      const data = (await response.json()) as OIDCConfig | unknown[];
      if (!data || Array.isArray(data) || typeof data !== "object") {
        setConfigured(false);
        apply(emptyOIDC);
        return;
      }
      setConfigured(true);
      apply(data as OIDCConfig);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load OIDC configuration");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const splitList = (value: string) => value.split(",").map(item => item.trim()).filter(Boolean);

  const save = async (event: FormEvent) => {
    event.preventDefault();
    setSaving(true);
    setStatus("");
    setError("");
    try {
      const response = await fetch("/api/admin/oidc-config", {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          enabled,
          issuer_url: issuerUrl.trim(),
          client_id: clientId.trim(),
          client_secret: clientSecret.trim(),
          redirect_url: redirectUrl.trim(),
          scopes: splitList(scopes),
          allowed_domains: splitList(allowedDomains),
          group_claim: groupClaim.trim(),
          admin_group: adminGroup.trim(),
          operator_group: operatorGroup.trim(),
          default_role: defaultRole,
        }),
      });
      if (!response.ok) throw new Error(await errorMessage(response));
      const savedData = (await response.json()) as OIDCConfig;
      setConfigured(true);
      apply(savedData);
      setStatus("OIDC SSO configuration saved");
    } catch (err) {
      setError(err instanceof Error ? err.message : "OIDC save failed");
    } finally {
      setSaving(false);
    }
  };

  const remove = async () => {
    setSaving(true);
    setStatus("");
    setError("");
    try {
      const response = await fetch("/api/admin/oidc-config", { method: "DELETE", headers: authHeaders() });
      if (!response.ok) throw new Error(await errorMessage(response));
      setConfigured(false);
      apply(emptyOIDC);
      setStatus("OIDC SSO configuration removed");
    } catch (err) {
      setError(err instanceof Error ? err.message : "OIDC remove failed");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]" aria-labelledby="admin-oidc-heading">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h3 id="admin-oidc-heading" className="text-sm font-semibold dark:text-[#e8ede9]">OIDC single sign-on</h3>
          <p className="mt-0.5 text-xs text-[#697469] dark:text-[#8fa991]">
            Per-tenant OpenID Connect provider configuration (authorization code + PKCE, JWKS validation, JIT users, group role mapping).
          </p>
        </div>
        <span className="text-xs text-[#697469] dark:text-[#8fa991]">
          {configured ? "Configured" : "Not configured"}
          {updatedBy ? ` - updated by ${updatedBy}` : ""}
        </span>
      </div>
      {error && <div role="alert" className="mt-2 text-xs text-[#8b1d27] dark:text-[#f87171]">{error}</div>}
      {loading ? (
        <p className="mt-3 text-xs text-[#697469] dark:text-[#8fa991]">Loading OIDC configuration...</p>
      ) : (
        <form className="mt-3 space-y-3" onSubmit={event => void save(event)} aria-label="OIDC SSO configuration">
          <label className="flex items-center gap-2 text-xs text-[#17211c] dark:text-[#e8ede9]">
            <input type="checkbox" checked={enabled} onChange={event => setEnabled(event.target.checked)} aria-label="Enable OIDC SSO" />
            Enable OIDC SSO for this tenant
          </label>
          <div className="grid gap-3 text-xs sm:grid-cols-2">
            <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Issuer URL
              <input aria-label="OIDC issuer URL" type="url" className={inputClass} value={issuerUrl} onChange={event => setIssuerUrl(event.target.value)} placeholder="https://idp.example.com/realms/acme" required />
            </label>
            <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Client ID
              <input aria-label="OIDC client ID" className={inputClass} value={clientId} onChange={event => setClientId(event.target.value)} required />
            </label>
            <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Client secret {secretConfigured ? "(configured; leave blank to keep)" : ""}
              <input aria-label="OIDC client secret" type="password" autoComplete="new-password" className={inputClass} value={clientSecret} onChange={event => setClientSecret(event.target.value)} />
            </label>
            <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Redirect URL
              <input aria-label="OIDC redirect URL" type="url" className={inputClass} value={redirectUrl} onChange={event => setRedirectUrl(event.target.value)} placeholder="https://janus.example.com/api/auth/oidc/callback" required />
            </label>
            <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Scopes (comma separated)
              <input aria-label="OIDC scopes" className={inputClass} value={scopes} onChange={event => setScopes(event.target.value)} />
            </label>
            <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Allowed email domains (comma separated, optional)
              <input aria-label="OIDC allowed domains" className={inputClass} value={allowedDomains} onChange={event => setAllowedDomains(event.target.value)} placeholder="acme.example, subsidiary.example" />
            </label>
            <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Group claim
              <input aria-label="OIDC group claim" className={inputClass} value={groupClaim} onChange={event => setGroupClaim(event.target.value)} />
            </label>
            <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Default role
              <select aria-label="OIDC default role" className={inputClass} value={defaultRole} onChange={event => setDefaultRole(event.target.value)}>
                <option value="viewer">viewer</option>
                <option value="operator">operator</option>
                <option value="admin">admin</option>
              </select>
            </label>
            <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Admin group (optional)
              <input aria-label="OIDC admin group" className={inputClass} value={adminGroup} onChange={event => setAdminGroup(event.target.value)} placeholder="janus-admins" />
            </label>
            <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Operator group (optional)
              <input aria-label="OIDC operator group" className={inputClass} value={operatorGroup} onChange={event => setOperatorGroup(event.target.value)} placeholder="janus-operators" />
            </label>
          </div>
          <div className="flex flex-wrap gap-2">
            <button type="submit" disabled={saving} className="inline-flex h-8 items-center gap-1.5 rounded bg-[#17211c] px-3 text-xs font-medium text-white hover:bg-[#25342c] disabled:opacity-50 dark:bg-[#2a3a32]">
              Save OIDC config
            </button>
            <button type="button" disabled={saving} onClick={() => void remove()} className="inline-flex h-8 items-center gap-1.5 rounded border border-[#dfe5dc] bg-white px-3 text-xs font-medium hover:bg-[#edf1ea] disabled:opacity-50 dark:border-[#2a3a30] dark:bg-[#1a2620] dark:hover:bg-[#22302a]">
              Remove OIDC config
            </button>
          </div>
          {status && <div role="status" className="rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">{status}</div>}
        </form>
      )}
    </div>
  );
}
