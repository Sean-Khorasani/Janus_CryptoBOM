import { useCallback, useEffect, useState, type FormEvent } from "react";
import { errorMessage } from "../apiError";

type SAMLConfig = {
  enabled?: boolean;
  idp_entity_id?: string;
  idp_sso_url?: string;
  idp_certificate_pem?: string;
  sp_entity_id?: string;
  acs_url?: string;
  allowed_domains?: string[];
  group_attribute?: string;
  admin_group?: string;
  operator_group?: string;
  email_attribute?: string;
  display_name_attribute?: string;
  default_role?: string;
  updated_by?: string;
};

const emptySAML: SAMLConfig = {
  enabled: true,
  idp_entity_id: "",
  idp_sso_url: "",
  idp_certificate_pem: "",
  sp_entity_id: "",
  acs_url: "",
  allowed_domains: [],
  group_attribute: "groups",
  admin_group: "",
  operator_group: "",
  email_attribute: "email",
  display_name_attribute: "displayName",
  default_role: "viewer",
};

function authHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

const inputClass = "mt-1 w-full rounded border border-[#dfe5dc] bg-white px-2 py-1.5 text-xs text-[#17211c] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]";
const primaryClass = "inline-flex h-8 items-center gap-1.5 rounded bg-[#17211c] px-3 text-xs font-medium text-white hover:bg-[#25342c] disabled:opacity-50 dark:bg-[#2a3a32]";
const buttonClass = "inline-flex h-8 items-center gap-1.5 rounded border border-[#dfe5dc] bg-white px-3 text-xs font-medium hover:bg-[#edf1ea] disabled:opacity-50 dark:border-[#2a3a30] dark:bg-[#1a2620] dark:hover:bg-[#22302a]";

export function AdminSAMLPanel() {
  const [configured, setConfigured] = useState(false);
  const [enabled, setEnabled] = useState(true);
  const [idpEntityID, setIdpEntityID] = useState("");
  const [idpSSOURL, setIdpSSOURL] = useState("");
  const [idpCert, setIdpCert] = useState("");
  const [spEntityID, setSpEntityID] = useState("");
  const [acsURL, setAcsURL] = useState("");
  const [allowedDomains, setAllowedDomains] = useState("");
  const [groupAttr, setGroupAttr] = useState("groups");
  const [adminGroup, setAdminGroup] = useState("");
  const [operatorGroup, setOperatorGroup] = useState("");
  const [emailAttr, setEmailAttr] = useState("email");
  const [displayAttr, setDisplayAttr] = useState("displayName");
  const [defaultRole, setDefaultRole] = useState("viewer");
  const [updatedBy, setUpdatedBy] = useState("");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");

  const apply = useCallback((cfg: SAMLConfig) => {
    setEnabled(cfg.enabled !== false);
    setIdpEntityID(cfg.idp_entity_id || "");
    setIdpSSOURL(cfg.idp_sso_url || "");
    setIdpCert(cfg.idp_certificate_pem || "");
    setSpEntityID(cfg.sp_entity_id || "");
    setAcsURL(cfg.acs_url || "");
    setAllowedDomains((cfg.allowed_domains || []).join(", "));
    setGroupAttr(cfg.group_attribute || "groups");
    setAdminGroup(cfg.admin_group || "");
    setOperatorGroup(cfg.operator_group || "");
    setEmailAttr(cfg.email_attribute || "email");
    setDisplayAttr(cfg.display_name_attribute || "displayName");
    setDefaultRole(cfg.default_role || "viewer");
    setUpdatedBy(cfg.updated_by || "");
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const response = await fetch("/api/admin/saml-config", { headers: authHeaders() });
      if (response.status === 404) {
        setConfigured(false);
        apply(emptySAML);
        return;
      }
      if (!response.ok) throw new Error(await errorMessage(response));
      const data = await response.json() as SAMLConfig | unknown[];
      if (!data || Array.isArray(data) || typeof data !== "object") {
        setConfigured(false);
        apply(emptySAML);
        return;
      }
      setConfigured(true);
      apply(data as SAMLConfig);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load SAML configuration");
    } finally {
      setLoading(false);
    }
  }, [apply]);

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
      const response = await fetch("/api/admin/saml-config", {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          enabled,
          idp_entity_id: idpEntityID.trim(),
          idp_sso_url: idpSSOURL.trim(),
          idp_certificate_pem: idpCert.trim(),
          sp_entity_id: spEntityID.trim(),
          acs_url: acsURL.trim(),
          allowed_domains: splitList(allowedDomains),
          group_attribute: groupAttr.trim(),
          admin_group: adminGroup.trim(),
          operator_group: operatorGroup.trim(),
          email_attribute: emailAttr.trim(),
          display_name_attribute: displayAttr.trim(),
          default_role: defaultRole
        })
      });
      if (!response.ok) throw new Error(await errorMessage(response));
      const saved = await response.json() as SAMLConfig;
      setConfigured(true);
      apply(saved);
      setStatus("SAML SSO configuration saved.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "SAML configuration save failed");
    } finally {
      setSaving(false);
    }
  };

  const remove = async () => {
    setSaving(true);
    setStatus("");
    setError("");
    try {
      const response = await fetch("/api/admin/saml-config", { method: "DELETE", headers: authHeaders() });
      if (!response.ok) throw new Error(await errorMessage(response));
      setConfigured(false);
      apply(emptySAML);
      setStatus("SAML SSO configuration removed.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "SAML configuration remove failed");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]" aria-labelledby="admin-saml-heading" data-testid="admin-saml-panel">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h3 id="admin-saml-heading" className="text-sm font-semibold dark:text-[#e8ede9]">SAML 2.0 single sign-on</h3>
          <p className="mt-0.5 text-xs text-[#697469] dark:text-[#8fa991]">
            Per-tenant SAML Service Provider configuration (SP-initiated AuthnRequest redirect, signed assertion validation, JIT users and group role mapping).
          </p>
        </div>
        <span className="text-xs text-[#697469] dark:text-[#8fa991]">
          {configured ? "SAML set up" : "SAML not set up"}
          {updatedBy ? ` - updated by ${updatedBy}` : ""}
        </span>
      </div>
      {error && <div role="alert" className="mt-2 text-xs text-[#8b1d27] dark:text-[#f87171]">{error}</div>}
      {loading ? (
        <p className="mt-3 text-xs text-[#697469] dark:text-[#8fa991]">Loading SAML configuration...</p>
      ) : (
        <form className="mt-3 space-y-3" onSubmit={event => void save(event)} aria-label="SAML SSO configuration">
          <label className="flex items-center gap-2 text-xs text-[#17211c] dark:text-[#e8ede9]">
            <input type="checkbox" checked={enabled} onChange={event => setEnabled(event.target.checked)} aria-label="Enable SAML SSO" />
            Enable SAML SSO for this tenant
          </label>
          <div className="grid gap-3 text-xs sm:grid-cols-2">
            <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
              IdP entity ID
              <input aria-label="SAML IdP entity ID" className={inputClass} value={idpEntityID} onChange={event => setIdpEntityID(event.target.value)} placeholder="https://idp.example.com/metadata" />
            </label>
            <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
              IdP SSO URL
              <input aria-label="SAML IdP SSO URL" className={inputClass} value={idpSSOURL} onChange={event => setIdpSSOURL(event.target.value)} placeholder="https://idp.example.com/sso" />
            </label>
            <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
              SP entity ID
              <input aria-label="SAML SP entity ID" className={inputClass} value={spEntityID} onChange={event => setSpEntityID(event.target.value)} placeholder="https://janus.example.com/saml" />
            </label>
            <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Assertion Consumer Service (ACS) URL
              <input aria-label="SAML ACS URL" className={inputClass} value={acsURL} onChange={event => setAcsURL(event.target.value)} placeholder="https://janus.example.com/api/auth/saml/acs" />
            </label>
            <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Allowed email domains (comma separated, optional)
              <input aria-label="SAML allowed domains" className={inputClass} value={allowedDomains} onChange={event => setAllowedDomains(event.target.value)} placeholder="example.com" />
            </label>
            <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Default role
              <select aria-label="SAML default role" className={inputClass} value={defaultRole} onChange={event => setDefaultRole(event.target.value)}>
                <option value="viewer">viewer</option>
                <option value="operator">operator</option>
                <option value="admin">admin</option>
              </select>
            </label>
            <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Group attribute
              <input aria-label="SAML group attribute" className={inputClass} value={groupAttr} onChange={event => setGroupAttr(event.target.value)} />
            </label>
            <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Admin group (optional)
              <input aria-label="SAML admin group" className={inputClass} value={adminGroup} onChange={event => setAdminGroup(event.target.value)} placeholder="SOC Admins" />
            </label>
            <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Operator group (optional)
              <input aria-label="SAML operator group" className={inputClass} value={operatorGroup} onChange={event => setOperatorGroup(event.target.value)} placeholder="Operators" />
            </label>
            <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Email attribute
              <input aria-label="SAML email attribute" className={inputClass} value={emailAttr} onChange={event => setEmailAttr(event.target.value)} />
            </label>
            <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
              Display name attribute
              <input aria-label="SAML display name attribute" className={inputClass} value={displayAttr} onChange={event => setDisplayAttr(event.target.value)} />
            </label>
          </div>
          <label className="block text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
            IdP X.509 signing certificate (PEM)
            <textarea
              aria-label="SAML IdP certificate PEM"
              rows={4}
              className="mt-1 w-full rounded border border-[#dfe5dc] bg-white p-2 font-mono text-[11px] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
              value={idpCert}
              onChange={event => setIdpCert(event.target.value)}
              placeholder="-----BEGIN CERTIFICATE-----"
            />
          </label>
          <div className="flex flex-wrap gap-2">
            <button type="submit" className={primaryClass} disabled={saving}>
              {saving ? "Saving..." : "Save SAML config"}
            </button>
            <button type="button" className={buttonClass} disabled={saving} onClick={() => void remove()}>
              Remove SAML config
            </button>
          </div>
          {status && <div role="status" className="rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">{status}</div>}
        </form>
      )}
    </div>
  );
}
