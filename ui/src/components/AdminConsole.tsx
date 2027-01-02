import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { CheckCircle2, Download, KeyRound, RefreshCw, Search, Shield, ShieldAlert, Trash2, Users } from "lucide-react";
import { errorMessage } from "../apiError";
import { openAuthenticatedResource } from "../authenticatedResource";
import { isStepUpRequiredResponse, requestStepUpToken } from "../stepUp";
import { uiVersion } from "../version";
import { StepUpForm } from "./StepUpForm";
import { AdminOIDCPanel } from "./AdminOIDCPanel";
import { AdminLDAPPanel } from "./AdminLDAPPanel";
import { AdminSAMLPanel } from "./AdminSAMLPanel";
import { AdminDataLifecyclePanel } from "./AdminDataLifecyclePanel";
import { AdminSecurityHealthPanel } from "./AdminSecurityHealthPanel";
import { AdminSetupPanel } from "./AdminSetupPanel";
import { AdminFeatureFlagsPanel } from "./AdminFeatureFlagsPanel";
import { AdminDemoDataPanel } from "./AdminDemoDataPanel";
import { AdminPolicyGitPanel } from "./AdminPolicyGitPanel";
import { AdminCMDBPanel } from "./AdminCMDBPanel";
import { AdminPKIPanel } from "./AdminPKIPanel";
import { AdminKMSPanel } from "./AdminKMSPanel";

type Health = { status?: string; db?: string; api_version?: string };
type ReleaseCheck = { release_ready?: boolean; checks?: { name: string; status: string; detail: string }[] };
type LocalUser = {
  username: string;
  role: string;
  status: string;
  mfa_enabled?: boolean;
  permission_group_id?: string | null;
  last_login_at?: string;
  updated_at?: string;
};
type PermissionGroup = {
  group_id: string;
  name: string;
  description?: string;
  permissions: string[];
  department_id?: string;
  updated_at?: string;
};
type DepartmentOption = { department_id: string; name: string; code?: string };
type PermissionDefinition = { name: string; description: string };
type BreakGlassAccount = {
  username: string;
  reason: string;
  created_by?: string;
  expires_at: string;
  revoked_at?: string;
  created_at?: string;
  status: string;
  active: boolean;
};
type IssuedBreakGlass = {
  username: string;
  password: string;
  role: string;
  reason: string;
  expires_at: string;
};
type APIToken = {
  token_id: string;
  name: string;
  prefix?: string;
  role: string;
  permission_group_id?: string | null;
  rate_limit_per_minute?: number;
  created_at?: string;
  expires_at?: string;
  revoked_at?: string;
  last_used_at?: string;
};
type OAuthClient = {
  client_id: string;
  name: string;
  secret_prefix?: string;
  role: string;
  permission_group_id?: string | null;
  token_ttl_seconds: number;
  revoked_at?: string | null;
  created_at?: string;
  last_used_at?: string;
};
type Tenant = { tenant_id: string; name: string; status: string; created_at?: string };
type AuditLog = {
  log_id: string;
  username: string;
  action: string;
  details: string;
  created_at: string;
};
type AuditVerify = { valid: boolean; entries_checked: number; broken_at_log_id?: string; reason?: string };
type EnrollmentToken = {
  token_id: string;
  label?: string;
  host_uuid?: string;
  status: string;
  created_by?: string;
  expires_at?: string;
  created_at?: string;
};

function authHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

async function requestJSON<T>(url: string, init: RequestInit = {}): Promise<T> {
  const headers = authHeaders({
    ...(init.body ? { "Content-Type": "application/json" } : {}),
    ...((init.headers as Record<string, string> | undefined) || {})
  });
  const response = await fetch(url, { ...init, headers });
  if (!response.ok) throw new Error(await errorMessage(response));
  return (await response.json()) as T;
}

function currentTenant(): string {
  try {
    const token = localStorage.getItem("janus_token");
    if (!token) return "default";
    const payload = JSON.parse(atob(token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")));
    return typeof payload.tenant === "string" && payload.tenant ? payload.tenant : "default";
  } catch {
    return "default";
  }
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

function StatusBadge({ value }: { value: string }) {
  const normalized = value.toLowerCase();
  const good = ["ok", "pass", "active", "connected", "completed"].includes(normalized);
  const bad = ["fail", "degraded", "unhealthy", "disabled", "archived", "purged", "revoked"].includes(normalized);
  return (
    <span
      className={`inline-flex rounded px-1.5 py-0.5 text-[11px] font-medium ${
        good
          ? "bg-[#e7f4ec] text-[#17603a] dark:bg-[#143022] dark:text-[#4ade80]"
          : bad
            ? "bg-[#fdecec] text-[#8b1d27] dark:bg-[#3a181c] dark:text-[#f87171]"
            : "bg-[#f5f0dd] text-[#725600] dark:bg-[#382f14] dark:text-[#fbbf24]"
      }`}
    >
      {value}
    </span>
  );
}

export function AdminConsole() {
  const role = typeof localStorage !== "undefined" ? localStorage.getItem("janus_role") || "" : "";
  const isAdmin = role === "admin" || role === "dev-admin";
  const tenantId = currentTenant();

  const [health, setHealth] = useState<Health | null>(null);
  const [healthError, setHealthError] = useState("");
  const [release, setRelease] = useState<ReleaseCheck | null>(null);
  const [releaseError, setReleaseError] = useState("");

  const [users, setUsers] = useState<LocalUser[]>([]);
  const [usersError, setUsersError] = useState("");
  const [userStatus, setUserStatus] = useState("");
  const [userForm, setUserForm] = useState({ username: "", password: "", role: "viewer", status: "active", permission_group_id: "" });

  const [groups, setGroups] = useState<PermissionGroup[]>([]);
  const [departments, setDepartments] = useState<DepartmentOption[]>([]);
  const [permissionCatalog, setPermissionCatalog] = useState<PermissionDefinition[]>([]);
  const [groupsError, setGroupsError] = useState("");
  const [groupStatus, setGroupStatus] = useState("");
  const [editingGroupID, setEditingGroupID] = useState("");
  const [groupForm, setGroupForm] = useState({ name: "", description: "", permissions: [] as string[], department_id: "" });

  const [breakGlass, setBreakGlass] = useState<BreakGlassAccount[]>([]);
  const [breakGlassError, setBreakGlassError] = useState("");
  const [breakGlassStatus, setBreakGlassStatus] = useState("");
  const [breakGlassBusy, setBreakGlassBusy] = useState(false);
  const [issuedBreakGlass, setIssuedBreakGlass] = useState<IssuedBreakGlass | null>(null);
  const [breakGlassForm, setBreakGlassForm] = useState({ reason: "", ttl_minutes: "60" });
  const [breakGlassStepUp, setBreakGlassStepUp] = useState<
    { kind: "create"; reason: string; ttlMinutes: number } | { kind: "revoke"; username: string } | null
  >(null);
  const [breakGlassStepUpBusy, setBreakGlassStepUpBusy] = useState(false);
  const [breakGlassStepUpError, setBreakGlassStepUpError] = useState("");

  const [tokens, setTokens] = useState<APIToken[]>([]);
  const [tokensError, setTokensError] = useState("");
  const [tokenStatus, setTokenStatus] = useState("");
  const [issuedToken, setIssuedToken] = useState("");
  const [tokenForm, setTokenForm] = useState({ name: "", role: "viewer", expires_in_hours: "0", permission_group_id: "", rate_limit_per_minute: "0" });

  const [oauthClients, setOAuthClients] = useState<OAuthClient[]>([]);
  const [oauthError, setOAuthError] = useState("");
  const [oauthStatus, setOAuthStatus] = useState("");
  const [issuedOAuth, setIssuedOAuth] = useState<{ client_id: string; client_secret: string } | null>(null);
  const [oauthForm, setOAuthForm] = useState({ name: "", role: "viewer", permission_group_id: "", token_ttl_seconds: "3600" });

  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [tenantsError, setTenantsError] = useState("");
  const [tenantStatus, setTenantStatus] = useState("");
  const [tenantForm, setTenantForm] = useState({ tenant_id: "", name: "" });

  const [audit, setAudit] = useState<AuditLog[]>([]);
  const [auditError, setAuditError] = useState("");
  const [auditFilter, setAuditFilter] = useState("");
  const [auditVerify, setAuditVerify] = useState<AuditVerify | null>(null);
  const [auditStatus, setAuditStatus] = useState("");

  const [enrollments, setEnrollments] = useState<EnrollmentToken[]>([]);
  const [enrollmentsError, setEnrollmentsError] = useState("");
  const [enrollmentStatus, setEnrollmentStatus] = useState("");
  const [issuedEnrollment, setIssuedEnrollment] = useState("");
  const [enrollmentForm, setEnrollmentForm] = useState({ label: "", host_uuid: "", expires_in_minutes: "60" });

  const [diagnosticsHost, setDiagnosticsHost] = useState("");
  const [diagnosticsLogs, setDiagnosticsLogs] = useState("");
  const [diagnosticsError, setDiagnosticsError] = useState("");
  const [diagnosticsStatus, setDiagnosticsStatus] = useState("");

  const loadHealth = useCallback(async () => {
    setHealthError("");
    try {
      setHealth(await requestJSON<Health>("/api/health"));
    } catch (error) {
      setHealthError(error instanceof Error ? error.message : "Health request failed");
    }
  }, []);

  const loadRelease = useCallback(async () => {
    setReleaseError("");
    try {
      setRelease(await requestJSON<ReleaseCheck>("/api/admin/release-check"));
    } catch (error) {
      setReleaseError(error instanceof Error ? error.message : "Release check failed");
    }
  }, []);

  const loadUsers = useCallback(async () => {
    setUsersError("");
    try {
      const data = await requestJSON<LocalUser[]>("/api/admin/users");
      setUsers(Array.isArray(data) ? data : []);
    } catch (error) {
      setUsersError(error instanceof Error ? error.message : "Could not load users");
    }
  }, []);

  const loadPermissionGroups = useCallback(async () => {
    setGroupsError("");
    try {
      const data = await requestJSON<PermissionGroup[]>("/api/admin/permission-groups");
      setGroups(Array.isArray(data) ? data : []);
    } catch (error) {
      setGroupsError(error instanceof Error ? error.message : "Could not load permission groups");
    }
  }, []);

  const loadDepartments = useCallback(async () => {
    try {
      const data = await requestJSON<DepartmentOption[]>("/api/departments");
      setDepartments(Array.isArray(data) ? data : []);
    } catch {
      setDepartments([]);
    }
  }, []);

  const loadPermissionCatalog = useCallback(async () => {
    try {
      const data = await requestJSON<{ permissions?: PermissionDefinition[] }>("/api/admin/permissions");
      setPermissionCatalog(Array.isArray(data.permissions) ? data.permissions : []);
    } catch {
      setPermissionCatalog([]);
    }
  }, []);

  const loadBreakGlass = useCallback(async () => {
    setBreakGlassError("");
    try {
      const data = await requestJSON<BreakGlassAccount[]>("/api/admin/break-glass");
      setBreakGlass(Array.isArray(data) ? data : []);
    } catch (error) {
      setBreakGlassError(error instanceof Error ? error.message : "Could not load break-glass accounts");
    }
  }, []);

  const loadTokens = useCallback(async () => {
    setTokensError("");
    try {
      const data = await requestJSON<APIToken[]>("/api/admin/api-tokens");
      setTokens(Array.isArray(data) ? data : []);
    } catch (error) {
      setTokensError(error instanceof Error ? error.message : "Could not load API tokens");
    }
  }, []);

  const loadOAuthClients = useCallback(async () => {
    setOAuthError("");
    try {
      const data = await requestJSON<OAuthClient[]>("/api/admin/oauth-clients");
      setOAuthClients(Array.isArray(data) ? data : []);
    } catch (error) {
      setOAuthError(error instanceof Error ? error.message : "Could not load OAuth clients");
    }
  }, []);

  const loadTenants = useCallback(async () => {
    setTenantsError("");
    try {
      const data = await requestJSON<Tenant[]>("/api/tenants");
      setTenants(Array.isArray(data) ? data : []);
    } catch (error) {
      setTenantsError(error instanceof Error ? error.message : "Could not load tenants");
    }
  }, []);

  const loadAudit = useCallback(async () => {
    setAuditError("");
    try {
      const data = await requestJSON<AuditLog[]>("/api/audit-logs");
      setAudit(Array.isArray(data) ? data : []);
    } catch (error) {
      setAuditError(error instanceof Error ? error.message : "Could not load audit logs");
    }
  }, []);

  const loadEnrollments = useCallback(async () => {
    setEnrollmentsError("");
    try {
      const data = await requestJSON<EnrollmentToken[]>("/api/admin/enrollment-tokens");
      setEnrollments(Array.isArray(data) ? data : []);
    } catch (error) {
      setEnrollmentsError(error instanceof Error ? error.message : "Could not load enrollment tokens");
    }
  }, []);

  useEffect(() => {
    void loadHealth();
    if (!isAdmin) return;
    void loadRelease();
    void loadUsers();
    void loadPermissionGroups();
    void loadDepartments();
    void loadPermissionCatalog();
    void loadBreakGlass();
    void loadTokens();
    void loadOAuthClients();
    void loadTenants();
    void loadAudit();
    void loadEnrollments();
  }, [isAdmin, loadHealth, loadRelease, loadUsers, loadPermissionGroups, loadDepartments, loadPermissionCatalog, loadBreakGlass, loadTokens, loadOAuthClients, loadTenants, loadAudit, loadEnrollments]);

  const filteredAudit = useMemo(() => {
    const q = auditFilter.trim().toLowerCase();
    if (!q) return audit;
    return audit.filter(entry =>
      [entry.username, entry.action, entry.details, entry.log_id].some(value => (value || "").toLowerCase().includes(q))
    );
  }, [audit, auditFilter]);

  const submitUser = async (event: FormEvent) => {
    event.preventDefault();
    setUserStatus("");
    try {
      const created = await requestJSON<LocalUser>("/api/admin/users", {
        method: "POST",
        body: JSON.stringify({
          username: userForm.username.trim(),
          password: userForm.password,
          role: userForm.role,
          status: userForm.status,
          permission_group_id: userForm.permission_group_id
        })
      });
      setUserStatus(`Saved user ${created.username} (${created.role}/${created.status})`);
      setUserForm({ username: "", password: "", role: "viewer", status: "active", permission_group_id: "" });
      await loadUsers();
    } catch (error) {
      setUserStatus(`User save failed: ${error instanceof Error ? error.message : "request failed"}`);
    }
  };

  const deleteUser = async (username: string) => {
    setUserStatus("");
    try {
      await requestJSON(`/api/admin/users/${encodeURIComponent(username)}`, { method: "DELETE" });
      setUserStatus(`Deleted user ${username}`);
      await loadUsers();
    } catch (error) {
      setUserStatus(`User delete failed: ${error instanceof Error ? error.message : "request failed"}`);
    }
  };

  const revokeUserSessions = async (username: string) => {
    setUserStatus("");
    try {
      await requestJSON(`/api/admin/users/${encodeURIComponent(username)}/revoke-sessions`, { method: "POST" });
      setUserStatus(`Revoked sessions for ${username}`);
    } catch (error) {
      setUserStatus(`Session revoke failed: ${error instanceof Error ? error.message : "request failed"}`);
    }
  };

  const toggleGroupPermission = (permission: string) => {
    setGroupForm(prev => ({
      ...prev,
      permissions: prev.permissions.includes(permission)
        ? prev.permissions.filter(item => item !== permission)
        : [...prev.permissions, permission]
    }));
  };

  const resetGroupForm = () => {
    setEditingGroupID("");
    setGroupForm({ name: "", description: "", permissions: [], department_id: "" });
  };

  const startEditGroup = (group: PermissionGroup) => {
    setEditingGroupID(group.group_id);
    setGroupForm({
      name: group.name,
      description: group.description || "",
      permissions: [...(group.permissions || [])],
      department_id: group.department_id || ""
    });
    setGroupStatus(`Editing permission group ${group.name}`);
  };

  const departmentLabel = (departmentID?: string) => {
    if (!departmentID) return "Tenant-wide";
    return departments.find(department => department.department_id === departmentID)?.name || departmentID;
  };

  const submitGroup = async (event: FormEvent) => {
    event.preventDefault();
    setGroupStatus("");
    setGroupsError("");
    try {
      const saved = await requestJSON<PermissionGroup>(
        editingGroupID ? `/api/admin/permission-groups/${encodeURIComponent(editingGroupID)}` : "/api/admin/permission-groups",
        {
          method: editingGroupID ? "PUT" : "POST",
          body: JSON.stringify({
            name: groupForm.name.trim(),
            description: groupForm.description.trim(),
            permissions: groupForm.permissions,
            department_id: groupForm.department_id
          })
        }
      );
      setGroupStatus(editingGroupID ? `Updated permission group ${saved.name}` : `Created permission group ${saved.name}`);
      resetGroupForm();
      await loadPermissionGroups();
    } catch (error) {
      setGroupsError(error instanceof Error ? error.message : "Permission group save failed");
    }
  };

  const deleteGroup = async (group: PermissionGroup) => {
    setGroupStatus("");
    setGroupsError("");
    try {
      await requestJSON(`/api/admin/permission-groups/${encodeURIComponent(group.group_id)}`, { method: "DELETE" });
      setGroupStatus(`Deleted permission group ${group.name}`);
      if (editingGroupID === group.group_id) resetGroupForm();
      await loadPermissionGroups();
    } catch (error) {
      setGroupsError(error instanceof Error ? error.message : "Permission group delete failed");
    }
  };

  const performBreakGlassCreate = (reason: string, ttlMinutes: number, stepUpToken = "") => {
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (stepUpToken) headers["X-Janus-Step-Up"] = stepUpToken;
    return fetch("/api/admin/break-glass", {
      method: "POST",
      headers: authHeaders(headers),
      body: JSON.stringify({ reason, ttl_minutes: ttlMinutes })
    });
  };

  const performBreakGlassRevoke = (username: string, stepUpToken = "") =>
    fetch(`/api/admin/break-glass/${encodeURIComponent(username)}`, {
      method: "DELETE",
      headers: authHeaders(stepUpToken ? { "X-Janus-Step-Up": stepUpToken } : {})
    });

  const createBreakGlass = async (event: FormEvent) => {
    event.preventDefault();
    setBreakGlassError("");
    setBreakGlassStatus("");
    setBreakGlassStepUp(null);
    setBreakGlassStepUpError("");
    setIssuedBreakGlass(null);
    setBreakGlassBusy(true);
    const reason = breakGlassForm.reason.trim();
    const ttlMinutes = Number(breakGlassForm.ttl_minutes) || 0;
    try {
      const response = await performBreakGlassCreate(reason, ttlMinutes);
      if (await isStepUpRequiredResponse(response)) {
        setBreakGlassStepUp({ kind: "create", reason, ttlMinutes });
        return;
      }
      if (!response.ok) throw new Error(await errorMessage(response));
      const created = await response.json() as IssuedBreakGlass;
      setIssuedBreakGlass(created);
      setBreakGlassStatus(`Created break-glass account ${created.username}; password shown once below.`);
      setBreakGlassForm({ reason: "", ttl_minutes: "60" });
      await loadBreakGlass();
    } catch (error) {
      setBreakGlassError(error instanceof Error ? error.message : "Break-glass creation failed");
    } finally {
      setBreakGlassBusy(false);
    }
  };

  const revokeBreakGlass = async (username: string) => {
    setBreakGlassError("");
    setBreakGlassStatus("");
    setBreakGlassStepUp(null);
    setBreakGlassStepUpError("");
    try {
      const response = await performBreakGlassRevoke(username);
      if (await isStepUpRequiredResponse(response)) {
        setBreakGlassStepUp({ kind: "revoke", username });
        return;
      }
      if (!response.ok) throw new Error(await errorMessage(response));
      setBreakGlassStatus(`Revoked break-glass account ${username}`);
      await loadBreakGlass();
    } catch (error) {
      setBreakGlassError(error instanceof Error ? error.message : "Break-glass revoke failed");
    }
  };

  const confirmBreakGlassStepUp = async (password: string, code: string) => {
    if (!breakGlassStepUp) return;
    setBreakGlassStepUpBusy(true);
    setBreakGlassStepUpError("");
    try {
      const { token } = await requestStepUpToken(password, code);
      if (breakGlassStepUp.kind === "create") {
        const response = await performBreakGlassCreate(breakGlassStepUp.reason, breakGlassStepUp.ttlMinutes, token);
        if (!response.ok) throw new Error(await errorMessage(response));
        const created = await response.json() as IssuedBreakGlass;
        setIssuedBreakGlass(created);
        setBreakGlassStatus(`Created break-glass account ${created.username}; password shown once below.`);
        setBreakGlassForm({ reason: "", ttl_minutes: "60" });
      } else {
        const response = await performBreakGlassRevoke(breakGlassStepUp.username, token);
        if (!response.ok) throw new Error(await errorMessage(response));
        setBreakGlassStatus(`Revoked break-glass account ${breakGlassStepUp.username}`);
      }
      setBreakGlassStepUp(null);
      await loadBreakGlass();
    } catch (error) {
      setBreakGlassStepUpError(error instanceof Error ? error.message : "Step-up verification failed");
    } finally {
      setBreakGlassStepUpBusy(false);
    }
  };

  const submitToken = async (event: FormEvent) => {
    event.preventDefault();
    setTokenStatus("");
    setIssuedToken("");
    try {
      const created = await requestJSON<APIToken & { token: string }>("/api/admin/api-tokens", {
        method: "POST",
        body: JSON.stringify({
          name: tokenForm.name.trim(),
          role: tokenForm.role,
          expires_in_hours: Number(tokenForm.expires_in_hours) || 0,
          permission_group_id: tokenForm.permission_group_id,
          rate_limit_per_minute: Number(tokenForm.rate_limit_per_minute) || 0
        })
      });
      setIssuedToken(created.token);
      setTokenStatus(`Created API token ${created.name}; it is shown once below.`);
      setTokenForm({ name: "", role: "viewer", expires_in_hours: "0", permission_group_id: "", rate_limit_per_minute: "0" });
      await loadTokens();
    } catch (error) {
      setTokenStatus(`API token creation failed: ${error instanceof Error ? error.message : "request failed"}`);
    }
  };

  const rotateToken = async (token: APIToken) => {
    setTokenStatus("");
    setIssuedToken("");
    try {
      const rotated = await requestJSON<APIToken & { token: string }>(
        `/api/admin/api-tokens/${encodeURIComponent(token.token_id)}/rotate`,
        { method: "POST" }
      );
      setIssuedToken(rotated.token);
      setTokenStatus(`Rotated API token ${token.name}; the previous token is immediately invalid.`);
      await loadTokens();
    } catch (error) {
      setTokenStatus(`API token rotation failed: ${error instanceof Error ? error.message : "request failed"}`);
    }
  };

  const revokeToken = async (token: APIToken) => {
    setTokenStatus("");
    try {
      await requestJSON(`/api/admin/api-tokens?id=${encodeURIComponent(token.token_id)}`, { method: "DELETE" });
      setTokenStatus(`Revoked API token ${token.name}`);
      await loadTokens();
    } catch (error) {
      setTokenStatus(`API token revoke failed: ${error instanceof Error ? error.message : "request failed"}`);
    }
  };

  const submitOAuthClient = async (event: FormEvent) => {
    event.preventDefault();
    setOAuthStatus("");
    setIssuedOAuth(null);
    try {
      const created = await requestJSON<OAuthClient & { client_secret: string }>("/api/admin/oauth-clients", {
        method: "POST",
        body: JSON.stringify({
          name: oauthForm.name.trim(),
          role: oauthForm.role,
          permission_group_id: oauthForm.permission_group_id,
          token_ttl_seconds: Number(oauthForm.token_ttl_seconds) || 3600
        })
      });
      setIssuedOAuth({ client_id: created.client_id, client_secret: created.client_secret });
      setOAuthStatus(`Created OAuth client ${created.name}; the client secret is shown once below.`);
      setOAuthForm({ name: "", role: "viewer", permission_group_id: "", token_ttl_seconds: "3600" });
      await loadOAuthClients();
    } catch (error) {
      setOAuthStatus(`OAuth client creation failed: ${error instanceof Error ? error.message : "request failed"}`);
    }
  };

  const revokeOAuthClient = async (client: OAuthClient) => {
    setOAuthStatus("");
    setIssuedOAuth(null);
    try {
      await requestJSON(`/api/admin/oauth-clients?id=${encodeURIComponent(client.client_id)}`, { method: "DELETE" });
      setOAuthStatus(`Revoked OAuth client ${client.name}`);
      await loadOAuthClients();
    } catch (error) {
      setOAuthStatus(`OAuth client revoke failed: ${error instanceof Error ? error.message : "request failed"}`);
    }
  };

  const submitTenant = async (event: FormEvent) => {
    event.preventDefault();
    setTenantStatus("");
    try {
      const created = await requestJSON<Tenant>("/api/tenants", {
        method: "POST",
        body: JSON.stringify({ tenant_id: tenantForm.tenant_id.trim(), name: tenantForm.name.trim() })
      });
      setTenantStatus(`Created tenant ${created.tenant_id}`);
      setTenantForm({ tenant_id: "", name: "" });
      await loadTenants();
    } catch (error) {
      setTenantStatus(`Tenant creation failed: ${error instanceof Error ? error.message : "request failed"}`);
    }
  };

  const verifyAudit = async () => {
    setAuditStatus("");
    try {
      const result = await requestJSON<AuditVerify>("/api/audit-logs/verify");
      setAuditVerify(result);
      setAuditStatus(
        result.valid
          ? `Audit chain intact across ${result.entries_checked} entries`
          : `Audit chain verification failed at ${result.broken_at_log_id || "unknown entry"}: ${result.reason || "tampering"}`
      );
    } catch (error) {
      setAuditStatus(`Audit verification failed: ${error instanceof Error ? error.message : "request failed"}`);
    }
  };

  const openAuditExport = async (format: "json" | "csv") => {
    setAuditStatus("");
    try {
      const url = format === "csv" ? "/api/export/audit?format=csv" : "/api/export/audit";
      await openAuthenticatedResource(url, format === "csv" ? "text/csv" : "application/json");
      setAuditStatus(`Opened audit export (${format.toUpperCase()})`);
    } catch (error) {
      setAuditStatus(`Audit export failed: ${error instanceof Error ? error.message : "request failed"}`);
    }
  };

  const submitEnrollment = async (event: FormEvent) => {
    event.preventDefault();
    setEnrollmentStatus("");
    setIssuedEnrollment("");
    try {
      const created = await requestJSON<EnrollmentToken & { token: string }>("/api/admin/enrollment-tokens", {
        method: "POST",
        body: JSON.stringify({
          label: enrollmentForm.label.trim(),
          host_uuid: enrollmentForm.host_uuid.trim(),
          expires_in_minutes: Number(enrollmentForm.expires_in_minutes) || 0
        })
      });
      setIssuedEnrollment(created.token);
      setEnrollmentStatus("Created one-time enrollment token; it is shown once below.");
      setEnrollmentForm({ label: "", host_uuid: "", expires_in_minutes: "60" });
      await loadEnrollments();
    } catch (error) {
      setEnrollmentStatus(`Enrollment token creation failed: ${error instanceof Error ? error.message : "request failed"}`);
    }
  };

  const revokeEnrollment = async (token: EnrollmentToken) => {
    setEnrollmentStatus("");
    try {
      await requestJSON(`/api/admin/enrollment-tokens?id=${encodeURIComponent(token.token_id)}`, { method: "DELETE" });
      setEnrollmentStatus(`Revoked enrollment token ${token.label || token.token_id}`);
      await loadEnrollments();
    } catch (error) {
      setEnrollmentStatus(`Enrollment token revoke failed: ${error instanceof Error ? error.message : "request failed"}`);
    }
  };

  const loadDiagnostics = async () => {
    setDiagnosticsError("");
    setDiagnosticsStatus("");
    if (!diagnosticsHost.trim()) {
      setDiagnosticsError("host_uuid is required");
      return;
    }
    try {
      const result = await requestJSON<{ host_uuid: string; logs: string }>(
        `/api/agent/diagnostics?host_uuid=${encodeURIComponent(diagnosticsHost.trim())}`
      );
      setDiagnosticsLogs(result.logs || "");
      setDiagnosticsStatus(`Loaded diagnostics for ${result.host_uuid}`);
    } catch (error) {
      setDiagnosticsError(error instanceof Error ? error.message : "Diagnostics request failed");
    }
  };

  const downloadDiagnostics = () => {
    if (!diagnosticsLogs) return;
    const blob = new Blob([diagnosticsLogs], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `janus-diagnostics-${diagnosticsHost.trim() || "agent"}.log`;
    anchor.click();
    URL.revokeObjectURL(url);
  };

  const permissionGroupName = (id?: string | null) => {
    if (!id) return "-";
    return groups.find(group => group.group_id === id)?.name || id;
  };

  return (
    <section aria-labelledby="admin-console-heading" className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="admin-console-heading" className="flex items-center gap-2 text-lg font-semibold dark:text-[#e8ede9]">
            <Shield size={18} aria-hidden="true" />
            Settings &amp; Admin
          </h2>
          <p className="mt-0.5 text-xs text-[#697469] dark:text-[#8fa991]">
            System status, identity and access administration, tenant provisioning, audit verification and diagnostics.
          </p>
        </div>
        <button type="button" className={buttonClass} onClick={() => { void loadHealth(); if (isAdmin) { void loadRelease(); void loadAudit(); } }}>
          <RefreshCw size={14} aria-hidden="true" />
          Refresh status
        </button>
      </div>

      {!isAdmin && (
        <div role="alert" className="flex items-start gap-2 rounded-md border border-[#f0d8a8] bg-[#fff8e8] p-4 text-sm text-[#6b4e0a] dark:border-[#5a4720] dark:bg-[#2b2413] dark:text-[#fbbf24]">
          <ShieldAlert size={18} aria-hidden="true" className="mt-0.5 shrink-0" />
          <div>
            <p className="font-semibold">Administrator access required</p>
            <p className="mt-1 text-xs">Your role ({role || "unknown"}) cannot view or change user, token, tenant or audit settings.</p>
          </div>
        </div>
      )}

      <div className={cardClass} aria-labelledby="admin-system-heading">
        <h3 id="admin-system-heading" className="text-sm font-semibold dark:text-[#e8ede9]">System status</h3>
        <div className="mt-2 grid gap-2 text-xs sm:grid-cols-3">
          <div className="rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30]">
            <div className="text-[#697469] dark:text-[#8fa991]">API health</div>
            <div className="mt-1 flex items-center gap-2 font-medium">
              {healthError ? <StatusBadge value="unreachable" /> : <StatusBadge value={health?.status || "unknown"} />}
              {health?.db && <span>{health.db}</span>}
            </div>
            {healthError && <div role="alert" className="mt-1 text-[#8b1d27] dark:text-[#f87171]">{healthError}</div>}
          </div>
          <div className="rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30]">
            <div className="text-[#697469] dark:text-[#8fa991]">API version</div>
            <div className="mt-1 font-mono font-medium">{health?.api_version || "-"}</div>
          </div>
          <div className="rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30]">
            <div className="text-[#697469] dark:text-[#8fa991]">Dashboard version</div>
            <div className="mt-1 font-mono font-medium">{uiVersion}</div>
          </div>
        </div>
        {isAdmin && (
          <div className="mt-3">
            <div className="flex items-center gap-2 text-xs font-medium">
              Release check:
              {releaseError ? (
                <span role="alert" className="text-[#8b1d27] dark:text-[#f87171]">{releaseError}</span>
              ) : release ? (
                <StatusBadge value={release.release_ready ? "pass" : "fail"} />
              ) : (
                <span className="text-[#697469] dark:text-[#8fa991]">loading...</span>
              )}
            </div>
            {release?.checks && (
              <table className="mt-2 w-full text-left text-xs">
                <caption className="sr-only">Release readiness checks</caption>
                <thead className="text-[#697469] dark:text-[#8fa991]">
                  <tr><th className="py-1">Check</th><th>Status</th><th>Detail</th></tr>
                </thead>
                <tbody>
                  {release.checks.map(check => (
                    <tr key={check.name} className="border-t border-[#edf1ea] dark:border-[#22302a]">
                      <td className="py-1 font-mono">{check.name}</td>
                      <td><StatusBadge value={check.status} /></td>
                      <td>{check.detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}
      </div>

      {isAdmin && (
        <>
          <AdminSetupPanel />
          <AdminDemoDataPanel />
          <AdminFeatureFlagsPanel />
          <AdminSecurityHealthPanel />
          <AdminPolicyGitPanel />
          <AdminCMDBPanel />
          <AdminPKIPanel />
          <AdminKMSPanel />

          <div className={cardClass} aria-labelledby="admin-users-heading">
            <h3 id="admin-users-heading" className="flex items-center gap-2 text-sm font-semibold dark:text-[#e8ede9]">
              <Users size={16} aria-hidden="true" /> Local users
            </h3>
            {usersError && <div role="alert" className="mt-2 text-xs text-[#8b1d27] dark:text-[#f87171]">{usersError}</div>}
            <div className="mt-3 overflow-x-auto">
              <table className="w-full text-left text-xs">
                <caption className="sr-only">Local users in the caller tenant</caption>
                <thead className="text-[#697469] dark:text-[#8fa991]">
                  <tr><th className="py-1">Username</th><th>Role</th><th>Permission group</th><th>Status</th><th>MFA</th><th>Last login</th><th>Actions</th></tr>
                </thead>
                <tbody>
                  {users.map(user => (
                    <tr key={user.username} className="border-t border-[#edf1ea] dark:border-[#22302a]">
                      <td className="py-1.5 font-medium">{user.username}</td>
                      <td>{user.role}</td>
                      <td>{permissionGroupName(user.permission_group_id)}</td>
                      <td><StatusBadge value={user.status || "active"} /></td>
                      <td>{user.mfa_enabled ? "enabled" : "off"}</td>
                      <td>{formatTime(user.last_login_at)}</td>
                      <td>
                        <div className="flex flex-wrap gap-1">
                          <button type="button" className={buttonClass} aria-label={`Revoke sessions for ${user.username}`} onClick={() => void revokeUserSessions(user.username)}>
                            Revoke sessions
                          </button>
                          <button type="button" className={buttonClass} aria-label={`Delete user ${user.username}`} onClick={() => void deleteUser(user.username)}>
                            <Trash2 size={13} aria-hidden="true" /> Delete
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                  {users.length === 0 && (
                    <tr><td colSpan={7} className="py-2 text-[#697469] dark:text-[#8fa991]">No local users in this tenant.</td></tr>
                  )}
                </tbody>
              </table>
            </div>
            <form className="mt-3 grid gap-2 text-xs sm:grid-cols-6" onSubmit={event => void submitUser(event)} aria-label="Create or update local user">
              <label className="flex flex-col gap-1">
                <span>Username</span>
                <input aria-label="User username" className={inputClass} value={userForm.username} onChange={event => setUserForm(prev => ({ ...prev, username: event.target.value }))} required />
              </label>
              <label className="flex flex-col gap-1">
                <span>Password</span>
                <input aria-label="User password" type="password" className={inputClass} value={userForm.password} onChange={event => setUserForm(prev => ({ ...prev, password: event.target.value }))} placeholder="min 12 chars" />
              </label>
              <label className="flex flex-col gap-1">
                <span>Role</span>
                <select aria-label="User role" className={inputClass} value={userForm.role} onChange={event => setUserForm(prev => ({ ...prev, role: event.target.value, permission_group_id: event.target.value === "admin" ? "" : prev.permission_group_id }))}>
                  <option value="viewer">viewer</option>
                  <option value="operator">operator</option>
                  <option value="admin">admin</option>
                </select>
              </label>
              <label className="flex flex-col gap-1">
                <span>Permission group</span>
                <select aria-label="User permission group" className={inputClass} disabled={userForm.role === "admin"} value={userForm.permission_group_id} onChange={event => setUserForm(prev => ({ ...prev, permission_group_id: event.target.value }))}>
                  <option value="">none</option>
                  {groups.map(group => <option key={group.group_id} value={group.group_id}>{group.name}</option>)}
                </select>
              </label>
              <label className="flex flex-col gap-1">
                <span>Status</span>
                <select aria-label="User status" className={inputClass} value={userForm.status} onChange={event => setUserForm(prev => ({ ...prev, status: event.target.value }))}>
                  <option value="active">active</option>
                  <option value="disabled">disabled</option>
                </select>
              </label>
              <div className="flex items-end">
                <button type="submit" className={primaryClass}>Save user</button>
              </div>
            </form>
            {userStatus && <div role="status" className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">{userStatus}</div>}
          </div>

          <div className={cardClass} aria-labelledby="admin-permission-groups-heading">
            <h3 id="admin-permission-groups-heading" className="flex items-center gap-2 text-sm font-semibold dark:text-[#e8ede9]">
              <Shield size={16} aria-hidden="true" /> Permission groups
            </h3>
            <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">
              Tenant-scoped custom roles. Assigning a group to a local user restricts their JWT session to the selected resource permissions; admin routes remain admin-only. Optional department scope restricts the group to inventory, findings and cases permissions for data in that department subtree; leave tenant-wide for other resources.
            </p>
            {groupsError && <div role="alert" className="mt-2 text-xs text-[#8b1d27] dark:text-[#f87171]">{groupsError}</div>}
            <div className="mt-3 overflow-x-auto">
              <table className="w-full text-left text-xs">
                <caption className="sr-only">Permission groups in the caller tenant</caption>
                <thead className="text-[#697469] dark:text-[#8fa991]">
                  <tr><th className="py-1">Name</th><th>Department scope</th><th>Description</th><th>Permissions</th><th>Actions</th></tr>
                </thead>
                <tbody>
                  {groups.map(group => (
                    <tr key={group.group_id} className="border-t border-[#edf1ea] dark:border-[#22302a]">
                      <td className="py-1.5 font-medium">{group.name}</td>
                      <td>{departmentLabel(group.department_id)}</td>
                      <td>{group.description || "-"}</td>
                      <td className="font-mono text-[11px]">{(group.permissions || []).join(", ") || "-"}</td>
                      <td>
                        <div className="flex flex-wrap gap-1">
                          <button type="button" className={buttonClass} aria-label={`Edit permission group ${group.name}`} onClick={() => startEditGroup(group)}>
                            Edit
                          </button>
                          <button type="button" className={buttonClass} aria-label={`Delete permission group ${group.name}`} onClick={() => void deleteGroup(group)}>
                            <Trash2 size={13} aria-hidden="true" /> Delete
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                  {groups.length === 0 && (
                    <tr><td colSpan={5} className="py-2 text-[#697469] dark:text-[#8fa991]">No permission groups defined.</td></tr>
                  )}
                </tbody>
              </table>
            </div>
            <form className="mt-3 grid gap-2 text-xs sm:grid-cols-3" onSubmit={event => void submitGroup(event)} aria-label="Create or update permission group">
              <label className="flex flex-col gap-1">
                <span>Name</span>
                <input aria-label="Permission group name" className={inputClass} required maxLength={64} value={groupForm.name} onChange={event => setGroupForm(prev => ({ ...prev, name: event.target.value }))} placeholder="SOC Analyst" />
              </label>
              <label className="flex flex-col gap-1">
                <span>Description</span>
                <input aria-label="Permission group description" className={inputClass} maxLength={256} value={groupForm.description} onChange={event => setGroupForm(prev => ({ ...prev, description: event.target.value }))} />
              </label>
              <label className="flex flex-col gap-1">
                <span>Department scope</span>
                <select aria-label="Permission group department" className={inputClass} value={groupForm.department_id} onChange={event => setGroupForm(prev => ({ ...prev, department_id: event.target.value }))}>
                  <option value="">Tenant-wide (no department scope)</option>
                  {departments.map(department => (
                    <option key={department.department_id} value={department.department_id}>{department.name}</option>
                  ))}
                </select>
              </label>
              {groupForm.department_id && (
                <p className="text-[11px] text-[#697469] dark:text-[#8fa991] sm:col-span-3">
                  Department-scoped groups support inventory:read, inventory:write, findings:read, findings:write, cases:read and cases:write only.
                </p>
              )}
              <div className="flex items-end gap-2 sm:col-span-3">
                <button type="submit" className={primaryClass}>{editingGroupID ? "Update permission group" : "Create permission group"}</button>
                {editingGroupID && <button type="button" className={buttonClass} onClick={resetGroupForm}>Cancel edit</button>}
              </div>
              <fieldset className="sm:col-span-3 rounded border border-[#edf1ea] p-2 dark:border-[#2a3a30]">
                <legend className="px-1 font-semibold">Permissions</legend>
                <div className="grid gap-1.5 sm:grid-cols-2 lg:grid-cols-3">
                  {permissionCatalog.map(permission => (
                    <label key={permission.name} className="flex items-start gap-2" title={permission.description}>
                      <input
                        type="checkbox"
                        aria-label={`Permission ${permission.name}`}
                        checked={groupForm.permissions.includes(permission.name)}
                        onChange={() => toggleGroupPermission(permission.name)}
                      />
                      <span>
                        <span className="block font-mono text-[11px]">{permission.name}</span>
                        <span className="block text-[10px] text-[#697469] dark:text-[#8fa991]">{permission.description}</span>
                      </span>
                    </label>
                  ))}
                </div>
              </fieldset>
            </form>
            {groupStatus && <div role="status" className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">{groupStatus}</div>}
          </div>

          <div className={cardClass} aria-labelledby="admin-break-glass-heading">
            <h3 id="admin-break-glass-heading" className="flex items-center gap-2 text-sm font-semibold dark:text-[#e8ede9]">
              <ShieldAlert size={16} aria-hidden="true" /> Break-glass accounts
            </h3>
            <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">
              Short-lived emergency admin accounts (5-240 minutes) with a required reason. Passwords are shown once, login attempts are audit-logged, tokens expire with the account, and revoking an account also disables it and ends its sessions.
            </p>
            {breakGlassError && <div role="alert" className="mt-2 text-xs text-[#8b1d27] dark:text-[#f87171]">{breakGlassError}</div>}
            <div className="mt-3 overflow-x-auto">
              <table className="w-full text-left text-xs">
                <caption className="sr-only">Break-glass emergency accounts in the caller tenant</caption>
                <thead className="text-[#697469] dark:text-[#8fa991]">
                  <tr><th className="py-1">Username</th><th>Reason</th><th>Status</th><th>Expires</th><th>Created by</th><th>Actions</th></tr>
                </thead>
                <tbody>
                  {breakGlass.map(account => (
                    <tr key={account.username} className="border-t border-[#edf1ea] dark:border-[#22302a]">
                      <td className="py-1.5 font-mono font-medium">{account.username}</td>
                      <td>{account.reason}</td>
                      <td><StatusBadge value={account.status} /></td>
                      <td>{formatTime(account.expires_at)}</td>
                      <td>{account.created_by || "-"}</td>
                      <td>
                        {account.active ? (
                          <button type="button" className={buttonClass} aria-label={`Revoke break-glass account ${account.username}`} onClick={() => void revokeBreakGlass(account.username)}>
                            Revoke
                          </button>
                        ) : (
                          <span className="text-[#697469] dark:text-[#8fa991]">-</span>
                        )}
                      </td>
                    </tr>
                  ))}
                  {breakGlass.length === 0 && (
                    <tr><td colSpan={6} className="py-2 text-[#697469] dark:text-[#8fa991]">No break-glass accounts issued.</td></tr>
                  )}
                </tbody>
              </table>
            </div>
            <form className="mt-3 grid gap-2 text-xs sm:grid-cols-3" onSubmit={event => void createBreakGlass(event)} aria-label="Create break-glass account">
              <label className="flex flex-col gap-1">
                <span>Reason</span>
                <input aria-label="Break-glass reason" className={inputClass} required maxLength={256} value={breakGlassForm.reason} onChange={event => setBreakGlassForm(prev => ({ ...prev, reason: event.target.value }))} placeholder="SEV-1 admin lockout" />
              </label>
              <label className="flex flex-col gap-1">
                <span>TTL minutes (5-240)</span>
                <input aria-label="Break-glass TTL minutes" type="number" min={5} max={240} className={inputClass} value={breakGlassForm.ttl_minutes} onChange={event => setBreakGlassForm(prev => ({ ...prev, ttl_minutes: event.target.value }))} />
              </label>
              <div className="flex items-end">
                <button type="submit" className={primaryClass} disabled={breakGlassBusy}>{breakGlassBusy ? "Creating..." : "Create break-glass account"}</button>
              </div>
            </form>
            {breakGlassStepUp && (
              <StepUpForm
                busy={breakGlassStepUpBusy}
                error={breakGlassStepUpError}
                onSubmit={confirmBreakGlassStepUp}
                onCancel={() => { setBreakGlassStepUp(null); setBreakGlassStepUpError(""); }}
              />
            )}
            {issuedBreakGlass && (
              <div role="status" className="mt-2 rounded border border-[#f0d8a8] bg-[#fff8e8] p-3 text-xs dark:border-[#5a4720] dark:bg-[#2b2413]">
                <p className="font-semibold">Copy this emergency password now; it will not be shown again.</p>
                <p className="mt-1 font-mono">{issuedBreakGlass.username}</p>
                <code className="mt-1 block break-all font-mono">{issuedBreakGlass.password}</code>
                <p className="mt-1 text-[#697469] dark:text-[#8fa991]">Expires {formatTime(issuedBreakGlass.expires_at)}</p>
              </div>
            )}
            {breakGlassStatus && <div role="status" className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">{breakGlassStatus}</div>}
          </div>

          <div className={cardClass} aria-labelledby="admin-tokens-heading">
            <h3 id="admin-tokens-heading" className="flex items-center gap-2 text-sm font-semibold dark:text-[#e8ede9]">
              <KeyRound size={16} aria-hidden="true" /> API tokens
            </h3>
            {tokensError && <div role="alert" className="mt-2 text-xs text-[#8b1d27] dark:text-[#f87171]">{tokensError}</div>}
            <div className="mt-3 overflow-x-auto">
              <table className="w-full text-left text-xs">
                <caption className="sr-only">Scoped API tokens in the caller tenant</caption>
                <thead className="text-[#697469] dark:text-[#8fa991]">
                  <tr><th className="py-1">Name</th><th>Prefix</th><th>Role</th><th>Permission group</th><th>Rate limit</th><th>Created</th><th>Expires</th><th>Last used</th><th>Actions</th></tr>
                </thead>
                <tbody>
                  {tokens.map(token => (
                    <tr key={token.token_id} className="border-t border-[#edf1ea] dark:border-[#22302a]">
                      <td className="py-1.5 font-medium">{token.name}</td>
                      <td className="font-mono">{token.prefix || "-"}</td>
                      <td>{token.role}</td>
                      <td>{permissionGroupName(token.permission_group_id)}</td>
                      <td>{token.rate_limit_per_minute ? `${token.rate_limit_per_minute}/min` : "global"}</td>
                      <td>{formatTime(token.created_at)}</td>
                      <td>{token.expires_at ? formatTime(token.expires_at) : "never"}</td>
                      <td>{formatTime(token.last_used_at)}</td>
                      <td>
                        {token.revoked_at ? (
                          <StatusBadge value="revoked" />
                        ) : (
                          <div className="flex flex-wrap gap-1.5">
                            <button type="button" className={buttonClass} aria-label={`Rotate API token ${token.name}`} onClick={() => void rotateToken(token)}>
                              Rotate
                            </button>
                            <button type="button" className={buttonClass} aria-label={`Revoke API token ${token.name}`} onClick={() => void revokeToken(token)}>
                              Revoke
                            </button>
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                  {tokens.length === 0 && (
                    <tr><td colSpan={9} className="py-2 text-[#697469] dark:text-[#8fa991]">No API tokens issued.</td></tr>
                  )}
                </tbody>
              </table>
            </div>
            <form className="mt-3 grid gap-2 text-xs sm:grid-cols-6" onSubmit={event => void submitToken(event)} aria-label="Create API token">
              <label className="flex flex-col gap-1">
                <span>Token name</span>
                <input aria-label="API token name" className={inputClass} value={tokenForm.name} onChange={event => setTokenForm(prev => ({ ...prev, name: event.target.value }))} required />
              </label>
              <label className="flex flex-col gap-1">
                <span>Role</span>
                <select aria-label="API token role" className={inputClass} value={tokenForm.role} onChange={event => setTokenForm(prev => ({ ...prev, role: event.target.value, permission_group_id: event.target.value === "admin" ? "" : prev.permission_group_id }))}>
                  <option value="viewer">viewer</option>
                  <option value="operator">operator</option>
                  <option value="admin">admin</option>
                </select>
              </label>
              <label className="flex flex-col gap-1">
                <span>Permission group</span>
                <select aria-label="API token permission group" className={inputClass} disabled={tokenForm.role === "admin"} value={tokenForm.permission_group_id} onChange={event => setTokenForm(prev => ({ ...prev, permission_group_id: event.target.value }))}>
                  <option value="">none</option>
                  {groups.map(group => <option key={group.group_id} value={group.group_id}>{group.name}</option>)}
                </select>
              </label>
              <label className="flex flex-col gap-1">
                <span>Expires in hours (0 = never)</span>
                <input aria-label="API token expiry hours" type="number" min={0} max={43800} className={inputClass} value={tokenForm.expires_in_hours} onChange={event => setTokenForm(prev => ({ ...prev, expires_in_hours: event.target.value }))} />
              </label>
              <label className="flex flex-col gap-1">
                <span>Rate limit / min (0 = global)</span>
                <input aria-label="API token rate limit per minute" type="number" min={0} max={100000} className={inputClass} value={tokenForm.rate_limit_per_minute} onChange={event => setTokenForm(prev => ({ ...prev, rate_limit_per_minute: event.target.value }))} />
              </label>
              <div className="flex items-end">
                <button type="submit" className={primaryClass}>Create API token</button>
              </div>
            </form>
            {issuedToken && (
              <div role="status" className="mt-2 rounded border border-[#f0d8a8] bg-[#fff8e8] p-3 text-xs dark:border-[#5a4720] dark:bg-[#2b2413]">
                <p className="font-semibold">Copy this token now; it will not be shown again.</p>
                <code className="mt-1 block break-all font-mono">{issuedToken}</code>
              </div>
            )}
            {tokenStatus && <div role="status" className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">{tokenStatus}</div>}
          </div>

          <div className={cardClass} aria-labelledby="admin-oauth-heading">
            <h3 id="admin-oauth-heading" className="flex items-center gap-2 text-sm font-semibold dark:text-[#e8ede9]">
              <KeyRound size={16} aria-hidden="true" /> OAuth2 clients (client credentials)
            </h3>
            <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">
              Machine clients exchange client_id + client_secret at <code>POST /api/oauth2/token</code> for a short-lived scoped JWT.
            </p>
            {oauthError && <div role="alert" className="mt-2 text-xs text-[#8b1d27] dark:text-[#f87171]">{oauthError}</div>}
            <div className="mt-3 overflow-x-auto">
              <table className="w-full text-left text-xs">
                <caption className="sr-only">OAuth2 clients in the caller tenant</caption>
                <thead className="text-[#697469] dark:text-[#8fa991]">
                  <tr><th className="py-1">Name</th><th>Client ID</th><th>Role</th><th>Permission group</th><th>Token TTL</th><th>Created</th><th>Last used</th><th>Actions</th></tr>
                </thead>
                <tbody>
                  {oauthClients.map(client => (
                    <tr key={client.client_id} className="border-t border-[#edf1ea] dark:border-[#22302a]">
                      <td className="py-1.5 font-medium">{client.name}</td>
                      <td className="font-mono">{client.client_id}</td>
                      <td>{client.role}</td>
                      <td>{permissionGroupName(client.permission_group_id)}</td>
                      <td>{client.token_ttl_seconds}s</td>
                      <td>{formatTime(client.created_at)}</td>
                      <td>{formatTime(client.last_used_at)}</td>
                      <td>
                        {client.revoked_at ? (
                          <StatusBadge value="revoked" />
                        ) : (
                          <button type="button" className={buttonClass} aria-label={`Revoke OAuth client ${client.name}`} onClick={() => void revokeOAuthClient(client)}>
                            Revoke
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                  {oauthClients.length === 0 && (
                    <tr><td colSpan={8} className="py-2 text-[#697469] dark:text-[#8fa991]">No OAuth clients issued.</td></tr>
                  )}
                </tbody>
              </table>
            </div>
            <form className="mt-3 grid gap-2 text-xs sm:grid-cols-5" onSubmit={event => void submitOAuthClient(event)} aria-label="Create OAuth client">
              <label className="flex flex-col gap-1">
                <span>Client name</span>
                <input aria-label="OAuth client name" className={inputClass} value={oauthForm.name} onChange={event => setOAuthForm(prev => ({ ...prev, name: event.target.value }))} required />
              </label>
              <label className="flex flex-col gap-1">
                <span>Role</span>
                <select aria-label="OAuth client role" className={inputClass} value={oauthForm.role} onChange={event => setOAuthForm(prev => ({ ...prev, role: event.target.value, permission_group_id: event.target.value === "admin" ? "" : prev.permission_group_id }))}>
                  <option value="viewer">viewer</option>
                  <option value="operator">operator</option>
                  <option value="admin">admin</option>
                </select>
              </label>
              <label className="flex flex-col gap-1">
                <span>Permission group</span>
                <select aria-label="OAuth client permission group" className={inputClass} disabled={oauthForm.role === "admin"} value={oauthForm.permission_group_id} onChange={event => setOAuthForm(prev => ({ ...prev, permission_group_id: event.target.value }))}>
                  <option value="">none</option>
                  {groups.map(group => <option key={group.group_id} value={group.group_id}>{group.name}</option>)}
                </select>
              </label>
              <label className="flex flex-col gap-1">
                <span>Token TTL seconds (60-86400)</span>
                <input aria-label="OAuth client token TTL seconds" type="number" min={60} max={86400} className={inputClass} value={oauthForm.token_ttl_seconds} onChange={event => setOAuthForm(prev => ({ ...prev, token_ttl_seconds: event.target.value }))} />
              </label>
              <div className="flex items-end">
                <button type="submit" className={primaryClass}>Create OAuth client</button>
              </div>
            </form>
            {issuedOAuth && (
              <div role="status" className="mt-2 rounded border border-[#f0d8a8] bg-[#fff8e8] p-3 text-xs dark:border-[#5a4720] dark:bg-[#2b2413]">
                <p className="font-semibold">Copy this client secret now; it will not be shown again.</p>
                <p className="mt-1 font-mono">{issuedOAuth.client_id}</p>
                <code className="mt-1 block break-all font-mono">{issuedOAuth.client_secret}</code>
              </div>
            )}
            {oauthStatus && <div role="status" className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">{oauthStatus}</div>}
          </div>

          <div className={cardClass} aria-labelledby="admin-tenants-heading">
            <h3 id="admin-tenants-heading" className="text-sm font-semibold dark:text-[#e8ede9]">Tenants</h3>
            <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">Current session tenant: <span className="font-mono">{tenantId}</span></p>
            {tenantsError && <div role="alert" className="mt-2 text-xs text-[#8b1d27] dark:text-[#f87171]">{tenantsError}</div>}
            <div className="mt-3 overflow-x-auto">
              <table className="w-full text-left text-xs">
                <caption className="sr-only">Registered tenants</caption>
                <thead className="text-[#697469] dark:text-[#8fa991]">
                  <tr><th className="py-1">Tenant ID</th><th>Name</th><th>Status</th><th>Created</th></tr>
                </thead>
                <tbody>
                  {tenants.map(tenant => (
                    <tr key={tenant.tenant_id} className="border-t border-[#edf1ea] dark:border-[#22302a]">
                      <td className="py-1.5 font-mono">{tenant.tenant_id}</td>
                      <td>{tenant.name || "-"}</td>
                      <td><StatusBadge value={tenant.status} /></td>
                      <td>{formatTime(tenant.created_at)}</td>
                    </tr>
                  ))}
                  {tenants.length === 0 && (
                    <tr><td colSpan={4} className="py-2 text-[#697469] dark:text-[#8fa991]">No tenants found.</td></tr>
                  )}
                </tbody>
              </table>
            </div>
            <form className="mt-3 grid gap-2 text-xs sm:grid-cols-3" onSubmit={event => void submitTenant(event)} aria-label="Create tenant">
              <label className="flex flex-col gap-1">
                <span>Tenant ID (slug)</span>
                <input aria-label="New tenant id" className={inputClass} value={tenantForm.tenant_id} onChange={event => setTenantForm(prev => ({ ...prev, tenant_id: event.target.value }))} placeholder="team-alpha" required />
              </label>
              <label className="flex flex-col gap-1">
                <span>Display name</span>
                <input aria-label="New tenant name" className={inputClass} value={tenantForm.name} onChange={event => setTenantForm(prev => ({ ...prev, name: event.target.value }))} />
              </label>
              <div className="flex items-end">
                <button type="submit" className={primaryClass}>Create tenant</button>
              </div>
            </form>
            {tenantStatus && <div role="status" className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">{tenantStatus}</div>}
          </div>

          <AdminDataLifecyclePanel onTenantsChanged={() => void loadTenants()} />

          <div className={cardClass} aria-labelledby="admin-audit-heading">
            <h3 id="admin-audit-heading" className="text-sm font-semibold dark:text-[#e8ede9]">Audit trail</h3>
            {auditError && <div role="alert" className="mt-2 text-xs text-[#8b1d27] dark:text-[#f87171]">{auditError}</div>}
            <div className="mt-3 flex flex-wrap items-end gap-2">
              <label className="flex flex-1 flex-col gap-1 text-xs">
                <span>Filter audit entries</span>
                <div className="flex items-center gap-1">
                  <Search size={14} aria-hidden="true" />
                  <input aria-label="Filter audit entries" className={`${inputClass} flex-1`} value={auditFilter} onChange={event => setAuditFilter(event.target.value)} placeholder="action, user or details" />
                </div>
              </label>
              <button type="button" className={buttonClass} onClick={() => void verifyAudit()}>
                <CheckCircle2 size={14} aria-hidden="true" /> Verify chain
              </button>
              <button type="button" className={buttonClass} onClick={() => void openAuditExport("json")}>
                <Download size={14} aria-hidden="true" /> Export JSON
              </button>
              <button type="button" className={buttonClass} onClick={() => void openAuditExport("csv")}>
                <Download size={14} aria-hidden="true" /> Export CSV
              </button>
            </div>
            {auditVerify && (
              <div className={`mt-2 rounded px-3 py-2 text-xs ${auditVerify.valid ? "bg-[#e7f4ec] text-[#17603a] dark:bg-[#143022] dark:text-[#4ade80]" : "bg-[#fdecec] text-[#8b1d27] dark:bg-[#3a181c] dark:text-[#f87171]"}`}>
                {auditVerify.valid
                  ? `Hash chain valid (${auditVerify.entries_checked} entries)`
                  : `Hash chain invalid at ${auditVerify.broken_at_log_id || "unknown"}: ${auditVerify.reason || "tampering"}`}
              </div>
            )}
            {auditStatus && <div role="status" className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">{auditStatus}</div>}
            <div className="mt-3 max-h-72 overflow-auto rounded border border-[#edf1ea] dark:border-[#22302a]">
              <table className="w-full text-left text-xs">
                <caption className="sr-only">Tenant audit log entries</caption>
                <thead className="sticky top-0 bg-[#f7f8f5] text-[#697469] dark:bg-[#0d1210] dark:text-[#8fa991]">
                  <tr><th className="px-2 py-1">Time</th><th>User</th><th>Action</th><th>Details</th></tr>
                </thead>
                <tbody>
                  {filteredAudit.map(entry => (
                    <tr key={entry.log_id} className="border-t border-[#edf1ea] dark:border-[#22302a]">
                      <td className="px-2 py-1 whitespace-nowrap">{formatTime(entry.created_at)}</td>
                      <td className="px-2">{entry.username}</td>
                      <td className="px-2 font-mono">{entry.action}</td>
                      <td className="px-2">{entry.details}</td>
                    </tr>
                  ))}
                  {filteredAudit.length === 0 && (
                    <tr><td colSpan={4} className="px-2 py-2 text-[#697469] dark:text-[#8fa991]">No matching audit entries.</td></tr>
                  )}
                </tbody>
              </table>
            </div>
            <p className="mt-1 text-[11px] text-[#697469] dark:text-[#8fa991]">
              Showing {filteredAudit.length} of {audit.length} most recent entries.
            </p>
          </div>

          <div className={cardClass} aria-labelledby="admin-enrollment-heading">
            <h3 id="admin-enrollment-heading" className="text-sm font-semibold dark:text-[#e8ede9]">Agent enrollment tokens</h3>
            {enrollmentsError && <div role="alert" className="mt-2 text-xs text-[#8b1d27] dark:text-[#f87171]">{enrollmentsError}</div>}
            <div className="mt-3 overflow-x-auto">
              <table className="w-full text-left text-xs">
                <caption className="sr-only">Agent enrollment tokens</caption>
                <thead className="text-[#697469] dark:text-[#8fa991]">
                  <tr><th className="py-1">Label</th><th>Host UUID</th><th>Status</th><th>Expires</th><th>Actions</th></tr>
                </thead>
                <tbody>
                  {enrollments.map(token => (
                    <tr key={token.token_id} className="border-t border-[#edf1ea] dark:border-[#22302a]">
                      <td className="py-1.5">{token.label || "-"}</td>
                      <td className="font-mono">{token.host_uuid || "-"}</td>
                      <td><StatusBadge value={token.status} /></td>
                      <td>{formatTime(token.expires_at)}</td>
                      <td>
                        {token.status === "active" ? (
                          <button type="button" className={buttonClass} aria-label={`Revoke enrollment token ${token.label || token.token_id}`} onClick={() => void revokeEnrollment(token)}>
                            Revoke
                          </button>
                        ) : (
                          <span className="text-[#697469] dark:text-[#8fa991]">-</span>
                        )}
                      </td>
                    </tr>
                  ))}
                  {enrollments.length === 0 && (
                    <tr><td colSpan={5} className="py-2 text-[#697469] dark:text-[#8fa991]">No enrollment tokens.</td></tr>
                  )}
                </tbody>
              </table>
            </div>
            <form className="mt-3 grid gap-2 text-xs sm:grid-cols-4" onSubmit={event => void submitEnrollment(event)} aria-label="Create enrollment token">
              <label className="flex flex-col gap-1">
                <span>Label</span>
                <input aria-label="Enrollment token label" className={inputClass} value={enrollmentForm.label} onChange={event => setEnrollmentForm(prev => ({ ...prev, label: event.target.value }))} />
              </label>
              <label className="flex flex-col gap-1">
                <span>Host UUID (optional binding)</span>
                <input aria-label="Enrollment host uuid" className={inputClass} value={enrollmentForm.host_uuid} onChange={event => setEnrollmentForm(prev => ({ ...prev, host_uuid: event.target.value }))} />
              </label>
              <label className="flex flex-col gap-1">
                <span>TTL minutes</span>
                <input aria-label="Enrollment TTL minutes" type="number" min={1} max={10080} className={inputClass} value={enrollmentForm.expires_in_minutes} onChange={event => setEnrollmentForm(prev => ({ ...prev, expires_in_minutes: event.target.value }))} />
              </label>
              <div className="flex items-end">
                <button type="submit" className={primaryClass}>Mint enrollment token</button>
              </div>
            </form>
            {issuedEnrollment && (
              <div role="status" className="mt-2 rounded border border-[#f0d8a8] bg-[#fff8e8] p-3 text-xs dark:border-[#5a4720] dark:bg-[#2b2413]">
                <p className="font-semibold">One-time enrollment token (shown once):</p>
                <code className="mt-1 block break-all font-mono">{issuedEnrollment}</code>
              </div>
            )}
            {enrollmentStatus && <div role="status" className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">{enrollmentStatus}</div>}
          </div>

          <AdminOIDCPanel />
          <AdminLDAPPanel />
          <AdminSAMLPanel />

          <div className={cardClass} aria-labelledby="admin-help-heading">
            <h3 id="admin-help-heading" className="text-sm font-semibold dark:text-[#e8ede9]">Documentation and setup</h3>
            <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">
              Day-2 operator references for deployment, SSO, agent enrollment, backup/restore and incident response.
            </p>
            <ul className="mt-2 grid gap-2 text-xs sm:grid-cols-2">
              <li>
                <a className="text-[#17603a] underline dark:text-[#4ade80]" href="https://github.com/Sean-Khorasani/Janus_CryptoBOM/blob/main/docs/QUICKSTART.md" target="_blank" rel="noreferrer">
                  Quickstart and deployment playbooks
                </a>
              </li>
              <li>
                <a className="text-[#17603a] underline dark:text-[#4ade80]" href="https://github.com/Sean-Khorasani/Janus_CryptoBOM/blob/main/docs/GUIDE.md" target="_blank" rel="noreferrer">
                  Operator guide (settings, HSM, SSO, maintenance)
                </a>
              </li>
              <li>
                <a className="text-[#17603a] underline dark:text-[#4ade80]" href="https://github.com/Sean-Khorasani/Janus_CryptoBOM/blob/main/docs/API_REFERENCE.md" target="_blank" rel="noreferrer">
                  API reference and authentication
                </a>
              </li>
              <li>
                <a className="text-[#17603a] underline dark:text-[#4ade80]" href="https://github.com/Sean-Khorasani/Janus_CryptoBOM/blob/main/docs/RUNBOOKS.md" target="_blank" rel="noreferrer">
                  Alert runbooks and incident response
                </a>
              </li>
            </ul>
            <ol className="mt-3 list-decimal space-y-1 pl-5 text-xs text-[#4d594f] dark:text-[#a8bbab]">
              <li>Confirm system status and release checks above are green.</li>
              <li>Configure a tenant LLM provider/key in Fleet Command (optional) and enable agent per-agent auth on the server.</li>
              <li>Mint a one-time enrollment token, install the agent, and verify telemetry in Fleet Command.</li>
              <li>Configure OIDC SSO and API tokens here; verify the audit chain and record a PostgreSQL backup.</li>
            </ol>
          </div>

          <div className={cardClass} aria-labelledby="admin-diagnostics-heading">
            <h3 id="admin-diagnostics-heading" className="text-sm font-semibold dark:text-[#e8ede9]">Agent diagnostics</h3>
            <div className="mt-3 flex flex-wrap items-end gap-2">
              <label className="flex flex-col gap-1 text-xs">
                <span>Agent host UUID</span>
                <input aria-label="Diagnostics host uuid" className={inputClass} value={diagnosticsHost} onChange={event => setDiagnosticsHost(event.target.value)} placeholder="host uuid" />
              </label>
              <button type="button" className={buttonClass} onClick={() => void loadDiagnostics()}>Load diagnostics</button>
              <button type="button" className={buttonClass} disabled={!diagnosticsLogs} onClick={downloadDiagnostics}>
                <Download size={14} aria-hidden="true" /> Download logs
              </button>
            </div>
            {diagnosticsError && <div role="alert" className="mt-2 text-xs text-[#8b1d27] dark:text-[#f87171]">{diagnosticsError}</div>}
            {diagnosticsStatus && <div role="status" className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">{diagnosticsStatus}</div>}
            {diagnosticsLogs && (
              <pre className="mt-2 max-h-64 overflow-auto rounded border border-[#dfe5dc] bg-[#f7f8f5] p-2 text-[11px] dark:border-[#2a3a30] dark:bg-[#0d1210]">{diagnosticsLogs}</pre>
            )}
          </div>
        </>
      )}
    </section>
  );
}
