import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Bell, Play, Plus, Trash2, Edit3 } from "lucide-react";
import { useFormat } from "../i18n";

type NotificationRoute = {
  route_id: string;
  tenant_id?: string;
  name: string;
  channel: string;
  target: string;
  config?: Record<string, string>;
  min_severity: number;
  dedup_minutes: number;
  quiet_start?: string;
  quiet_end?: string;
  enabled: boolean;
  created_by?: string;
  updated_at?: string;
};

type NotificationDelivery = {
  delivery_id: string;
  route_id: string;
  finding_id: string;
  channel: string;
  severity: number;
  subject: string;
  status: string;
  attempts: number;
  last_error?: string;
  next_attempt_at?: string;
  delivered_at?: string;
  created_at: string;
};

type FormState = {
  name: string;
  channel: string;
  target: string;
  secret: string;
  smtp_addr: string;
  smtp_from: string;
  smtp_username: string;
  smtp_password: string;
  splunk_token: string;
  splunk_index: string;
  splunk_sourcetype: string;
  jira_email: string;
  jira_token: string;
  jira_project: string;
  jira_issue_type: string;
  servicenow_username: string;
  servicenow_password: string;
  servicenow_urgency: string;
  servicenow_category: string;
  elastic_api_key: string;
  elastic_dataset: string;
  sentinel_workspace_id: string;
  sentinel_shared_key: string;
  sentinel_log_type: string;
  qradar_sec_token: string;
  region: string;
  min_severity: number;
  dedup_minutes: number;
  quiet_start: string;
  quiet_end: string;
  enabled: boolean;
};

const emptyForm: FormState = {
  name: "",
  channel: "slack",
  target: "",
  secret: "",
  smtp_addr: "",
  smtp_from: "",
  smtp_username: "",
  smtp_password: "",
  splunk_token: "",
  splunk_index: "",
  splunk_sourcetype: "",
  jira_email: "",
  jira_token: "",
  jira_project: "",
  jira_issue_type: "",
  servicenow_username: "",
  servicenow_password: "",
  servicenow_urgency: "",
  servicenow_category: "",
  elastic_api_key: "",
  elastic_dataset: "",
  sentinel_workspace_id: "",
  sentinel_shared_key: "",
  sentinel_log_type: "",
  qradar_sec_token: "",
  region: "us",
  min_severity: 5,
  dedup_minutes: 60,
  quiet_start: "",
  quiet_end: "",
  enabled: true
};

const channels = ["slack", "teams", "webhook", "email", "pagerduty", "opsgenie", "splunk_hec", "jira", "servicenow", "elastic", "sentinel", "qradar"];

function authHeaders(extra: Record<string, string> = {}) {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

function roleCanWrite() {
  const role = localStorage.getItem("janus_role") || "";
  return role === "operator" || role === "admin" || role === "dev-admin";
}

export function NotificationRoutes() {
  const { formatDateTime, formatTime } = useFormat();
  const [routes, setRoutes] = useState<NotificationRoute[]>([]);
  const [deliveries, setDeliveries] = useState<NotificationDelivery[]>([]);
  const [form, setForm] = useState<FormState>(emptyForm);
  const [editingId, setEditingId] = useState("");
  const [status, setStatus] = useState("");
  const [deliveryResults, setDeliveryResults] = useState<Record<string, string>>({});
  const canWrite = roleCanWrite();

  const load = useCallback(async () => {
    try {
      const [routesResp, deliveriesResp] = await Promise.all([
        fetch("/api/notifications/routes", { headers: authHeaders() }),
        fetch("/api/notifications/deliveries?limit=25", { headers: authHeaders() })
      ]);
      if (routesResp.ok) setRoutes(await routesResp.json());
      if (deliveriesResp.ok) setDeliveries(await deliveriesResp.json());
    } catch {
      // Dashboard polling/retry handles transient network errors.
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const resetForm = () => {
    setForm(emptyForm);
    setEditingId("");
  };

  const recordConfig = (value: unknown): Record<string, string> => {
    if (!value || typeof value !== "object") return {};
    return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([k, v]) => [k, String(v ?? "")]));
  };

  const startEdit = (route: NotificationRoute) => {
    const cfg = recordConfig(route.config);
    setEditingId(route.route_id);
    setForm({
      name: route.name,
      channel: route.channel,
      target: route.target,
      secret: cfg.secret || "",
      smtp_addr: cfg.smtp_addr || "",
      smtp_from: cfg.smtp_from || "",
      smtp_username: cfg.smtp_username || "",
      smtp_password: cfg.smtp_password || "",
      splunk_token: cfg.token || "",
      splunk_index: cfg.index || "",
      splunk_sourcetype: cfg.sourcetype || "",
      jira_email: cfg.email || "",
      jira_token: cfg.api_token || "",
      jira_project: cfg.project_key || "",
      jira_issue_type: cfg.issue_type || "",
      servicenow_username: cfg.username || "",
      servicenow_password: cfg.password || "",
      servicenow_urgency: cfg.urgency || "",
      servicenow_category: cfg.category || "",
      elastic_api_key: cfg.api_key || "",
      elastic_dataset: cfg.dataset || "",
      sentinel_workspace_id: cfg.workspace_id || "",
      sentinel_shared_key: cfg.shared_key || "",
      sentinel_log_type: cfg.log_type || "",
      qradar_sec_token: cfg.sec_token || "",
      region: cfg.region || "us",
      min_severity: route.min_severity || 5,
      dedup_minutes: route.dedup_minutes ?? 60,
      quiet_start: route.quiet_start || "",
      quiet_end: route.quiet_end || "",
      enabled: route.enabled
    });
    setStatus(`Editing route ${route.name}`);
  };

  const save = async (event: FormEvent) => {
    event.preventDefault();
    if (!canWrite) {
      setStatus("Forbidden: operator or admin role required.");
      return;
    }
    const config: Record<string, string> = {};
    if (form.channel === "slack" || form.channel === "teams" || form.channel === "webhook") {
      if (form.secret) config.secret = form.secret;
    } else if (form.channel === "email") {
      config.smtp_addr = form.smtp_addr;
      config.smtp_from = form.smtp_from;
      if (form.smtp_username) config.smtp_username = form.smtp_username;
      if (form.smtp_password) config.smtp_password = form.smtp_password;
    } else if (form.channel === "opsgenie") {
      config.region = form.region || "us";
    } else if (form.channel === "splunk_hec") {
      if (form.splunk_token) config.token = form.splunk_token;
      if (form.splunk_index.trim()) config.index = form.splunk_index.trim();
      if (form.splunk_sourcetype.trim()) config.sourcetype = form.splunk_sourcetype.trim();
    } else if (form.channel === "jira") {
      config.email = form.jira_email.trim();
      if (form.jira_token) config.api_token = form.jira_token;
      config.project_key = form.jira_project.trim();
      if (form.jira_issue_type.trim()) config.issue_type = form.jira_issue_type.trim();
    } else if (form.channel === "servicenow") {
      config.username = form.servicenow_username.trim();
      if (form.servicenow_password) config.password = form.servicenow_password;
      if (form.servicenow_urgency) config.urgency = form.servicenow_urgency;
      if (form.servicenow_category.trim()) config.category = form.servicenow_category.trim();
    } else if (form.channel === "elastic") {
      if (form.elastic_api_key) config.api_key = form.elastic_api_key;
      if (form.elastic_dataset.trim()) config.dataset = form.elastic_dataset.trim();
    } else if (form.channel === "sentinel") {
      config.workspace_id = form.sentinel_workspace_id.trim();
      if (form.sentinel_shared_key) config.shared_key = form.sentinel_shared_key;
      if (form.sentinel_log_type.trim()) config.log_type = form.sentinel_log_type.trim();
    } else if (form.channel === "qradar") {
      if (form.qradar_sec_token) config.sec_token = form.qradar_sec_token;
    }
    const body = {
      name: form.name,
      channel: form.channel,
      target: form.target,
      config,
      min_severity: Number(form.min_severity),
      dedup_minutes: Number(form.dedup_minutes),
      quiet_start: form.quiet_start,
      quiet_end: form.quiet_end,
      enabled: form.enabled
    };
    const response = await fetch(
      editingId ? `/api/notifications/routes/${encodeURIComponent(editingId)}` : "/api/notifications/routes",
      {
        method: editingId ? "PUT" : "POST",
        headers: authHeaders({ "content-type": "application/json" }),
        body: JSON.stringify(body)
      }
    );
    if (!response.ok) {
      setStatus(`Save failed: ${response.status} ${await response.text()}`);
      return;
    }
    setStatus(editingId ? "Notification route updated." : "Notification route created.");
    resetForm();
    await load();
  };

  const remove = async (route: NotificationRoute) => {
    if (!canWrite) return;
    const response = await fetch(`/api/notifications/routes/${encodeURIComponent(route.route_id)}`, {
      method: "DELETE",
      headers: authHeaders()
    });
    if (!response.ok) {
      setStatus(`Delete failed: ${response.status} ${await response.text()}`);
      return;
    }
    setStatus(`Deleted route ${route.name}.`);
    if (editingId === route.route_id) resetForm();
    await load();
  };

  const testRoute = async (route: NotificationRoute) => {
    setDeliveryResults(previous => ({ ...previous, [route.route_id]: "Sending test..." }));
    const response = await fetch("/api/notifications/test", {
      method: "POST",
      headers: authHeaders({ "content-type": "application/json" }),
      body: JSON.stringify({ route_id: route.route_id })
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      setDeliveryResults(previous => ({ ...previous, [route.route_id]: `Test failed: ${payload.error || response.status}` }));
      return;
    }
    setDeliveryResults(previous => ({
      ...previous,
      [route.route_id]: payload.success
        ? `Test delivered (status: ${payload.status}).`
        : `Test failed (${payload.status}): ${payload.error || "delivery error"}`
    }));
    await load();
  };

  return (
    <section className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]" aria-labelledby="notification-routes-title" data-testid="notification-routes">
      <div className="mb-4 flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 id="notification-routes-title" className="flex items-center gap-2 text-base font-semibold dark:text-[#e8ede9]">
            <Bell size={18} aria-hidden="true" /> Notification Routes
          </h2>
          <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">
            Tenant-scoped alert delivery with severity gates, dedup window, quiet hours (UTC) and visible retry history. Secrets are masked after creation.
          </p>
        </div>
        <button type="button" onClick={load} className="rounded border border-[#dfe5dc] px-2 py-1 text-xs font-semibold dark:border-[#2a3a30]">
          Refresh
        </button>
      </div>

      {!canWrite && (
        <p className="mb-3 rounded bg-[#edf1ea] p-2 text-xs text-[#4d594f] dark:bg-[#22302a] dark:text-[#8fa991]" role="status">
          Read-only view: operator or admin role is required to configure or test notification routes.
        </p>
      )}

      {canWrite && (
        <form onSubmit={save} className="mb-4 grid gap-3 rounded border border-[#edf1ea] p-3 text-xs dark:border-[#2a3a30] md:grid-cols-2" data-testid="notification-route-form">
          <div className="md:col-span-2 flex items-center justify-between">
            <strong>{editingId ? "Edit notification route" : "Add notification route"}</strong>
            {editingId && <button type="button" onClick={resetForm} className="text-[#697469] underline">Cancel edit</button>}
          </div>
          <label>
            Name
            <input aria-label="Route name" required value={form.name} onChange={e => setForm({ ...form, name: e.target.value })} className="mt-1 w-full rounded border p-2 dark:bg-[#0d1210]" placeholder="SOC Slack critical" />
          </label>
          <label>
            Channel
            <select aria-label="Route channel" value={form.channel} onChange={e => setForm({ ...form, channel: e.target.value })} className="mt-1 w-full rounded border p-2 dark:bg-[#0d1210]">
              {channels.map(channel => <option key={channel} value={channel}>{channel}</option>)}
            </select>
          </label>
          <label className="md:col-span-2">
            {form.channel === "email" ? "Recipient emails (comma-separated)" : form.channel === "pagerduty" ? "PagerDuty routing key" : form.channel === "opsgenie" ? "Opsgenie API key" : form.channel === "splunk_hec" ? "Splunk HEC URL (https; http localhost only)" : form.channel === "jira" ? "Jira base URL (https; http localhost only)" : form.channel === "servicenow" ? "ServiceNow instance URL (https; http localhost only)" : form.channel === "elastic" ? "Elastic webhook URL (https; http localhost only)" : form.channel === "sentinel" ? "Sentinel Data Collector URL (https; http localhost only)" : form.channel === "qradar" ? "QRadar console URL (https; http localhost only)" : "Webhook URL (https; http localhost only)"}
            <input aria-label="Route target" required value={form.target} onChange={e => setForm({ ...form, target: e.target.value })} className="mt-1 w-full rounded border p-2 font-mono dark:bg-[#0d1210]" placeholder={form.channel === "email" ? "soc@example.com" : form.channel === "slack" || form.channel === "teams" || form.channel === "webhook" ? "https://hooks.example.com/..." : form.channel === "splunk_hec" ? "https://splunk.example:8088/services/collector/event" : form.channel === "jira" ? "https://your-domain.atlassian.net" : form.channel === "servicenow" ? "https://your-instance.service-now.com" : form.channel === "elastic" ? "https://elastic.example/_doc" : form.channel === "sentinel" ? "https://<workspace>.ods.opinsights.azure.com/api/logs?api-version=2016-04-01" : form.channel === "qradar" ? "https://qradar.example" : "routing-key"} />
          </label>
          {form.channel === "splunk_hec" && (
            <>
              <label>
                HEC token (required, masked)
                <input aria-label="Splunk HEC token" required value={form.splunk_token} onChange={e => setForm({ ...form, splunk_token: e.target.value })} className="mt-1 w-full rounded border p-2 font-mono dark:bg-[#0d1210]" type="password" autoComplete="new-password" />
              </label>
              <label>
                Index (optional)
                <input aria-label="Splunk HEC index" value={form.splunk_index} onChange={e => setForm({ ...form, splunk_index: e.target.value })} className="mt-1 w-full rounded border p-2 dark:bg-[#0d1210]" placeholder="security" />
              </label>
              <label>
                Sourcetype (optional)
                <input aria-label="Splunk HEC sourcetype" value={form.splunk_sourcetype} onChange={e => setForm({ ...form, splunk_sourcetype: e.target.value })} className="mt-1 w-full rounded border p-2 dark:bg-[#0d1210]" placeholder="janus:crypto:finding" />
              </label>
            </>
          )}
          {(form.channel === "slack" || form.channel === "teams" || form.channel === "webhook") && (
            <label>
              Webhook signing secret (optional, masked)
              <input aria-label="Route secret" value={form.secret} onChange={e => setForm({ ...form, secret: e.target.value })} className="mt-1 w-full rounded border p-2 font-mono dark:bg-[#0d1210]" type="password" autoComplete="new-password" />
            </label>
          )}
          {form.channel === "elastic" && (
            <>
              <label>
                API key (optional, masked)
                <input aria-label="Elastic API key" value={form.elastic_api_key} onChange={e => setForm({ ...form, elastic_api_key: e.target.value })} className="mt-1 w-full rounded border p-2 font-mono dark:bg-[#0d1210]" type="password" autoComplete="new-password" />
              </label>
              <label>
                Event dataset (optional)
                <input aria-label="Elastic dataset" value={form.elastic_dataset} onChange={e => setForm({ ...form, elastic_dataset: e.target.value })} className="mt-1 w-full rounded border p-2 dark:bg-[#0d1210]" placeholder="janus.finding" />
              </label>
            </>
          )}
          {form.channel === "sentinel" && (
            <>
              <label>
                Workspace ID
                <input aria-label="Sentinel workspace ID" required value={form.sentinel_workspace_id} onChange={e => setForm({ ...form, sentinel_workspace_id: e.target.value })} className="mt-1 w-full rounded border p-2 font-mono dark:bg-[#0d1210]" placeholder="00000000-0000-0000-0000-000000000000" />
              </label>
              <label>
                Shared key (base64, masked)
                <input aria-label="Sentinel shared key" required value={form.sentinel_shared_key} onChange={e => setForm({ ...form, sentinel_shared_key: e.target.value })} className="mt-1 w-full rounded border p-2 font-mono dark:bg-[#0d1210]" type="password" autoComplete="new-password" />
              </label>
              <label>
                Log type (optional)
                <input aria-label="Sentinel log type" value={form.sentinel_log_type} onChange={e => setForm({ ...form, sentinel_log_type: e.target.value })} className="mt-1 w-full rounded border p-2 dark:bg-[#0d1210]" placeholder="JanusFindings" />
              </label>
            </>
          )}
          {form.channel === "qradar" && (
            <label>
              SEC token (masked)
              <input aria-label="QRadar SEC token" required value={form.qradar_sec_token} onChange={e => setForm({ ...form, qradar_sec_token: e.target.value })} className="mt-1 w-full rounded border p-2 font-mono dark:bg-[#0d1210]" type="password" autoComplete="new-password" />
            </label>
          )}
          {form.channel === "jira" && (
            <>
              <label>
                Jira email
                <input aria-label="Jira email" required value={form.jira_email} onChange={e => setForm({ ...form, jira_email: e.target.value })} className="mt-1 w-full rounded border p-2 dark:bg-[#0d1210]" placeholder="soc@example.com" />
              </label>
              <label>
                Jira API token (masked)
                <input aria-label="Jira API token" required value={form.jira_token} onChange={e => setForm({ ...form, jira_token: e.target.value })} className="mt-1 w-full rounded border p-2 font-mono dark:bg-[#0d1210]" type="password" autoComplete="new-password" />
              </label>
              <label>
                Project key
                <input aria-label="Jira project key" required value={form.jira_project} onChange={e => setForm({ ...form, jira_project: e.target.value })} className="mt-1 w-full rounded border p-2 font-mono uppercase dark:bg-[#0d1210]" placeholder="SEC" maxLength={20} />
              </label>
              <label>
                Issue type (optional)
                <input aria-label="Jira issue type" value={form.jira_issue_type} onChange={e => setForm({ ...form, jira_issue_type: e.target.value })} className="mt-1 w-full rounded border p-2 dark:bg-[#0d1210]" placeholder="Task" />
              </label>
            </>
          )}
          {form.channel === "servicenow" && (
            <>
              <label>
                ServiceNow username
                <input aria-label="ServiceNow username" required value={form.servicenow_username} onChange={e => setForm({ ...form, servicenow_username: e.target.value })} className="mt-1 w-full rounded border p-2 dark:bg-[#0d1210]" placeholder="svc-janus" />
              </label>
              <label>
                ServiceNow password (masked)
                <input aria-label="ServiceNow password" required value={form.servicenow_password} onChange={e => setForm({ ...form, servicenow_password: e.target.value })} className="mt-1 w-full rounded border p-2 font-mono dark:bg-[#0d1210]" type="password" autoComplete="new-password" />
              </label>
              <label>
                Urgency (optional)
                <select aria-label="ServiceNow urgency" value={form.servicenow_urgency} onChange={e => setForm({ ...form, servicenow_urgency: e.target.value })} className="mt-1 w-full rounded border p-2 dark:bg-[#0d1210]">
                  <option value="">Default (2)</option>
                  <option value="1">1 - High</option>
                  <option value="2">2 - Medium</option>
                  <option value="3">3 - Low</option>
                </select>
              </label>
              <label>
                Category (optional)
                <input aria-label="ServiceNow category" value={form.servicenow_category} onChange={e => setForm({ ...form, servicenow_category: e.target.value })} className="mt-1 w-full rounded border p-2 dark:bg-[#0d1210]" placeholder="security" />
              </label>
            </>
          )}
          {form.channel === "opsgenie" && (
            <label>
              Region
              <select aria-label="Opsgenie region" value={form.region} onChange={e => setForm({ ...form, region: e.target.value })} className="mt-1 w-full rounded border p-2 dark:bg-[#0d1210]">
                <option value="us">US</option><option value="eu">EU</option>
              </select>
            </label>
          )}
          {form.channel === "email" && (
            <>
              <label>
                SMTP server (host:port)
                <input aria-label="SMTP address" required value={form.smtp_addr} onChange={e => setForm({ ...form, smtp_addr: e.target.value })} className="mt-1 w-full rounded border p-2 dark:bg-[#0d1210]" placeholder="smtp.example.com:587" />
              </label>
              <label>
                From address
                <input aria-label="SMTP from" required value={form.smtp_from} onChange={e => setForm({ ...form, smtp_from: e.target.value })} className="mt-1 w-full rounded border p-2 dark:bg-[#0d1210]" placeholder="janus@example.com" />
              </label>
              <label>
                SMTP username (optional)
                <input aria-label="SMTP username" value={form.smtp_username} onChange={e => setForm({ ...form, smtp_username: e.target.value })} className="mt-1 w-full rounded border p-2 dark:bg-[#0d1210]" autoComplete="off" />
              </label>
              <label>
                SMTP password (optional, masked)
                <input aria-label="SMTP password" type="password" autoComplete="new-password" value={form.smtp_password} onChange={e => setForm({ ...form, smtp_password: e.target.value })} className="mt-1 w-full rounded border p-2 dark:bg-[#0d1210]" />
              </label>
            </>
          )}
          <label>
            Minimum severity
            <select aria-label="Minimum severity" value={form.min_severity} onChange={e => setForm({ ...form, min_severity: Number(e.target.value) })} className="mt-1 w-full rounded border p-2 dark:bg-[#0d1210]">
              {[5, 4, 3, 2, 1].map(level => <option key={level} value={level}>{level} ({level === 5 ? "Critical" : level === 4 ? "High" : level === 3 ? "Medium" : level === 2 ? "Low" : "Info"})</option>)}
            </select>
          </label>
          <label>
            Dedup window (minutes)
            <input aria-label="Dedup minutes" type="number" min={0} max={10080} value={form.dedup_minutes} onChange={e => setForm({ ...form, dedup_minutes: Number(e.target.value) })} className="mt-1 w-full rounded border p-2 dark:bg-[#0d1210]" />
          </label>
          <label>
            Quiet start (UTC HH:MM)
            <input aria-label="Quiet start" value={form.quiet_start} onChange={e => setForm({ ...form, quiet_start: e.target.value })} className="mt-1 w-full rounded border p-2 dark:bg-[#0d1210]" placeholder="22:00" />
          </label>
          <label>
            Quiet end (UTC HH:MM)
            <input aria-label="Quiet end" value={form.quiet_end} onChange={e => setForm({ ...form, quiet_end: e.target.value })} className="mt-1 w-full rounded border p-2 dark:bg-[#0d1210]" placeholder="06:00" />
          </label>
          <label className="flex items-center gap-2 md:col-span-2">
            <input type="checkbox" checked={form.enabled} onChange={e => setForm({ ...form, enabled: e.target.checked })} /> Enabled
          </label>
          <div className="md:col-span-2 flex items-center gap-2">
            <button type="submit" className="inline-flex items-center gap-1 rounded bg-[#17211c] px-3 py-2 font-semibold text-white dark:bg-[#2a3a32]">
              <Plus size={13} aria-hidden="true" /> {editingId ? "Save route" : "Create route"}
            </button>
            {status && <span role="status" className="text-[#4d594f] dark:text-[#8fa991]">{status}</span>}
          </div>
        </form>
      )}

      <div className="overflow-x-auto">
        <table className="w-full min-w-[760px] text-left text-xs">
          <thead>
            <tr className="border-b border-[#dfe5dc] dark:border-[#2a3a30]">
              <th className="p-2">Name</th><th className="p-2">Channel</th><th className="p-2">Target</th><th className="p-2">Min sev</th><th className="p-2">Dedup</th><th className="p-2">State</th><th className="p-2">Actions</th>
            </tr>
          </thead>
          <tbody>
            {routes.length === 0 ? (
              <tr><td colSpan={7} className="p-3 text-center text-[#697469] dark:text-[#8fa991]">No tenant notification routes configured; deployment-level JANUS_NOTIFY_* channels remain available.</td></tr>
            ) : routes.map(route => (
              <tr key={route.route_id} className="border-b border-[#edf1ea] dark:border-[#2a3a30]" data-testid={`notification-route-${route.route_id}`}>
                <td className="p-2 font-semibold">{route.name}<div className="font-mono text-[10px] text-[#697469]">{route.tenant_id}</div></td>
                <td className="p-2">{route.channel}</td>
                <td className="p-2 max-w-56 truncate font-mono" title={route.target}>{route.target}</td>
                <td className="p-2">{route.min_severity}</td>
                <td className="p-2">{route.dedup_minutes}m</td>
                <td className="p-2">{route.enabled ? "Enabled" : "Disabled"}</td>
                <td className="p-2">
                  <div className="flex flex-wrap gap-2">
                    {canWrite && (
                      <>
                        <button type="button" onClick={() => testRoute(route)} className="inline-flex items-center gap-1 rounded border px-2 py-1" aria-label={`Test route ${route.name}`}>
                          <Play size={11} aria-hidden="true" /> Test
                        </button>
                        <button type="button" onClick={() => startEdit(route)} className="inline-flex items-center gap-1 rounded border px-2 py-1" aria-label={`Edit route ${route.name}`}>
                          <Edit3 size={11} aria-hidden="true" /> Edit
                        </button>
                        <button type="button" onClick={() => remove(route)} className="inline-flex items-center gap-1 rounded border border-[#efb7a5] px-2 py-1 text-[#8b2d16]" aria-label={`Delete route ${route.name}`}>
                          <Trash2 size={11} aria-hidden="true" /> Delete
                        </button>
                      </>
                    )}
                    {deliveryResults[route.route_id] && <span role="status" className="w-full text-[10px] text-[#4d594f] dark:text-[#8fa991]">{deliveryResults[route.route_id]}</span>}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="mt-4">
        <h3 className="mb-2 text-sm font-semibold dark:text-[#e8ede9]">Recent delivery attempts</h3>
        <div className="max-h-64 overflow-y-auto rounded border border-[#edf1ea] dark:border-[#2a3a30]">
          <table className="w-full min-w-[680px] text-left text-[11px]">
            <thead><tr className="border-b border-[#dfe5dc] dark:border-[#2a3a30]"><th className="p-2">Time</th><th className="p-2">Route</th><th className="p-2">Status</th><th className="p-2">Attempts</th><th className="p-2">Subject / error</th></tr></thead>
            <tbody>
              {deliveries.length === 0 ? (
                <tr><td colSpan={5} className="p-3 text-center text-[#697469] dark:text-[#8fa991]">No notification deliveries recorded yet.</td></tr>
              ) : deliveries.map(delivery => (
                <tr key={delivery.delivery_id} className="border-b border-[#edf1ea] dark:border-[#2a3a30]">
                  <td className="p-2 whitespace-nowrap">{formatDateTime(delivery.created_at)}</td>
                  <td className="p-2 font-mono">{delivery.route_id.slice(0, 8)} / {delivery.channel}</td>
                  <td className="p-2"><span className={delivery.status === "success" ? "text-[#08734d]" : delivery.status === "failed" ? "text-[#b42318]" : "text-[#a15c00]"}>{delivery.status}</span></td>
                  <td className="p-2">{delivery.attempts}</td>
                  <td className="p-2">{delivery.subject}{delivery.last_error ? <div className="text-[#b42318]">{delivery.last_error}</div> : null}{delivery.next_attempt_at ? <div className="text-[#697469]">Retry at {formatTime(delivery.next_attempt_at)}</div> : null}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}