import { useCallback, useEffect, useState, type FormEvent } from "react";
import { CalendarClock, Play, RefreshCw, Trash2 } from "lucide-react";
import { errorMessage } from "../apiError";

type ReportSchedule = {
  schedule_id: string;
  name: string;
  format: string;
  interval_hours: number;
  delivery_channel?: string;
  webhook_url: string;
  route_id?: string;
  email_to?: string;
  has_secret: boolean;
  enabled: boolean;
  next_run_at: string;
  last_run_at?: string;
  last_status?: string;
  last_error?: string;
  created_by?: string;
  created_at: string;
  updated_at: string;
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

const inputClass = "h-8 rounded border border-[#dfe5dc] bg-white px-2 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]";
const buttonClass = "inline-flex h-8 items-center gap-1.5 rounded border border-[#dfe5dc] bg-white px-3 text-xs font-medium hover:bg-[#edf1ea] disabled:opacity-50 dark:border-[#2a3a30] dark:bg-[#1a2620] dark:hover:bg-[#22302a]";
const primaryClass = "inline-flex h-8 items-center gap-1.5 rounded bg-[#17211c] px-3 text-xs font-medium text-white hover:bg-[#25342c] disabled:opacity-50 dark:bg-[#2a3a32]";

export function ReportSchedulesPanel() {
  const role = typeof localStorage !== "undefined" ? localStorage.getItem("janus_role") || "" : "";
  const canManage = role === "operator" || role === "admin";
  const [schedules, setSchedules] = useState<ReportSchedule[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");
  const [emailRoutes, setEmailRoutes] = useState<Array<{ route_id: string; name: string; channel: string }>>([]);
  const [form, setForm] = useState({
    name: "",
    format: "json",
    interval_hours: "24",
    delivery_channel: "webhook",
    webhook_url: "",
    route_id: "",
    email_to: "",
    secret_token: "",
    enabled: true,
  });

  const load = useCallback(async () => {
    if (!canManage) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setLoadError("");
    try {
      const response = await fetch("/api/reports/schedules", { headers: authHeaders() });
      if (!response.ok) throw new Error(await errorMessage(response));
      const data = (await response.json()) as ReportSchedule[];
      setSchedules(Array.isArray(data) ? data : []);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : "Could not load report schedules");
    } finally {
      setLoading(false);
    }
    try {
      const routesRes = await fetch("/api/notifications/routes", { headers: authHeaders() });
      if (routesRes.ok) {
        const rows = (await routesRes.json()) as Array<{ route_id: string; name: string; channel: string }>;
        setEmailRoutes(Array.isArray(rows) ? rows.filter(r => r.channel === "email") : []);
      }
    } catch {
      setEmailRoutes([]);
    }
  }, [canManage]);

  useEffect(() => {
    void load();
  }, [load]);

  if (!canManage) {
    return null;
  }

  const createSchedule = async (event: FormEvent) => {
    event.preventDefault();
    setBusy("create");
    setStatus("");
    setError("");
    try {
      const response = await fetch("/api/reports/schedules", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          name: form.name.trim(),
          format: form.format,
          interval_hours: Number(form.interval_hours) || 24,
          delivery_channel: form.delivery_channel,
          webhook_url: form.delivery_channel === "webhook" ? form.webhook_url.trim() : "",
          route_id: form.delivery_channel === "email" ? form.route_id : "",
          email_to: form.delivery_channel === "email" ? form.email_to.trim() : "",
          secret_token: form.delivery_channel === "webhook" ? form.secret_token : "",
          enabled: form.enabled,
        }),
      });
      if (!response.ok) throw new Error(await errorMessage(response));
      const created = (await response.json()) as ReportSchedule;
      setStatus(`Created report schedule ${created.name} (${created.format}, every ${created.interval_hours}h)`);
      setForm({ name: "", format: "json", interval_hours: "24", delivery_channel: "webhook", webhook_url: "", route_id: "", email_to: "", secret_token: "", enabled: true });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not create report schedule");
    } finally {
      setBusy("");
    }
  };

  const toggleEnabled = async (schedule: ReportSchedule) => {
    setBusy(`toggle-${schedule.schedule_id}`);
    setStatus("");
    setError("");
    try {
      const response = await fetch(`/api/reports/schedules/${encodeURIComponent(schedule.schedule_id)}`, {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          name: schedule.name,
          format: schedule.format,
          interval_hours: schedule.interval_hours,
          delivery_channel: schedule.delivery_channel || "webhook",
          webhook_url: schedule.webhook_url || "",
          route_id: schedule.route_id || "",
          email_to: schedule.email_to || "",
          secret_token: "",
          enabled: !schedule.enabled,
        }),
      });
      if (!response.ok) throw new Error(await errorMessage(response));
      setStatus(`${schedule.name} ${schedule.enabled ? "disabled" : "enabled"}`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not update report schedule");
    } finally {
      setBusy("");
    }
  };

  const runNow = async (schedule: ReportSchedule) => {
    setBusy(`run-${schedule.schedule_id}`);
    setStatus("");
    setError("");
    try {
      const response = await fetch(`/api/reports/schedules/${encodeURIComponent(schedule.schedule_id)}/run`, {
        method: "POST",
        headers: authHeaders(),
      });
      if (!response.ok) throw new Error(await errorMessage(response));
      setStatus(`Delivered report ${schedule.name}`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Report delivery failed");
      await load();
    } finally {
      setBusy("");
    }
  };

  const deleteSchedule = async (schedule: ReportSchedule) => {
    setBusy(`delete-${schedule.schedule_id}`);
    setStatus("");
    setError("");
    try {
      const response = await fetch(`/api/reports/schedules/${encodeURIComponent(schedule.schedule_id)}`, {
        method: "DELETE",
        headers: authHeaders(),
      });
      if (!response.ok) throw new Error(await errorMessage(response));
      setStatus(`Deleted report schedule ${schedule.name}`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not delete report schedule");
    } finally {
      setBusy("");
    }
  };

  const schedulesHeadingId = "report-schedules-heading";
  return (
    <section aria-labelledby={schedulesHeadingId} className="mt-4 rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 id={schedulesHeadingId} className="flex items-center gap-2 text-sm font-semibold text-[#17211c] dark:text-[#e8ede9]">
            <CalendarClock size={16} aria-hidden="true" />
            Scheduled reports
          </h2>
          <p className="mt-0.5 text-xs text-[#4d594f] dark:text-[#a8bbab]">
            Periodically deliver tenant posture summaries (JSON or PDF), 90-day trend CSV (`trends`), compliance HTML reports (`compliance`), or CSV/SARIF/CycloneDX/SIEM exports to a signed webhook or as an email attachment through a tenant email notification route. Blank secrets are preserved on updates.
          </p>
        </div>
        <button type="button" className={buttonClass} onClick={() => void load()} disabled={loading}>
          <RefreshCw size={13} aria-hidden="true" />
          Refresh schedules
        </button>
      </div>

      {loadError && <div role="alert" className="mt-2 rounded border border-[#efd2c8] bg-[#fff4ee] px-3 py-2 text-xs text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">{loadError}</div>}
      {error && <div role="alert" className="mt-2 rounded border border-[#efd2c8] bg-[#fff4ee] px-3 py-2 text-xs text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">{error}</div>}
      {status && <div role="status" className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">{status}</div>}

      {loading ? (
        <p className="mt-3 text-xs text-[#697469] dark:text-[#8fa991]">Loading report schedules...</p>
      ) : (
        <div className="mt-3 space-y-4">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs" aria-label="Report schedules">
              <caption className="sr-only">Scheduled tenant reports</caption>
              <thead className="text-[#4d594f] dark:text-[#a8bbab]">
                <tr>
                  <th scope="col" className="py-1 pr-3">Name</th>
                  <th scope="col" className="py-1 pr-3">Format</th>
                  <th scope="col" className="py-1 pr-3">Interval</th>
                  <th scope="col" className="py-1 pr-3">Delivery</th>
                  <th scope="col" className="py-1 pr-3">Next run</th>
                  <th scope="col" className="py-1 pr-3">Last status</th>
                  <th scope="col" className="py-1 pr-3">Enabled</th>
                  <th scope="col" className="py-1 pr-3">Actions</th>
                </tr>
              </thead>
              <tbody className="text-[#17211c] dark:text-[#e8ede9]">
                {schedules.map(schedule => (
                  <tr key={schedule.schedule_id} className="border-t border-[#edf1ea] dark:border-[#2a3a30]">
                    <td className="py-1.5 pr-3 font-medium">
                      {schedule.name}
                      {schedule.has_secret && <span className="ml-1.5 rounded bg-[#edf1ea] px-1 text-[10px] text-[#4d594f] dark:bg-[#22302a] dark:text-[#a8bbab]">signed</span>}
                    </td>
                    <td className="py-1.5 pr-3 font-mono">{schedule.format}</td>
                    <td className="py-1.5 pr-3">{schedule.interval_hours}h</td>
                    <td className="max-w-[220px] truncate py-1.5 pr-3 font-mono text-[11px]" title={schedule.delivery_channel === "email" ? `Email route ${schedule.route_id}` : schedule.webhook_url}>
                      {schedule.delivery_channel === "email" ? `email: ${schedule.email_to || "route recipients"}` : schedule.webhook_url}
                    </td>
                    <td className="py-1.5 pr-3 whitespace-nowrap">{formatTime(schedule.next_run_at)}</td>
                    <td className="py-1.5 pr-3">
                      {schedule.last_status ? (
                        <span className={schedule.last_status === "delivered" ? "text-[#17603a] dark:text-[#4ade80]" : "text-[#8b2d16] dark:text-[#f87171]"}>
                          {schedule.last_status}
                          {schedule.last_error ? `: ${schedule.last_error}` : ""}
                        </span>
                      ) : "-"}
                    </td>
                    <td className="py-1.5 pr-3">
                      <button
                        type="button"
                        className="rounded border border-[#dfe5dc] px-2 py-0.5 text-[11px] disabled:opacity-50 dark:border-[#2a3a30]"
                        disabled={busy === `toggle-${schedule.schedule_id}`}
                        onClick={() => void toggleEnabled(schedule)}
                        aria-label={`${schedule.enabled ? "Disable" : "Enable"} report schedule ${schedule.name}`}
                      >
                        {schedule.enabled ? "Enabled" : "Disabled"}
                      </button>
                    </td>
                    <td className="py-1.5 pr-3">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <button
                          type="button"
                          className={buttonClass}
                          disabled={busy === `run-${schedule.schedule_id}`}
                          onClick={() => void runNow(schedule)}
                          aria-label={`Run report schedule ${schedule.name} now`}
                        >
                          <Play size={12} aria-hidden="true" />
                          Run now
                        </button>
                        <button
                          type="button"
                          className={buttonClass}
                          disabled={busy === `delete-${schedule.schedule_id}`}
                          onClick={() => void deleteSchedule(schedule)}
                          aria-label={`Delete report schedule ${schedule.name}`}
                        >
                          <Trash2 size={12} aria-hidden="true" />
                          Delete
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
                {schedules.length === 0 && (
                  <tr>
                    <td colSpan={8} className="py-2 text-[#697469] dark:text-[#8fa991]">No scheduled reports yet.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          <form className="grid gap-2 border-t border-[#edf1ea] pt-3 text-xs sm:grid-cols-2 lg:grid-cols-3 dark:border-[#22302a]" onSubmit={event => void createSchedule(event)} aria-label="Create report schedule">
            <label className="flex flex-col gap-1">
              <span className="font-medium">Schedule name</span>
              <input aria-label="Report schedule name" className={inputClass} value={form.name} onChange={event => setForm(prev => ({ ...prev, name: event.target.value }))} placeholder="Weekly executive summary" required />
            </label>
            <label className="flex flex-col gap-1">
              <span className="font-medium">Format</span>
              <select aria-label="Report schedule format" className={inputClass} value={form.format} onChange={event => setForm(prev => ({ ...prev, format: event.target.value }))}>
                <option value="json">json (posture summary)</option>
                <option value="pdf">pdf (posture summary)</option>
                <option value="trends">trends (90-day posture CSV)</option>
                <option value="compliance">compliance (HTML report)</option>
                <option value="csv">csv</option>
                <option value="sarif">sarif</option>
                <option value="cyclonedx">cyclonedx</option>
                <option value="siem">siem</option>
                <option value="ocsf">ocsf</option>
                <option value="cef">cef</option>
              </select>
            </label>
            <label className="flex flex-col gap-1">
              <span className="font-medium">Interval (hours, 1-720)</span>
              <input aria-label="Report schedule interval hours" type="number" min={1} max={720} className={inputClass} value={form.interval_hours} onChange={event => setForm(prev => ({ ...prev, interval_hours: event.target.value }))} />
            </label>
            <label className="flex flex-col gap-1">
              <span className="font-medium">Delivery channel</span>
              <select aria-label="Report schedule delivery channel" className={inputClass} value={form.delivery_channel} onChange={event => setForm(prev => ({ ...prev, delivery_channel: event.target.value }))}>
                <option value="webhook">webhook (signed HTTP POST)</option>
                <option value="email">email (MIME attachment via notification route)</option>
              </select>
            </label>
            {form.delivery_channel === "webhook" ? (
              <>
                <label className="flex flex-col gap-1 sm:col-span-2">
                  <span className="font-medium">Webhook URL</span>
                  <input aria-label="Report schedule webhook URL" type="url" className={inputClass} value={form.webhook_url} onChange={event => setForm(prev => ({ ...prev, webhook_url: event.target.value }))} placeholder="https://siem.example.com/reports" required />
                </label>
                <label className="flex flex-col gap-1">
                  <span className="font-medium">HMAC secret (optional)</span>
                  <input aria-label="Report schedule secret" type="password" className={inputClass} value={form.secret_token} onChange={event => setForm(prev => ({ ...prev, secret_token: event.target.value }))} placeholder="write-only; masked after save" autoComplete="new-password" />
                </label>
              </>
            ) : (
              <>
                <label className="flex flex-col gap-1 sm:col-span-2">
                  <span className="font-medium">Email notification route</span>
                  <select aria-label="Report schedule email route" className={inputClass} value={form.route_id} onChange={event => setForm(prev => ({ ...prev, route_id: event.target.value }))} required>
                    <option value="">Select an email notification route</option>
                    {emailRoutes.map(route => (
                      <option key={route.route_id} value={route.route_id}>{route.name} ({route.route_id.slice(0, 8)})</option>
                    ))}
                    {form.route_id && !emailRoutes.some(route => route.route_id === form.route_id) && (
                      <option value={form.route_id}>{form.route_id}</option>
                    )}
                  </select>
                </label>
                <label className="flex flex-col gap-1">
                  <span className="font-medium">Recipients override (optional)</span>
                  <input aria-label="Report schedule email recipients" className={inputClass} value={form.email_to} onChange={event => setForm(prev => ({ ...prev, email_to: event.target.value }))} placeholder="soc@example.com, lead@example.com" />
                </label>
              </>
            )}
            <label className="flex items-center gap-2 sm:col-span-2 lg:col-span-3">
              <input aria-label="Report schedule enabled" type="checkbox" checked={form.enabled} onChange={event => setForm(prev => ({ ...prev, enabled: event.target.checked }))} />
              <span>Enabled</span>
            </label>
            <div className="sm:col-span-2 lg:col-span-3">
              <button type="submit" className={primaryClass} disabled={busy === "create"}>
                {busy === "create" ? "Creating..." : "Create report schedule"}
              </button>
            </div>
          </form>
        </div>
      )}
    </section>
  );
}
