import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useFormat } from "../i18n";

type DashboardWidget = {
  type: string;
  title?: string;
  width?: string;
};

type CustomDashboard = {
  dashboard_id: string;
  name: string;
  description?: string;
  widgets: DashboardWidget[];
  created_by?: string;
  updated_by?: string;
  created_at: string;
  updated_at: string;
};

const WIDGET_LABELS: Record<string, string> = {
  overview: "Overview",
  posture_trends: "Posture trends",
  remediation: "Remediation",
  mitigation_windows: "Mitigation windows",
  risk_register: "Risk register",
  findings_by_severity: "Findings by severity",
  asset_posture: "Asset posture",
  compliance_matrix: "Compliance matrix",
};

const WIDGET_TYPES = Object.keys(WIDGET_LABELS);

function widgetLabel(widget: DashboardWidget) {
  const base = WIDGET_LABELS[widget.type] || widget.type;
  const title = widget.title ? ` — ${widget.title}` : "";
  return `${base}${title} (${widget.width || "full"})`;
}

function authHeaders(extra: Record<string, string> = {}) {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

function role() {
  return localStorage.getItem("janus_role") || "";
}

export function CustomDashboardsPanel() {
  const { formatDateTime } = useFormat();
  const [dashboards, setDashboards] = useState<CustomDashboard[]>([]);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [widgets, setWidgets] = useState<DashboardWidget[]>([]);
  const [draftType, setDraftType] = useState("overview");
  const [draftTitle, setDraftTitle] = useState("");
  const [draftWidth, setDraftWidth] = useState("full");
  const [editingID, setEditingID] = useState("");
  const [loading, setLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [pendingDelete, setPendingDelete] = useState("");
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const canManage = ["operator", "admin"].includes(role());

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/dashboards", { headers: authHeaders() });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const rows = await res.json();
      setDashboards(Array.isArray(rows) ? rows : []);
    } catch {
      setDashboards([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void load(); }, [load]);

  const resetForm = () => {
    setName("");
    setDescription("");
    setWidgets([]);
    setDraftType("overview");
    setDraftTitle("");
    setDraftWidth("full");
    setEditingID("");
  };

  const addWidget = () => {
    setError("");
    if (widgets.length >= 30) {
      setError("A dashboard can contain at most 30 widgets.");
      return;
    }
    setWidgets(prev => [...prev, {
      type: draftType,
      title: draftTitle.trim(),
      width: draftWidth,
    }]);
    setDraftTitle("");
  };

  const removeWidget = (index: number) => {
    setWidgets(prev => prev.filter((_, i) => i !== index));
  };

  const saveDashboard = async (event: FormEvent) => {
    event.preventDefault();
    setStatus("");
    setError("");
    if (!name.trim()) {
      setError("Dashboard name is required.");
      return;
    }
    if (widgets.length === 0) {
      setError("Add at least one widget before saving.");
      return;
    }
    setSubmitting(true);
    try {
      const url = editingID ? `/api/dashboards/${encodeURIComponent(editingID)}` : "/api/dashboards";
      const res = await fetch(url, {
        method: editingID ? "PUT" : "POST",
        headers: authHeaders({ "content-type": "application/json" }),
        body: JSON.stringify({
          name: name.trim(),
          description: description.trim(),
          widgets,
        }),
      });
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          const body = await res.json() as { error?: string };
          if (body?.error) detail = body.error;
        } catch { /* keep status */ }
        setError(`Save failed: ${detail}`);
        return;
      }
      const saved = await res.json() as CustomDashboard;
      setStatus(editingID ? `Dashboard "${saved.name}" updated.` : `Dashboard "${saved.name}" created.`);
      resetForm();
      await load();
    } catch (err) {
      setError(`Save failed: ${err instanceof Error ? err.message : "request failed"}`);
    } finally {
      setSubmitting(false);
    }
  };

  const startEdit = (dashboard: CustomDashboard) => {
    setStatus("");
    setError("");
    setEditingID(dashboard.dashboard_id);
    setName(dashboard.name);
    setDescription(dashboard.description || "");
    setWidgets(dashboard.widgets.map(widget => ({
      type: widget.type,
      title: widget.title || "",
      width: widget.width || "full",
    })));
  };

  const deleteDashboard = async (dashboard: CustomDashboard) => {
    setStatus("");
    setError("");
    setPendingDelete(dashboard.dashboard_id);
    try {
      const res = await fetch(`/api/dashboards/${encodeURIComponent(dashboard.dashboard_id)}`, {
        method: "DELETE",
        headers: authHeaders(),
      });
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          const body = await res.json() as { error?: string };
          if (body?.error) detail = body.error;
        } catch { /* keep status */ }
        setError(`Delete failed: ${detail}`);
        return;
      }
      setDashboards(prev => prev.filter(item => item.dashboard_id !== dashboard.dashboard_id));
      if (editingID === dashboard.dashboard_id) resetForm();
      setStatus(`Dashboard "${dashboard.name}" deleted.`);
    } catch (err) {
      setError(`Delete failed: ${err instanceof Error ? err.message : "request failed"}`);
    } finally {
      setPendingDelete("");
    }
  };

  return (
    <section className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]" aria-labelledby="custom-dashboards-title" data-testid="custom-dashboards">
      <div className="mb-4">
        <h2 id="custom-dashboards-title" className="text-base font-semibold dark:text-[#e8ede9]">Custom Dashboards</h2>
        <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">
          Compose saved tenant dashboard layouts from analytics and governance widgets.
        </p>
      </div>

      {status && <p role="status" className="mb-3 rounded border border-[#cfe3d4] bg-[#eef7f0] px-3 py-2 text-xs text-[#287243] dark:border-[#2f6638] dark:bg-[#16281e] dark:text-[#4ade80]">{status}</p>}
      {error && <p role="alert" className="mb-3 rounded border border-[#efb7a5] bg-[#fff4ee] px-3 py-2 text-xs text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">{error}</p>}

      {canManage ? (
        <form onSubmit={(event) => void saveDashboard(event)} className="mb-4 space-y-3 rounded border border-[#edf1ea] p-3 text-xs dark:border-[#2a3a30]" aria-label="Custom dashboard form">
          <div className="grid gap-3 md:grid-cols-2">
            <label>
              Name
              <input aria-label="Dashboard name" required maxLength={120} value={name} onChange={event => setName(event.target.value)} placeholder="Executive crypto board" className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
            </label>
            <label>
              Description
              <input aria-label="Dashboard description" maxLength={512} value={description} onChange={event => setDescription(event.target.value)} placeholder="Optional board summary" className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
            </label>
          </div>
          <div className="grid gap-3 md:grid-cols-4">
            <label>
              Widget type
              <select aria-label="Widget type" value={draftType} onChange={event => setDraftType(event.target.value)} className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]">
                {WIDGET_TYPES.map(type => <option key={type} value={type}>{WIDGET_LABELS[type]}</option>)}
              </select>
            </label>
            <label>
              Widget title
              <input aria-label="Widget title" maxLength={120} value={draftTitle} onChange={event => setDraftTitle(event.target.value)} placeholder="Optional heading" className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
            </label>
            <label>
              Widget width
              <select aria-label="Widget width" value={draftWidth} onChange={event => setDraftWidth(event.target.value)} className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]">
                <option value="full">Full width</option>
                <option value="half">Half width</option>
              </select>
            </label>
            <div className="flex items-end">
              <button type="button" onClick={addWidget} className="rounded border border-[#dfe5dc] px-3 py-2 font-medium text-[#4d594f] hover:bg-[#edf1ea] dark:border-[#2a3a30] dark:text-[#a8bbab] dark:hover:bg-[#22302a]">
                Add widget
              </button>
            </div>
          </div>
          {widgets.length > 0 ? (
            <ul aria-label="Dashboard widgets" className="space-y-1.5">
              {widgets.map((widget, index) => (
                <li key={`${widget.type}-${index}`} className="flex items-center justify-between gap-2 rounded border border-[#edf1ea] px-2 py-1.5 dark:border-[#2a3a30]">
                  <span>{widgetLabel(widget)}</span>
                  <button
                    type="button"
                    onClick={() => removeWidget(index)}
                    aria-label={`Remove widget ${index + 1} from dashboard`}
                    className="rounded border border-[#dfe5dc] px-2 py-0.5 text-[#b42318] dark:border-[#2a3a30] dark:text-[#f87171]"
                  >
                    Remove
                  </button>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-[11px] text-[#697469] dark:text-[#8fa991]">No widgets added yet.</p>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <button type="submit" disabled={submitting} className="rounded bg-[#17211c] px-3 py-2 font-semibold text-white disabled:opacity-50 dark:bg-[#2a3a32]">
              {submitting ? "Saving..." : editingID ? "Update dashboard" : "Save dashboard"}
            </button>
            {editingID && (
              <button type="button" onClick={resetForm} className="rounded border border-[#dfe5dc] px-3 py-2 font-medium text-[#4d594f] dark:border-[#2a3a30] dark:text-[#a8bbab]">
                Cancel edit
              </button>
            )}
            {editingID && <span className="text-[11px] text-[#697469] dark:text-[#8fa991]">Editing dashboard {editingID}</span>}
          </div>
        </form>
      ) : (
        <p className="mb-4 rounded border border-[#edf1ea] p-3 text-xs text-[#697469] dark:border-[#2a3a30] dark:text-[#8fa991]">
          Operator or admin role is required to create, update or delete custom dashboards.
        </p>
      )}

      {dashboards.length === 0 ? (
        <p className="rounded border border-[#edf1ea] p-3 text-xs text-[#697469] dark:border-[#2a3a30] dark:text-[#8fa991]">
          {loading ? "Loading custom dashboards..." : "No custom dashboards saved."}
        </p>
      ) : (
        <div className="grid gap-3 md:grid-cols-2">
          {dashboards.map(dashboard => (
            <article key={dashboard.dashboard_id} aria-label={`Dashboard ${dashboard.name}`} data-testid={`dashboard-${dashboard.dashboard_id}`} className="rounded border border-[#edf1ea] p-3 text-xs dark:border-[#2a3a30]">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold dark:text-[#e8ede9]">{dashboard.name}</h3>
                  {dashboard.description && <p className="mt-0.5 text-[#697469] dark:text-[#8fa991]">{dashboard.description}</p>}
                </div>
                <span className="whitespace-nowrap rounded bg-[#edf1ea] px-2 py-0.5 text-[11px] dark:bg-[#22302a]">{dashboard.widgets.length} widgets</span>
              </div>
              <ul aria-label={`Widgets for ${dashboard.name}`} className="mt-2 flex flex-wrap gap-1.5">
                {dashboard.widgets.map((widget, index) => (
                  <li key={`${widget.type}-${index}`} className="rounded border border-[#dfe5dc] px-2 py-0.5 text-[11px] dark:border-[#2a3a30]">
                    {widgetLabel(widget)}
                  </li>
                ))}
              </ul>
              <p className="mt-2 text-[11px] text-[#697469] dark:text-[#8fa991]">
                Updated {formatDateTime(dashboard.updated_at)}{dashboard.updated_by ? ` by ${dashboard.updated_by}` : ""}
              </p>
              {canManage && (
                <div className="mt-2 flex gap-2">
                  <button type="button" onClick={() => startEdit(dashboard)} aria-label={`Edit dashboard ${dashboard.name}`} className="rounded border border-[#dfe5dc] px-2 py-1 font-medium dark:border-[#2a3a30]">
                    Edit
                  </button>
                  <button type="button" disabled={pendingDelete === dashboard.dashboard_id} onClick={() => void deleteDashboard(dashboard)} aria-label={`Delete dashboard ${dashboard.name}`} className="rounded border border-[#dfe5dc] px-2 py-1 text-[#b42318] disabled:opacity-50 dark:border-[#2a3a30] dark:text-[#f87171]">
                    {pendingDelete === dashboard.dashboard_id ? "Deleting..." : "Delete"}
                  </button>
                </div>
              )}
            </article>
          ))}
        </div>
      )}
    </section>
  );
}
