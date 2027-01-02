import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useFormat } from "../i18n";

type MitigationWindow = {
  window_id: string;
  label: string;
  description?: string;
  kind?: string;
  starts_at: string;
  ends_at: string;
  created_by?: string;
  created_at: string;
};

function authHeaders(extra: Record<string, string> = {}) {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

function role() {
  return localStorage.getItem("janus_role") || "";
}

export function MitigationWindowsPanel() {
  const { formatDateTime } = useFormat();
  const [windows, setWindows] = useState<MitigationWindow[]>([]);
  const [label, setLabel] = useState("");
  const [description, setDescription] = useState("");
  const [kind, setKind] = useState("annotation");
  const [startsAt, setStartsAt] = useState("");
  const [endsAt, setEndsAt] = useState("");
  const [loading, setLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [pendingDelete, setPendingDelete] = useState("");
  const [status, setStatus] = useState("");
  const canManage = ["operator", "admin"].includes(role());

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/analytics/mitigation-windows", { headers: authHeaders() });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const rows = await res.json();
      setWindows(Array.isArray(rows) ? rows : []);
    } catch {
      setWindows([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void load(); }, [load]);

  const createWindow = async (event: FormEvent) => {
    event.preventDefault();
    setStatus("");
    const start = new Date(startsAt);
    const end = new Date(endsAt);
    if (!startsAt || !endsAt || Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) {
      setStatus("Choose valid start and end times.");
      return;
    }
    if (end.getTime() <= start.getTime()) {
      setStatus("End time must be after start time.");
      return;
    }
    setSubmitting(true);
    try {
      const res = await fetch("/api/analytics/mitigation-windows", {
        method: "POST",
        headers: authHeaders({ "content-type": "application/json" }),
        body: JSON.stringify({
          label,
          description,
          kind,
          starts_at: start.toISOString(),
          ends_at: end.toISOString(),
        }),
      });
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          const body = await res.json() as { error?: string };
          if (body?.error) detail = body.error;
        } catch { /* keep status */ }
        setStatus(`Create failed: ${detail}`);
        return;
      }
      const saved = await res.json() as MitigationWindow;
      setStatus(`Mitigation window "${saved.label}" added.`);
      setLabel("");
      setDescription("");
      setKind("annotation");
      setStartsAt("");
      setEndsAt("");
      await load();
    } catch (err) {
      setStatus(`Create failed: ${err instanceof Error ? err.message : "request failed"}`);
    } finally {
      setSubmitting(false);
    }
  };

  const removeWindow = async (window: MitigationWindow) => {
    setPendingDelete(window.window_id);
    setStatus("");
    try {
      const res = await fetch(`/api/analytics/mitigation-windows/${encodeURIComponent(window.window_id)}`, {
        method: "DELETE",
        headers: authHeaders(),
      });
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          const body = await res.json() as { error?: string };
          if (body?.error) detail = body.error;
        } catch { /* keep status */ }
        setStatus(`Delete failed: ${detail}`);
        return;
      }
      setStatus(`Mitigation window "${window.label}" deleted.`);
      await load();
    } catch (err) {
      setStatus(`Delete failed: ${err instanceof Error ? err.message : "request failed"}`);
    } finally {
      setPendingDelete("");
    }
  };

  return (
    <section className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]" aria-labelledby="mitigation-windows-title" data-testid="mitigation-windows">
      <div className="mb-4">
        <h2 id="mitigation-windows-title" className="text-base font-semibold dark:text-[#e8ede9]">Mitigation Windows</h2>
        <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">
          Annotation windows appear only on trend charts; blackout windows block active (non-dry-run) migrations; maintenance windows define approved change windows when maintenance-window enforcement is enabled in Tenant Settings.
        </p>
      </div>

      {canManage ? (
        <form onSubmit={(event) => void createWindow(event)} className="mb-4 grid gap-3 rounded border border-[#edf1ea] p-3 text-xs dark:border-[#2a3a30] md:grid-cols-4">
          <label>
            Label
            <input aria-label="Mitigation window label" required maxLength={120} value={label} onChange={event => setLabel(event.target.value)} placeholder="Q1 TLS migration" className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label>
            Kind
            <select aria-label="Mitigation window kind" value={kind} onChange={event => setKind(event.target.value)} className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]">
              <option value="annotation">annotation (chart overlay)</option>
              <option value="blackout">blackout (block active migrations)</option>
              <option value="maintenance">maintenance (approved window)</option>
            </select>
          </label>
          <label>
            Description
            <input aria-label="Mitigation window description" maxLength={512} value={description} onChange={event => setDescription(event.target.value)} placeholder="Optional context" className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label>
            Starts at
            <input aria-label="Mitigation window starts at" type="datetime-local" required value={startsAt} onChange={event => setStartsAt(event.target.value)} className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label>
            Ends at
            <input aria-label="Mitigation window ends at" type="datetime-local" required value={endsAt} onChange={event => setEndsAt(event.target.value)} className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <div className="flex items-center gap-3 md:col-span-4">
            <button type="submit" disabled={submitting} className="rounded bg-[#17211c] px-3 py-2 font-semibold text-white disabled:opacity-50 dark:bg-[#2a3a32]">
              {submitting ? "Adding..." : "Add mitigation window"}
            </button>
            {status && <span role="status" className="text-[#4d594f] dark:text-[#8fa991]">{status}</span>}
          </div>
        </form>
      ) : (
        <p className="mb-4 rounded border border-[#edf1ea] p-3 text-xs text-[#697469] dark:border-[#2a3a30] dark:text-[#8fa991]">
          Operator or admin role is required to add or delete mitigation windows.
          {status && <span role="status" className="ml-2">{status}</span>}
        </p>
      )}

      <div className="overflow-x-auto">
        <table aria-label="Mitigation windows" className="w-full min-w-[860px] text-left text-xs">
          <thead>
            <tr className="border-b border-[#dfe5dc] dark:border-[#2a3a30]">
              <th className="p-2">Window</th><th className="p-2">Description</th><th className="p-2">Starts</th><th className="p-2">Ends</th><th className="p-2">Created by</th>
              {canManage && <th className="p-2">Actions</th>}
            </tr>
          </thead>
          <tbody>
            {windows.length === 0 ? (
              <tr><td colSpan={canManage ? 6 : 5} className="p-3 text-center text-[#697469] dark:text-[#8fa991]">{loading ? "Loading mitigation windows..." : "No mitigation windows configured."}</td></tr>
            ) : windows.map(window => (
              <tr key={window.window_id} className="border-b border-[#edf1ea] dark:border-[#2a3a30]" data-testid={`mitigation-window-${window.window_id}`}>
                <td className="p-2 font-medium dark:text-[#e8ede9]">
                  {window.label}
                  <span className="ml-1.5 rounded bg-[#edf1ea] px-1.5 py-0.5 text-[10px] font-normal text-[#4d594f] dark:bg-[#22302a] dark:text-[#a8bbab]" data-testid={`kind-${window.window_id}`}>
                    {window.kind || "annotation"}
                  </span>
                </td>
                <td className="p-2 max-w-64">{window.description || "-"}</td>
                <td className="p-2 whitespace-nowrap">{formatDateTime(window.starts_at)}</td>
                <td className="p-2 whitespace-nowrap">{formatDateTime(window.ends_at)}</td>
                <td className="p-2">{window.created_by || "-"}</td>
                {canManage && (
                  <td className="p-2">
                    <button
                      type="button"
                      disabled={pendingDelete === window.window_id}
                      onClick={() => void removeWindow(window)}
                      className="rounded border border-[#dfe5dc] px-2 py-1 text-[#b42318] disabled:opacity-50 dark:border-[#2a3a30] dark:text-[#f87171]"
                      aria-label={`Delete mitigation window ${window.label}`}
                    >
                      {pendingDelete === window.window_id ? "Deleting..." : "Delete"}
                    </button>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
