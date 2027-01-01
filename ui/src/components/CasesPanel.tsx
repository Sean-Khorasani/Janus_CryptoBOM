import { useCallback, useEffect, useState, type FormEvent } from "react";

type SOCCase = {
  case_id: string;
  title: string;
  summary?: string;
  status: string;
  priority: string;
  queue: string;
  assignee?: string;
  due_at?: string;
  overdue: boolean;
  escalated_at?: string;
  escalation_count?: number;
  approval_decision?: string;
  approval_by?: string;
  approval_at?: string;
  approval_note?: string;
  merged_into_case_id?: string;
  merged_at?: string;
  finding_ids: string[];
  created_by?: string;
  updated_by?: string;
  created_at: string;
  updated_at: string;
};

const STATUS_OPTIONS = ["new", "triaged", "in_progress", "pending_approval", "resolved", "closed"];
const PRIORITY_OPTIONS = ["low", "medium", "high", "critical"];

function authHeaders(extra: Record<string, string> = {}) {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

function role() {
  return localStorage.getItem("janus_role") || "";
}

function toLocalInput(value?: string) {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  const pad = (part: number) => String(part).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function statusLabel(value: string) {
  return value.replace(/_/g, " ");
}

export function CasesPanel() {
  const [cases, setCases] = useState<SOCCase[]>([]);
  const [title, setTitle] = useState("");
  const [summary, setSummary] = useState("");
  const [status, setStatus] = useState("new");
  const [priority, setPriority] = useState("medium");
  const [queue, setQueue] = useState("triage");
  const [assignee, setAssignee] = useState("");
  const [dueAt, setDueAt] = useState("");
  const [findingIds, setFindingIds] = useState("");
  const [editingID, setEditingID] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [priorityFilter, setPriorityFilter] = useState("");
  const [loading, setLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [pendingUpdate, setPendingUpdate] = useState("");
  const [pendingDelete, setPendingDelete] = useState("");
  const [pendingApproval, setPendingApproval] = useState("");
  const [approvalNotes, setApprovalNotes] = useState<Record<string, string>>({});
  const [mergeSelection, setMergeSelection] = useState<Record<string, string>>({});
  const [pendingMerge, setPendingMerge] = useState("");
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const roleValue = role();
  const canManage = ["operator", "admin", "dev-admin"].includes(roleValue);
  const isAdmin = ["admin", "dev-admin"].includes(roleValue);
  const currentUser = localStorage.getItem("janus_user") || "";

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (statusFilter) params.set("status", statusFilter);
      if (priorityFilter) params.set("priority", priorityFilter);
      const query = params.toString();
      const res = await fetch(`/api/cases${query ? `?${query}` : ""}`, { headers: authHeaders() });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const rows = await res.json();
      setCases(Array.isArray(rows) ? rows : []);
    } catch {
      setCases([]);
    } finally {
      setLoading(false);
    }
  }, [priorityFilter, statusFilter]);

  useEffect(() => { void load(); }, [load]);

  const resetForm = () => {
    setTitle("");
    setSummary("");
    setStatus("new");
    setPriority("medium");
    setQueue("triage");
    setAssignee("");
    setDueAt("");
    setFindingIds("");
    setEditingID("");
  };

  const parseFindingIDs = () => findingIds
    .split(",")
    .map(value => value.trim())
    .filter(Boolean);

  const buildPayload = (nextStatus: string) => {
    const due = dueAt ? new Date(dueAt) : null;
    return {
      title: title.trim(),
      summary: summary.trim(),
      status: nextStatus,
      priority,
      queue: queue.trim(),
      assignee: assignee.trim(),
      due_at: due ? due.toISOString() : "",
      finding_ids: parseFindingIDs(),
    };
  };

  const saveCase = async (event: FormEvent) => {
    event.preventDefault();
    setNotice("");
    setError("");
    if (!title.trim()) {
      setError("Case title is required.");
      return;
    }
    if (!queue.trim()) {
      setError("Queue is required.");
      return;
    }
    if (dueAt && Number.isNaN(new Date(dueAt).getTime())) {
      setError("Due date must be a valid date/time.");
      return;
    }
    setSubmitting(true);
    try {
      const url = editingID ? `/api/cases/${encodeURIComponent(editingID)}` : "/api/cases";
      const res = await fetch(url, {
        method: editingID ? "PUT" : "POST",
        headers: authHeaders({ "content-type": "application/json" }),
        body: JSON.stringify(buildPayload(status)),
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
      const saved = await res.json() as SOCCase;
      setNotice(editingID ? `Case "${saved.title}" updated.` : `Case "${saved.title}" created.`);
      resetForm();
      await load();
    } catch (err) {
      setError(`Save failed: ${err instanceof Error ? err.message : "request failed"}`);
    } finally {
      setSubmitting(false);
    }
  };

  const startEdit = (entry: SOCCase) => {
    setNotice("");
    setError("");
    setEditingID(entry.case_id);
    setTitle(entry.title);
    setSummary(entry.summary || "");
    setStatus(entry.status);
    setPriority(entry.priority);
    setQueue(entry.queue);
    setAssignee(entry.assignee || "");
    setDueAt(toLocalInput(entry.due_at));
    setFindingIds((entry.finding_ids || []).join(", "));
  };

  const updateStatus = async (entry: SOCCase, nextStatus: string) => {
    setNotice("");
    setError("");
    setPendingUpdate(entry.case_id);
    try {
      const res = await fetch(`/api/cases/${encodeURIComponent(entry.case_id)}`, {
        method: "PUT",
        headers: authHeaders({ "content-type": "application/json" }),
        body: JSON.stringify({
          title: entry.title,
          summary: entry.summary || "",
          status: nextStatus,
          priority: entry.priority,
          queue: entry.queue,
          assignee: entry.assignee || "",
          due_at: entry.due_at || "",
          finding_ids: entry.finding_ids || [],
        }),
      });
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          const body = await res.json() as { error?: string };
          if (body?.error) detail = body.error;
        } catch { /* keep status */ }
        setError(`Status update failed: ${detail}`);
        return;
      }
      const saved = await res.json() as SOCCase;
      setCases(prev => prev.map(item => item.case_id === saved.case_id ? saved : item));
      setNotice(`Case "${saved.title}" marked ${statusLabel(saved.status)}.`);
    } catch (err) {
      setError(`Status update failed: ${err instanceof Error ? err.message : "request failed"}`);
    } finally {
      setPendingUpdate("");
    }
  };

  const decideCase = async (entry: SOCCase, decision: "approve" | "reject") => {
    setNotice("");
    setError("");
    setPendingApproval(entry.case_id);
    try {
      const res = await fetch(`/api/cases/${encodeURIComponent(entry.case_id)}/approval`, {
        method: "POST",
        headers: authHeaders({ "content-type": "application/json" }),
        body: JSON.stringify({ decision, note: (approvalNotes[entry.case_id] || "").trim() }),
      });
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          const body = await res.json() as { error?: string };
          if (body?.error) detail = body.error;
        } catch { /* keep status */ }
        setError(`Approval failed: ${detail}`);
        return;
      }
      const saved = await res.json() as SOCCase;
      setCases(prev => prev.map(item => item.case_id === saved.case_id ? saved : item));
      setApprovalNotes(prev => ({ ...prev, [entry.case_id]: "" }));
      setNotice(`Case "${saved.title}" ${decision === "approve" ? "approved" : "rejected"}.`);
    } catch (err) {
      setError(`Approval failed: ${err instanceof Error ? err.message : "request failed"}`);
    } finally {
      setPendingApproval("");
    }
  };

  const isTerminalCase = (status: string) => status === "resolved" || status === "closed";
  const mergeCandidates = (entry: SOCCase) => cases.filter(option =>
    option.case_id !== entry.case_id
    && !option.merged_into_case_id
    && !isTerminalCase(option.status)
  );

  const mergeCase = async (entry: SOCCase) => {
    const targetID = mergeSelection[entry.case_id] || "";
    if (!targetID) return;
    setNotice("");
    setError("");
    setPendingMerge(entry.case_id);
    const targetTitle = cases.find(option => option.case_id === targetID)?.title || targetID;
    try {
      const res = await fetch(`/api/cases/${encodeURIComponent(entry.case_id)}/merge`, {
        method: "POST",
        headers: authHeaders({ "content-type": "application/json" }),
        body: JSON.stringify({ target_case_id: targetID }),
      });
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          const body = await res.json() as { error?: string };
          if (body?.error) detail = body.error;
        } catch { /* keep status */ }
        setError(`Merge failed: ${detail}`);
        return;
      }
      setMergeSelection(prev => ({ ...prev, [entry.case_id]: "" }));
      await load();
      setNotice(`Case "${entry.title}" merged into "${targetTitle}".`);
    } catch (err) {
      setError(`Merge failed: ${err instanceof Error ? err.message : "request failed"}`);
    } finally {
      setPendingMerge("");
    }
  };

  const removeCase = async (entry: SOCCase) => {
    setNotice("");
    setError("");
    setPendingDelete(entry.case_id);
    try {
      const res = await fetch(`/api/cases/${encodeURIComponent(entry.case_id)}`, {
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
      setCases(prev => prev.filter(item => item.case_id !== entry.case_id));
      if (editingID === entry.case_id) resetForm();
      setNotice(`Case "${entry.title}" deleted.`);
    } catch (err) {
      setError(`Delete failed: ${err instanceof Error ? err.message : "request failed"}`);
    } finally {
      setPendingDelete("");
    }
  };

  return (
    <section className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]" aria-labelledby="soc-cases-title" data-testid="soc-cases">
      <div className="mb-4">
        <h2 id="soc-cases-title" className="text-base font-semibold dark:text-[#e8ede9]">SOC Cases</h2>
        <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">
          Triage security cases by queue, priority, assignee and SLA due time with linked findings.
        </p>
      </div>

      {notice && <p role="status" className="mb-3 rounded border border-[#cfe3d4] bg-[#eef7f0] px-3 py-2 text-xs text-[#287243] dark:border-[#2f6638] dark:bg-[#16281e] dark:text-[#4ade80]">{notice}</p>}
      {error && <p role="alert" className="mb-3 rounded border border-[#efb7a5] bg-[#fff4ee] px-3 py-2 text-xs text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">{error}</p>}

      {canManage ? (
        <form onSubmit={(event) => void saveCase(event)} className="mb-4 grid gap-3 rounded border border-[#edf1ea] p-3 text-xs dark:border-[#2a3a30] md:grid-cols-4" aria-label="SOC case form">
          <label className="md:col-span-2">
            Case title
            <input aria-label="Case title" required maxLength={200} value={title} onChange={event => setTitle(event.target.value)} placeholder="Investigate legacy RSA exposure" className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label>
            Priority
            <select aria-label="Case priority" value={priority} onChange={event => setPriority(event.target.value)} className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]">
              {PRIORITY_OPTIONS.map(option => <option key={option} value={option}>{option}</option>)}
            </select>
          </label>
          <label>
            Status
            <select aria-label="Case status" value={status} onChange={event => setStatus(event.target.value)} className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]">
              {STATUS_OPTIONS.map(option => <option key={option} value={option}>{statusLabel(option)}</option>)}
            </select>
          </label>
          <label>
            Queue
            <input aria-label="Case queue" required maxLength={64} value={queue} onChange={event => setQueue(event.target.value)} placeholder="triage" className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label>
            Assignee
            <input aria-label="Case assignee" maxLength={120} value={assignee} onChange={event => setAssignee(event.target.value)} placeholder="alice" className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label>
            Due at
            <input aria-label="Case due at" type="datetime-local" value={dueAt} onChange={event => setDueAt(event.target.value)} className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label>
            Finding IDs
            <input aria-label="Case finding IDs" value={findingIds} onChange={event => setFindingIds(event.target.value)} placeholder="f-1, f-2" className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label className="md:col-span-4">
            Summary
            <input aria-label="Case summary" maxLength={2000} value={summary} onChange={event => setSummary(event.target.value)} placeholder="Optional context and next steps" className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <div className="flex flex-wrap items-center gap-2 md:col-span-4">
            <button type="submit" disabled={submitting} className="rounded bg-[#17211c] px-3 py-2 font-semibold text-white disabled:opacity-50 dark:bg-[#2a3a32]">
              {submitting ? "Saving..." : editingID ? "Update case" : "Create case"}
            </button>
            {editingID && (
              <button type="button" onClick={resetForm} className="rounded border border-[#dfe5dc] px-3 py-2 font-medium text-[#4d594f] dark:border-[#2a3a30] dark:text-[#a8bbab]">
                Cancel edit
              </button>
            )}
            {editingID && <span className="text-[11px] text-[#697469] dark:text-[#8fa991]">Editing case {editingID}</span>}
          </div>
        </form>
      ) : (
        <p className="mb-4 rounded border border-[#edf1ea] p-3 text-xs text-[#697469] dark:border-[#2a3a30] dark:text-[#8fa991]">
          Operator or admin role is required to create, update or delete cases.
        </p>
      )}

      <div className="mb-3 flex flex-wrap items-end gap-3 text-xs">
        <label>
          Filter status
          <select aria-label="Filter cases by status" value={statusFilter} onChange={event => setStatusFilter(event.target.value)} className="ml-2 rounded border border-[#dfe5dc] px-2 py-1 dark:border-[#2a3a30] dark:bg-[#0d1210]">
            <option value="">All statuses</option>
            {STATUS_OPTIONS.map(option => <option key={option} value={option}>{statusLabel(option)}</option>)}
          </select>
        </label>
        <label>
          Filter priority
          <select aria-label="Filter cases by priority" value={priorityFilter} onChange={event => setPriorityFilter(event.target.value)} className="ml-2 rounded border border-[#dfe5dc] px-2 py-1 dark:border-[#2a3a30] dark:bg-[#0d1210]">
            <option value="">All priorities</option>
            {PRIORITY_OPTIONS.map(option => <option key={option} value={option}>{option}</option>)}
          </select>
        </label>
      </div>

      <div className="overflow-x-auto">
        <table aria-label="SOC cases" className="w-full min-w-[1000px] text-left text-xs">
          <thead>
            <tr className="border-b border-[#dfe5dc] dark:border-[#2a3a30]">
              <th className="p-2">Case</th><th className="p-2">Priority</th><th className="p-2">Status</th><th className="p-2">Queue</th>
              <th className="p-2">Assignee</th><th className="p-2">Due</th><th className="p-2">Findings</th>
              {canManage && <th className="p-2">Actions</th>}
            </tr>
          </thead>
          <tbody>
            {cases.length === 0 ? (
              <tr><td colSpan={canManage ? 8 : 7} className="p-3 text-center text-[#697469] dark:text-[#8fa991]">{loading ? "Loading cases..." : "No cases."}</td></tr>
            ) : cases.map(entry => (
              <tr key={entry.case_id} className="border-b border-[#edf1ea] align-top dark:border-[#2a3a30]" data-testid={`case-${entry.case_id}`}>
                <td className="p-2 max-w-72">
                  <div className="font-medium dark:text-[#e8ede9]">{entry.title}</div>
                  {entry.summary && <div className="mt-0.5 text-[11px] text-[#697469] dark:text-[#8fa991]">{entry.summary}</div>}
                  {entry.approval_decision && (
                    <div className="mt-0.5 text-[11px] text-[#4d594f] dark:text-[#a8bbab]">
                      {entry.approval_decision === "approved" ? "Approved" : "Rejected"}
                      {entry.approval_by ? ` by ${entry.approval_by}` : ""}
                      {entry.approval_note ? ` — ${entry.approval_note}` : ""}
                    </div>
                  )}
                  {entry.merged_into_case_id && (
                    <div className="mt-0.5 text-[11px] text-[#697469] dark:text-[#8fa991]">
                      Merged into {cases.find(option => option.case_id === entry.merged_into_case_id)?.title || entry.merged_into_case_id}
                    </div>
                  )}
                </td>
                <td className="p-2">{entry.priority}</td>
                <td className="p-2">
                  {canManage ? (
                    <select
                      aria-label={`Case status for ${entry.title}`}
                      value={entry.status}
                      disabled={pendingUpdate === entry.case_id || pendingDelete === entry.case_id}
                      onChange={event => void updateStatus(entry, event.target.value)}
                      className="rounded border border-[#dfe5dc] px-2 py-1 dark:border-[#2a3a30] dark:bg-[#0d1210]"
                    >
                      {STATUS_OPTIONS.map(option => <option key={option} value={option}>{statusLabel(option)}</option>)}
                    </select>
                  ) : statusLabel(entry.status)}
                </td>
                <td className="p-2">{entry.queue}</td>
                <td className="p-2">{entry.assignee || "-"}</td>
                <td className="p-2 whitespace-nowrap">
                  {entry.due_at ? new Date(entry.due_at).toLocaleString() : "-"}
                  {entry.overdue && <span className="ml-1 rounded bg-[#fff4ee] px-1.5 py-0.5 text-[10px] font-semibold text-[#b42318] dark:bg-[#2a1512] dark:text-[#f87171]">Overdue</span>}
                  {(entry.escalation_count ?? 0) > 0 && (
                    <span
                      className="ml-1 rounded bg-[#fff7e6] px-1.5 py-0.5 text-[10px] font-semibold text-[#9a5b00] dark:bg-[#2a2112] dark:text-[#fbbf24]"
                      title={entry.escalated_at ? `Last escalated ${new Date(entry.escalated_at).toLocaleString()}` : undefined}
                    >
                      Escalated {entry.escalation_count}x
                    </span>
                  )}
                </td>
                <td className="p-2" data-testid={`case-findings-${entry.case_id}`}>{entry.finding_ids?.length ?? 0}</td>
                {canManage && (
                  <td className="p-2">
                    <div className="flex flex-col gap-1.5">
                      <div className="flex gap-1.5">
                        <button type="button" onClick={() => startEdit(entry)} aria-label={`Edit case ${entry.title}`} className="rounded border border-[#dfe5dc] px-2 py-1 font-medium dark:border-[#2a3a30]">
                          Edit
                        </button>
                        <button
                          type="button"
                          disabled={pendingDelete === entry.case_id || pendingUpdate === entry.case_id || pendingApproval === entry.case_id}
                          onClick={() => void removeCase(entry)}
                          aria-label={`Delete case ${entry.title}`}
                          className="rounded border border-[#dfe5dc] px-2 py-1 text-[#b42318] disabled:opacity-50 dark:border-[#2a3a30] dark:text-[#f87171]"
                        >
                          {pendingDelete === entry.case_id ? "Deleting..." : "Delete"}
                        </button>
                      </div>
                      {isAdmin && entry.status === "pending_approval" && (
                        entry.created_by && entry.created_by === currentUser ? (
                          <span className="text-[10px] text-[#697469] dark:text-[#8fa991]">Awaiting another admin</span>
                        ) : (
                          <div className="space-y-1 rounded border border-[#edf1ea] p-1.5 dark:border-[#2a3a30]">
                            <input
                              aria-label={`Approval note for ${entry.title}`}
                              maxLength={500}
                              value={approvalNotes[entry.case_id] || ""}
                              onChange={event => setApprovalNotes(prev => ({ ...prev, [entry.case_id]: event.target.value }))}
                              placeholder="Optional approval note"
                              className="w-full rounded border border-[#dfe5dc] px-1.5 py-0.5 text-[11px] dark:border-[#2a3a30] dark:bg-[#0d1210]"
                            />
                            <div className="flex gap-1.5">
                              <button
                                type="button"
                                disabled={pendingApproval === entry.case_id || pendingDelete === entry.case_id || pendingUpdate === entry.case_id}
                                onClick={() => void decideCase(entry, "approve")}
                                aria-label={`Approve case ${entry.title}`}
                                className="rounded bg-[#17211c] px-2 py-1 text-[11px] font-medium text-white disabled:opacity-50 dark:bg-[#2a3a32]"
                              >
                                Approve
                              </button>
                              <button
                                type="button"
                                disabled={pendingApproval === entry.case_id || pendingDelete === entry.case_id || pendingUpdate === entry.case_id}
                                onClick={() => void decideCase(entry, "reject")}
                                aria-label={`Reject case ${entry.title}`}
                                className="rounded border border-[#efb7a5] px-2 py-1 text-[11px] font-medium text-[#8b2d16] disabled:opacity-50 dark:border-[#5a2a22] dark:text-[#f87171]"
                              >
                                Reject
                              </button>
                            </div>
                          </div>
                        )
                      )}
                      {!entry.merged_into_case_id && !isTerminalCase(entry.status) && mergeCandidates(entry).length > 0 && (
                        <div className="flex gap-1">
                          <select
                            aria-label={`Merge target for ${entry.title}`}
                            value={mergeSelection[entry.case_id] || ""}
                            disabled={pendingMerge === entry.case_id}
                            onChange={event => setMergeSelection(prev => ({ ...prev, [entry.case_id]: event.target.value }))}
                            className="min-w-0 flex-1 rounded border border-[#dfe5dc] px-1.5 py-1 text-[11px] dark:border-[#2a3a30] dark:bg-[#0d1210]"
                          >
                            <option value="">Merge into...</option>
                            {mergeCandidates(entry).map(option => (
                              <option key={option.case_id} value={option.case_id}>{option.title}</option>
                            ))}
                          </select>
                          <button
                            type="button"
                            disabled={!mergeSelection[entry.case_id] || pendingMerge === entry.case_id}
                            onClick={() => void mergeCase(entry)}
                            aria-label={`Merge case ${entry.title}`}
                            className="rounded border border-[#dfe5dc] px-2 py-1 text-[11px] font-medium disabled:opacity-50 dark:border-[#2a3a30]"
                          >
                            {pendingMerge === entry.case_id ? "Merging..." : "Merge"}
                          </button>
                        </div>
                      )}
                    </div>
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
