import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useFormat } from "../i18n";

type CaseEvidence = {
  evidence_id: string;
  case_id: string;
  kind: string;
  label?: string;
  content: string;
  created_by?: string;
  created_at: string;
};

type CaseTicketLink = {
  link_id: string;
  case_id: string;
  provider: string;
  route_id: string;
  external_key: string;
  external_url?: string;
  external_status?: string;
  external_status_category?: string;
  last_sync_error?: string;
  last_synced_at?: string;
  created_by?: string;
  created_at: string;
  updated_at: string;
};

type TicketRouteOption = {
  route_id: string;
  name: string;
  channel: string;
};

type CaseSLAPolicy = {
  priority: string;
  resolution_hours: number;
  escalation_cooldown_minutes: number;
  configured: boolean;
  updated_by?: string;
  updated_at?: string;
};

type CaseComment = {
  comment_id: string;
  case_id: string;
  actor: string;
  body: string;
  mentions: string[];
  created_at: string;
};

type CaseWatcher = {
  case_id: string;
  username: string;
  created_by?: string;
  created_at: string;
};

type CaseAssignmentRule = {
  queue: string;
  assignees: string[];
  updated_by?: string;
  updated_at?: string;
};

type CaseApproval = {
  approver: string;
  decision: string;
  note?: string;
  created_at: string;
};

type CaseApprovalPolicy = {
  required_approvals: number;
  configured: boolean;
  updated_by?: string;
  updated_at?: string;
};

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
  approval_count?: number;
  approval_required?: number;
  approvals?: CaseApproval[];
  merged_into_case_id?: string;
  merged_at?: string;
  finding_ids: string[];
  created_by?: string;
  updated_by?: string;
  created_at: string;
  updated_at: string;
  etag?: string;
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

function newIdempotencyKey() {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `idem-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 12)}`;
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

const CASES_PAGE_SIZE = 25;

export function CasesPanel() {
  const { formatDateTime } = useFormat();
  const [cases, setCases] = useState<SOCCase[]>([]);
  const [totalCases, setTotalCases] = useState(0);
  const [pageOffset, setPageOffset] = useState(0);
  const [title, setTitle] = useState("");
  const [summary, setSummary] = useState("");
  const [status, setStatus] = useState("new");
  const [priority, setPriority] = useState("medium");
  const [queue, setQueue] = useState("triage");
  const [assignee, setAssignee] = useState("");
  const [dueAt, setDueAt] = useState("");
  const [findingIds, setFindingIds] = useState("");
  const [editingID, setEditingID] = useState("");
  const [editingETag, setEditingETag] = useState("");
  const [createIdempotencyKey, setCreateIdempotencyKey] = useState(() => newIdempotencyKey());
  const [statusFilter, setStatusFilter] = useState("");
  const [priorityFilter, setPriorityFilter] = useState("");
  const [viewMode, setViewMode] = useState<"table" | "kanban">("table");
  const [selectedCaseIDs, setSelectedCaseIDs] = useState<string[]>([]);
  const [bulkStatus, setBulkStatus] = useState("");
  const [bulkPriority, setBulkPriority] = useState("");
  const [bulkAssignee, setBulkAssignee] = useState("");
  const [bulkClearAssignee, setBulkClearAssignee] = useState(false);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [draggingCaseID, setDraggingCaseID] = useState("");
  const [loading, setLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [pendingUpdate, setPendingUpdate] = useState("");
  const [pendingDelete, setPendingDelete] = useState("");
  const [pendingApproval, setPendingApproval] = useState("");
  const [approvalNotes, setApprovalNotes] = useState<Record<string, string>>({});
  const [mergeSelection, setMergeSelection] = useState<Record<string, string>>({});
  const [pendingMerge, setPendingMerge] = useState("");
  const [evidenceCase, setEvidenceCase] = useState<SOCCase | null>(null);
  const [evidenceRows, setEvidenceRows] = useState<CaseEvidence[]>([]);
  const [evidenceLoading, setEvidenceLoading] = useState(false);
  const [evidenceKind, setEvidenceKind] = useState("note");
  const [evidenceLabel, setEvidenceLabel] = useState("");
  const [evidenceContent, setEvidenceContent] = useState("");
  const [evidenceBusy, setEvidenceBusy] = useState(false);
  const [pendingEvidence, setPendingEvidence] = useState("");
  const [evidenceStatus, setEvidenceStatus] = useState("");
  const [evidenceError, setEvidenceError] = useState("");
  const [ticketCase, setTicketCase] = useState<SOCCase | null>(null);
  const [ticketLinks, setTicketLinks] = useState<CaseTicketLink[]>([]);
  const [ticketRoutes, setTicketRoutes] = useState<TicketRouteOption[]>([]);
  const [ticketLoading, setTicketLoading] = useState(false);
  const [ticketRouteID, setTicketRouteID] = useState("");
  const [ticketExternalKey, setTicketExternalKey] = useState("");
  const [ticketBusy, setTicketBusy] = useState(false);
  const [pendingTicket, setPendingTicket] = useState("");
  const [ticketStatusMsg, setTicketStatusMsg] = useState("");
  const [ticketError, setTicketError] = useState("");
  const [slaPolicies, setSlaPolicies] = useState<CaseSLAPolicy[]>([]);
  const [slaEdits, setSlaEdits] = useState<Record<string, { resolution_hours: string; escalation_cooldown_minutes: string }>>({});
  const [slaStatus, setSlaStatus] = useState("");
  const [slaError, setSlaError] = useState("");
  const [pendingSla, setPendingSla] = useState("");
  const [approvalPolicy, setApprovalPolicy] = useState<CaseApprovalPolicy>({ required_approvals: 1, configured: false });
  const [approvalEdit, setApprovalEdit] = useState("1");
  const [approvalPolicyStatus, setApprovalPolicyStatus] = useState("");
  const [approvalPolicyError, setApprovalPolicyError] = useState("");
  const [pendingApprovalPolicy, setPendingApprovalPolicy] = useState(false);
  const [assignmentRules, setAssignmentRules] = useState<CaseAssignmentRule[]>([]);
  const [ruleQueue, setRuleQueue] = useState("");
  const [ruleAssignees, setRuleAssignees] = useState("");
  const [ruleStatus, setRuleStatus] = useState("");
  const [ruleError, setRuleError] = useState("");
  const [pendingRule, setPendingRule] = useState("");
  const [pendingAutoAssign, setPendingAutoAssign] = useState("");
  const [discussionCase, setDiscussionCase] = useState<SOCCase | null>(null);
  const [discussionComments, setDiscussionComments] = useState<CaseComment[]>([]);
  const [discussionWatchers, setDiscussionWatchers] = useState<CaseWatcher[]>([]);
  const [discussionLoading, setDiscussionLoading] = useState(false);
  const [discussionBody, setDiscussionBody] = useState("");
  const [watcherUsername, setWatcherUsername] = useState("");
  const [discussionBusy, setDiscussionBusy] = useState(false);
  const [pendingWatcher, setPendingWatcher] = useState("");
  const [discussionStatus, setDiscussionStatus] = useState("");
  const [discussionError, setDiscussionError] = useState("");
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
      params.set("limit", String(CASES_PAGE_SIZE));
      params.set("offset", String(pageOffset));
      const res = await fetch(`/api/cases?${params.toString()}`, { headers: authHeaders() });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const rows = await res.json();
      const nextCases: SOCCase[] = Array.isArray(rows) ? rows : [];
      const totalHeader = Number(res.headers.get("X-Total-Count"));
      const total = Number.isFinite(totalHeader) && res.headers.get("X-Total-Count") !== null && res.headers.get("X-Total-Count") !== ""
        ? totalHeader
        : nextCases.length;
      if (nextCases.length === 0 && pageOffset > 0 && total > 0) {
        setPageOffset(Math.max(0, pageOffset - CASES_PAGE_SIZE));
        return;
      }
      setTotalCases(total);
      setCases(nextCases);
      setSelectedCaseIDs(prev => prev.filter(id => nextCases.some(row => row.case_id === id)));
    } catch {
      setCases([]);
      setTotalCases(0);
      setSelectedCaseIDs([]);
    } finally {
      setLoading(false);
    }
  }, [pageOffset, priorityFilter, statusFilter]);

  const clearBulkFields = () => {
    setBulkStatus("");
    setBulkPriority("");
    setBulkAssignee("");
    setBulkClearAssignee(false);
  };

  const toggleCaseSelection = (caseID: string) => {
    setSelectedCaseIDs(prev => prev.includes(caseID) ? prev.filter(id => id !== caseID) : [...prev, caseID]);
  };

  const toggleSelectAllCases = () => {
    setSelectedCaseIDs(prev => {
      const allSelected = cases.length > 0 && cases.every(entry => prev.includes(entry.case_id));
      return allSelected ? [] : cases.map(entry => entry.case_id);
    });
  };

  const bulkUpdateSelectedCases = async () => {
    if (selectedCaseIDs.length === 0) return;
    const patch: { status?: string; priority?: string; assignee?: string } = {};
    if (bulkStatus) patch.status = bulkStatus;
    if (bulkPriority) patch.priority = bulkPriority;
    if (bulkClearAssignee) patch.assignee = "";
    else if (bulkAssignee.trim()) patch.assignee = bulkAssignee.trim();
    if (Object.keys(patch).length === 0) {
      setError("Choose a status, priority or assignee for the bulk update.");
      return;
    }
    setNotice("");
    setError("");
    setBulkBusy(true);
    try {
      const res = await fetch("/api/cases/bulk-update", {
        method: "POST",
        headers: authHeaders({ "content-type": "application/json" }),
        body: JSON.stringify({ case_ids: selectedCaseIDs, ...patch }),
      });
      const body = await res.json().catch(() => ({})) as { error?: string; updated?: number };
      if (!res.ok) {
        if (res.status === 404) await load();
        setError(`Bulk update failed: ${body.error || `HTTP ${res.status}`}`);
        return;
      }
      const count = body.updated ?? selectedCaseIDs.length;
      setSelectedCaseIDs([]);
      clearBulkFields();
      await load();
      setNotice(`Bulk updated ${count} case${count === 1 ? "" : "s"}.`);
    } catch (err) {
      setError(`Bulk update failed: ${err instanceof Error ? err.message : "request failed"}`);
    } finally {
      setBulkBusy(false);
    }
  };

  useEffect(() => { void load(); }, [load]);

  const loadSlaPolicies = useCallback(async () => {
    try {
      const res = await fetch("/api/cases/sla-policies", { headers: authHeaders() });
      if (!res.ok) return;
      const data = await res.json() as CaseSLAPolicy[];
      const rows = Array.isArray(data) ? data : [];
      setSlaPolicies(rows);
      const next: Record<string, { resolution_hours: string; escalation_cooldown_minutes: string }> = {};
      for (const row of rows) {
        next[row.priority] = {
          resolution_hours: row.resolution_hours ? String(row.resolution_hours) : "",
          escalation_cooldown_minutes: String(row.escalation_cooldown_minutes ?? 240)
        };
      }
      setSlaEdits(next);
    } catch {
      setSlaPolicies([]);
    }
  }, []);

  useEffect(() => { void loadSlaPolicies(); }, [loadSlaPolicies]);

  const loadApprovalPolicy = useCallback(async () => {
    try {
      const res = await fetch("/api/cases/approval-policy", { headers: authHeaders() });
      if (!res.ok) return;
      const data = await res.json() as unknown;
      if (!data || Array.isArray(data) || typeof data !== "object") {
        setApprovalPolicy({ required_approvals: 1, configured: false });
        setApprovalEdit("1");
        return;
      }
      const raw = data as Partial<CaseApprovalPolicy>;
      const required = Number(raw.required_approvals) > 0 ? Number(raw.required_approvals) : 1;
      setApprovalPolicy({
        required_approvals: required,
        configured: Boolean(raw.configured),
        updated_by: raw.updated_by,
        updated_at: raw.updated_at
      });
      setApprovalEdit(String(required));
    } catch {
      setApprovalPolicy({ required_approvals: 1, configured: false });
      setApprovalEdit("1");
    }
  }, []);

  useEffect(() => { void loadApprovalPolicy(); }, [loadApprovalPolicy]);

  const saveApprovalPolicy = async () => {
    setApprovalPolicyStatus("");
    setApprovalPolicyError("");
    setPendingApprovalPolicy(true);
    try {
      const res = await fetch("/api/cases/approval-policy", {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ required_approvals: Number(approvalEdit || 0) })
      });
      const body = await res.json().catch(() => ({})) as { error?: string; required_approvals?: number; configured?: boolean; updated_by?: string; updated_at?: string };
      if (!res.ok) throw new Error(body.error || `HTTP ${res.status}`);
      const required = Number(body.required_approvals) > 0 ? Number(body.required_approvals) : Number(approvalEdit || 1);
      setApprovalPolicy({
        required_approvals: required,
        configured: body.configured ?? true,
        updated_by: body.updated_by,
        updated_at: body.updated_at
      });
      setApprovalEdit(String(required));
      setApprovalPolicyStatus("Approval policy saved.");
      await load();
    } catch (err) {
      setApprovalPolicyError(err instanceof Error ? err.message : "Approval policy save failed");
    } finally {
      setPendingApprovalPolicy(false);
    }
  };

  const loadAssignmentRules = useCallback(async () => {
    try {
      const res = await fetch("/api/cases/assignment-rules", { headers: authHeaders() });
      if (!res.ok) return;
      const data = await res.json() as CaseAssignmentRule[] | unknown;
      setAssignmentRules(Array.isArray(data) ? data : []);
    } catch {
      setAssignmentRules([]);
    }
  }, []);

  useEffect(() => { void loadAssignmentRules(); }, [loadAssignmentRules]);

  const saveAssignmentRule = async (event: FormEvent) => {
    event.preventDefault();
    setRuleStatus("");
    setRuleError("");
    const queue = ruleQueue.trim();
    const assignees = Array.from(new Set(ruleAssignees.split(",").map(name => name.trim()).filter(Boolean)));
    if (!queue) {
      setRuleError("Queue is required.");
      return;
    }
    if (assignees.length === 0) {
      setRuleError("At least one assignee is required.");
      return;
    }
    setPendingRule(queue);
    try {
      const res = await fetch(`/api/cases/assignment-rules/${encodeURIComponent(queue)}`, {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ assignees })
      });
      const body = await res.json().catch(() => ({})) as { error?: string };
      if (!res.ok) throw new Error(body.error || `HTTP ${res.status}`);
      setRuleQueue("");
      setRuleAssignees("");
      setRuleStatus(`Assignment rule saved for ${queue}.`);
      await loadAssignmentRules();
    } catch (err) {
      setRuleError(err instanceof Error ? err.message : "Assignment rule save failed");
    } finally {
      setPendingRule("");
    }
  };

  const deleteAssignmentRule = async (queue: string) => {
    setRuleStatus("");
    setRuleError("");
    setPendingRule(queue);
    try {
      const res = await fetch(`/api/cases/assignment-rules/${encodeURIComponent(queue)}`, {
        method: "DELETE",
        headers: authHeaders()
      });
      const body = await res.json().catch(() => ({})) as { error?: string };
      if (!res.ok) throw new Error(body.error || `HTTP ${res.status}`);
      setRuleStatus(`Assignment rule removed for ${queue}.`);
      await loadAssignmentRules();
    } catch (err) {
      setRuleError(err instanceof Error ? err.message : "Assignment rule delete failed");
    } finally {
      setPendingRule("");
    }
  };

  const autoAssignCase = async (entry: SOCCase) => {
    setNotice("");
    setError("");
    setPendingAutoAssign(entry.case_id);
    try {
      const res = await fetch(`/api/cases/${encodeURIComponent(entry.case_id)}/auto-assign`, {
        method: "POST",
        headers: authHeaders()
      });
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          const body = await res.json() as { error?: string };
          if (body?.error) detail = body.error;
        } catch { /* keep status */ }
        setError(`Auto-assign failed: ${detail}`);
        return;
      }
      const saved = await res.json() as SOCCase;
      setCases(prev => prev.map(item => item.case_id === saved.case_id ? saved : item));
      setNotice(`Case "${saved.title}" assigned to ${saved.assignee}.`);
    } catch (err) {
      setError(`Auto-assign failed: ${err instanceof Error ? err.message : "request failed"}`);
    } finally {
      setPendingAutoAssign("");
    }
  };

  const resetApprovalPolicy = async () => {
    setApprovalPolicyStatus("");
    setApprovalPolicyError("");
    setPendingApprovalPolicy(true);
    try {
      const res = await fetch("/api/cases/approval-policy", {
        method: "DELETE",
        headers: authHeaders()
      });
      const body = await res.json().catch(() => ({})) as { error?: string };
      if (!res.ok) throw new Error(body.error || `HTTP ${res.status}`);
      setApprovalPolicy({ required_approvals: 1, configured: false });
      setApprovalEdit("1");
      setApprovalPolicyStatus("Approval policy reset to default.");
      await load();
    } catch (err) {
      setApprovalPolicyError(err instanceof Error ? err.message : "Approval policy reset failed");
    } finally {
      setPendingApprovalPolicy(false);
    }
  };

  const saveSlaPolicy = async (priority: string) => {
    setSlaStatus("");
    setSlaError("");
    setPendingSla(priority);
    try {
      const edit = slaEdits[priority];
      const res = await fetch(`/api/cases/sla-policies/${encodeURIComponent(priority)}`, {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          resolution_hours: Number(edit?.resolution_hours || 0),
          escalation_cooldown_minutes: Number(edit?.escalation_cooldown_minutes || 0)
        })
      });
      const body = await res.json().catch(() => ({})) as { error?: string };
      if (!res.ok) throw new Error(body.error || `HTTP ${res.status}`);
      setSlaStatus(`SLA policy saved for ${priority}.`);
      await loadSlaPolicies();
    } catch (err) {
      setSlaError(err instanceof Error ? err.message : "SLA policy save failed");
    } finally {
      setPendingSla("");
    }
  };

  const resetSlaPolicy = async (priority: string) => {
    setSlaStatus("");
    setSlaError("");
    setPendingSla(priority);
    try {
      const res = await fetch(`/api/cases/sla-policies/${encodeURIComponent(priority)}`, {
        method: "DELETE",
        headers: authHeaders()
      });
      const body = await res.json().catch(() => ({})) as { error?: string };
      if (!res.ok) throw new Error(body.error || `HTTP ${res.status}`);
      setSlaStatus(`SLA policy reset for ${priority}.`);
      await loadSlaPolicies();
    } catch (err) {
      setSlaError(err instanceof Error ? err.message : "SLA policy reset failed");
    } finally {
      setPendingSla("");
    }
  };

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
    setEditingETag("");
    setCreateIdempotencyKey(newIdempotencyKey());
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
      const extraHeaders: Record<string, string> = { "content-type": "application/json" };
      if (!editingID) {
        extraHeaders["Idempotency-Key"] = createIdempotencyKey;
      } else if (editingETag) {
        extraHeaders["If-Match"] = editingETag;
      }
      const res = await fetch(url, {
        method: editingID ? "PUT" : "POST",
        headers: authHeaders(extraHeaders),
        body: JSON.stringify(buildPayload(status)),
      });
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          const body = await res.json() as { error?: string };
          if (body?.error) detail = body.error;
        } catch { /* keep status */ }
        if (res.status === 412) {
          detail = `${detail} (case changed elsewhere; latest cases reloaded)`;
          await load();
        }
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
    setEditingETag(entry.etag || "");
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
        headers: authHeaders({
          "content-type": "application/json",
          ...(entry.etag ? { "If-Match": entry.etag } : {}),
        }),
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
        if (res.status === 412) {
          detail = `${detail} (case changed elsewhere; latest cases reloaded)`;
          await load();
        }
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
      setNotice(decision === "approve" && saved.status === "pending_approval"
        ? `Approval recorded for "${saved.title}" (${saved.approval_count ?? 0} of ${saved.approval_required ?? 1}).`
        : `Case "${saved.title}" ${decision === "approve" ? "approved" : "rejected"}.`);
    } catch (err) {
      setError(`Approval failed: ${err instanceof Error ? err.message : "request failed"}`);
    } finally {
      setPendingApproval("");
    }
  };

  const loadWatchers = async (caseID: string) => {
    const res = await fetch(`/api/cases/${encodeURIComponent(caseID)}/watchers`, { headers: authHeaders() });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const rows = await res.json();
    setDiscussionWatchers(Array.isArray(rows) ? rows : []);
  };

  const loadDiscussion = async (caseID: string) => {
    const [commentsRes, watchersRes] = await Promise.all([
      fetch(`/api/cases/${encodeURIComponent(caseID)}/comments`, { headers: authHeaders() }),
      fetch(`/api/cases/${encodeURIComponent(caseID)}/watchers`, { headers: authHeaders() }),
    ]);
    if (!commentsRes.ok) throw new Error(`HTTP ${commentsRes.status}`);
    if (!watchersRes.ok) throw new Error(`HTTP ${watchersRes.status}`);
    const commentsRows = await commentsRes.json();
    const watcherRows = await watchersRes.json();
    setDiscussionComments(Array.isArray(commentsRows) ? commentsRows : []);
    setDiscussionWatchers(Array.isArray(watcherRows) ? watcherRows : []);
  };

  const openDiscussion = async (entry: SOCCase) => {
    setDiscussionStatus("");
    setDiscussionError("");
    setDiscussionBody("");
    setWatcherUsername(currentUser);
    setDiscussionCase(entry);
    setDiscussionLoading(true);
    try {
      await loadDiscussion(entry.case_id);
    } catch (err) {
      setDiscussionComments([]);
      setDiscussionWatchers([]);
      setDiscussionError(err instanceof Error ? err.message : "Could not load case discussion");
    } finally {
      setDiscussionLoading(false);
    }
  };

  const addComment = async (event: FormEvent) => {
    event.preventDefault();
    if (!discussionCase) return;
    setDiscussionStatus("");
    setDiscussionError("");
    const body = discussionBody.trim();
    if (!body) {
      setDiscussionError("Comment is required.");
      return;
    }
    setDiscussionBusy(true);
    try {
      const res = await fetch(`/api/cases/${encodeURIComponent(discussionCase.case_id)}/comments`, {
        method: "POST",
        headers: authHeaders({ "content-type": "application/json" }),
        body: JSON.stringify({ body })
      });
      const payload = await res.json().catch(() => ({})) as CaseComment & { error?: string };
      if (!res.ok) throw new Error(payload.error || `HTTP ${res.status}`);
      setDiscussionComments(prev => [...prev, payload]);
      setDiscussionBody("");
      setDiscussionStatus((payload.mentions?.length ?? 0) > 0
        ? `Comment added (mentions: ${payload.mentions.map(name => `@${name}`).join(", ")}).`
        : "Comment added.");
    } catch (err) {
      setDiscussionError(err instanceof Error ? err.message : "Add comment failed");
    } finally {
      setDiscussionBusy(false);
    }
  };

  const addWatcher = async (event: FormEvent) => {
    event.preventDefault();
    if (!discussionCase) return;
    setDiscussionStatus("");
    setDiscussionError("");
    const username = watcherUsername.trim() || currentUser;
    setPendingWatcher("__add");
    try {
      const res = await fetch(`/api/cases/${encodeURIComponent(discussionCase.case_id)}/watchers`, {
        method: "POST",
        headers: authHeaders({ "content-type": "application/json" }),
        body: JSON.stringify(username ? { username } : {})
      });
      const payload = await res.json().catch(() => ({})) as { error?: string; username?: string; added?: boolean };
      if (!res.ok) throw new Error(payload.error || `HTTP ${res.status}`);
      await loadWatchers(discussionCase.case_id);
      const savedName = payload.username || username || currentUser;
      setDiscussionStatus(payload.added ? `Watcher ${savedName} added.` : `${savedName} is already watching this case.`);
    } catch (err) {
      setDiscussionError(err instanceof Error ? err.message : "Add watcher failed");
    } finally {
      setPendingWatcher("");
    }
  };

  const removeWatcher = async (username: string) => {
    if (!discussionCase) return;
    setDiscussionStatus("");
    setDiscussionError("");
    setPendingWatcher(username);
    try {
      const res = await fetch(`/api/cases/${encodeURIComponent(discussionCase.case_id)}/watchers?username=${encodeURIComponent(username)}`, {
        method: "DELETE",
        headers: authHeaders()
      });
      const payload = await res.json().catch(() => ({})) as { error?: string };
      if (!res.ok) throw new Error(payload.error || `HTTP ${res.status}`);
      setDiscussionWatchers(prev => prev.filter(watcher => watcher.username !== username));
      setDiscussionStatus(`Watcher ${username} removed.`);
    } catch (err) {
      setDiscussionError(err instanceof Error ? err.message : "Remove watcher failed");
    } finally {
      setPendingWatcher("");
    }
  };

  const loadEvidence = async (caseID: string) => {
    setEvidenceLoading(true);
    try {
      const res = await fetch(`/api/cases/${encodeURIComponent(caseID)}/evidence`, { headers: authHeaders() });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const rows = await res.json();
      setEvidenceRows(Array.isArray(rows) ? rows : []);
    } catch {
      setEvidenceRows([]);
    } finally {
      setEvidenceLoading(false);
    }
  };

  const openEvidence = async (entry: SOCCase) => {
    setEvidenceStatus("");
    setEvidenceError("");
    setEvidenceCase(entry);
    setEvidenceKind("note");
    setEvidenceLabel("");
    setEvidenceContent("");
    await loadEvidence(entry.case_id);
  };

  const addEvidence = async (event: FormEvent) => {
    event.preventDefault();
    if (!evidenceCase) return;
    setEvidenceStatus("");
    setEvidenceError("");
    if (!evidenceContent.trim()) {
      setEvidenceError(evidenceKind === "link" ? "Link URL is required." : "Note content is required.");
      return;
    }
    setEvidenceBusy(true);
    try {
      const res = await fetch(`/api/cases/${encodeURIComponent(evidenceCase.case_id)}/evidence`, {
        method: "POST",
        headers: authHeaders({ "content-type": "application/json" }),
        body: JSON.stringify({
          kind: evidenceKind,
          label: evidenceLabel.trim(),
          content: evidenceContent.trim(),
        }),
      });
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          const body = await res.json() as { error?: string };
          if (body?.error) detail = body.error;
        } catch { /* keep status */ }
        setEvidenceError(`Add evidence failed: ${detail}`);
        return;
      }
      const saved = await res.json() as CaseEvidence;
      setEvidenceRows(prev => [...prev, saved]);
      setEvidenceLabel("");
      setEvidenceContent("");
      setEvidenceStatus(`Evidence added to "${evidenceCase.title}".`);
    } catch (err) {
      setEvidenceError(`Add evidence failed: ${err instanceof Error ? err.message : "request failed"}`);
    } finally {
      setEvidenceBusy(false);
    }
  };

  const deleteEvidence = async (entry: CaseEvidence) => {
    if (!evidenceCase) return;
    setEvidenceStatus("");
    setEvidenceError("");
    setPendingEvidence(entry.evidence_id);
    try {
      const res = await fetch(`/api/case-evidence/${encodeURIComponent(entry.evidence_id)}`, {
        method: "DELETE",
        headers: authHeaders(),
      });
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          const body = await res.json() as { error?: string };
          if (body?.error) detail = body.error;
        } catch { /* keep status */ }
        setEvidenceError(`Delete evidence failed: ${detail}`);
        return;
      }
      setEvidenceRows(prev => prev.filter(item => item.evidence_id !== entry.evidence_id));
      setEvidenceStatus("Evidence removed.");
    } catch (err) {
      setEvidenceError(`Delete evidence failed: ${err instanceof Error ? err.message : "request failed"}`);
    } finally {
      setPendingEvidence("");
    }
  };

  const loadTicketLinks = async (caseID: string) => {
    const res = await fetch(`/api/cases/${encodeURIComponent(caseID)}/tickets`, { headers: authHeaders() });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const rows = await res.json();
    setTicketLinks(Array.isArray(rows) ? rows : []);
  };

  const openTickets = async (entry: SOCCase) => {
    setTicketStatusMsg("");
    setTicketError("");
    setTicketExternalKey("");
    setTicketCase(entry);
    setTicketLoading(true);
    try {
      await loadTicketLinks(entry.case_id);
      const routesRes = await fetch("/api/notifications/routes", { headers: authHeaders() });
      if (routesRes.ok) {
        const rows = await routesRes.json();
        const options = (Array.isArray(rows) ? rows : [])
          .filter((route: { channel?: string; route_id?: string }) => route.channel === "jira" || route.channel === "servicenow")
          .map((route: { route_id: string; name?: string; channel: string }) => ({
            route_id: route.route_id,
            name: route.name || route.route_id,
            channel: route.channel,
          })) as TicketRouteOption[];
        setTicketRoutes(options);
        setTicketRouteID(prev => options.some(option => option.route_id === prev) ? prev : (options[0]?.route_id || ""));
      } else {
        setTicketRoutes([]);
        setTicketRouteID("");
      }
    } catch (err) {
      setTicketLinks([]);
      setTicketError(err instanceof Error ? err.message : "Could not load case tickets");
    } finally {
      setTicketLoading(false);
    }
  };

  const createOrLinkTicket = async (event: FormEvent) => {
    event.preventDefault();
    if (!ticketCase) return;
    setTicketStatusMsg("");
    setTicketError("");
    const route = ticketRoutes.find(option => option.route_id === ticketRouteID);
    if (!route) {
      setTicketError("Select a Jira or ServiceNow notification route.");
      return;
    }
    setTicketBusy(true);
    try {
      const res = await fetch(`/api/cases/${encodeURIComponent(ticketCase.case_id)}/tickets`, {
        method: "POST",
        headers: authHeaders({ "content-type": "application/json" }),
        body: JSON.stringify({
          provider: route.channel,
          route_id: route.route_id,
          external_key: ticketExternalKey.trim(),
        }),
      });
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          const body = await res.json() as { error?: string };
          if (body?.error) detail = body.error;
        } catch { /* keep status */ }
        setTicketError(`Ticket action failed: ${detail}`);
        return;
      }
      const saved = await res.json() as CaseTicketLink;
      setTicketLinks(prev => [...prev, saved]);
      setTicketStatusMsg(`${ticketExternalKey.trim() ? "Linked" : "Created"} ${saved.provider} ticket ${saved.external_key}.`);
      setTicketExternalKey("");
    } catch (err) {
      setTicketError(`Ticket action failed: ${err instanceof Error ? err.message : "request failed"}`);
    } finally {
      setTicketBusy(false);
    }
  };

  const syncTicket = async (entry: CaseTicketLink) => {
    if (!ticketCase) return;
    setTicketStatusMsg("");
    setTicketError("");
    setPendingTicket(entry.link_id);
    try {
      const res = await fetch(`/api/cases/${encodeURIComponent(ticketCase.case_id)}/tickets/${encodeURIComponent(entry.link_id)}/sync`, {
        method: "POST",
        headers: authHeaders(),
      });
      const body = await res.json().catch(() => ({})) as { error?: string; link?: CaseTicketLink; case_status?: string; case_status_changed?: boolean };
      if (!res.ok) {
        setTicketError(`Ticket sync failed: ${body.error || `HTTP ${res.status}`}`);
        await loadTicketLinks(ticketCase.case_id).catch(() => undefined);
        return;
      }
      if (body.link) {
        const updated = body.link;
        setTicketLinks(prev => prev.map(item => item.link_id === updated.link_id ? updated : item));
      }
      setTicketStatusMsg(
        body.case_status_changed
          ? `Synced ${entry.provider} ${entry.external_key}: ${body.link?.external_status || "updated"} — case status is now ${body.case_status}.`
          : `Synced ${entry.provider} ${entry.external_key}: ${body.link?.external_status || "updated"}.`
      );
      if (body.case_status_changed) {
        await load();
        setTicketCase(prev => prev ? { ...prev, status: body.case_status || prev.status } : prev);
      }
    } catch (err) {
      setTicketError(`Ticket sync failed: ${err instanceof Error ? err.message : "request failed"}`);
    } finally {
      setPendingTicket("");
    }
  };

  const pushTicket = async (entry: CaseTicketLink) => {
    if (!ticketCase) return;
    setTicketStatusMsg("");
    setTicketError("");
    setPendingTicket(entry.link_id);
    try {
      const res = await fetch(`/api/cases/${encodeURIComponent(ticketCase.case_id)}/tickets/${encodeURIComponent(entry.link_id)}/push`, {
        method: "POST",
        headers: authHeaders(),
      });
      const body = await res.json().catch(() => ({})) as { error?: string; link?: CaseTicketLink; case_status?: string };
      if (!res.ok) {
        setTicketError(`Ticket push failed: ${body.error || `HTTP ${res.status}`}`);
        await loadTicketLinks(ticketCase.case_id).catch(() => undefined);
        return;
      }
      if (body.link) {
        const updated = body.link;
        setTicketLinks(prev => prev.map(item => item.link_id === updated.link_id ? updated : item));
      }
      setTicketStatusMsg(`Pushed case status ${body.case_status || ticketCase.status} to ${entry.provider} ${entry.external_key}.`);
    } catch (err) {
      setTicketError(`Ticket push failed: ${err instanceof Error ? err.message : "request failed"}`);
    } finally {
      setPendingTicket("");
    }
  };

  const deleteTicket = async (entry: CaseTicketLink) => {
    if (!ticketCase) return;
    setTicketStatusMsg("");
    setTicketError("");
    setPendingTicket(entry.link_id);
    try {
      const res = await fetch(`/api/cases/${encodeURIComponent(ticketCase.case_id)}/tickets/${encodeURIComponent(entry.link_id)}`, {
        method: "DELETE",
        headers: authHeaders(),
      });
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          const body = await res.json() as { error?: string };
          if (body?.error) detail = body.error;
        } catch { /* keep status */ }
        setTicketError(`Unlink failed: ${detail}`);
        return;
      }
      setTicketLinks(prev => prev.filter(item => item.link_id !== entry.link_id));
      setTicketStatusMsg(`Unlinked ${entry.provider} ticket ${entry.external_key}.`);
    } catch (err) {
      setTicketError(`Unlink failed: ${err instanceof Error ? err.message : "request failed"}`);
    } finally {
      setPendingTicket("");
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
        headers: authHeaders(entry.etag ? { "If-Match": entry.etag } : {}),
      });
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          const body = await res.json() as { error?: string };
          if (body?.error) detail = body.error;
        } catch { /* keep status */ }
        if (res.status === 412) {
          detail = `${detail} (case changed elsewhere; latest cases reloaded)`;
          await load();
        }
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

      <section className="mb-4 rounded border border-[#edf1ea] p-3 text-xs dark:border-[#2a3a30]" data-testid="case-approval-policy-panel" aria-labelledby="case-approval-policy-title">
        <h3 id="case-approval-policy-title" className="font-semibold dark:text-[#e8ede9]">Case approval chain</h3>
        <p className="mt-1 text-[11px] text-[#697469] dark:text-[#8fa991]">
          Number of distinct admin approvals required before an approved pending case resolves (1-5, default 1). Any rejection immediately returns the case to in progress; re-entering pending approval starts a fresh chain.
        </p>
        {approvalPolicyStatus && <p role="status" className="mt-2 rounded bg-[#eef7f0] px-2 py-1 text-[#287243] dark:bg-[#16281e] dark:text-[#4ade80]">{approvalPolicyStatus}</p>}
        {approvalPolicyError && <p role="alert" className="mt-2 rounded bg-[#fff4ee] px-2 py-1 text-[#8b2d16] dark:bg-[#2a1512] dark:text-[#f87171]">{approvalPolicyError}</p>}
        <div className="mt-2 flex flex-wrap items-end gap-2 text-[11px]">
          {isAdmin ? (
            <>
              <label>
                Required approvals
                <input
                  aria-label="Required case approvals"
                  type="number"
                  min={1}
                  max={5}
                  value={approvalEdit}
                  onChange={event => setApprovalEdit(event.target.value)}
                  className="ml-2 w-20 rounded border border-[#dfe5dc] px-2 py-1 dark:border-[#2a3a30] dark:bg-[#0d1210]"
                />
              </label>
              <button
                type="button"
                disabled={pendingApprovalPolicy}
                onClick={() => void saveApprovalPolicy()}
                className="rounded border border-[#dfe5dc] px-2 py-1 font-medium disabled:opacity-50 dark:border-[#2a3a30]"
              >
                Save approval policy
              </button>
              {approvalPolicy.configured && (
                <button
                  type="button"
                  disabled={pendingApprovalPolicy}
                  onClick={() => void resetApprovalPolicy()}
                  className="rounded border border-[#dfe5dc] px-2 py-1 disabled:opacity-50 dark:border-[#2a3a30]"
                >
                  Reset approval policy
                </button>
              )}
            </>
          ) : (
            <span>Required approvals: <strong>{approvalPolicy.required_approvals}</strong></span>
          )}
          <span className="text-[#697469] dark:text-[#8fa991]">
            {approvalPolicy.configured ? "configured" : "default"}
            {approvalPolicy.updated_by ? ` - updated by ${approvalPolicy.updated_by}` : ""}
          </span>
        </div>
      </section>

      <section className="mb-4 rounded border border-[#edf1ea] p-3 text-xs dark:border-[#2a3a30]" data-testid="case-assignment-rules-panel" aria-labelledby="case-assignment-rules-title">
        <h3 id="case-assignment-rules-title" className="font-semibold dark:text-[#e8ede9]">Case assignment rules</h3>
        <p className="mt-1 text-[11px] text-[#697469] dark:text-[#8fa991]">
          Round-robin assignees per queue are used when a case is created without an assignee or via Auto-assign.
        </p>
        {ruleStatus && <p role="status" className="mt-2 rounded bg-[#eef7f0] px-2 py-1 text-[#287243] dark:bg-[#16281e] dark:text-[#4ade80]">{ruleStatus}</p>}
        {ruleError && <p role="alert" className="mt-2 rounded bg-[#fff4ee] px-2 py-1 text-[#8b2d16] dark:bg-[#2a1512] dark:text-[#f87171]">{ruleError}</p>}
        {isAdmin ? (
          <form onSubmit={event => void saveAssignmentRule(event)} className="mt-2 flex flex-wrap items-end gap-2" aria-label="Save case assignment rule">
            <label>
              Queue
              <input aria-label="Assignment rule queue" maxLength={64} value={ruleQueue} onChange={event => setRuleQueue(event.target.value)} placeholder="soc" className="ml-2 w-32 rounded border border-[#dfe5dc] px-2 py-1 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
            </label>
            <label>
              Assignees (comma separated)
              <input aria-label="Assignment rule assignees" value={ruleAssignees} onChange={event => setRuleAssignees(event.target.value)} placeholder="alice, bob" className="ml-2 w-52 rounded border border-[#dfe5dc] px-2 py-1 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
            </label>
            <button type="submit" disabled={pendingRule !== ""} className="rounded border border-[#dfe5dc] px-2 py-1 font-medium disabled:opacity-50 dark:border-[#2a3a30]">
              {pendingRule && ruleQueue ? "Saving..." : "Save assignment rule"}
            </button>
          </form>
        ) : (
          <p className="mt-2 text-[11px] text-[#697469] dark:text-[#8fa991]">Admin role is required to manage assignment rules.</p>
        )}
        <div className="mt-2 overflow-x-auto">
          <table className="w-full text-left text-[11px]" aria-label="Case assignment rules">
            <thead className="text-[#697469] dark:text-[#8fa991]">
              <tr><th className="py-1">Queue</th><th>Assignees</th><th>Updated by</th><th>Actions</th></tr>
            </thead>
            <tbody>
              {assignmentRules.length === 0 ? (
                <tr><td colSpan={4} className="py-1.5 text-[#697469] dark:text-[#8fa991]">No assignment rules.</td></tr>
              ) : assignmentRules.map(rule => (
                <tr key={rule.queue} className="border-t border-[#edf1ea] dark:border-[#22302a]">
                  <td className="py-1.5 font-medium">{rule.queue}</td>
                  <td>{rule.assignees?.join(", ") || "-"}</td>
                  <td>{rule.updated_by || "-"}</td>
                  <td>
                    {isAdmin ? (
                      <div className="flex gap-1">
                        <button
                          type="button"
                          aria-label={`Edit assignment rule ${rule.queue}`}
                          onClick={() => { setRuleQueue(rule.queue); setRuleAssignees((rule.assignees || []).join(", ")); }}
                          className="rounded border border-[#dfe5dc] px-2 py-0.5 font-medium dark:border-[#2a3a30]"
                        >
                          Edit
                        </button>
                        <button
                          type="button"
                          disabled={pendingRule === rule.queue}
                          aria-label={`Delete assignment rule ${rule.queue}`}
                          onClick={() => void deleteAssignmentRule(rule.queue)}
                          className="rounded border border-[#dfe5dc] px-2 py-0.5 text-[#b42318] disabled:opacity-50 dark:border-[#2a3a30] dark:text-[#f87171]"
                        >
                          {pendingRule === rule.queue ? "Deleting..." : "Delete"}
                        </button>
                      </div>
                    ) : <span className="text-[#697469] dark:text-[#8fa991]">-</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {slaPolicies.length > 0 && (
        <section className="mb-4 rounded border border-[#edf1ea] p-3 text-xs dark:border-[#2a3a30]" data-testid="case-sla-policies-panel" aria-labelledby="case-sla-policies-title">
          <h3 id="case-sla-policies-title" className="font-semibold dark:text-[#e8ede9]">Case SLA policies</h3>
          <p className="mt-1 text-[11px] text-[#697469] dark:text-[#8fa991]">
            Per-priority resolution timers set due_at automatically when a case is created without an explicit due time; escalation cooldown controls how often overdue cases are re-escalated (default 240 minutes).
          </p>
          {slaStatus && <p role="status" className="mt-2 rounded bg-[#eef7f0] px-2 py-1 text-[#287243] dark:bg-[#16281e] dark:text-[#4ade80]">{slaStatus}</p>}
          {slaError && <p role="alert" className="mt-2 rounded bg-[#fff4ee] px-2 py-1 text-[#8b2d16] dark:bg-[#2a1512] dark:text-[#f87171]">{slaError}</p>}
          <div className="mt-2 overflow-x-auto">
            <table className="w-full text-left text-[11px]" aria-label="Case SLA policies">
              <thead className="text-[#697469] dark:text-[#8fa991]">
                <tr><th className="py-1">Priority</th><th>Resolution hours</th><th>Escalation cooldown (min)</th><th>Status</th><th>Actions</th></tr>
              </thead>
              <tbody>
                {slaPolicies.map(policy => {
                  const edit = slaEdits[policy.priority] || { resolution_hours: "", escalation_cooldown_minutes: String(policy.escalation_cooldown_minutes) };
                  return (
                    <tr key={policy.priority} className="border-t border-[#edf1ea] dark:border-[#22302a]">
                      <td className="py-1.5 font-medium">{policy.priority}</td>
                      <td>
                        {isAdmin ? (
                          <input
                            aria-label={`SLA resolution hours ${policy.priority}`}
                            type="number"
                            min={1}
                            max={720}
                            value={edit.resolution_hours}
                            onChange={event => setSlaEdits(prev => ({ ...prev, [policy.priority]: { ...edit, resolution_hours: event.target.value } }))}
                            placeholder="auto due off"
                            className="w-28 rounded border border-[#dfe5dc] px-2 py-1 dark:border-[#2a3a30] dark:bg-[#0d1210]"
                          />
                        ) : (policy.resolution_hours ? `${policy.resolution_hours}h` : "not set")}
                      </td>
                      <td>
                        {isAdmin ? (
                          <input
                            aria-label={`SLA escalation cooldown minutes ${policy.priority}`}
                            type="number"
                            min={5}
                            max={1440}
                            value={edit.escalation_cooldown_minutes}
                            onChange={event => setSlaEdits(prev => ({ ...prev, [policy.priority]: { ...edit, escalation_cooldown_minutes: event.target.value } }))}
                            className="w-24 rounded border border-[#dfe5dc] px-2 py-1 dark:border-[#2a3a30] dark:bg-[#0d1210]"
                          />
                        ) : String(policy.escalation_cooldown_minutes)}
                      </td>
                      <td>{policy.configured ? "configured" : "default"}</td>
                      <td>
                        {isAdmin ? (
                          <div className="flex flex-wrap gap-1">
                            <button
                              type="button"
                              disabled={pendingSla === policy.priority}
                              aria-label={`Save SLA policy ${policy.priority}`}
                              onClick={() => void saveSlaPolicy(policy.priority)}
                              className="rounded border border-[#dfe5dc] px-2 py-0.5 font-medium disabled:opacity-50 dark:border-[#2a3a30]"
                            >
                              Save
                            </button>
                            {policy.configured && (
                              <button
                                type="button"
                                disabled={pendingSla === policy.priority}
                                aria-label={`Reset SLA policy ${policy.priority}`}
                                onClick={() => void resetSlaPolicy(policy.priority)}
                                className="rounded border border-[#dfe5dc] px-2 py-0.5 disabled:opacity-50 dark:border-[#2a3a30]"
                              >
                                Reset
                              </button>
                            )}
                          </div>
                        ) : <span className="text-[#697469] dark:text-[#8fa991]">-</span>}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}

      <div className="mb-3 flex flex-wrap items-end gap-3 text-xs">
        <label>
          Filter status
          <select aria-label="Filter cases by status" value={statusFilter} onChange={event => { setStatusFilter(event.target.value); setPageOffset(0); }} className="ml-2 rounded border border-[#dfe5dc] px-2 py-1 dark:border-[#2a3a30] dark:bg-[#0d1210]">
            <option value="">All statuses</option>
            {STATUS_OPTIONS.map(option => <option key={option} value={option}>{statusLabel(option)}</option>)}
          </select>
        </label>
        <label>
          Filter priority
          <select aria-label="Filter cases by priority" value={priorityFilter} onChange={event => { setPriorityFilter(event.target.value); setPageOffset(0); }} className="ml-2 rounded border border-[#dfe5dc] px-2 py-1 dark:border-[#2a3a30] dark:bg-[#0d1210]">
            <option value="">All priorities</option>
            {PRIORITY_OPTIONS.map(option => <option key={option} value={option}>{option}</option>)}
          </select>
        </label>
        <div role="group" aria-label="Cases view" className="ml-auto flex items-center gap-1">
          <span className="font-medium">View</span>
          <button
            type="button"
            aria-pressed={viewMode === "table"}
            onClick={() => setViewMode("table")}
            className={`rounded border px-2 py-1 font-medium ${viewMode === "table" ? "border-[#17211c] bg-[#17211c] text-white dark:border-[#2a3a32] dark:bg-[#2a3a32]" : "border-[#dfe5dc] dark:border-[#2a3a30]"}`}
          >
            Table
          </button>
          <button
            type="button"
            aria-pressed={viewMode === "kanban"}
            onClick={() => setViewMode("kanban")}
            className={`rounded border px-2 py-1 font-medium ${viewMode === "kanban" ? "border-[#17211c] bg-[#17211c] text-white dark:border-[#2a3a32] dark:bg-[#2a3a32]" : "border-[#dfe5dc] dark:border-[#2a3a30]"}`}
          >
            Kanban
          </button>
        </div>
      </div>

      {ticketCase && (
        <section className="mb-4 rounded border border-[#edf1ea] p-3 text-xs dark:border-[#2a3a30]" data-testid="case-tickets-panel" aria-label={`Tickets for ${ticketCase.title}`}>
          <div className="mb-2 flex items-center justify-between gap-2">
            <h3 className="font-semibold dark:text-[#e8ede9]">Tickets for {ticketCase.title}</h3>
            <button
              type="button"
              onClick={() => { setTicketCase(null); setTicketLinks([]); setTicketStatusMsg(""); setTicketError(""); }}
              aria-label="Close case tickets"
              className="rounded border border-[#dfe5dc] px-2 py-1 text-[11px] dark:border-[#2a3a30]"
            >
              Close
            </button>
          </div>
          {ticketStatusMsg && <p role="status" className="mb-2 rounded border border-[#cfe3d4] bg-[#eef7f0] px-2 py-1 text-[11px] text-[#287243] dark:border-[#2f6638] dark:bg-[#16281e] dark:text-[#4ade80]">{ticketStatusMsg}</p>}
          {ticketError && <p role="alert" className="mb-2 rounded border border-[#efb7a5] bg-[#fff4ee] px-2 py-1 text-[11px] text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">{ticketError}</p>}
          {canManage && (
            <form onSubmit={event => void createOrLinkTicket(event)} className="mb-3 grid gap-2 rounded border border-[#edf1ea] p-2 dark:border-[#2a3a30] md:grid-cols-3" aria-label="Link or create case ticket">
              <label>
                Notification route
                <select aria-label="Ticket route" value={ticketRouteID} onChange={event => setTicketRouteID(event.target.value)} className="mt-1 w-full rounded border border-[#dfe5dc] p-1.5 dark:border-[#2a3a30] dark:bg-[#0d1210]">
                  {ticketRoutes.length === 0 && <option value="">No Jira/ServiceNow route</option>}
                  {ticketRoutes.map(route => <option key={route.route_id} value={route.route_id}>{route.name} ({route.channel})</option>)}
                </select>
              </label>
              <label>
                Existing ticket key (leave blank to create)
                <input aria-label="External ticket key (optional)" maxLength={128} value={ticketExternalKey} onChange={event => setTicketExternalKey(event.target.value)} placeholder="SEC-123 / INC0012345" className="mt-1 w-full rounded border border-[#dfe5dc] p-1.5 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
              </label>
              <div className="flex items-end">
                <button type="submit" disabled={ticketBusy || ticketRoutes.length === 0} className="rounded bg-[#17211c] px-2.5 py-1.5 font-semibold text-white disabled:opacity-50 dark:bg-[#2a3a32]">
                  {ticketBusy ? "Working..." : "Create or link ticket"}
                </button>
              </div>
            </form>
          )}
          <ul aria-label={`Ticket links for ${ticketCase.title}`} className="space-y-2">
            {ticketLoading ? (
              <li className="text-[#697469] dark:text-[#8fa991]">Loading tickets...</li>
            ) : ticketLinks.length === 0 ? (
              <li className="text-[#697469] dark:text-[#8fa991]">No linked tickets.</li>
            ) : ticketLinks.map(entry => (
              <li key={entry.link_id} data-testid={`ticket-${entry.link_id}`} className="rounded border border-[#edf1ea] p-2 dark:border-[#2a3a30]">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <strong className="dark:text-[#e8ede9]">{entry.provider}: {entry.external_key}</strong>
                    <span className="ml-2 text-[11px] text-[#697469] dark:text-[#8fa991]">
                      status: {entry.external_status || "-"}{entry.external_status_category ? ` (${entry.external_status_category})` : ""}
                    </span>
                  </div>
                  {canManage && (
                    <div className="flex gap-1.5">
                      <button
                        type="button"
                        disabled={pendingTicket === entry.link_id}
                        onClick={() => void pushTicket(entry)}
                        aria-label={`Push case status to ticket ${entry.external_key}`}
                        className="rounded border border-[#dfe5dc] px-2 py-0.5 text-[11px] disabled:opacity-50 dark:border-[#2a3a30]"
                      >
                        Push
                      </button>
                      <button
                        type="button"
                        disabled={pendingTicket === entry.link_id}
                        onClick={() => void syncTicket(entry)}
                        aria-label={`Sync ticket ${entry.external_key}`}
                        className="rounded border border-[#dfe5dc] px-2 py-0.5 text-[11px] disabled:opacity-50 dark:border-[#2a3a30]"
                      >
                        {pendingTicket === entry.link_id ? "Syncing..." : "Sync"}
                      </button>
                      <button
                        type="button"
                        disabled={pendingTicket === entry.link_id}
                        onClick={() => void deleteTicket(entry)}
                        aria-label={`Unlink ticket ${entry.external_key}`}
                        className="rounded border border-[#dfe5dc] px-2 py-0.5 text-[11px] text-[#b42318] disabled:opacity-50 dark:border-[#2a3a30] dark:text-[#f87171]"
                      >
                        Unlink
                      </button>
                    </div>
                  )}
                </div>
                <div className="mt-1 text-[11px] text-[#697469] dark:text-[#8fa991]">
                  {entry.external_url && <a href={entry.external_url} target="_blank" rel="noreferrer" className="underline">{entry.external_url}</a>}
                  {entry.last_synced_at ? ` · synced ${formatDateTime(entry.last_synced_at)}` : ""}
                  {entry.last_sync_error ? ` · error: ${entry.last_sync_error}` : ""}
                </div>
              </li>
            ))}
          </ul>
        </section>
      )}

      {discussionCase && (
        <section className="mb-4 rounded border border-[#edf1ea] p-3 text-xs dark:border-[#2a3a30]" data-testid="case-discussion-panel" aria-label={`Discussion for ${discussionCase.title}`}>
          <div className="mb-2 flex items-center justify-between gap-2">
            <h3 className="font-semibold dark:text-[#e8ede9]">Discussion for {discussionCase.title}</h3>
            <button
              type="button"
              onClick={() => { setDiscussionCase(null); setDiscussionComments([]); setDiscussionWatchers([]); setDiscussionStatus(""); setDiscussionError(""); }}
              aria-label="Close case discussion"
              className="rounded border border-[#dfe5dc] px-2 py-1 text-[11px] dark:border-[#2a3a30]"
            >
              Close
            </button>
          </div>
          {discussionStatus && <p role="status" className="mb-2 rounded border border-[#cfe3d4] bg-[#eef7f0] px-2 py-1 text-[11px] text-[#287243] dark:border-[#2f6638] dark:bg-[#16281e] dark:text-[#4ade80]">{discussionStatus}</p>}
          {discussionError && <p role="alert" className="mb-2 rounded border border-[#efb7a5] bg-[#fff4ee] px-2 py-1 text-[11px] text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">{discussionError}</p>}
          {canManage ? (
            <form onSubmit={event => void addComment(event)} className="mb-3 space-y-1.5 rounded border border-[#edf1ea] p-2 dark:border-[#2a3a30]" aria-label="Add case comment">
              <label className="block">
                Comment (use @username to mention)
                <textarea
                  aria-label="Case comment"
                  rows={3}
                  maxLength={4000}
                  value={discussionBody}
                  onChange={event => setDiscussionBody(event.target.value)}
                  className="mt-1 w-full rounded border border-[#dfe5dc] p-1.5 dark:border-[#2a3a30] dark:bg-[#0d1210]"
                />
              </label>
              <button type="submit" disabled={discussionBusy} aria-label="Add comment" className="rounded bg-[#17211c] px-2.5 py-1.5 font-semibold text-white disabled:opacity-50 dark:bg-[#2a3a32]">
                {discussionBusy ? "Adding..." : "Add comment"}
              </button>
            </form>
          ) : (
            <p className="mb-2 text-[11px] text-[#697469] dark:text-[#8fa991]">Operator or admin role is required to comment or manage watchers.</p>
          )}
          <h4 className="font-medium dark:text-[#e8ede9]">Comments</h4>
          <ul aria-label={`Comments for ${discussionCase.title}`} className="mt-1 space-y-2">
            {discussionLoading ? (
              <li className="text-[#697469] dark:text-[#8fa991]">Loading comments...</li>
            ) : discussionComments.length === 0 ? (
              <li className="text-[#697469] dark:text-[#8fa991]">No comments yet.</li>
            ) : discussionComments.map(entry => (
              <li key={entry.comment_id} data-testid={`comment-${entry.comment_id}`} className="rounded border border-[#edf1ea] p-2 dark:border-[#2a3a30]">
                <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] text-[#697469] dark:text-[#8fa991]">
                  <span><strong className="dark:text-[#e8ede9]">{entry.actor || "user"}</strong>{entry.created_at ? ` · ${formatDateTime(entry.created_at)}` : ""}</span>
                  {(entry.mentions?.length ?? 0) > 0 && <span>Mentions: {entry.mentions.map(name => `@${name}`).join(" ")}</span>}
                </div>
                <div className="mt-1 break-words whitespace-pre-wrap">{entry.body}</div>
              </li>
            ))}
          </ul>
          <div className="mt-3 border-t border-[#edf1ea] pt-2 dark:border-[#2a3a30]">
            <h4 className="font-medium dark:text-[#e8ede9]">Watchers</h4>
            {canManage && (
              <form onSubmit={event => void addWatcher(event)} className="mt-1 flex flex-wrap items-end gap-2" aria-label="Add case watcher">
                <label>
                  Watcher username
                  <input
                    aria-label="Watcher username"
                    maxLength={120}
                    value={watcherUsername}
                    onChange={event => setWatcherUsername(event.target.value)}
                    placeholder={currentUser || "username"}
                    className="ml-2 w-44 rounded border border-[#dfe5dc] px-2 py-1 dark:border-[#2a3a30] dark:bg-[#0d1210]"
                  />
                </label>
                <button type="submit" disabled={pendingWatcher !== ""} aria-label="Add watcher" className="rounded border border-[#dfe5dc] px-2 py-1 font-medium disabled:opacity-50 dark:border-[#2a3a30]">
                  {pendingWatcher === "__add" ? "Adding..." : "Add watcher"}
                </button>
              </form>
            )}
            <ul aria-label={`Watchers for ${discussionCase.title}`} className="mt-2 space-y-1">
              {discussionLoading ? (
                <li className="text-[#697469] dark:text-[#8fa991]">Loading watchers...</li>
              ) : discussionWatchers.length === 0 ? (
                <li className="text-[#697469] dark:text-[#8fa991]">No watchers.</li>
              ) : discussionWatchers.map(watcher => (
                <li key={watcher.username} className="flex items-center justify-between gap-2">
                  <span data-testid={`watcher-${watcher.username}`}>{watcher.username}{watcher.created_by ? ` (added by ${watcher.created_by})` : ""}</span>
                  {canManage && (
                    <button
                      type="button"
                      disabled={pendingWatcher === watcher.username}
                      onClick={() => void removeWatcher(watcher.username)}
                      aria-label={`Remove watcher ${watcher.username}`}
                      className="rounded border border-[#dfe5dc] px-2 py-0.5 text-[11px] text-[#b42318] disabled:opacity-50 dark:border-[#2a3a30] dark:text-[#f87171]"
                    >
                      {pendingWatcher === watcher.username ? "Removing..." : "Remove"}
                    </button>
                  )}
                </li>
              ))}
            </ul>
          </div>
        </section>
      )}

      {evidenceCase && (
        <section className="mb-4 rounded border border-[#edf1ea] p-3 text-xs dark:border-[#2a3a30]" data-testid="case-evidence-panel" aria-label={`Evidence for ${evidenceCase.title}`}>
          <div className="mb-2 flex items-center justify-between gap-2">
            <h3 className="font-semibold dark:text-[#e8ede9]">Evidence for {evidenceCase.title}</h3>
            <button
              type="button"
              onClick={() => { setEvidenceCase(null); setEvidenceRows([]); setEvidenceStatus(""); setEvidenceError(""); }}
              aria-label="Close case evidence"
              className="rounded border border-[#dfe5dc] px-2 py-1 text-[11px] dark:border-[#2a3a30]"
            >
              Close
            </button>
          </div>
          {evidenceStatus && <p role="status" className="mb-2 rounded border border-[#cfe3d4] bg-[#eef7f0] px-2 py-1 text-[11px] text-[#287243] dark:border-[#2f6638] dark:bg-[#16281e] dark:text-[#4ade80]">{evidenceStatus}</p>}
          {evidenceError && <p role="alert" className="mb-2 rounded border border-[#efb7a5] bg-[#fff4ee] px-2 py-1 text-[11px] text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">{evidenceError}</p>}
          {canManage && (
            <form onSubmit={event => void addEvidence(event)} className="mb-3 grid gap-2 rounded border border-[#edf1ea] p-2 dark:border-[#2a3a30] md:grid-cols-4" aria-label="Add case evidence">
              <label>
                Kind
                <select aria-label="Evidence kind" value={evidenceKind} onChange={event => setEvidenceKind(event.target.value)} className="mt-1 w-full rounded border border-[#dfe5dc] p-1.5 dark:border-[#2a3a30] dark:bg-[#0d1210]">
                  <option value="note">note</option>
                  <option value="link">link</option>
                </select>
              </label>
              <label>
                Label (optional)
                <input aria-label="Evidence label" maxLength={120} value={evidenceLabel} onChange={event => setEvidenceLabel(event.target.value)} className="mt-1 w-full rounded border border-[#dfe5dc] p-1.5 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
              </label>
              <label className="md:col-span-2">
                {evidenceKind === "link" ? "URL" : "Note"}
                {evidenceKind === "link" ? (
                  <input aria-label="Evidence content" required maxLength={2048} value={evidenceContent} onChange={event => setEvidenceContent(event.target.value)} placeholder="https://tickets.example/INC-100" className="mt-1 w-full rounded border border-[#dfe5dc] p-1.5 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
                ) : (
                  <textarea aria-label="Evidence content" required maxLength={4000} rows={2} value={evidenceContent} onChange={event => setEvidenceContent(event.target.value)} className="mt-1 w-full rounded border border-[#dfe5dc] p-1.5 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
                )}
              </label>
              <div className="md:col-span-4">
                <button type="submit" disabled={evidenceBusy} aria-label="Add evidence" className="rounded bg-[#17211c] px-2.5 py-1.5 font-semibold text-white disabled:opacity-50 dark:bg-[#2a3a32]">
                  {evidenceBusy ? "Adding..." : "Add evidence"}
                </button>
              </div>
            </form>
          )}
          <ul aria-label={`Evidence items for ${evidenceCase.title}`} className="space-y-2">
            {evidenceLoading ? (
              <li className="text-[#697469] dark:text-[#8fa991]">Loading evidence...</li>
            ) : evidenceRows.length === 0 ? (
              <li className="text-[#697469] dark:text-[#8fa991]">No evidence attached.</li>
            ) : evidenceRows.map(entry => (
              <li key={entry.evidence_id} data-testid={`evidence-${entry.evidence_id}`} className="rounded border border-[#edf1ea] p-2 dark:border-[#2a3a30]">
                <div className="flex items-center justify-between gap-2">
                  <strong className="dark:text-[#e8ede9]">{entry.kind}{entry.label ? `: ${entry.label}` : ""}</strong>
                  {canManage && (
                    <button
                      type="button"
                      disabled={pendingEvidence === entry.evidence_id}
                      onClick={() => void deleteEvidence(entry)}
                      aria-label={`Delete evidence ${entry.evidence_id}`}
                      className="rounded border border-[#dfe5dc] px-2 py-0.5 text-[11px] text-[#b42318] disabled:opacity-50 dark:border-[#2a3a30] dark:text-[#f87171]"
                    >
                      {pendingEvidence === entry.evidence_id ? "Deleting..." : "Delete"}
                    </button>
                  )}
                </div>
                <div className="mt-1 break-words whitespace-pre-wrap">{entry.content}</div>
                <div className="mt-0.5 text-[10px] text-[#697469] dark:text-[#8fa991]">{entry.created_by ? `Added by ${entry.created_by}` : ""}</div>
              </li>
            ))}
          </ul>
        </section>
      )}

      {canManage && selectedCaseIDs.length > 0 && (
        <div
          data-testid="case-bulk-bar"
          role="region"
          aria-label="Bulk case actions"
          className="mb-3 flex flex-wrap items-end gap-3 rounded border border-[#edf1ea] p-2.5 text-xs dark:border-[#2a3a30]"
        >
          <span className="font-semibold" data-testid="case-bulk-count">{selectedCaseIDs.length} selected</span>
          <label>
            Bulk status
            <select aria-label="Bulk status" value={bulkStatus} onChange={event => setBulkStatus(event.target.value)} className="ml-2 rounded border border-[#dfe5dc] px-2 py-1 dark:border-[#2a3a30] dark:bg-[#0d1210]">
              <option value="">No change</option>
              {STATUS_OPTIONS.map(option => <option key={option} value={option}>{statusLabel(option)}</option>)}
            </select>
          </label>
          <label>
            Bulk priority
            <select aria-label="Bulk priority" value={bulkPriority} onChange={event => setBulkPriority(event.target.value)} className="ml-2 rounded border border-[#dfe5dc] px-2 py-1 dark:border-[#2a3a30] dark:bg-[#0d1210]">
              <option value="">No change</option>
              {PRIORITY_OPTIONS.map(option => <option key={option} value={option}>{option}</option>)}
            </select>
          </label>
          <label>
            Bulk assignee
            <input
              aria-label="Bulk assignee"
              maxLength={120}
              value={bulkAssignee}
              disabled={bulkClearAssignee}
              onChange={event => setBulkAssignee(event.target.value)}
              placeholder="Leave unchanged"
              className="ml-2 w-36 rounded border border-[#dfe5dc] px-2 py-1 disabled:opacity-50 dark:border-[#2a3a30] dark:bg-[#0d1210]"
            />
          </label>
          <label className="flex items-center gap-1.5">
            <input
              type="checkbox"
              aria-label="Clear assignee"
              checked={bulkClearAssignee}
              onChange={event => { setBulkClearAssignee(event.target.checked); if (event.target.checked) setBulkAssignee(""); }}
            />
            Clear assignee
          </label>
          <button
            type="button"
            disabled={bulkBusy}
            onClick={() => void bulkUpdateSelectedCases()}
            className="rounded bg-[#17211c] px-2.5 py-1.5 font-semibold text-white disabled:opacity-50 dark:bg-[#2a3a32]"
          >
            {bulkBusy ? "Applying..." : "Apply bulk update"}
          </button>
          <button
            type="button"
            onClick={() => { setSelectedCaseIDs([]); clearBulkFields(); }}
            className="rounded border border-[#dfe5dc] px-2.5 py-1.5 font-medium dark:border-[#2a3a30]"
          >
            Clear selection
          </button>
        </div>
      )}

      {viewMode === "kanban" && (
        <div className="mb-4">
          <p className="mb-1 text-[11px] text-[#697469] dark:text-[#8fa991]">
            Cases grouped by workflow status.{canManage ? " Drag a card to another column or use its move selector to update status." : ""}
          </p>
          <div data-testid="case-kanban" className="grid gap-3 overflow-x-auto md:grid-cols-3 xl:grid-cols-6">
            {STATUS_OPTIONS.map(column => {
              const columnCases = cases.filter(entry => entry.status === column);
              return (
                <section
                  key={column}
                  aria-label={`Kanban column ${statusLabel(column)}`}
                  data-testid={`case-kanban-col-${column}`}
                  onDragOver={event => { if (canManage) event.preventDefault(); }}
                  onDrop={event => {
                    event.preventDefault();
                    if (!canManage) return;
                    const draggedID = event.dataTransfer.getData("text/plain") || draggingCaseID;
                    const entry = cases.find(item => item.case_id === draggedID);
                    setDraggingCaseID("");
                    if (entry && entry.status !== column) void updateStatus(entry, column);
                  }}
                  className="min-h-24 rounded border border-[#edf1ea] bg-[#f7f9f6] p-2 text-xs dark:border-[#2a3a30] dark:bg-[#16211b]"
                >
                  <h3 className="flex items-center justify-between gap-2 font-semibold dark:text-[#e8ede9]">
                    <span>{statusLabel(column)}</span>
                    <span className="rounded bg-white px-1.5 py-0.5 text-[10px] font-normal text-[#4d594f] dark:bg-[#0d1210] dark:text-[#8fa991]">{columnCases.length}</span>
                  </h3>
                  <div className="mt-2 space-y-1.5">
                    {columnCases.length === 0 && <p className="text-[11px] text-[#697469] dark:text-[#8fa991]">No cases.</p>}
                    {columnCases.map(entry => (
                      <article
                        key={entry.case_id}
                        data-testid={`kanban-case-${entry.case_id}`}
                        draggable={canManage}
                        onDragStart={event => {
                          if (!canManage) return;
                          event.dataTransfer.setData("text/plain", entry.case_id);
                          event.dataTransfer.effectAllowed = "move";
                          setDraggingCaseID(entry.case_id);
                        }}
                        onDragEnd={() => setDraggingCaseID("")}
                        className="rounded border border-[#dfe5dc] bg-white p-2 shadow-sm dark:border-[#2a3a30] dark:bg-[#1a2620]"
                      >
                        <div className="font-medium dark:text-[#e8ede9]">{entry.title}</div>
                        <div className="mt-0.5 text-[11px] text-[#697469] dark:text-[#8fa991]">
                          {entry.priority} · {entry.queue}{entry.assignee ? ` · ${entry.assignee}` : ""}
                        </div>
                        {entry.due_at && (
                          <div className="mt-0.5 text-[11px] text-[#697469] dark:text-[#8fa991]">
                            Due {formatDateTime(entry.due_at)}{entry.overdue ? " · Overdue" : ""}
                          </div>
                        )}
                        {(entry.escalation_count ?? 0) > 0 && (
                          <div className="mt-0.5 text-[11px] font-semibold text-[#9a5b00] dark:text-[#fbbf24]">Escalated {entry.escalation_count}x</div>
                        )}
                        {entry.status === "pending_approval" && (
                          <div className="mt-0.5 text-[11px] text-[#4d594f] dark:text-[#a8bbab]">
                            Approvals {entry.approval_count ?? 0} of {entry.approval_required ?? approvalPolicy.required_approvals ?? 1}
                          </div>
                        )}
                        {canManage && (
                          <select
                            aria-label={`Move case ${entry.title}`}
                            value={entry.status}
                            disabled={pendingUpdate === entry.case_id}
                            onChange={event => void updateStatus(entry, event.target.value)}
                            className="mt-1 w-full rounded border border-[#dfe5dc] px-1.5 py-1 text-[11px] dark:border-[#2a3a30] dark:bg-[#0d1210]"
                          >
                            {STATUS_OPTIONS.map(option => <option key={option} value={option}>{statusLabel(option)}</option>)}
                          </select>
                        )}
                      </article>
                    ))}
                  </div>
                </section>
              );
            })}
          </div>
        </div>
      )}

      <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-xs" data-testid="cases-pagination">
        <span>
          {totalCases === 0
            ? "0 cases"
            : `Showing ${pageOffset + 1}–${Math.min(pageOffset + cases.length, totalCases)} of ${totalCases} case(s)`}
        </span>
        <div className="flex items-center gap-2">
          <button
            type="button"
            aria-label="Previous cases page"
            disabled={pageOffset === 0 || loading}
            onClick={() => setPageOffset(prev => Math.max(0, prev - CASES_PAGE_SIZE))}
            className="rounded border border-[#dfe5dc] px-2 py-1 font-medium disabled:opacity-50 dark:border-[#2a3a30]"
          >
            Previous
          </button>
          <span>Page {Math.floor(pageOffset / CASES_PAGE_SIZE) + 1} of {Math.max(1, Math.ceil(totalCases / CASES_PAGE_SIZE))}</span>
          <button
            type="button"
            aria-label="Next cases page"
            disabled={pageOffset + CASES_PAGE_SIZE >= totalCases || loading}
            onClick={() => setPageOffset(prev => prev + CASES_PAGE_SIZE)}
            className="rounded border border-[#dfe5dc] px-2 py-1 font-medium disabled:opacity-50 dark:border-[#2a3a30]"
          >
            Next
          </button>
        </div>
      </div>

      {viewMode === "table" && (
      <div className="overflow-x-auto">
        <table aria-label="SOC cases" className="w-full min-w-[1000px] text-left text-xs">
          <thead>
            <tr className="border-b border-[#dfe5dc] dark:border-[#2a3a30]">
              {canManage && (
                <th className="p-2">
                  <input
                    type="checkbox"
                    aria-label="Select all visible cases"
                    checked={cases.length > 0 && cases.every(entry => selectedCaseIDs.includes(entry.case_id))}
                    onChange={toggleSelectAllCases}
                  />
                </th>
              )}
              <th className="p-2">Case</th><th className="p-2">Priority</th><th className="p-2">Status</th><th className="p-2">Queue</th>
              <th className="p-2">Assignee</th><th className="p-2">Due</th><th className="p-2">Findings</th>
              {canManage && <th className="p-2">Actions</th>}
            </tr>
          </thead>
          <tbody>
            {cases.length === 0 ? (
              <tr><td colSpan={canManage ? 9 : 7} className="p-3 text-center text-[#697469] dark:text-[#8fa991]">{loading ? "Loading cases..." : "No cases."}</td></tr>
            ) : cases.map(entry => (
              <tr key={entry.case_id} className="border-b border-[#edf1ea] align-top dark:border-[#2a3a30]" data-testid={`case-${entry.case_id}`}>
                {canManage && (
                  <td className="p-2">
                    <input
                      type="checkbox"
                      aria-label={`Select case ${entry.title}`}
                      checked={selectedCaseIDs.includes(entry.case_id)}
                      onChange={() => toggleCaseSelection(entry.case_id)}
                    />
                  </td>
                )}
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
                  {entry.status === "pending_approval" && (
                    <div className="mt-0.5 text-[11px] text-[#4d594f] dark:text-[#a8bbab]" data-testid={`case-approval-progress-${entry.case_id}`}>
                      Approvals {entry.approval_count ?? 0} of {entry.approval_required ?? approvalPolicy.required_approvals ?? 1}
                    </div>
                  )}
                  {(entry.approvals?.length ?? 0) > 0 && (
                    <div className="mt-0.5 text-[11px] text-[#697469] dark:text-[#8fa991]">
                      {entry.approvals?.map(vote => `${vote.approver}: ${vote.decision}${vote.note ? ` (${vote.note})` : ""}`).join("; ")}
                    </div>
                  )}
                  {entry.merged_into_case_id && (
                    <div className="mt-0.5 text-[11px] text-[#697469] dark:text-[#8fa991]">
                      Merged into {cases.find(option => option.case_id === entry.merged_into_case_id)?.title || entry.merged_into_case_id}
                    </div>
                  )}
                  <div className="mt-1 flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={() => void openEvidence(entry)}
                      aria-label={`Evidence for ${entry.title}`}
                      className="text-[11px] font-medium text-[#17603a] underline dark:text-[#4ade80]"
                    >
                      Evidence
                    </button>
                    <button
                      type="button"
                      onClick={() => void openTickets(entry)}
                      aria-label={`Tickets for ${entry.title}`}
                      className="text-[11px] font-medium text-[#17603a] underline dark:text-[#4ade80]"
                    >
                      Tickets
                    </button>
                    <button
                      type="button"
                      onClick={() => void openDiscussion(entry)}
                      aria-label={`Discussion for ${entry.title}`}
                      className="text-[11px] font-medium text-[#17603a] underline dark:text-[#4ade80]"
                    >
                      Discussion
                    </button>
                    {canManage && !entry.assignee && !entry.merged_into_case_id && !isTerminalCase(entry.status) && (
                      <button
                        type="button"
                        disabled={pendingAutoAssign === entry.case_id}
                        onClick={() => void autoAssignCase(entry)}
                        aria-label={`Auto-assign case ${entry.title}`}
                        className="text-[11px] font-medium text-[#17603a] underline disabled:opacity-50 dark:text-[#4ade80]"
                      >
                        {pendingAutoAssign === entry.case_id ? "Assigning..." : "Auto-assign"}
                      </button>
                    )}
                  </div>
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
                  {entry.due_at ? formatDateTime(entry.due_at) : "-"}
                  {entry.overdue && <span className="ml-1 rounded bg-[#fff4ee] px-1.5 py-0.5 text-[10px] font-semibold text-[#b42318] dark:bg-[#2a1512] dark:text-[#f87171]">Overdue</span>}
                  {(entry.escalation_count ?? 0) > 0 && (
                    <span
                      className="ml-1 rounded bg-[#fff7e6] px-1.5 py-0.5 text-[10px] font-semibold text-[#9a5b00] dark:bg-[#2a2112] dark:text-[#fbbf24]"
                      title={entry.escalated_at ? `Last escalated ${formatDateTime(entry.escalated_at)}` : undefined}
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
                        ) : (entry.approvals || []).some(vote => vote.approver === currentUser) ? (
                          <span className="text-[10px] text-[#697469] dark:text-[#8fa991]">Your vote recorded; awaiting another admin</span>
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
      )}
    </section>
  );
}
