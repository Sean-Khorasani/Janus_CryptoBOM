import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useFormat } from "../i18n";

type RiskRegisterEntry = {
  entry_id: string;
  title: string;
  description?: string;
  category?: string;
  owner?: string;
  status: string;
  likelihood: number;
  impact: number;
  score: number;
  treatment?: string;
  asset_ref?: string;
  finding_id?: string;
  review_due_at?: string;
  created_by?: string;
  updated_by?: string;
  created_at: string;
  updated_at: string;
};

const STATUS_OPTIONS = ["open", "in_progress", "accepted", "mitigated", "closed"];

function authHeaders(extra: Record<string, string> = {}) {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

function role() {
  return localStorage.getItem("janus_role") || "";
}

export function RiskRegisterPanel() {
  const { formatDate } = useFormat();
  const [entries, setEntries] = useState<RiskRegisterEntry[]>([]);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [category, setCategory] = useState("");
  const [owner, setOwner] = useState("");
  const [likelihood, setLikelihood] = useState("3");
  const [impact, setImpact] = useState("3");
  const [treatment, setTreatment] = useState("");
  const [assetRef, setAssetRef] = useState("");
  const [findingId, setFindingId] = useState("");
  const [reviewDue, setReviewDue] = useState("");
  const [loading, setLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [pendingUpdate, setPendingUpdate] = useState("");
  const [pendingDelete, setPendingDelete] = useState("");
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const canManage = ["operator", "admin"].includes(role());
  const previewScore = Number(likelihood) * Number(impact);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/risk-register", { headers: authHeaders() });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const rows = await res.json();
      setEntries(Array.isArray(rows) ? rows : []);
    } catch {
      setEntries([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void load(); }, [load]);

  const createEntry = async (event: FormEvent) => {
    event.preventDefault();
    setStatus("");
    setError("");
    if (!title.trim()) {
      setError("Title is required.");
      return;
    }
    const due = reviewDue ? new Date(reviewDue) : null;
    if (reviewDue && (!due || Number.isNaN(due.getTime()))) {
      setError("Review due must be a valid date/time.");
      return;
    }
    setSubmitting(true);
    try {
      const res = await fetch("/api/risk-register", {
        method: "POST",
        headers: authHeaders({ "content-type": "application/json" }),
        body: JSON.stringify({
          title: title.trim(),
          description: description.trim(),
          category: category.trim(),
          owner: owner.trim(),
          likelihood: Number(likelihood),
          impact: Number(impact),
          treatment: treatment.trim(),
          asset_ref: assetRef.trim(),
          finding_id: findingId.trim(),
          review_due_at: due ? due.toISOString() : "",
        }),
      });
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          const body = await res.json() as { error?: string };
          if (body?.error) detail = body.error;
        } catch { /* keep status */ }
        setError(`Create failed: ${detail}`);
        return;
      }
      const saved = await res.json() as RiskRegisterEntry;
      setStatus(`Risk "${saved.title}" added with score ${saved.score}.`);
      setTitle("");
      setDescription("");
      setCategory("");
      setOwner("");
      setLikelihood("3");
      setImpact("3");
      setTreatment("");
      setAssetRef("");
      setFindingId("");
      setReviewDue("");
      await load();
    } catch (err) {
      setError(`Create failed: ${err instanceof Error ? err.message : "request failed"}`);
    } finally {
      setSubmitting(false);
    }
  };

  const updateStatus = async (entry: RiskRegisterEntry, nextStatus: string) => {
    setStatus("");
    setError("");
    setPendingUpdate(entry.entry_id);
    try {
      const res = await fetch(`/api/risk-register/${encodeURIComponent(entry.entry_id)}`, {
        method: "PUT",
        headers: authHeaders({ "content-type": "application/json" }),
        body: JSON.stringify({
          title: entry.title,
          description: entry.description || "",
          category: entry.category || "",
          owner: entry.owner || "",
          status: nextStatus,
          likelihood: entry.likelihood,
          impact: entry.impact,
          treatment: entry.treatment || "",
          asset_ref: entry.asset_ref || "",
          finding_id: entry.finding_id || "",
          review_due_at: entry.review_due_at || "",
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
      const saved = await res.json() as RiskRegisterEntry;
      setEntries(prev => prev.map(item => item.entry_id === saved.entry_id ? saved : item));
      setStatus(`Risk "${saved.title}" marked ${saved.status.replace("_", " ")}.`);
    } catch (err) {
      setError(`Status update failed: ${err instanceof Error ? err.message : "request failed"}`);
    } finally {
      setPendingUpdate("");
    }
  };

  const removeEntry = async (entry: RiskRegisterEntry) => {
    setStatus("");
    setError("");
    setPendingDelete(entry.entry_id);
    try {
      const res = await fetch(`/api/risk-register/${encodeURIComponent(entry.entry_id)}`, {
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
      setEntries(prev => prev.filter(item => item.entry_id !== entry.entry_id));
      setStatus(`Risk "${entry.title}" deleted.`);
    } catch (err) {
      setError(`Delete failed: ${err instanceof Error ? err.message : "request failed"}`);
    } finally {
      setPendingDelete("");
    }
  };

  return (
    <section className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]" aria-labelledby="risk-register-title" data-testid="risk-register">
      <div className="mb-4">
        <h2 id="risk-register-title" className="text-base font-semibold dark:text-[#e8ede9]">Risk Register</h2>
        <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">
          Track cryptographic and operational risks with 5x5 likelihood/impact scoring, owners and treatment plans.
        </p>
      </div>

      {status && <p role="status" className="mb-3 rounded border border-[#cfe3d4] bg-[#eef7f0] px-3 py-2 text-xs text-[#287243] dark:border-[#2f6638] dark:bg-[#16281e] dark:text-[#4ade80]">{status}</p>}
      {error && <p role="alert" className="mb-3 rounded border border-[#efb7a5] bg-[#fff4ee] px-3 py-2 text-xs text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">{error}</p>}

      {canManage ? (
        <form onSubmit={(event) => void createEntry(event)} className="mb-4 grid gap-3 rounded border border-[#edf1ea] p-3 text-xs dark:border-[#2a3a30] md:grid-cols-4">
          <label className="md:col-span-2">
            Title
            <input aria-label="Risk title" required maxLength={200} value={title} onChange={event => setTitle(event.target.value)} placeholder="RSA-1024 signing key" className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label>
            Category
            <input aria-label="Risk category" maxLength={64} value={category} onChange={event => setCategory(event.target.value)} placeholder="cryptographic" className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label>
            Owner
            <input aria-label="Risk owner" maxLength={120} value={owner} onChange={event => setOwner(event.target.value)} placeholder="alice" className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label>
            Likelihood (1-5)
            <select aria-label="Risk likelihood" value={likelihood} onChange={event => setLikelihood(event.target.value)} className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]">
              {[1, 2, 3, 4, 5].map(value => <option key={value} value={String(value)}>{value}</option>)}
            </select>
          </label>
          <label>
            Impact (1-5)
            <select aria-label="Risk impact" value={impact} onChange={event => setImpact(event.target.value)} className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]">
              {[1, 2, 3, 4, 5].map(value => <option key={value} value={String(value)}>{value}</option>)}
            </select>
          </label>
          <label>
            Review due
            <input aria-label="Risk review due" type="datetime-local" value={reviewDue} onChange={event => setReviewDue(event.target.value)} className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label>
            Asset ref
            <input aria-label="Risk asset ref" maxLength={1024} value={assetRef} onChange={event => setAssetRef(event.target.value)} placeholder="host-1" className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label className="md:col-span-2">
            Description
            <input aria-label="Risk description" maxLength={2000} value={description} onChange={event => setDescription(event.target.value)} className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label className="md:col-span-2">
            Treatment
            <input aria-label="Risk treatment" maxLength={2000} value={treatment} onChange={event => setTreatment(event.target.value)} placeholder="Rotate to ML-DSA" className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label>
            Finding id
            <input aria-label="Risk finding id" maxLength={128} value={findingId} onChange={event => setFindingId(event.target.value)} className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <div className="flex items-end gap-3 md:col-span-4">
            <button type="submit" disabled={submitting} className="rounded bg-[#17211c] px-3 py-2 font-semibold text-white disabled:opacity-50 dark:bg-[#2a3a32]">
              {submitting ? "Adding..." : "Add risk"}
            </button>
            <span className="text-[11px] text-[#4d594f] dark:text-[#8fa991]">Score preview: {previewScore}</span>
          </div>
        </form>
      ) : (
        <p className="mb-4 rounded border border-[#edf1ea] p-3 text-xs text-[#697469] dark:border-[#2a3a30] dark:text-[#8fa991]">
          Operator or admin role is required to create, update or delete risk register entries.
        </p>
      )}

      <div className="overflow-x-auto">
        <table aria-label="Risk register" className="w-full min-w-[980px] text-left text-xs">
          <thead>
            <tr className="border-b border-[#dfe5dc] dark:border-[#2a3a30]">
              <th className="p-2">Risk</th><th className="p-2">Category</th><th className="p-2">Owner</th><th className="p-2">Status</th>
              <th className="p-2">L</th><th className="p-2">I</th><th className="p-2">Score</th><th className="p-2">Treatment</th><th className="p-2">Review due</th>
              {canManage && <th className="p-2">Actions</th>}
            </tr>
          </thead>
          <tbody>
            {entries.length === 0 ? (
              <tr><td colSpan={canManage ? 10 : 9} className="p-3 text-center text-[#697469] dark:text-[#8fa991]">{loading ? "Loading risk register..." : "No risk register entries."}</td></tr>
            ) : entries.map(entry => (
              <tr key={entry.entry_id} className="border-b border-[#edf1ea] align-top dark:border-[#2a3a30]" data-testid={`risk-entry-${entry.entry_id}`}>
                <td className="p-2">
                  <div className="font-medium dark:text-[#e8ede9]">{entry.title}</div>
                  {entry.description && <div className="mt-0.5 text-[11px] text-[#697469] dark:text-[#8fa991]">{entry.description}</div>}
                </td>
                <td className="p-2">{entry.category || "-"}</td>
                <td className="p-2">{entry.owner || "-"}</td>
                <td className="p-2">
                  {canManage ? (
                    <select
                      aria-label={`Risk status for ${entry.title}`}
                      value={entry.status}
                      disabled={pendingUpdate === entry.entry_id || pendingDelete === entry.entry_id}
                      onChange={event => void updateStatus(entry, event.target.value)}
                      className="rounded border border-[#dfe5dc] px-2 py-1 dark:border-[#2a3a30] dark:bg-[#0d1210]"
                    >
                      {STATUS_OPTIONS.map(option => <option key={option} value={option}>{option.replace("_", " ")}</option>)}
                    </select>
                  ) : entry.status.replace("_", " ")}
                </td>
                <td className="p-2">{entry.likelihood}</td>
                <td className="p-2">{entry.impact}</td>
                <td className="p-2 font-semibold dark:text-[#e8ede9]" data-testid={`risk-score-${entry.entry_id}`}>{entry.score}</td>
                <td className="p-2 max-w-64">{entry.treatment || "-"}</td>
                <td className="p-2 whitespace-nowrap">{entry.review_due_at ? formatDate(entry.review_due_at) : "-"}</td>
                {canManage && (
                  <td className="p-2">
                    <button
                      type="button"
                      disabled={pendingDelete === entry.entry_id || pendingUpdate === entry.entry_id}
                      onClick={() => void removeEntry(entry)}
                      className="rounded border border-[#dfe5dc] px-2 py-1 text-[#b42318] disabled:opacity-50 dark:border-[#2a3a30] dark:text-[#f87171]"
                      aria-label={`Delete risk ${entry.title}`}
                    >
                      {pendingDelete === entry.entry_id ? "Deleting..." : "Delete"}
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
