import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useFormat } from "../i18n";

type FindingBaseline = {
  baseline_id: string;
  asset_ref: string;
  policy_rule_id: string;
  algorithm: string;
  reason: string;
  status: string;
  expires_at?: string;
  created_by?: string;
  created_at: string;
  revoked_at?: string;
  revoked_by?: string;
};

function authHeaders(extra: Record<string, string> = {}) {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

function role() {
  return localStorage.getItem("janus_role") || "";
}

function statusClass(status: string) {
  if (status === "active") return "text-[#08734d] dark:text-[#4ade80]";
  if (status === "expired") return "text-[#a15c00] dark:text-[#fbbf24]";
  return "text-[#b42318] dark:text-[#f87171]";
}

export function FindingBaselinesPanel() {
  const { formatDateTime } = useFormat();
  const [baselines, setBaselines] = useState<FindingBaseline[]>([]);
  const [assetRef, setAssetRef] = useState("");
  const [ruleId, setRuleId] = useState("");
  const [algorithm, setAlgorithm] = useState("");
  const [reason, setReason] = useState("");
  const [ttlHours, setTtlHours] = useState(0);
  const [loading, setLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [pendingRevoke, setPendingRevoke] = useState("");
  const [status, setStatus] = useState("");
  const canManage = ["operator", "admin"].includes(role());

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const response = await fetch("/api/finding-baselines", { headers: authHeaders() });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const rows = await response.json();
      setBaselines(Array.isArray(rows) ? rows : []);
    } catch {
      setBaselines([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void load(); }, [load]);

  const createBaseline = async (event: FormEvent) => {
    event.preventDefault();
    if (submitting) return;
    setSubmitting(true);
    setStatus("");
    const payload: Record<string, unknown> = {
      asset_ref: assetRef,
      policy_rule_id: ruleId,
      algorithm,
      reason,
    };
    if (Number(ttlHours) > 0) payload.ttl_hours = Number(ttlHours);
    try {
      const response = await fetch("/api/finding-baselines", {
        method: "POST",
        headers: authHeaders({ "content-type": "application/json" }),
        body: JSON.stringify(payload),
      });
      if (!response.ok) {
        let detail = `HTTP ${response.status}`;
        try {
          const body = await response.json() as { error?: string };
          if (body?.error) detail = body.error;
        } catch { /* keep HTTP status */ }
        setStatus(`Baseline save failed: ${detail}`);
        return;
      }
      const saved = await response.json() as FindingBaseline;
      setStatus(`Baseline registered for ${saved.asset_ref} (${saved.policy_rule_id}).`);
      setAssetRef("");
      setRuleId("");
      setAlgorithm("");
      setReason("");
      setTtlHours(0);
      await load();
    } catch (err) {
      setStatus(`Baseline save failed: ${err instanceof Error ? err.message : "request failed"}`);
    } finally {
      setSubmitting(false);
    }
  };

  const revokeBaseline = async (baseline: FindingBaseline) => {
    setPendingRevoke(baseline.baseline_id);
    setStatus("");
    try {
      const response = await fetch(`/api/finding-baselines/${encodeURIComponent(baseline.baseline_id)}`, {
        method: "DELETE",
        headers: authHeaders(),
      });
      if (!response.ok) {
        let detail = `HTTP ${response.status}`;
        try {
          const body = await response.json() as { error?: string };
          if (body?.error) detail = body.error;
        } catch { /* keep HTTP status */ }
        setStatus(`Revoke failed: ${detail}`);
        return;
      }
      setStatus(`Baseline revoked for ${baseline.asset_ref} (${baseline.policy_rule_id}).`);
      await load();
    } catch (err) {
      setStatus(`Revoke failed: ${err instanceof Error ? err.message : "request failed"}`);
    } finally {
      setPendingRevoke("");
    }
  };

  return (
    <section
      className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]"
      aria-labelledby="finding-baselines-title"
      data-testid="finding-baselines"
    >
      <div className="mb-4">
        <h2 id="finding-baselines-title" className="text-base font-semibold dark:text-[#e8ede9]">Finding Baselines &amp; Suppression</h2>
        <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">
          Active tenant baselines suppress matching findings and Overview scoring until they expire or are revoked. Every change is audited.
        </p>
      </div>

      {canManage ? (
        <form onSubmit={(event) => void createBaseline(event)} className="mb-4 grid gap-3 rounded border border-[#edf1ea] p-3 text-xs dark:border-[#2a3a30] md:grid-cols-5">
          <label>
            Asset ref
            <input
              aria-label="Baseline asset ref"
              required
              value={assetRef}
              onChange={event => setAssetRef(event.target.value)}
              placeholder="src/app.go#L42"
              className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]"
            />
          </label>
          <label>
            Policy rule
            <input
              aria-label="Baseline policy rule"
              required
              value={ruleId}
              onChange={event => setRuleId(event.target.value)}
              placeholder="JANUS-PQC-002"
              className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]"
            />
          </label>
          <label>
            Algorithm
            <input
              aria-label="Baseline algorithm"
              required
              value={algorithm}
              onChange={event => setAlgorithm(event.target.value)}
              placeholder="RSA"
              className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]"
            />
          </label>
          <label>
            TTL hours (0 = no expiry)
            <input
              aria-label="Baseline TTL hours"
              type="number"
              min={0}
              max={8760}
              value={ttlHours}
              onChange={event => setTtlHours(Number(event.target.value))}
              className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]"
            />
          </label>
          <label>
            Reason
            <input
              aria-label="Baseline reason"
              required
              value={reason}
              onChange={event => setReason(event.target.value)}
              placeholder="Accepted legacy exposure"
              className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]"
            />
          </label>
          <div className="flex items-center gap-3 md:col-span-5">
            <button type="submit" disabled={submitting} className="rounded bg-[#17211c] px-3 py-2 font-semibold text-white disabled:opacity-50 dark:bg-[#2a3a32]">
              {submitting ? "Saving..." : "Add baseline"}
            </button>
            {status && <span role="status" className="text-[#4d594f] dark:text-[#8fa991]">{status}</span>}
          </div>
        </form>
      ) : (
        <p className="mb-4 rounded border border-[#edf1ea] p-3 text-xs text-[#697469] dark:border-[#2a3a30] dark:text-[#8fa991]">
          Operator or admin role is required to add or revoke finding baselines.
          {status && <span role="status" className="ml-2">{status}</span>}
        </p>
      )}

      <div className="overflow-x-auto">
        <table className="w-full min-w-[860px] text-left text-xs">
          <thead>
            <tr className="border-b border-[#dfe5dc] dark:border-[#2a3a30]">
              <th className="p-2">Scope</th>
              <th className="p-2">Reason</th>
              <th className="p-2">Status</th>
              <th className="p-2">Expires</th>
              <th className="p-2">Created by</th>
              {canManage && <th className="p-2">Actions</th>}
            </tr>
          </thead>
          <tbody>
            {baselines.length === 0 ? (
              <tr>
                <td colSpan={canManage ? 6 : 5} className="p-3 text-center text-[#697469] dark:text-[#8fa991]">
                  {loading ? "Loading baselines..." : "No finding baselines registered."}
                </td>
              </tr>
            ) : baselines.map(baseline => (
              <tr key={baseline.baseline_id} className="border-b border-[#edf1ea] dark:border-[#2a3a30]" data-testid={`finding-baseline-${baseline.baseline_id}`}>
                <td className="p-2">
                  <strong className="font-mono">{baseline.asset_ref}</strong>
                  <div className="text-[10px] text-[#697469] dark:text-[#8fa991]">{baseline.policy_rule_id} · {baseline.algorithm}</div>
                </td>
                <td className="p-2 max-w-64">{baseline.reason}</td>
                <td className="p-2 font-semibold">
                  <span className={statusClass(baseline.status)}>{baseline.status}</span>
                </td>
                <td className="p-2 whitespace-nowrap">
                  {formatDateTime(baseline.expires_at, "Never")}
                </td>
                <td className="p-2">{baseline.created_by || "-"}</td>
                {canManage && (
                  <td className="p-2">
                    {baseline.status !== "revoked" && (
                      <button
                        type="button"
                        disabled={pendingRevoke === baseline.baseline_id}
                        onClick={() => void revokeBaseline(baseline)}
                        className="rounded border border-[#dfe5dc] px-2 py-1 text-[#b42318] disabled:opacity-50 dark:border-[#2a3a30] dark:text-[#f87171]"
                        aria-label={`Revoke baseline ${baseline.asset_ref} ${baseline.policy_rule_id}`}
                      >
                        {pendingRevoke === baseline.baseline_id ? "Revoking..." : "Revoke"}
                      </button>
                    )}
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
