import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useFormat, useI18n } from "../i18n";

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
  const { t, tf } = useI18n();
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
        setStatus(tf("baselines.save_failed", { detail }));
        return;
      }
      const saved = await response.json() as FindingBaseline;
      setStatus(tf("baselines.registered", { asset_ref: saved.asset_ref, rule: saved.policy_rule_id }));
      setAssetRef("");
      setRuleId("");
      setAlgorithm("");
      setReason("");
      setTtlHours(0);
      await load();
    } catch (err) {
      setStatus(tf("baselines.save_failed", { detail: err instanceof Error ? err.message : t("baselines.request_failed") }));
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
        setStatus(tf("baselines.revoke_failed", { detail }));
        return;
      }
      setStatus(tf("baselines.revoked", { asset_ref: baseline.asset_ref, rule: baseline.policy_rule_id }));
      await load();
    } catch (err) {
      setStatus(tf("baselines.revoke_failed", { detail: err instanceof Error ? err.message : t("baselines.request_failed") }));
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
        <h2 id="finding-baselines-title" className="text-base font-semibold dark:text-[#e8ede9]">{t("baselines.title")}</h2>
        <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">
          {t("baselines.description")}
        </p>
      </div>

      {canManage ? (
        <form onSubmit={(event) => void createBaseline(event)} className="mb-4 grid gap-3 rounded border border-[#edf1ea] p-3 text-xs dark:border-[#2a3a30] md:grid-cols-5">
          <label>
            {t("baselines.asset_ref")}
            <input
              aria-label={t("baselines.asset_ref_aria")}
              required
              value={assetRef}
              onChange={event => setAssetRef(event.target.value)}
              placeholder="src/app.go#L42"
              className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]"
            />
          </label>
          <label>
            {t("baselines.policy_rule")}
            <input
              aria-label={t("baselines.policy_rule_aria")}
              required
              value={ruleId}
              onChange={event => setRuleId(event.target.value)}
              placeholder="JANUS-PQC-002"
              className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]"
            />
          </label>
          <label>
            {t("baselines.algorithm")}
            <input
              aria-label={t("baselines.algorithm_aria")}
              required
              value={algorithm}
              onChange={event => setAlgorithm(event.target.value)}
              placeholder="RSA"
              className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]"
            />
          </label>
          <label>
            {t("baselines.ttl_hours")}
            <input
              aria-label={t("baselines.ttl_hours_aria")}
              type="number"
              min={0}
              max={8760}
              value={ttlHours}
              onChange={event => setTtlHours(Number(event.target.value))}
              className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]"
            />
          </label>
          <label>
            {t("baselines.reason")}
            <input
              aria-label={t("baselines.reason_aria")}
              required
              value={reason}
              onChange={event => setReason(event.target.value)}
              placeholder={t("baselines.reason_placeholder")}
              className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]"
            />
          </label>
          <div className="flex items-center gap-3 md:col-span-5">
            <button type="submit" disabled={submitting} className="rounded bg-[#17211c] px-3 py-2 font-semibold text-white disabled:opacity-50 dark:bg-[#2a3a32]">
              {submitting ? t("baselines.saving") : t("baselines.add")}
            </button>
            {status && <span role="status" className="text-[#4d594f] dark:text-[#8fa991]">{status}</span>}
          </div>
        </form>
      ) : (
        <p className="mb-4 rounded border border-[#edf1ea] p-3 text-xs text-[#697469] dark:border-[#2a3a30] dark:text-[#8fa991]">
          {t("baselines.role_required")}
          {status && <span role="status" className="ml-2">{status}</span>}
        </p>
      )}

      <div className="overflow-x-auto">
        <table className="w-full min-w-[860px] text-left text-xs">
          <thead>
            <tr className="border-b border-[#dfe5dc] dark:border-[#2a3a30]">
              <th className="p-2">{t("baselines.table_scope")}</th>
              <th className="p-2">{t("baselines.table_reason")}</th>
              <th className="p-2">{t("label.status")}</th>
              <th className="p-2">{t("baselines.table_expires")}</th>
              <th className="p-2">{t("baselines.table_created_by")}</th>
              {canManage && <th className="p-2">{t("baselines.table_actions")}</th>}
            </tr>
          </thead>
          <tbody>
            {baselines.length === 0 ? (
              <tr>
                <td colSpan={canManage ? 6 : 5} className="p-3 text-center text-[#697469] dark:text-[#8fa991]">
                  {loading ? t("baselines.loading") : t("baselines.empty")}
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
                  <span className={statusClass(baseline.status)}>{t(`status.${baseline.status}`, baseline.status)}</span>
                </td>
                <td className="p-2 whitespace-nowrap">
                  {formatDateTime(baseline.expires_at, t("common.never"))}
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
                        aria-label={tf("baselines.revoke_aria", { asset_ref: baseline.asset_ref, rule: baseline.policy_rule_id })}
                      >
                        {pendingRevoke === baseline.baseline_id ? t("baselines.revoking") : t("baselines.revoke")}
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
