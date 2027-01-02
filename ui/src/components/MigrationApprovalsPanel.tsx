import { useCallback, useEffect, useState, type FormEvent } from "react";
import { errorMessage } from "../apiError";
import { useFormat, useI18n } from "../i18n";

type ApprovalPolicyView = {
  required_approvals: number;
  configured: boolean;
  updated_by?: string;
};

type ApprovalVote = {
  approver: string;
  decision: string;
  note?: string;
  created_at: string;
};

type CommandApproval = {
  command_id: string;
  host_uuid: string;
  target_service: string;
  config_path: string;
  dry_run: boolean;
  delivery_status: string;
  approval_status: string;
  approval_required: number;
  approval_count: number;
  requester?: string;
  change_ticket?: string;
  issued_at: string;
  approvals?: ApprovalVote[];
};

function authHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

const inputClass = "mt-1 w-full rounded border border-[#dfe5dc] bg-white px-2 py-1 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]";

export function MigrationApprovalsPanel() {
  const { formatNumber } = useFormat();
  const { t, tf } = useI18n();
  const role = localStorage.getItem("janus_role") || "";
  const isAdmin = role === "admin";
  const currentUser = localStorage.getItem("janus_user") || "";

  const [policy, setPolicy] = useState<ApprovalPolicyView>({ required_approvals: 0, configured: false });
  const [policyInput, setPolicyInput] = useState("2");
  const [items, setItems] = useState<CommandApproval[]>([]);
  const [statusFilter, setStatusFilter] = useState("pending");
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState("");
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");

  const loadPolicy = useCallback(async () => {
    const res = await fetch("/api/migrations/approval-policy", { headers: authHeaders() });
    if (!res.ok) throw new Error(await errorMessage(res));
    const data = (await res.json()) as ApprovalPolicyView;
    setPolicy(data);
    setPolicyInput(String(data.configured ? data.required_approvals : 2));
  }, []);

  const loadQueue = useCallback(async (filter: string) => {
    const res = await fetch(`/api/migrations/approvals?status=${encodeURIComponent(filter)}`, { headers: authHeaders() });
    if (!res.ok) throw new Error(await errorMessage(res));
    const data = (await res.json()) as CommandApproval[];
    setItems(Array.isArray(data) ? data : []);
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      await Promise.all([loadPolicy(), loadQueue(statusFilter)]);
    } catch (err) {
      setError(err instanceof Error ? err.message : t("migration_approvals.load_failed"));
    } finally {
      setLoading(false);
    }
  }, [loadPolicy, loadQueue, statusFilter]);

  useEffect(() => {
    void load();
  }, [load]);

  const savePolicy = async (event: FormEvent) => {
    event.preventDefault();
    setStatus("");
    setError("");
    setBusy("policy");
    try {
      const res = await fetch("/api/migrations/approval-policy", {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ required_approvals: Number(policyInput) || 0 }),
      });
      if (!res.ok) throw new Error(await errorMessage(res));
      setStatus(t("migration_approvals.saved"));
      await loadPolicy();
    } catch (err) {
      setError(err instanceof Error ? err.message : t("migration_approvals.save_failed"));
    } finally {
      setBusy("");
    }
  };

  const removePolicy = async () => {
    setStatus("");
    setError("");
    setBusy("policy");
    try {
      const res = await fetch("/api/migrations/approval-policy", { method: "DELETE", headers: authHeaders() });
      if (!res.ok) throw new Error(await errorMessage(res));
      setPolicy({ required_approvals: 0, configured: false });
      setStatus(t("migration_approvals.removed"));
      await loadPolicy();
    } catch (err) {
      setError(err instanceof Error ? err.message : t("migration_approvals.remove_failed"));
    } finally {
      setBusy("");
    }
  };

  const vote = async (entry: CommandApproval, decision: "approve" | "reject") => {
    setStatus("");
    setError("");
    setBusy(entry.command_id);
    try {
      const res = await fetch(`/api/migrations/approvals/${encodeURIComponent(entry.command_id)}`, {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ decision, note: (notes[entry.command_id] || "").trim() }),
      });
      if (!res.ok) throw new Error(await errorMessage(res));
      const updated = (await res.json()) as CommandApproval;
      setStatus(decision === "approve" && updated.approval_status === "pending"
        ? tf("migration_approvals.recorded", { count: formatNumber(updated.approval_count), required: formatNumber(updated.approval_required) })
        : decision === "approve"
          ? tf("migration_approvals.approved", { delivery: updated.delivery_status })
          : tf("migration_approvals.rejected", { delivery: updated.delivery_status }));
      setNotes(prev => ({ ...prev, [entry.command_id]: "" }));
      await loadQueue(statusFilter);
    } catch (err) {
      setError(err instanceof Error ? err.message : t("migration_approvals.vote_failed"));
    } finally {
      setBusy("");
    }
  };

  return (
    <section className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]" aria-labelledby="migration-approvals-heading" data-testid="migration-approvals-panel">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 id="migration-approvals-heading" className="text-sm font-semibold dark:text-[#e8ede9]">{t("migration_approvals.title")}</h2>
          <p className="mt-0.5 text-xs text-[#4d594f] dark:text-[#8fa991]">
            {t("migration_approvals.description")}
          </p>
        </div>
        <span className="text-xs text-[#697469] dark:text-[#8fa991]">
          {policy.configured ? tf("migration_approvals.active", { count: formatNumber(policy.required_approvals) }) : t("migration_approvals.policy_off")}
        </span>
      </div>

      {error && <div role="alert" className="mt-2 rounded border border-[#efb7a5] bg-[#fff4ee] px-2 py-1 text-xs text-[#8b2d16] dark:text-[#f87171]">{error}</div>}
      {status && <div role="status" className="mt-2 rounded bg-[#edf1ea] px-2 py-1 text-xs text-[#287243] dark:bg-[#16281e] dark:text-[#4ade80]">{status}</div>}

      <div className="mt-3 rounded border border-[#edf1ea] p-2.5 text-xs dark:border-[#2a3a30]">
        {isAdmin ? (
          <form onSubmit={event => void savePolicy(event)} className="flex flex-wrap items-end gap-2" aria-label={t("migration_approvals.form_aria")}>
            <label className="w-48 font-medium">
              {t("migration_approvals.required_label")}
              <input aria-label={t("migration_approvals.required_aria")} type="number" min={1} max={10} className={inputClass} value={policyInput} onChange={event => setPolicyInput(event.target.value)} />
            </label>
            <button type="submit" disabled={busy === "policy"} className="h-8 rounded bg-[#17211c] px-3 text-xs font-medium text-white disabled:opacity-50 dark:bg-[#2a3a32]">
              {t("migration_approvals.save_policy")}
            </button>
            {policy.configured && (
              <button type="button" disabled={busy === "policy"} onClick={() => void removePolicy()} className="h-8 rounded border border-[#dfe5dc] px-3 text-xs font-medium disabled:opacity-50 dark:border-[#2a3a30]">
                {t("migration_approvals.remove_policy")}
              </button>
            )}
          </form>
        ) : (
          <p className="text-[#697469] dark:text-[#8fa991]">{t("migration_approvals.admin_required")}</p>
        )}
      </div>

      <div className="mt-3 flex flex-wrap items-center gap-2 text-xs">
        <label className="font-medium">
          {t("migration_approvals.filter_label")}
          <select aria-label={t("migration_approvals.filter_aria")} className="ml-2 rounded border border-[#dfe5dc] px-2 py-1 dark:border-[#2a3a30] dark:bg-[#0d1210]" value={statusFilter} onChange={event => setStatusFilter(event.target.value)}>
            <option value="pending">{t("migration_approvals.option_pending")}</option>
            <option value="approved">{t("migration_approvals.option_approved")}</option>
            <option value="rejected">{t("migration_approvals.option_rejected")}</option>
            <option value="all">{t("migration_approvals.option_all")}</option>
          </select>
        </label>
        <button type="button" onClick={() => void load()} disabled={loading} className="rounded border border-[#dfe5dc] px-2 py-1 dark:border-[#2a3a30]">{t("migration_approvals.refresh")}</button>
      </div>

      <div className="mt-2 overflow-x-auto">
        <table className="w-full text-left text-xs" aria-label={t("migration_approvals.table_aria")}>
          <thead className="text-[#4d594f] dark:text-[#8fa991]">
            <tr>
              <th className="p-2">{t("migration_approvals.col_command")}</th>
              <th className="p-2">{t("migration_approvals.col_requester")}</th>
              <th className="p-2">{t("migration_approvals.col_approvals")}</th>
              <th className="p-2">{t("migration_approvals.col_delivery")}</th>
              {isAdmin && <th className="p-2">{t("migration_approvals.col_vote")}</th>}
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={isAdmin ? 5 : 4} className="p-3 text-center text-[#697469]">{t("migration_approvals.loading")}</td></tr>
            ) : items.length === 0 ? (
              <tr><td colSpan={isAdmin ? 5 : 4} className="p-3 text-center text-[#697469]">{t("migration_approvals.empty")}</td></tr>
            ) : items.map(entry => {
              const alreadyVoted = (entry.approvals || []).some(v => v.approver === currentUser);
              const ownRequest = Boolean(entry.requester && entry.requester === currentUser);
              return (
                <tr key={entry.command_id} className="border-t border-[#edf1ea] align-top dark:border-[#22302a]" data-testid={`approval-command-${entry.command_id}`}>
                  <td className="p-2">
                    <div className="font-mono text-[11px] font-medium dark:text-[#e8ede9]">{entry.command_id.slice(0, 12)}</div>
                    <div className="text-[11px] text-[#697469] dark:text-[#8fa991]">{tf("migration_approvals.on_target", { service: entry.target_service, host: entry.host_uuid.slice(0, 16) })}</div>
                    <div className="text-[11px] text-[#697469] dark:text-[#8fa991]" data-testid={`approval-change-ticket-${entry.command_id}`}>
                      {tf("migration_approvals.change_ticket", { ticket: entry.change_ticket || t("migration_approvals.none") })}
                    </div>
                    {(entry.approvals?.length ?? 0) > 0 && (
                      <div className="mt-0.5 text-[10px] text-[#697469] dark:text-[#8fa991]">
                        {entry.approvals?.map(v => `${v.approver}: ${v.decision}`).join("; ")}
                      </div>
                    )}
                  </td>
                  <td className="p-2">{entry.requester || "-"}</td>
                  <td className="p-2">{tf("migration_approvals.count", { count: formatNumber(entry.approval_count), required: formatNumber(entry.approval_required), status: entry.approval_status })}</td>
                  <td className="p-2 font-mono text-[11px]">{entry.delivery_status}</td>
                  {isAdmin && (
                    <td className="p-2">
                      {entry.approval_status !== "pending" ? (
                        <span className="text-[11px] text-[#697469]">{t("migration_approvals.decided")}</span>
                      ) : ownRequest ? (
                        <span className="text-[11px] text-[#697469]">{t("migration_approvals.own_command")}</span>
                      ) : alreadyVoted ? (
                        <span className="text-[11px] text-[#697469]">{t("migration_approvals.your_vote")}</span>
                      ) : (
                        <div className="space-y-1">
                          <input
                            aria-label={tf("migration_approvals.note_aria", { command: entry.command_id })}
                            maxLength={500}
                            placeholder={t("migration_approvals.note_placeholder")}
                            className="w-36 rounded border border-[#dfe5dc] px-1.5 py-0.5 text-[11px] dark:border-[#2a3a30] dark:bg-[#0d1210]"
                            value={notes[entry.command_id] || ""}
                            onChange={event => setNotes(prev => ({ ...prev, [entry.command_id]: event.target.value }))}
                          />
                          <div className="flex gap-1">
                            <button type="button" disabled={busy === entry.command_id} onClick={() => void vote(entry, "approve")} aria-label={tf("migration_approvals.approve_aria", { command: entry.command_id })} className="rounded bg-[#17211c] px-2 py-0.5 text-[11px] text-white disabled:opacity-50 dark:bg-[#2a3a32]">{t("migration_approvals.approve")}</button>
                            <button type="button" disabled={busy === entry.command_id} onClick={() => void vote(entry, "reject")} aria-label={tf("migration_approvals.reject_aria", { command: entry.command_id })} className="rounded border border-[#efb7a5] px-2 py-0.5 text-[11px] text-[#8b2d16] disabled:opacity-50 dark:text-[#f87171]">{t("migration_approvals.reject")}</button>
                          </div>
                        </div>
                      )}
                    </td>
                  )}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}
