import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import type { Finding } from "../hooks/useApi";
import { useFormat } from "../i18n";

type ComplianceException = {
  exception_id: string;
  tenant_id?: string;
  rule_id: string;
  asset_ref?: string;
  reason: string;
  requested_by: string;
  approved_by: string;
  status: string;
  created_at: string;
  expires_at?: string;
};

function authHeaders(extra: Record<string, string> = {}) {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

function role() {
  return localStorage.getItem("janus_role") || "";
}

function statusClass(status: string) {
  if (status === "active") return "text-[#08734d]";
  if (status === "pending") return "text-[#a15c00]";
  if (status === "expired" || status === "rejected" || status === "revoked") return "text-[#b42318]";
  return "";
}

export function ComplianceExceptions({ findings }: { findings: Finding[] }) {
  const { formatDateTime } = useFormat();
  const [exceptions, setExceptions] = useState<ComplianceException[]>([]);
  const [ruleId, setRuleId] = useState("");
  const [assetRef, setAssetRef] = useState("");
  const [reason, setReason] = useState("");
  const [ttlHours, setTtlHours] = useState(24 * 7);
  const [status, setStatus] = useState("");
  const [pendingAction, setPendingAction] = useState("");
  const canRequest = ["operator", "admin"].includes(role());
  const canApprove = role() === "admin";
  const ruleIds = useMemo(() => Array.from(new Set(findings.map(f => f.policy_rule_id).filter(Boolean))).sort(), [findings]);

  const load = useCallback(async () => {
    if (!["operator", "admin"].includes(role())) return;
    try {
      const response = await fetch("/api/compliance/exceptions", { headers: authHeaders() });
      if (response.ok) setExceptions(await response.json());
    } catch {
      // transient network errors are retried on the next refresh/action
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  const requestException = async (event: FormEvent) => {
    event.preventDefault();
    setStatus("Submitting exception request...");
    const response = await fetch("/api/compliance/exceptions", {
      method: "POST",
      headers: authHeaders({ "content-type": "application/json" }),
      body: JSON.stringify({ rule_id: ruleId, asset_ref: assetRef, reason, ttl_hours: Number(ttlHours) || 0 })
    });
    if (!response.ok) {
      setStatus(`Request failed: ${response.status} ${await response.text()}`);
      return;
    }
    setStatus("Exception requested as pending; an admin (other than the requester) must approve it.");
    setRuleId(""); setAssetRef(""); setReason("");
    await load();
  };

  const act = async (exception: ComplianceException, action: "approve" | "reject" | "revoke") => {
    setPendingAction(`${action}:${exception.exception_id}`);
    const response = action === "revoke"
      ? await fetch(`/api/compliance/exceptions/${encodeURIComponent(exception.exception_id)}`, { method: "DELETE", headers: authHeaders() })
      : await fetch(`/api/compliance/exceptions/${encodeURIComponent(exception.exception_id)}/${action}`, { method: "POST", headers: authHeaders() });
    if (!response.ok) {
      setStatus(`${action} failed: ${response.status} ${await response.text()}`);
    } else {
      const outcome = action === "revoke" ? "revoked" : action === "approve" ? "approved" : "rejected";
      setStatus(`Exception ${outcome}.`);
    }
    setPendingAction("");
    await load();
  };

  if (!canRequest) {
    return (
      <section className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]" aria-labelledby="compliance-exceptions-title">
        <h2 id="compliance-exceptions-title" className="text-base font-semibold dark:text-[#e8ede9]">Compliance Exceptions & Risk Acceptance</h2>
        <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">Operator or admin role is required to view and manage exception waivers.</p>
      </section>
    );
  }

  return (
    <section className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]" aria-labelledby="compliance-exceptions-title" data-testid="compliance-exceptions">
      <div className="mb-4">
        <h2 id="compliance-exceptions-title" className="text-base font-semibold dark:text-[#e8ede9]">Compliance Exceptions & Risk Acceptance</h2>
        <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">
          Requests start pending; an admin who is not the requester must approve before the waiver suppresses compliance failures. Time-bounded waivers auto-expire; revoke early if risk changes.
        </p>
      </div>
      <form onSubmit={requestException} className="mb-4 grid gap-3 rounded border border-[#edf1ea] p-3 text-xs dark:border-[#2a3a30] md:grid-cols-4">
        <label>
          Policy rule
          <input aria-label="Exception rule ID" required list="compliance-rule-ids" value={ruleId} onChange={e => setRuleId(e.target.value)} placeholder="JANUS-PQC-001" className="mt-1 w-full rounded border p-2 dark:bg-[#0d1210]" />
          <datalist id="compliance-rule-ids">{ruleIds.map(id => <option key={id} value={id} />)}</datalist>
        </label>
        <label>
          Asset ref (optional scope)
          <input aria-label="Exception asset ref" value={assetRef} onChange={e => setAssetRef(e.target.value)} placeholder="host:component or blank for rule-wide" className="mt-1 w-full rounded border p-2 dark:bg-[#0d1210]" />
        </label>
        <label>
          TTL hours (0 = no expiry)
          <input aria-label="Exception TTL hours" type="number" min={0} max={43800} value={ttlHours} onChange={e => setTtlHours(Number(e.target.value))} className="mt-1 w-full rounded border p-2 dark:bg-[#0d1210]" />
        </label>
        <label>
          Reason / compensating control
          <input aria-label="Exception reason" required value={reason} onChange={e => setReason(e.target.value)} placeholder="Business justification and compensating controls" className="mt-1 w-full rounded border p-2 dark:bg-[#0d1210]" />
        </label>
        <div className="md:col-span-4 flex items-center gap-3">
          <button type="submit" className="rounded bg-[#17211c] px-3 py-2 font-semibold text-white dark:bg-[#2a3a32]">Request exception</button>
          {status && <span role="status" className="text-[#4d594f] dark:text-[#8fa991]">{status}</span>}
        </div>
      </form>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[820px] text-left text-xs">
          <thead>
            <tr className="border-b border-[#dfe5dc] dark:border-[#2a3a30]">
              <th className="p-2">Rule / scope</th><th className="p-2">Reason</th><th className="p-2">Status</th><th className="p-2">Requested by</th><th className="p-2">Approved by</th><th className="p-2">Expires</th><th className="p-2">Actions</th>
            </tr>
          </thead>
          <tbody>
            {exceptions.length === 0 ? (
              <tr><td colSpan={7} className="p-3 text-center text-[#697469] dark:text-[#8fa991]">No compliance exceptions requested.</td></tr>
            ) : exceptions.map(exc => {
              const expired = exc.status === "active" && exc.expires_at && new Date(exc.expires_at).getTime() <= Date.now();
              const effectiveStatus = expired ? "expired" : exc.status;
              return (
                <tr key={exc.exception_id} className="border-b border-[#edf1ea] dark:border-[#2a3a30]" data-testid={`compliance-exception-${exc.exception_id}`}>
                  <td className="p-2"><strong>{exc.rule_id}</strong><div className="text-[10px] text-[#697469]">{exc.asset_ref || "All assets"}</div></td>
                  <td className="p-2 max-w-64">{exc.reason}</td>
                  <td className="p-2 font-semibold"><span className={statusClass(effectiveStatus)}>{effectiveStatus}</span></td>
                  <td className="p-2">{exc.requested_by || "-"}</td>
                  <td className="p-2">{exc.approved_by || "-"}</td>
                  <td className="p-2 whitespace-nowrap">{formatDateTime(exc.expires_at, "Never")}</td>
                  <td className="p-2">
                    <div className="flex flex-wrap gap-2">
                      {canApprove && effectiveStatus === "pending" && (
                        <>
                          <button type="button" disabled={pendingAction === `approve:${exc.exception_id}`} onClick={() => act(exc, "approve")} className="rounded border px-2 py-1 text-[#08734d]" aria-label={`Approve exception ${exc.rule_id}`}>Approve</button>
                          <button type="button" disabled={pendingAction === `reject:${exc.exception_id}`} onClick={() => act(exc, "reject")} className="rounded border px-2 py-1 text-[#b42318]" aria-label={`Reject exception ${exc.rule_id}`}>Reject</button>
                        </>
                      )}
                      {!["revoked", "rejected"].includes(effectiveStatus) && (
                        <button type="button" disabled={pendingAction === `revoke:${exc.exception_id}`} onClick={() => act(exc, "revoke")} className="rounded border px-2 py-1" aria-label={`Revoke exception ${exc.rule_id}`}>Revoke</button>
                      )}
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}