import { useCallback, useEffect, useState, type FormEvent } from "react";
import type { PolicyProfile } from "../hooks/useApi";

type PolicyProposal = {
  proposal_id: string;
  version: string;
  action: string;
  profile: PolicyProfile;
  note?: string;
  status: string;
  requested_by: string;
  requested_at: string;
  decided_by?: string;
  decided_at?: string;
  decision_note?: string;
};

function authHeaders(extra: Record<string, string> = {}) {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

function role() {
  return localStorage.getItem("janus_role") || "";
}

function currentUser() {
  return localStorage.getItem("janus_user") || "";
}

function statusClass(status: string) {
  if (status === "approved") return "text-[#08734d] dark:text-[#4ade80]";
  if (status === "pending") return "text-[#a15c00] dark:text-[#fbbf24]";
  return "text-[#b42318] dark:text-[#f87171]";
}

export function PolicyProposalsPanel({ activePolicy, policies, onPolicyChanged }: {
  activePolicy: string;
  policies: PolicyProfile[];
  onPolicyChanged?: () => void | Promise<void>;
}) {
  const [version, setVersion] = useState(activePolicy || policies[0]?.version || "");
  const [proposals, setProposals] = useState<PolicyProposal[]>([]);
  const [profileJson, setProfileJson] = useState("");
  const [note, setNote] = useState("");
  const [message, setMessage] = useState("");
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState("");
  const canManage = ["operator", "admin"].includes(role());
  const canApprove = role() === "admin";

  const selectedProfile = policies.find(p => p.version === version);

  useEffect(() => {
    if (!version && (activePolicy || policies.length > 0)) {
      setVersion(activePolicy || policies[0]?.version || "");
    }
  }, [activePolicy, policies, version]);

  useEffect(() => {
    if (selectedProfile) setProfileJson(JSON.stringify(selectedProfile, null, 2));
  }, [version, selectedProfile]);

  const load = useCallback(async () => {
    if (!version || !canManage) return;
    setLoading(true);
    try {
      const res = await fetch(`/api/policies/${encodeURIComponent(version)}/proposals`, { headers: authHeaders() });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json() as { proposals?: PolicyProposal[] };
      setProposals(Array.isArray(data.proposals) ? data.proposals : []);
    } catch {
      setProposals([]);
    } finally {
      setLoading(false);
    }
  }, [version, canManage]);

  useEffect(() => { void load(); }, [load]);

  const propose = async (event: FormEvent) => {
    event.preventDefault();
    setMessage("");
    let profile: unknown;
    try {
      profile = JSON.parse(profileJson);
    } catch {
      setMessage("Proposal profile must be valid JSON.");
      return;
    }
    setBusy("propose");
    try {
      const res = await fetch(`/api/policies/${encodeURIComponent(version)}/proposals`, {
        method: "POST",
        headers: authHeaders({ "content-type": "application/json" }),
        body: JSON.stringify({ profile, note, action: "update" }),
      });
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          const body = await res.json() as { error?: string };
          if (body?.error) detail = body.error;
        } catch { /* keep status */ }
        setMessage(`Proposal failed: ${detail}`);
        return;
      }
      setMessage("Policy change proposed for review.");
      setNote("");
      await load();
    } catch (err) {
      setMessage(`Proposal failed: ${err instanceof Error ? err.message : "request failed"}`);
    } finally {
      setBusy("");
    }
  };

  const decide = async (proposal: PolicyProposal, action: "approve" | "reject") => {
    setMessage("");
    setBusy(`${action}:${proposal.proposal_id}`);
    try {
      const res = await fetch(`/api/policies/${encodeURIComponent(version)}/proposals/${encodeURIComponent(proposal.proposal_id)}/${action}`, {
        method: "POST",
        headers: authHeaders({ "content-type": "application/json" }),
        body: JSON.stringify({}),
      });
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          const body = await res.json() as { error?: string };
          if (body?.error) detail = body.error;
        } catch { /* keep status */ }
        setMessage(`${action === "approve" ? "Approval" : "Rejection"} failed: ${detail}`);
        return;
      }
      setMessage(action === "approve" ? "Policy proposal approved and applied." : "Policy proposal rejected.");
      await load();
      if (action === "approve" && onPolicyChanged) await onPolicyChanged();
    } catch (err) {
      setMessage(`${action === "approve" ? "Approval" : "Rejection"} failed: ${err instanceof Error ? err.message : "request failed"}`);
    } finally {
      setBusy("");
    }
  };

  if (!canManage) {
    return (
      <section className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]" aria-labelledby="policy-proposals-title">
        <h2 id="policy-proposals-title" className="text-base font-semibold dark:text-[#e8ede9]">Policy Change Proposals</h2>
        <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">Operator or admin role is required to propose or review policy changes.</p>
      </section>
    );
  }

  return (
    <section className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]" aria-labelledby="policy-proposals-title" data-testid="policy-proposals">
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 id="policy-proposals-title" className="text-base font-semibold dark:text-[#e8ede9]">Policy Change Proposals (Maker-Checker)</h2>
          <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">
            Proposed changes do not apply until a different admin approves them; approvals create an `approved` revision snapshot.
          </p>
        </div>
        <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
          Policy version
          <select
            aria-label="Proposal policy version"
            value={version}
            onChange={event => { setVersion(event.target.value); setMessage(""); }}
            className="ml-2 h-8 rounded border border-[#dfe5dc] bg-white px-2 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
          >
            {policies.map(p => <option key={p.version} value={p.version}>{p.version}</option>)}
            {version && !policies.some(p => p.version === version) && <option value={version}>{version}</option>}
          </select>
        </label>
      </div>

      <form onSubmit={(event) => void propose(event)} className="mb-4 grid gap-3 rounded border border-[#edf1ea] p-3 text-xs dark:border-[#2a3a30] md:grid-cols-[1fr_260px]">
        <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
          Proposed profile JSON
          <textarea
            aria-label="Proposal profile JSON"
            value={profileJson}
            onChange={event => setProfileJson(event.target.value)}
            rows={7}
            className="mt-1 w-full rounded border border-[#dfe5dc] bg-white p-2 font-mono text-[11px] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
          />
        </label>
        <div className="flex flex-col gap-2">
          <label className="font-medium text-[#4d594f] dark:text-[#a8bbab]">
            Change note
            <input
              aria-label="Proposal note"
              value={note}
              maxLength={256}
              onChange={event => setNote(event.target.value)}
              placeholder="Why this change is needed"
              className="mt-1 w-full rounded border border-[#dfe5dc] bg-white p-2 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
            />
          </label>
          <button type="submit" disabled={busy === "propose" || !version} className="rounded bg-[#17211c] px-3 py-2 font-semibold text-white disabled:opacity-50 dark:bg-[#2a3a32]">
            {busy === "propose" ? "Proposing..." : "Propose change"}
          </button>
          {message && <span role="status" className="text-[#4d594f] dark:text-[#8fa991]">{message}</span>}
        </div>
      </form>

      <div className="overflow-x-auto">
        <table className="w-full min-w-[820px] text-left text-xs">
          <thead>
            <tr className="border-b border-[#dfe5dc] dark:border-[#2a3a30]">
              <th className="p-2">Status</th><th className="p-2">Action / version</th><th className="p-2">Note</th>
              <th className="p-2">Requested by</th><th className="p-2">Decided by</th><th className="p-2">Actions</th>
            </tr>
          </thead>
          <tbody>
            {proposals.length === 0 ? (
              <tr><td colSpan={6} className="p-3 text-center text-[#697469] dark:text-[#8fa991]">{loading ? "Loading proposals..." : "No proposals for this policy version."}</td></tr>
            ) : proposals.map(proposal => {
              const ownProposal = proposal.requested_by === currentUser();
              return (
                <tr key={proposal.proposal_id} className="border-b border-[#edf1ea] dark:border-[#2a3a30]" data-testid={`policy-proposal-${proposal.proposal_id}`}>
                  <td className="p-2 font-semibold"><span className={statusClass(proposal.status)}>{proposal.status}</span></td>
                  <td className="p-2">{proposal.action} · {proposal.version}</td>
                  <td className="p-2 max-w-64">{proposal.note || "-"}</td>
                  <td className="p-2">{proposal.requested_by}</td>
                  <td className="p-2">{proposal.decided_by || "-"}{proposal.decision_note ? <div className="text-[10px] text-[#697469]">{proposal.decision_note}</div> : null}</td>
                  <td className="p-2">
                    {canApprove && proposal.status === "pending" && (
                      <div className="flex flex-wrap gap-2">
                        <button
                          type="button"
                          disabled={ownProposal || busy === `approve:${proposal.proposal_id}`}
                          title={ownProposal ? "A different admin must approve your proposal" : undefined}
                          onClick={() => void decide(proposal, "approve")}
                          className="rounded border border-[#dfe5dc] px-2 py-1 text-[#08734d] disabled:opacity-40 dark:border-[#2a3a30] dark:text-[#4ade80]"
                          aria-label={`Approve proposal ${proposal.proposal_id}`}
                        >
                          Approve
                        </button>
                        <button
                          type="button"
                          disabled={ownProposal || busy === `reject:${proposal.proposal_id}`}
                          title={ownProposal ? "A different admin must review your proposal" : undefined}
                          onClick={() => void decide(proposal, "reject")}
                          className="rounded border border-[#dfe5dc] px-2 py-1 text-[#b42318] disabled:opacity-40 dark:border-[#2a3a30] dark:text-[#f87171]"
                          aria-label={`Reject proposal ${proposal.proposal_id}`}
                        >
                          Reject
                        </button>
                      </div>
                    )}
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
