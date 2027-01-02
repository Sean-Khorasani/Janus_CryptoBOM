import { useEffect, useState } from "react";
import { PolicyProfile } from "../hooks/useApi";
import { PolicyProposalsPanel } from "./PolicyProposalsPanel";
import { errorMessage } from "../apiError";
import { Shield, CheckCircle, AlertCircle, ChevronDown, ChevronUp, Clock } from "lucide-react";
import { SeverityBadge, Empty } from "./FindingsGrid";
import { useFormat } from "../i18n";

// ---------------------------------------------------------------------------
// Compliance Rules types
// ---------------------------------------------------------------------------

interface ControlRule {
  rule_id: string;
  title: string;
  description: string;
  rationale: string;
  framework_refs: string[];
  effective_date: string;
  expiry_date?: string;
  severity: number;
  remediation_hint: string;
}

interface ControlPack {
  pack_id: string;
  name: string;
  version: string;
  effective_date: string;
  rules: ControlRule[];
}

function getAuthHeaders(): Record<string, string> {
  const token = localStorage.getItem("janus_token");
  const headers: Record<string, string> = {};
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }
  return headers;
}

// ---------------------------------------------------------------------------
// Compliance Rules Panel
// ---------------------------------------------------------------------------

function ComplianceRulesPanel() {
  const [open, setOpen] = useState(false);
  const [pack, setPack] = useState<ControlPack | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedRule, setSelectedRule] = useState<ControlRule | null>(null);

  const loadRules = () => {
    if (pack !== null) {
      setOpen(!open);
      return;
    }
    setOpen(true);
    setLoading(true);
    setError(null);
    fetch("/api/policy/rules", { headers: getAuthHeaders() })
      .then((res) => {
        if (!res.ok) throw new Error(`Request failed: ${res.status}`);
        return res.json();
      })
      .then((data: ControlPack) => {
        setPack(data);
      })
      .catch((err: unknown) => {
        setError(err instanceof Error ? err.message : "Failed to load rules");
      })
      .finally(() => setLoading(false));
  };

  return (
    <div className="rounded-md border border-[#dfe5dc] bg-white dark:border-[#2a3a30] dark:bg-[#1a2620]">
      {/* Collapsible header */}
      <button
        type="button"
        onClick={loadRules}
        className="flex w-full items-center justify-between px-5 py-4 text-left"
        aria-expanded={open}
      >
        <div className="flex items-center gap-3">
          <Shield size={18} className="text-[#11845b] dark:text-[#3da06a]" aria-hidden="true" />
          <div>
            <span className="text-sm font-bold text-[#17211c] dark:text-[#e8ede9]">Control Pack</span>
            {pack && (
              <span className="ml-2 text-xs text-[#697469] dark:text-[#8fa991]">
                {pack.name} · v{pack.version} · effective {pack.effective_date}
              </span>
            )}
          </div>
        </div>
        {open
          ? <ChevronUp size={16} className="text-[#697469] dark:text-[#8fa991]" aria-hidden="true" />
          : <ChevronDown size={16} className="text-[#697469] dark:text-[#8fa991]" aria-hidden="true" />
        }
      </button>

      {open && (
        <div className="border-t border-[#dfe5dc] px-5 pb-5 pt-4 dark:border-[#2a3a30]">
          {loading && (
            <div className="py-6 text-center text-sm text-[#697469] dark:text-[#8fa991]">
              Loading control pack...
            </div>
          )}
          {error && !loading && (
            <div className="flex items-center gap-2 rounded-md border border-[#efb7a5] bg-[#fff4ee] px-3 py-2 text-sm text-[#8b2d16] dark:border-[#f87171] dark:bg-[#2d1518] dark:text-[#f87171]">
              <AlertCircle size={15} aria-hidden="true" />
              <span>{error}</span>
            </div>
          )}
          {!loading && !error && pack && pack.rules.length === 0 && (
            <Empty label="No rules in control pack" />
          )}
          {!loading && !error && pack && pack.rules.length > 0 && (
            <div className="overflow-auto">
              <table className="w-full min-w-[640px] text-left text-sm">
                <thead className="border-b border-[#dfe5dc] text-xs uppercase text-[#697469] dark:border-[#2a3a30] dark:text-[#8fa991]">
                  <tr>
                    <th className="py-2 pr-3" scope="col">Rule ID</th>
                    <th className="py-2 pr-3" scope="col">Title</th>
                    <th className="py-2 pr-3" scope="col">Severity</th>
                    <th className="py-2" scope="col">Framework Refs</th>
                  </tr>
                </thead>
                <tbody>
                  {pack.rules.map((rule) => (
                    <tr
                      key={rule.rule_id}
                      className="border-b border-[#edf1ea] hover:bg-[#edf1ea]/40 cursor-pointer transition-colors dark:border-[#2a3a30] dark:hover:bg-[#22302a]/40"
                      onClick={() => setSelectedRule(selectedRule?.rule_id === rule.rule_id ? null : rule)}
                      tabIndex={0}
                      onKeyDown={(e) => { if (e.key === "Enter") setSelectedRule(selectedRule?.rule_id === rule.rule_id ? null : rule); }}
                      role="button"
                      aria-expanded={selectedRule?.rule_id === rule.rule_id}
                      aria-label={`Rule ${rule.rule_id}: ${rule.title}`}
                    >
                      <td className="py-2 pr-3 font-mono text-xs text-[#17211c] dark:text-[#e8ede9]">{rule.rule_id}</td>
                      <td className="py-2 pr-3 max-w-[260px]">
                        <span className="font-medium text-[#17211c] dark:text-[#e8ede9]">{rule.title}</span>
                      </td>
                      <td className="py-2 pr-3"><SeverityBadge severity={rule.severity} /></td>
                      <td className="py-2">
                        <div className="flex flex-wrap gap-1">
                          {(rule.framework_refs ?? []).map((ref) => (
                            <span
                              key={ref}
                              className="rounded bg-[#edf1ea] px-1.5 py-0.5 font-mono text-[10px] text-[#4d594f] dark:bg-[#22302a] dark:text-[#6b7e6f]"
                            >
                              {ref}
                            </span>
                          ))}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {/* Rule detail expansion */}
          {selectedRule && (
            <div className="mt-4 rounded-md border border-[#dfe5dc] bg-[#f7f8f5] p-4 dark:border-[#2a3a30] dark:bg-[#0d1210]">
              <div className="flex items-start justify-between gap-2 mb-2">
                <h4 className="text-sm font-bold text-[#17211c] dark:text-[#e8ede9]">{selectedRule.title}</h4>
                <button
                  type="button"
                  onClick={() => setSelectedRule(null)}
                  className="rounded p-0.5 text-[#697469] hover:bg-[#edf1ea] dark:text-[#8fa991] dark:hover:bg-[#22302a]"
                  aria-label="Close rule details"
                >
                  <ChevronUp size={14} aria-hidden="true" />
                </button>
              </div>
              <div className="space-y-3 text-xs text-[#4d594f] dark:text-[#6b7e6f]">
                <div>
                  <span className="block font-semibold uppercase tracking-wider text-[#697469] dark:text-[#8fa991] mb-0.5">Description</span>
                  <p>{selectedRule.description}</p>
                </div>
                {selectedRule.rationale && (
                  <div>
                    <span className="block font-semibold uppercase tracking-wider text-[#697469] dark:text-[#8fa991] mb-0.5">Rationale</span>
                    <p>{selectedRule.rationale}</p>
                  </div>
                )}
                {selectedRule.remediation_hint && (
                  <div>
                    <span className="block font-semibold uppercase tracking-wider text-[#697469] dark:text-[#8fa991] mb-0.5">Remediation Hint</span>
                    <p className="italic">{selectedRule.remediation_hint}</p>
                  </div>
                )}
                <div className="flex items-center gap-3 pt-1">
                  <span className="text-[#697469] dark:text-[#8fa991]">Effective: {selectedRule.effective_date}</span>
                  {selectedRule.expiry_date && (
                    <span className="text-[#697469] dark:text-[#8fa991]">Expires: {selectedRule.expiry_date}</span>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

interface PolicyRevision {
  revision_id: number;
  version: string;
  action: string;
  changed_by?: string;
  created_at: string;
  profile_sha256: string;
}

interface PolicyDryRunFinding {
  host_uuid: string;
  asset_ref: string;
  algorithm: string;
  policy_rule_id: string;
  severity: number;
  title: string;
}

interface PolicyDryRunCounts {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

interface PolicyDryRunResult {
  current_version: string;
  candidate_version: string;
  hosts_evaluated: number;
  truncated: boolean;
  current_findings: PolicyDryRunCounts;
  candidate_findings: PolicyDryRunCounts;
  added: PolicyDryRunFinding[];
  added_count: number;
  removed: PolicyDryRunFinding[];
  removed_count: number;
  severity_changed: Array<PolicyDryRunFinding & { from_severity: number; to_severity: number }>;
  severity_changed_count: number;
  unchanged: number;
  affected_hosts: number;
  samples_truncated?: boolean;
  notes?: string;
}

interface PolicyDiffResult {
  from_revision: PolicyRevision;
  to_revision: PolicyRevision;
  changes: Array<{ field: string; from: unknown; to: unknown }>;
}

interface PolicyStudioProps {
  activePolicy: string;
  policies: PolicyProfile[];
  switchPolicy: (version: string) => Promise<string>;
  onPolicyChanged?: () => void | Promise<void>;
}

function formatDiffValue(value: unknown): string {
  if (typeof value === "string") return value;
  if (value === null || value === undefined) return "—";
  return JSON.stringify(value);
}

export function PolicyStudio({ activePolicy, policies, switchPolicy, onPolicyChanged }: PolicyStudioProps) {
  const { formatDateTime } = useFormat();
  const [switching, setSwitching] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const role = (typeof localStorage !== "undefined" && localStorage.getItem("janus_role")) || "";
  const canManage = role === "admin" || role === "operator";

  // Policy impact preview, revision history, diff and rollback (JT-046).
  const [previewVersion, setPreviewVersion] = useState<string | null>(null);
  const [preview, setPreview] = useState<PolicyDryRunResult | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [historyVersion, setHistoryVersion] = useState<string | null>(null);
  const [historyBuiltIn, setHistoryBuiltIn] = useState(false);
  const [revisions, setRevisions] = useState<PolicyRevision[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyMessage, setHistoryMessage] = useState<string | null>(null);
  const [diffFrom, setDiffFrom] = useState("");
  const [diffTo, setDiffTo] = useState("");
  const [diffResult, setDiffResult] = useState<PolicyDiffResult | null>(null);
  const [diffLoading, setDiffLoading] = useState(false);
  const [rollbackBusy, setRollbackBusy] = useState<number | null>(null);
  const [scheduledPolicy, setScheduledPolicy] = useState<{ version: string; effective_at: string; scheduled_by?: string } | null>(null);
  const [scheduleTimes, setScheduleTimes] = useState<Record<string, string>>({});
  const [scheduling, setScheduling] = useState<string | null>(null);
  const [scheduleMessage, setScheduleMessage] = useState<string | null>(null);

  const loadScheduledPolicy = async () => {
    try {
      const res = await fetch("/api/policies", { headers: getAuthHeaders() });
      if (!res.ok) return;
      const data = await res.json() as { scheduled?: { version?: string; effective_at?: string; scheduled_by?: string } | null };
      if (data.scheduled?.version && data.scheduled.effective_at) {
        setScheduledPolicy({
          version: data.scheduled.version,
          effective_at: data.scheduled.effective_at,
          scheduled_by: data.scheduled.scheduled_by,
        });
      } else {
        setScheduledPolicy(null);
      }
    } catch {
      // Schedule info is optional; other Policy Studio actions still work.
    }
  };

  useEffect(() => { void loadScheduledPolicy(); }, []);

  const handlePreviewImpact = async (version: string) => {
    setPreviewVersion(version);
    setPreview(null);
    setError(null);
    setPreviewLoading(true);
    try {
      const res = await fetch("/api/policies/dry-run", {
        method: "POST",
        headers: { ...getAuthHeaders(), "content-type": "application/json" },
        body: JSON.stringify({ version }),
      });
      if (!res.ok) throw new Error(await errorMessage(res));
      setPreview(await res.json() as PolicyDryRunResult);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to preview policy impact");
    } finally {
      setPreviewLoading(false);
    }
  };

  const loadRevisionHistory = async (version: string) => {
    setHistoryVersion(version);
    setHistoryLoading(true);
    setDiffResult(null);
    setHistoryMessage(null);
    setError(null);
    try {
      const res = await fetch(`/api/policies/${encodeURIComponent(version)}/revisions`, { headers: getAuthHeaders() });
      if (!res.ok) throw new Error(await errorMessage(res));
      const data = await res.json() as { built_in?: boolean; revisions?: PolicyRevision[] };
      const list = data.revisions ?? [];
      setHistoryBuiltIn(Boolean(data.built_in));
      setRevisions(list);
      if (list.length > 0) {
        setDiffTo(String(list[0].revision_id));
        setDiffFrom(String(list.length > 1 ? list[1].revision_id : list[0].revision_id));
      } else {
        setDiffFrom("");
        setDiffTo("");
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load policy revision history");
    } finally {
      setHistoryLoading(false);
    }
  };

  const compareRevisions = async () => {
    if (!historyVersion || !diffFrom || !diffTo) return;
    setDiffLoading(true);
    setError(null);
    try {
      const res = await fetch(
        `/api/policies/${encodeURIComponent(historyVersion)}/diff?from=${encodeURIComponent(diffFrom)}&to=${encodeURIComponent(diffTo)}`,
        { headers: getAuthHeaders() },
      );
      if (!res.ok) throw new Error(await errorMessage(res));
      setDiffResult(await res.json() as PolicyDiffResult);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to compare policy revisions");
    } finally {
      setDiffLoading(false);
    }
  };

  const handleRollback = async (version: string, revisionId: number) => {
    if (!window.confirm(`Restore policy profile "${version}" from revision ${revisionId}?`)) return;
    setRollbackBusy(revisionId);
    setError(null);
    try {
      const res = await fetch(`/api/policies/${encodeURIComponent(version)}/rollback`, {
        method: "POST",
        headers: { ...getAuthHeaders(), "content-type": "application/json" },
        body: JSON.stringify({ revision_id: revisionId }),
      });
      if (!res.ok) throw new Error(await errorMessage(res));
      await loadRevisionHistory(version);
      setHistoryMessage(`Restored "${version}" from revision ${revisionId} as a new revision.`);
      await onPolicyChanged?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to roll back policy revision");
    } finally {
      setRollbackBusy(null);
    }
  };

  // Custom policy profile creation states
  const [newVersion, setNewVersion] = useState("");
  const [newMinRsa, setNewMinRsa] = useState(3072);
  const [newMinDh, setNewMinDh] = useState(3072);
  const [newReqTls13, setNewReqTls13] = useState(true);
  const [newReqPqc, setNewReqPqc] = useState(true);
  const [newKem, setNewKem] = useState("X25519MLKEM768");
  const [newSig, setNewSig] = useState("ML-DSA-65");
  const [success, setSuccess] = useState<string | null>(null);

  const handleCreatePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);
    if (!newVersion) {
      setError("Policy profile version name is required");
      return;
    }
    try {
      const res = await fetch("/api/policies/create", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          version: newVersion,
          minimum_rsa_key_bits: newMinRsa,
          minimum_dh_safe_prime_bits: newMinDh,
          require_tls_13: newReqTls13,
          require_hybrid_pq_tls_13: newReqPqc,
          preferred_kem: newKem,
          preferred_signature: newSig
        })
      });
      if (!res.ok) {
        throw new Error(await errorMessage(res));
      }
      setSuccess(`Custom policy profile '${newVersion}' created successfully!`);
      setNewVersion("");
      setTimeout(() => {
        window.location.reload();
      }, 1500);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create policy profile");
    }
  };

  const handleSwitch = async (version: string) => {
    setSwitching(version);
    setError(null);
    try {
      await switchPolicy(version);
      setScheduledPolicy(null);
      setScheduleMessage(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to switch policy");
    } finally {
      setSwitching(null);
    }
  };

  const handleSchedule = async (version: string) => {
    const raw = scheduleTimes[version] || "";
    if (!raw) {
      setError("Choose an effective date/time before scheduling.");
      return;
    }
    const when = new Date(raw);
    if (Number.isNaN(when.getTime()) || when.getTime() <= Date.now()) {
      setError("Scheduled effective time must be in the future.");
      return;
    }
    setScheduling(version);
    setError(null);
    setScheduleMessage(null);
    try {
      const res = await fetch("/api/policies/active", {
        method: "POST",
        headers: { ...getAuthHeaders(), "content-type": "application/json" },
        body: JSON.stringify({ version, effective_at: when.toISOString() }),
      });
      if (!res.ok) throw new Error(await errorMessage(res));
      const data = await res.json() as { effective_at?: string };
      setScheduledPolicy({ version, effective_at: data.effective_at || when.toISOString() });
      setScheduleTimes(prev => ({ ...prev, [version]: "" }));
      setScheduleMessage(`Scheduled ${version} activation for ${formatDateTime(when)}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to schedule policy activation");
    } finally {
      setScheduling(null);
    }
  };

  // UX-006: export a profile as downloadable YAML.
  const handleExport = async (version: string) => {
    setError(null);
    try {
      const res = await fetch(`/api/policies/${encodeURIComponent(version)}/export`, { headers: getAuthHeaders() });
      if (!res.ok) throw new Error(await errorMessage(res));
      const yaml = await res.text();
      const url = URL.createObjectURL(new Blob([yaml], { type: "application/x-yaml" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = `${version}.yaml`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to export policy");
    }
  };

  // Export a signed, verifiable policy bundle for a profile.
  const handleExportBundle = async (version: string) => {
    setError(null);
    try {
      const res = await fetch(`/api/policies/${encodeURIComponent(version)}/bundle`, { headers: getAuthHeaders() });
      if (!res.ok) throw new Error(await errorMessage(res));
      const bundle = await res.text();
      const url = URL.createObjectURL(new Blob([bundle], { type: "application/json" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = `${version}.bundle.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to export signed policy bundle");
    }
  };

  // UX-006: delete a profile (admin; server refuses the active one).
  const handleDelete = async (version: string) => {
    if (!window.confirm(`Delete policy profile "${version}"? This cannot be undone.`)) return;
    setError(null);
    try {
      const res = await fetch(`/api/policies/${encodeURIComponent(version)}`, { method: "DELETE", headers: getAuthHeaders() });
      if (!res.ok) throw new Error(await errorMessage(res));
      setSuccess(`Policy "${version}" deleted.`);
      setTimeout(() => window.location.reload(), 1200);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete policy");
    }
  };

  // UX-006: import a profile from an uploaded YAML file.
  const handleImport = async (file: File) => {
    setError(null);
    setSuccess(null);
    try {
      const yaml = await file.text();
      const res = await fetch("/api/policies/import", {
        method: "POST",
        headers: { ...getAuthHeaders(), "content-type": "application/x-yaml" },
        body: yaml,
      });
      if (!res.ok) throw new Error(await errorMessage(res));
      const data = await res.json() as { profile?: { version?: string } };
      setSuccess(`Imported policy "${data.profile?.version ?? "profile"}".`);
      setTimeout(() => window.location.reload(), 1500);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to import policy");
    }
  };

  return (
    <div className="space-y-6">
      <div className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]">
        <div className="flex items-center gap-3">
          <div className="rounded bg-[#eef2ec] p-2 text-[#11845b] dark:bg-[#22302a] dark:text-[#3da06a]" aria-hidden="true">
            <Shield size={24} />
          </div>
          <div>
            <h2 className="text-base font-semibold dark:text-[#e8ede9]">Centralized Policy Studio</h2>
            <p className="text-xs text-[#697469] mt-0.5 dark:text-[#8fa991]">
              Manage and select active PQC compliance standards. Telemetry rules are evaluated in real-time.
            </p>
          </div>
          {canManage && (
            <label className="ml-auto cursor-pointer rounded border border-[#dfe5dc] bg-[#f7f8f5] px-3 py-1.5 text-xs font-medium text-[#4d594f] hover:bg-[#edf1ea] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#6b7e6f] dark:hover:bg-[#22302a]">
              Import YAML…
              <input
                type="file"
                accept=".yaml,.yml,application/x-yaml,text/yaml"
                className="hidden"
                onChange={(e) => { const f = e.target.files?.[0]; if (f) void handleImport(f); e.target.value = ""; }}
              />
            </label>
          )}
        </div>
      </div>

      {scheduledPolicy && (
        <div className="flex flex-wrap items-center gap-2 rounded-md border border-[#cfe3d4] bg-[#eef7f0] px-3 py-2 text-xs text-[#287243] dark:border-[#2f6638] dark:bg-[#16281e] dark:text-[#4ade80]" data-testid="scheduled-policy-banner" role="status">
          <Clock size={14} aria-hidden="true" />
          <span>
            Scheduled activation: <strong>{scheduledPolicy.version}</strong> effective {formatDateTime(scheduledPolicy.effective_at)}
            {scheduledPolicy.scheduled_by ? ` (by ${scheduledPolicy.scheduled_by})` : ""}
          </span>
        </div>
      )}

      {error && (
        <div className="flex items-center gap-2 rounded-md border border-[#efb7a5] bg-[#fff4ee] px-3 py-2 text-sm text-[#8b2d16] dark:border-[#f87171] dark:bg-[#2d1518] dark:text-[#f87171]" role="alert">
          <AlertCircle size={17} aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}
      {scheduleMessage && <p role="status" className="text-xs text-[#287243] dark:text-[#4ade80]">{scheduleMessage}</p>}

      <div className="grid gap-6 md:grid-cols-3">
        {policies.map((p) => {
          const isActive = p.version === activePolicy;
          return (
            <div
              key={p.version}
              className={`rounded-md border p-5 transition-all flex flex-col justify-between ${
                isActive
                  ? "border-[#11845b] bg-[#eef2ec]/30 shadow-sm dark:border-[#3da06a] dark:bg-[#16281e]"
                  : "border-[#dfe5dc] bg-white hover:border-[#cbd5c7] dark:border-[#2a3a30] dark:bg-[#1a2620] dark:hover:border-[#3a4a42]"
              }`}
            >
              <div>
                <div className="flex items-center justify-between gap-2 mb-3">
                  <h3 className="font-bold text-sm tracking-wide text-[#17211c] truncate dark:text-[#e8ede9]">
                    {p.version}
                  </h3>
                  {isActive && (
                    <span className="inline-flex items-center gap-1 text-[10px] font-bold text-[#11845b] uppercase tracking-wider bg-[#d4ebd0] px-2 py-0.5 rounded-full dark:bg-[#0f2a1a] dark:text-[#4ade80]">
                      <CheckCircle size={10} aria-hidden="true" /> Active
                    </span>
                  )}
                </div>

                <ul className="space-y-2.5 text-xs text-[#4d594f] mb-6 dark:text-[#6b7e6f]">
                  <li className="flex justify-between border-b border-[#edf1ea] pb-1 dark:border-[#2a3a30]">
                    <span>Min RSA Bits</span>
                    <span className="font-semibold text-[#17211c] dark:text-[#e8ede9]">{p.minimum_rsa_key_bits}</span>
                  </li>
                  <li className="flex justify-between border-b border-[#edf1ea] pb-1 dark:border-[#2a3a30]">
                    <span>Min DH Prime</span>
                    <span className="font-semibold text-[#17211c] dark:text-[#e8ede9]">{p.minimum_dh_safe_prime_bits}</span>
                  </li>
                  <li className="flex justify-between border-b border-[#edf1ea] pb-1 dark:border-[#2a3a30]">
                    <span>Require TLS 1.3</span>
                    <span className="font-semibold text-[#17211c] dark:text-[#e8ede9]">{p.require_tls_13 ? "Yes" : "No"}</span>
                  </li>
                  <li className="flex justify-between border-b border-[#edf1ea] pb-1 dark:border-[#2a3a30]">
                    <span>Require Hybrid PQC</span>
                    <span className="font-semibold text-[#17211c] dark:text-[#e8ede9]">{p.require_hybrid_pq_tls_13 ? "Yes" : "No"}</span>
                  </li>
                  <li className="flex justify-between border-b border-[#edf1ea] pb-1 dark:border-[#2a3a30]">
                    <span>Preferred KEM</span>
                    <span className="font-semibold text-[#17211c] font-mono text-[10px] bg-[#edf1ea] px-1 py-0.5 rounded dark:bg-[#22302a] dark:text-[#e8ede9]">
                      {p.preferred_kem}
                    </span>
                  </li>
                  <li className="flex justify-between pb-1">
                    <span>Preferred Signature</span>
                    <span className="font-semibold text-[#17211c] font-mono text-[10px] bg-[#edf1ea] px-1 py-0.5 rounded dark:bg-[#22302a] dark:text-[#e8ede9]">
                      {p.preferred_signature}
                    </span>
                  </li>
                </ul>
              </div>

              <div className="space-y-2">
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => void handlePreviewImpact(p.version)}
                    className="flex-1 h-8 rounded border border-[#dfe5dc] text-xs font-medium text-[#4d594f] hover:bg-[#edf1ea] dark:border-[#2a3a30] dark:text-[#a8bbab] dark:hover:bg-[#22302a]"
                    aria-label={`Preview impact of ${p.version}`}
                  >
                    Preview impact
                  </button>
                  <button
                    type="button"
                    onClick={() => void loadRevisionHistory(p.version)}
                    className="flex-1 h-8 rounded border border-[#dfe5dc] text-xs font-medium text-[#4d594f] hover:bg-[#edf1ea] dark:border-[#2a3a30] dark:text-[#a8bbab] dark:hover:bg-[#22302a]"
                    aria-label={`View revision history of ${p.version}`}
                  >
                    History
                  </button>
                </div>
                {!isActive && (
                  <button
                    type="button"
                    onClick={() => handleSwitch(p.version)}
                    disabled={switching !== null}
                    className="w-full h-9 rounded bg-[#17211c] text-white text-xs font-semibold hover:bg-[#25322b] transition-colors disabled:opacity-50 dark:bg-[#2a3a32] dark:hover:bg-[#3a4a42]"
                    aria-label={`Activate profile ${p.version}`}
                  >
                    {switching === p.version ? "Activating..." : "Activate Profile"}
                  </button>
                )}
                {!isActive && canManage && (
                  <div className="space-y-1 rounded border border-[#edf1ea] p-2 dark:border-[#2a3a30]">
                    <label className="block text-[11px] font-medium text-[#4d594f] dark:text-[#8fa991]">
                      Schedule activation (local time)
                      <input
                        type="datetime-local"
                        aria-label={`Schedule ${p.version} effective time`}
                        value={scheduleTimes[p.version] || ""}
                        onChange={event => setScheduleTimes(prev => ({ ...prev, [p.version]: event.target.value }))}
                        className="mt-1 w-full rounded border border-[#dfe5dc] bg-white px-2 py-1 text-[11px] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                      />
                    </label>
                    <button
                      type="button"
                      onClick={() => void handleSchedule(p.version)}
                      disabled={scheduling !== null || !scheduleTimes[p.version]}
                      className="w-full h-8 rounded border border-[#dfe5dc] text-xs font-medium text-[#4d594f] hover:bg-[#edf1ea] disabled:opacity-50 dark:border-[#2a3a30] dark:text-[#a8bbab] dark:hover:bg-[#22302a]"
                      aria-label={`Schedule activation of ${p.version}`}
                    >
                      {scheduling === p.version ? "Scheduling..." : "Schedule activation"}
                    </button>
                  </div>
                )}
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => handleExport(p.version)}
                    className="flex-1 h-8 rounded border border-[#dfe5dc] text-xs font-medium text-[#4d594f] hover:bg-[#edf1ea] dark:border-[#2a3a30] dark:text-[#6b7e6f] dark:hover:bg-[#22302a]"
                    aria-label={`Export profile ${p.version} as YAML`}
                  >
                    Export YAML
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleExportBundle(p.version)}
                    className="flex-1 h-8 rounded border border-[#dfe5dc] text-xs font-medium text-[#4d594f] hover:bg-[#edf1ea] dark:border-[#2a3a30] dark:text-[#6b7e6f] dark:hover:bg-[#22302a]"
                    aria-label={`Export signed policy bundle for ${p.version}`}
                  >
                    Signed bundle
                  </button>
                  {!isActive && role === "admin" && (
                    <button
                      type="button"
                      onClick={() => handleDelete(p.version)}
                      className="flex-1 h-8 rounded border border-[#efb7a5] text-xs font-medium text-[#8b2d16] hover:bg-[#fff4ee] dark:border-[#f87171] dark:text-[#f87171] dark:hover:bg-[#2d1518]"
                      aria-label={`Delete profile ${p.version}`}
                    >
                      Delete
                    </button>
                  )}
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {previewVersion && (
        <section
          aria-labelledby="policy-preview-heading"
          className="rounded-md border border-[#dfe5dc] bg-white p-5 dark:border-[#2a3a30] dark:bg-[#1a2620]"
        >
          <div className="flex items-start justify-between gap-3">
            <div>
              <h3 id="policy-preview-heading" className="text-sm font-bold text-[#17211c] dark:text-[#e8ede9]">
                Impact preview for {previewVersion}
              </h3>
              <p className="mt-1 text-xs text-[#4d594f] dark:text-[#a8bbab]">
                Re-evaluates the newest tenant telemetry offline against the active and candidate profiles without changing anything.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setPreviewVersion(null)}
              className="rounded border border-[#dfe5dc] px-2 py-1 text-xs text-[#4d594f] hover:bg-[#edf1ea] dark:border-[#2a3a30] dark:text-[#a8bbab] dark:hover:bg-[#22302a]"
              aria-label="Close impact preview"
            >
              Close
            </button>
          </div>
          {previewLoading && (
            <p className="mt-4 text-xs text-[#4d594f] dark:text-[#a8bbab]">Evaluating policy impact...</p>
          )}
          {!previewLoading && preview && (
            <div className="mt-4 space-y-4">
              <p className="text-xs text-[#4d594f] dark:text-[#a8bbab]">
                Active <span className="font-mono font-semibold text-[#17211c] dark:text-[#e8ede9]">{preview.current_version}</span>
                {" -> "}candidate <span className="font-mono font-semibold text-[#17211c] dark:text-[#e8ede9]">{preview.candidate_version}</span>
                {" | "}{preview.hosts_evaluated} host{preview.hosts_evaluated === 1 ? "" : "s"} evaluated
                {preview.truncated ? " (host limit reached; preview truncated)" : ""}
              </p>
              <dl className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-7">
                {[
                  ["Current findings", preview.current_findings.total],
                  ["Candidate findings", preview.candidate_findings.total],
                  ["Added", preview.added_count],
                  ["Removed", preview.removed_count],
                  ["Severity changed", preview.severity_changed_count],
                  ["Unchanged", preview.unchanged],
                  ["Affected hosts", preview.affected_hosts],
                ].map(([label, value]) => (
                  <div key={String(label)} className="rounded border border-[#edf1ea] bg-[#f7f8f5] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]">
                    <dt className="text-[11px] text-[#4d594f] dark:text-[#a8bbab]">{label}</dt>
                    <dd className="mt-1 text-base font-semibold text-[#17211c] dark:text-[#e8ede9]">{value}</dd>
                  </div>
                ))}
              </dl>
              {preview.added_count > 0 && (
                <div>
                  <h4 className="text-xs font-semibold text-[#17211c] dark:text-[#e8ede9]">
                    Added findings ({preview.added_count})
                  </h4>
                  <ul aria-label="Added findings" className="mt-1 space-y-1 text-xs text-[#4d594f] dark:text-[#a8bbab]">
                    {preview.added.map(f => (
                      <li key={`${f.host_uuid}-${f.asset_ref}-${f.algorithm}-${f.policy_rule_id}`} className="font-mono">
                        {f.host_uuid} | {f.asset_ref} | {f.algorithm} | {f.policy_rule_id} | severity {f.severity}
                      </li>
                    ))}
                  </ul>
                  {preview.added_count > preview.added.length && (
                    <p className="mt-1 text-[11px] text-[#4d594f] dark:text-[#a8bbab]">
                      Showing {preview.added.length} of {preview.added_count} added findings.
                    </p>
                  )}
                </div>
              )}
              {preview.removed_count > 0 && (
                <div>
                  <h4 className="text-xs font-semibold text-[#17211c] dark:text-[#e8ede9]">
                    Removed findings ({preview.removed_count})
                  </h4>
                  <ul aria-label="Removed findings" className="mt-1 space-y-1 text-xs text-[#4d594f] dark:text-[#a8bbab]">
                    {preview.removed.map(f => (
                      <li key={`${f.host_uuid}-${f.asset_ref}-${f.algorithm}-${f.policy_rule_id}`} className="font-mono">
                        {f.host_uuid} | {f.asset_ref} | {f.algorithm} | {f.policy_rule_id} | severity {f.severity}
                      </li>
                    ))}
                  </ul>
                  {preview.removed_count > preview.removed.length && (
                    <p className="mt-1 text-[11px] text-[#4d594f] dark:text-[#a8bbab]">
                      Showing {preview.removed.length} of {preview.removed_count} removed findings.
                    </p>
                  )}
                </div>
              )}
              {preview.severity_changed_count > 0 && (
                <div>
                  <h4 className="text-xs font-semibold text-[#17211c] dark:text-[#e8ede9]">
                    Severity changes ({preview.severity_changed_count})
                  </h4>
                  <ul aria-label="Severity changes" className="mt-1 space-y-1 text-xs text-[#4d594f] dark:text-[#a8bbab]">
                    {preview.severity_changed.map(f => (
                      <li key={`${f.host_uuid}-${f.asset_ref}-${f.algorithm}-${f.policy_rule_id}`} className="font-mono">
                        {f.host_uuid} | {f.asset_ref} | {f.policy_rule_id} | severity {f.from_severity} to {f.to_severity}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {preview.notes && (
                <p className="text-[11px] text-[#4d594f] dark:text-[#a8bbab]">{preview.notes}</p>
              )}
            </div>
          )}
        </section>
      )}

      {historyVersion && (
        <section
          aria-labelledby="policy-history-heading"
          className="rounded-md border border-[#dfe5dc] bg-white p-5 dark:border-[#2a3a30] dark:bg-[#1a2620]"
        >
          <div className="flex items-start justify-between gap-3">
            <h3 id="policy-history-heading" className="text-sm font-bold text-[#17211c] dark:text-[#e8ede9]">
              Revision history for {historyVersion}
            </h3>
            <button
              type="button"
              onClick={() => setHistoryVersion(null)}
              className="rounded border border-[#dfe5dc] px-2 py-1 text-xs text-[#4d594f] hover:bg-[#edf1ea] dark:border-[#2a3a30] dark:text-[#a8bbab] dark:hover:bg-[#22302a]"
              aria-label="Close revision history"
            >
              Close
            </button>
          </div>
          {historyLoading && (
            <p className="mt-3 text-xs text-[#4d594f] dark:text-[#a8bbab]">Loading revision history...</p>
          )}
          {!historyLoading && historyBuiltIn && (
            <p className="mt-3 text-xs text-[#4d594f] dark:text-[#a8bbab]">
              Built-in profiles are read-only and have no tenant revision history.
            </p>
          )}
          {!historyLoading && !historyBuiltIn && revisions.length === 0 && (
            <p className="mt-3 text-xs text-[#4d594f] dark:text-[#a8bbab]">
              No revisions have been recorded for this profile yet.
            </p>
          )}
          {!historyLoading && revisions.length > 0 && (
            <div className="mt-3 space-y-4">
              <div className="overflow-auto">
                <table className="w-full min-w-[640px] text-left text-xs">
                  <thead className="border-b border-[#dfe5dc] text-[11px] uppercase text-[#4d594f] dark:border-[#2a3a30] dark:text-[#a8bbab]">
                    <tr>
                      <th scope="col" className="py-2 pr-3">Revision</th>
                      <th scope="col" className="py-2 pr-3">Action</th>
                      <th scope="col" className="py-2 pr-3">Changed by</th>
                      <th scope="col" className="py-2 pr-3">Created</th>
                      <th scope="col" className="py-2 pr-3">SHA-256</th>
                      {canManage && <th scope="col" className="py-2">Restore</th>}
                    </tr>
                  </thead>
                  <tbody>
                    {revisions.map(rev => (
                      <tr key={rev.revision_id} className="border-b border-[#edf1ea] last:border-b-0 dark:border-[#2a3a30]">
                        <td className="py-2 pr-3 font-mono text-[#17211c] dark:text-[#e8ede9]">#{rev.revision_id}</td>
                        <td className="py-2 pr-3 text-[#17211c] dark:text-[#e8ede9]">{rev.action}</td>
                        <td className="py-2 pr-3 text-[#4d594f] dark:text-[#a8bbab]">{rev.changed_by || "-"}</td>
                        <td className="py-2 pr-3 text-[#4d594f] dark:text-[#a8bbab]">{formatDateTime(rev.created_at)}</td>
                        <td className="py-2 pr-3 font-mono text-[#4d594f] dark:text-[#a8bbab]">{rev.profile_sha256.slice(0, 12)}</td>
                        {canManage && (
                          <td className="py-2">
                            <button
                              type="button"
                              disabled={rollbackBusy !== null}
                              onClick={() => void handleRollback(historyVersion, rev.revision_id)}
                              className="rounded border border-[#dfe5dc] px-2 py-1 text-xs text-[#4d594f] hover:bg-[#edf1ea] disabled:opacity-50 dark:border-[#2a3a30] dark:text-[#a8bbab] dark:hover:bg-[#22302a]"
                              aria-label={`Restore ${historyVersion} from revision ${rev.revision_id}`}
                            >
                              {rollbackBusy === rev.revision_id ? "Restoring..." : "Restore"}
                            </button>
                          </td>
                        )}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="flex flex-wrap items-end gap-3">
                <label className="text-xs text-[#4d594f] dark:text-[#a8bbab]">
                  <span className="block font-semibold">Compare from</span>
                  <select
                    value={diffFrom}
                    onChange={e => setDiffFrom(e.target.value)}
                    className="mt-1 rounded border border-[#dfe5dc] bg-white px-2 py-1 text-xs text-[#17211c] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                  >
                    {revisions.map(rev => (
                      <option key={rev.revision_id} value={String(rev.revision_id)}>
                        #{rev.revision_id} ({rev.action})
                      </option>
                    ))}
                  </select>
                </label>
                <label className="text-xs text-[#4d594f] dark:text-[#a8bbab]">
                  <span className="block font-semibold">to</span>
                  <select
                    value={diffTo}
                    onChange={e => setDiffTo(e.target.value)}
                    className="mt-1 rounded border border-[#dfe5dc] bg-white px-2 py-1 text-xs text-[#17211c] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                  >
                    {revisions.map(rev => (
                      <option key={rev.revision_id} value={String(rev.revision_id)}>
                        #{rev.revision_id} ({rev.action})
                      </option>
                    ))}
                  </select>
                </label>
                <button
                  type="button"
                  disabled={diffLoading || !diffFrom || !diffTo}
                  onClick={() => void compareRevisions()}
                  className="rounded bg-[#17211c] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#25322b] disabled:opacity-50 dark:bg-[#2a3a32] dark:hover:bg-[#3a4a42]"
                  aria-label={`Compare revisions of ${historyVersion}`}
                >
                  {diffLoading ? "Comparing..." : "Compare revisions"}
                </button>
              </div>
              {diffResult && (
                <div>
                  <h4 className="text-xs font-semibold text-[#17211c] dark:text-[#e8ede9]">
                    Changes #{diffResult.from_revision.revision_id} to #{diffResult.to_revision.revision_id}
                  </h4>
                  {diffResult.changes.length === 0 ? (
                    <p className="mt-1 text-xs text-[#4d594f] dark:text-[#a8bbab]">No profile field differences.</p>
                  ) : (
                    <ul aria-label="Policy revision differences" className="mt-1 space-y-1 text-xs text-[#4d594f] dark:text-[#a8bbab]">
                      {diffResult.changes.map(change => (
                        <li key={change.field} className="font-mono">
                          {change.field}: {formatDiffValue(change.from)} -&gt; {formatDiffValue(change.to)}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              )}
              {historyMessage && (
                <p role="status" className="rounded border border-[#b7efd4] bg-[#eefaf4] px-3 py-2 text-xs text-[#0e6b4a] dark:border-[#3da06a] dark:bg-[#16281e] dark:text-[#4ade80]">
                  {historyMessage}
                </p>
              )}
            </div>
          )}
        </section>
      )}

      {success && (
        <div className="flex items-center gap-2 rounded-md border border-[#b7efd4] bg-[#eefaf4] px-3 py-2 text-sm text-[#0e6b4a] dark:border-[#3da06a] dark:bg-[#16281e] dark:text-[#4ade80]" role="status">
          <CheckCircle size={17} aria-hidden="true" />
          <span>{success}</span>
        </div>
      )}

      {/* Compliance Rules Panel */}
      <ComplianceRulesPanel />

      {/* Policy Profile Creator Form */}
      <div className="rounded-md border border-[#dfe5dc] bg-white p-6 max-w-xl dark:border-[#2a3a30] dark:bg-[#1a2620]">
        <h3 className="text-sm font-bold mb-4 text-[#17211c] dark:text-[#e8ede9]">Create Custom Compliance Profile</h3>
        <form onSubmit={handleCreatePolicy} className="space-y-4">
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label htmlFor="policy-version" className="block text-xs font-semibold text-[#697469] mb-1 dark:text-[#8fa991]">
                Profile Name / Version ID
              </label>
              <input
                id="policy-version"
                type="text"
                value={newVersion}
                onChange={e => setNewVersion(e.target.value)}
                placeholder="e.g. custom-compliance-1.0"
                className="w-full rounded border border-[#dfe5dc] px-3 py-2 text-xs focus:outline-none focus:ring-1 focus:ring-[#17211c] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9] dark:placeholder-[#6b7e6f]"
                required
              />
            </div>
            <div>
              <label htmlFor="policy-min-rsa" className="block text-xs font-semibold text-[#697469] mb-1 dark:text-[#8fa991]">
                Minimum RSA Key Bits
              </label>
              <input
                id="policy-min-rsa"
                type="number"
                value={newMinRsa}
                onChange={e => setNewMinRsa(parseInt(e.target.value) || 2048)}
                className="w-full rounded border border-[#dfe5dc] px-3 py-2 text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                required
              />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-4">
            <div>
              <label htmlFor="policy-min-dh" className="block text-xs font-semibold text-[#697469] mb-1 dark:text-[#8fa991]">
                Minimum DH Safe Prime Bits
              </label>
              <input
                id="policy-min-dh"
                type="number"
                value={newMinDh}
                onChange={e => setNewMinDh(parseInt(e.target.value) || 2048)}
                className="w-full rounded border border-[#dfe5dc] px-3 py-2 text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                required
              />
            </div>
            <div className="flex flex-col justify-center space-y-2 mt-4">
              <label className="flex items-center gap-2 text-xs text-[#4d594f] select-none cursor-pointer dark:text-[#6b7e6f]">
                <input
                  type="checkbox"
                  checked={newReqTls13}
                  onChange={e => setNewReqTls13(e.target.checked)}
                  className="rounded border-[#dfe5dc] dark:border-[#2a3a30] dark:bg-[#0d1210]"
                />
                <span>Require TLS 1.3</span>
              </label>
              <label className="flex items-center gap-2 text-xs text-[#4d594f] select-none cursor-pointer dark:text-[#6b7e6f]">
                <input
                  type="checkbox"
                  checked={newReqPqc}
                  onChange={e => setNewReqPqc(e.target.checked)}
                  className="rounded border-[#dfe5dc] dark:border-[#2a3a30] dark:bg-[#0d1210]"
                />
                <span>Require Hybrid PQC</span>
              </label>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-4">
            <div>
              <label htmlFor="policy-kem" className="block text-xs font-semibold text-[#697469] mb-1 dark:text-[#8fa991]">
                Preferred KEM
              </label>
              <input
                id="policy-kem"
                type="text"
                value={newKem}
                onChange={e => setNewKem(e.target.value)}
                className="w-full rounded border border-[#dfe5dc] px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                required
              />
            </div>
            <div>
              <label htmlFor="policy-sig" className="block text-xs font-semibold text-[#697469] mb-1 dark:text-[#8fa991]">
                Preferred Signature
              </label>
              <input
                id="policy-sig"
                type="text"
                value={newSig}
                onChange={e => setNewSig(e.target.value)}
                className="w-full rounded border border-[#dfe5dc] px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                required
              />
            </div>
          </div>

          <button
            type="submit"
            className="rounded bg-[#11845b] text-white hover:bg-[#0e6b4a] px-4 py-2 text-xs font-bold transition-colors dark:bg-[#0e6b4a] dark:hover:bg-[#0d8055]"
          >
            Create Compliance Profile
          </button>
        </form>
      </div>
      <PolicyProposalsPanel activePolicy={activePolicy} policies={policies} onPolicyChanged={onPolicyChanged} />
    </div>
  );
}
