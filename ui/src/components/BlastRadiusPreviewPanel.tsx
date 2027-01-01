import { useEffect, useState, type FormEvent } from "react";
import { errorMessage } from "../apiError";

type WavePlanOption = {
  plan_id: string;
  name: string;
  wave_number: number;
  status: string;
  asset_ids?: string[];
  algorithm_targets?: string[];
  depends_on?: string[];
};

type BlastRadiusHost = {
  host_uuid: string;
  hostname: string;
  criticality: string;
  owner?: string;
  business_service?: string;
  tags: string[];
  lifecycle_status: string;
  decommissioned: boolean;
  open_findings: number;
  critical_findings: number;
  high_findings: number;
  open_migrations: number;
  wave_plan_ids: string[];
};

type BlastRadiusDependentWave = {
  plan_id: string;
  name: string;
  wave_number: number;
  status: string;
  depends_on: string[];
  blocked_by: string[];
  blocked: boolean;
};

type BlastRadiusMigration = {
  command_id: string;
  host_uuid: string;
  target_service: string;
  config_path: string;
  state: number;
  state_name: string;
  change_ticket?: string;
  updated_at: string;
};

type BlastRadiusPreview = {
  generated_at: string;
  scope: {
    requested_host_uuids: string[];
    requested_wave_plan_ids: string[];
    resolved_host_uuids: string[];
    missing_host_uuids: string[];
    algorithm?: string;
    effective_algorithms: string[];
  };
  risk_score: number;
  risk_level: string;
  risk_factors: Array<{ code: string; weight: number; detail: string }>;
  summary: {
    host_count: number;
    active_hosts: number;
    decommissioned_hosts: number;
    critical_assets: number;
    open_findings: number;
    critical_findings: number;
    high_findings: number;
    medium_findings: number;
    low_findings: number;
    info_findings: number;
    open_migrations: number;
    failed_migrations: number;
    succeeded_migrations: number;
    selected_waves: number;
    dependent_waves: number;
    blocked_dependent_waves: number;
    active_blackout_windows: number;
    active_maintenance_windows: number;
    algorithms: number;
  };
  hosts: BlastRadiusHost[];
  waves: Array<{
    plan_id: string;
    name: string;
    wave_number: number;
    status: string;
    asset_ids: string[];
    algorithm_targets: string[];
  }>;
  dependent_waves: BlastRadiusDependentWave[];
  findings_by_severity: Record<string, number>;
  algorithms: Array<{ algorithm: string; findings: number; hosts: number }>;
  open_migrations: BlastRadiusMigration[];
  warnings: string[];
  policy: { required_approvals: number; enforce_maintenance_windows: boolean; require_change_ticket: boolean };
};

function authHeaders(extra: Record<string, string> = {}) {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

function riskClass(level: string) {
  switch (level) {
    case "critical":
      return "bg-[#8b2d16] text-white dark:bg-[#f87171] dark:text-[#1a0f0d]";
    case "high":
      return "bg-[#ffe3dc] text-[#8b2d16] dark:bg-[#2d1518] dark:text-[#f87171]";
    case "medium":
      return "bg-[#fff0d6] text-[#7a3e00] dark:bg-[#2d1f0f] dark:text-[#fbbf24]";
    default:
      return "bg-[#dff3e9] text-[#0f6847] dark:bg-[#0f2a1a] dark:text-[#4ade80]";
  }
}

const cardClass = "rounded border border-[#dfe5dc] bg-[#f7f8f5] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]";

export function BlastRadiusPreviewPanel() {
  const [plans, setPlans] = useState<WavePlanOption[]>([]);
  const [plansError, setPlansError] = useState("");
  const [selectedPlanIds, setSelectedPlanIds] = useState<string[]>([]);
  const [hostsInput, setHostsInput] = useState("");
  const [algorithm, setAlgorithm] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [preview, setPreview] = useState<BlastRadiusPreview | null>(null);

  useEffect(() => {
    let cancelled = false;
    fetch("/api/waves", { headers: authHeaders() })
      .then(async res => {
        if (!res.ok) throw new Error(await errorMessage(res));
        const body = (await res.json()) as { plans?: WavePlanOption[] };
        if (!cancelled) {
          const list = Array.isArray(body.plans) ? body.plans : [];
          list.sort((a, b) => a.wave_number - b.wave_number || a.plan_id.localeCompare(b.plan_id));
          setPlans(list);
        }
      })
      .catch(err => {
        if (!cancelled) setPlansError(err instanceof Error ? err.message : "Could not load wave plans");
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const togglePlan = (planId: string, checked: boolean) => {
    setSelectedPlanIds(prev => (checked ? (prev.includes(planId) ? prev : [...prev, planId]) : prev.filter(id => id !== planId)));
  };

  const runPreview = async (event: FormEvent) => {
    event.preventDefault();
    setError("");
    const hostUuids = hostsInput
      .split(/[\s,]+/)
      .map(v => v.trim())
      .filter(Boolean);
    if (selectedPlanIds.length === 0 && hostUuids.length === 0) {
      setError("Select at least one wave plan or enter at least one host UUID.");
      return;
    }
    setLoading(true);
    try {
      const trimmedAlgorithm = algorithm.trim();
      const res = await fetch("/api/migrations/blast-radius", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          wave_plan_ids: selectedPlanIds,
          host_uuids: hostUuids,
          ...(trimmedAlgorithm ? { algorithm: trimmedAlgorithm } : {}),
        }),
      });
      if (!res.ok) throw new Error(await errorMessage(res));
      setPreview((await res.json()) as BlastRadiusPreview);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Blast radius preview failed");
      setPreview(null);
    } finally {
      setLoading(false);
    }
  };

  return (
    <section
      aria-labelledby="blast-radius-heading"
      data-testid="blast-radius-panel"
      className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]"
    >
      <div>
        <h2 id="blast-radius-heading" className="text-sm font-semibold dark:text-[#e8ede9]">
          Migration Blast Radius Preview
        </h2>
        <p className="mt-0.5 text-xs text-[#4d594f] dark:text-[#8fa991]">
          Read-only bulk impact preview for selected wave plans and/or host UUIDs before enqueueing or activating a wave:
          resolved hosts, open findings, in-flight migrations, dependent waves, active windows and policy gates.
        </p>
      </div>

      <form onSubmit={event => void runPreview(event)} className="mt-3 space-y-3 text-xs" aria-label="Blast radius preview form">
        <fieldset className="rounded border border-[#edf1ea] p-2.5 dark:border-[#2a3a30]">
          <legend className="px-1 font-medium dark:text-[#e8ede9]">Wave plans</legend>
          {plansError && (
            <p role="alert" className="text-[#8b2d16] dark:text-[#f87171]">
              {plansError}
            </p>
          )}
          {plans.length === 0 && !plansError ? (
            <p className="text-[#697469] dark:text-[#8fa991]">No wave plans available for this tenant.</p>
          ) : (
            <div className="grid gap-1 sm:grid-cols-2">
              {plans.map(plan => (
                <label key={plan.plan_id} className="flex items-start gap-2">
                  <input
                    type="checkbox"
                    className="mt-0.5"
                    checked={selectedPlanIds.includes(plan.plan_id)}
                    onChange={event => togglePlan(plan.plan_id, event.target.checked)}
                  />
                  <span>
                    <span className="font-medium dark:text-[#e8ede9]">
                      Wave {plan.wave_number}: {plan.name}
                    </span>{" "}
                    <span className="text-[#697469] dark:text-[#8fa991]">
                      ({plan.status} · {(plan.asset_ids ?? []).length} asset(s) ·{" "}
                      {(plan.algorithm_targets ?? []).length > 0 ? (plan.algorithm_targets ?? []).join(", ") : "all algorithms"})
                    </span>
                  </span>
                </label>
              ))}
            </div>
          )}
        </fieldset>

        <div className="grid gap-3 sm:grid-cols-2">
          <label className="flex flex-col gap-1">
            <span className="font-medium">Additional host UUIDs</span>
            <input
              aria-label="Blast radius host UUIDs"
              value={hostsInput}
              onChange={event => setHostsInput(event.target.value)}
              placeholder="Comma or space separated (optional)"
              className="h-8 rounded border border-[#dfe5dc] bg-white px-2 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
            />
          </label>
          <label className="flex flex-col gap-1">
            <span className="font-medium">Algorithm filter</span>
            <input
              aria-label="Blast radius algorithm"
              value={algorithm}
              maxLength={64}
              onChange={event => setAlgorithm(event.target.value)}
              placeholder="Optional, e.g. RSA (overrides wave targets)"
              className="h-8 rounded border border-[#dfe5dc] bg-white px-2 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
            />
          </label>
        </div>

        <button
          type="submit"
          disabled={loading}
          className="rounded bg-[#17211c] px-3 py-1.5 font-medium text-white disabled:opacity-50 dark:bg-[#2a3a32]"
        >
          {loading ? "Previewing..." : "Preview blast radius"}
        </button>
      </form>

      {error && (
        <div role="alert" className="mt-3 rounded border border-[#efb7a5] bg-[#fff4ee] px-3 py-2 text-xs text-[#8b2d16] dark:border-[#f87171] dark:text-[#f87171]">
          {error}
        </div>
      )}

      {preview && (
        <div className="mt-4 space-y-4 text-xs" data-testid="blast-radius-result">
          <div className="flex flex-wrap items-center gap-2">
            <span data-testid="blast-radius-risk" className={`rounded px-2 py-1 text-xs font-semibold uppercase ${riskClass(preview.risk_level)}`}>
              {preview.risk_level} risk · {preview.risk_score}/100
            </span>
            <span className="text-[#4d594f] dark:text-[#8fa991]" data-testid="blast-radius-scope">
              {preview.summary.host_count} host(s) resolved
              {preview.scope.missing_host_uuids.length > 0 ? ` · ${preview.scope.missing_host_uuids.length} missing` : ""}
              {" · "}
              {(preview.scope.effective_algorithms ?? []).length > 0
                ? `algorithms: ${(preview.scope.effective_algorithms ?? []).join(", ")}`
                : "all algorithms"}
            </span>
          </div>

          <dl className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6" aria-label="Blast radius summary">
            <div className={cardClass}>
              <dt className="text-[#697469] dark:text-[#8fa991]">Hosts</dt>
              <dd className="font-semibold dark:text-[#e8ede9]" data-testid="blast-radius-summary-hosts">{preview.summary.host_count}</dd>
            </div>
            <div className={cardClass}>
              <dt className="text-[#697469] dark:text-[#8fa991]">Critical assets</dt>
              <dd className="font-semibold dark:text-[#e8ede9]" data-testid="blast-radius-summary-critical-assets">{preview.summary.critical_assets}</dd>
            </div>
            <div className={cardClass}>
              <dt className="text-[#697469] dark:text-[#8fa991]">Open findings</dt>
              <dd className="font-semibold dark:text-[#e8ede9]" data-testid="blast-radius-summary-findings">
                {preview.summary.open_findings}
                <span className="ml-1 font-normal text-[#697469] dark:text-[#8fa991]">
                  ({preview.summary.critical_findings} critical / {preview.summary.high_findings} high)
                </span>
              </dd>
            </div>
            <div className={cardClass}>
              <dt className="text-[#697469] dark:text-[#8fa991]">Open migrations</dt>
              <dd className="font-semibold dark:text-[#e8ede9]" data-testid="blast-radius-summary-migrations">{preview.summary.open_migrations}</dd>
            </div>
            <div className={cardClass}>
              <dt className="text-[#697469] dark:text-[#8fa991]">Dependent waves</dt>
              <dd className="font-semibold dark:text-[#e8ede9]" data-testid="blast-radius-summary-dependents">
                {preview.summary.dependent_waves}
                <span className="ml-1 font-normal text-[#697469] dark:text-[#8fa991]">({preview.summary.blocked_dependent_waves} blocked)</span>
              </dd>
            </div>
            <div className={cardClass}>
              <dt className="text-[#697469] dark:text-[#8fa991]">Active blackouts</dt>
              <dd className="font-semibold dark:text-[#e8ede9]" data-testid="blast-radius-summary-blackouts">{preview.summary.active_blackout_windows}</dd>
            </div>
          </dl>

          <p className="text-[#4d594f] dark:text-[#8fa991]" data-testid="blast-radius-policy">
            Policy gates: {preview.policy.required_approvals > 0 ? `${preview.policy.required_approvals} approval(s) required` : "no m-of-n approvals"} ·{" "}
            {preview.policy.enforce_maintenance_windows ? "maintenance windows enforced" : "maintenance windows not enforced"} ·{" "}
            {preview.policy.require_change_ticket ? "change ticket required" : "change ticket optional"}
          </p>

          {preview.risk_factors.length > 0 && (
            <div>
              <h3 className="font-semibold dark:text-[#e8ede9]">Risk factors</h3>
              <ul aria-label="Blast radius risk factors" className="mt-1 list-disc space-y-0.5 pl-5 text-[#4d594f] dark:text-[#8fa991]">
                {preview.risk_factors.map(factor => (
                  <li key={factor.code}>
                    {factor.detail} (+{factor.weight})
                  </li>
                ))}
              </ul>
            </div>
          )}

          {preview.warnings.length > 0 && (
            <div className="rounded border border-[#f0d8a8] bg-[#fff8e8] p-3 dark:border-[#5a4720] dark:bg-[#2b2413]">
              <h3 className="font-semibold text-[#6b4e0a] dark:text-[#fbbf24]">Warnings</h3>
              <ul aria-label="Blast radius warnings" data-testid="blast-radius-warnings" className="mt-1 list-disc space-y-0.5 pl-5 text-[#6b4e0a] dark:text-[#fbbf24]">
                {preview.warnings.map(warning => (
                  <li key={warning}>{warning}</li>
                ))}
              </ul>
            </div>
          )}

          <div className="overflow-x-auto">
            <h3 className="font-semibold dark:text-[#e8ede9]">Hosts in scope</h3>
            <table aria-label="Blast radius hosts" className="mt-1 w-full min-w-[720px] text-left">
              <thead className="text-[#4d594f] dark:text-[#8fa991]">
                <tr>
                  <th scope="col" className="p-2">Host</th>
                  <th scope="col" className="p-2">Criticality</th>
                  <th scope="col" className="p-2">Lifecycle</th>
                  <th scope="col" className="p-2">Open findings</th>
                  <th scope="col" className="p-2">Open migrations</th>
                  <th scope="col" className="p-2">Waves</th>
                </tr>
              </thead>
              <tbody>
                {preview.hosts.map(host => (
                  <tr key={host.host_uuid} data-testid={`blast-radius-host-${host.host_uuid}`} className="border-t border-[#edf1ea] align-top dark:border-[#22302a]">
                    <td className="p-2">
                      <div className="font-medium dark:text-[#e8ede9]">{host.hostname || host.host_uuid}</div>
                      <div className="font-mono text-[10px] text-[#697469] dark:text-[#8fa991]">{host.host_uuid}</div>
                    </td>
                    <td className="p-2">{host.criticality}</td>
                    <td className="p-2">
                      {host.lifecycle_status}
                      {host.decommissioned ? " (excluded)" : ""}
                    </td>
                    <td className="p-2">
                      {host.open_findings} ({host.critical_findings} critical / {host.high_findings} high)
                    </td>
                    <td className="p-2">{host.open_migrations}</td>
                    <td className="p-2">{host.wave_plan_ids.length > 0 ? host.wave_plan_ids.join(", ") : "-"}</td>
                  </tr>
                ))}
                {preview.hosts.length === 0 && (
                  <tr>
                    <td colSpan={6} className="p-3 text-center text-[#697469] dark:text-[#8fa991]">
                      No resolved hosts in scope.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          {preview.dependent_waves.length > 0 && (
            <div className="overflow-x-auto">
              <h3 className="font-semibold dark:text-[#e8ede9]">Dependent waves</h3>
              <table aria-label="Dependent waves" className="mt-1 w-full min-w-[560px] text-left">
                <thead className="text-[#4d594f] dark:text-[#8fa991]">
                  <tr>
                    <th scope="col" className="p-2">Wave</th>
                    <th scope="col" className="p-2">Status</th>
                    <th scope="col" className="p-2">Blocked by</th>
                    <th scope="col" className="p-2">Blocked</th>
                  </tr>
                </thead>
                <tbody>
                  {preview.dependent_waves.map(wave => (
                    <tr key={wave.plan_id} data-testid={`blast-radius-dependent-${wave.plan_id}`} className="border-t border-[#edf1ea] align-top dark:border-[#22302a]">
                      <td className="p-2">
                        <div className="font-medium dark:text-[#e8ede9]">
                          Wave {wave.wave_number}: {wave.name}
                        </div>
                        <div className="font-mono text-[10px] text-[#697469] dark:text-[#8fa991]">{wave.plan_id}</div>
                      </td>
                      <td className="p-2">{wave.status}</td>
                      <td className="p-2">{wave.blocked_by.length > 0 ? wave.blocked_by.join(", ") : "-"}</td>
                      <td className="p-2">{wave.blocked ? "Yes" : "No"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {preview.open_migrations.length > 0 && (
            <div className="overflow-x-auto">
              <h3 className="font-semibold dark:text-[#e8ede9]">Open migration commands</h3>
              <table aria-label="Blast radius open migrations" className="mt-1 w-full min-w-[560px] text-left">
                <thead className="text-[#4d594f] dark:text-[#8fa991]">
                  <tr>
                    <th scope="col" className="p-2">Command</th>
                    <th scope="col" className="p-2">Host</th>
                    <th scope="col" className="p-2">Service</th>
                    <th scope="col" className="p-2">State</th>
                    <th scope="col" className="p-2">Change ticket</th>
                  </tr>
                </thead>
                <tbody>
                  {preview.open_migrations.map(migration => (
                    <tr key={migration.command_id} data-testid={`blast-radius-migration-${migration.command_id}`} className="border-t border-[#edf1ea] align-top dark:border-[#22302a]">
                      <td className="p-2 font-mono text-[11px]">{migration.command_id}</td>
                      <td className="p-2 font-mono text-[11px]">{migration.host_uuid}</td>
                      <td className="p-2">{migration.target_service}</td>
                      <td className="p-2">{migration.state_name}</td>
                      <td className="p-2">{migration.change_ticket || "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
