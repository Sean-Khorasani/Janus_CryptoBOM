import { useCallback, useEffect, useState } from "react";
import { errorMessage } from "../apiError";

type CommandStatusRow = {
  command_id: string;
  host_uuid: string;
  hostname?: string;
  target_service: string;
  config_path: string;
  migration_profile?: string;
  state: number;
  state_name: string;
  delivery_status: string;
  approval_status: string;
  approval_required: number;
  requested_by?: string;
  change_ticket?: string;
  stalled: boolean;
  age_seconds: number;
  state_age_seconds: number;
  issued_at: string;
  updated_at: string;
  last_error?: string;
};

type MigrationCommandDashboard = {
  tenant_id?: string;
  generated_at: string;
  stalled_after_seconds: number;
  total: number;
  active: number;
  dry_run: number;
  in_flight: number;
  stalled: number;
  failed: number;
  succeeded: number;
  pending_approval: number;
  state_counts: Record<string, number>;
  delivery_counts: Record<string, number>;
  approval_counts: Record<string, number>;
  in_flight_commands: CommandStatusRow[];
  recent_failures: CommandStatusRow[];
};

const EMPTY_DASHBOARD: MigrationCommandDashboard = {
  generated_at: "",
  stalled_after_seconds: 900,
  total: 0,
  active: 0,
  dry_run: 0,
  in_flight: 0,
  stalled: 0,
  failed: 0,
  succeeded: 0,
  pending_approval: 0,
  state_counts: {},
  delivery_counts: {},
  approval_counts: {},
  in_flight_commands: [],
  recent_failures: [],
};

const STATE_ORDER = ["pending", "locked", "applying", "validating", "rolling_back", "succeeded", "failed", "unspecified"];
const DELIVERY_ORDER = ["queued", "pending_approval", "delivering", "delivered", "rejected", "other"];
const APPROVAL_ORDER = ["not_required", "pending", "approved", "rejected", "other"];

function authHeaders(): Record<string, string> {
  const token = localStorage.getItem("janus_token");
  return token ? { Authorization: `Bearer ${token}` } : {};
}

function asDashboard(raw: unknown): MigrationCommandDashboard {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return EMPTY_DASHBOARD;
  const d = raw as Partial<MigrationCommandDashboard>;
  if (typeof d.in_flight !== "number" || typeof d.active !== "number" || !d.state_counts || typeof d.state_counts !== "object") {
    return EMPTY_DASHBOARD;
  }
  return {
    ...EMPTY_DASHBOARD,
    ...d,
    state_counts: d.state_counts || {},
    delivery_counts: d.delivery_counts || {},
    approval_counts: d.approval_counts || {},
    in_flight_commands: Array.isArray(d.in_flight_commands) ? d.in_flight_commands : [],
    recent_failures: Array.isArray(d.recent_failures) ? d.recent_failures : [],
  };
}

function formatAge(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  const rem = m % 60;
  if (h < 48) return `${h}h ${rem}m`;
  return `${Math.floor(h / 24)}d ${h % 24}h`;
}

function formatTime(value: string): string {
  if (!value) return "-";
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? value : d.toLocaleString();
}

function orderedKeys(order: string[], counts: Record<string, number>): string[] {
  const keys = new Set(order);
  for (const key of Object.keys(counts)) keys.add(key);
  return Array.from(keys);
}

const cardClass = "rounded border border-[#dfe5dc] bg-[#f7f8f5] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]";

function CountTable({
  label,
  testPrefix,
  counts,
  order,
}: {
  label: string;
  testPrefix: string;
  counts: Record<string, number>;
  order: string[];
}) {
  return (
    <table aria-label={label} className="w-full text-left text-xs">
      <thead className="text-[#4d594f] dark:text-[#8fa991]">
        <tr>
          <th scope="col" className="p-1.5">Status</th>
          <th scope="col" className="p-1.5 text-right">Commands</th>
        </tr>
      </thead>
      <tbody>
        {orderedKeys(order, counts).map(key => (
          <tr key={key} className="border-t border-[#edf1ea] dark:border-[#22302a]" data-testid={`${testPrefix}-${key}`}>
            <td className="p-1.5">{key}</td>
            <td className="p-1.5 text-right font-medium dark:text-[#e8ede9]">{counts[key] ?? 0}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function MigrationCommandStatusPanel() {
  const [dashboard, setDashboard] = useState<MigrationCommandDashboard>(EMPTY_DASHBOARD);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const res = await fetch("/api/migrations/status", { headers: authHeaders() });
      if (!res.ok) throw new Error(await errorMessage(res));
      const raw: unknown = await res.json().catch(() => null);
      setDashboard(asDashboard(raw));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load migration command status");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const summaryCards: Array<{ label: string; value: number; testId: string }> = [
    { label: "Active commands", value: dashboard.active, testId: "command-status-active" },
    { label: "In flight", value: dashboard.in_flight, testId: "command-status-in-flight" },
    { label: "Stalled", value: dashboard.stalled, testId: "command-status-stalled" },
    { label: "Pending approval", value: dashboard.pending_approval, testId: "command-status-pending-approval" },
    { label: "Failed", value: dashboard.failed, testId: "command-status-failed" },
    { label: "Succeeded", value: dashboard.succeeded, testId: "command-status-succeeded" },
    { label: "Dry-run", value: dashboard.dry_run, testId: "command-status-dry-run" },
    { label: "Total", value: dashboard.total, testId: "command-status-total" },
  ];

  return (
    <section
      aria-labelledby="command-status-heading"
      data-testid="command-status-panel"
      className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 id="command-status-heading" className="text-sm font-semibold dark:text-[#e8ede9]">
            Migration Command Status
          </h2>
          <p className="mt-0.5 text-xs text-[#4d594f] dark:text-[#8fa991]">
            Tenant-scoped active command state, delivery and approval gates, in-flight/stalled commands and recent
            failures. Dry-run commands are counted separately; commands in flight without an update for{" "}
            {dashboard.stalled_after_seconds}s are flagged as stalled.
          </p>
        </div>
        <div className="flex items-center gap-2 text-xs">
          {dashboard.generated_at && (
            <span className="text-[#697469] dark:text-[#8fa991]" data-testid="command-status-generated">
              Updated {formatTime(dashboard.generated_at)}
            </span>
          )}
          <button
            type="button"
            onClick={() => void load()}
            disabled={loading}
            className="rounded border border-[#dfe5dc] px-2.5 py-1 font-medium disabled:opacity-50 dark:border-[#2a3a30]"
          >
            Refresh command status
          </button>
        </div>
      </div>

      {error && (
        <div role="alert" className="mt-3 rounded border border-[#efb7a5] bg-[#fff4ee] px-3 py-2 text-xs text-[#8b2d16] dark:border-[#f87171] dark:text-[#f87171]">
          {error}
        </div>
      )}

      {loading && !dashboard.generated_at ? (
        <p className="mt-3 text-xs text-[#697469] dark:text-[#8fa991]">Loading migration command status...</p>
      ) : (
        <>
          <dl className="mt-3 grid grid-cols-2 gap-2 text-xs sm:grid-cols-4 lg:grid-cols-8" aria-label="Migration command status summary">
            {summaryCards.map(card => (
              <div key={card.testId} className={cardClass}>
                <dt className="text-[#697469] dark:text-[#8fa991]">{card.label}</dt>
                <dd className="font-semibold dark:text-[#e8ede9]" data-testid={card.testId}>
                  {card.value}
                </dd>
              </div>
            ))}
          </dl>

          <div className="mt-3 grid gap-3 lg:grid-cols-3">
            <div className="rounded border border-[#edf1ea] p-2 dark:border-[#2a3a30]">
              <h3 className="mb-1 text-xs font-semibold dark:text-[#e8ede9]">By state</h3>
              <CountTable label="Migration command state counts" testPrefix="command-status-state" counts={dashboard.state_counts} order={STATE_ORDER} />
            </div>
            <div className="rounded border border-[#edf1ea] p-2 dark:border-[#2a3a30]">
              <h3 className="mb-1 text-xs font-semibold dark:text-[#e8ede9]">By delivery</h3>
              <CountTable label="Migration command delivery counts" testPrefix="command-status-delivery" counts={dashboard.delivery_counts} order={DELIVERY_ORDER} />
            </div>
            <div className="rounded border border-[#edf1ea] p-2 dark:border-[#2a3a30]">
              <h3 className="mb-1 text-xs font-semibold dark:text-[#e8ede9]">By approval</h3>
              <CountTable label="Migration command approval counts" testPrefix="command-status-approval" counts={dashboard.approval_counts} order={APPROVAL_ORDER} />
            </div>
          </div>

          <div className="mt-4 overflow-x-auto">
            <h3 className="text-xs font-semibold dark:text-[#e8ede9]">In-flight commands</h3>
            {dashboard.in_flight_commands.length === 0 ? (
              <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]" data-testid="command-status-no-inflight">
                No active migration commands in flight.
              </p>
            ) : (
              <table aria-label="In-flight migration commands" className="mt-1 w-full min-w-[860px] text-left text-xs">
                <thead className="text-[#4d594f] dark:text-[#8fa991]">
                  <tr>
                    <th scope="col" className="p-2">Command</th>
                    <th scope="col" className="p-2">Host</th>
                    <th scope="col" className="p-2">Service</th>
                    <th scope="col" className="p-2">State</th>
                    <th scope="col" className="p-2">Health</th>
                    <th scope="col" className="p-2">Age</th>
                    <th scope="col" className="p-2">Approval</th>
                    <th scope="col" className="p-2">Requested by</th>
                    <th scope="col" className="p-2">Change ticket</th>
                  </tr>
                </thead>
                <tbody>
                  {dashboard.in_flight_commands.map(row => (
                    <tr key={row.command_id} data-testid={`command-status-inflight-${row.command_id}`} className="border-t border-[#edf1ea] align-top dark:border-[#22302a]">
                      <td className="p-2 font-mono text-[11px]">{row.command_id}</td>
                      <td className="p-2">
                        <div className="font-medium dark:text-[#e8ede9]">{row.hostname || row.host_uuid}</div>
                        <div className="font-mono text-[10px] text-[#697469] dark:text-[#8fa991]">{row.host_uuid}</div>
                      </td>
                      <td className="p-2">{row.target_service}</td>
                      <td className="p-2">{row.state_name}</td>
                      <td className="p-2">
                        <span
                          className={`rounded px-2 py-0.5 text-[10px] font-semibold uppercase ${
                            row.stalled
                              ? "bg-[#ffe3dc] text-[#8b2d16] dark:bg-[#2d1518] dark:text-[#f87171]"
                              : "bg-[#dff3e9] text-[#0f6847] dark:bg-[#0f2a1a] dark:text-[#4ade80]"
                          }`}
                        >
                          {row.stalled ? "Stalled" : "On track"}
                        </span>
                      </td>
                      <td className="p-2">
                        {formatAge(row.age_seconds)}
                        <div className="text-[10px] text-[#697469] dark:text-[#8fa991]">in state {formatAge(row.state_age_seconds)}</div>
                      </td>
                      <td className="p-2">
                        {row.approval_status || "not_required"}
                        {row.approval_required > 0 ? ` (${row.approval_required} required)` : ""}
                      </td>
                      <td className="p-2">{row.requested_by || "-"}</td>
                      <td className="p-2">{row.change_ticket || "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          <div className="mt-4 overflow-x-auto">
            <h3 className="text-xs font-semibold dark:text-[#e8ede9]">Recent failures</h3>
            {dashboard.recent_failures.length === 0 ? (
              <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]" data-testid="command-status-no-failures">
                No recent failed active migration commands.
              </p>
            ) : (
              <table aria-label="Recent migration command failures" className="mt-1 w-full min-w-[760px] text-left text-xs">
                <thead className="text-[#4d594f] dark:text-[#8fa991]">
                  <tr>
                    <th scope="col" className="p-2">Command</th>
                    <th scope="col" className="p-2">Host</th>
                    <th scope="col" className="p-2">Service</th>
                    <th scope="col" className="p-2">Error</th>
                    <th scope="col" className="p-2">Change ticket</th>
                    <th scope="col" className="p-2">Updated</th>
                  </tr>
                </thead>
                <tbody>
                  {dashboard.recent_failures.map(row => (
                    <tr key={row.command_id} data-testid={`command-status-failure-${row.command_id}`} className="border-t border-[#edf1ea] align-top dark:border-[#22302a]">
                      <td className="p-2 font-mono text-[11px]">{row.command_id}</td>
                      <td className="p-2">
                        <div className="font-medium dark:text-[#e8ede9]">{row.hostname || row.host_uuid}</div>
                        <div className="font-mono text-[10px] text-[#697469] dark:text-[#8fa991]">{row.host_uuid}</div>
                      </td>
                      <td className="p-2">{row.target_service}</td>
                      <td className="p-2 text-[#8b2d16] dark:text-[#f87171]">{row.last_error || "-"}</td>
                      <td className="p-2">{row.change_ticket || "-"}</td>
                      <td className="p-2">{formatTime(row.updated_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </>
      )}
    </section>
  );
}
