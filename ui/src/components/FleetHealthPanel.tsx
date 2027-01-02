import React, { useCallback, useEffect, useState } from "react";
import { HeartPulse, RefreshCw } from "lucide-react";

interface FleetHealthAlert {
  rule: string;
  severity: string;
  message: string;
}

interface FleetAgentHealth {
  host_uuid: string;
  hostname?: string;
  os_name?: string;
  agent_version?: string;
  last_seen: string;
  stalled: boolean;
  quarantined: boolean;
  quarantine_reason?: string;
  healthy: boolean;
  alerts: FleetHealthAlert[];
}

interface FleetHealthResponse {
  generated_at: string;
  tenant_id: string;
  recommended_version: string;
  summary: {
    total: number;
    healthy: number;
    stalled: number;
    quarantined: number;
    version_drift: number;
    command_failures: number;
    alerts: number;
  };
  agents: FleetAgentHealth[];
}

export function FleetHealthPanel() {
  const [health, setHealth] = useState<FleetHealthResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [reason, setReason] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const authHeaders = (extra: Record<string, string> = {}) => {
    const token = localStorage.getItem("janus_token");
    return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
  };

  const loadHealth = useCallback(async () => {
    const res = await fetch("/api/fleet/health", { headers: authHeaders() });
    if (!res.ok) throw new Error(`Could not load fleet health (${res.status})`);
    const data = (await res.json()) as Partial<FleetHealthResponse> | null;
    if (!data || typeof data !== "object" || !Array.isArray(data.agents) || !data.summary) {
      setHealth(null);
      return;
    }
    setHealth(data as FleetHealthResponse);
  }, []);

  useEffect(() => {
    loadHealth().catch(() => {
      // Older deployments or mock environments may not expose fleet health.
    });
  }, [loadHealth]);

  const refresh = async () => {
    setError("");
    setLoading(true);
    try {
      await loadHealth();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load fleet health");
    } finally {
      setLoading(false);
    }
  };

  const toggleQuarantine = async (agent: FleetAgentHealth) => {
    setError("");
    setNotice("");
    setLoading(true);
    try {
      const path = agent.quarantined
        ? `/api/agents/${encodeURIComponent(agent.host_uuid)}/quarantine/release`
        : `/api/agents/${encodeURIComponent(agent.host_uuid)}/quarantine`;
      const res = await fetch(path, {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: agent.quarantined ? "{}" : JSON.stringify({ reason: reason.trim() }),
      });
      if (!res.ok) {
        const payload = (await res.json().catch(() => null)) as { error?: string } | null;
        throw new Error(payload?.error || `Quarantine action failed (${res.status})`);
      }
      setNotice(
        agent.quarantined
          ? `Quarantine released for ${agent.hostname || agent.host_uuid}.`
          : `Agent ${agent.hostname || agent.host_uuid} quarantined; command delivery paused.`,
      );
      if (!agent.quarantined) setReason("");
      await loadHealth();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Quarantine action failed");
    } finally {
      setLoading(false);
    }
  };

  const downloadBundle = async (agent: FleetAgentHealth) => {
    setError("");
    setNotice("");
    try {
      const res = await fetch(`/api/agents/${encodeURIComponent(agent.host_uuid)}/diagnostics/bundle`, {
        headers: authHeaders(),
      });
      if (!res.ok) {
        const payload = (await res.json().catch(() => null)) as { error?: string } | null;
        throw new Error(payload?.error || `Diagnostic bundle failed (${res.status})`);
      }
      const bundle = (await res.json()) as { host_uuid: string; diagnostics: string; diagnostics_redactions: number };
      if (typeof URL !== "undefined" && typeof URL.createObjectURL === "function") {
        const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const anchor = document.createElement("a");
        anchor.href = url;
        anchor.download = `janus-diagnostics-${agent.host_uuid}.json`;
        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();
        URL.revokeObjectURL(url);
      }
      setNotice(`Diagnostic bundle for ${agent.hostname || agent.host_uuid}: ${bundle.diagnostics_redactions} redaction(s).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Diagnostic bundle failed");
    }
  };

  const severityClass = (severity: string) =>
    severity === "high" || severity === "critical"
      ? "text-[#8b2d16] dark:text-[#f87171]"
      : "text-[#6b4e0a] dark:text-[#fbbf24]";

  return (
    <section
      className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]"
      aria-labelledby="fleet-health-heading"
      data-testid="fleet-health-panel"
    >
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h2 id="fleet-health-heading" className="flex items-center gap-2 text-base font-semibold dark:text-[#e8ede9]">
          <HeartPulse size={18} aria-hidden="true" />
          Fleet Health, Alerts &amp; Quarantine
        </h2>
        <button
          type="button"
          onClick={() => void refresh()}
          disabled={loading}
          className="flex items-center gap-1 rounded border border-[#dfe5dc] px-2 py-1 text-xs font-medium disabled:opacity-50 dark:border-[#2a3a30] dark:text-[#e8ede9]"
        >
          <RefreshCw size={12} aria-hidden="true" /> Refresh health
        </button>
      </div>

      {health && (
        <div className="mb-3 grid grid-cols-2 gap-2 text-xs sm:grid-cols-4" data-testid="fleet-health-summary">
          <div className="rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30]">
            Agents: <strong>{health.summary.total}</strong>
          </div>
          <div className="rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30]">
            Healthy: <strong>{health.summary.healthy}</strong>
          </div>
          <div className="rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30]">
            Stalled: <strong>{health.summary.stalled}</strong>
          </div>
          <div className="rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30]">
            Alerts: <strong>{health.summary.alerts}</strong> · Quarantined: <strong>{health.summary.quarantined}</strong>
          </div>
        </div>
      )}

      <div className="mb-3">
        <label htmlFor="fleet-quarantine-reason" className="mb-1 block text-xs font-semibold text-[#4d594f] dark:text-[#8fa991]">
          Quarantine reason
        </label>
        <input
          id="fleet-quarantine-reason"
          type="text"
          value={reason}
          onChange={e => setReason(e.target.value)}
          placeholder="Optional reason recorded on quarantine (e.g. suspicious scan output)"
          className="w-full rounded border border-[#dfe5dc] px-2 py-1 text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
        />
      </div>

      {notice && (
        <p role="status" className="mb-2 text-xs text-[#0e6b4a] dark:text-[#8fe3b8]">
          {notice}
        </p>
      )}
      {error && (
        <p role="alert" className="mb-2 text-xs text-[#8b2d16] dark:text-[#f87171]">
          {error}
        </p>
      )}

      <ul aria-label="Fleet health alerts" className="divide-y divide-[#dfe5dc] dark:divide-[#2a3a30]">
        {!health || health.agents.length === 0 ? (
          <li className="py-2 text-center text-[11px] text-[#4d594f] dark:text-[#8fa991]">No managed agents reported.</li>
        ) : (
          health.agents.map(agent => (
            <li key={agent.host_uuid} className="flex flex-wrap items-start justify-between gap-2 py-2 text-xs">
              <div>
                <span className="block font-semibold dark:text-[#e8ede9]">
                  {agent.hostname || agent.host_uuid}{" "}
                  <span className="text-[10px] font-normal text-[#4d594f] dark:text-[#8fa991]">
                    {agent.os_name || "unknown OS"} · v{agent.agent_version || "?"} ·{" "}
                    {agent.quarantined ? "quarantined" : agent.healthy ? "healthy" : "attention"}
                  </span>
                </span>
                {agent.alerts.length > 0 && (
                  <ul className="mt-1 space-y-0.5">
                    {agent.alerts.map((alert, idx) => (
                      <li key={`${alert.rule}-${idx}`} className={`text-[10px] ${severityClass(alert.severity)}`}>
                        <strong>{alert.rule}</strong> [{alert.severity}]: {alert.message}
                      </li>
                    ))}
                  </ul>
                )}
                {agent.quarantine_reason && (
                  <span className="mt-1 block text-[10px] text-[#4d594f] dark:text-[#8fa991]">
                    Quarantine reason: {agent.quarantine_reason}
                  </span>
                )}
              </div>
              <div className="flex gap-2">
                <button
                  type="button"
                  disabled={loading}
                  aria-label={
                    agent.quarantined
                      ? `Release quarantine for ${agent.hostname || agent.host_uuid}`
                      : `Quarantine ${agent.hostname || agent.host_uuid}`
                  }
                  onClick={() => void toggleQuarantine(agent)}
                  className="text-[10px] font-semibold text-red-700 underline disabled:opacity-50 dark:text-red-400"
                >
                  {agent.quarantined ? "Release quarantine" : "Quarantine"}
                </button>
                <button
                  type="button"
                  aria-label={`Download diagnostic bundle for ${agent.hostname || agent.host_uuid}`}
                  onClick={() => void downloadBundle(agent)}
                  className="text-[10px] font-semibold text-[#17211c] underline dark:text-[#93c5fd]"
                >
                  Download bundle
                </button>
              </div>
            </li>
          ))
        )}
      </ul>
    </section>
  );
}
