import React, { useCallback, useEffect, useState } from "react";
import { HeartPulse, RefreshCw } from "lucide-react";
import { useFormat, useI18n } from "../i18n";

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
  const { formatNumber } = useFormat();
  const { t, tf } = useI18n();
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
    if (!res.ok) throw new Error(tf("fleet_health.load_failed_status", { status: formatNumber(res.status) }));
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
      setError(err instanceof Error ? err.message : t("fleet_health.load_failed"));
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
        throw new Error(payload?.error || tf("fleet_health.quarantine_failed_status", { status: formatNumber(res.status) }));
      }
      setNotice(
        agent.quarantined
          ? tf("fleet_health.released", { agent: agent.hostname || agent.host_uuid })
          : tf("fleet_health.quarantined_notice", { agent: agent.hostname || agent.host_uuid }),
      );
      if (!agent.quarantined) setReason("");
      await loadHealth();
    } catch (err) {
      setError(err instanceof Error ? err.message : t("fleet_health.quarantine_failed"));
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
        throw new Error(payload?.error || tf("fleet_health.bundle_failed_status", { status: formatNumber(res.status) }));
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
      setNotice(tf("fleet_health.bundle_done", { agent: agent.hostname || agent.host_uuid, count: formatNumber(bundle.diagnostics_redactions) }));
    } catch (err) {
      setError(err instanceof Error ? err.message : t("fleet_health.bundle_failed"));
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
          {t("fleet_health.title")}
        </h2>
        <button
          type="button"
          onClick={() => void refresh()}
          disabled={loading}
          className="flex items-center gap-1 rounded border border-[#dfe5dc] px-2 py-1 text-xs font-medium disabled:opacity-50 dark:border-[#2a3a30] dark:text-[#e8ede9]"
        >
          <RefreshCw size={12} aria-hidden="true" /> {t("fleet_health.refresh")}
        </button>
      </div>

      {health && (
        <div className="mb-3 grid grid-cols-2 gap-2 text-xs sm:grid-cols-4" data-testid="fleet-health-summary">
          <div className="rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30]">
            {t("fleet_health.agents")} <strong>{formatNumber(health.summary.total)}</strong>
          </div>
          <div className="rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30]">
            {t("fleet_health.healthy")} <strong>{formatNumber(health.summary.healthy)}</strong>
          </div>
          <div className="rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30]">
            {t("fleet_health.stalled")} <strong>{formatNumber(health.summary.stalled)}</strong>
          </div>
          <div className="rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30]">
            {t("fleet_health.alerts")} <strong>{formatNumber(health.summary.alerts)}</strong> · {t("fleet_health.quarantined")} <strong>{formatNumber(health.summary.quarantined)}</strong>
          </div>
        </div>
      )}

      <div className="mb-3">
        <label htmlFor="fleet-quarantine-reason" className="mb-1 block text-xs font-semibold text-[#4d594f] dark:text-[#8fa991]">
          {t("fleet_health.reason_label")}
        </label>
        <input
          id="fleet-quarantine-reason"
          type="text"
          value={reason}
          onChange={e => setReason(e.target.value)}
          placeholder={t("fleet_health.reason_placeholder")}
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

      <ul aria-label={t("fleet_health.list_aria")} className="divide-y divide-[#dfe5dc] dark:divide-[#2a3a30]">
        {!health || health.agents.length === 0 ? (
          <li className="py-2 text-center text-[11px] text-[#4d594f] dark:text-[#8fa991]">{t("fleet_health.empty")}</li>
        ) : (
          health.agents.map(agent => (
            <li key={agent.host_uuid} className="flex flex-wrap items-start justify-between gap-2 py-2 text-xs">
              <div>
                <span className="block font-semibold dark:text-[#e8ede9]">
                  {agent.hostname || agent.host_uuid}{" "}
                  <span className="text-[10px] font-normal text-[#4d594f] dark:text-[#8fa991]">
                    {agent.os_name || t("fleet_health.unknown_os")} · v{agent.agent_version || "?"} ·{" "}
                    {agent.quarantined ? t("fleet_health.status_quarantined") : agent.healthy ? t("fleet_health.status_healthy") : t("fleet_health.status_attention")}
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
                    {tf("fleet_health.reason_line", { reason: agent.quarantine_reason })}
                  </span>
                )}
              </div>
              <div className="flex gap-2">
                <button
                  type="button"
                  disabled={loading}
                  aria-label={
                    agent.quarantined
                      ? tf("fleet_health.release_aria", { agent: agent.hostname || agent.host_uuid })
                      : tf("fleet_health.quarantine_aria", { agent: agent.hostname || agent.host_uuid })
                  }
                  onClick={() => void toggleQuarantine(agent)}
                  className="text-[10px] font-semibold text-red-700 underline disabled:opacity-50 dark:text-red-400"
                >
                  {agent.quarantined ? t("fleet_health.release") : t("fleet_health.quarantine")}
                </button>
                <button
                  type="button"
                  aria-label={tf("fleet_health.download_bundle_aria", { agent: agent.hostname || agent.host_uuid })}
                  onClick={() => void downloadBundle(agent)}
                  className="text-[10px] font-semibold text-[#17211c] underline dark:text-[#93c5fd]"
                >
                  {t("fleet_health.download_bundle")}
                </button>
              </div>
            </li>
          ))
        )}
      </ul>
    </section>
  );
}
