import { useEffect, useMemo, useState } from "react";
import type { Asset } from "../hooks/useApi";

type UpdatePolicy = {
  tenant_id?: string;
  channel: string;
  rollout_percent: number;
  paused: boolean;
  maintenance_start?: string;
  maintenance_end?: string;
  target_group_ids?: string[];
  updated_by?: string;
  updated_at?: string;
};

type UpdateTargetGroup = {
  group_id: string;
  name: string;
};

function authHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

async function responseError(response: Response): Promise<string> {
  try {
    const body = await response.json();
    if (body && typeof body.error === "string") return body.error;
  } catch {
    // fall through to status
  }
  return `HTTP ${response.status}`;
}

export function AgentUpdatePolicyPanel({ assets }: { assets: Asset[] }) {
  const role = (typeof localStorage !== "undefined" && localStorage.getItem("janus_role")) || "";
  const canManage = role === "admin";
  const [channel, setChannel] = useState("stable");
  const [rolloutPercent, setRolloutPercent] = useState(100);
  const [paused, setPaused] = useState(false);
  const [maintenanceStart, setMaintenanceStart] = useState("");
  const [maintenanceEnd, setMaintenanceEnd] = useState("");
  const [targetGroups, setTargetGroups] = useState<UpdateTargetGroup[]>([]);
  const [selectedGroupIds, setSelectedGroupIds] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [status, setStatus] = useState("");
  const [updatedBy, setUpdatedBy] = useState("");

  const versionInventory = useMemo(() => {
    const counts = new Map<string, number>();
    for (const asset of assets) {
      const version = asset.agent_version || "unknown";
      counts.set(version, (counts.get(version) || 0) + 1);
    }
    return Array.from(counts.entries()).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  }, [assets]);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    fetch("/api/tenant/update-policy", { headers: authHeaders() })
      .then(async response => {
        if (!response.ok) throw new Error(await responseError(response));
        const policy = (await response.json()) as UpdatePolicy;
        if (cancelled) return;
        setChannel(policy.channel || "stable");
        setRolloutPercent(typeof policy.rollout_percent === "number" ? policy.rollout_percent : 100);
        setPaused(Boolean(policy.paused));
        setMaintenanceStart(policy.maintenance_start || "");
        setMaintenanceEnd(policy.maintenance_end || "");
        setSelectedGroupIds(Array.isArray(policy.target_group_ids) ? policy.target_group_ids : []);
        setUpdatedBy(policy.updated_by || "");
      })
      .catch(error => {
        if (!cancelled) setStatus(`Update policy unavailable: ${error instanceof Error ? error.message : "request failed"}`);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    fetch("/api/fleet/groups", { headers: authHeaders() })
      .then(response => (response.ok ? response.json() : []))
      .then(data => {
        if (!cancelled) setTargetGroups(Array.isArray(data) ? (data as UpdateTargetGroup[]) : []);
      })
      .catch(() => {});
    return () => { cancelled = true; };
  }, []);

  const toggleTargetGroup = (groupId: string, checked: boolean) => {
    setSelectedGroupIds(prev =>
      checked ? (prev.includes(groupId) ? prev : [...prev, groupId]) : prev.filter(id => id !== groupId),
    );
  };

  const save = async () => {
    setSaving(true);
    setStatus("");
    try {
      const response = await fetch("/api/tenant/update-policy", {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          channel,
          rollout_percent: Number(rolloutPercent),
          paused,
          maintenance_start: maintenanceStart,
          maintenance_end: maintenanceEnd,
          target_group_ids: selectedGroupIds,
        }),
      });
      if (!response.ok) throw new Error(await responseError(response));
      const policy = (await response.json()) as UpdatePolicy;
      setChannel(policy.channel || channel);
      setRolloutPercent(policy.rollout_percent);
      setPaused(Boolean(policy.paused));
      setMaintenanceStart(policy.maintenance_start || "");
      setMaintenanceEnd(policy.maintenance_end || "");
      setSelectedGroupIds(Array.isArray(policy.target_group_ids) ? policy.target_group_ids : selectedGroupIds);
      setUpdatedBy(policy.updated_by || "");
      setStatus("Update policy saved");
    } catch (error) {
      setStatus(`Save failed: ${error instanceof Error ? error.message : "request failed"}`);
    } finally {
      setSaving(false);
    }
  };

  return (
    <section className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]" aria-labelledby="agent-update-policy-heading">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 id="agent-update-policy-heading" className="text-base font-semibold dark:text-[#e8ede9]">Agent Update Rollout</h2>
          <p className="mt-0.5 text-xs text-[#697469] dark:text-[#8fa991]">
            Tenant update channel, rollout percentage, pause switch and optional UTC maintenance window for agent self-updates.
          </p>
        </div>
        {updatedBy && <span className="text-[11px] text-[#697469] dark:text-[#8fa991]">Last updated by {updatedBy}</span>}
      </div>

      {loading ? (
        <p className="mt-3 text-xs text-[#697469] dark:text-[#8fa991]">Loading update policy...</p>
      ) : (
        <div className="mt-3 grid gap-3 text-xs sm:grid-cols-2 lg:grid-cols-4">
          <label className="flex flex-col gap-1">
            <span className="font-medium">Channel</span>
            <input aria-label="Update channel" value={channel} disabled={!canManage} onChange={event => setChannel(event.target.value)} className="h-8 rounded border border-[#dfe5dc] px-2 disabled:opacity-60 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label className="flex flex-col gap-1">
            <span className="font-medium">Rollout percent</span>
            <input aria-label="Rollout percent" type="number" min={0} max={100} value={rolloutPercent} disabled={!canManage} onChange={event => setRolloutPercent(Number(event.target.value))} className="h-8 rounded border border-[#dfe5dc] px-2 disabled:opacity-60 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label className="flex flex-col gap-1">
            <span className="font-medium">Maintenance start (UTC)</span>
            <input aria-label="Maintenance start (UTC)" type="time" value={maintenanceStart} disabled={!canManage} onChange={event => setMaintenanceStart(event.target.value)} className="h-8 rounded border border-[#dfe5dc] px-2 disabled:opacity-60 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label className="flex flex-col gap-1">
            <span className="font-medium">Maintenance end (UTC)</span>
            <input aria-label="Maintenance end (UTC)" type="time" value={maintenanceEnd} disabled={!canManage} onChange={event => setMaintenanceEnd(event.target.value)} className="h-8 rounded border border-[#dfe5dc] px-2 disabled:opacity-60 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label className="flex items-center gap-2 sm:col-span-2 lg:col-span-4">
            <input aria-label="Pause agent updates" type="checkbox" checked={paused} disabled={!canManage} onChange={event => setPaused(event.target.checked)} />
            <span>Pause agent updates (withholds all rollout artifacts)</span>
          </label>
          <fieldset className="sm:col-span-2 lg:col-span-4">
            <legend className="mb-1 text-xs font-medium">Target agent groups (none selected = all agents)</legend>
            {targetGroups.length === 0 ? (
              <p className="text-[11px] text-[#697469] dark:text-[#8fa991]">No agent groups configured; rollout applies to all agents.</p>
            ) : (
              <div className="flex flex-wrap gap-3">
                {targetGroups.map(group => (
                  <label key={group.group_id} className="flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      aria-label={`Target group ${group.name}`}
                      checked={selectedGroupIds.includes(group.group_id)}
                      disabled={!canManage}
                      onChange={event => toggleTargetGroup(group.group_id, event.target.checked)}
                    />
                    <span>{group.name}</span>
                  </label>
                ))}
              </div>
            )}
          </fieldset>
          <div className="flex items-center gap-2 sm:col-span-2 lg:col-span-4">
            <button type="button" disabled={!canManage || saving} onClick={() => void save()} className="rounded bg-[#17211c] px-3 py-1.5 font-medium text-white disabled:opacity-50 dark:bg-[#2a3a32]">Save update policy</button>
            {!canManage && <span className="text-[#697469] dark:text-[#8fa991]">Admin role required to change the policy.</span>}
          </div>
        </div>
      )}
      {status && <div role="status" className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">{status}</div>}

      <div className="mt-4">
        <h3 className="text-xs font-semibold">Agent version inventory</h3>
        {versionInventory.length === 0 ? (
          <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">No registered agents yet.</p>
        ) : (
          <ul aria-label="Agent version inventory" className="mt-1 flex flex-wrap gap-2 text-xs">
            {versionInventory.map(([version, count]) => (
              <li key={version} className="rounded border border-[#dfe5dc] px-2 py-1 dark:border-[#2a3a30]">
                <span className="font-mono">{version}</span>: {count}
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}
