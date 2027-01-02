import React, { useCallback, useEffect, useState } from "react";
import { Users, RefreshCw } from "lucide-react";

interface AgentProfile {
  profile_id: string;
  name: string;
}

interface AgentGroup {
  group_id: string;
  name: string;
  description?: string;
  priority: number;
  enabled: boolean;
  profile_id?: string;
  match_tags: string[];
  match_business_services: string[];
  match_criticalities: string[];
  match_os: string[];
  static_host_uuids: string[];
}

interface AgentGroupMember {
  host_uuid: string;
  hostname?: string;
  os_name?: string;
  business_service?: string;
  criticality?: string;
  tags: string[];
}

interface AgentBulkOperation {
  operation_id: string;
  group_id: string;
  group_name?: string;
  action: string;
  profile_id?: string;
  status: string;
  total_items: number;
  completed_items: number;
  failed_items: number;
  pending_items: number;
  rolled_back_items: number;
  rolled_back_at?: string;
}

function splitList(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map(v => v.trim())
    .filter(Boolean);
}

export function AgentGroupsPanel() {
  const [groups, setGroups] = useState<AgentGroup[]>([]);
  const [profiles, setProfiles] = useState<AgentProfile[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [editingId, setEditingId] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [priority, setPriority] = useState(100);
  const [enabled, setEnabled] = useState(true);
  const [profileId, setProfileId] = useState("");
  const [matchTags, setMatchTags] = useState("");
  const [matchServices, setMatchServices] = useState("");
  const [matchCriticalities, setMatchCriticalities] = useState("");
  const [matchOS, setMatchOS] = useState("");
  const [staticHosts, setStaticHosts] = useState("");
  const [memberPreview, setMemberPreview] = useState<{
    groupId: string;
    groupName: string;
    count: number;
    members: AgentGroupMember[];
  } | null>(null);
  const [bulkOps, setBulkOps] = useState<AgentBulkOperation[]>([]);

  const authHeaders = (extra: Record<string, string> = {}) => {
    const token = localStorage.getItem("janus_token");
    return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
  };

  const loadGroups = useCallback(async () => {
    const res = await fetch("/api/fleet/groups", { headers: authHeaders() });
    if (!res.ok) throw new Error("Could not load agent groups");
    const data = (await res.json()) as AgentGroup[];
    setGroups(Array.isArray(data) ? data : []);
  }, []);

  const loadProfiles = useCallback(async () => {
    try {
      const res = await fetch("/api/fleet/profiles", { headers: authHeaders() });
      if (!res.ok) return;
      const data = (await res.json()) as AgentProfile[];
      setProfiles(Array.isArray(data) ? data : []);
    } catch {
      // Profiles are optional for group creation.
    }
  }, []);

  const loadBulkOps = useCallback(async () => {
    try {
      const res = await fetch("/api/fleet/bulk-operations?limit=20", { headers: authHeaders() });
      if (!res.ok) return;
      const data = (await res.json()) as AgentBulkOperation[];
      setBulkOps(Array.isArray(data) ? data : []);
    } catch {
      // Bulk operation history is optional for older deployments.
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    Promise.all([loadGroups(), loadProfiles(), loadBulkOps()]).catch(() => {
      if (!cancelled) {
        // Existing deployments or mocked environments may not expose groups yet.
      }
    });
    return () => {
      cancelled = true;
    };
  }, [loadGroups, loadProfiles, loadBulkOps]);

  const resetForm = () => {
    setEditingId(null);
    setName("");
    setDescription("");
    setPriority(100);
    setEnabled(true);
    setProfileId("");
    setMatchTags("");
    setMatchServices("");
    setMatchCriticalities("");
    setMatchOS("");
    setStaticHosts("");
  };

  const editGroup = (group: AgentGroup) => {
    setEditingId(group.group_id);
    setName(group.name);
    setDescription(group.description || "");
    setPriority(group.priority);
    setEnabled(group.enabled);
    setProfileId(group.profile_id || "");
    setMatchTags((group.match_tags || []).join(", "));
    setMatchServices((group.match_business_services || []).join(", "));
    setMatchCriticalities((group.match_criticalities || []).join(", "));
    setMatchOS((group.match_os || []).join(", "));
    setStaticHosts((group.static_host_uuids || []).join(", "));
  };

  const refresh = async () => {
    setError("");
    setLoading(true);
    try {
      await Promise.all([loadGroups(), loadProfiles(), loadBulkOps()]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not refresh agent groups");
    } finally {
      setLoading(false);
    }
  };

  const saveGroup = async (event: React.FormEvent) => {
    event.preventDefault();
    setError("");
    setNotice("");
    setLoading(true);
    try {
      const body: Record<string, unknown> = {
        name: name.trim(),
        description: description.trim(),
        priority,
        enabled,
        profile_id: profileId,
        match_tags: splitList(matchTags),
        match_business_services: splitList(matchServices),
        match_criticalities: splitList(matchCriticalities),
        match_os: splitList(matchOS),
        static_host_uuids: splitList(staticHosts),
      };
      if (editingId) body.group_id = editingId;
      const res = await fetch("/api/fleet/groups", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(body),
      });
      if (!res.ok) {
        const payload = (await res.json().catch(() => null)) as { error?: string } | null;
        throw new Error(payload?.error || `Saving agent group failed (${res.status})`);
      }
      const saved = (await res.json()) as AgentGroup;
      setNotice(`${editingId ? "Updated" : "Created"} agent group ${saved.name} (priority ${saved.priority}, ${saved.enabled ? "enabled" : "disabled"}).`);
      resetForm();
      await loadGroups();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Saving agent group failed");
    } finally {
      setLoading(false);
    }
  };

  const deleteGroup = async (group: AgentGroup) => {
    setError("");
    setNotice("");
    setLoading(true);
    try {
      const res = await fetch(`/api/fleet/groups?id=${encodeURIComponent(group.group_id)}`, {
        method: "DELETE",
        headers: authHeaders(),
      });
      if (!res.ok) {
        const payload = (await res.json().catch(() => null)) as { error?: string } | null;
        throw new Error(payload?.error || `Deleting agent group failed (${res.status})`);
      }
      if (editingId === group.group_id) resetForm();
      if (memberPreview?.groupId === group.group_id) setMemberPreview(null);
      setNotice(`Deleted agent group ${group.name}.`);
      await loadGroups();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Deleting agent group failed");
    } finally {
      setLoading(false);
    }
  };

  const previewMembers = async (group: AgentGroup) => {
    setError("");
    try {
      const res = await fetch(`/api/fleet/groups/members?id=${encodeURIComponent(group.group_id)}`, {
        headers: authHeaders(),
      });
      if (!res.ok) throw new Error(await res.text());
      const data = (await res.json()) as { count: number; members: AgentGroupMember[] };
      setMemberPreview({ groupId: group.group_id, groupName: group.name, count: data.count, members: data.members || [] });
    } catch {
      setError(`Could not load members for ${group.name}`);
    }
  };

  const runBulk = async (group: AgentGroup, action: string) => {
    setError("");
    setNotice("");
    setLoading(true);
    try {
      const body: Record<string, unknown> = { group_id: group.group_id, action };
      if (action === "assign-profile") body.profile_id = group.profile_id;
      const res = await fetch("/api/fleet/groups/bulk", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(body),
      });
      if (!res.ok) {
        const payload = (await res.json().catch(() => null)) as { error?: string } | null;
        throw new Error(payload?.error || `Bulk ${action} failed (${res.status})`);
      }
      const op = (await res.json()) as AgentBulkOperation;
      setNotice(
        `Bulk ${op.action} (${op.operation_id}) for ${group.name}: ${op.status} — ${op.total_items} agent(s), ` +
          `${op.completed_items} completed, ${op.failed_items} failed, ${op.pending_items} pending.`,
      );
      await loadBulkOps();
    } catch (err) {
      setError(err instanceof Error ? err.message : `Bulk ${action} failed`);
    } finally {
      setLoading(false);
    }
  };

  const rollbackBulk = async (op: AgentBulkOperation) => {
    setError("");
    setNotice("");
    setLoading(true);
    try {
      const res = await fetch(`/api/fleet/bulk-operations/${encodeURIComponent(op.operation_id)}/rollback`, {
        method: "POST",
        headers: authHeaders(),
      });
      if (!res.ok) {
        const payload = (await res.json().catch(() => null)) as { error?: string } | null;
        throw new Error(payload?.error || `Rollback failed (${res.status})`);
      }
      const rolled = (await res.json()) as AgentBulkOperation;
      setNotice(
        `Rollback ${rolled.operation_id}: ${rolled.status} — ${rolled.rolled_back_items} restored, ${rolled.failed_items} failed.`,
      );
      await Promise.all([loadBulkOps(), loadGroups()]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Rollback failed");
    } finally {
      setLoading(false);
    }
  };

  const profileName = (id?: string) => profiles.find(p => p.profile_id === id)?.name || id || "Tenant default";

  return (
    <section
      className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]"
      aria-labelledby="agent-groups-heading"
      data-testid="fleet-groups-panel"
    >
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h2 id="agent-groups-heading" className="flex items-center gap-2 text-base font-semibold dark:text-[#e8ede9]">
          <Users size={18} aria-hidden="true" />
          Agent Groups &amp; Config Inheritance
        </h2>
        <button
          type="button"
          onClick={() => void refresh()}
          disabled={loading}
          className="flex items-center gap-1 rounded border border-[#dfe5dc] px-2 py-1 text-xs font-medium disabled:opacity-50 dark:border-[#2a3a30] dark:text-[#e8ede9]"
        >
          <RefreshCw size={12} aria-hidden="true" /> Refresh groups
        </button>
      </div>
      <p className="mb-3 text-[11px] text-[#4d594f] dark:text-[#8fa991]">
        Target agents statically by host UUID or dynamically by asset metadata (OS, tags, business service, criticality).
        Effective configuration inherits tenant defaults, then matching enabled groups (lower priority number wins), then
        the direct agent profile mapping.
      </p>

      <form onSubmit={e => void saveGroup(e)} className="space-y-3">
        <div className="grid gap-2 sm:grid-cols-2">
          <div>
            <label htmlFor="grp-name" className="mb-1 block text-xs font-semibold text-[#4d594f] dark:text-[#8fa991]">
              Group name
            </label>
            <input
              id="grp-name"
              type="text"
              value={name}
              onChange={e => setName(e.target.value)}
              placeholder="e.g. Finance Windows Servers"
              className="w-full rounded border border-[#dfe5dc] px-2 py-1 text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
            />
          </div>
          <div>
            <label htmlFor="grp-description" className="mb-1 block text-xs font-semibold text-[#4d594f] dark:text-[#8fa991]">
              Description
            </label>
            <input
              id="grp-description"
              type="text"
              value={description}
              onChange={e => setDescription(e.target.value)}
              placeholder="Optional purpose"
              className="w-full rounded border border-[#dfe5dc] px-2 py-1 text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
            />
          </div>
        </div>

        <div className="grid gap-2 sm:grid-cols-3">
          <div>
            <label htmlFor="grp-priority" className="mb-1 block text-xs font-semibold text-[#4d594f] dark:text-[#8fa991]">
              Priority (1 highest)
            </label>
            <input
              id="grp-priority"
              type="number"
              min={1}
              max={1000}
              value={priority}
              onChange={e => setPriority(parseInt(e.target.value) || 100)}
              className="w-full rounded border border-[#dfe5dc] px-2 py-1 text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
            />
          </div>
          <div>
            <label htmlFor="grp-profile" className="mb-1 block text-xs font-semibold text-[#4d594f] dark:text-[#8fa991]">
              Config profile
            </label>
            <select
              id="grp-profile"
              value={profileId}
              onChange={e => setProfileId(e.target.value)}
              className="w-full rounded border border-[#dfe5dc] bg-white px-2 py-1 text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
            >
              <option value="">No profile override</option>
              {profiles.map(p => (
                <option key={p.profile_id} value={p.profile_id}>
                  {p.name}
                </option>
              ))}
            </select>
          </div>
          <div className="flex items-end">
            <label htmlFor="grp-enabled" className="flex items-center gap-2 text-xs font-medium dark:text-[#e8ede9]">
              <input id="grp-enabled" type="checkbox" checked={enabled} onChange={e => setEnabled(e.target.checked)} />
              Group enabled
            </label>
          </div>
        </div>

        <div className="grid gap-2 sm:grid-cols-2">
          <div>
            <label htmlFor="grp-os" className="mb-1 block text-xs font-semibold text-[#4d594f] dark:text-[#8fa991]">
              Match OS (comma separated)
            </label>
            <input
              id="grp-os"
              type="text"
              value={matchOS}
              onChange={e => setMatchOS(e.target.value)}
              placeholder="windows, linux"
              className="w-full rounded border border-[#dfe5dc] px-2 py-1 text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
            />
          </div>
          <div>
            <label htmlFor="grp-services" className="mb-1 block text-xs font-semibold text-[#4d594f] dark:text-[#8fa991]">
              Match business services (comma separated)
            </label>
            <input
              id="grp-services"
              type="text"
              value={matchServices}
              onChange={e => setMatchServices(e.target.value)}
              placeholder="Finance, Payments"
              className="w-full rounded border border-[#dfe5dc] px-2 py-1 text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
            />
          </div>
          <div>
            <label htmlFor="grp-tags" className="mb-1 block text-xs font-semibold text-[#4d594f] dark:text-[#8fa991]">
              Match tags (comma separated)
            </label>
            <input
              id="grp-tags"
              type="text"
              value={matchTags}
              onChange={e => setMatchTags(e.target.value)}
              placeholder="prod, pci"
              className="w-full rounded border border-[#dfe5dc] px-2 py-1 text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
            />
          </div>
          <div>
            <label htmlFor="grp-criticalities" className="mb-1 block text-xs font-semibold text-[#4d594f] dark:text-[#8fa991]">
              Match criticalities (comma separated)
            </label>
            <input
              id="grp-criticalities"
              type="text"
              value={matchCriticalities}
              onChange={e => setMatchCriticalities(e.target.value)}
              placeholder="critical, high"
              className="w-full rounded border border-[#dfe5dc] px-2 py-1 text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
            />
          </div>
        </div>

        <div>
          <label htmlFor="grp-hosts" className="mb-1 block text-xs font-semibold text-[#4d594f] dark:text-[#8fa991]">
            Static host UUIDs (comma separated, optional)
          </label>
          <input
            id="grp-hosts"
            type="text"
            value={staticHosts}
            onChange={e => setStaticHosts(e.target.value)}
            placeholder="host-uuid-1, host-uuid-2"
            className="w-full rounded border border-[#dfe5dc] px-2 py-1 text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
          />
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="submit"
            disabled={loading}
            className="rounded bg-[#11845b] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#0e6b4a] disabled:opacity-50 dark:bg-[#0e6b4a] dark:hover:bg-[#0d8055]"
          >
            {editingId ? "Save group" : "Create group"}
          </button>
          {editingId && (
            <button
              type="button"
              onClick={resetForm}
              className="rounded border border-[#dfe5dc] px-3 py-1.5 text-xs font-medium dark:border-[#2a3a30] dark:text-[#e8ede9]"
            >
              Cancel edit
            </button>
          )}
        </div>
      </form>

      {notice && (
        <p role="status" className="mt-3 text-xs text-[#0e6b4a] dark:text-[#8fe3b8]">
          {notice}
        </p>
      )}
      {error && (
        <p role="alert" className="mt-3 text-xs text-[#8b2d16] dark:text-[#f87171]">
          {error}
        </p>
      )}

      <ul aria-label="Agent groups" className="mt-4 divide-y divide-[#dfe5dc] dark:divide-[#2a3a30]">
        {groups.length === 0 ? (
          <li className="py-2 text-center text-[11px] text-[#4d594f] dark:text-[#8fa991]">
            No agent groups configured.
          </li>
        ) : (
          groups.map(group => (
            <li key={group.group_id} className="flex flex-wrap items-center justify-between gap-2 py-2 text-xs">
              <div>
                <span className="block font-semibold dark:text-[#e8ede9]">
                  {group.name}{" "}
                  <span className="text-[10px] font-normal text-[#4d594f] dark:text-[#8fa991]">
                    (priority {group.priority}, {group.enabled ? "enabled" : "disabled"})
                  </span>
                </span>
                <span className="block text-[10px] text-[#4d594f] dark:text-[#8fa991]">
                  Profile: {profileName(group.profile_id)}
                  {group.match_os.length > 0 ? ` · OS: ${group.match_os.join("/")}` : ""}
                  {group.match_business_services.length > 0 ? ` · Services: ${group.match_business_services.join("/")}` : ""}
                  {group.match_tags.length > 0 ? ` · Tags: ${group.match_tags.join("/")}` : ""}
                  {group.match_criticalities.length > 0 ? ` · Criticality: ${group.match_criticalities.join("/")}` : ""}
                  {group.static_host_uuids.length > 0 ? ` · Hosts: ${group.static_host_uuids.length}` : ""}
                </span>
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={loading}
                  onClick={() => void runBulk(group, "scan-now")}
                  className="text-[10px] font-semibold text-[#0e6b4a] underline disabled:opacity-50 dark:text-[#8fe3b8]"
                >
                  Bulk rescan
                </button>
                <button
                  type="button"
                  disabled={loading}
                  onClick={() => void runBulk(group, "upgrade")}
                  className="text-[10px] font-semibold text-[#0e6b4a] underline disabled:opacity-50 dark:text-[#8fe3b8]"
                >
                  Bulk upgrade
                </button>
                <button
                  type="button"
                  disabled={loading}
                  onClick={() => void runBulk(group, "rollback-upgrade")}
                  className="text-[10px] font-semibold text-[#8b2d16] underline disabled:opacity-50 dark:text-[#f87171]"
                >
                  Rollback upgrade
                </button>
                <button
                  type="button"
                  disabled={loading || !group.profile_id}
                  onClick={() => void runBulk(group, "assign-profile")}
                  className="text-[10px] font-semibold text-[#0e6b4a] underline disabled:opacity-50 dark:text-[#8fe3b8]"
                >
                  Apply profile to members
                </button>
                <button
                  type="button"
                  onClick={() => void previewMembers(group)}
                  className="text-[10px] font-semibold text-[#17211c] underline dark:text-[#93c5fd]"
                  aria-label={`Preview members for ${group.name}`}
                >
                  Preview members
                </button>
                <button
                  type="button"
                  onClick={() => editGroup(group)}
                  className="text-[10px] font-semibold text-blue-700 hover:text-blue-900 dark:text-blue-400"
                  aria-label={`Edit group ${group.name}`}
                >
                  Edit
                </button>
                <button
                  type="button"
                  onClick={() => void deleteGroup(group)}
                  className="text-[10px] font-semibold text-red-700 hover:text-red-900 dark:text-red-400"
                  aria-label={`Delete group ${group.name}`}
                >
                  Delete
                </button>
              </div>
            </li>
          ))
        )}
      </ul>

      <div className="mt-4 border-t border-[#dfe5dc] pt-3 dark:border-[#2a3a30]" data-testid="fleet-bulk-operations">
        <h3 className="text-xs font-semibold dark:text-[#e8ede9]">Recent bulk operations</h3>
        {bulkOps.length === 0 ? (
          <p className="mt-1 text-[11px] text-[#4d594f] dark:text-[#8fa991]">No bulk operations yet.</p>
        ) : (
          <ul aria-label="Bulk operations" className="mt-1 divide-y divide-[#dfe5dc] text-[11px] dark:divide-[#2a3a30]">
            {bulkOps.map(op => (
              <li key={op.operation_id} className="flex flex-wrap items-center justify-between gap-2 py-1.5">
                <span className="text-[#17211c] dark:text-[#cfe0d4]">
                  <strong>{op.action}</strong> · {op.group_name || op.group_id} · {op.status} ·{" "}
                  {op.completed_items}/{op.total_items} completed
                  {op.failed_items > 0 ? `, ${op.failed_items} failed` : ""}
                  {op.pending_items > 0 ? `, ${op.pending_items} pending` : ""}
                  {op.rolled_back_at ? `, ${op.rolled_back_items} rolled back` : ""}
                </span>
                {op.action === "assign-profile" && !op.rolled_back_at && (
                  <button
                    type="button"
                    disabled={loading}
                    onClick={() => void rollbackBulk(op)}
                    className="text-[10px] font-semibold text-red-700 underline disabled:opacity-50 dark:text-red-400"
                  >
                    Rollback
                  </button>
                )}
              </li>
            ))}
          </ul>
        )}
      </div>

      {memberPreview && (
        <div
          className="mt-3 rounded border border-[#dfe5dc] p-2 text-xs dark:border-[#2a3a30]"
          data-testid="fleet-group-members"
        >
          <p className="font-medium dark:text-[#e8ede9]">
            {memberPreview.groupName}: {memberPreview.count} matching agent{memberPreview.count === 1 ? "" : "s"}
          </p>
          {memberPreview.members.length === 0 ? (
            <p className="mt-1 text-[11px] text-[#4d594f] dark:text-[#8fa991]">No assets currently match this group.</p>
          ) : (
            <ul className="mt-1 space-y-0.5">
              {memberPreview.members.map(member => (
                <li key={member.host_uuid} className="text-[11px] text-[#17211c] dark:text-[#cfe0d4]">
                  {member.hostname || member.host_uuid} ({member.os_name || "unknown OS"}
                  {member.business_service ? `, ${member.business_service}` : ""}
                  {member.criticality ? `, ${member.criticality}` : ""})
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  );
}
