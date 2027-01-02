import { useCallback, useEffect, useState } from "react";
import { Terminal, RefreshCw } from "lucide-react";

interface AgentlessCredential {
  credential_id: string;
  name: string;
  auth_type: string;
  username: string;
  secret_configured: boolean;
  passphrase_configured: boolean;
  created_by?: string;
}

interface AgentlessTarget {
  target_id: string;
  name: string;
  address: string;
  port: number;
  protocol: string;
  credential_id?: string;
  host_key_fingerprint: string;
  enabled: boolean;
  last_scan_at?: string;
  last_scan_status?: string;
}

interface AgentlessSchedule {
  schedule_id: string;
  name: string;
  target_ids: string[];
  interval_minutes: number;
  enabled: boolean;
  last_run_at?: string;
  next_run_at?: string;
}

interface AgentlessScanJob {
  job_id: string;
  schedule_id?: string;
  target_id: string;
  target_name?: string;
  address?: string;
  status: string;
  command: string;
  requested_by: string;
  output?: string;
  error?: string;
  created_at: string;
  started_at?: string;
  finished_at?: string;
}

async function errorFrom(response: Response): Promise<string> {
  const body = (await response.json().catch(() => null)) as { error?: string } | null;
  return body?.error || `Request failed (${response.status})`;
}

function authHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

export function AgentlessScanPanel() {
  const [credentials, setCredentials] = useState<AgentlessCredential[]>([]);
  const [targets, setTargets] = useState<AgentlessTarget[]>([]);
  const [schedules, setSchedules] = useState<AgentlessSchedule[]>([]);
  const [jobs, setJobs] = useState<AgentlessScanJob[]>([]);
  const [selectedJob, setSelectedJob] = useState<AgentlessScanJob | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const [editingCredentialId, setEditingCredentialId] = useState<string | null>(null);
  const [credName, setCredName] = useState("");
  const [credAuthType, setCredAuthType] = useState("ssh_password");
  const [credUsername, setCredUsername] = useState("");
  const [credSecret, setCredSecret] = useState("");
  const [credPassphrase, setCredPassphrase] = useState("");
  const [clearPassphrase, setClearPassphrase] = useState(false);

  const [editingTargetId, setEditingTargetId] = useState<string | null>(null);
  const [targetName, setTargetName] = useState("");
  const [targetAddress, setTargetAddress] = useState("");
  const [targetPort, setTargetPort] = useState(22);
  const [targetProtocol, setTargetProtocol] = useState("ssh");
  const [targetCredentialId, setTargetCredentialId] = useState("");
  const [targetFingerprint, setTargetFingerprint] = useState("");
  const [targetEnabled, setTargetEnabled] = useState(true);

  const [editingScheduleId, setEditingScheduleId] = useState<string | null>(null);
  const [scheduleName, setScheduleName] = useState("");
  const [scheduleTargetIds, setScheduleTargetIds] = useState<string[]>([]);
  const [scheduleInterval, setScheduleInterval] = useState(60);
  const [scheduleEnabled, setScheduleEnabled] = useState(true);
  const [runTargetId, setRunTargetId] = useState("");

  const loadCredentials = useCallback(async () => {
    const res = await fetch("/api/fleet/agentless/credentials", { headers: authHeaders() });
    if (!res.ok) throw new Error(await errorFrom(res));
    const data = await res.json();
    setCredentials(Array.isArray(data) ? (data as AgentlessCredential[]) : []);
  }, []);

  const loadTargets = useCallback(async () => {
    const res = await fetch("/api/fleet/agentless/targets", { headers: authHeaders() });
    if (!res.ok) throw new Error(await errorFrom(res));
    const data = await res.json();
    const list = Array.isArray(data) ? (data as AgentlessTarget[]) : [];
    setTargets(list);
    setRunTargetId(prev => {
      if (prev && list.some(t => t.target_id === prev && t.enabled)) return prev;
      return list.find(t => t.enabled)?.target_id || "";
    });
  }, []);

  const loadSchedules = useCallback(async () => {
    const res = await fetch("/api/fleet/agentless/schedules", { headers: authHeaders() });
    if (!res.ok) throw new Error(await errorFrom(res));
    const data = await res.json();
    setSchedules(Array.isArray(data) ? (data as AgentlessSchedule[]) : []);
  }, []);

  const loadJobs = useCallback(async () => {
    const res = await fetch("/api/fleet/agentless/scans?limit=50", { headers: authHeaders() });
    if (!res.ok) throw new Error(await errorFrom(res));
    const data = await res.json();
    setJobs(Array.isArray(data) ? (data as AgentlessScanJob[]) : []);
  }, []);

  const loadAll = useCallback(async () => {
    await Promise.all([loadCredentials(), loadTargets(), loadSchedules(), loadJobs()]);
  }, [loadCredentials, loadTargets, loadSchedules, loadJobs]);

  useEffect(() => {
    loadAll().catch(() => {
      // Older deployments may not expose the agentless API yet.
    });
  }, [loadAll]);

  const refresh = async () => {
    setError("");
    setLoading(true);
    try {
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load agentless scans");
    } finally {
      setLoading(false);
    }
  };

  const resetCredentialForm = () => {
    setEditingCredentialId(null);
    setCredName("");
    setCredAuthType("ssh_password");
    setCredUsername("");
    setCredSecret("");
    setCredPassphrase("");
    setClearPassphrase(false);
  };

  const resetTargetForm = () => {
    setEditingTargetId(null);
    setTargetName("");
    setTargetAddress("");
    setTargetPort(22);
    setTargetProtocol("ssh");
    setTargetCredentialId(credentials.find(c => c.secret_configured)?.credential_id || "");
    setTargetFingerprint("");
    setTargetEnabled(true);
  };

  const resetScheduleForm = () => {
    setEditingScheduleId(null);
    setScheduleName("");
    setScheduleTargetIds([]);
    setScheduleInterval(60);
    setScheduleEnabled(true);
  };

  const saveCredential = async (event: React.FormEvent) => {
    event.preventDefault();
    setError("");
    setNotice("");
    setLoading(true);
    try {
      const body: Record<string, unknown> = {
        name: credName.trim(),
        auth_type: credAuthType,
        username: credUsername.trim(),
        secret: credSecret,
        passphrase: credPassphrase,
      };
      if (editingCredentialId) body.credential_id = editingCredentialId;
      if (editingCredentialId && clearPassphrase) body.clear_passphrase = true;
      const res = await fetch("/api/fleet/agentless/credentials", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(body),
      });
      if (!res.ok) throw new Error(await errorFrom(res));
      const saved = (await res.json()) as AgentlessCredential;
      setNotice(`${editingCredentialId ? "Updated" : "Created"} credential ${saved.name} (${saved.auth_type}).`);
      resetCredentialForm();
      await Promise.all([loadCredentials(), loadTargets()]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Saving credential failed");
    } finally {
      setLoading(false);
    }
  };

  const editCredential = (credential: AgentlessCredential) => {
    setEditingCredentialId(credential.credential_id);
    setCredName(credential.name);
    setCredAuthType(credential.auth_type);
    setCredUsername(credential.username);
    setCredSecret("");
    setCredPassphrase("");
    setClearPassphrase(false);
  };

  const deleteCredential = async (credential: AgentlessCredential) => {
    setError("");
    setNotice("");
    setLoading(true);
    try {
      const res = await fetch(`/api/fleet/agentless/credentials?id=${encodeURIComponent(credential.credential_id)}`, {
        method: "DELETE",
        headers: authHeaders(),
      });
      if (!res.ok) throw new Error(await errorFrom(res));
      if (editingCredentialId === credential.credential_id) resetCredentialForm();
      setNotice(`Deleted credential ${credential.name}.`);
      await Promise.all([loadCredentials(), loadTargets()]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Deleting credential failed");
    } finally {
      setLoading(false);
    }
  };

  const saveTarget = async (event: React.FormEvent) => {
    event.preventDefault();
    setError("");
    setNotice("");
    setLoading(true);
    try {
      const body: Record<string, unknown> = {
        name: targetName.trim(),
        address: targetAddress.trim(),
        port: Number(targetPort),
        protocol: targetProtocol,
        credential_id: targetCredentialId,
        host_key_fingerprint: targetFingerprint.trim(),
        enabled: targetEnabled,
      };
      if (editingTargetId) body.target_id = editingTargetId;
      const res = await fetch("/api/fleet/agentless/targets", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(body),
      });
      if (!res.ok) throw new Error(await errorFrom(res));
      const saved = (await res.json()) as AgentlessTarget;
      setNotice(`${editingTargetId ? "Updated" : "Created"} target ${saved.name} (${saved.address}:${saved.port}).`);
      resetTargetForm();
      await loadTargets();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Saving target failed");
    } finally {
      setLoading(false);
    }
  };

  const editTarget = (target: AgentlessTarget) => {
    setEditingTargetId(target.target_id);
    setTargetName(target.name);
    setTargetAddress(target.address);
    setTargetPort(target.port);
    setTargetProtocol(target.protocol);
    setTargetCredentialId(target.credential_id || "");
    setTargetFingerprint(target.host_key_fingerprint);
    setTargetEnabled(target.enabled);
  };

  const deleteTarget = async (target: AgentlessTarget) => {
    setError("");
    setNotice("");
    setLoading(true);
    try {
      const res = await fetch(`/api/fleet/agentless/targets?id=${encodeURIComponent(target.target_id)}`, {
        method: "DELETE",
        headers: authHeaders(),
      });
      if (!res.ok) throw new Error(await errorFrom(res));
      if (editingTargetId === target.target_id) resetTargetForm();
      setNotice(`Deleted target ${target.name}.`);
      await loadTargets();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Deleting target failed");
    } finally {
      setLoading(false);
    }
  };

  const toggleScheduleTarget = (targetId: string, checked: boolean) => {
    setScheduleTargetIds(prev =>
      checked ? (prev.includes(targetId) ? prev : [...prev, targetId]) : prev.filter(id => id !== targetId),
    );
  };

  const saveSchedule = async (event: React.FormEvent) => {
    event.preventDefault();
    setError("");
    setNotice("");
    setLoading(true);
    try {
      const body: Record<string, unknown> = {
        name: scheduleName.trim(),
        target_ids: scheduleTargetIds,
        interval_minutes: Number(scheduleInterval),
        enabled: scheduleEnabled,
      };
      if (editingScheduleId) body.schedule_id = editingScheduleId;
      const res = await fetch("/api/fleet/agentless/schedules", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(body),
      });
      if (!res.ok) throw new Error(await errorFrom(res));
      const saved = (await res.json()) as AgentlessSchedule;
      setNotice(`${editingScheduleId ? "Updated" : "Created"} schedule ${saved.name} (every ${saved.interval_minutes} minutes).`);
      resetScheduleForm();
      await loadSchedules();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Saving schedule failed");
    } finally {
      setLoading(false);
    }
  };

  const editSchedule = (schedule: AgentlessSchedule) => {
    setEditingScheduleId(schedule.schedule_id);
    setScheduleName(schedule.name);
    setScheduleTargetIds([...schedule.target_ids]);
    setScheduleInterval(schedule.interval_minutes);
    setScheduleEnabled(schedule.enabled);
  };

  const deleteSchedule = async (schedule: AgentlessSchedule) => {
    setError("");
    setNotice("");
    setLoading(true);
    try {
      const res = await fetch(`/api/fleet/agentless/schedules?id=${encodeURIComponent(schedule.schedule_id)}`, {
        method: "DELETE",
        headers: authHeaders(),
      });
      if (!res.ok) throw new Error(await errorFrom(res));
      if (editingScheduleId === schedule.schedule_id) resetScheduleForm();
      setNotice(`Deleted schedule ${schedule.name}.`);
      await loadSchedules();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Deleting schedule failed");
    } finally {
      setLoading(false);
    }
  };

  const runScanNow = async () => {
    setError("");
    setNotice("");
    if (!runTargetId) {
      setError("Select an enabled target to scan.");
      return;
    }
    setLoading(true);
    try {
      const res = await fetch("/api/fleet/agentless/scans", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ target_id: runTargetId }),
      });
      if (!res.ok) throw new Error(await errorFrom(res));
      const job = (await res.json()) as AgentlessScanJob;
      setNotice(`Queued scan ${job.job_id} for ${job.target_name || job.target_id}.`);
      await loadJobs();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Queueing scan failed");
    } finally {
      setLoading(false);
    }
  };

  const viewJob = async (job: AgentlessScanJob) => {
    setError("");
    try {
      const res = await fetch(`/api/fleet/agentless/scans/${encodeURIComponent(job.job_id)}`, {
        headers: authHeaders(),
      });
      if (!res.ok) throw new Error(await errorFrom(res));
      setSelectedJob((await res.json()) as AgentlessScanJob);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Loading scan output failed");
    }
  };

  const credentialName = (id?: string) => credentials.find(c => c.credential_id === id)?.name || id || "none";
  const targetLabel = (id: string) => targets.find(t => t.target_id === id)?.name || id;

  return (
    <section
      className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]"
      aria-labelledby="agentless-scans-heading"
      data-testid="agentless-scan-panel"
    >
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h2 id="agentless-scans-heading" className="flex items-center gap-2 text-base font-semibold dark:text-[#e8ede9]">
          <Terminal size={18} aria-hidden="true" />
          Agentless SSH Scans
        </h2>
        <button
          type="button"
          onClick={() => void refresh()}
          disabled={loading}
          className="flex items-center gap-1 rounded border border-[#dfe5dc] px-2 py-1 text-xs font-medium disabled:opacity-50 dark:border-[#2a3a30] dark:text-[#e8ede9]"
        >
          <RefreshCw size={12} aria-hidden="true" /> Refresh agentless
        </button>
      </div>
      <p className="mb-3 text-[11px] text-[#4d594f] dark:text-[#8fa991]">
        Vaulted SSH credentials (tenant envelope encryption, never shown after save), pinned-fingerprint targets,
        interval schedules and durable read-only inventory jobs run by the background worker.
      </p>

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

      <div className="space-y-5">
        <div>
          <h3 className="text-xs font-semibold dark:text-[#e8ede9]">SSH credentials</h3>
          <form onSubmit={e => void saveCredential(e)} className="mt-2 grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
            <label className="flex flex-col gap-1 text-[11px] font-medium">
              Credential name
              <input
                aria-label="Credential name"
                value={credName}
                onChange={e => setCredName(e.target.value)}
                className="h-8 rounded border border-[#dfe5dc] px-2 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210]"
              />
            </label>
            <label className="flex flex-col gap-1 text-[11px] font-medium">
              Auth type
              <select
                aria-label="Auth type"
                value={credAuthType}
                onChange={e => setCredAuthType(e.target.value)}
                className="h-8 rounded border border-[#dfe5dc] px-2 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210]"
              >
                <option value="ssh_password">ssh_password</option>
                <option value="ssh_private_key">ssh_private_key</option>
              </select>
            </label>
            <label className="flex flex-col gap-1 text-[11px] font-medium">
              Username
              <input
                aria-label="Username"
                value={credUsername}
                onChange={e => setCredUsername(e.target.value)}
                className="h-8 rounded border border-[#dfe5dc] px-2 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210]"
              />
            </label>
            <label className="flex flex-col gap-1 text-[11px] font-medium sm:col-span-2">
              Secret
              <textarea
                aria-label="Secret"
                rows={1}
                value={credSecret}
                onChange={e => setCredSecret(e.target.value)}
                placeholder={editingCredentialId ? "Leave blank to keep stored secret" : "SSH password or private key PEM"}
                className="rounded border border-[#dfe5dc] px-2 py-1 font-mono text-xs dark:border-[#2a3a30] dark:bg-[#0d1210]"
              />
            </label>
            <label className="flex flex-col gap-1 text-[11px] font-medium">
              Passphrase
              <input
                aria-label="Passphrase"
                type="password"
                value={credPassphrase}
                onChange={e => setCredPassphrase(e.target.value)}
                className="h-8 rounded border border-[#dfe5dc] px-2 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210]"
              />
            </label>
            {editingCredentialId && (
              <label className="flex items-center gap-2 text-[11px] font-medium">
                <input
                  aria-label="Clear stored passphrase"
                  type="checkbox"
                  checked={clearPassphrase}
                  onChange={e => setClearPassphrase(e.target.checked)}
                />
                Clear stored passphrase
              </label>
            )}
            <div className="flex flex-wrap items-end gap-2 sm:col-span-2 lg:col-span-3">
              <button
                type="submit"
                disabled={loading}
                className="rounded bg-[#11845b] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#0e6b4a] disabled:opacity-50"
              >
                {editingCredentialId ? "Save credential" : "Create credential"}
              </button>
              {editingCredentialId && (
                <button
                  type="button"
                  onClick={resetCredentialForm}
                  className="rounded border border-[#dfe5dc] px-3 py-1.5 text-xs font-medium dark:border-[#2a3a30] dark:text-[#e8ede9]"
                >
                  Cancel edit
                </button>
              )}
            </div>
          </form>
          <ul aria-label="Agentless credentials" className="mt-2 divide-y divide-[#dfe5dc] text-xs dark:divide-[#2a3a30]">
            {credentials.length === 0 ? (
              <li className="py-2 text-[11px] text-[#4d594f] dark:text-[#8fa991]">No SSH credentials stored.</li>
            ) : (
              credentials.map(cred => (
                <li key={cred.credential_id} className="flex flex-wrap items-center justify-between gap-2 py-1.5">
                  <span className="dark:text-[#cfe0d4]">
                    <strong>{cred.name}</strong> · {cred.auth_type} · {cred.username} · secret{" "}
                    {cred.secret_configured ? "configured" : "missing"}
                    {cred.passphrase_configured ? " · passphrase configured" : ""}
                  </span>
                  <span className="flex gap-2">
                    <button
                      type="button"
                      onClick={() => editCredential(cred)}
                      aria-label={`Edit credential ${cred.name}`}
                      className="text-[10px] font-semibold text-blue-700 underline dark:text-blue-400"
                    >
                      Edit
                    </button>
                    <button
                      type="button"
                      onClick={() => void deleteCredential(cred)}
                      aria-label={`Delete credential ${cred.name}`}
                      className="text-[10px] font-semibold text-red-700 underline dark:text-red-400"
                    >
                      Delete
                    </button>
                  </span>
                </li>
              ))
            )}
          </ul>
        </div>

        <div>
          <h3 className="text-xs font-semibold dark:text-[#e8ede9]">SSH targets</h3>
          <form onSubmit={e => void saveTarget(e)} className="mt-2 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
            <label className="flex flex-col gap-1 text-[11px] font-medium">
              Target name
              <input
                aria-label="Target name"
                value={targetName}
                onChange={e => setTargetName(e.target.value)}
                className="h-8 rounded border border-[#dfe5dc] px-2 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210]"
              />
            </label>
            <label className="flex flex-col gap-1 text-[11px] font-medium">
              Address
              <input
                aria-label="Address"
                value={targetAddress}
                onChange={e => setTargetAddress(e.target.value)}
                placeholder="192.0.2.10 or host.example"
                className="h-8 rounded border border-[#dfe5dc] px-2 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210]"
              />
            </label>
            <label className="flex flex-col gap-1 text-[11px] font-medium">
              Port
              <input
                aria-label="Port"
                type="number"
                min={1}
                max={65535}
                value={targetPort}
                onChange={e => setTargetPort(Number(e.target.value))}
                className="h-8 rounded border border-[#dfe5dc] px-2 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210]"
              />
            </label>
            <label className="flex flex-col gap-1 text-[11px] font-medium">
              Protocol
              <select
                aria-label="Protocol"
                value={targetProtocol}
                onChange={e => setTargetProtocol(e.target.value)}
                className="h-8 rounded border border-[#dfe5dc] px-2 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210]"
              >
                <option value="ssh">ssh</option>
              </select>
            </label>
            <label className="flex flex-col gap-1 text-[11px] font-medium">
              Credential
              <select
                aria-label="Target credential"
                value={targetCredentialId}
                onChange={e => setTargetCredentialId(e.target.value)}
                className="h-8 rounded border border-[#dfe5dc] px-2 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210]"
              >
                <option value="">Select credential</option>
                {credentials.map(cred => (
                  <option key={cred.credential_id} value={cred.credential_id}>{cred.name}</option>
                ))}
              </select>
            </label>
            <label className="flex flex-col gap-1 text-[11px] font-medium sm:col-span-2">
              Host key fingerprint
              <input
                aria-label="Host key fingerprint"
                value={targetFingerprint}
                onChange={e => setTargetFingerprint(e.target.value)}
                placeholder="SHA256:... or 64 hex characters"
                className="h-8 rounded border border-[#dfe5dc] px-2 font-mono text-xs dark:border-[#2a3a30] dark:bg-[#0d1210]"
              />
            </label>
            <div className="flex flex-wrap items-end gap-2">
              <label className="flex items-center gap-2 text-[11px] font-medium">
                <input
                  aria-label="Target enabled"
                  type="checkbox"
                  checked={targetEnabled}
                  onChange={e => setTargetEnabled(e.target.checked)}
                />
                Target enabled
              </label>
              <button
                type="submit"
                disabled={loading}
                className="rounded bg-[#11845b] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#0e6b4a] disabled:opacity-50"
              >
                {editingTargetId ? "Save target" : "Create target"}
              </button>
              {editingTargetId && (
                <button
                  type="button"
                  onClick={resetTargetForm}
                  className="rounded border border-[#dfe5dc] px-3 py-1.5 text-xs font-medium dark:border-[#2a3a30] dark:text-[#e8ede9]"
                >
                  Cancel target edit
                </button>
              )}
            </div>
          </form>
          <ul aria-label="Agentless targets" className="mt-2 divide-y divide-[#dfe5dc] text-xs dark:divide-[#2a3a30]">
            {targets.length === 0 ? (
              <li className="py-2 text-[11px] text-[#4d594f] dark:text-[#8fa991]">No SSH targets configured.</li>
            ) : (
              targets.map(target => (
                <li key={target.target_id} className="flex flex-wrap items-center justify-between gap-2 py-1.5">
                  <span className="dark:text-[#cfe0d4]">
                    <strong>{target.name}</strong> · {target.address}:{target.port}/{target.protocol} · credential{" "}
                    {credentialName(target.credential_id)} · {target.enabled ? "enabled" : "disabled"}
                    {target.last_scan_status ? ` · last scan ${target.last_scan_status}` : ""}
                    <span className="block font-mono text-[10px] text-[#4d594f] dark:text-[#8fa991]">
                      {target.host_key_fingerprint}
                    </span>
                  </span>
                  <span className="flex gap-2">
                    <button
                      type="button"
                      onClick={() => editTarget(target)}
                      aria-label={`Edit target ${target.name}`}
                      className="text-[10px] font-semibold text-blue-700 underline dark:text-blue-400"
                    >
                      Edit
                    </button>
                    <button
                      type="button"
                      onClick={() => void deleteTarget(target)}
                      aria-label={`Delete target ${target.name}`}
                      className="text-[10px] font-semibold text-red-700 underline dark:text-red-400"
                    >
                      Delete
                    </button>
                  </span>
                </li>
              ))
            )}
          </ul>
        </div>

        <div>
          <h3 className="text-xs font-semibold dark:text-[#e8ede9]">Scan schedules</h3>
          <form onSubmit={e => void saveSchedule(e)} className="mt-2 space-y-2">
            <div className="grid gap-2 sm:grid-cols-3">
              <label className="flex flex-col gap-1 text-[11px] font-medium">
                Schedule name
                <input
                  aria-label="Schedule name"
                  value={scheduleName}
                  onChange={e => setScheduleName(e.target.value)}
                  className="h-8 rounded border border-[#dfe5dc] px-2 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210]"
                />
              </label>
              <label className="flex flex-col gap-1 text-[11px] font-medium">
                Interval (minutes)
                <input
                  aria-label="Interval (minutes)"
                  type="number"
                  min={5}
                  max={10080}
                  value={scheduleInterval}
                  onChange={e => setScheduleInterval(Number(e.target.value))}
                  className="h-8 rounded border border-[#dfe5dc] px-2 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210]"
                />
              </label>
              <label className="flex items-end gap-2 pb-1 text-[11px] font-medium">
                <input
                  aria-label="Schedule enabled"
                  type="checkbox"
                  checked={scheduleEnabled}
                  onChange={e => setScheduleEnabled(e.target.checked)}
                />
                Schedule enabled
              </label>
            </div>
            <div className="flex flex-wrap items-center gap-3 text-[11px]">
              <span className="font-medium">Targets:</span>
              {targets.length === 0 ? (
                <span className="text-[#4d594f] dark:text-[#8fa991]">No targets available.</span>
              ) : (
                targets.map(target => (
                  <label key={target.target_id} className="flex items-center gap-1.5">
                    <input
                      aria-label={`Schedule target ${target.name}`}
                      type="checkbox"
                      checked={scheduleTargetIds.includes(target.target_id)}
                      onChange={e => toggleScheduleTarget(target.target_id, e.target.checked)}
                    />
                    <span>{target.name}</span>
                  </label>
                ))
              )}
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="submit"
                disabled={loading}
                className="rounded bg-[#11845b] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#0e6b4a] disabled:opacity-50"
              >
                {editingScheduleId ? "Save schedule" : "Create schedule"}
              </button>
              {editingScheduleId && (
                <button
                  type="button"
                  onClick={resetScheduleForm}
                  className="rounded border border-[#dfe5dc] px-3 py-1.5 text-xs font-medium dark:border-[#2a3a30] dark:text-[#e8ede9]"
                >
                  Cancel schedule edit
                </button>
              )}
            </div>
          </form>
          <ul aria-label="Agentless schedules" className="mt-2 divide-y divide-[#dfe5dc] text-xs dark:divide-[#2a3a30]">
            {schedules.length === 0 ? (
              <li className="py-2 text-[11px] text-[#4d594f] dark:text-[#8fa991]">No scan schedules configured.</li>
            ) : (
              schedules.map(schedule => (
                <li key={schedule.schedule_id} className="flex flex-wrap items-center justify-between gap-2 py-1.5">
                  <span className="dark:text-[#cfe0d4]">
                    <strong>{schedule.name}</strong> · every {schedule.interval_minutes} min ·{" "}
                    {schedule.enabled ? "enabled" : "disabled"} · targets:{" "}
                    {schedule.target_ids.map(targetLabel).join(", ")}
                    {schedule.next_run_at ? ` · next ${schedule.next_run_at}` : ""}
                  </span>
                  <span className="flex gap-2">
                    <button
                      type="button"
                      onClick={() => editSchedule(schedule)}
                      aria-label={`Edit schedule ${schedule.name}`}
                      className="text-[10px] font-semibold text-blue-700 underline dark:text-blue-400"
                    >
                      Edit
                    </button>
                    <button
                      type="button"
                      onClick={() => void deleteSchedule(schedule)}
                      aria-label={`Delete schedule ${schedule.name}`}
                      className="text-[10px] font-semibold text-red-700 underline dark:text-red-400"
                    >
                      Delete
                    </button>
                  </span>
                </li>
              ))
            )}
          </ul>
        </div>

        <div>
          <h3 className="text-xs font-semibold dark:text-[#e8ede9]">Scan jobs</h3>
          <div className="mt-2 flex flex-wrap items-end gap-2">
            <label className="flex flex-col gap-1 text-[11px] font-medium">
              Run scan target
              <select
                aria-label="Run scan target"
                value={runTargetId}
                onChange={e => setRunTargetId(e.target.value)}
                className="h-8 rounded border border-[#dfe5dc] px-2 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210]"
              >
                <option value="">Select target</option>
                {targets.filter(t => t.enabled).map(target => (
                  <option key={target.target_id} value={target.target_id}>{target.name}</option>
                ))}
              </select>
            </label>
            <button
              type="button"
              disabled={loading || !runTargetId}
              onClick={() => void runScanNow()}
              className="rounded bg-[#17211c] px-3 py-1.5 text-xs font-semibold text-white disabled:opacity-50 dark:bg-[#2a3a32]"
            >
              Run scan now
            </button>
          </div>
          <ul aria-label="Agentless scan jobs" className="mt-2 divide-y divide-[#dfe5dc] text-xs dark:divide-[#2a3a30]">
            {jobs.length === 0 ? (
              <li className="py-2 text-[11px] text-[#4d594f] dark:text-[#8fa991]">No agentless scans queued yet.</li>
            ) : (
              jobs.map(job => (
                <li key={job.job_id} className="flex flex-wrap items-center justify-between gap-2 py-1.5">
                  <span className="dark:text-[#cfe0d4]">
                    <strong>{job.status}</strong> · {job.target_name || job.target_id}
                    {job.address ? ` (${job.address})` : ""} · {job.command} · requested by {job.requested_by}
                    {job.schedule_id ? " · scheduled" : ""}
                    {job.created_at ? ` · ${job.created_at}` : ""}
                    {job.error ? <span className="block text-[10px] text-[#8b2d16] dark:text-[#f87171]">{job.error}</span> : null}
                  </span>
                  <button
                    type="button"
                    onClick={() => void viewJob(job)}
                    aria-label={`Show output for job ${job.job_id}`}
                    className="text-[10px] font-semibold text-[#17211c] underline dark:text-[#93c5fd]"
                  >
                    Show output
                  </button>
                </li>
              ))
            )}
          </ul>
        </div>

        {selectedJob && (
          <div
            className="rounded border border-[#dfe5dc] p-2 text-xs dark:border-[#2a3a30]"
            data-testid="agentless-job-output"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="font-semibold dark:text-[#e8ede9]">
                Scan {selectedJob.job_id.slice(0, 8)} · {selectedJob.status}
              </span>
              <button
                type="button"
                onClick={() => setSelectedJob(null)}
                className="text-[10px] font-semibold underline dark:text-[#93c5fd]"
              >
                Close output
              </button>
            </div>
            {selectedJob.error && (
              <p role="alert" className="mt-1 text-[11px] text-[#8b2d16] dark:text-[#f87171]">
                {selectedJob.error}
              </p>
            )}
            <pre className="mt-1 max-h-64 overflow-auto whitespace-pre-wrap break-words rounded bg-[#f4f6f2] p-2 font-mono text-[11px] dark:bg-[#0d1210]">
              {selectedJob.output || "(no output captured)"}
            </pre>
          </div>
        )}
      </div>
    </section>
  );
}
