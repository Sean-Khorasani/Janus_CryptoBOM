import { useCallback, useEffect, useState } from "react";
import { useFormat } from "../i18n";

type AssetMetadata = {
  host_uuid: string;
  hostname?: string;
  owner: string;
  business_service: string;
  criticality: string;
  tags: string[];
  lifecycle_status: string;
  decommission_reason?: string;
  department_id?: string;
  updated_by?: string;
  updated_at?: string;
};

type DepartmentOption = {
  department_id: string;
  code: string;
  name: string;
  path?: string;
};

type AssetMetadataHistoryEntry = {
  history_id: number;
  host_uuid: string;
  action: string;
  snapshot: AssetMetadata;
  changed_by: string;
  changed_at: string;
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
    // fall through to status code
  }
  return `HTTP ${response.status}`;
}

export function AssetMetadataPanel({ hostUuid }: { hostUuid: string }) {
  const { formatDateTime } = useFormat();
  const [meta, setMeta] = useState<AssetMetadata | null>(null);
  const [history, setHistory] = useState<AssetMetadataHistoryEntry[]>([]);
  const [owner, setOwner] = useState("");
  const [businessService, setBusinessService] = useState("");
  const [criticality, setCriticality] = useState("medium");
  const [tags, setTags] = useState("");
  const [lifecycleStatus, setLifecycleStatus] = useState("active");
  const [decommissionReason, setDecommissionReason] = useState("");
  const [departmentID, setDepartmentID] = useState("");
  const [departments, setDepartments] = useState<DepartmentOption[]>([]);
  const [status, setStatus] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);

  const applyMetadata = useCallback((value: AssetMetadata) => {
    setMeta(value);
    setOwner(value.owner || "");
    setBusinessService(value.business_service || "");
    setCriticality(value.criticality || "medium");
    setTags((value.tags || []).join(", "));
    setLifecycleStatus(value.lifecycle_status || "active");
    setDecommissionReason(value.decommission_reason || "");
    setDepartmentID(value.department_id || "");
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const metadataResponse = await fetch(`/api/assets/metadata/${encodeURIComponent(hostUuid)}`, { headers: authHeaders() });
      if (!metadataResponse.ok) throw new Error(await responseError(metadataResponse));
      const metadata = (await metadataResponse.json()) as AssetMetadata;
      applyMetadata(metadata);
      const historyResponse = await fetch(`/api/assets/metadata/${encodeURIComponent(hostUuid)}/history`, { headers: authHeaders() });
      if (historyResponse.ok) {
        const rows = (await historyResponse.json()) as AssetMetadataHistoryEntry[];
        setHistory(Array.isArray(rows) ? rows : []);
      } else {
        setHistory([]);
      }
      try {
        const departmentsResponse = await fetch("/api/departments", { headers: authHeaders() });
        if (departmentsResponse.ok) {
          const rows = (await departmentsResponse.json()) as DepartmentOption[];
          setDepartments(Array.isArray(rows) ? rows : []);
        } else {
          setDepartments([]);
        }
      } catch {
        setDepartments([]);
      }
    } catch (error) {
      setStatus(`Metadata unavailable: ${error instanceof Error ? error.message : "request failed"}`);
    } finally {
      setLoading(false);
    }
  }, [applyMetadata, hostUuid]);

  useEffect(() => {
    setStatus("");
    setHistory([]);
    setMeta(null);
    void load();
  }, [hostUuid, load]);

  const save = async () => {
    setBusy(true);
    setStatus("");
    try {
      const response = await fetch(`/api/assets/metadata/${encodeURIComponent(hostUuid)}`, {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          owner,
          business_service: businessService,
          criticality,
          tags: tags.split(",").map(tag => tag.trim()).filter(Boolean),
          lifecycle_status: lifecycleStatus,
          decommission_reason: decommissionReason,
          department_id: departmentID,
        }),
      });
      if (!response.ok) throw new Error(await responseError(response));
      const saved = (await response.json()) as AssetMetadata;
      applyMetadata(saved);
      setStatus("Metadata saved");
      await load();
    } catch (error) {
      setStatus(`Save failed: ${error instanceof Error ? error.message : "request failed"}`);
    } finally {
      setBusy(false);
    }
  };

  const clear = async () => {
    setBusy(true);
    setStatus("");
    try {
      const response = await fetch(`/api/assets/metadata/${encodeURIComponent(hostUuid)}`, {
        method: "DELETE",
        headers: authHeaders(),
      });
      if (!response.ok) throw new Error(await responseError(response));
      setStatus("Metadata cleared");
      await load();
    } catch (error) {
      setStatus(`Clear failed: ${error instanceof Error ? error.message : "request failed"}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="mt-5 rounded border border-[#dfe5dc] p-3 dark:border-[#2a3a30]" aria-labelledby="asset-metadata-heading">
      <h3 id="asset-metadata-heading" className="font-semibold">Asset Metadata</h3>
      {loading && <p className="mt-2 text-xs text-[#697469] dark:text-[#8fa991]">Loading asset metadata...</p>}
      {!loading && meta && (
        <form
          className="mt-2 grid gap-3 text-xs sm:grid-cols-2"
          onSubmit={event => { event.preventDefault(); void save(); }}
        >
          <label className="flex flex-col gap-1">
            <span className="font-medium">Owner</span>
            <input aria-label="Owner" value={owner} onChange={event => setOwner(event.target.value)} maxLength={128} className="h-8 rounded border border-[#dfe5dc] px-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label className="flex flex-col gap-1">
            <span className="font-medium">Business service</span>
            <input aria-label="Business service" value={businessService} onChange={event => setBusinessService(event.target.value)} maxLength={128} className="h-8 rounded border border-[#dfe5dc] px-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label className="flex flex-col gap-1">
            <span className="font-medium">Criticality</span>
            <select aria-label="Criticality" value={criticality} onChange={event => setCriticality(event.target.value)} className="h-8 rounded border border-[#dfe5dc] px-2 dark:border-[#2a3a30] dark:bg-[#0d1210]">
              <option value="low">low</option>
              <option value="medium">medium</option>
              <option value="high">high</option>
              <option value="critical">critical</option>
            </select>
          </label>
          <label className="flex flex-col gap-1">
            <span className="font-medium">Lifecycle status</span>
            <select aria-label="Lifecycle status" value={lifecycleStatus} onChange={event => setLifecycleStatus(event.target.value)} className="h-8 rounded border border-[#dfe5dc] px-2 dark:border-[#2a3a30] dark:bg-[#0d1210]">
              <option value="active">active</option>
              <option value="quarantined">quarantined</option>
              <option value="decommissioned">decommissioned</option>
            </select>
          </label>
          <label className="flex flex-col gap-1 sm:col-span-2">
            <span className="font-medium">Department</span>
            <select aria-label="Department" value={departmentID} onChange={event => setDepartmentID(event.target.value)} className="h-8 rounded border border-[#dfe5dc] px-2 dark:border-[#2a3a30] dark:bg-[#0d1210]">
              <option value="">Unassigned</option>
              {departments.map(dept => (
                <option key={dept.department_id} value={dept.department_id}>
                  {dept.path || dept.name} ({dept.code})
                </option>
              ))}
            </select>
          </label>
          <label className="flex flex-col gap-1 sm:col-span-2">
            <span className="font-medium">Tags (comma separated)</span>
            <input aria-label="Tags (comma separated)" value={tags} onChange={event => setTags(event.target.value)} placeholder="prod, pci" className="h-8 rounded border border-[#dfe5dc] px-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label className="flex flex-col gap-1 sm:col-span-2">
            <span className="font-medium">Decommission reason</span>
            <input aria-label="Decommission reason" value={decommissionReason} onChange={event => setDecommissionReason(event.target.value)} maxLength={256} disabled={lifecycleStatus !== "decommissioned"} className="h-8 rounded border border-[#dfe5dc] px-2 disabled:opacity-60 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <div className="flex flex-wrap gap-2 sm:col-span-2">
            <button type="submit" disabled={busy} className="rounded bg-[#17211c] px-3 py-1.5 font-medium text-white disabled:opacity-60 dark:bg-[#2a3a32]">Save metadata</button>
            <button type="button" disabled={busy} onClick={() => void clear()} className="rounded border border-[#dfe5dc] px-3 py-1.5 font-medium disabled:opacity-60 dark:border-[#2a3a30]">Clear metadata</button>
          </div>
        </form>
      )}
      {status && <div role="status" className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">{status}</div>}
      <h4 className="mt-4 font-semibold">Metadata history</h4>
      {history.length === 0 ? (
        <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">No metadata history yet.</p>
      ) : (
        <ol aria-label="Metadata history" data-testid="metadata-history" className="mt-2 space-y-2 text-xs">
          {history.map(entry => (
            <li key={entry.history_id} className="rounded border border-[#edf1ea] p-2 dark:border-[#2a3a30]">
              <div className="font-medium">
                {entry.action} by {entry.changed_by || "system"} at {formatDateTime(entry.changed_at)}
              </div>
              <div className="mt-1 text-[#4d594f] dark:text-[#8fa991]">
                owner={entry.snapshot.owner || "(none)"} / service={entry.snapshot.business_service || "(none)"} / criticality={entry.snapshot.criticality} / lifecycle={entry.snapshot.lifecycle_status}{entry.snapshot.decommission_reason ? ` (${entry.snapshot.decommission_reason})` : ""} / tags={(entry.snapshot.tags || []).join(",") || "(none)"}
              </div>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}
