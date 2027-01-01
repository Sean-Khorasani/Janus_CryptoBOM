import { useCallback, useEffect, useState } from "react";
import { Flag, RefreshCw } from "lucide-react";
import { errorMessage } from "../apiError";

type FeatureFlagDefinition = {
  key: string;
  title: string;
  description: string;
};

type FeatureFlagsResponse = {
  tenant_id: string;
  flags: Record<string, boolean>;
  available: FeatureFlagDefinition[];
  updated_by?: string;
  updated_at?: string;
};

function authHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

function formatUpdated(value?: string): string {
  if (!value) return "";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

export function AdminFeatureFlagsPanel() {
  const [tenantId, setTenantId] = useState("");
  const [available, setAvailable] = useState<FeatureFlagDefinition[]>([]);
  const [flags, setFlags] = useState<Record<string, boolean>>({});
  const [updatedBy, setUpdatedBy] = useState("");
  const [updatedAt, setUpdatedAt] = useState("");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");

  const apply = useCallback((data: FeatureFlagsResponse) => {
    setTenantId(data.tenant_id || "default");
    setAvailable(Array.isArray(data.available) ? data.available : []);
    setFlags(data.flags && typeof data.flags === "object" ? { ...data.flags } : {});
    setUpdatedBy(data.updated_by || "");
    setUpdatedAt(data.updated_at || "");
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const response = await fetch("/api/tenant/feature-flags", { headers: authHeaders() });
      if (!response.ok) throw new Error(await errorMessage(response));
      const data = (await response.json()) as FeatureFlagsResponse;
      if (!data || !Array.isArray(data.available) || typeof data.flags !== "object") {
        throw new Error("Unexpected feature flags response");
      }
      apply(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load feature flags");
    } finally {
      setLoading(false);
    }
  }, [apply]);

  useEffect(() => {
    void load();
  }, [load]);

  const save = async () => {
    setSaving(true);
    setError("");
    setStatus("");
    try {
      const response = await fetch("/api/tenant/feature-flags", {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ flags }),
      });
      if (!response.ok) throw new Error(await errorMessage(response));
      const data = (await response.json()) as FeatureFlagsResponse;
      apply(data);
      setStatus("Feature flags saved");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Feature flags save failed");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]" aria-labelledby="admin-feature-flags-heading">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h3 id="admin-feature-flags-heading" className="flex items-center gap-2 text-sm font-semibold dark:text-[#e8ede9]">
            <Flag size={15} aria-hidden="true" />
            Tenant feature flags
          </h3>
          <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">
            Enable or disable optional capabilities for tenant <span className="font-mono">{tenantId || "default"}</span>. Changes are audited and enforced by the server.
          </p>
        </div>
        <button
          type="button"
          className="inline-flex h-8 items-center gap-1.5 rounded border border-[#dfe5dc] bg-white px-3 text-xs font-medium hover:bg-[#edf1ea] disabled:opacity-50 dark:border-[#2a3a30] dark:bg-[#1a2620] dark:hover:bg-[#22302a]"
          onClick={() => void load()}
          disabled={loading || saving}
        >
          <RefreshCw size={13} aria-hidden="true" />
          Refresh feature flags
        </button>
      </div>

      {loading && available.length === 0 ? (
        <p className="mt-3 text-xs text-[#697469] dark:text-[#8fa991]">Loading feature flags...</p>
      ) : (
        <div className="mt-3 space-y-2">
          {available.map(definition => (
            <label key={definition.key} className="flex items-start gap-2 rounded border border-[#edf1ea] px-3 py-2 text-xs dark:border-[#22302a]">
              <input
                aria-label={definition.title}
                type="checkbox"
                className="mt-0.5"
                checked={Boolean(flags[definition.key])}
                onChange={event => setFlags(prev => ({ ...prev, [definition.key]: event.target.checked }))}
              />
              <span>
                <span className="flex flex-wrap items-center gap-2 font-medium dark:text-[#e8ede9]">
                  {definition.title}
                  <code className="rounded bg-[#edf1ea] px-1 text-[10px] text-[#4d594f] dark:bg-[#22302a] dark:text-[#a8bbab]">{definition.key}</code>
                </span>
                <span className="mt-0.5 block text-[#697469] dark:text-[#8fa991]">{definition.description}</span>
              </span>
            </label>
          ))}
          <div className="flex flex-wrap items-center gap-2 pt-1">
            <button
              type="button"
              onClick={() => void save()}
              disabled={saving || available.length === 0}
              className="inline-flex h-8 items-center rounded bg-[#17211c] px-3 text-xs font-medium text-white hover:bg-[#25342c] disabled:opacity-50 dark:bg-[#2a3a32]"
            >
              {saving ? "Saving..." : "Save feature flags"}
            </button>
            {updatedBy && (
              <span className="text-[11px] text-[#697469] dark:text-[#8fa991]">
                Last updated by {updatedBy}{updatedAt ? ` at ${formatUpdated(updatedAt)}` : ""}
              </span>
            )}
          </div>
        </div>
      )}
      {error && (
        <div role="alert" className="mt-2 rounded bg-[#fdecec] px-3 py-2 text-xs text-[#8b1d27] dark:bg-[#3a181c] dark:text-[#f87171]">
          {error}
        </div>
      )}
      {status && (
        <div role="status" className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">
          {status}
        </div>
      )}
    </div>
  );
}
