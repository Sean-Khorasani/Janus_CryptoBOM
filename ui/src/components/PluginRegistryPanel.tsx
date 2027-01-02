import React, { useCallback, useEffect, useState } from "react";
import { Puzzle, RefreshCw } from "lucide-react";
import { useFormat } from "../i18n";

interface PluginEntry {
  plugin_id: string;
  name: string;
  version: string;
  description?: string;
  command: string;
  args?: string[];
  timeout_seconds: number;
  max_memory_mb: number;
  max_cpu_percent: number;
  enabled: boolean;
  agents_reporting: number;
  last_reported_at?: string;
  health?: string;
}

interface PluginManifest {
  plugin_id: string;
  name: string;
  version: string;
  enabled: boolean;
  manifest_toml: string;
  sha256: string;
  signature: string;
  signature_algorithm: string;
  key_source: string;
  signed_at: string;
}

export function PluginRegistryPanel() {
  const { formatDateTime, formatNumber, formatPercentValue } = useFormat();
  const [plugins, setPlugins] = useState<PluginEntry[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [editingId, setEditingId] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [version, setVersion] = useState("");
  const [description, setDescription] = useState("");
  const [command, setCommand] = useState("");
  const [argsText, setArgsText] = useState("");
  const [timeoutSeconds, setTimeoutSeconds] = useState(30);
  const [maxMemoryMB, setMaxMemoryMB] = useState(512);
  const [maxCPUPercent, setMaxCPUPercent] = useState(50);
  const [enabled, setEnabled] = useState(true);
  const [manifest, setManifest] = useState<PluginManifest | null>(null);

  const authHeaders = (extra: Record<string, string> = {}) => {
    const token = localStorage.getItem("janus_token");
    return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
  };

  const loadPlugins = useCallback(async () => {
    const res = await fetch("/api/fleet/plugins", { headers: authHeaders() });
    if (!res.ok) throw new Error(`Could not load plugin registry (${res.status})`);
    const data = await res.json();
    setPlugins(Array.isArray(data) ? (data as PluginEntry[]) : []);
  }, []);

  useEffect(() => {
    loadPlugins().catch(() => {
      // Older deployments or mock environments may not expose the plugin registry.
    });
  }, [loadPlugins]);

  const refresh = async () => {
    setError("");
    setLoading(true);
    try {
      await loadPlugins();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load plugin registry");
    } finally {
      setLoading(false);
    }
  };

  const resetForm = () => {
    setEditingId(null);
    setName("");
    setVersion("");
    setDescription("");
    setCommand("");
    setArgsText("");
    setTimeoutSeconds(30);
    setMaxMemoryMB(512);
    setMaxCPUPercent(50);
    setEnabled(true);
  };

  const editPlugin = (plugin: PluginEntry) => {
    setEditingId(plugin.plugin_id);
    setName(plugin.name);
    setVersion(plugin.version);
    setDescription(plugin.description || "");
    setCommand(plugin.command);
    setArgsText((plugin.args || []).join("\n"));
    setTimeoutSeconds(plugin.timeout_seconds);
    setMaxMemoryMB(plugin.max_memory_mb);
    setMaxCPUPercent(plugin.max_cpu_percent);
    setEnabled(plugin.enabled);
  };

  const savePlugin = async (event: React.FormEvent) => {
    event.preventDefault();
    setError("");
    setNotice("");
    setLoading(true);
    try {
      const args = argsText
        .split(/\r?\n/)
        .map(v => v.trim())
        .filter(Boolean);
      const body: Record<string, unknown> = {
        name: name.trim(),
        version: version.trim(),
        description: description.trim(),
        command: command.trim(),
        args,
        timeout_seconds: Number(timeoutSeconds),
        max_memory_mb: Number(maxMemoryMB),
        max_cpu_percent: Number(maxCPUPercent),
        enabled,
      };
      if (editingId) body.plugin_id = editingId;
      const res = await fetch("/api/fleet/plugins", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(body),
      });
      if (!res.ok) {
        const payload = (await res.json().catch(() => null)) as { error?: string } | null;
        throw new Error(payload?.error || `Saving plugin failed (${res.status})`);
      }
      const saved = (await res.json()) as PluginEntry;
      setNotice(
        `${editingId ? "Updated" : "Created"} plugin ${saved.name} ${saved.version} (${saved.health || "unknown"}, ${saved.enabled ? "enabled" : "disabled"}).`,
      );
      resetForm();
      await loadPlugins();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Saving plugin failed");
    } finally {
      setLoading(false);
    }
  };

  const deletePlugin = async (plugin: PluginEntry) => {
    setError("");
    setNotice("");
    setLoading(true);
    try {
      const res = await fetch(`/api/fleet/plugins?id=${encodeURIComponent(plugin.plugin_id)}`, {
        method: "DELETE",
        headers: authHeaders(),
      });
      if (!res.ok) {
        const payload = (await res.json().catch(() => null)) as { error?: string } | null;
        throw new Error(payload?.error || `Deleting plugin failed (${res.status})`);
      }
      if (editingId === plugin.plugin_id) resetForm();
      if (manifest?.plugin_id === plugin.plugin_id) setManifest(null);
      setNotice(`Deleted plugin ${plugin.name} ${plugin.version}.`);
      await loadPlugins();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Deleting plugin failed");
    } finally {
      setLoading(false);
    }
  };

  const viewManifest = async (plugin: PluginEntry) => {
    setError("");
    try {
      const res = await fetch(`/api/fleet/plugins/${encodeURIComponent(plugin.plugin_id)}/manifest`, {
        headers: authHeaders(),
      });
      if (!res.ok) {
        const payload = (await res.json().catch(() => null)) as { error?: string } | null;
        throw new Error(payload?.error || `Loading manifest failed (${res.status})`);
      }
      setManifest((await res.json()) as PluginManifest);
      setNotice(`Signed manifest loaded for ${plugin.name} ${plugin.version}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Loading manifest failed");
    }
  };

  const healthClass = (health?: string) => {
    switch (health) {
      case "healthy":
        return "text-[#0e6b4a] dark:text-[#8fe3b8]";
      case "disabled":
        return "text-[#4d594f] dark:text-[#8fa991]";
      default:
        return "text-[#6b4e0a] dark:text-[#fbbf24]";
    }
  };

  return (
    <section
      className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]"
      aria-labelledby="plugin-registry-heading"
      data-testid="plugin-registry-panel"
    >
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h2 id="plugin-registry-heading" className="flex items-center gap-2 text-base font-semibold dark:text-[#e8ede9]">
          <Puzzle size={18} aria-hidden="true" />
          Plugin Registry
        </h2>
        <button
          type="button"
          onClick={() => void refresh()}
          disabled={loading}
          className="flex items-center gap-1 rounded border border-[#dfe5dc] px-2 py-1 text-xs font-medium disabled:opacity-50 dark:border-[#2a3a30] dark:text-[#e8ede9]"
        >
          <RefreshCw size={12} aria-hidden="true" /> Refresh plugins
        </button>
      </div>
      <p className="mb-3 text-[11px] text-[#4d594f] dark:text-[#8fa991]">
        Tenant-cataloged plugin versions with command/resource limits, usage health from agent scans and signed
        agent-compatible manifests (HMAC-SHA256 with the server command signing key).
      </p>

      <form onSubmit={e => void savePlugin(e)} className="space-y-3">
        <div className="grid gap-2 sm:grid-cols-3">
          <div>
            <label htmlFor="plugin-name" className="mb-1 block text-xs font-semibold text-[#4d594f] dark:text-[#8fa991]">
              Plugin name
            </label>
            <input
              id="plugin-name"
              type="text"
              value={name}
              onChange={e => setName(e.target.value)}
              placeholder="e.g. cng-probe"
              className="w-full rounded border border-[#dfe5dc] px-2 py-1 text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
            />
          </div>
          <div>
            <label htmlFor="plugin-version" className="mb-1 block text-xs font-semibold text-[#4d594f] dark:text-[#8fa991]">
              Version
            </label>
            <input
              id="plugin-version"
              type="text"
              value={version}
              onChange={e => setVersion(e.target.value)}
              placeholder="1.2.0"
              className="w-full rounded border border-[#dfe5dc] px-2 py-1 text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
            />
          </div>
          <div>
            <label htmlFor="plugin-command" className="mb-1 block text-xs font-semibold text-[#4d594f] dark:text-[#8fa991]">
              Command
            </label>
            <input
              id="plugin-command"
              type="text"
              value={command}
              onChange={e => setCommand(e.target.value)}
              placeholder="/usr/bin/certutil"
              className="w-full rounded border border-[#dfe5dc] px-2 py-1 text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
            />
          </div>
        </div>

        <div>
          <label htmlFor="plugin-description" className="mb-1 block text-xs font-semibold text-[#4d594f] dark:text-[#8fa991]">
            Description
          </label>
          <input
            id="plugin-description"
            type="text"
            value={description}
            onChange={e => setDescription(e.target.value)}
            placeholder="Optional description"
            className="w-full rounded border border-[#dfe5dc] px-2 py-1 text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
          />
        </div>

        <div>
          <label htmlFor="plugin-args" className="mb-1 block text-xs font-semibold text-[#4d594f] dark:text-[#8fa991]">
            Arguments (one per line)
          </label>
          <textarea
            id="plugin-args"
            rows={2}
            value={argsText}
            onChange={e => setArgsText(e.target.value)}
            placeholder={"-csplist\n-v"}
            className="w-full rounded border border-[#dfe5dc] px-2 py-1 font-mono text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
          />
        </div>

        <div className="grid gap-2 sm:grid-cols-4">
          <div>
            <label htmlFor="plugin-timeout" className="mb-1 block text-xs font-semibold text-[#4d594f] dark:text-[#8fa991]">
              Timeout (s)
            </label>
            <input
              id="plugin-timeout"
              type="number"
              min={1}
              max={3600}
              value={timeoutSeconds}
              onChange={e => setTimeoutSeconds(parseInt(e.target.value) || 30)}
              className="w-full rounded border border-[#dfe5dc] px-2 py-1 text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
            />
          </div>
          <div>
            <label htmlFor="plugin-memory" className="mb-1 block text-xs font-semibold text-[#4d594f] dark:text-[#8fa991]">
              Max memory (MB)
            </label>
            <input
              id="plugin-memory"
              type="number"
              min={64}
              max={65536}
              value={maxMemoryMB}
              onChange={e => setMaxMemoryMB(parseInt(e.target.value) || 512)}
              className="w-full rounded border border-[#dfe5dc] px-2 py-1 text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
            />
          </div>
          <div>
            <label htmlFor="plugin-cpu" className="mb-1 block text-xs font-semibold text-[#4d594f] dark:text-[#8fa991]">
              Max CPU (%)
            </label>
            <input
              id="plugin-cpu"
              type="number"
              min={1}
              max={100}
              value={maxCPUPercent}
              onChange={e => setMaxCPUPercent(parseInt(e.target.value) || 50)}
              className="w-full rounded border border-[#dfe5dc] px-2 py-1 text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
            />
          </div>
          <div className="flex items-end">
            <label htmlFor="plugin-enabled" className="flex items-center gap-2 text-xs font-medium dark:text-[#e8ede9]">
              <input id="plugin-enabled" type="checkbox" checked={enabled} onChange={e => setEnabled(e.target.checked)} />
              Plugin enabled
            </label>
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="submit"
            disabled={loading}
            className="rounded bg-[#11845b] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#0e6b4a] disabled:opacity-50 dark:bg-[#0e6b4a] dark:hover:bg-[#0d8055]"
          >
            {editingId ? "Save plugin" : "Create plugin"}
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

      <ul aria-label="Registered plugins" className="mt-4 divide-y divide-[#dfe5dc] dark:divide-[#2a3a30]">
        {plugins.length === 0 ? (
          <li className="py-2 text-center text-[11px] text-[#4d594f] dark:text-[#8fa991]">
            No plugins registered.
          </li>
        ) : (
          plugins.map(plugin => (
            <li key={plugin.plugin_id} className="flex flex-wrap items-center justify-between gap-2 py-2 text-xs">
              <div>
                <span className="block font-semibold dark:text-[#e8ede9]">
                  {plugin.name} {plugin.version}{" "}
                  <span className={`text-[10px] font-normal ${healthClass(plugin.health)}`}>
                    [{plugin.health || "unknown"} · {plugin.enabled ? "enabled" : "disabled"}]
                  </span>
                </span>
                <span className="block text-[10px] text-[#4d594f] dark:text-[#8fa991]">
                  {plugin.command} {(plugin.args || []).join(" ")}
                  {plugin.description ? ` · ${plugin.description}` : ""}
                </span>
                <span className="block text-[10px] text-[#4d594f] dark:text-[#8fa991]">
                  Limits: {formatNumber(plugin.timeout_seconds)}s / {formatNumber(plugin.max_memory_mb)} MB / {formatPercentValue(plugin.max_cpu_percent, { maximumFractionDigits: 1 })} CPU ·{" "}
                  {formatNumber(plugin.agents_reporting)} agent(s) reporting
                  {plugin.last_reported_at ? ` · last ${formatDateTime(plugin.last_reported_at, plugin.last_reported_at)}` : ""}
                </span>
              </div>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => void viewManifest(plugin)}
                  className="text-[10px] font-semibold text-[#17211c] underline dark:text-[#93c5fd]"
                  aria-label={`View signed manifest for ${plugin.name}`}
                >
                  Signed manifest
                </button>
                <button
                  type="button"
                  onClick={() => editPlugin(plugin)}
                  className="text-[10px] font-semibold text-blue-700 hover:text-blue-900 dark:text-blue-400"
                  aria-label={`Edit plugin ${plugin.name}`}
                >
                  Edit
                </button>
                <button
                  type="button"
                  onClick={() => void deletePlugin(plugin)}
                  className="text-[10px] font-semibold text-red-700 hover:text-red-900 dark:text-red-400"
                  aria-label={`Delete plugin ${plugin.name}`}
                >
                  Delete
                </button>
              </div>
            </li>
          ))
        )}
      </ul>

      {manifest && (
        <div
          className="mt-3 rounded border border-[#dfe5dc] p-2 text-xs dark:border-[#2a3a30]"
          data-testid="plugin-manifest-panel"
        >
          <p className="font-medium dark:text-[#e8ede9]">
            {manifest.name} {manifest.version} signed manifest ({manifest.signature_algorithm}, {manifest.key_source})
          </p>
          <p className="mt-1 break-all font-mono text-[10px] text-[#4d594f] dark:text-[#8fa991]">
            sha256={manifest.sha256}
          </p>
          <p className="mt-1 break-all font-mono text-[10px] text-[#4d594f] dark:text-[#8fa991]">
            signature={manifest.signature}
          </p>
          <pre className="mt-2 overflow-auto rounded bg-[#f7f8f5] p-2 text-[11px] dark:bg-[#0d1210]">
            {manifest.manifest_toml}
          </pre>
        </div>
      )}
    </section>
  );
}
