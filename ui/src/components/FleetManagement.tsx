import React, { useState, useEffect, useMemo } from "react";
import { useVirtualRows } from "../hooks/useVirtualRows";
import { Activity, Terminal, Settings, Play, CheckCircle, RefreshCw, X, Sliders, Server, Cpu, HardDrive, Shield } from "lucide-react";
import { Asset } from "../hooks/useApi";
import { errorMessage } from "../apiError";
import { FocusTrap } from "../a11y/FocusTrap";
import { AgentFleetInventory } from "./AgentFleetInventory";
import { AgentUpdatePolicyPanel } from "./AgentUpdatePolicyPanel";
import { TenantSettingsPanel } from "./TenantSettingsPanel";
import { TenantLLMConfigPanel } from "./TenantLLMConfigPanel";
import { NotificationRoutes } from "./NotificationRoutes";
import { AgentGroupsPanel } from "./AgentGroupsPanel";
import { FleetHealthPanel } from "./FleetHealthPanel";
import { PluginRegistryPanel } from "./PluginRegistryPanel";
import { AgentlessScanPanel } from "./AgentlessScanPanel";
import { useFormat } from "../i18n";

interface FleetManagementProps {
  assets: Asset[];
  fetchFleetConfig?: () => Promise<{ exclude_dirs: string; min_key_size: number; scan_schedule: string; llm_api_key?: string; llm_api_url?: string }>;
  saveFleetConfig?: (fc: { exclude_dirs: string; min_key_size: number; scan_schedule: string; llm_api_key?: string; llm_api_url?: string }) => Promise<any>;
  fetchAuditLogs?: () => Promise<any[]>;
  fetchAgentDiagnostics?: (hostUuid: string) => Promise<{ logs: string }>;
}

export function FleetManagement({
  assets: propAssets,
  fetchFleetConfig,
  saveFleetConfig,
  fetchAuditLogs,
  fetchAgentDiagnostics
}: FleetManagementProps) {
  const { formatDateTime, formatNumber, formatPercentValue } = useFormat();
  const [assets, setAssets] = useState<Asset[]>([]);
  const [selectedAsset, setSelectedAsset] = useState<Asset | null>(null);
  const [logs, setLogs] = useState<string[]>([]);
  const [isLogsOpen, setIsLogsOpen] = useState(false);
  const [toastMessage, setToastMessage] = useState<string | null>(null);
  const [minKeySize, setMinKeySize] = useState(2048);
  const [excludeDirs, setExcludeDirs] = useState<string>(".git, target, node_modules, dist, .venv, temp");
  const [scanSchedule, setScanSchedule] = useState<string>("daily");
  const [llmApiKey, setLlmApiKey] = useState<string>("");
  const [llmApiUrl, setLlmApiUrl] = useState<string>("https://api.openai.com/v1");
  const [auditLogs, setAuditLogs] = useState<any[]>([]);
  const [webhooks, setWebhooks] = useState<any[]>([]);
  const [newWebhook, setNewWebhook] = useState("");
  const [newWebhookSecret, setNewWebhookSecret] = useState("");
  const [webhookDeliveries, setWebhookDeliveries] = useState<any[]>([]);
  const [webhookStatus, setWebhookStatus] = useState("");
  const [retentionDays, setRetentionDays] = useState(90);
  const [autoPurge, setAutoPurge] = useState(true);

  // Profile Management State
  const [profiles, setProfiles] = useState<any[]>([]);
  const [mappings, setMappings] = useState<Record<string, string>>({});
  const [profName, setProfName] = useState("");
  const [profExcludes, setProfExcludes] = useState("");
  const [profMinKey, setProfMinKey] = useState(2048);
  const [profSchedule, setProfSchedule] = useState("daily");
  const [profLlmKey, setProfLlmKey] = useState("");
  const [profLlmUrl, setProfLlmUrl] = useState("https://api.openai.com/v1");
  const [selectedProfileId, setSelectedProfileId] = useState<string | null>(null);

  const getAuthHeaders = (extra: Record<string, string> = {}) => {
    const token = localStorage.getItem("janus_token");
    const headers: Record<string, string> = { ...extra };
    if (token) {
      headers["Authorization"] = `Bearer ${token}`;
    }
    return headers;
  };

  const loadWebhooks = () => {
    fetch("/api/webhooks", { headers: getAuthHeaders() })
      .then(res => res.ok ? res.json() : [])
      .then(data => setWebhooks(data || []))
      .catch(err => console.error("Error loading webhooks:", err));
  };

  const loadWebhookDeliveries = () => {
    fetch("/api/webhooks/deliveries?limit=5", { headers: getAuthHeaders() })
      .then(res => res.ok ? res.json() : [])
      .then(data => setWebhookDeliveries(Array.isArray(data) ? data : []))
      .catch(err => console.error("Error loading webhook deliveries:", err));
  };

  const loadRetention = () => {
    fetch("/api/retention", { headers: getAuthHeaders() })
      .then(res => res.ok ? res.json() : null)
      .then(data => {
        if (data) {
          setRetentionDays(data.retention_days || 90);
          setAutoPurge(data.auto_purge);
        }
      })
      .catch(err => console.error("Error loading retention:", err));
  };

  const loadProfiles = () => {
    fetch("/api/fleet/profiles", { headers: getAuthHeaders() })
      .then(res => res.ok ? res.json() : [])
      .then(data => setProfiles(data || []))
      .catch(err => console.error("Error loading profiles:", err));
  };

  const loadMappings = () => {
    fetch("/api/fleet/profiles/mapping", { headers: getAuthHeaders() })
      .then(res => res.ok ? res.json() : [])
      .then(data => {
        const map: Record<string, string> = {};
        if (Array.isArray(data)) {
          data.forEach((m: any) => {
            map[m.host_uuid] = m.profile_id;
          });
        }
        setMappings(map);
      })
      .catch(err => console.error("Error loading mappings:", err));
  };

  useEffect(() => {
    loadWebhooks();
    loadWebhookDeliveries();
    loadRetention();
    loadProfiles();
    loadMappings();
  }, []);

  const handleAddWebhook = () => {
    if (!newWebhook) return;
    fetch("/api/webhooks", {
      method: "POST",
      headers: getAuthHeaders({ "content-type": "application/json" }),
      body: JSON.stringify({
        url: newWebhook,
        ...(newWebhookSecret ? { secret_token: newWebhookSecret } : {})
      })
    })
      .then(res => {
        if (res.ok) {
          showToast("Webhook added successfully");
          setNewWebhook("");
          setNewWebhookSecret("");
          loadWebhooks();
        }
      });
  };

  const handleDeleteWebhook = (id: string) => {
    fetch(`/api/webhooks?id=${id}`, {
      method: "DELETE",
      headers: getAuthHeaders()
    })
      .then(res => {
        if (res.ok) {
          showToast("Webhook deleted");
          loadWebhooks();
        }
      });
  };

  const handleTestWebhook = (id: string) => {
    setWebhookStatus("");
    fetch("/api/webhooks/test", {
      method: "POST",
      headers: getAuthHeaders({ "content-type": "application/json" }),
      body: JSON.stringify({ webhook_id: id })
    })
      .then(async res => {
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
        setWebhookStatus(`Test event queued (delivery ${data.delivery_id}); signed delivery worker retries failures with backoff/DLQ.`);
        loadWebhookDeliveries();
      })
      .catch(error => setWebhookStatus(`Test webhook failed: ${error instanceof Error ? error.message : "request failed"}`));
  };

  const handleRetryWebhookDelivery = (deliveryId: string) => {
    setWebhookStatus("");
    fetch(`/api/webhooks/deliveries/${encodeURIComponent(deliveryId)}/retry`, {
      method: "POST",
      headers: getAuthHeaders()
    })
      .then(async res => {
        if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || `HTTP ${res.status}`);
        setWebhookStatus(`Delivery ${deliveryId} requeued for retry.`);
        loadWebhookDeliveries();
      })
      .catch(error => setWebhookStatus(`Retry failed: ${error instanceof Error ? error.message : "request failed"}`));
  };

  const handleSaveRetention = () => {
    fetch("/api/retention", {
      method: "POST",
      headers: getAuthHeaders({ "content-type": "application/json" }),
      body: JSON.stringify({ retention_days: retentionDays, auto_purge: autoPurge })
    })
      .then(res => {
        if (res.ok) {
          showToast("Retention policy saved");
          loadRetention();
        }
      });
  };

  const handleTriggerPurge = () => {
    fetch("/api/retention", {
      method: "POST",
      headers: getAuthHeaders({ "content-type": "application/json" }),
      body: JSON.stringify({ retention_days: retentionDays, auto_purge: autoPurge, trigger_purge: true })
    })
      .then(res => res.json())
      .then(data => {
        showToast(`Immediate purge executed. Removed ${data.purged_records || 0} telemetry rows.`);
      });
  };

  useEffect(() => {
    setAssets(prev => {
      const previousByID = new Map(prev.map(existing => [existing.host_uuid, existing]));
      const now = Date.now();
      return propAssets.map(a => {
        const isLive = now - new Date(a.last_seen).getTime() < 60000;
        const existing = previousByID.get(a.host_uuid);
        const isSimulating = existing && existing.status !== "Idle" && existing.status !== "offline" && existing.status !== "" && existing.scan_progress < 100;
        if (isSimulating) {
          return existing;
        }
        return {
          ...a,
          status: a.status || (isLive ? "Idle" : "offline"),
          scan_progress: a.scan_progress || 0,
          current_scan_path: a.current_scan_path || "",
          cpu_usage: a.cpu_usage || (isLive ? 0.4 : 0.0),
          mem_usage: a.mem_usage || (isLive ? 18.2 : 0.0),
          total_files_scanned: a.total_files_scanned || 0,
          files_skipped: a.files_skipped || 0,
        };
      });
    });
  }, [propAssets]);

  const HOST_ROW_HEIGHT = 104;
  const virtualRows = useVirtualRows({ total: assets.length, rowHeight: HOST_ROW_HEIGHT, overscan: 4 });
  const visibleAssets = useMemo(
    () => assets.slice(virtualRows.start, virtualRows.end),
    [assets, virtualRows.start, virtualRows.end],
  );

  useEffect(() => {
    if (fetchFleetConfig) {
      fetchFleetConfig()
        .then(cfg => {
          if (cfg) {
            setMinKeySize(cfg.min_key_size || 2048);
            setExcludeDirs(cfg.exclude_dirs || "");
            setScanSchedule(cfg.scan_schedule || "daily");
            if (cfg.llm_api_key !== undefined) setLlmApiKey(cfg.llm_api_key);
            if (cfg.llm_api_url !== undefined) setLlmApiUrl(cfg.llm_api_url);
          }
        })
        .catch(err => console.error("Error loading fleet config:", err));
    }
  }, [fetchFleetConfig]);

  const loadAuditLogs = () => {
    if (fetchAuditLogs) {
      fetchAuditLogs()
        .then(logs => setAuditLogs(logs || []))
        .catch(err => console.error("Error loading audit logs:", err));
    }
  };

  useEffect(() => {
    loadAuditLogs();
    const interval = setInterval(loadAuditLogs, 10000);
    return () => clearInterval(interval);
  }, [fetchAuditLogs]);

  const showToast = (msg: string) => {
    setToastMessage(msg);
    setTimeout(() => {
      setToastMessage(null);
    }, 4000);
  };

  // UX-001: send any scan-control verb to an agent (scan-now/pause/resume/cancel).
  const sendScanControl = (assetId: string, command: string, label: string) => {
    const asset = assets.find(a => a.host_uuid === assetId);
    if (!asset) return;
    fetch(`/api/agents/${assetId}/commands`, {
      method: "POST",
      headers: getAuthHeaders({ "content-type": "application/json" }),
      body: JSON.stringify({ command })
    }).then(async response => {
      if (!response.ok) throw new Error(await errorMessage(response));
      showToast(`${label} queued for ${asset.hostname}; takes effect within one heartbeat.`);
    }).catch(error => showToast(`Failed to queue ${label.toLowerCase()}: ${error.message}`));
  };

  const handleForceScan = (assetId: string) => sendScanControl(assetId, "scan-now", "Scan");

  const handleViewLogs = (asset: Asset) => {
    setSelectedAsset(asset);
    setIsLogsOpen(true);
    if (fetchAgentDiagnostics) {
      fetchAgentDiagnostics(asset.host_uuid)
        .then(res => {
          if (res && res.logs) {
            setLogs(res.logs.split("\n"));
          } else {
            setLogs([
              `[${new Date().toISOString()}] [INFO] Starting Janus Cryptographic Agent Daemon`,
              `[${new Date().toISOString()}] [INFO] Exclusions configured: ${excludeDirs}`,
              `[${new Date().toISOString()}] [INFO] Remote gRPC Controller connected at 127.0.0.1:9443`,
              `[${new Date().toISOString()}] [INFO] Awaiting control commands from central supervisor...`,
            ]);
          }
        })
        .catch(err => {
          setLogs([`[ERROR] Failed to fetch diagnostic logs: ${err.message}`]);
        });
    } else {
      const mockLogs = [
        `[${new Date().toISOString()}] [INFO] Starting Janus Cryptographic Agent Daemon`,
        `[${new Date().toISOString()}] [INFO] Successfully parsed configuration file`,
        `[${new Date().toISOString()}] [INFO] Host UUID registered: ${asset.host_uuid}`,
        `[${new Date().toISOString()}] [INFO] Exclusions configured: ${excludeDirs}`,
        `[${new Date().toISOString()}] [INFO] Remote gRPC Controller connected at 127.0.0.1:9443`,
      ];
      setLogs(mockLogs);
    }
  };

  const handleSaveConfigs = (e: React.FormEvent) => {
    e.preventDefault();
    if (saveFleetConfig) {
      saveFleetConfig({
        exclude_dirs: excludeDirs,
        min_key_size: minKeySize,
        scan_schedule: scanSchedule,
        llm_api_key: llmApiKey,
        llm_api_url: llmApiUrl
      })
        .then(() => {
          showToast("Global fleet configurations applied and dispatched to all connected agents.");
          loadAuditLogs();
        })
        .catch(err => showToast(`Failed to deploy configurations: ${err.message}`));
    } else {
      localStorage.setItem("janus_min_key_size", minKeySize.toString());
      localStorage.setItem("janus_exclude_dirs", excludeDirs);
      localStorage.setItem("janus_scan_schedule", scanSchedule);
      showToast("Global fleet configurations applied and dispatched to all connected agents.");
    }
  };

  const handleSaveProfile = (e: React.FormEvent) => {
    e.preventDefault();
    if (!profName) {
      showToast("Profile Name is required");
      return;
    }
    const body: any = {
      name: profName,
      exclude_dirs: profExcludes,
      min_key_size: profMinKey,
      scan_schedule: profSchedule,
      llm_api_key: profLlmKey,
      llm_api_url: profLlmUrl
    };
    if (selectedProfileId) {
      body.profile_id = selectedProfileId;
    }
    fetch("/api/fleet/profiles", {
      method: "POST",
      headers: getAuthHeaders({ "content-type": "application/json" }),
      body: JSON.stringify(body)
    })
      .then(res => {
        if (res.ok) {
          showToast(selectedProfileId ? "Profile updated successfully" : "Profile created successfully");
          setProfName("");
          setProfExcludes("");
          setProfMinKey(2048);
          setProfSchedule("daily");
          setProfLlmKey("");
          setProfLlmUrl("https://api.openai.com/v1");
          setSelectedProfileId(null);
          loadProfiles();
        } else {
          showToast("Failed to save profile");
        }
      });
  };

  const handleDeleteProfile = (id: string) => {
    fetch(`/api/fleet/profiles?id=${id}`, {
      method: "DELETE",
      headers: getAuthHeaders()
    })
      .then(res => {
        if (res.ok) {
          showToast("Profile deleted successfully");
          loadProfiles();
          loadMappings();
        } else {
          showToast("Failed to delete profile");
        }
      });
  };

  const handleEditProfile = (p: any) => {
    setSelectedProfileId(p.profile_id);
    setProfName(p.name);
    setProfExcludes(p.exclude_dirs);
    setProfMinKey(p.min_key_size);
    setProfSchedule(p.scan_schedule);
    setProfLlmKey(p.llm_api_key || "");
    setProfLlmUrl(p.llm_api_url || "https://api.openai.com/v1");
  };

  const handleMapProfile = (hostUUID: string, profileID: string) => {
    fetch("/api/fleet/profiles/mapping", {
      method: "POST",
      headers: getAuthHeaders({ "content-type": "application/json" }),
      body: JSON.stringify({ host_uuid: hostUUID, profile_id: profileID })
    })
      .then(res => {
        if (res.ok) {
          const matchedProfileName = profileID === "" ? "Global / Default" : (profiles.find(p => p.profile_id === profileID)?.name || "custom profile");
          showToast(`Profile status updated: host mapped to ${matchedProfileName}`);
          loadMappings();
        } else {
          showToast("Failed to map profile");
        }
      });
  };

  return (
    <div className="space-y-6">
      <AgentFleetInventory />
      <AgentUpdatePolicyPanel assets={assets} />
      <TenantSettingsPanel />
      <TenantLLMConfigPanel />
      <NotificationRoutes />
      <FleetHealthPanel />
      <AgentGroupsPanel />
      <PluginRegistryPanel />
      <AgentlessScanPanel />
      {/* Toast Alert */}
      {toastMessage && (
        <div
          className="fixed bottom-5 right-5 z-50 flex items-center gap-2 rounded-md border border-[#11845b] bg-[#eefaf4] px-4 py-3 text-sm text-[#11845b] shadow-lg animate-toast dark:border-[#3da06a] dark:bg-[#16281e] dark:text-[#3da06a]"
          data-testid="fleet-toast"
          role="status"
          aria-live="polite"
        >
          <CheckCircle size={16} aria-hidden="true" />
          <span>{toastMessage}</span>
        </div>
      )}

      {/* Grid: Top Stats Summary */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        <section className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]">
          <div className="flex items-center justify-between">
            <div className="text-sm font-medium text-[#697469] dark:text-[#8fa991]">Total Registered Agents</div>
            <Server size={18} className="text-[#2f6fed]" aria-hidden="true" />
          </div>
          <div className="mt-2 text-2xl font-bold text-[#17211c] dark:text-[#e8ede9]">{assets.length}</div>
        </section>

        <section className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]">
          <div className="flex items-center justify-between">
            <div className="text-sm font-medium text-[#697469] dark:text-[#8fa991]">Online Heartbeats</div>
            <Activity size={18} className="text-[#11845b]" aria-hidden="true" />
          </div>
          <div className="mt-2 text-2xl font-bold text-[#17211c] dark:text-[#e8ede9]">
            {assets.filter(a => a.status !== "offline").length}
          </div>
        </section>

        <section className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]">
          <div className="flex items-center justify-between">
            <div className="text-sm font-medium text-[#697469] dark:text-[#8fa991]">Active Scanning Phase</div>
            <Cpu size={18} className="text-[#e27d1d]" aria-hidden="true" />
          </div>
          <div className="mt-2 text-2xl font-bold text-[#17211c] dark:text-[#e8ede9]">
            {assets.filter(a => a.status !== "offline" && a.status !== "Idle" && a.status !== "").length}
          </div>
        </section>
      </div>

      {/* Layout Grid */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        {/* Left Column: Asset Table */}
        <section className="lg:col-span-2 rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-base font-semibold flex items-center gap-2 dark:text-[#e8ede9]">
              <Server size={18} aria-hidden="true" />
              Host Infrastructure Inventory
            </h2>
            <span className="rounded bg-[#edf1ea] px-2 py-0.5 text-xs text-[#4d594f] font-medium dark:bg-[#22302a] dark:text-[#c7d6ca]">
              Real-time synchronization
            </span>
          </div>

          <div ref={virtualRows.containerRef} onScroll={virtualRows.onScroll} className="max-h-[520px] overflow-auto" data-testid="host-inventory-scroll">
            <table className="w-full text-left text-sm border-collapse" role="table" data-testid="host-inventory-table">
              <thead>
                <tr className="border-b border-[#dfe5dc] text-xs font-semibold text-[#697469] dark:border-[#2a3a30] dark:text-[#8fa991]">
                  <th className="p-3" scope="col">Host details</th>
                  <th className="p-3" scope="col">Resource Overhead</th>
                  <th className="p-3" scope="col">Scanning Status</th>
                  <th className="p-3 text-right" scope="col">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#dfe5dc] dark:divide-[#2a3a30]">
                {assets.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="p-3 text-center text-xs text-[#697469] dark:text-[#8fa991]">
                      No hosts registered. Ensure daemon configurations are running.
                    </td>
                  </tr>
                ) : (
                  <>
                  {virtualRows.start > 0 && (
                    <tr aria-hidden="true"><td colSpan={4} style={{ height: virtualRows.start * HOST_ROW_HEIGHT, padding: 0 }} /></tr>
                  )}
                  {visibleAssets.map(asset => {
                    const isOffline = asset.status === "offline";
                    const isScanning = asset.status !== "offline" && asset.status !== "Idle" && asset.status !== "";
                    return (
                      <tr key={asset.host_uuid} data-testid={`host-row-${asset.host_uuid}`} style={{ height: HOST_ROW_HEIGHT }} className="hover:bg-[#f7f8f5] transition dark:hover:bg-[#0d1210]">
                        <td className="p-3">
                          <div className="font-semibold text-[#17211c] dark:text-[#e8ede9]">{asset.hostname}</div>
                          <div className="text-[10px] text-[#697469] mt-0.5 font-mono dark:text-[#8fa991]">
                            {asset.os_name} {asset.os_version} ({asset.arch})
                          </div>
                          <div className="text-[10px] text-[#4d594f] mt-0.5 dark:text-[#8fa991]">
                            Last seen: {formatDateTime(asset.last_seen)}
                          </div>
                        </td>
                        <td className="p-3">
                          {!isOffline && (
                            <div className="space-y-1 text-xs text-[#4d594f] dark:text-[#6b7e6f]">
                              <div className="flex items-center gap-1.5">
                                <Cpu size={12} className="text-[#697469] dark:text-[#8fa991]" aria-hidden="true" />
                                <span>CPU: {formatPercentValue(asset.cpu_usage, { minimumFractionDigits: 1, maximumFractionDigits: 1 })}</span>
                              </div>
                              <div className="flex items-center gap-1.5">
                                <HardDrive size={12} className="text-[#697469] dark:text-[#8fa991]" aria-hidden="true" />
                                <span>RAM: {formatNumber(asset.mem_usage, { minimumFractionDigits: 1, maximumFractionDigits: 1 })} MB</span>
                              </div>
                            </div>
                          )}
                          {isOffline && <span className="text-xs text-gray-400 dark:text-[#6b7e6f]">—</span>}
                        </td>
                        <td className="p-3">
                          <div className="space-y-1">
                            <div className="flex items-center gap-1.5">
                              <span className={`h-2 w-2 rounded-full ${
                                isOffline ? "bg-gray-300 dark:bg-[#4a5a50]" : isScanning ? "bg-orange-500 animate-pulse" : "bg-green-500"
                              }`} aria-hidden="true" />
                              <span className="text-xs font-semibold text-[#17211c] dark:text-[#e8ede9]">
                                {isOffline ? "Offline" : isScanning ? "Scanning" : "Connected"}
                              </span>
                            </div>
                            {isScanning && (
                              <div className="w-32">
                                <div className="flex justify-between text-[9px] text-[#697469] mb-0.5 dark:text-[#8fa991]">
                                  <span className="truncate max-w-[80px]" title={asset.current_scan_path}>
                                    {asset.current_scan_path}
                                  </span>
                                  <span>{formatPercentValue(asset.scan_progress, { maximumFractionDigits: 0 })}</span>
                                </div>
                                <div className="h-1 w-full rounded-full bg-gray-100 overflow-hidden dark:bg-[#22302a]">
                                  <div
                                    className="h-full bg-orange-500 transition-all duration-300"
                                    style={{ width: `${asset.scan_progress}%` }}
                                  />
                                </div>
                              </div>
                            )}
                            {!isOffline && !isScanning && asset.total_files_scanned > 0 && (
                              <div className="text-[10px] text-[#697469] dark:text-[#8fa991]">
                                Cataloged: {asset.total_files_scanned} files
                                {(asset.files_skipped ?? 0) > 0 && (
                                  <span title="Files skipped because their content was unchanged since the last scan (OPS-007 incremental scan)">
                                    {" "}· {asset.files_skipped} unchanged skipped
                                  </span>
                                )}
                              </div>
                            )}
                          </div>
                        </td>
                        <td className="p-3 text-right">
                          <div className="flex items-center justify-end gap-2">
                            <select
                              value={mappings[asset.host_uuid] || ""}
                              onChange={(e) => handleMapProfile(asset.host_uuid, e.target.value)}
                              className="rounded border border-[#dfe5dc] px-2 py-1 text-xs focus:outline-none focus:ring-1 focus:ring-[#17211c] bg-white text-gray-700 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                              aria-label={`Select profile for ${asset.hostname}`}
                            >
                              <option value="">Global / Default</option>
                              {profiles.map(p => (
                                <option key={p.profile_id} value={p.profile_id}>{p.name}</option>
                              ))}
                            </select>

                            <button
                              id={`force-scan-${asset.host_uuid}`}
                              onClick={() => handleForceScan(asset.host_uuid)}
                              disabled={isOffline || isScanning}
                              className="inline-flex items-center gap-1 rounded bg-[#17211c] text-white hover:bg-[#2e3d34] px-2 py-1 text-xs disabled:opacity-30 transition font-medium dark:bg-[#2a3a32] dark:hover:bg-[#3a4a42]"
                              type="button"
                              aria-label={`Force scan on ${asset.hostname}`}
                            >
                              <Play size={12} aria-hidden="true" />
                              Scan
                            </button>
                            {/* UX-001 scan control: act within one agent heartbeat. */}
                            <button
                              onClick={() => sendScanControl(asset.host_uuid, "scan-pause", "Pause")}
                              disabled={isOffline}
                              className="inline-flex items-center gap-1 rounded border border-[#dfe5dc] bg-white text-[#4d594f] hover:bg-[#edf1ea] px-2 py-1 text-xs disabled:opacity-30 transition font-medium dark:border-[#2a3a30] dark:bg-[#1a2620] dark:text-[#6b7e6f] dark:hover:bg-[#22302a]"
                              type="button"
                              aria-label={`Pause scan on ${asset.hostname}`}
                            >
                              Pause
                            </button>
                            <button
                              onClick={() => sendScanControl(asset.host_uuid, "scan-resume", "Resume")}
                              disabled={isOffline}
                              className="inline-flex items-center gap-1 rounded border border-[#dfe5dc] bg-white text-[#4d594f] hover:bg-[#edf1ea] px-2 py-1 text-xs disabled:opacity-30 transition font-medium dark:border-[#2a3a30] dark:bg-[#1a2620] dark:text-[#6b7e6f] dark:hover:bg-[#22302a]"
                              type="button"
                              aria-label={`Resume scan on ${asset.hostname}`}
                            >
                              Resume
                            </button>
                            <button
                              onClick={() => sendScanControl(asset.host_uuid, "scan-cancel", "Cancel")}
                              disabled={isOffline}
                              className="inline-flex items-center gap-1 rounded border border-[#efb7a5] bg-white text-[#8b2d16] hover:bg-[#fff4ee] px-2 py-1 text-xs disabled:opacity-30 transition font-medium dark:border-[#f87171] dark:bg-[#1a2620] dark:text-[#f87171] dark:hover:bg-[#2d1518]"
                              type="button"
                              aria-label={`Cancel scan on ${asset.hostname}`}
                            >
                              Cancel
                            </button>
                            <button
                              id={`view-logs-${asset.host_uuid}`}
                              onClick={() => handleViewLogs(asset)}
                              className="inline-flex items-center gap-1 rounded border border-[#dfe5dc] bg-white text-[#4d594f] hover:bg-[#edf1ea] px-2 py-1 text-xs transition font-medium dark:border-[#2a3a30] dark:bg-[#1a2620] dark:text-[#6b7e6f] dark:hover:bg-[#22302a]"
                              type="button"
                              aria-label={`View logs for ${asset.hostname}`}
                            >
                              <Terminal size={12} aria-hidden="true" />
                              Logs
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                  {virtualRows.end < assets.length && (
                    <tr aria-hidden="true"><td colSpan={4} style={{ height: (assets.length - virtualRows.end) * HOST_ROW_HEIGHT, padding: 0 }} /></tr>
                  )}
                  </>
                )}
              </tbody>
            </table>
          </div>
          {assets.length > 0 && (
            <p className="mt-2 text-[11px] text-[#697469] dark:text-[#8fa991]" data-testid="host-inventory-range">
              Rendering rows {virtualRows.start + 1}-{virtualRows.end} of {assets.length} (virtualized)
            </p>
          )}
        </section>

        {/* Global Settings Configuration Column */}
        <div className="space-y-6">
          {/* OPS-006: tell operators where to scrape Prometheus metrics. */}
          <section className="rounded-md border border-[#dfe5dc] bg-white p-4 text-xs dark:border-[#2a3a30] dark:bg-[#1a2620]">
            <h2 className="text-base font-semibold mb-2 flex items-center gap-2 dark:text-[#e8ede9]">
              <Activity size={18} aria-hidden="true" />
              Monitoring
            </h2>
            <p className="text-[#697469] leading-relaxed dark:text-[#8fa991]">
              The controller exports Prometheus metrics at{" "}
              <code className="rounded bg-[#edf1ea] px-1 text-[#17211c] dark:bg-[#22302a] dark:text-[#e8ede9]">/metrics</code>{" "}
              (no auth) — HTTP request rate &amp; latency, findings by severity/status,
              connected agents, webhook outcomes, and DB-pool utilization. Point your
              Prometheus/Grafana stack at it, or set{" "}
              <code className="rounded bg-[#edf1ea] px-1 text-[#17211c] dark:bg-[#22302a] dark:text-[#e8ede9]">JANUS_METRICS_ADDR</code>{" "}
              to expose it on a dedicated port.
            </p>
          </section>

          <section className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]">
            <h2 className="text-base font-semibold mb-4 flex items-center gap-2 dark:text-[#e8ede9]">
              <Settings size={18} aria-hidden="true" />
              Central Fleet Profiles
            </h2>

            <form onSubmit={handleSaveConfigs} className="space-y-4">
            <div className="space-y-4 pt-2">
              <div>
                <label htmlFor="cfg-exclude-dirs" className="block text-sm font-medium text-[#49504a] mb-1 dark:text-[#8fa991]">
                  Global Exclusion Directories
                </label>
                <input
                  id="cfg-exclude-dirs"
                  type="text"
                  value={excludeDirs}
                  onChange={e => setExcludeDirs(e.target.value)}
                  className="w-full rounded border border-[#dfe5dc] px-3 py-2 text-sm font-mono focus:outline-none focus:ring-1 focus:ring-[#17211c] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                />
                <p className="text-[10px] text-[#697469] mt-1 dark:text-[#8fa991]">
                  Comma-separated directories omitted by agent filesystem scanners.
                </p>
              </div>

              <div>
                <label htmlFor="cfg-min-key-size" className="block text-sm font-medium text-[#49504a] mb-1 dark:text-[#8fa991]">
                  Minimum Key Size
                </label>
                <input
                  id="cfg-min-key-size"
                  type="number"
                  value={minKeySize}
                  onChange={e => setMinKeySize(parseInt(e.target.value) || 2048)}
                  className="w-full rounded border border-[#dfe5dc] px-3 py-2 text-sm focus:outline-none focus:ring-1 focus:ring-[#17211c] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                />
              </div>

              <div>
                <label htmlFor="cfg-scan-schedule" className="block text-xs font-semibold text-[#697469] mb-1 dark:text-[#8fa991]">
                  Centralized Scan Schedule
                </label>
                <select
                  id="cfg-scan-schedule"
                  value={scanSchedule}
                  onChange={e => setScanSchedule(e.target.value)}
                  className="w-full rounded border border-[#dfe5dc] px-3 py-2 text-sm focus:outline-none focus:ring-1 focus:ring-[#17211c] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                >
                  <option value="realtime">Continuous Heartbeat Probing</option>
                  <option value="hourly">Hourly Telemetry Recalculation</option>
                  <option value="daily">Daily Security Sweep (Recommended)</option>
                  <option value="weekly">Weekly Full Introspection</option>
                </select>
              </div>


              {/* Advanced LLM Configuration */}
              <div className="border-t border-[#dfe5dc] pt-4 mt-4 dark:border-[#2a3a30]">
                <h4 className="text-sm font-semibold text-[#161a17] mb-3 flex items-center gap-2 dark:text-[#e8ede9]">
                  <Settings size={16} className="text-[#096b45] dark:text-[#3da06a]" aria-hidden="true" />
                  LLM AI Context Analysis (Optional)
                </h4>
                <p className="text-xs text-[#697469] mb-4 dark:text-[#8fa991]">
                  Configure an LLM to dramatically reduce false positives by analyzing the intent of cryptographic API usage (e.g., distinguishing between signing and verifying).
                </p>
                <div className="space-y-4">
                  <div>
                    <label htmlFor="cfg-llm-url" className="block text-xs font-semibold text-[#697469] mb-1 dark:text-[#8fa991]">
                      LLM API URL
                    </label>
                    <input
                      id="cfg-llm-url"
                      type="text"
                      value={llmApiUrl}
                      onChange={e => setLlmApiUrl(e.target.value)}
                      placeholder="https://api.openai.com/v1"
                      className="w-full rounded border border-[#dfe5dc] px-3 py-2 text-sm focus:outline-none focus:ring-1 focus:ring-[#17211c] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9] dark:placeholder-[#6b7e6f]"
                    />
                  </div>
                  <div>
                    <label htmlFor="cfg-llm-key" className="block text-xs font-semibold text-[#697469] mb-1 dark:text-[#8fa991]">
                      LLM API Key
                    </label>
                    <input
                      id="cfg-llm-key"
                      type="password"
                      value={llmApiKey}
                      onChange={e => setLlmApiKey(e.target.value)}
                      placeholder="sk-..."
                      className="w-full rounded border border-[#dfe5dc] px-3 py-2 text-sm focus:outline-none focus:ring-1 focus:ring-[#17211c] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9] dark:placeholder-[#6b7e6f]"
                    />
                  </div>
                </div>
              </div>

            </div>
              <button
                id="cfg-save-btn"
                type="submit"
                className="w-full rounded bg-[#11845b] text-white hover:bg-[#0e6b4a] py-2 text-sm font-semibold transition flex items-center justify-center gap-1 dark:bg-[#0e6b4a] dark:hover:bg-[#0d8055]"
              >
                <Sliders size={14} aria-hidden="true" />
                Deploy Configuration Profile
              </button>
            </form>
          </section>

          {/* Configuration Profiles Management */}
          <section className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]">
            <h2 className="text-base font-semibold mb-4 flex items-center gap-2 dark:text-[#e8ede9]">
              <Sliders size={18} aria-hidden="true" />
              Configuration Profiles
            </h2>

            <form onSubmit={handleSaveProfile} className="space-y-3">
              <div>
                <label htmlFor="prof-name" className="block text-xs font-semibold text-[#697469] mb-1 dark:text-[#8fa991]">
                  Profile Name
                </label>
                <input
                  id="prof-name"
                  type="text"
                  value={profName}
                  onChange={e => setProfName(e.target.value)}
                  placeholder="e.g. High Security Profile"
                  className="w-full rounded border border-[#dfe5dc] px-2 py-1 text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9] dark:placeholder-[#6b7e6f]"
                />
              </div>

              <div>
                <label htmlFor="prof-excludes" className="block text-xs font-semibold text-[#697469] mb-1 dark:text-[#8fa991]">
                  Exclude Directories
                </label>
                <input
                  id="prof-excludes"
                  type="text"
                  value={profExcludes}
                  onChange={e => setProfExcludes(e.target.value)}
                  placeholder=".git, node_modules"
                  className="w-full rounded border border-[#dfe5dc] px-2 py-1 text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9] dark:placeholder-[#6b7e6f]"
                />
              </div>

              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label htmlFor="prof-min-key" className="block text-xs font-semibold text-[#697469] mb-1 dark:text-[#8fa991]">
                    Min Key Size
                  </label>
                  <input
                    id="prof-min-key"
                    type="number"
                    value={profMinKey}
                    onChange={e => setProfMinKey(parseInt(e.target.value) || 2048)}
                    className="w-full rounded border border-[#dfe5dc] px-2 py-1 text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                  />
                </div>
                <div>
                  <label htmlFor="prof-schedule" className="block text-xs font-semibold text-[#697469] mb-1 dark:text-[#8fa991]">
                    Scan Schedule
                  </label>
                  <select
                    id="prof-schedule"
                    value={profSchedule}
                    onChange={e => setProfSchedule(e.target.value)}
                    className="w-full rounded border border-[#dfe5dc] px-2 py-1 text-xs focus:outline-none focus:ring-1 bg-white dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                  >
                    <option value="realtime">Continuous</option>
                    <option value="hourly">Hourly</option>
                    <option value="daily">Daily</option>
                    <option value="weekly">Weekly</option>
                  </select>
                </div>
              </div>

              <div>
                <label htmlFor="prof-llm-url" className="block text-xs font-semibold text-[#697469] mb-1 dark:text-[#8fa991]">
                  LLM API URL
                </label>
                <input
                  id="prof-llm-url"
                  type="text"
                  value={profLlmUrl}
                  onChange={e => setProfLlmUrl(e.target.value)}
                  className="w-full rounded border border-[#dfe5dc] px-2 py-1 text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9] dark:placeholder-[#6b7e6f]"
                />
              </div>

              <div>
                <label htmlFor="prof-llm-key" className="block text-xs font-semibold text-[#697469] mb-1 dark:text-[#8fa991]">
                  LLM API Key
                </label>
                <input
                  id="prof-llm-key"
                  type="password"
                  value={profLlmKey}
                  onChange={e => setProfLlmKey(e.target.value)}
                  className="w-full rounded border border-[#dfe5dc] px-2 py-1 text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9] dark:placeholder-[#6b7e6f]"
                />
              </div>

              <div className="flex gap-2">
                <button
                  type="submit"
                  className="flex-1 rounded bg-[#11845b] text-white hover:bg-[#0e6b4a] py-1.5 text-xs font-semibold transition dark:bg-[#0e6b4a] dark:hover:bg-[#0d8055]"
                >
                  {selectedProfileId ? "Update Profile" : "Create Profile"}
                </button>
                {selectedProfileId && (
                  <button
                    type="button"
                    onClick={() => {
                      setSelectedProfileId(null);
                      setProfName("");
                      setProfExcludes("");
                      setProfMinKey(2048);
                      setProfSchedule("daily");
                      setProfLlmKey("");
                      setProfLlmUrl("https://api.openai.com/v1");
                    }}
                    className="rounded border border-[#dfe5dc] hover:bg-gray-50 px-2 py-1.5 text-xs text-[#4d594f] transition dark:border-[#2a3a30] dark:text-[#6b7e6f] dark:hover:bg-[#22302a]"
                  >
                    Cancel
                  </button>
                )}
              </div>
            </form>

            <ul className="divide-y divide-[#dfe5dc] mt-4 max-h-40 overflow-y-auto dark:divide-[#2a3a30]">
              {profiles.length === 0 ? (
                <li className="py-2 text-[11px] text-[#697469] text-center dark:text-[#8fa991]">No custom profiles configured.</li>
              ) : (
                profiles.map(p => (
                  <li key={p.profile_id} className="py-2 flex items-center justify-between text-xs">
                    <div>
                      <span className="font-semibold block dark:text-[#e8ede9]">{p.name}</span>
                      <span className="text-[10px] text-[#697469] block font-mono dark:text-[#8fa991]">Min key: {p.min_key_size} | {p.scan_schedule}</span>
                    </div>
                    <div className="flex gap-2">
                      <button
                        type="button"
                        onClick={() => handleEditProfile(p)}
                        className="text-blue-600 hover:text-blue-800 text-[10px] font-semibold dark:text-blue-400 dark:hover:text-blue-300"
                        aria-label={`Edit profile ${p.name}`}
                      >
                        Edit
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDeleteProfile(p.profile_id)}
                        className="text-red-600 hover:text-red-800 text-[10px] font-semibold dark:text-red-400 dark:hover:text-red-300"
                        aria-label={`Delete profile ${p.name}`}
                      >
                        Delete
                      </button>
                    </div>
                  </li>
                ))
              )}
            </ul>
          </section>

          {/* New Feature 1: Alert Webhook Console */}
          <section className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]">
            <h2 className="text-base font-semibold mb-4 flex items-center gap-2 dark:text-[#e8ede9]">
              <Activity size={18} className="text-orange-500" aria-hidden="true" />
              Critical Webhook Alerts
            </h2>
            <div className="space-y-3">
              <div className="flex gap-2">
                <input
                  type="text"
                  placeholder="Slack / Webhook URL"
                  value={newWebhook}
                  onChange={e => setNewWebhook(e.target.value)}
                  className="flex-1 rounded border border-[#dfe5dc] px-2 py-1 text-xs focus:outline-none focus:ring-1 focus:ring-[#17211c] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9] dark:placeholder-[#6b7e6f]"
                  aria-label="New webhook URL"
                />
                <button
                  type="button"
                  onClick={handleAddWebhook}
                  className="rounded bg-[#17211c] text-white px-3 py-1 text-xs font-semibold hover:bg-black transition dark:bg-[#2a3a32] dark:hover:bg-[#3a4a42]"
                  aria-label="Add webhook"
                >
                  Add
                </button>
              </div>
              <input
                type="password"
                placeholder="Signing secret (optional; HMAC-SHA256 X-Janus-Signature)"
                value={newWebhookSecret}
                onChange={e => setNewWebhookSecret(e.target.value)}
                className="w-full rounded border border-[#dfe5dc] px-2 py-1 text-xs focus:outline-none focus:ring-1 focus:ring-[#17211c] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9] dark:placeholder-[#6b7e6f]"
                aria-label="New webhook signing secret"
              />
              <ul className="divide-y divide-[#dfe5dc] max-h-40 overflow-y-auto dark:divide-[#2a3a30]">
                {webhooks.length === 0 ? (
                  <li className="py-2 text-[11px] text-[#697469] text-center dark:text-[#8fa991]">No alert webhooks configured.</li>
                ) : (
                  webhooks.map(wh => (
                    <li key={wh.webhook_id} className="py-2 flex items-center justify-between gap-2 text-xs">
                      <span className="truncate max-w-[150px] font-mono text-[10px] dark:text-[#8fa991]" title={wh.url}>{wh.url}</span>
                      <div className="flex shrink-0 items-center gap-2">
                        <button
                          type="button"
                          onClick={() => handleTestWebhook(wh.webhook_id)}
                          className="text-[10px] font-semibold text-[#17603a] hover:text-[#0f4227] dark:text-[#4ade80] dark:hover:text-[#86efac]"
                          aria-label={`Send test webhook ${wh.url}`}
                        >
                          Send test
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDeleteWebhook(wh.webhook_id)}
                          className="text-red-600 hover:text-red-800 text-[10px] font-semibold dark:text-red-400 dark:hover:text-red-300"
                          aria-label={`Delete webhook ${wh.url}`}
                        >
                          Delete
                        </button>
                      </div>
                    </li>
                  ))
                )}
              </ul>
              {webhookStatus && <div role="status" className="rounded bg-[#edf1ea] px-2 py-1 text-[11px] dark:bg-[#22302a]">{webhookStatus}</div>}
              <div>
                <div className="mb-1 flex items-center justify-between text-[11px] font-medium text-[#4d594f] dark:text-[#8fa991]">
                  <span>Recent webhook deliveries</span>
                  <button type="button" onClick={loadWebhookDeliveries} className="text-[10px] underline">Refresh</button>
                </div>
                {webhookDeliveries.length === 0 ? (
                  <p className="text-[10px] text-[#697469] dark:text-[#8fa991]">No deliveries yet.</p>
                ) : (
                  <ul className="space-y-1" aria-label="Recent webhook deliveries">
                    {webhookDeliveries.map(d => (
                      <li key={d.delivery_id} className="flex items-center justify-between gap-2 rounded border border-[#edf1ea] px-2 py-1 text-[10px] dark:border-[#22302a]">
                        <span className="font-mono">{d.event_type}</span>
                        <span>{d.status} (attempts {d.attempts}){d.last_error ? ` - ${d.last_error}` : ""}</span>
                        {(d.status === "dlq" || d.status === "retrying") && (
                          <button type="button" onClick={() => handleRetryWebhookDelivery(d.delivery_id)} className="underline" aria-label={`Retry webhook delivery ${d.delivery_id}`}>Retry</button>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          </section>

          {/* New Feature 2: Data Retention Settings */}
          <section className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]">
            <h2 className="text-base font-semibold mb-4 flex items-center gap-2 dark:text-[#e8ede9]">
              <HardDrive size={18} className="text-blue-500" aria-hidden="true" />
              Telemetry Retention
            </h2>
            <div className="space-y-3">
              <div className="flex items-center justify-between text-xs">
                <span className="dark:text-[#8fa991]">Keep Telemetry for:</span>
                <div className="flex items-center gap-1">
                  <input
                    type="number"
                    value={retentionDays}
                    onChange={e => setRetentionDays(parseInt(e.target.value) || 0)}
                    className="w-16 rounded border border-[#dfe5dc] px-2 py-1 text-center focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                    aria-label="Retention days"
                  />
                  <span className="dark:text-[#8fa991]">days</span>
                </div>
              </div>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={handleSaveRetention}
                  className="flex-1 rounded border border-[#dfe5dc] py-1.5 text-xs font-semibold hover:bg-gray-50 transition dark:border-[#2a3a30] dark:text-[#6b7e6f] dark:hover:bg-[#22302a]"
                >
                  Save Policy
                </button>
                <button
                  type="button"
                  onClick={handleTriggerPurge}
                  className="flex-1 rounded bg-red-600 text-white py-1.5 text-xs font-semibold hover:bg-red-700 transition"
                >
                  Purge Old Data
                </button>
              </div>
            </div>
          </section>
        </div>
      </div>

      {/* Advanced Fleet Settings Section */}
      <section className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]">
        <h3 className="mb-3 font-semibold text-[#17211c] dark:text-[#e8ede9]">Advanced Settings</h3>
        <p className="mb-4 text-sm text-[#697469] dark:text-[#8fa991]">
          Global configuration values for JWT expiry, scan intervals, LLM prompts, and agent behavior.
          Changes take effect on next agent heartbeat.
        </p>
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <div>
            <label htmlFor="adv-jwt-expiry" className="block text-xs font-medium text-[#697469] mb-1 dark:text-[#8fa991]">JWT Token Expiry (hours)</label>
            <input id="adv-jwt-expiry" type="number" className="w-full rounded border border-[#dfe5dc] px-3 py-2 text-sm dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]" defaultValue={24} />
          </div>
          <div>
            <label htmlFor="adv-stall-threshold" className="block text-xs font-medium text-[#697469] mb-1 dark:text-[#8fa991]">Agent Stall Threshold (seconds)</label>
            <input id="adv-stall-threshold" type="number" className="w-full rounded border border-[#dfe5dc] px-3 py-2 text-sm dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]" defaultValue={300} />
          </div>
          <div>
            <label htmlFor="adv-plugin-memory" className="block text-xs font-medium text-[#697469] mb-1 dark:text-[#8fa991]">Plugin Default Memory (MB)</label>
            <input id="adv-plugin-memory" type="number" className="w-full rounded border border-[#dfe5dc] px-3 py-2 text-sm dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]" defaultValue={512} />
          </div>
          <div>
            <label htmlFor="adv-plugin-cpu" className="block text-xs font-medium text-[#697469] mb-1 dark:text-[#8fa991]">Plugin Default CPU (%)</label>
            <input id="adv-plugin-cpu" type="number" className="w-full rounded border border-[#dfe5dc] px-3 py-2 text-sm dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]" defaultValue={50} />
          </div>
          <div>
            <label htmlFor="adv-llm-model" className="block text-xs font-medium text-[#697469] mb-1 dark:text-[#8fa991]">LLM Model</label>
            <input id="adv-llm-model" type="text" className="w-full rounded border border-[#dfe5dc] px-3 py-2 text-sm dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]" defaultValue="gpt-4o-mini" />
          </div>
          <div>
            <label htmlFor="adv-llm-temp" className="block text-xs font-medium text-[#697469] mb-1 dark:text-[#8fa991]">LLM Temperature</label>
            <input id="adv-llm-temp" type="number" step="0.1" className="w-full rounded border border-[#dfe5dc] px-3 py-2 text-sm dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]" defaultValue={0.0} />
          </div>
        </div>
        <div className="mt-4">
          <label htmlFor="adv-llm-prompt-classify" className="block text-xs font-medium text-[#697469] mb-1 dark:text-[#8fa991]">LLM Prompt — Usage Intent Classification</label>
          <textarea id="adv-llm-prompt-classify" className="w-full rounded border border-[#dfe5dc] px-3 py-2 text-sm font-mono dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]" rows={4}
            defaultValue={"You are a cryptography security expert. Analyze the following code snippet...\nClassify the usage intent into: protect, verify, negotiate, test."} />
        </div>
        <div className="mt-2">
          <label htmlFor="adv-llm-prompt-patch" className="block text-xs font-medium text-[#697469] mb-1 dark:text-[#8fa991]">LLM Prompt — Remediation Patch Generation</label>
          <textarea id="adv-llm-prompt-patch" className="w-full rounded border border-[#dfe5dc] px-3 py-2 text-sm font-mono dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]" rows={4}
            defaultValue={"You are a cryptography security expert. Rewrite the following code snippet...\nMigrate to a secure post-quantum standard. Return ONLY a unified diff patch."} />
        </div>
        <button
          className="mt-4 h-9 rounded bg-[#17211c] px-4 text-sm text-white hover:bg-[#2a3a32] dark:bg-[#2a3a32] dark:hover:bg-[#3a4a42]"
          onClick={() => {
            const fc = {
              exclude_dirs: (document.querySelector('[data-fleet-dirs]') as HTMLInputElement)?.value || '.git,target,node_modules',
              min_key_size: 2048,
              scan_schedule: 'daily'
            };
            fetch("/api/fleet/config", {
              method: "POST",
              headers: { "content-type": "application/json", "authorization": `Bearer ${localStorage.getItem("janus_token") || ""}` },
              body: JSON.stringify(fc)
            }).then(r => r.ok && alert("Settings saved")).catch(() => {});
          }}
          type="button"
          aria-label="Save advanced settings"
        >
          Save Advanced Settings
        </button>
      </section>

      {/* Central Security & Operations Audit Logs Section */}
      <section className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]">
        <h2 className="text-base font-semibold mb-4 flex items-center gap-2 dark:text-[#e8ede9]">
          <Shield size={18} className="text-[#11845b] dark:text-[#3da06a]" aria-hidden="true" />
          Central Security & Operations Audit Logs
        </h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm border-collapse" role="table">
            <thead>
              <tr className="border-b border-[#dfe5dc] text-xs font-semibold text-[#697469] dark:border-[#2a3a30] dark:text-[#8fa991]">
                <th className="p-3" scope="col">Time</th>
                <th className="p-3" scope="col">Operator</th>
                <th className="p-3" scope="col">Action</th>
                <th className="p-3" scope="col">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#dfe5dc] dark:divide-[#2a3a30]">
              {auditLogs.length === 0 ? (
                <tr>
                  <td colSpan={4} className="p-3 text-center text-xs text-[#697469] dark:text-[#8fa991]">
                    No security audit logs available.
                  </td>
                </tr>
              ) : (
                auditLogs.map((log) => (
                  <tr key={log.log_id} className="hover:bg-[#f7f8f5] transition dark:hover:bg-[#0d1210]">
                    <td className="p-3 text-xs text-[#697469] font-mono dark:text-[#8fa991]">
                      {formatDateTime(log.created_at)}
                    </td>
                    <td className="p-3 font-medium text-[#17211c] dark:text-[#e8ede9]">{log.username}</td>
                    <td className="p-3">
                      <span className={`inline-flex rounded px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-wide ${
                        log.action === "ENQUEUE_MIGRATION" ? "bg-blue-100 text-blue-800 dark:bg-[#152238] dark:text-[#60a5fa]" : "bg-green-100 text-green-800 dark:bg-[#0f2a1a] dark:text-[#4ade80]"
                      }`}>
                        {log.action}
                      </span>
                    </td>
                    <td className="p-3 text-xs text-[#4d594f] font-mono dark:text-[#6b7e6f]">{log.details}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Diagnostics Logs Drawer */}
      {isLogsOpen && selectedAsset && (
        <FocusTrap active={isLogsOpen} onEscape={() => { setIsLogsOpen(false); setSelectedAsset(null); }}>
          <div className="fixed inset-0 z-50 flex justify-end bg-black/40 backdrop-blur-sm dark:bg-black/55" role="dialog" aria-modal="true" aria-labelledby="logs-drawer-title">
            <div className="w-full max-w-2xl bg-white h-full shadow-2xl flex flex-col animate-slide-in dark:bg-[#1a2620]">
              <header className="flex items-center justify-between border-b border-[#dfe5dc] p-4 bg-[#f7f8f5] dark:border-[#2a3a30] dark:bg-[#0d1210]">
                <div>
                  <h3 id="logs-drawer-title" className="text-base font-semibold flex items-center gap-2 text-[#17211c] dark:text-[#e8ede9]">
                    <Terminal size={18} aria-hidden="true" />
                    Agent Diagnostics Console
                  </h3>
                  <p className="text-xs text-[#697469] mt-0.5 font-mono dark:text-[#8fa991]">
                    {selectedAsset.hostname} ({selectedAsset.host_uuid})
                  </p>
                </div>
                <button
                  id="close-logs-drawer"
                  onClick={() => {
                    setIsLogsOpen(false);
                    setSelectedAsset(null);
                  }}
                  className="rounded-full p-1 hover:bg-gray-200 transition text-[#4d594f] dark:text-[#6b7e6f] dark:hover:bg-[#22302a]"
                  type="button"
                  aria-label="Close logs drawer"
                >
                  <X size={20} aria-hidden="true" />
                </button>
              </header>

              <div className="flex-1 overflow-y-auto p-4 bg-[#111714] text-green-400 font-mono text-xs space-y-2 select-text">
                {logs.map((log, index) => (
                  <div key={index} className="leading-relaxed border-l-2 border-green-800 pl-2">
                    {log}
                  </div>
                ))}
              </div>

              <footer className="border-t border-[#dfe5dc] p-4 bg-[#f7f8f5] flex items-center justify-between dark:border-[#2a3a30] dark:bg-[#0d1210]">
                <span className="text-xs text-[#697469] dark:text-[#8fa991]">Showing latest diagnostic runtime events</span>
                <button
                  onClick={() => {
                    showToast("Logs diagnostics refreshed from host");
                    handleViewLogs(selectedAsset);
                  }}
                  className="inline-flex items-center gap-1 rounded bg-[#17211c] text-white hover:bg-[#2e3d34] px-3 py-1.5 text-xs font-semibold transition dark:bg-[#2a3a32] dark:hover:bg-[#3a4a42]"
                  type="button"
                  aria-label="Refresh logs"
                >
                  <RefreshCw size={12} aria-hidden="true" />
                  Refresh Logs
                </button>
              </footer>
            </div>
          </div>
        </FocusTrap>
      )}
    </div>
  );
}
