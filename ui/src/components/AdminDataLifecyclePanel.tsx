import { useCallback, useEffect, useState } from "react";
import { Archive, Database, Download, RefreshCw, RotateCcw, ShieldAlert } from "lucide-react";
import { errorMessage } from "../apiError";
import { openAuthenticatedResource } from "../authenticatedResource";
import { isStepUpRequiredResponse, requestStepUpToken } from "../stepUp";
import { StepUpForm } from "./StepUpForm";

type RetentionPolicy = {
  policy_key?: string;
  tenant_id?: string;
  retention_days: number;
  auto_purge: boolean;
  updated_at?: string;
};

type TenantSettings = {
  legal_hold: boolean;
  legal_hold_reason?: string;
  updated_by?: string;
};

type Tenant = { tenant_id: string; name?: string; status: string };

function authHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

function currentTenant(): string {
  try {
    const token = localStorage.getItem("janus_token");
    if (!token) return "default";
    const payload = JSON.parse(atob(token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")));
    return typeof payload.tenant === "string" && payload.tenant ? payload.tenant : "default";
  } catch {
    return "default";
  }
}

const cardClass = "rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]";
const inputClass = "h-8 rounded border border-[#dfe5dc] bg-white px-2 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]";
const buttonClass = "inline-flex h-8 items-center gap-1.5 rounded border border-[#dfe5dc] bg-white px-3 text-xs font-medium hover:bg-[#edf1ea] disabled:opacity-50 dark:border-[#2a3a30] dark:bg-[#1a2620] dark:hover:bg-[#22302a]";
const primaryClass = "inline-flex h-8 items-center gap-1.5 rounded bg-[#17211c] px-3 text-xs font-medium text-white hover:bg-[#25342c] disabled:opacity-50 dark:bg-[#2a3a32]";

export function AdminDataLifecyclePanel({ onTenantsChanged }: { onTenantsChanged?: () => void }) {
  const tenantId = currentTenant();
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [retentionDays, setRetentionDays] = useState(90);
  const [autoPurge, setAutoPurge] = useState(true);
  const [legalHold, setLegalHold] = useState(false);
  const [legalHoldReason, setLegalHoldReason] = useState("");
  const [tenantStatus, setTenantStatus] = useState("");
  const [saving, setSaving] = useState(false);
  const [purging, setPurging] = useState(false);
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const [confirmPurge, setConfirmPurge] = useState(false);
  const [tenantAction, setTenantAction] = useState<"archive" | "restore" | null>(null);
  const [confirmTenantInput, setConfirmTenantInput] = useState("");
  const [tenantActionBusy, setTenantActionBusy] = useState(false);
  const [stepUpPending, setStepUpPending] = useState<{ endpoint: string; body: string } | null>(null);
  const [stepUpBusy, setStepUpBusy] = useState(false);
  const [stepUpError, setStepUpError] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setLoadError("");
    try {
      const [retentionRes, settingsRes, tenantsRes] = await Promise.all([
        fetch("/api/retention", { headers: authHeaders() }),
        fetch("/api/tenant/settings", { headers: authHeaders() }),
        fetch("/api/tenants", { headers: authHeaders() }),
      ]);
      if (!retentionRes.ok) throw new Error(await errorMessage(retentionRes));
      if (!settingsRes.ok) throw new Error(await errorMessage(settingsRes));
      const retention = (await retentionRes.json()) as RetentionPolicy;
      const settings = (await settingsRes.json()) as TenantSettings;
      setRetentionDays(retention.retention_days ?? 90);
      setAutoPurge(Boolean(retention.auto_purge));
      setLegalHold(Boolean(settings.legal_hold));
      setLegalHoldReason(settings.legal_hold_reason || "");
      if (tenantsRes.ok) {
        const tenants = (await tenantsRes.json()) as Tenant[];
        const current = Array.isArray(tenants) ? tenants.find(item => item.tenant_id === tenantId) : undefined;
        setTenantStatus(current?.status || "");
      }
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : "Could not load lifecycle settings");
    } finally {
      setLoading(false);
    }
  }, [tenantId]);

  useEffect(() => {
    void load();
  }, [load]);

  const saveRetention = async () => {
    setSaving(true);
    setStatus("");
    setError("");
    try {
      const response = await fetch("/api/retention", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          retention_days: Math.max(1, Number(retentionDays) || 1),
          auto_purge: autoPurge,
        }),
      });
      if (!response.ok) throw new Error(await errorMessage(response));
      setStatus(`Retention policy saved (${Math.max(1, Number(retentionDays) || 1)} days, auto-purge ${autoPurge ? "on" : "off"})`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save retention policy");
    } finally {
      setSaving(false);
    }
  };

  const purgeExpired = async () => {
    setPurging(true);
    setStatus("");
    setError("");
    try {
      const response = await fetch("/api/retention", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          retention_days: Math.max(1, Number(retentionDays) || 1),
          auto_purge: autoPurge,
          trigger_purge: true,
        }),
      });
      if (!response.ok) throw new Error(await errorMessage(response));
      const result = (await response.json()) as { purged_records?: number };
      setStatus(`Purged ${result.purged_records ?? 0} expired records for tenant ${tenantId}`);
      setConfirmPurge(false);
      await load();
    } catch (err) {
      setConfirmPurge(false);
      setError(err instanceof Error ? err.message : "Purge failed");
    } finally {
      setPurging(false);
    }
  };

  const exportTenantData = async () => {
    setStatus("");
    setError("");
    try {
      await openAuthenticatedResource("/api/tenant/data-export", "application/json");
      setStatus(`Tenant data export opened for ${tenantId}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Tenant data export failed");
    }
  };

  const exportROPA = async () => {
    setStatus("");
    setError("");
    try {
      await openAuthenticatedResource("/api/tenant/ropa", "application/json");
      setStatus(`ROPA record opened for ${tenantId}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "ROPA export failed");
    }
  };

  const exportAuditPack = async () => {
    setStatus("");
    setError("");
    try {
      await openAuthenticatedResource("/api/audit-pack", "application/json");
      setStatus(`Audit pack opened for ${tenantId}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Audit pack export failed");
    }
  };

  const executeTenantAction = (endpoint: string, body: string, stepUpToken = "") =>
    fetch(`${endpoint}?confirm=${encodeURIComponent(tenantId)}`, {
      method: "POST",
      headers: authHeaders({
        "Content-Type": "application/json",
        ...(stepUpToken ? { "X-Janus-Step-Up": stepUpToken } : {}),
      }),
      body,
    });

  const completeTenantAction = async (response: Response) => {
    if (!response.ok) throw new Error(await errorMessage(response));
    setStatus(`Tenant ${tenantId} ${tenantAction === "archive" ? "archived" : "restored"}`);
    setTenantAction(null);
    setConfirmTenantInput("");
    setStepUpPending(null);
    setStepUpError("");
    await load();
    onTenantsChanged?.();
  };

  const runTenantAction = async () => {
    if (!tenantAction || confirmTenantInput !== tenantId) return;
    setTenantActionBusy(true);
    setStatus("");
    setError("");
    setStepUpError("");
    try {
      const endpoint = tenantAction === "archive" ? "/api/tenant/archive" : "/api/tenant/restore";
      const body = JSON.stringify({ confirm: tenantId });
      const response = await executeTenantAction(endpoint, body);
      if (await isStepUpRequiredResponse(response)) {
        setStepUpPending({ endpoint, body });
        return;
      }
      await completeTenantAction(response);
    } catch (err) {
      setError(err instanceof Error ? err.message : `Tenant ${tenantAction} failed`);
    } finally {
      setTenantActionBusy(false);
    }
  };

  const confirmTenantStepUp = async (password: string, code: string) => {
    if (!stepUpPending || !tenantAction) return;
    setStepUpBusy(true);
    setStepUpError("");
    try {
      const { token } = await requestStepUpToken(password, code);
      const response = await executeTenantAction(stepUpPending.endpoint, stepUpPending.body, token);
      await completeTenantAction(response);
    } catch (err) {
      setStepUpError(err instanceof Error ? err.message : "Step-up failed");
    } finally {
      setStepUpBusy(false);
    }
  };

  return (
    <div className={cardClass} aria-labelledby="admin-lifecycle-heading">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h3 id="admin-lifecycle-heading" className="flex items-center gap-2 text-sm font-semibold dark:text-[#e8ede9]">
            <Database size={15} aria-hidden="true" />
            Data lifecycle, retention and backup
          </h3>
          <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">
            Tenant retention policy, manual purge, legal hold visibility, DSAR export and archive/restore for <span className="font-mono">{tenantId}</span>.
          </p>
        </div>
        <button type="button" className={buttonClass} onClick={() => void load()} disabled={loading}>
          <RefreshCw size={13} aria-hidden="true" />
          Refresh
        </button>
      </div>

      {loadError && <div role="alert" className="mt-2 rounded border border-[#efd2c8] bg-[#fff4ee] px-3 py-2 text-xs text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">{loadError}</div>}
      {error && <div role="alert" className="mt-2 rounded border border-[#efd2c8] bg-[#fff4ee] px-3 py-2 text-xs text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">{error}</div>}
      {status && <div role="status" className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">{status}</div>}

      {loading ? (
        <p className="mt-3 text-xs text-[#697469] dark:text-[#8fa991]">Loading lifecycle settings...</p>
      ) : (
        <div className="mt-3 space-y-4 text-xs">
          <div className={`flex items-start gap-2 rounded border px-3 py-2 ${
            legalHold
              ? "border-[#f0d8a8] bg-[#fff8e8] text-[#725600] dark:border-[#5a4720] dark:bg-[#2b2413] dark:text-[#fbbf24]"
              : "border-[#dfe5dc] bg-[#f7f8f5] text-[#4d594f] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#a8bbab]"
          }`}>
            <ShieldAlert size={15} aria-hidden="true" className="mt-0.5 shrink-0" />
            <div>
              <p className="font-semibold">{legalHold ? "Legal hold active" : "No legal hold"}</p>
              <p className="mt-0.5">
                {legalHold
                  ? `Reason: ${legalHoldReason || "not recorded"}. Retention purges and DSAR purge are blocked. Release legal hold in Fleet Command Tenant Settings.`
                  : "Retention purges and DSAR purge are allowed. Enable legal hold in Fleet Command Tenant Settings when preservation is required."}
              </p>
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <label className="flex flex-col gap-1">
              <span className="font-medium">Retention days</span>
              <input
                aria-label="Retention days"
                type="number"
                min={1}
                max={3650}
                value={retentionDays}
                onChange={event => setRetentionDays(Number(event.target.value))}
                className={inputClass}
              />
              <span className="text-[11px] text-[#697469] dark:text-[#8fa991]">
                Telemetry payloads, progress events and diagnostics older than this are purged per tenant; audit logs are append-only and never purged.
              </span>
            </label>
            <label className="flex items-start gap-2 pt-5">
              <input aria-label="Auto-purge retention" type="checkbox" checked={autoPurge} onChange={event => setAutoPurge(event.target.checked)} />
              <span>Run hourly auto-purge for this tenant</span>
            </label>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button type="button" className={primaryClass} disabled={saving} onClick={() => void saveRetention()}>
              {saving ? "Saving..." : "Save retention"}
            </button>
            {!confirmPurge ? (
              <button type="button" className={buttonClass} disabled={purging || legalHold} onClick={() => setConfirmPurge(true)}>
                Purge expired data now
              </button>
            ) : (
              <>
                <button type="button" className="inline-flex h-8 items-center gap-1.5 rounded bg-[#8b2d16] px-3 text-xs font-medium text-white disabled:opacity-50" disabled={purging} onClick={() => void purgeExpired()}>
                  {purging ? "Purging..." : `Confirm purge for ${tenantId}`}
                </button>
                <button type="button" className={buttonClass} disabled={purging} onClick={() => setConfirmPurge(false)}>Cancel</button>
              </>
            )}
            {legalHold && <span className="text-[11px] text-[#725600] dark:text-[#fbbf24]">Purge disabled while legal hold is active.</span>}
          </div>
          {confirmPurge && (
            <p role="alert" className="rounded border border-[#f0d8a8] bg-[#fff8e8] px-3 py-2 text-[11px] text-[#725600] dark:border-[#5a4720] dark:bg-[#2b2413] dark:text-[#fbbf24]">
              This permanently deletes expired telemetry, progress and diagnostics for tenant {tenantId}. Audit logs are retained.
            </p>
          )}

          <div className="border-t border-[#edf1ea] pt-3 dark:border-[#22302a]">
            <p className="font-medium">Tenant lifecycle (status: {tenantStatus || "unknown"})</p>
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <button type="button" className={buttonClass} onClick={() => void exportTenantData()}>
                <Download size={13} aria-hidden="true" />
                Export tenant data (DSAR)
              </button>
              <button type="button" className={buttonClass} onClick={() => void exportROPA()}>
                <Download size={13} aria-hidden="true" />
                Download ROPA record
              </button>
              <button type="button" className={buttonClass} onClick={() => void exportAuditPack()}>
                <Download size={13} aria-hidden="true" />
                Download audit pack
              </button>
              {tenantStatus !== "purged" && (
                tenantStatus === "archived" ? (
                  <button type="button" className={buttonClass} onClick={() => { setTenantAction("restore"); setConfirmTenantInput(""); }}>
                    <RotateCcw size={13} aria-hidden="true" />
                    Restore tenant
                  </button>
                ) : (
                  <button type="button" className={buttonClass} onClick={() => { setTenantAction("archive"); setConfirmTenantInput(""); }}>
                    <Archive size={13} aria-hidden="true" />
                    Archive tenant
                  </button>
                )
              )}
            </div>
            {tenantAction && (
              <div className="mt-2 rounded border border-[#dfe5dc] bg-[#f7f8f5] p-3 dark:border-[#2a3a30] dark:bg-[#0d1210]">
                <p className="text-[11px] text-[#4d594f] dark:text-[#a8bbab]">
                  Type <span className="font-mono">{tenantId}</span> to confirm tenant {tenantAction}. Archived tenants are blocked from API/login until restored; DSAR export remains allowed.
                </p>
                <div className="mt-2 flex flex-wrap items-center gap-2">
                  <input
                    aria-label="Confirm tenant id"
                    className={inputClass}
                    value={confirmTenantInput}
                    onChange={event => setConfirmTenantInput(event.target.value)}
                    placeholder={tenantId}
                  />
                  <button
                    type="button"
                    className={primaryClass}
                    disabled={tenantActionBusy || confirmTenantInput !== tenantId}
                    onClick={() => void runTenantAction()}
                  >
                    {tenantActionBusy ? "Applying..." : tenantAction === "archive" ? "Confirm archive" : "Confirm restore"}
                  </button>
                  <button
                    type="button"
                    className={buttonClass}
                    disabled={tenantActionBusy || stepUpBusy}
                    onClick={() => { setTenantAction(null); setStepUpPending(null); setStepUpError(""); }}
                  >
                    Cancel
                  </button>
                </div>
                {stepUpPending && (
                  <StepUpForm
                    busy={stepUpBusy}
                    error={stepUpError}
                    onSubmit={confirmTenantStepUp}
                    onCancel={() => { setStepUpPending(null); setStepUpError(""); }}
                  />
                )}
              </div>
            )}
          </div>

          <div className="border-t border-[#edf1ea] pt-3 dark:border-[#22302a]">
            <p className="font-medium">PostgreSQL backup and restore</p>
            <p className="mt-1 text-[11px] text-[#697469] dark:text-[#8fa991]">
              Take a backup before upgrades and verify a restore drill on a disposable database:
            </p>
            <pre className="mt-2 overflow-x-auto rounded border border-[#dfe5dc] bg-[#f7f8f5] p-2 font-mono text-[11px] dark:border-[#2a3a30] dark:bg-[#0d1210]">
{`scripts/backup-postgres.sh /secure/backups
scripts/restore-postgres.sh <dump> --force`}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}
