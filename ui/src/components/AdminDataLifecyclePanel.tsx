import { useCallback, useEffect, useState } from "react";
import { Archive, Database, Download, RefreshCw, RotateCcw, ShieldAlert } from "lucide-react";
import { errorMessage } from "../apiError";
import { openAuthenticatedResource } from "../authenticatedResource";
import { useFormat, useI18n } from "../i18n";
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
  const { formatNumber } = useFormat();
  const { t, tf } = useI18n();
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
      setLoadError(err instanceof Error ? err.message : t("lifecycle.load_failed"));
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
      setStatus(tf("lifecycle.saved", { days: formatNumber(Math.max(1, Number(retentionDays) || 1)), state: autoPurge ? t("lifecycle.on") : t("lifecycle.off") }));
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : t("lifecycle.save_failed"));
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
      setStatus(tf("lifecycle.purged", { count: formatNumber(result.purged_records ?? 0), tenant: tenantId }));
      setConfirmPurge(false);
      await load();
    } catch (err) {
      setConfirmPurge(false);
      setError(err instanceof Error ? err.message : t("lifecycle.purge_failed"));
    } finally {
      setPurging(false);
    }
  };

  const exportTenantData = async () => {
    setStatus("");
    setError("");
    try {
      await openAuthenticatedResource("/api/tenant/data-export", "application/json");
      setStatus(tf("lifecycle.export_opened", { tenant: tenantId }));
    } catch (err) {
      setError(err instanceof Error ? err.message : t("lifecycle.export_failed"));
    }
  };

  const exportROPA = async () => {
    setStatus("");
    setError("");
    try {
      await openAuthenticatedResource("/api/tenant/ropa", "application/json");
      setStatus(tf("lifecycle.ropa_opened", { tenant: tenantId }));
    } catch (err) {
      setError(err instanceof Error ? err.message : t("lifecycle.ropa_failed"));
    }
  };

  const exportAuditPack = async () => {
    setStatus("");
    setError("");
    try {
      await openAuthenticatedResource("/api/audit-pack", "application/json");
      setStatus(tf("lifecycle.audit_opened", { tenant: tenantId }));
    } catch (err) {
      setError(err instanceof Error ? err.message : t("lifecycle.audit_failed"));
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
    setStatus(tf(tenantAction === "archive" ? "lifecycle.tenant_archived" : "lifecycle.tenant_restored", { tenant: tenantId }));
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
      setError(err instanceof Error ? err.message : t(tenantAction === "archive" ? "lifecycle.archive_failed" : "lifecycle.restore_failed"));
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
      setStepUpError(err instanceof Error ? err.message : t("lifecycle.stepup_failed"));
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
            {t("lifecycle.title")}
          </h3>
          <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">
            {tf("lifecycle.description", { tenant: tenantId })}
          </p>
        </div>
        <button type="button" className={buttonClass} onClick={() => void load()} disabled={loading}>
          <RefreshCw size={13} aria-hidden="true" />
          {t("lifecycle.refresh")}
        </button>
      </div>

      {loadError && <div role="alert" className="mt-2 rounded border border-[#efd2c8] bg-[#fff4ee] px-3 py-2 text-xs text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">{loadError}</div>}
      {error && <div role="alert" className="mt-2 rounded border border-[#efd2c8] bg-[#fff4ee] px-3 py-2 text-xs text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">{error}</div>}
      {status && <div role="status" className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">{status}</div>}

      {loading ? (
        <p className="mt-3 text-xs text-[#697469] dark:text-[#8fa991]">{t("lifecycle.loading")}</p>
      ) : (
        <div className="mt-3 space-y-4 text-xs">
          <div className={`flex items-start gap-2 rounded border px-3 py-2 ${
            legalHold
              ? "border-[#f0d8a8] bg-[#fff8e8] text-[#725600] dark:border-[#5a4720] dark:bg-[#2b2413] dark:text-[#fbbf24]"
              : "border-[#dfe5dc] bg-[#f7f8f5] text-[#4d594f] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#a8bbab]"
          }`}>
            <ShieldAlert size={15} aria-hidden="true" className="mt-0.5 shrink-0" />
            <div>
              <p className="font-semibold">{legalHold ? t("lifecycle.legal_hold_active") : t("lifecycle.no_legal_hold")}</p>
              <p className="mt-0.5">
                {legalHold
                  ? tf("lifecycle.reason", { reason: legalHoldReason || t("lifecycle.reason_not_recorded") })
                  : t("lifecycle.no_hold_body")}
              </p>
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <label className="flex flex-col gap-1">
              <span className="font-medium">{t("lifecycle.retention_days")}</span>
              <input
                aria-label={t("lifecycle.retention_days")}
                type="number"
                min={1}
                max={3650}
                value={retentionDays}
                onChange={event => setRetentionDays(Number(event.target.value))}
                className={inputClass}
              />
              <span className="text-[11px] text-[#697469] dark:text-[#8fa991]">
                {t("lifecycle.retention_help")}
              </span>
            </label>
            <label className="flex items-start gap-2 pt-5">
              <input aria-label={t("lifecycle.auto_purge_aria")} type="checkbox" checked={autoPurge} onChange={event => setAutoPurge(event.target.checked)} />
              <span>{t("lifecycle.auto_purge_label")}</span>
            </label>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button type="button" className={primaryClass} disabled={saving} onClick={() => void saveRetention()}>
              {saving ? t("lifecycle.saving") : t("lifecycle.save")}
            </button>
            {!confirmPurge ? (
              <button type="button" className={buttonClass} disabled={purging || legalHold} onClick={() => setConfirmPurge(true)}>
                {t("lifecycle.purge_now")}
              </button>
            ) : (
              <>
                <button type="button" className="inline-flex h-8 items-center gap-1.5 rounded bg-[#8b2d16] px-3 text-xs font-medium text-white disabled:opacity-50" disabled={purging} onClick={() => void purgeExpired()}>
                  {purging ? t("lifecycle.purging") : tf("lifecycle.confirm_purge", { tenant: tenantId })}
                </button>
                <button type="button" className={buttonClass} disabled={purging} onClick={() => setConfirmPurge(false)}>{t("action.cancel")}</button>
              </>
            )}
            {legalHold && <span className="text-[11px] text-[#725600] dark:text-[#fbbf24]">{t("lifecycle.purge_disabled_hold")}</span>}
          </div>
          {confirmPurge && (
            <p role="alert" className="rounded border border-[#f0d8a8] bg-[#fff8e8] px-3 py-2 text-[11px] text-[#725600] dark:border-[#5a4720] dark:bg-[#2b2413] dark:text-[#fbbf24]">
              {tf("lifecycle.confirm_purge_warning", { tenant: tenantId })}
            </p>
          )}

          <div className="border-t border-[#edf1ea] pt-3 dark:border-[#22302a]">
            <p className="font-medium">{tf("lifecycle.tenant_lifecycle", { status: tenantStatus || t("lifecycle.status_unknown") })}</p>
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <button type="button" className={buttonClass} onClick={() => void exportTenantData()}>
                <Download size={13} aria-hidden="true" />
                {t("lifecycle.export_dsar")}
              </button>
              <button type="button" className={buttonClass} onClick={() => void exportROPA()}>
                <Download size={13} aria-hidden="true" />
                {t("lifecycle.download_ropa")}
              </button>
              <button type="button" className={buttonClass} onClick={() => void exportAuditPack()}>
                <Download size={13} aria-hidden="true" />
                {t("lifecycle.download_audit_pack")}
              </button>
              {tenantStatus !== "purged" && (
                tenantStatus === "archived" ? (
                  <button type="button" className={buttonClass} onClick={() => { setTenantAction("restore"); setConfirmTenantInput(""); }}>
                    <RotateCcw size={13} aria-hidden="true" />
                    {t("lifecycle.restore_tenant")}
                  </button>
                ) : (
                  <button type="button" className={buttonClass} onClick={() => { setTenantAction("archive"); setConfirmTenantInput(""); }}>
                    <Archive size={13} aria-hidden="true" />
                    {t("lifecycle.archive_tenant")}
                  </button>
                )
              )}
            </div>
            {tenantAction && (
              <div className="mt-2 rounded border border-[#dfe5dc] bg-[#f7f8f5] p-3 dark:border-[#2a3a30] dark:bg-[#0d1210]">
                <p className="text-[11px] text-[#4d594f] dark:text-[#a8bbab]">
                  {tf("lifecycle.confirm_tenant_body", { tenant: tenantId, action: tenantAction === "archive" ? t("lifecycle.action_archive") : t("lifecycle.action_restore") })}
                </p>
                <div className="mt-2 flex flex-wrap items-center gap-2">
                  <input
                    aria-label={t("lifecycle.confirm_tenant_aria")}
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
                    {tenantActionBusy ? t("lifecycle.applying") : tenantAction === "archive" ? t("lifecycle.confirm_archive") : t("lifecycle.confirm_restore")}
                  </button>
                  <button
                    type="button"
                    className={buttonClass}
                    disabled={tenantActionBusy || stepUpBusy}
                    onClick={() => { setTenantAction(null); setStepUpPending(null); setStepUpError(""); }}
                  >
                    {t("action.cancel")}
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
            <p className="font-medium">{t("lifecycle.backup_heading")}</p>
            <p className="mt-1 text-[11px] text-[#697469] dark:text-[#8fa991]">
              {t("lifecycle.backup_help")}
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
