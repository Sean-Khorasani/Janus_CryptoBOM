import { useCallback, useEffect, useState } from "react";
import { useFormat, useI18n } from "../i18n";

type TenantDataKey = {
  tenant_id: string;
  key_id: string;
  status: string;
  created_by?: string;
  created_at: string;
  retired_at?: string;
};

type TenantDataKeyStatus = {
  tenant_id: string;
  active_key_id: string;
  active_key_created_at?: string;
  key_count: number;
  ciphertext_formats?: string[];
  keys?: TenantDataKey[];
};

type RotateResponse = {
  tenant_id: string;
  rotated: boolean;
  active_key_id: string;
  previous_key_id?: string;
  error?: string;
};

function authHeaders(extra: Record<string, string> = {}) {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

function role() {
  return localStorage.getItem("janus_role") || "";
}


export function TenantDataKeyPanel() {
  const { formatDateTime: formatTime, formatNumber } = useFormat();
  const { t, tf } = useI18n();
  const isAdmin = ["admin", "dev-admin"].includes(role());
  const [status, setStatus] = useState<TenantDataKeyStatus | null>(null);
  const [loading, setLoading] = useState(false);
  const [rotating, setRotating] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    if (!isAdmin) {
      setStatus(null);
      return;
    }
    setLoading(true);
    setError("");
    try {
      const res = await fetch("/api/admin/tenant-key", { headers: authHeaders() });
      const body = await res.json().catch(() => ({})) as TenantDataKeyStatus & { error?: string };
      if (!res.ok) throw new Error(body.error || `HTTP ${res.status}`);
      setStatus(body);
    } catch (err) {
      setError(tf("tenant_key.status_unavailable", { detail: err instanceof Error ? err.message : t("common.request_failed") }));
      setStatus(null);
    } finally {
      setLoading(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    void load();
  }, [load]);

  const rotate = async () => {
    setNotice("");
    setError("");
    setRotating(true);
    try {
      const res = await fetch("/api/admin/tenant-key/rotate", { method: "POST", headers: authHeaders() });
      const body = await res.json().catch(() => ({})) as RotateResponse;
      if (!res.ok) throw new Error(body.error || `HTTP ${res.status}`);
      const previous = body.previous_key_id ? tf("tenant_key.previous_retained", { key: body.previous_key_id }) : "";
      setNotice(tf("tenant_key.rotated", { key: body.active_key_id }) + previous);
      setConfirming(false);
      await load();
    } catch (err) {
      setError(tf("tenant_key.rotate_failed", { detail: err instanceof Error ? err.message : t("common.request_failed") }));
    } finally {
      setRotating(false);
    }
  };

  const keys = status?.keys || [];

  return (
    <section
      aria-labelledby="tenant-data-key-title"
      className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]"
      data-testid="tenant-data-key-panel"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 id="tenant-data-key-title" className="text-base font-semibold dark:text-[#e8ede9]">
            {t("tenant_key.title")}
          </h2>
          <p className="mt-0.5 text-xs text-[#4d594f] dark:text-[#a8bbab]">
            {t("tenant_key.description")}
          </p>
        </div>
        {isAdmin && (
          <button
            type="button"
            onClick={() => void load()}
            disabled={loading}
            className="rounded border border-[#dfe5dc] px-2.5 py-1 text-xs font-medium disabled:opacity-50 dark:border-[#2a3a30]"
          >
            {t("tenant_key.refresh")}
          </button>
        )}
      </div>

      {!isAdmin ? (
        <p className="mt-3 rounded border border-[#f0d8a8] bg-[#fff8e8] px-3 py-2 text-xs text-[#6b4e0a] dark:border-[#5a4720] dark:bg-[#2b2413] dark:text-[#fbbf24]">
          {t("tenant_key.admin_required")}
        </p>
      ) : (
        <>
          {error && <div role="alert" className="mt-3 rounded border border-[#efb7a5] bg-[#fff4ee] px-3 py-2 text-xs text-[#8b2d16] dark:text-[#f87171]">{error}</div>}
          {notice && <div role="status" className="mt-3 rounded bg-[#edf1ea] px-3 py-2 text-xs text-[#287243] dark:bg-[#16281e] dark:text-[#4ade80]">{notice}</div>}
          {confirming && (
            <div role="alertdialog" aria-label={t("tenant_key.confirm_aria")} className="mt-3 rounded border border-[#f0d8a8] bg-[#fff8e8] p-3 text-xs dark:border-[#5a4720] dark:bg-[#2b2413]">
              <p className="text-[#6b4e0a] dark:text-[#fbbf24]">
                {t("tenant_key.confirm_body")}
              </p>
              <div className="mt-2 flex gap-2">
                <button
                  type="button"
                  disabled={rotating}
                  onClick={() => void rotate()}
                  className="rounded bg-[#8b2d16] px-2.5 py-1 font-semibold text-white disabled:opacity-50"
                >
                  {rotating ? t("tenant_key.rotating") : t("tenant_key.confirm_rotate")}
                </button>
                <button
                  type="button"
                  disabled={rotating}
                  onClick={() => setConfirming(false)}
                  className="rounded border border-[#dfe5dc] px-2.5 py-1 font-medium disabled:opacity-50 dark:border-[#2a3a30]"
                >
                  {t("action.cancel")}
                </button>
              </div>
            </div>
          )}
          <div className="mt-3 flex flex-wrap items-center gap-3 text-xs">
            <span className="text-[#4d594f] dark:text-[#a8bbab]">
              {t("tenant_key.active_key")} <span className="font-mono" data-testid="tenant-data-key-active">{status?.active_key_id || t("coverage.none")}</span>
            </span>
            {status?.active_key_created_at && (
              <span className="text-[#4d594f] dark:text-[#a8bbab]">{tf("tenant_key.created_at", { date: formatTime(status.active_key_created_at) })}</span>
            )}
            <span className="text-[#4d594f] dark:text-[#a8bbab]">{tf("tenant_key.keys_count", { count: formatNumber(status?.key_count ?? 0) })}</span>
            {!confirming && (
              <button
                type="button"
                disabled={loading || rotating}
                onClick={() => {
                  setNotice("");
                  setError("");
                  setConfirming(true);
                }}
                className="ml-auto rounded bg-[#17211c] px-2.5 py-1 font-semibold text-white disabled:opacity-50 dark:bg-[#2a3a32]"
              >
                {t("tenant_key.rotate")}
              </button>
            )}
          </div>
          <div className="mt-2 overflow-x-auto">
            <table aria-label={t("tenant_key.table_aria")} className="w-full text-left text-xs">
              <thead className="text-[#4d594f] dark:text-[#a8bbab]">
                <tr>
                  <th className="py-1 pr-3">{t("tenant_key.col_key")}</th>
                  <th className="py-1 pr-3">{t("label.status")}</th>
                  <th className="py-1 pr-3">{t("label.created")}</th>
                  <th className="py-1 pr-3">{t("baselines.table_created_by")}</th>
                  <th className="py-1 pr-3">{t("tenant_key.col_retired")}</th>
                </tr>
              </thead>
              <tbody>
                {loading ? (
                  <tr><td colSpan={5} className="py-2 text-[#697469]">{t("tenant_key.loading")}</td></tr>
                ) : keys.length === 0 ? (
                  <tr><td colSpan={5} className="py-2 text-[#697469]">{t("tenant_key.empty")}</td></tr>
                ) : keys.map(key => (
                  <tr key={key.key_id} className="border-t border-[#edf1ea] dark:border-[#22302a]" data-testid={`tenant-data-key-${key.key_id}`}>
                    <td className="py-1 pr-3 font-mono text-[11px]">{key.key_id}</td>
                    <td className="py-1 pr-3">{t(`tenant_key.status_${key.status}`, key.status)}</td>
                    <td className="py-1 pr-3">{formatTime(key.created_at)}</td>
                    <td className="py-1 pr-3">{key.created_by || "-"}</td>
                    <td className="py-1 pr-3">{formatTime(key.retired_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </section>
  );
}
