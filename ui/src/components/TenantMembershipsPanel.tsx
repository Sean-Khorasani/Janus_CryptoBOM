import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useFormat, useI18n } from "../i18n";

type TenantMembership = {
  username: string;
  tenant_id: string;
  role: string;
  created_by?: string;
  created_at: string;
  updated_at: string;
};

const ROLE_OPTIONS = ["viewer", "operator", "admin"];

function authHeaders(extra: Record<string, string> = {}) {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

function role() {
  return localStorage.getItem("janus_role") || "";
}

export function TenantMembershipsPanel() {
  const { formatDateTime } = useFormat();
  const { t, tf } = useI18n();
  const isAdmin = ["admin", "dev-admin"].includes(role());
  const [memberships, setMemberships] = useState<TenantMembership[]>([]);
  const [username, setUsername] = useState("");
  const [grantRole, setGrantRole] = useState("operator");
  const [loading, setLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [pendingUpdate, setPendingUpdate] = useState("");
  const [pendingRevoke, setPendingRevoke] = useState("");
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    if (!isAdmin) {
      setMemberships([]);
      return;
    }
    setLoading(true);
    try {
      const res = await fetch("/api/admin/tenant-memberships", { headers: authHeaders() });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const rows = await res.json();
      setMemberships(Array.isArray(rows) ? rows : []);
    } catch {
      setMemberships([]);
    } finally {
      setLoading(false);
    }
  }, [isAdmin]);

  useEffect(() => { void load(); }, [load]);

  const errorDetail = async (res: Response) => {
    try {
      const body = await res.json() as { error?: string };
      if (body?.error) return body.error;
    } catch { /* keep status */ }
    return `HTTP ${res.status}`;
  };

  const grantMembership = async (event: FormEvent) => {
    event.preventDefault();
    setStatus("");
    setError("");
    if (!username.trim()) {
      setError(t("memberships.username_required"));
      return;
    }
    setSubmitting(true);
    try {
      const res = await fetch("/api/admin/tenant-memberships", {
        method: "POST",
        headers: authHeaders({ "content-type": "application/json" }),
        body: JSON.stringify({ username: username.trim(), role: grantRole }),
      });
      if (!res.ok) {
        setError(tf("memberships.grant_failed", { detail: await errorDetail(res) }));
        return;
      }
      const saved = await res.json() as TenantMembership;
      setStatus(res.status === 201 ? tf("memberships.granted", { username: saved.username, role: saved.role }) : tf("memberships.updated", { username: saved.username, role: saved.role }));
      setUsername("");
      setGrantRole("operator");
      await load();
    } catch (err) {
      setError(tf("memberships.grant_failed", { detail: err instanceof Error ? err.message : t("common.request_failed") }));
    } finally {
      setSubmitting(false);
    }
  };

  const updateRole = async (membership: TenantMembership, nextRole: string) => {
    setStatus("");
    setError("");
    setPendingUpdate(membership.username);
    try {
      const res = await fetch(`/api/admin/tenant-memberships/${encodeURIComponent(membership.username)}`, {
        method: "PUT",
        headers: authHeaders({ "content-type": "application/json" }),
        body: JSON.stringify({ role: nextRole }),
      });
      if (!res.ok) {
        setError(tf("memberships.update_failed", { detail: await errorDetail(res) }));
        return;
      }
      const saved = await res.json() as TenantMembership;
      setMemberships(prev => prev.map(item => item.username === saved.username ? saved : item));
      setStatus(tf("memberships.updated", { username: saved.username, role: saved.role }));
    } catch (err) {
      setError(tf("memberships.update_failed", { detail: err instanceof Error ? err.message : t("common.request_failed") }));
    } finally {
      setPendingUpdate("");
    }
  };

  const revokeMembership = async (membership: TenantMembership) => {
    setStatus("");
    setError("");
    setPendingRevoke(membership.username);
    try {
      const res = await fetch(`/api/admin/tenant-memberships/${encodeURIComponent(membership.username)}`, {
        method: "DELETE",
        headers: authHeaders(),
      });
      if (!res.ok) {
        setError(tf("memberships.revoke_failed", { detail: await errorDetail(res) }));
        return;
      }
      setMemberships(prev => prev.filter(item => item.username !== membership.username));
      setStatus(tf("memberships.revoked", { username: membership.username }));
    } catch (err) {
      setError(tf("memberships.revoke_failed", { detail: err instanceof Error ? err.message : t("common.request_failed") }));
    } finally {
      setPendingRevoke("");
    }
  };

  return (
    <section className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]" aria-labelledby="tenant-memberships-title" data-testid="tenant-memberships">
      <div className="mb-4">
        <h2 id="tenant-memberships-title" className="text-base font-semibold dark:text-[#e8ede9]">{t("memberships.title")}</h2>
        <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">
          {t("memberships.description")}
        </p>
      </div>

      {!isAdmin ? (
        <p className="rounded border border-[#edf1ea] p-3 text-xs text-[#697469] dark:border-[#2a3a30] dark:text-[#8fa991]">
          {t("memberships.admin_required")}
        </p>
      ) : (
        <>
          {status && <p role="status" className="mb-3 rounded border border-[#cfe3d4] bg-[#eef7f0] px-3 py-2 text-xs text-[#287243] dark:border-[#2f6638] dark:bg-[#16281e] dark:text-[#4ade80]">{status}</p>}
          {error && <p role="alert" className="mb-3 rounded border border-[#efb7a5] bg-[#fff4ee] px-3 py-2 text-xs text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">{error}</p>}

          <form onSubmit={event => void grantMembership(event)} className="mb-4 grid gap-3 rounded border border-[#edf1ea] p-3 text-xs dark:border-[#2a3a30] md:grid-cols-3" aria-label={t("memberships.form_aria")}>
            <label>
              {t("memberships.username_label")}
              <input aria-label={t("memberships.username_aria")} required maxLength={128} value={username} onChange={event => setUsername(event.target.value)} placeholder="carol" className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
            </label>
            <label>
              {t("memberships.role_label")}
              <select aria-label={t("memberships.role_aria")} value={grantRole} onChange={event => setGrantRole(event.target.value)} className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]">
                {ROLE_OPTIONS.map(option => <option key={option} value={option}>{option}</option>)}
              </select>
            </label>
            <div className="flex items-end">
              <button type="submit" disabled={submitting} className="rounded bg-[#17211c] px-3 py-2 font-semibold text-white disabled:opacity-50 dark:bg-[#2a3a32]">
                {submitting ? t("memberships.granting") : t("memberships.grant")}
              </button>
            </div>
          </form>

          <div className="overflow-x-auto">
            <table aria-label={t("memberships.table_aria")} className="w-full min-w-[760px] text-left text-xs">
              <thead>
                <tr className="border-b border-[#dfe5dc] dark:border-[#2a3a30]">
                  <th className="p-2">{t("memberships.col_username")}</th><th className="p-2">{t("memberships.col_role")}</th><th className="p-2">{t("memberships.col_granted_by")}</th><th className="p-2">{t("memberships.col_updated")}</th><th className="p-2">{t("memberships.col_actions")}</th>
                </tr>
              </thead>
              <tbody>
                {memberships.length === 0 ? (
                  <tr><td colSpan={5} className="p-3 text-center text-[#697469] dark:text-[#8fa991]">{loading ? t("memberships.loading") : t("memberships.empty")}</td></tr>
                ) : memberships.map(membership => (
                  <tr key={membership.username} className="border-b border-[#edf1ea] dark:border-[#2a3a30]" data-testid={`membership-${membership.username}`}>
                    <td className="p-2 font-mono dark:text-[#e8ede9]">{membership.username}</td>
                    <td className="p-2">
                      <select
                        aria-label={tf("memberships.role_aria_row", { username: membership.username })}
                        value={membership.role}
                        disabled={pendingUpdate === membership.username || pendingRevoke === membership.username}
                        onChange={event => void updateRole(membership, event.target.value)}
                        className="rounded border border-[#dfe5dc] px-2 py-1 dark:border-[#2a3a30] dark:bg-[#0d1210]"
                      >
                        {ROLE_OPTIONS.map(option => <option key={option} value={option}>{option}</option>)}
                      </select>
                    </td>
                    <td className="p-2">{membership.created_by || "-"}</td>
                    <td className="p-2 whitespace-nowrap">{formatDateTime(membership.updated_at)}</td>
                    <td className="p-2">
                      <button
                        type="button"
                        disabled={pendingRevoke === membership.username || pendingUpdate === membership.username}
                        onClick={() => void revokeMembership(membership)}
                        aria-label={tf("memberships.revoke_aria", { username: membership.username })}
                        className="rounded border border-[#dfe5dc] px-2 py-1 text-[#b42318] disabled:opacity-50 dark:border-[#2a3a30] dark:text-[#f87171]"
                      >
                        {pendingRevoke === membership.username ? t("memberships.revoking") : t("memberships.revoke")}
                      </button>
                    </td>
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
