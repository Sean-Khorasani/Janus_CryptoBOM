import { useFormat, useI18n } from "../i18n";
import { useCallback, useEffect, useState, type FormEvent } from "react";

type Department = {
  department_id: string;
  parent_id?: string;
  code: string;
  name: string;
  description?: string;
  manager?: string;
  cost_center?: string;
  depth?: number;
  path?: string;
  created_by?: string;
  updated_by?: string;
  created_at: string;
  updated_at: string;
};

type DepartmentRollup = {
  department_id: string;
  direct_assets: number;
  total_assets: number;
  total_open_findings: number;
  total_critical_findings: number;
  total_high_findings: number;
};

type UnassignedRollup = {
  assets: number;
  open_findings: number;
};

function authHeaders(extra: Record<string, string> = {}) {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

function role() {
  return localStorage.getItem("janus_role") || "";
}

function descendantIDs(list: Department[], id: string) {
  const ids = new Set<string>([id]);
  let changed = true;
  while (changed) {
    changed = false;
    for (const dept of list) {
      if (dept.parent_id && ids.has(dept.parent_id) && !ids.has(dept.department_id)) {
        ids.add(dept.department_id);
        changed = true;
      }
    }
  }
  return ids;
}

export function DepartmentsPanel() {
  const { formatNumber } = useFormat();
  const { t, tf } = useI18n();
  const [departments, setDepartments] = useState<Department[]>([]);
  const [code, setCode] = useState("");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [manager, setManager] = useState("");
  const [costCenter, setCostCenter] = useState("");
  const [parentID, setParentID] = useState("");
  const [editingID, setEditingID] = useState("");
  const [loading, setLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [pendingDelete, setPendingDelete] = useState("");
  const [rollups, setRollups] = useState<Record<string, DepartmentRollup>>({});
  const [unassigned, setUnassigned] = useState<UnassignedRollup | null>(null);
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const canManage = ["admin", "dev-admin"].includes(role());

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/departments", { headers: authHeaders() });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const rows = await res.json();
      setDepartments(Array.isArray(rows) ? rows : []);
    } catch {
      setDepartments([]);
    } finally {
      setLoading(false);
    }
  }, []);

  const loadRollup = useCallback(async () => {
    try {
      const res = await fetch("/api/org/rollup", { headers: authHeaders() });
      if (!res.ok) return;
      const data = await res.json() as { departments?: DepartmentRollup[]; unassigned?: UnassignedRollup };
      if (!Array.isArray(data?.departments)) return;
      const next: Record<string, DepartmentRollup> = {};
      for (const item of data.departments) next[item.department_id] = item;
      setRollups(next);
      setUnassigned(data.unassigned && typeof data.unassigned.assets === "number" ? data.unassigned : null);
    } catch {
      // Rollup counts are optional; the hierarchy table still renders.
    }
  }, []);

  useEffect(() => { void load(); void loadRollup(); }, [load, loadRollup]);

  const resetForm = () => {
    setCode("");
    setName("");
    setDescription("");
    setManager("");
    setCostCenter("");
    setParentID("");
    setEditingID("");
  };

  const saveDepartment = async (event: FormEvent) => {
    event.preventDefault();
    setStatus("");
    setError("");
    if (!code.trim()) {
      setError(t("departments.required_code"));
      return;
    }
    if (!name.trim()) {
      setError(t("departments.required_name"));
      return;
    }
    setSubmitting(true);
    try {
      const url = editingID ? `/api/departments/${encodeURIComponent(editingID)}` : "/api/departments";
      const res = await fetch(url, {
        method: editingID ? "PUT" : "POST",
        headers: authHeaders({ "content-type": "application/json" }),
        body: JSON.stringify({
          code: code.trim().toLowerCase(),
          name: name.trim(),
          description: description.trim(),
          manager: manager.trim(),
          cost_center: costCenter.trim(),
          parent_id: parentID,
        }),
      });
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          const body = await res.json() as { error?: string };
          if (body?.error) detail = body.error;
        } catch { /* keep status */ }
        setError(tf("departments.save_failed", { detail }));
        return;
      }
      const saved = await res.json() as Department;
      setStatus(tf(editingID ? "departments.updated" : "departments.created", { name: saved.name }));
      resetForm();
      await load();
      await loadRollup();
    } catch (err) {
      setError(tf("departments.save_failed", { detail: err instanceof Error ? err.message : t("common.request_failed") }));
    } finally {
      setSubmitting(false);
    }
  };

  const startEdit = (department: Department) => {
    setStatus("");
    setError("");
    setEditingID(department.department_id);
    setCode(department.code);
    setName(department.name);
    setDescription(department.description || "");
    setManager(department.manager || "");
    setCostCenter(department.cost_center || "");
    setParentID(department.parent_id || "");
  };

  const removeDepartment = async (department: Department) => {
    setStatus("");
    setError("");
    setPendingDelete(department.department_id);
    try {
      const res = await fetch(`/api/departments/${encodeURIComponent(department.department_id)}`, {
        method: "DELETE",
        headers: authHeaders(),
      });
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          const body = await res.json() as { error?: string };
          if (body?.error) detail = body.error;
        } catch { /* keep status */ }
        setError(tf("departments.delete_failed", { detail }));
        return;
      }
      setDepartments(prev => prev.filter(item => item.department_id !== department.department_id));
      if (editingID === department.department_id) resetForm();
      setStatus(tf("departments.deleted", { name: department.name }));
      void loadRollup();
    } catch (err) {
      setError(tf("departments.delete_failed", { detail: err instanceof Error ? err.message : t("common.request_failed") }));
    } finally {
      setPendingDelete("");
    }
  };

  const excludedParents = editingID ? descendantIDs(departments, editingID) : new Set<string>();
  const parentOptions = departments.filter(dept => !excludedParents.has(dept.department_id));

  return (
    <section className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]" aria-labelledby="departments-title" data-testid="departments-panel">
      <div className="mb-4">
        <h2 id="departments-title" className="text-base font-semibold dark:text-[#e8ede9]">{t("departments.title")}</h2>
        <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">
          {t("departments.description")}
        </p>
      </div>

      {status && <p role="status" className="mb-3 rounded border border-[#cfe3d4] bg-[#eef7f0] px-3 py-2 text-xs text-[#287243] dark:border-[#2f6638] dark:bg-[#16281e] dark:text-[#4ade80]">{status}</p>}
      {error && <p role="alert" className="mb-3 rounded border border-[#efb7a5] bg-[#fff4ee] px-3 py-2 text-xs text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">{error}</p>}
      {unassigned && (
        <p className="mb-3 text-xs text-[#4d594f] dark:text-[#a8bbab]" data-testid="departments-unassigned">
          {tf("departments.unassigned", { assets: formatNumber(unassigned.assets), findings: formatNumber(unassigned.open_findings) })}
        </p>
      )}

      {canManage ? (
        <form onSubmit={(event) => void saveDepartment(event)} className="mb-4 grid gap-3 rounded border border-[#edf1ea] p-3 text-xs dark:border-[#2a3a30] md:grid-cols-3" aria-label={t("departments.form_aria")}>
          <label>
            {t("departments.code")}
            <input aria-label={t("departments.code_aria")} required maxLength={32} value={code} onChange={event => setCode(event.target.value)} placeholder="platform" className="mt-1 w-full rounded border border-[#dfe5dc] p-2 font-mono dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label>
            {t("departments.name")}
            <input aria-label={t("departments.name_aria")} required maxLength={120} value={name} onChange={event => setName(event.target.value)} placeholder="Platform Engineering" className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label>
            {t("departments.parent")}
            <select aria-label={t("departments.parent_aria")} value={parentID} onChange={event => setParentID(event.target.value)} className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]">
              <option value="">{t("departments.no_parent")}</option>
              {parentOptions.map(dept => (
                <option key={dept.department_id} value={dept.department_id}>{dept.path || dept.name} ({dept.code})</option>
              ))}
            </select>
          </label>
          <label>
            {t("departments.manager")}
            <input aria-label={t("departments.manager_aria")} maxLength={120} value={manager} onChange={event => setManager(event.target.value)} placeholder="alice" className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label>
            {t("departments.cost_center")}
            <input aria-label={t("departments.cost_center_aria")} maxLength={64} value={costCenter} onChange={event => setCostCenter(event.target.value)} placeholder="CC-100" className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <label>
            {t("departments.description_label")}
            <input aria-label={t("departments.description_aria")} maxLength={500} value={description} onChange={event => setDescription(event.target.value)} className="mt-1 w-full rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]" />
          </label>
          <div className="flex flex-wrap items-center gap-2 md:col-span-3">
            <button type="submit" disabled={submitting} className="rounded bg-[#17211c] px-3 py-2 font-semibold text-white disabled:opacity-50 dark:bg-[#2a3a32]">
              {submitting ? t("departments.saving") : editingID ? t("departments.update") : t("departments.create")}
            </button>
            {editingID && (
              <button type="button" onClick={resetForm} className="rounded border border-[#dfe5dc] px-3 py-2 font-medium text-[#4d594f] dark:border-[#2a3a30] dark:text-[#a8bbab]">
                {t("departments.cancel_edit")}
              </button>
            )}
            {editingID && <span className="text-[11px] text-[#697469] dark:text-[#8fa991]">{tf("departments.editing", { id: editingID })}</span>}
          </div>
        </form>
      ) : (
        <p className="mb-4 rounded border border-[#edf1ea] p-3 text-xs text-[#697469] dark:border-[#2a3a30] dark:text-[#8fa991]">
          {t("departments.role_required")}
        </p>
      )}

      <div className="overflow-x-auto">
        <table aria-label={t("departments.table_aria")} className="w-full min-w-[900px] text-left text-xs">
          <thead>
            <tr className="border-b border-[#dfe5dc] dark:border-[#2a3a30]">
              <th className="p-2">{t("departments.col_department")}</th><th className="p-2">{t("departments.col_code")}</th><th className="p-2">{t("departments.col_path")}</th><th className="p-2">{t("departments.col_manager")}</th><th className="p-2">{t("departments.col_cost_center")}</th><th className="p-2">{t("departments.col_assets")}</th><th className="p-2">{t("departments.col_findings")}</th><th className="p-2">{t("departments.col_description")}</th>
              {canManage && <th className="p-2">{t("departments.col_actions")}</th>}
            </tr>
          </thead>
          <tbody>
            {departments.length === 0 ? (
              <tr><td colSpan={canManage ? 9 : 8} className="p-3 text-center text-[#697469] dark:text-[#8fa991]">{loading ? t("departments.loading") : t("departments.empty")}</td></tr>
            ) : departments.map(dept => {
              const rollup = rollups[dept.department_id];
              return (
              <tr key={dept.department_id} className="border-b border-[#edf1ea] dark:border-[#2a3a30]" data-testid={`department-${dept.department_id}`}>
                <td className="p-2">
                  <span className="font-medium dark:text-[#e8ede9]" style={{ paddingLeft: `${(dept.depth || 0) * 16}px` }}>
                    {(dept.depth || 0) > 0 ? "↳ " : ""}{dept.name}
                  </span>
                </td>
                <td className="p-2 font-mono">{dept.code}</td>
                <td className="p-2">{dept.path || dept.name}</td>
                <td className="p-2">{dept.manager || "-"}</td>
                <td className="p-2">{dept.cost_center || "-"}</td>
                <td className="p-2" data-testid={`department-assets-${dept.department_id}`}>{rollup ? `${formatNumber(rollup.direct_assets)} / ${formatNumber(rollup.total_assets)}` : "-"}</td>
                <td className="p-2" data-testid={`department-findings-${dept.department_id}`} title={rollup ? tf("departments.findings_title", { critical: formatNumber(rollup.total_critical_findings), high: formatNumber(rollup.total_high_findings) }) : undefined}>{rollup ? formatNumber(rollup.total_open_findings) : "-"}</td>
                <td className="p-2 max-w-64">{dept.description || "-"}</td>
                {canManage && (
                  <td className="p-2">
                    <div className="flex gap-1.5">
                      <button type="button" onClick={() => startEdit(dept)} aria-label={tf("departments.edit_aria", { name: dept.name })} className="rounded border border-[#dfe5dc] px-2 py-1 font-medium dark:border-[#2a3a30]">
                        {t("departments.edit")}
                      </button>
                      <button
                        type="button"
                        disabled={pendingDelete === dept.department_id}
                        onClick={() => void removeDepartment(dept)}
                        aria-label={tf("departments.delete_aria", { name: dept.name })}
                        className="rounded border border-[#dfe5dc] px-2 py-1 text-[#b42318] disabled:opacity-50 dark:border-[#2a3a30] dark:text-[#f87171]"
                      >
                        {pendingDelete === dept.department_id ? t("departments.deleting") : t("departments.delete")}
                      </button>
                    </div>
                  </td>
                )}
              </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}
