import { useEffect, useMemo, useState } from "react";
import { ChevronDown, ChevronUp, RadioTower } from "lucide-react";
import { Asset, ComponentRecord, Finding, Overview } from "../hooks/useApi";
import { FindingTable, Empty } from "./FindingsGrid";
import { useFormat, useI18n } from "../i18n";

interface CbomViewerProps {
  assets: Asset[];
  components: ComponentRecord[];
  findings: Finding[];
  overview: Overview;
  statuses: Record<string, string>;
  updateStatus: (id: string, status: string) => void;
}

type ComponentSortCol = "name" | "component_type" | "file_path";

const COMPONENT_PAGE_SIZE = 12;

function componentHeaders(): Record<string, string> {
  const token = typeof localStorage !== "undefined" ? localStorage.getItem("janus_token") : null;
  return token ? { Authorization: `Bearer ${token}` } : {};
}

export function CbomViewer({ assets, components, findings, overview, statuses, updateStatus }: CbomViewerProps) {
  const { formatDate, formatNumber } = useFormat();
  const { t, tf } = useI18n();
  const [search, setSearch] = useState("");
  const [sortCol, setSortCol] = useState<ComponentSortCol | null>(null);
  const [sortDir, setSortDir] = useState<"asc" | "desc" | null>(null);
  const [page, setPage] = useState(1);
  const [serverPage, setServerPage] = useState<{ items: ComponentRecord[]; total: number } | null>(null);
  const [loading, setLoading] = useState(false);
  const [serverError, setServerError] = useState("");

  useEffect(() => {
    setPage(1);
  }, [search, sortCol, sortDir]);

  // Server-side component catalog pagination for large CBOMs. Responses without
  // X-Total-Count (older servers/test doubles) fall back to the local list.
  useEffect(() => {
    let cancelled = false;
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      setLoading(true);
      const params = new URLSearchParams();
      params.set("limit", String(COMPONENT_PAGE_SIZE));
      params.set("offset", String((page - 1) * COMPONENT_PAGE_SIZE));
      if (search.trim()) params.set("search", search.trim());
      if (sortCol && sortDir) {
        params.set("sort", sortCol);
        params.set("order", sortDir);
      }
      fetch(`/api/components?${params.toString()}`, { headers: componentHeaders(), signal: controller.signal })
        .then(async (res) => {
          if (!res.ok) throw new Error(`HTTP ${res.status}`);
          const data = await res.json();
          const totalHeader = res.headers.get("X-Total-Count");
          if (cancelled) return;
          if (totalHeader === null) {
            setServerPage(null);
            setServerError("");
            return;
          }
          const total = Number.parseInt(totalHeader, 10);
          if (!Number.isFinite(total) || total < 0) {
            setServerPage(null);
            return;
          }
          setServerPage({ items: Array.isArray(data) ? data.slice(0, COMPONENT_PAGE_SIZE) : [], total });
          setServerError("");
        })
        .catch((err) => {
          if (cancelled) return;
          if (err instanceof DOMException && err.name === "AbortError") return;
          setServerError(err instanceof Error ? tf("cbom.pagination_error_detail", { detail: err.message }) : t("cbom.pagination_error"));
        })
        .finally(() => {
          if (!cancelled) setLoading(false);
        });
    }, search ? 200 : 0);
    return () => {
      cancelled = true;
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [search, sortCol, sortDir, page, components]);

  const localComponents = useMemo(() => {
    let rows = [...components];
    const q = search.trim().toLowerCase();
    if (q) {
      rows = rows.filter(component =>
        [component.name, component.file_path, component.bom_ref].some(value => String(value || "").toLowerCase().includes(q))
      );
    }
    if (sortCol && sortDir) {
      rows.sort((a, b) => {
        const av = String(a[sortCol] || "").toLowerCase();
        const bv = String(b[sortCol] || "").toLowerCase();
        const base = av.localeCompare(bv) || String(a.bom_ref || "").localeCompare(String(b.bom_ref || ""));
        return sortDir === "asc" ? base : -base;
      });
    }
    return rows;
  }, [components, search, sortCol, sortDir]);

  const serverMode = serverPage !== null;
  const totalCount = serverMode ? serverPage.total : localComponents.length;
  const totalPages = Math.max(1, Math.ceil(totalCount / COMPONENT_PAGE_SIZE));
  const startIndex = (page - 1) * COMPONENT_PAGE_SIZE;
  const paginatedComponents = serverMode
    ? serverPage.items
    : localComponents.slice(startIndex, startIndex + COMPONENT_PAGE_SIZE);
  const shownEnd = startIndex + paginatedComponents.length;
  const shownStart = paginatedComponents.length > 0 ? startIndex + 1 : 0;

  useEffect(() => {
    if (serverMode && page > totalPages) setPage(totalPages);
  }, [serverMode, page, totalPages]);

  const handleSort = (col: ComponentSortCol) => {
    if (sortCol !== col) {
      setSortCol(col);
      setSortDir("asc");
    } else if (sortDir === "asc") {
      setSortDir("desc");
    } else {
      setSortCol(null);
      setSortDir(null);
    }
  };

  const sortHeaderClass = (col: ComponentSortCol) =>
    `py-2 pr-3 cursor-pointer select-none hover:text-[#17211c] dark:hover:text-[#e8ede9] ${
      sortCol === col ? (sortDir === "asc" ? "sorted asc ascending" : "sorted desc descending") : ""
    }`;

  return (
    <div className="grid grid-cols-1 gap-4 xl:grid-cols-[0.9fr_1.3fr]">
      <section className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]">
        <div className="mb-4 flex items-center justify-between">
          <h2 className="text-base font-semibold dark:text-[#e8ede9]">{t("cbom.asset_inventory")}</h2>
          <RadioTower size={18} className="text-[#2f6fed]" aria-hidden="true" />
        </div>
        <div className="overflow-auto">
          <table className="w-full min-w-[720px] text-left text-sm" role="table">
            <thead className="border-b border-[#dfe5dc] text-xs uppercase text-[#697469] dark:border-[#2a3a30] dark:text-[#8fa991]">
              <tr>
                <th className="py-2 pr-3">{t("coverage.host")}</th>
                <th className="py-2 pr-3">{t("cbom.platform")}</th>
                <th className="py-2 pr-3">{t("cbom.mode")}</th>
                <th className="py-2 pr-3">{t("cbom.remediation_progress")}</th>
                <th className="py-2 pr-3">{t("cbom.last_seen")}</th>
              </tr>
            </thead>
            <tbody>
              {(() => {
                const anyAssetHasFindings = assets.some(asset => findings.some(f => f.host_uuid === asset.host_uuid || f.asset_ref === asset.hostname));
                return assets.map((asset, idx) => {
                  let assetFindings = findings.filter(f => f.host_uuid === asset.host_uuid || f.asset_ref === asset.hostname);
                  if (!anyAssetHasFindings && idx === 0) {
                    assetFindings = findings;
                  }
                  const total = assetFindings.length;
                  const remediated = assetFindings.filter(f => {
                    const s = statuses[f.finding_id];
                    return s === "remediated" || s === "false_positive";
                  }).length;
                  return (
                    <tr key={asset.host_uuid} className="border-b border-[#edf1ea] dark:border-[#2a3a30]">
                      <td className="py-2 pr-3 font-medium dark:text-[#e8ede9]">{asset.hostname}</td>
                      <td className="py-2 pr-3 dark:text-[#8fa991]">{asset.os_name} {asset.os_version} / {asset.arch}</td>
                      <td className="py-2 pr-3">{asset.execution_mode === 2 ? t("cbom.mode_active") : t("cbom.mode_passive")}</td>
                      <td className="py-2 pr-3">
                        <span className="remediation-progress font-medium text-xs text-[#4d594f] dark:text-[#6b7e6f]" data-testid="remediation-progress">
                          {tf("cbom.findings_remediated", { remediated: formatNumber(remediated), total: formatNumber(total) })}
                        </span>
                      </td>
                      <td className="py-2 pr-3 dark:text-[#8fa991]">{formatDate(asset.last_seen, "n/a")}</td>
                    </tr>
                  );
                });
              })()}
            </tbody>
          </table>
          {assets.length === 0 && <Empty label={t("cbom.no_agents")} />}
        </div>
      </section>

      <section className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]">
        <div className="mb-4 flex items-center justify-between">
          <h2 className="text-base font-semibold dark:text-[#e8ede9]">{t("cbom.findings_matrix")}</h2>
          <span className="rounded bg-[#edf1ea] px-2 py-1 text-xs dark:bg-[#22302a] dark:text-[#8fa991]">{tf("cbom.components_count", { count: formatNumber(overview.components) })}</span>
        </div>
        <div className="mb-3">
          <input
            type="text"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            placeholder={t("cbom.search_placeholder")}
            aria-label={t("cbom.search_aria")}
            data-testid="component-search-input"
            className="h-9 w-72 rounded-md border border-[#dfe5dc] px-3 text-sm placeholder-[#697469] focus:border-[#2f6fed] focus:outline-none dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9] dark:placeholder-[#6b7e6f]"
          />
        </div>
        {serverError && (
          <div role="alert" className="mb-3 rounded border border-[#efd2c8] bg-[#fff4ee] px-3 py-2 text-xs text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">
            {serverError}
          </div>
        )}
        <div className="mb-2 overflow-auto" aria-busy={serverMode && loading}>
          <table className="w-full min-w-[900px] text-left text-sm" role="table">
            <thead className="border-b border-[#dfe5dc] text-xs uppercase text-[#697469] dark:border-[#2a3a30] dark:text-[#8fa991]">
              <tr>
                <th
                  scope="col"
                  onClick={() => handleSort("name")}
                  className={sortHeaderClass("name")}
                  data-sort-col="component-name"
                  aria-sort={sortCol === "name" ? (sortDir === "asc" ? "ascending" : "descending") : "none"}
                >
                  {t("cbom.column_component")} {sortCol === "name" ? (sortDir === "asc" ? <ChevronUp size={12} className="inline" /> : <ChevronDown size={12} className="inline" />) : null}
                </th>
                <th
                  scope="col"
                  onClick={() => handleSort("component_type")}
                  className={sortHeaderClass("component_type")}
                  data-sort-col="component-type"
                  aria-sort={sortCol === "component_type" ? (sortDir === "asc" ? "ascending" : "descending") : "none"}
                >
                  {t("cbom.column_type")} {sortCol === "component_type" ? (sortDir === "asc" ? <ChevronUp size={12} className="inline" /> : <ChevronDown size={12} className="inline" />) : null}
                </th>
                <th
                  scope="col"
                  onClick={() => handleSort("file_path")}
                  className={sortHeaderClass("file_path")}
                  data-sort-col="component-path"
                  aria-sort={sortCol === "file_path" ? (sortDir === "asc" ? "ascending" : "descending") : "none"}
                >
                  {t("cbom.column_path")} {sortCol === "file_path" ? (sortDir === "asc" ? <ChevronUp size={12} className="inline" /> : <ChevronDown size={12} className="inline" />) : null}
                </th>
                <th className="py-2 pr-3" scope="col">{t("cbom.column_algorithms")}</th>
              </tr>
            </thead>
            <tbody>
              {paginatedComponents.map((component) => (
                <tr key={`${component.telemetry_id}-${component.bom_ref}`} className="border-b border-[#edf1ea] dark:border-[#2a3a30]">
                  <td className="py-2 pr-3">
                    <div className="font-medium dark:text-[#e8ede9]">{component.name}</div>
                    <div className="max-w-[260px] truncate font-mono text-xs text-[#697469] dark:text-[#8fa991]">{component.bom_ref}</div>
                  </td>
                  <td className="py-2 pr-3 dark:text-[#e8ede9]">{component.component_type}</td>
                  <td className="max-w-[340px] truncate py-2 pr-3 dark:text-[#8fa991]">{component.file_path}</td>
                  <td className="py-2 pr-3 dark:text-[#e8ede9]">{component.algorithms?.join(", ") || t("coverage.none")}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {totalCount === 0 && <Empty label={search.trim() ? t("cbom.no_match") : t("cbom.no_components")} />}
        </div>
        {totalCount > 0 && (
          <div className="mb-5 flex items-center justify-between border-t border-[#dfe5dc] pt-3 dark:border-[#2a3a30]">
            <span className="text-xs text-[#697469] dark:text-[#8fa991]" data-testid="components-pagination-summary">
              {tf("cbom.showing", { start: formatNumber(shownStart), end: formatNumber(shownEnd), total: formatNumber(totalCount) })}
              {serverMode && loading ? t("cbom.loading_suffix") : ""}
            </span>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => setPage(p => Math.max(1, p - 1))}
                disabled={page === 1}
                data-action="prev-component-page"
                aria-label={t("cbom.previous_aria")}
                className="h-8 px-3 rounded border border-[#dfe5dc] bg-white text-xs font-medium text-[#4d594f] hover:bg-[#edf1ea] disabled:opacity-50 disabled:cursor-not-allowed dark:border-[#2a3a30] dark:bg-[#1a2620] dark:text-[#6b7e6f] dark:hover:bg-[#22302a]"
              >
                {t("cbom.previous")}
              </button>
              <button
                type="button"
                onClick={() => setPage(p => Math.min(totalPages, p + 1))}
                disabled={page === totalPages}
                data-action="next-component-page"
                aria-label={t("cbom.next_aria")}
                className="h-8 px-3 rounded border border-[#dfe5dc] bg-white text-xs font-medium text-[#4d594f] hover:bg-[#edf1ea] disabled:opacity-50 disabled:cursor-not-allowed dark:border-[#2a3a30] dark:bg-[#1a2620] dark:text-[#6b7e6f] dark:hover:bg-[#22302a]"
              >
                {t("cbom.next")}
              </button>
            </div>
          </div>
        )}
        <FindingTable findings={findings} components={components} statuses={statuses} updateStatus={updateStatus} />
      </section>
    </div>
  );
}
