import { useMemo } from "react";
import { Eye } from "lucide-react";
import type { Asset, ComponentRecord } from "../hooks/useApi";
import { useFormat, useI18n } from "../i18n";
import type { LocaleFormatters } from "../i18n/format";

interface HonestCoverageProps {
  assets: Asset[];
  components: ComponentRecord[];
}

function freshness(
  unixSeconds: number,
  formatRelativeTime: LocaleFormatters["formatRelativeTime"],
  neverLabel: string,
): { label: string; stale: boolean } {
  if (!unixSeconds) return { label: neverLabel, stale: true };
  const ageMs = Date.now() - unixSeconds * 1000;
  const days = ageMs / 86_400_000;
  if (days >= 1) {
    return { label: formatRelativeTime(-Math.round(days), "day", { style: "narrow", numeric: "always" }), stale: days > 7 };
  }
  const hours = ageMs / 3_600_000;
  if (hours >= 1) {
    return { label: formatRelativeTime(-Math.round(hours), "hour", { style: "narrow", numeric: "always" }), stale: false };
  }
  return {
    label: formatRelativeTime(-Math.max(1, Math.round(ageMs / 60_000)), "minute", { style: "narrow", numeric: "always" }),
    stale: false,
  };
}

/**
 * Per-host coverage panel (PROJECT-REVIEW.md rec 6 / RESEARCH.md §4.2): shows
 * what evidence each host actually produced, when it was last collected, and is
 * explicit that absence of a finding is NOT proof of absence. Never implies 100%
 * coverage. Derived entirely from data already on the client (assets + CBOM
 * components), so it works on every platform with no extra endpoint.
 */
export function HonestCoverage({ assets, components }: HonestCoverageProps) {
  const { formatNumber, formatRelativeTime } = useFormat();
  const { t } = useI18n();
  const rows = useMemo(() => {
    return assets.map((asset) => {
      const hostComponents = components.filter((c) => c.host_uuid === asset.host_uuid);
      const sources = Array.from(new Set(hostComponents.map((c) => c.component_type).filter(Boolean))).sort();
      const lastScanUnix = hostComponents.reduce((max, c) => Math.max(max, c.scan_finished_unix || 0), 0);
      const fileLastScan = asset.last_scan_finished ? Math.floor(new Date(asset.last_scan_finished).getTime() / 1000) : 0;
      return {
        hostUuid: asset.host_uuid,
        hostname: asset.hostname || asset.host_uuid,
        filesScanned: asset.total_files_scanned || 0,
        evidenceCount: hostComponents.length,
        sources,
        fresh: freshness(Math.max(lastScanUnix, fileLastScan), formatRelativeTime, t("coverage.never")),
        scanned: hostComponents.length > 0 || (asset.total_files_scanned || 0) > 0,
      };
    });
  }, [assets, components, formatRelativeTime, t]);

  return (
    <section className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]">
      <div className="mb-3 flex items-center justify-between">
        <h2 className="text-base font-semibold dark:text-[#e8ede9]">{t("coverage.title")}</h2>
        <Eye size={18} className="text-[#2f6fed]" aria-hidden="true" />
      </div>
      <p className="mb-3 text-xs text-[#697469] dark:text-[#8fa991]">
        {t("coverage.note_before")} <strong>{t("coverage.note_strong")}</strong> {t("coverage.note_after")}
      </p>
      {rows.length === 0 ? (
        <div className="rounded border border-dashed border-[#dfe5dc] p-3 text-xs text-[#697469] dark:border-[#2a3a30] dark:text-[#8fa991]">
          {t("coverage.no_agents")}
        </div>
      ) : (
        <div className="max-h-80 overflow-auto">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 z-10 bg-white dark:bg-[#1a2620]">
              <tr className="border-b border-[#dfe5dc] dark:border-[#2a3a30] text-[#697469] dark:text-[#8fa991]">
                <th scope="col" className="p-2">{t("coverage.host")}</th>
                <th scope="col" className="p-2">{t("coverage.freshness")}</th>
                <th scope="col" className="p-2">{t("coverage.files_scanned")}</th>
                <th scope="col" className="p-2">{t("coverage.evidence_items")}</th>
                <th scope="col" className="p-2">{t("coverage.sensor_classes")}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.hostUuid} className="border-b border-[#edf1ea] dark:border-[#2a3a30]">
                  <td className="p-2"><strong>{row.hostname}</strong></td>
                  <td className="p-2">
                    {row.scanned ? (
                      <span className={row.fresh.stale ? "text-[#d33f49] font-semibold" : ""}>
                        {row.fresh.label}{row.fresh.stale ? ` ${t("coverage.stale")}` : ""}
                      </span>
                    ) : (
                      <span className="text-[#d33f49] font-semibold">{t("coverage.not_scanned")}</span>
                    )}
                  </td>
                  <td className="p-2">{formatNumber(row.filesScanned)}</td>
                  <td className="p-2">{formatNumber(row.evidenceCount)}</td>
                  <td className="p-2">
                    {row.sources.length > 0 ? (
                      <div className="flex flex-wrap gap-1">
                        {row.sources.map((s) => (
                          <span key={s} className="rounded bg-[#edf1ea] px-1.5 py-0.5 font-mono text-[10px] dark:bg-[#22302a]">{s}</span>
                        ))}
                      </div>
                    ) : (
                      <span className="text-[#697469] dark:text-[#8fa991]">{t("coverage.none")}</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
