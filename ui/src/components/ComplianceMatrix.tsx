import { useFormat, useI18n } from "../i18n";
import { Asset, Finding } from "../hooks/useApi";

interface ComplianceMatrixProps {
  assets: Asset[];
  findings: Finding[];
  statuses: Record<string, string>;
}

export function ComplianceMatrix({ assets, findings, statuses }: ComplianceMatrixProps) {
  const { formatPercentValue } = useFormat();
  const { t } = useI18n();
  const categories = ["JANUS-PQC", "JANUS-NET", "JANUS-CLASSICAL"];

  // Returns "pass" | "fail" | "unknown"
  const getCellStatus = (asset: Asset, category: string): "pass" | "fail" | "unknown" => {
    const assetFindings = findings.filter(
      (f) => f.host_uuid === asset.host_uuid || f.asset_ref === asset.hostname
    );
    const categoryFindings = assetFindings.filter((f) =>
      f.policy_rule_id.startsWith(category)
    );
    if (categoryFindings.length === 0) return "pass";
    const openFindings = categoryFindings.filter((f) => {
      const s = statuses[f.finding_id];
      return s !== "remediated" && s !== "false_positive" && s !== "accepted_risk";
    });
    return openFindings.length === 0 ? "pass" : "fail";
  };

  const getOverallScore = (asset: Asset) => {
    const statList = categories.map((cat) => getCellStatus(asset, cat));
    const known = statList.filter((s) => s !== "unknown");
    if (known.length === 0) return null; // no data
    const passCount = known.filter((s) => s === "pass").length;
    return Math.round((passCount / known.length) * 100);
  };

  const fleetRates = categories.map((cat) => {
    const known = assets.filter((a) => getCellStatus(a, cat) !== "unknown");
    if (known.length === 0) return null;
    const passing = known.filter((a) => getCellStatus(a, cat) === "pass").length;
    return Math.round((passing / known.length) * 100);
  });

  const fleetOverall = (() => {
    const scores = assets.map(getOverallScore).filter((s) => s !== null) as number[];
    if (scores.length === 0) return null;
    return Math.round(scores.reduce((a, b) => a + b, 0) / scores.length);
  })();

  return (
    <div className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]">
      <div className="mb-4">
        <h2 className="text-base font-semibold dark:text-[#e8ede9]">{t("compliance.matrix_title")}</h2>
        <p className="text-xs text-[#697469] mt-0.5 dark:text-[#8fa991]">
          {t("compliance.matrix_description")}
        </p>
      </div>
      <div className="overflow-auto">
        <table
          className="compliance compliance-matrix w-full min-w-[720px] text-left text-sm"
          data-testid="compliance-matrix"
          role="table"
        >
          <thead className="border-b border-[#dfe5dc] text-xs uppercase text-[#697469] dark:border-[#2a3a30] dark:text-[#8fa991]">
            <tr>
              <th className="py-2 pr-3">{t("coverage.host")}</th>
              {categories.map((cat) => (
                <th key={cat} className="py-2 pr-3">{cat}</th>
              ))}
              <th className="py-2 pr-3">{t("compliance.overall")}</th>
            </tr>
          </thead>
          <tbody>
            {assets.map((asset) => {
              const score = getOverallScore(asset);
              return (
                <tr
                  key={asset.host_uuid}
                  className="border-b border-[#edf1ea] hover:bg-[#edf1ea]/40 transition-colors dark:border-[#2a3a30] dark:hover:bg-[#22302a]/40"
                >
                  <td className="py-2 pr-3 font-medium dark:text-[#e8ede9]">{asset.hostname}</td>
                  {categories.map((cat) => {
                    const st = getCellStatus(asset, cat);
                    return (
                      <td
                        key={cat}
                        className={`py-2 pr-3 font-bold ${
                          st === "pass" ? "cell-pass text-green-600 dark:text-green-400" :
                          st === "fail" ? "cell-fail text-red-600 dark:text-red-400" :
                          "cell-unknown text-[#697469] dark:text-[#8fa991]"
                        }`}
                        data-status={st}
                        aria-label={st === "pass" ? t("compliance.pass") : st === "fail" ? t("compliance.fail") : t("compliance.unknown")}
                      >
                        {st === "pass" ? "✓" : st === "fail" ? "✗" : "—"}
                      </td>
                    );
                  })}
                  <td
                    className="asset-compliance-score py-2 pr-3 font-semibold dark:text-[#e8ede9]"
                    data-testid="compliance-score"
                  >
                    {score !== null ? formatPercentValue(score, { maximumFractionDigits: 0 }) : "—"}
                  </td>
                </tr>
              );
            })}

            {assets.length > 0 && (
              <tr className="font-semibold bg-[#f7f8f5] dark:bg-[#0d1210]">
                <td className="py-2 pr-3 dark:text-[#e8ede9]">{t("compliance.fleet_summary")}</td>
                {fleetRates.map((rate, idx) => (
                  <td key={idx} className="py-2 pr-3 text-xs uppercase tracking-wider text-[#4d594f] dark:text-[#6b7e6f]">
                    {rate !== null ? formatPercentValue(rate, { maximumFractionDigits: 0 }) : "—"}
                  </td>
                ))}
                <td className="py-2 pr-3 text-xs uppercase tracking-wider text-[#4d594f] dark:text-[#6b7e6f]">
                  {fleetOverall !== null ? formatPercentValue(fleetOverall, { maximumFractionDigits: 0 }) : "—"}
                </td>
              </tr>
            )}
          </tbody>
        </table>
        {assets.length === 0 && (
          <div className="py-8 text-center text-sm text-[#697469] dark:text-[#8fa991]">{t("compliance.no_assets")}</div>
        )}
      </div>
    </div>
  );
}
