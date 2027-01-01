import { useCallback, useEffect, useMemo, useState } from "react";
import { BarChart3, Camera, RefreshCw } from "lucide-react";
import { errorMessage } from "../apiError";
import type { Asset } from "../hooks/useApi";

type TrendPoint = {
  snapshot_id: number;
  captured_at: string;
  assets: number;
  components: number;
  findings: number;
  critical_findings: number;
  high_findings: number;
  medium_findings: number;
  low_findings: number;
  open_migrations: number;
  stalled_agents: number;
  readiness_score: number;
};

type TrendDelta = {
  assets: number;
  components: number;
  findings: number;
  critical_findings: number;
  high_findings: number;
  medium_findings: number;
  low_findings: number;
  open_migrations: number;
  stalled_agents: number;
  readiness_score: number;
};

type TrendsResponse = {
  tenant_id: string;
  days: number;
  points: TrendPoint[];
  deltas: TrendDelta | null;
};

type FindingSummary = {
  finding_id: string;
  severity: number;
  title: string;
  description: string;
  asset_ref: string;
  algorithm: string;
  policy_rule_id: string;
  confidence: number;
};

type ComponentSummary = {
  bom_ref: string;
  name: string;
  version: string;
  component_type?: string;
  file_path?: string;
  language?: string;
  reachable?: boolean;
};

type ScanDiff = {
  host_uuid: string;
  hostname?: string;
  from_scan: { scan_id: string; scan_started: string; scan_finished: string; finding_count: number; component_count: number };
  to_scan: { scan_id: string; scan_started: string; scan_finished: string; finding_count: number; component_count: number };
  components: {
    new: ComponentSummary[];
    removed: ComponentSummary[];
    changed: { key: string; name: string; file_path?: string; from?: ComponentSummary; to?: ComponentSummary }[];
    unchanged: number;
  };
  findings: {
    new: FindingSummary[];
    resolved: FindingSummary[];
    regressed: { key: string; from?: FindingSummary; to?: FindingSummary }[];
    persisting: number;
  };
};

function authHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

async function readError(response: Response): Promise<string> {
  const message = await errorMessage(response);
  return message || `Request failed (${response.status})`;
}

function signedDelta(value: number): string {
  if (!Number.isFinite(value)) return "0";
  return value > 0 ? `+${value}` : String(value);
}

function formatCaptured(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString();
}

export function AnalyticsPanel({ assets }: { assets: Asset[] }) {
  const [days, setDays] = useState(30);
  const [trends, setTrends] = useState<TrendsResponse | null>(null);
  const [trendsLoading, setTrendsLoading] = useState(true);
  const [trendsError, setTrendsError] = useState("");
  const [snapshotBusy, setSnapshotBusy] = useState(false);
  const [snapshotStatus, setSnapshotStatus] = useState("");
  const [snapshotError, setSnapshotError] = useState("");

  const [hostUUID, setHostUUID] = useState("");
  const [diff, setDiff] = useState<ScanDiff | null>(null);
  const [diffLoading, setDiffLoading] = useState(false);
  const [diffError, setDiffError] = useState("");

  useEffect(() => {
    if (!hostUUID && assets.length > 0) setHostUUID(assets[0].host_uuid);
  }, [assets, hostUUID]);

  const loadTrends = useCallback(async () => {
    setTrendsError("");
    setTrendsLoading(true);
    try {
      const response = await fetch(`/api/analytics/trends?days=${days}&limit=200`, { headers: authHeaders() });
      if (!response.ok) throw new Error(await readError(response));
      const data = (await response.json()) as TrendsResponse;
      setTrends(data);
    } catch (err) {
      setTrendsError(err instanceof Error ? err.message : "Could not load posture trends");
    } finally {
      setTrendsLoading(false);
    }
  }, [days]);

  useEffect(() => {
    void loadTrends();
  }, [loadTrends]);

  const captureSnapshot = async () => {
    setSnapshotBusy(true);
    setSnapshotStatus("");
    setSnapshotError("");
    try {
      const response = await fetch("/api/analytics/snapshot", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: "{}",
      });
      if (!response.ok) throw new Error(await readError(response));
      const snap = (await response.json()) as TrendPoint;
      setSnapshotStatus(`Snapshot captured: readiness ${snap.readiness_score}, findings ${snap.findings}`);
      await loadTrends();
    } catch (err) {
      setSnapshotError(err instanceof Error ? err.message : "Snapshot capture failed");
    } finally {
      setSnapshotBusy(false);
    }
  };

  const loadScanDiff = async () => {
    if (!hostUUID) {
      setDiffError("Select a host to compare scans");
      return;
    }
    setDiffLoading(true);
    setDiffError("");
    setDiff(null);
    try {
      const response = await fetch(`/api/analytics/scan-diff?host_uuid=${encodeURIComponent(hostUUID)}`, {
        headers: authHeaders(),
      });
      if (!response.ok) throw new Error(await readError(response));
      setDiff((await response.json()) as ScanDiff);
    } catch (err) {
      setDiffError(err instanceof Error ? err.message : "Could not load scan diff");
    } finally {
      setDiffLoading(false);
    }
  };

  const points = trends?.points ?? [];
  const latest = points.length > 0 ? points[points.length - 1] : null;
  const deltas = trends?.deltas ?? null;

  const chart = useMemo(() => {
    if (points.length === 0) return null;
    const width = 520;
    const height = 150;
    const padX = 12;
    const padY = 12;
    const plotW = width - padX * 2;
    const plotH = height - padY * 2;
    const step = points.length > 1 ? plotW / (points.length - 1) : 0;
    const coords = points.map((point, index) => {
      const x = points.length > 1 ? padX + step * index : width / 2;
      const clamped = Math.max(0, Math.min(100, point.readiness_score));
      const y = padY + plotH * (1 - clamped / 100);
      return { x, y, point };
    });
    const polyline = coords.map(c => `${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(" ");
    return { width, height, coords, polyline };
  }, [points]);

  const lastPoints = useMemo(() => points.slice(-10).reverse(), [points]);

  return (
    <section aria-labelledby="analytics-heading" className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="analytics-heading" className="flex items-center gap-2 text-lg font-semibold text-[#17211c] dark:text-[#e8ede9]">
            <BarChart3 size={18} aria-hidden="true" />
            Analytics &amp; Reporting
          </h2>
          <p className="mt-0.5 text-xs text-[#4d594f] dark:text-[#a8bbab]">
            Tenant posture snapshots and trend deltas, plus scan-to-scan component and finding diffs.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
            Trend window
            <select
              aria-label="Trend window days"
              value={days}
              onChange={event => setDays(Number(event.target.value) || 30)}
              className="ml-2 rounded border border-[#dfe5dc] bg-white px-2 py-1.5 text-xs text-[#17211c] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
            >
              <option value={7}>7 days</option>
              <option value={30}>30 days</option>
              <option value={90}>90 days</option>
              <option value={365}>365 days</option>
            </select>
          </label>
          <button
            type="button"
            onClick={() => void loadTrends()}
            disabled={trendsLoading}
            className="flex items-center gap-1.5 rounded border border-[#dfe5dc] bg-white px-3 py-1.5 text-xs font-medium text-[#17211c] hover:bg-[#edf1ea] disabled:opacity-50 dark:border-[#2a3a30] dark:bg-[#1a2620] dark:text-[#e8ede9] dark:hover:bg-[#22302a]"
          >
            <RefreshCw size={13} aria-hidden="true" />
            Refresh analytics
          </button>
          <button
            type="button"
            onClick={() => void captureSnapshot()}
            disabled={snapshotBusy}
            className="flex items-center gap-1.5 rounded bg-[#17211c] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#25342c] disabled:opacity-50 dark:bg-[#2a3a32]"
          >
            <Camera size={13} aria-hidden="true" />
            {snapshotBusy ? "Capturing..." : "Capture snapshot"}
          </button>
        </div>
      </div>

      {(snapshotStatus || snapshotError) && (
        <div
          role={snapshotError ? "alert" : "status"}
          className={`rounded border px-3 py-2 text-xs ${
            snapshotError
              ? "border-[#efb7a5] bg-[#fff4ee] text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]"
              : "border-[#cfe3d4] bg-[#eef7f0] text-[#17603a] dark:border-[#2f6638] dark:bg-[#16281e] dark:text-[#4ade80]"
          }`}
        >
          {snapshotError || snapshotStatus}
        </div>
      )}

      {trendsError && (
        <div role="alert" className="rounded border border-[#efb7a5] bg-[#fff4ee] px-3 py-2 text-xs text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">
          {trendsError}
        </div>
      )}

      <div className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]">
        <h3 className="text-sm font-semibold text-[#17211c] dark:text-[#e8ede9]">Posture trends</h3>
        {trendsLoading && !trends ? (
          <p className="mt-3 text-xs text-[#697469] dark:text-[#8fa991]">Loading posture snapshots...</p>
        ) : points.length === 0 ? (
          <p className="mt-3 text-xs text-[#4d594f] dark:text-[#a8bbab]">
            No posture snapshots in the selected window. Capture a snapshot to start tracking readiness, assets, findings and stalled agents.
          </p>
        ) : (
          <div className="mt-3 space-y-4">
            <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
              <div className="rounded border border-[#edf1ea] bg-[#f7f8f5] p-3 dark:border-[#2a3a30] dark:bg-[#0d1210]">
                <dt className="text-xs text-[#697469] dark:text-[#8fa991]">Latest readiness</dt>
                <dd className="mt-1 text-xl font-semibold text-[#17211c] dark:text-[#e8ede9]">{latest?.readiness_score ?? "-"}</dd>
              </div>
              <div className="rounded border border-[#edf1ea] bg-[#f7f8f5] p-3 dark:border-[#2a3a30] dark:bg-[#0d1210]">
                <dt className="text-xs text-[#697469] dark:text-[#8fa991]">Readiness change</dt>
                <dd className="mt-1 text-xl font-semibold text-[#17211c] dark:text-[#e8ede9]">{deltas ? signedDelta(deltas.readiness_score) : "-"}</dd>
              </div>
              <div className="rounded border border-[#edf1ea] bg-[#f7f8f5] p-3 dark:border-[#2a3a30] dark:bg-[#0d1210]">
                <dt className="text-xs text-[#697469] dark:text-[#8fa991]">Findings change</dt>
                <dd className="mt-1 text-xl font-semibold text-[#17211c] dark:text-[#e8ede9]">{deltas ? signedDelta(deltas.findings) : "-"}</dd>
              </div>
              <div className="rounded border border-[#edf1ea] bg-[#f7f8f5] p-3 dark:border-[#2a3a30] dark:bg-[#0d1210]">
                <dt className="text-xs text-[#697469] dark:text-[#8fa991]">Critical change</dt>
                <dd className="mt-1 text-xl font-semibold text-[#17211c] dark:text-[#e8ede9]">{deltas ? signedDelta(deltas.critical_findings) : "-"}</dd>
              </div>
              <div className="rounded border border-[#edf1ea] bg-[#f7f8f5] p-3 dark:border-[#2a3a30] dark:bg-[#0d1210]">
                <dt className="text-xs text-[#697469] dark:text-[#8fa991]">Stalled change</dt>
                <dd className="mt-1 text-xl font-semibold text-[#17211c] dark:text-[#e8ede9]">{deltas ? signedDelta(deltas.stalled_agents) : "-"}</dd>
              </div>
            </dl>

            {chart && (
              <svg
                viewBox={`0 0 ${chart.width} ${chart.height}`}
                role="img"
                aria-label={`Readiness score trend over ${points.length} snapshots`}
                className="h-40 w-full rounded border border-[#edf1ea] bg-[#f7f8f5] dark:border-[#2a3a30] dark:bg-[#0d1210]"
              >
                <polyline
                  fill="none"
                  stroke="#2f6fed"
                  strokeWidth="2.5"
                  strokeLinejoin="round"
                  strokeLinecap="round"
                  points={chart.polyline}
                />
                {chart.coords.map(coord => (
                  <circle key={coord.point.snapshot_id} cx={coord.x} cy={coord.y} r="3" fill="#2f6fed">
                    <title>{`Snapshot ${coord.point.snapshot_id}: readiness ${coord.point.readiness_score}`}</title>
                  </circle>
                ))}
              </svg>
            )}

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs" aria-label="Posture snapshots">
                <caption className="sr-only">Recent posture snapshots</caption>
                <thead className="text-[#4d594f] dark:text-[#a8bbab]">
                  <tr>
                    <th scope="col" className="py-1 pr-3">Captured</th>
                    <th scope="col" className="py-1 pr-3">Readiness</th>
                    <th scope="col" className="py-1 pr-3">Assets</th>
                    <th scope="col" className="py-1 pr-3">Findings</th>
                    <th scope="col" className="py-1 pr-3">Critical</th>
                    <th scope="col" className="py-1 pr-3">High</th>
                    <th scope="col" className="py-1 pr-3">Stalled</th>
                  </tr>
                </thead>
                <tbody className="text-[#17211c] dark:text-[#e8ede9]">
                  {lastPoints.map(point => (
                    <tr key={point.snapshot_id} className="border-t border-[#edf1ea] dark:border-[#2a3a30]">
                      <td className="py-1 pr-3">{formatCaptured(point.captured_at)}</td>
                      <td className="py-1 pr-3 font-semibold">{point.readiness_score}</td>
                      <td className="py-1 pr-3">{point.assets}</td>
                      <td className="py-1 pr-3">{point.findings}</td>
                      <td className="py-1 pr-3">{point.critical_findings}</td>
                      <td className="py-1 pr-3">{point.high_findings}</td>
                      <td className="py-1 pr-3">{point.stalled_agents}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>

      <div className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]">
        <h3 className="text-sm font-semibold text-[#17211c] dark:text-[#e8ede9]">Scan-to-scan diff</h3>
        <p className="mt-0.5 text-xs text-[#4d594f] dark:text-[#a8bbab]">
          Compares the latest two scans for a host (or explicit scan IDs through the API), showing new, removed, changed and regressed items.
        </p>
        <div className="mt-3 flex flex-wrap items-end gap-2">
          <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
            Host for scan diff
            <select
              aria-label="Host for scan diff"
              value={hostUUID}
              onChange={event => setHostUUID(event.target.value)}
              className="ml-2 rounded border border-[#dfe5dc] bg-white px-2 py-1.5 text-xs text-[#17211c] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
            >
              {assets.length === 0 && <option value="">No assets available</option>}
              {assets.map(asset => (
                <option key={asset.host_uuid} value={asset.host_uuid}>
                  {asset.hostname || "unnamed"} ({asset.host_uuid})
                </option>
              ))}
            </select>
          </label>
          <button
            type="button"
            onClick={() => void loadScanDiff()}
            disabled={diffLoading || !hostUUID}
            className="rounded bg-[#17211c] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#25342c] disabled:opacity-50 dark:bg-[#2a3a32]"
          >
            {diffLoading ? "Comparing scans..." : "Load scan diff"}
          </button>
        </div>

        {diffError && (
          <div role="alert" className="mt-3 rounded border border-[#efb7a5] bg-[#fff4ee] px-3 py-2 text-xs text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">
            {diffError}
          </div>
        )}

        {diff && (
          <div className="mt-4 space-y-4">
            <p className="text-xs text-[#4d594f] dark:text-[#a8bbab]">
              {diff.hostname || diff.host_uuid}: scan <span className="font-mono">{diff.from_scan.scan_id}</span> to{" "}
              <span className="font-mono">{diff.to_scan.scan_id}</span>
            </p>
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="rounded border border-[#edf1ea] bg-[#f7f8f5] p-3 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210]">
                <p className="font-semibold text-[#17211c] dark:text-[#e8ede9]">Components</p>
                <p className="mt-1 text-[#4d594f] dark:text-[#a8bbab]">
                  {diff.components.new.length} new, {diff.components.removed.length} removed, {diff.components.changed.length} changed,{" "}
                  {diff.components.unchanged} unchanged
                </p>
                <ul className="mt-2 space-y-1 text-[#4d594f] dark:text-[#a8bbab]">
                  {diff.components.new.slice(0, 10).map(component => (
                    <li key={`new-${component.bom_ref || component.name}`}>+ {component.name} {component.version}</li>
                  ))}
                  {diff.components.removed.slice(0, 10).map(component => (
                    <li key={`removed-${component.bom_ref || component.name}`}>- {component.name} {component.version}</li>
                  ))}
                  {diff.components.changed.slice(0, 10).map(change => (
                    <li key={`changed-${change.key}`}>
                      ~ {change.name} {change.from?.version || "?"} to {change.to?.version || "?"}
                    </li>
                  ))}
                </ul>
              </div>
              <div className="rounded border border-[#edf1ea] bg-[#f7f8f5] p-3 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210]">
                <p className="font-semibold text-[#17211c] dark:text-[#e8ede9]">Findings</p>
                <p className="mt-1 text-[#4d594f] dark:text-[#a8bbab]">
                  {diff.findings.new.length} new, {diff.findings.resolved.length} resolved, {diff.findings.regressed.length} regressed,{" "}
                  {diff.findings.persisting} persisting
                </p>
                <ul className="mt-2 space-y-1 text-[#4d594f] dark:text-[#a8bbab]">
                  {diff.findings.new.slice(0, 10).map(finding => (
                    <li key={`fnew-${finding.finding_id}`}>+ {finding.title}</li>
                  ))}
                  {diff.findings.resolved.slice(0, 10).map(finding => (
                    <li key={`fresolved-${finding.finding_id}`}>- {finding.title}</li>
                  ))}
                  {diff.findings.regressed.slice(0, 10).map(regressed => (
                    <li key={`fregressed-${regressed.key}`}>
                      ! {(regressed.to || regressed.from)?.title || regressed.key}
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
