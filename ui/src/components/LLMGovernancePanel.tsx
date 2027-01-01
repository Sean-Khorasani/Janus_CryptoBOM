import { useEffect, useState } from "react";
import { errorMessage } from "../apiError";

type PromptInfo = {
  name: string;
  version: string;
  system_sha256: string;
  system_chars: number;
};

type EvalCase = {
  name: string;
  expected: string;
  detected: boolean;
  hits: string[];
  pass: boolean;
  note?: string;
};

type EvalReport = {
  mode: string;
  prompt_versions: Record<string, string>;
  total: number;
  injection_cases: number;
  benign_cases: number;
  passed: number;
  failed: number;
  pass_rate: number;
  all_passed: boolean;
  failed_cases: string[];
  notes: string;
  cases: EvalCase[];
};

type DryRunResult = {
  name: string;
  version: string;
  system_sha256: string;
  system: string;
  user: string;
  injection_detected: boolean;
  injection_markers: string[];
  evidence_bytes: number;
};

function authHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

export function LLMGovernancePanel() {
  const [prompts, setPrompts] = useState<PromptInfo[]>([]);
  const [evalReport, setEvalReport] = useState<EvalReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [promptName, setPromptName] = useState("finding-verdict");
  const [evidence, setEvidence] = useState('{\n  "finding_id": "demo",\n  "algorithm": "RSA"\n}');
  const [dryRunLoading, setDryRunLoading] = useState(false);
  const [dryRunResult, setDryRunResult] = useState<DryRunResult | null>(null);
  const [dryRunError, setDryRunError] = useState("");

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    Promise.all([
      fetch("/api/llm/prompts", { headers: authHeaders() }).then(async response => {
        if (!response.ok) throw new Error(await errorMessage(response));
        return (await response.json()) as { prompts?: PromptInfo[] };
      }),
      fetch("/api/llm/evals", { headers: authHeaders() }).then(async response => {
        if (!response.ok) throw new Error(await errorMessage(response));
        return (await response.json()) as EvalReport;
      }),
    ])
      .then(([promptData, evalData]) => {
        if (cancelled) return;
        setPrompts(Array.isArray(promptData.prompts) ? promptData.prompts : []);
        setEvalReport(evalData);
        setError("");
      })
      .catch(err => {
        if (!cancelled) setError(err instanceof Error ? err.message : "Could not load prompt registry/evals");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => { cancelled = true; };
  }, []);

  const runDryRun = async () => {
    setDryRunError("");
    setDryRunResult(null);
    let parsed: unknown;
    try {
      parsed = JSON.parse(evidence);
    } catch {
      setDryRunError("Evidence must be valid JSON");
      return;
    }
    setDryRunLoading(true);
    try {
      const response = await fetch("/api/llm/prompts/dry-run", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ prompt_name: promptName, evidence: parsed }),
      });
      if (!response.ok) throw new Error(await errorMessage(response));
      setDryRunResult((await response.json()) as DryRunResult);
    } catch (err) {
      setDryRunError(err instanceof Error ? err.message : "Dry-run failed");
    } finally {
      setDryRunLoading(false);
    }
  };

  return (
    <section
      aria-labelledby="llm-governance-heading"
      className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 id="llm-governance-heading" className="text-sm font-semibold text-[#17211c] dark:text-[#e8ede9]">
            Prompt Registry &amp; Offline Eval
          </h2>
          <p className="mt-0.5 text-xs text-[#4d594f] dark:text-[#a8bbab]">
            Versioned prompt metadata, deterministic injection-defense corpus results, and offline prompt dry-run.
          </p>
        </div>
        {evalReport && (
          <span
            className={`rounded px-2 py-0.5 text-[11px] font-medium ${
              evalReport.all_passed
                ? "bg-[#e7f4ec] text-[#17603a] dark:bg-[#143022] dark:text-[#4ade80]"
                : "bg-[#fdecec] text-[#8b1d27] dark:bg-[#3a181c] dark:text-[#f87171]"
            }`}
          >
            Eval: {evalReport.passed}/{evalReport.total} passed
          </span>
        )}
      </div>

      {error && <div role="alert" className="mt-2 text-xs text-[#8b1d27] dark:text-[#f87171]">{error}</div>}
      {loading ? (
        <p className="mt-3 text-xs text-[#697469] dark:text-[#8fa991]">Loading prompt registry and eval report...</p>
      ) : (
        <div className="mt-3 space-y-4">
          {prompts.length > 0 && (
            <ul className="space-y-1 text-xs text-[#4d594f] dark:text-[#a8bbab]" aria-label="Registered prompts">
              {prompts.map(prompt => (
                <li key={prompt.name} className="font-mono">
                  {prompt.name}@{prompt.version} | sha256 {prompt.system_sha256.slice(0, 12)} | {prompt.system_chars} chars
                </li>
              ))}
            </ul>
          )}
          {evalReport && (
            <div className="text-xs text-[#4d594f] dark:text-[#a8bbab]">
              <p>
                Mode: <span className="font-mono">{evalReport.mode}</span> | injection cases {evalReport.injection_cases},
                benign cases {evalReport.benign_cases}, failed {evalReport.failed}
                {evalReport.failed_cases.length > 0 ? ` (${evalReport.failed_cases.join(", ")})` : ""}
              </p>
              <p className="mt-1 text-[11px]">{evalReport.notes}</p>
            </div>
          )}

          <div className="rounded border border-[#dfe5dc] p-3 dark:border-[#2a3a30]">
            <h3 className="text-xs font-semibold text-[#17211c] dark:text-[#e8ede9]">Prompt dry-run (no provider call)</h3>
            <div className="mt-2 grid gap-2 sm:grid-cols-3">
              <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab]">
                Prompt family
                <select
                  aria-label="Dry-run prompt family"
                  value={promptName}
                  onChange={event => setPromptName(event.target.value)}
                  className="mt-1 w-full rounded border border-[#dfe5dc] bg-white px-2 py-1.5 text-xs text-[#17211c] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                >
                  {prompts.map(prompt => (
                    <option key={prompt.name} value={prompt.name}>{prompt.name}@{prompt.version}</option>
                  ))}
                </select>
              </label>
              <label className="text-xs font-medium text-[#4d594f] dark:text-[#a8bbab] sm:col-span-2">
                Evidence JSON
                <textarea
                  aria-label="Dry-run evidence JSON"
                  value={evidence}
                  onChange={event => setEvidence(event.target.value)}
                  rows={3}
                  className="mt-1 w-full rounded border border-[#dfe5dc] bg-white px-2 py-1.5 font-mono text-[11px] text-[#17211c] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                />
              </label>
            </div>
            <button
              type="button"
              disabled={dryRunLoading || prompts.length === 0}
              onClick={() => void runDryRun()}
              className="mt-2 rounded bg-[#17211c] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#25342c] disabled:opacity-50 dark:bg-[#2a3a32]"
            >
              {dryRunLoading ? "Rendering..." : "Run prompt dry-run"}
            </button>
            {dryRunError && <p role="alert" className="mt-2 text-xs text-[#8b1d27] dark:text-[#f87171]">{dryRunError}</p>}
            {dryRunResult && (
              <div className="mt-2 space-y-1 text-xs text-[#4d594f] dark:text-[#a8bbab]">
                <p>
                  {dryRunResult.name}@{dryRunResult.version} | {dryRunResult.evidence_bytes} evidence bytes |{" "}
                  {dryRunResult.injection_detected
                    ? `injection detected (${dryRunResult.injection_markers.length} markers)`
                    : "no injection markers"}
                </p>
                {dryRunResult.injection_markers.length > 0 && (
                  <p className="font-mono text-[11px]">Markers: {dryRunResult.injection_markers.join(" | ")}</p>
                )}
                <details>
                  <summary className="cursor-pointer">Rendered user message</summary>
                  <pre className="mt-1 max-h-48 overflow-auto whitespace-pre-wrap rounded border border-[#dfe5dc] bg-[#f7f8f5] p-2 text-[11px] dark:border-[#2a3a30] dark:bg-[#0d1210]">
                    {dryRunResult.user}
                  </pre>
                </details>
              </div>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
