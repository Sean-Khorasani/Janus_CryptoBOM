import { useState, useEffect, useMemo } from "react";
import { X, ChevronDown, ChevronUp, Clock, ShieldAlert, AlertTriangle, Diamond, Circle, Info } from "lucide-react";
import { Finding, ComponentRecord, Asset } from "../hooks/useApi";
import { FocusTrap } from "../a11y/FocusTrap";
import { openAuthenticatedResource } from "../authenticatedResource";
import { normalizeFindingStatus } from "../findingStatus";
import { FindingTimeline } from "./FindingTimeline";
import { useFormat, useI18n } from "../i18n";

export function SeverityBadge({ severity }: { severity: number }) {
  const { t } = useI18n();
  const label = severity >= 5 ? t("label.critical") : severity === 4 ? t("label.high") : severity === 3 ? t("label.medium") : severity === 2 ? t("label.low") : t("label.info");
  const color = severity >= 5 ? "bg-[#d33f49] text-white" : severity === 4 ? "bg-[#b45309] text-white" : severity === 3 ? "bg-[#ffd166] text-[#3a2a00]" : "bg-[#edf1ea] text-[#4d594f] dark:bg-[#22302a] dark:text-[#6b7e6f]";
  const icon = severity >= 5
    ? <ShieldAlert size={12} aria-hidden="true" />
    : severity === 4
      ? <AlertTriangle size={12} aria-hidden="true" />
      : severity === 3
        ? <Diamond size={12} aria-hidden="true" />
        : severity === 2
          ? <Circle size={12} aria-hidden="true" />
          : <Info size={12} aria-hidden="true" />;
  return (
    <span
      className={`severity-badge inline-flex items-center gap-1 rounded px-2 py-1 text-xs font-medium ${color}`}
      data-severity={severity}
    >
      {icon}
      {label}
    </span>
  );
}

export function UsageContextBadge({ description }: { description: string }) {
  const { t } = useI18n();
  const desc = (description || "").toLowerCase();
  let label = "";
  let color = "";
  if (desc.includes("usage context: verify") || desc.includes("usage context: parse")) {
    label = t("findings.usage_verify_only");
    color = "bg-sky-100 text-sky-800 dark:bg-[#152238] dark:text-[#60a5fa]";
  } else if (desc.includes("usage context: negotiate")) {
    label = t("findings.usage_negotiation");
    color = "bg-violet-100 text-violet-800 dark:bg-[#1e1338] dark:text-[#a78bfa]";
  }
  if (!label) return null;
  return <span className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${color}`}>{label}</span>;
}

export function Empty({ label }: { label: string }) {
  return <div className="py-8 text-center text-sm text-[#697469] dark:text-[#8fa991]">{label}</div>;
}

// --- Admin-initiated LLM analysis (LLM-022) -------------------------------
// The agent never calls the LLM; the admin selects findings here and the server
// runs batch analysis. These helpers talk to the batch + verdict endpoints.

type FindingVerdict = { verdict: string; confidence?: number; adjusted_severity?: number; reasoning?: string };

function llmHeaders(): Record<string, string> {
  const token = localStorage.getItem("janus_token");
  const h: Record<string, string> = { "content-type": "application/json" };
  if (token) h["Authorization"] = `Bearer ${token}`;
  return h;
}

export function VerdictBadge({ v }: { v: FindingVerdict }) {
  const { formatPercent } = useFormat();
  const { t, tf } = useI18n();
  const key = (v.verdict || "").toLowerCase();
  const styles: Record<string, [string, string]> = {
    real: [t("findings.verdict_real"), "bg-[#d33f49] text-white"],
    confirmed: [t("findings.verdict_real"), "bg-[#d33f49] text-white"],
    true_positive: [t("findings.verdict_real"), "bg-[#d33f49] text-white"],
    false_positive: [t("findings.verdict_false_positive"), "bg-[#edf1ea] text-[#4d594f] dark:bg-[#22302a] dark:text-[#6b7e6f]"],
    "false-positive": [t("findings.verdict_false_positive"), "bg-[#edf1ea] text-[#4d594f] dark:bg-[#22302a] dark:text-[#6b7e6f]"],
    abstain: [t("findings.verdict_abstain"), "bg-[#fef3c7] text-[#78350f] dark:bg-[#2d2010] dark:text-[#fbbf24]"],
  };
  const [label, color] = styles[key] || [tf("findings.verdict_other", { verdict: v.verdict }), "bg-sky-100 text-sky-800 dark:bg-[#152238] dark:text-[#60a5fa]"];
  const pct = typeof v.confidence === "number" ? ` ${formatPercent(v.confidence, { maximumFractionDigits: 0 })}` : "";
  return (
    <span
      className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${color}`}
      title={v.reasoning ? (v.adjusted_severity ? tf("findings.verdict_reason", { reasoning: v.reasoning, severity: v.adjusted_severity }) : v.reasoning) : t("findings.verdict_title")}
    >
      {label}{pct}
    </span>
  );
}

function getResolutionDetails(ruleId: string, algorithm: string, description: string) {
  switch (ruleId) {
    case "JANUS-PQC-001":
      return {
        recommendation: "Migrate signature scheme to post-quantum signature standards.",
        steps: [
          "Re-evaluate signing key requirements in your certificates, trust stores, and application signatures.",
          "Issue new host or application certificates signed using ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).",
          "Ensure client trust stores are pre-loaded with corresponding PQC root and intermediate CAs."
        ],
        code: `# Go CSR Generation Profile (ML-DSA)
{
  "common_name": "secure-service.local",
  "target_signature": "ML-DSA-65",
  "hybrid_compatibility": true
}`
      };
    case "JANUS-PQC-002":
      return {
        recommendation: "Increase key length to the Transitional Safety Threshold (minimum 3072 bits) or migrate to PQC.",
        steps: [
          "Identify where the key pair is generated (e.g., configurations, environment scripts).",
          "Replace the parameters in key generation commands to specify at least 3072 key bits.",
          "For RSA keys, replace with: openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072",
          "Ideally, initiate transition to ML-DSA signatures to avoid legacy thresholds altogether."
        ],
        code: `# Correct OpenSSL keygen parameters for RSA-3072
$ openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out private.pem

# Or migrate directly to ML-DSA key generation
$ openssl genpkey -algorithm ML-DSA-65 -out pq_private.pem`
      };
    case "JANUS-PQC-007":
    case "JANUS-PQC-005":
      return {
        recommendation: "Transition key exchange mechanisms to post-quantum hybrid KEM standards (ML-KEM).",
        steps: [
          "Ensure your web server or proxy supports TLS 1.3.",
          "Configure the service to prefer hybrid key-exchange groups (e.g., X25519MLKEM768 or SecP256r1MLKEM768).",
          "Verify configuration using the Janus Agent active probe."
        ],
        code: `# Nginx TLS v1.3 configuration with hybrid groups
ssl_protocols TLSv1.3;
# Instruct openssl to use hybrid groups
ssl_conf_command Groups X25519MLKEM768:X25519:P-256;`
      };
    case "JANUS-CLASSICAL-003":
      return {
        recommendation: "Replace deprecated hash functions (MD5/SHA-1) with secure hashing standards.",
        steps: [
          "Scan source files to locate references to cryptographic APIs invoking MD5 or SHA-1.",
          "Upgrade APIs to invoke SHA-256, SHA-384, or SHA-3 according to package standards.",
          "Where compatibility requires it, wrap legacy objects in HMAC-SHA-256 signatures."
        ],
        code: `// Vulnerable Code:
// hasher := md5.New()

// Remediated Code:
import "crypto/sha256"
hasher := sha256.New()`
      };
    case "JANUS-PQC-004":
      return {
        recommendation: "Upgrade symmetric key lengths to AES-256 for long-term confidentiality.",
        steps: [
          "Update application environment variables, configuration parameters, or database schemas to request 256-bit keys.",
          "Ensure cipher block modes are authenticated (e.g., GCM, ChaCha20-Poly1305) to protect against bit-flipping attacks."
        ],
        code: `// Secure symmetric configuration using AES-256-GCM
block, err := aes.NewCipher(key256)
aesgcm, err := cipher.NewGCM(block)`
      };
    case "JANUS-NET-001":
      return {
        recommendation: "Disable cleartext communication and enforce secure TLS configurations.",
        steps: [
          "Expose services only on secure ports (e.g. 443, 8443, 9443).",
          "Add redirect headers (HTTP 301/308) in cleartext configurations pointing to HTTPS endpoints.",
          "Inject HTTP Strict Transport Security (HSTS) headers."
        ],
        code: `# Nginx Cleartext Redirect & TLS Configuration
server {
    listen 80;
    server_name example.com;
    return 301 https://$host$request_uri;
}`
      };
    case "JANUS-NET-002":
      return {
        recommendation: "Upgrade server configurations to enforce TLS 1.3 exclusively.",
        steps: [
          "Deprecate TLS 1.0, 1.1, and 1.2 versions in server configuration settings.",
          "Ensure standard cryptography libraries on the server (e.g., OpenSSL, SChannel) support TLS 1.3."
        ],
        code: `# Enforce TLS 1.3 on Apache HTTP Server
SSLProtocol -all +TLSv1.3
SSLCipherSuite HIGH:!aNULL:!MD5`
      };
    default:
      return {
        recommendation: "Review and modernize cryptographic algorithm parameters.",
        steps: [
          "Inspect the calling module or protocol config.",
          "Compare configuration with current PQC Baseline (NIST FIPS 203, 204, 205).",
          "Configure standard cryptographically agile libraries."
        ],
        code: `# Generic Remediation Instruction
1. Identify implementation location: "${description}"
2. Review company cryptographic agility baseline.
3. Migrate configurations to transitional hybrid protocols.`
      };
  }
}

type SavedFindingView = {
  id: string;
  name: string;
  search: string;
  slaOnly: boolean;
  minConfidence: number;
  sortCol: "severity" | "algorithm" | null;
  sortDir: "asc" | "desc" | null;
};

function savedViewsStorageKey(): string {
  try {
    const token = localStorage.getItem("janus_token");
    if (!token) return "janus_finding_views:default";
    const payload = JSON.parse(atob(token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")));
    return `janus_finding_views:${typeof payload.tenant === "string" && payload.tenant ? payload.tenant : "default"}`;
  } catch {
    return "janus_finding_views:default";
  }
}

function loadSavedViews(): SavedFindingView[] {
  try {
    const raw = localStorage.getItem(savedViewsStorageKey());
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter((item): item is SavedFindingView =>
        item && typeof item.id === "string" && typeof item.name === "string" && typeof item.search === "string" &&
        typeof item.slaOnly === "boolean" &&
        (item.sortCol === null || item.sortCol === "severity" || item.sortCol === "algorithm") &&
        (item.sortDir === null || item.sortDir === "asc" || item.sortDir === "desc"))
      .map(item => ({
        ...item,
        name: item.name.slice(0, 64),
        search: item.search.slice(0, 200),
        minConfidence: typeof item.minConfidence === "number" && item.minConfidence >= 0 && item.minConfidence <= 1 ? item.minConfidence : 0,
      }));
  } catch {
    return [];
  }
}

function parseServerSavedViews(data: unknown): SavedFindingView[] | null {
  if (!Array.isArray(data)) return null;
  const views: SavedFindingView[] = [];
  for (const raw of data) {
    if (!raw || typeof raw !== "object") continue;
    const item = raw as Record<string, unknown>;
    if (typeof item.view_id !== "string" || typeof item.name !== "string" || !item.view_id || !item.name.trim()) continue;
    const sortCol = item.sort_col === "severity" || item.sort_col === "algorithm" ? item.sort_col : null;
    const sortDir = item.sort_dir === "asc" || item.sort_dir === "desc" ? item.sort_dir : null;
    const minConfidence = typeof item.min_confidence === "number" && item.min_confidence >= 0 && item.min_confidence <= 1
      ? item.min_confidence : 0;
    views.push({
      id: item.view_id,
      name: item.name.slice(0, 64),
      search: typeof item.search === "string" ? item.search.slice(0, 200) : "",
      slaOnly: Boolean(item.sla_only),
      minConfidence,
      sortCol,
      sortDir: sortCol ? sortDir : null,
    });
  }
  return views;
}

type UndoEntry = { findingId: string; title: string; previous: string; next: string };
type UndoState = { label: string; bulk: boolean; entries: UndoEntry[] };

interface FindingTableProps {
  findings: Finding[];
  components: ComponentRecord[];
  assets?: Asset[];
  statuses: Record<string, string>;
  updateStatus: (id: string, status: string) => void;
  serverPaginated?: boolean;
}

export function FindingTable({ findings, components, assets = [], statuses, updateStatus, serverPaginated = true }: FindingTableProps) {
  const { formatDate, formatNumber, formatPercent } = useFormat();
  const { t, tf } = useI18n();
  const findingWord = (count: number) => t(count === 1 ? "findings.finding_singular" : "findings.finding_plural");
  const statusLabel = (status: string) => t(`status.${status}`, status.replace(/_/g, " "));
  const requestFailed = t("common.request_failed");
  const [selected, setSelected] = useState<Finding | null>(null);
  const [timelineFindingId, setTimelineFindingId] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  // UX-003: SLA-breach filter — finding_ids past their due date and not closed,
  // sourced from /api/sla/metrics.
  const [slaOnly, setSlaOnly] = useState(false);
  const [minConfidence, setMinConfidence] = useState(0);
  const [slaBreachIds, setSlaBreachIds] = useState<Set<string>>(new Set());
  const [sortCol, setSortCol] = useState<"severity" | "algorithm" | null>(null);
  const [sortDir, setSortDir] = useState<"asc" | "desc" | null>(null);

  // Admin-initiated LLM analysis state (LLM-022).
  const [aiEnabled, setAiEnabled] = useState(false);
  const role = (typeof localStorage !== "undefined" && localStorage.getItem("janus_role")) || "";
  const canAnalyze = aiEnabled && (role === "admin" || role === "operator");
  // Operators/admins may select rows for bulk triage even when AI is disabled (UX-002).
  const canManage = role === "admin" || role === "operator";
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [verdicts, setVerdicts] = useState<Record<string, FindingVerdict>>({});
  const [analyzeMsg, setAnalyzeMsg] = useState("");
  const [analyzing, setAnalyzing] = useState(false);
  const [bulkMsg, setBulkMsg] = useState("");
  const [bulkBusy, setBulkBusy] = useState(false);
  const [savedViews, setSavedViews] = useState<SavedFindingView[]>(() => loadSavedViews());
  const [viewName, setViewName] = useState("");
  const [selectedViewId, setSelectedViewId] = useState("");
  const [viewMsg, setViewMsg] = useState("");
  const [serverViewsAvailable, setServerViewsAvailable] = useState<boolean | null>(null);
  const [undoState, setUndoState] = useState<UndoState | null>(null);
  const [serverPage, setServerPage] = useState<{ items: Finding[]; total: number } | null>(null);
  const [serverLoading, setServerLoading] = useState(false);
  const [serverError, setServerError] = useState("");
  const [serverReload, setServerReload] = useState(0);
  const itemsPerPage = 25;

  useEffect(() => {
    setPage(1);
  }, [search, slaOnly, minConfidence, sortCol, sortDir]);

  const serverQueryParams = (limit: number, offset: number) => {
    const params = new URLSearchParams();
    params.set("limit", String(limit));
    params.set("offset", String(offset));
    if (search.trim()) params.set("search", search.trim());
    if (minConfidence > 0) params.set("min_confidence", String(minConfidence));
    if (slaOnly) params.set("sla_breached", "true");
    if (sortCol && sortDir) {
      params.set("sort", sortCol);
      params.set("order", sortDir);
    }
    return params;
  };

  // Server-side pagination/filtering for large fleets. Test doubles and older
  // servers that omit X-Total-Count fall back to the locally loaded list.
  useEffect(() => {
    if (!serverPaginated) {
      setServerPage(null);
      return;
    }
    let cancelled = false;
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      setServerLoading(true);
      const params = serverQueryParams(itemsPerPage, (page - 1) * itemsPerPage);
      fetch(`/api/findings?${params.toString()}`, { headers: llmHeaders(), signal: controller.signal })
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
          setServerPage({ items: Array.isArray(data) ? data : [], total });
          setServerError("");
        })
        .catch((err) => {
          if (cancelled) return;
          if (err instanceof DOMException && err.name === "AbortError") return;
          setServerError(err instanceof Error ? tf("findings.server_pagination_unavailable_detail", { detail: err.message }) : t("findings.server_pagination_unavailable"));
        })
        .finally(() => {
          if (!cancelled) setServerLoading(false);
        });
    }, search ? 200 : 0);
    return () => {
      cancelled = true;
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [search, slaOnly, minConfidence, sortCol, sortDir, page, findings, serverReload, serverPaginated]);

  // Load SLA-breached finding ids for the breach filter (UX-003).
  useEffect(() => {
    fetch("/api/sla/metrics", { headers: llmHeaders() })
      .then((res) => (res.ok ? res.json() : null))
      .then((d: { sla_assignments?: { breach_finding_ids?: string[] } } | null) => {
        const ids = d?.sla_assignments?.breach_finding_ids ?? [];
        setSlaBreachIds(new Set(ids));
      })
      .catch(() => { /* non-fatal */ });
  }, []);

  // Detect whether the server has LLM enabled; the controls are hidden otherwise.
  useEffect(() => {
    let cancelled = false;
    fetch("/api/llm/status", { headers: llmHeaders() })
      .then(r => r.ok ? r.json() : null)
      .then(d => { if (!cancelled && d && d.enabled) setAiEnabled(true); })
      .catch(() => {});
    return () => { cancelled = true; };
  }, []);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setSelected(null);
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, []);

  useEffect(() => {
    if (!undoState) return;
    const timer = window.setTimeout(() => setUndoState(null), 10000);
    return () => window.clearTimeout(timer);
  }, [undoState]);

  const persistSavedViews = (next: SavedFindingView[]) => {
    setSavedViews(next);
    try {
      localStorage.setItem(savedViewsStorageKey(), JSON.stringify(next));
    } catch {
      // storage may be unavailable (private mode/quota); in-memory state still applies
    }
  };

  // Load tenant-shared views from the server; older servers fall back to the
  // browser-local saved views below.
  useEffect(() => {
    let cancelled = false;
    fetch("/api/findings/views", { headers: llmHeaders() })
      .then(async (res) => {
        if (res.status === 404 || res.status === 405) {
          if (!cancelled) setServerViewsAvailable(false);
          return;
        }
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const parsed = parseServerSavedViews(await res.json());
        if (cancelled) return;
        if (parsed === null) {
          setServerViewsAvailable(false);
          return;
        }
        setServerViewsAvailable(true);
        persistSavedViews(parsed);
      })
      .catch(() => {
        if (!cancelled) setServerViewsAvailable(false);
      });
    return () => { cancelled = true; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const saveLocalView = (view: SavedFindingView, existing?: SavedFindingView) => {
    const next = existing
      ? savedViews.map(v => (v.id === existing.id ? view : v))
      : [...savedViews, view];
    persistSavedViews(next);
    setSelectedViewId(view.id);
    setViewName("");
    setViewMsg(existing ? tf("findings.view_updated", { name: view.name }) : tf("findings.view_saved", { name: view.name }));
  };

  const saveCurrentView = async () => {
    const name = viewName.trim();
    if (!name) {
      setViewMsg(t("findings.view_name_required"));
      return;
    }
    const existing = savedViews.find(v => v.name.toLowerCase() === name.toLowerCase());
    const localId = existing?.id || (typeof crypto !== "undefined" && "randomUUID" in crypto ? crypto.randomUUID() : `view-${Date.now()}`);
    const localView: SavedFindingView = { id: localId, name: name.slice(0, 64), search, slaOnly, minConfidence, sortCol, sortDir };
    if (serverViewsAvailable === false) {
      saveLocalView(localView, existing);
      return;
    }
    try {
      const res = await fetch("/api/findings/views", {
        method: "POST",
        headers: { ...llmHeaders(), "content-type": "application/json" },
        body: JSON.stringify({
          name: localView.name,
          search: localView.search,
          sla_only: localView.slaOnly,
          min_confidence: localView.minConfidence,
          sort_col: localView.sortCol || "",
          sort_dir: localView.sortDir || "",
        }),
      });
      if (res.status === 404 || res.status === 405) {
        setServerViewsAvailable(false);
        saveLocalView(localView, existing);
        return;
      }
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          const body = await res.json() as { error?: string };
          if (body?.error) detail = body.error;
        } catch { /* keep status */ }
        setViewMsg(tf("findings.save_failed", { detail }));
        return;
      }
      const saved = parseServerSavedViews([await res.json()])?.[0];
      if (!saved) {
        setViewMsg(t("findings.save_failed_invalid_response"));
        return;
      }
      const next = [...savedViews.filter(v => v.id !== saved.id && v.name.toLowerCase() !== saved.name.toLowerCase()), saved];
      persistSavedViews(next);
      setSelectedViewId(saved.id);
      setViewName("");
      setViewMsg(existing ? tf("findings.view_updated", { name: saved.name }) : tf("findings.view_saved", { name: saved.name }));
    } catch (err) {
      setViewMsg(tf("findings.save_failed", { detail: err instanceof Error ? err.message : requestFailed }));
    }
  };

  const applySavedView = (id: string) => {
    setSelectedViewId(id);
    const view = savedViews.find(v => v.id === id);
    if (!view) return;
    setSearch(view.search);
    setSlaOnly(view.slaOnly);
    setMinConfidence(view.minConfidence ?? 0);
    setSortCol(view.sortCol);
    setSortDir(view.sortDir);
    setPage(1);
    setViewMsg(tf("findings.view_applied", { name: view.name }));
  };

  const deleteSavedView = async () => {
    const view = savedViews.find(v => v.id === selectedViewId);
    if (!view) return;
    if (serverViewsAvailable !== false) {
      try {
        const res = await fetch(`/api/findings/views/${encodeURIComponent(view.id)}`, {
          method: "DELETE",
          headers: llmHeaders(),
        });
        if (res.status === 405 || res.status === 501) {
          setServerViewsAvailable(false);
        } else if (!res.ok && res.status !== 404) {
          let detail = `HTTP ${res.status}`;
          try {
            const body = await res.json() as { error?: string };
            if (body?.error) detail = body.error;
          } catch { /* keep status */ }
          setViewMsg(tf("findings.delete_failed", { detail }));
          return;
        }
      } catch (err) {
        setViewMsg(tf("findings.delete_failed", { detail: err instanceof Error ? err.message : requestFailed }));
        return;
      }
    }
    persistSavedViews(savedViews.filter(v => v.id !== view.id));
    setSelectedViewId("");
    setViewMsg(tf("findings.view_deleted", { name: view.name }));
  };

  const recordUndo = (entries: UndoEntry[], bulk: boolean) => {
    if (entries.length === 0) return;
    setUndoState({
      label: bulk
        ? tf("findings.updated_bulk_label", { count: formatNumber(entries.length), findings: findingWord(entries.length) })
        : tf("findings.updated_single_label", { title: entries[0].title }),
      bulk,
      entries,
    });
  };

  const applyStatus = (finding: Finding, next: string) => {
    const previous = statuses[finding.finding_id] || finding.status || "open";
    if (previous !== next) {
      updateStatus(finding.finding_id, next);
      recordUndo([{ findingId: finding.finding_id, title: finding.title, previous, next }], false);
    }
    setSelected(null);
  };

  const undoLastTriage = async () => {
    const state = undoState;
    if (!state) return;
    setUndoState(null);
    if (state.bulk) {
      try {
        const res = await fetch("/api/findings/bulk-update", {
          method: "POST",
          headers: llmHeaders(),
          body: JSON.stringify(state.entries.map(e => ({ finding_id: e.findingId, status: e.previous }))),
        });
        if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
        setBulkMsg(tf("findings.restored_bulk", { count: formatNumber(state.entries.length), findings: findingWord(state.entries.length) }));
        setServerReload(v => v + 1);
      } catch (e) {
        setBulkMsg(tf("findings.undo_failed", { detail: e instanceof Error ? e.message : requestFailed }));
      }
      return;
    }
    const entry = state.entries[0];
    updateStatus(entry.findingId, entry.previous);
    setViewMsg(tf("findings.view_restored", { title: entry.title, status: statusLabel(entry.previous) }));
  };

  const currentSelected = useMemo(() => {
    if (!selected) return null;
    return findings.find(f => f.finding_id === selected.finding_id) || selected;
  }, [selected, findings]);

  const currentSelectedFilePath = useMemo(() => {
    if (!currentSelected) return null;
    const comp = components.find(c => c.bom_ref === currentSelected.asset_ref);
    return comp ? comp.file_path : null;
  }, [currentSelected, components]);
  const currentSelectedAgent = useMemo(() => currentSelected ? assets.find(a => a.host_uuid === currentSelected.host_uuid) : undefined, [assets, currentSelected]);

  const handleSort = (col: "severity" | "algorithm") => {
    if (sortCol !== col) {
      setSortCol(col);
      setSortDir("asc");
    } else {
      if (sortDir === "asc") {
        setSortDir("desc");
      } else if (sortDir === "desc") {
        setSortCol(null);
        setSortDir(null);
      } else {
        setSortDir("asc");
      }
    }
  };

  const sortedFindings = useMemo(() => {
    if (!sortCol || !sortDir) return findings;
    const sorted = [...findings];
    sorted.sort((a, b) => {
      if (sortCol === "severity") {
        return sortDir === "asc" ? a.severity - b.severity : b.severity - a.severity;
      } else {
        const strA = String(a.algorithm || "").toLowerCase();
        const strB = String(b.algorithm || "").toLowerCase();
        if (strA < strB) return sortDir === "asc" ? -1 : 1;
        if (strA > strB) return sortDir === "asc" ? 1 : -1;
        return 0;
      }
    });
    return sorted;
  }, [findings, sortCol, sortDir]);

  const filteredFindings = useMemo(() => {
    return sortedFindings.filter((f) => {
      if (slaOnly && !slaBreachIds.has(f.finding_id)) return false;
      if (minConfidence > 0 && (typeof f.confidence === "number" ? f.confidence : 0) < minConfidence) return false;
      if (!search) return true;
      const s = search.toLowerCase();
      return (
        (f.title && f.title.toLowerCase().includes(s)) ||
        (f.description && f.description.toLowerCase().includes(s)) ||
        (f.algorithm && f.algorithm.toLowerCase().includes(s)) ||
        (f.asset_ref && f.asset_ref.toLowerCase().includes(s)) ||
        (f.policy_rule_id && f.policy_rule_id.toLowerCase().includes(s))
      );
    });
  }, [sortedFindings, search, slaOnly, slaBreachIds, minConfidence]);

  const serverMode = serverPaginated && serverPage !== null;
  const totalCount = serverMode ? serverPage.total : filteredFindings.length;
  const totalPages = Math.max(1, Math.ceil(totalCount / itemsPerPage));
  const startIndex = (page - 1) * itemsPerPage;
  const paginatedFindings = serverMode
    ? serverPage.items
    : filteredFindings.slice(startIndex, startIndex + itemsPerPage);
  const shownEnd = startIndex + paginatedFindings.length;
  const shownStart = paginatedFindings.length > 0 ? startIndex + 1 : 0;

  useEffect(() => {
    if (serverMode && page > totalPages) setPage(totalPages);
  }, [serverMode, page, totalPages]);

  const fetchVerdict = async (id: string) => {
    try {
      const r = await fetch(`/api/llm/verdicts/${encodeURIComponent(id)}`, { headers: llmHeaders() });
      if (!r.ok) return;
      const v = await r.json();
      if (v && v.verdict) setVerdicts(prev => ({ ...prev, [id]: v }));
    } catch { /* advisory only */ }
  };

  // Lazily load any pre-existing verdicts for the visible page (bounded to itemsPerPage).
  useEffect(() => {
    if (!aiEnabled) return;
    paginatedFindings.forEach(f => {
      if (!(f.finding_id in verdicts)) void fetchVerdict(f.finding_id);
    });
    // verdicts intentionally excluded from deps to avoid a refetch loop.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [aiEnabled, page, search, sortCol, sortDir, findings, serverPage]);

  const toggleSelect = (id: string) => setSelectedIds(prev => {
    const next = new Set(prev);
    if (next.has(id)) next.delete(id); else next.add(id);
    return next;
  });
  const bulkSelectableFindings = serverMode ? paginatedFindings : filteredFindings;
  const selectAllCritical = () => setSelectedIds(new Set(bulkSelectableFindings.filter(f => f.severity >= 5).map(f => f.finding_id)));
  const selectAllVisible = () => setSelectedIds(new Set(paginatedFindings.map(f => f.finding_id)));

  // Bulk triage (UX-002): one POST /api/findings/bulk-update for all selected
  // findings, then reflect each locally via the shared updateStatus prop so the
  // app-level optimistic state + persistence stay in sync. Uses the same status
  // strings as the single-row controls.
  const bulkSetStatus = async (status: string) => {
    const ids = Array.from(selectedIds);
    if (ids.length === 0 || bulkBusy) return;
    const previousEntries: UndoEntry[] = ids.map(id => {
      const finding = findings.find(f => f.finding_id === id);
      return {
        findingId: id,
        title: finding?.title || id,
        previous: statuses[id] || finding?.status || "open",
        next: status,
      };
    });
    setBulkBusy(true);
    setBulkMsg(tf("findings.applying_bulk", { status: statusLabel(status), count: formatNumber(ids.length), findings: findingWord(ids.length) }));
    try {
      const res = await fetch("/api/findings/bulk-update", {
        method: "POST",
        headers: llmHeaders(),
        body: JSON.stringify(ids.map(finding_id => ({ finding_id, status }))),
      });
      if (res.status === 403) throw new Error("requires operator or admin role");
      if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
      const out = await res.json() as { updated: number; failed: number };
      // The endpoint persists + broadcasts a finding_status WS event per item;
      // the dashboard reconciles from that / the next poll (no double write here).
      setBulkMsg(tf("findings.updated_result", { count: formatNumber(out.updated), findings: findingWord(out.updated), failed: out.failed ? tf("findings.failed_suffix", { count: formatNumber(out.failed) }) : "" }));
      if (out.updated > 0) recordUndo(previousEntries, true);
      setServerReload(v => v + 1);
      setSelectedIds(new Set());
    } catch (e) {
      setBulkMsg(tf("findings.bulk_failed", { detail: e instanceof Error ? e.message : requestFailed }));
    } finally {
      setBulkBusy(false);
    }
  };

  const analyzeSelected = async () => {
    const ids = Array.from(selectedIds);
    if (ids.length === 0 || analyzing) return;
    setAnalyzing(true);
    setAnalyzeMsg(tf("findings.submitting_ai", { count: formatNumber(ids.length), findings: findingWord(ids.length) }));
    try {
      const res = await fetch("/api/llm/analyze/batch", { method: "POST", headers: llmHeaders(), body: JSON.stringify({ finding_ids: ids }) });
      if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
      const { batch_id } = await res.json();
      for (let i = 0; i < 80; i += 1) {
        await new Promise(r => setTimeout(r, 1500));
        const s = await fetch(`/api/llm/batches/${batch_id}`, { headers: llmHeaders() });
        if (!s.ok) break;
        const st = await s.json();
        setAnalyzeMsg(tf("findings.analyzing_progress", { completed: st.completed, total: st.total, failed: st.failed ? tf("findings.failed_suffix", { count: st.failed }) : "", skipped: st.skipped ? tf("findings.skipped_suffix", { count: st.skipped }) : "" }));
        if (st.done) break;
      }
      await Promise.all(ids.map(fetchVerdict));
      setAnalyzeMsg(tf("findings.ai_complete", { count: formatNumber(ids.length), findings: findingWord(ids.length) }));
      setSelectedIds(new Set());
    } catch (e) {
      setAnalyzeMsg(tf("findings.ai_failed", { detail: e instanceof Error ? e.message : requestFailed }));
    } finally {
      setAnalyzing(false);
    }
  };

  const downloadCSV = async () => {
    let exportFindings = filteredFindings;
    if (serverMode) {
      try {
        const params = serverQueryParams(500, 0);
        const res = await fetch(`/api/findings?${params.toString()}`, { headers: llmHeaders() });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        exportFindings = Array.isArray(data) ? data : [];
      } catch (err) {
        setServerError(err instanceof Error ? tf("findings.csv_failed_detail", { detail: err.message }) : t("findings.csv_failed"));
        return;
      }
    }
    const headers = ["id", "title", "severity", "algorithm", "asset"];
    const rows = exportFindings.map((f) => [
      f.finding_id,
      f.title,
      f.severity,
      f.algorithm || "unknown",
      f.asset_ref
    ]);
    const csvContent = [
      headers.join(","),
      ...rows.map(r => r.map(val => `"${String(val).replace(/"/g, '""')}"`).join(","))
    ].join("\n");

    const blob = new Blob([csvContent], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.setAttribute("href", url);
    link.setAttribute("download", "findings.csv");
    link.style.visibility = "hidden";
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  const downloadJSON = () => {
    const cbom = {
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      components: components || []
    };
    const jsonContent = JSON.stringify(cbom, null, 2);
    const blob = new Blob([jsonContent], { type: "application/json;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.setAttribute("href", url);
    link.setAttribute("download", "cbom.json");
    link.style.visibility = "hidden";
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  const resolution = currentSelected ? getResolutionDetails(currentSelected.policy_rule_id, currentSelected.algorithm, currentSelected.description) : null;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-4 pb-2">
        <div className="relative">
          <input
            type="text"
            className="search-bar w-80 rounded-md border border-[#dfe5dc] px-3 py-1.5 text-sm placeholder-[#697469] focus:border-[#2f6fed] focus:outline-none dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9] dark:placeholder-[#6b7e6f]"
            placeholder={t("findings.search_placeholder")}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            data-testid="search-input"
            aria-label={t("findings.search_aria")}
          />
        </div>

        <div className="flex items-center gap-2">
          {/* UX-003 SLA-breach filter */}
          <label className="flex items-center gap-1 text-xs text-[#4d594f] dark:text-[#8fa991]">
            {t("findings.min_confidence")}
            <select
              aria-label={t("findings.min_confidence_aria")}
              value={minConfidence}
              onChange={event => setMinConfidence(Number(event.target.value) || 0)}
              className="h-9 rounded border border-[#dfe5dc] bg-white px-2 text-xs text-[#4d594f] dark:border-[#2a3a30] dark:bg-[#1a2620] dark:text-[#6b7e6f]"
            >
              <option value={0}>{t("findings.any")}</option>
              <option value={0.5}>50%</option>
              <option value={0.7}>70%</option>
              <option value={0.85}>85%</option>
            </select>
          </label>
          <button
            type="button"
            onClick={() => setSlaOnly((v) => !v)}
            disabled={!slaOnly && slaBreachIds.size === 0}
            aria-pressed={slaOnly}
            title={slaBreachIds.size === 0 ? t("findings.no_sla_breached") : t("findings.sla_filter_title")}
            className={`h-9 px-3 rounded border text-xs font-medium disabled:opacity-50 disabled:cursor-not-allowed ${
              slaOnly
                ? "border-[#efb7a5] bg-[#fff4ee] text-[#8b2d16] dark:border-[#f87171] dark:bg-[#2d1518] dark:text-[#f87171]"
                : "border-[#dfe5dc] bg-white text-[#4d594f] hover:bg-[#edf1ea] dark:border-[#2a3a30] dark:bg-[#1a2620] dark:text-[#6b7e6f] dark:hover:bg-[#22302a]"
            }`}
          >
            {t("findings.sla_breached")}{slaBreachIds.size > 0 ? tf("findings.count_suffix", { count: formatNumber(slaBreachIds.size) }) : ""}
          </button>
          <button
            onClick={() => void downloadCSV()}
            data-action="download-csv"
            disabled={totalCount === 0}
            className="h-9 px-3 rounded border border-[#dfe5dc] bg-white text-xs font-medium text-[#4d594f] hover:bg-[#edf1ea] disabled:opacity-50 disabled:cursor-not-allowed dark:border-[#2a3a30] dark:bg-[#1a2620] dark:text-[#6b7e6f] dark:hover:bg-[#22302a]"
            type="button"
            aria-label={t("findings.download_csv")}
          >
            {t("findings.download_csv")}
          </button>
          <button
            onClick={downloadJSON}
            data-action="download-json"
            disabled={!components || components.length === 0}
            className="h-9 px-3 rounded border border-[#dfe5dc] bg-white text-xs font-medium text-[#4d594f] hover:bg-[#edf1ea] disabled:opacity-50 disabled:cursor-not-allowed dark:border-[#2a3a30] dark:bg-[#1a2620] dark:text-[#6b7e6f] dark:hover:bg-[#22302a]"
            type="button"
            aria-label={t("findings.download_json")}
          >
            {t("findings.download_json")}
          </button>
          <button
            type="button"
            onClick={() => void openAuthenticatedResource("/api/report.html", "text/html")}
            className="flex h-9 items-center justify-center px-3 rounded border border-[#dfe5dc] bg-white text-xs font-medium text-[#4d594f] hover:bg-[#edf1ea] dark:border-[#2a3a30] dark:bg-[#1a2620] dark:text-[#6b7e6f] dark:hover:bg-[#22302a]"
            aria-label={t("findings.open_html_report_aria")}
          >
            {t("findings.open_html_report")}
          </button>
        </div>
      </div>

      <div
        className="flex flex-wrap items-center gap-2 rounded-md border border-[#dfe5dc] bg-white px-3 py-2 text-xs dark:border-[#2a3a30] dark:bg-[#1a2620]"
        role="region"
        aria-label={t("findings.saved_views_region")}
      >
        <label className="font-medium" htmlFor="saved-view-select">{t("findings.saved_views")}</label>
        <select
          id="saved-view-select"
          aria-label={t("findings.saved_views")}
          value={selectedViewId}
          onChange={event => applySavedView(event.target.value)}
          className="h-8 rounded border border-[#dfe5dc] bg-white px-2 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
        >
          <option value="">{t("findings.select_saved_view")}</option>
          {savedViews.map(view => (
            <option key={view.id} value={view.id}>{view.name}</option>
          ))}
        </select>
        <button
          type="button"
          onClick={() => void deleteSavedView()}
          disabled={!selectedViewId || !canManage}
          title={!canManage ? t("findings.delete_view_permission") : undefined}
          className="h-8 rounded border border-[#dfe5dc] bg-white px-2 font-medium hover:bg-[#edf1ea] disabled:opacity-40 dark:border-[#2a3a30] dark:bg-[#1a2620] dark:hover:bg-[#22302a]"
        >
          {t("findings.delete_view")}
        </button>
        <span className="mx-1 h-4 w-px bg-[#dfe5dc] dark:bg-[#2a3a30]" aria-hidden="true" />
        <input
          aria-label={t("findings.saved_view_name_aria")}
          value={viewName}
          maxLength={64}
          onChange={event => setViewName(event.target.value)}
          placeholder={t("findings.view_name_placeholder")}
          className="h-8 w-40 rounded border border-[#dfe5dc] bg-white px-2 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
        />
        <button
          type="button"
          onClick={() => void saveCurrentView()}
          disabled={!canManage}
          title={!canManage ? t("findings.save_view_permission") : undefined}
          className="h-8 rounded border border-[#dfe5dc] bg-white px-2 font-medium hover:bg-[#edf1ea] disabled:opacity-40 dark:border-[#2a3a30] dark:bg-[#1a2620] dark:hover:bg-[#22302a]"
        >
          {t("findings.save_current_view")}
        </button>
        {viewMsg && <span role="status" className="text-[#4d594f] dark:text-[#8fa991]">{viewMsg}</span>}
      </div>

      {/* Bulk triage toolbar. Selection + status actions are available to
          operator/admin (UX-002); the AI button additionally requires LLM enabled (LLM-022). */}
      {canManage && (
        <div className="mb-3 flex flex-wrap items-center gap-3 rounded-md border border-[#dfe5dc] bg-[#f7f8f5] px-3 py-2 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210]" role="region" aria-label={t("findings.bulk_region")}>
          <span className="font-semibold">{tf("findings.selected_count", { count: formatNumber(selectedIds.size) })}</span>
          <button type="button" onClick={selectAllCritical} className="rounded border border-[#dfe5dc] bg-white px-2 py-1 font-medium hover:bg-[#edf1ea] dark:border-[#2a3a30] dark:bg-[#1a2620] dark:hover:bg-[#22302a]">{t("findings.select_all_critical")}</button>
          <button type="button" onClick={selectAllVisible} className="rounded border border-[#dfe5dc] bg-white px-2 py-1 font-medium hover:bg-[#edf1ea] dark:border-[#2a3a30] dark:bg-[#1a2620] dark:hover:bg-[#22302a]">{t("findings.select_page")}</button>
          <button type="button" onClick={() => setSelectedIds(new Set())} disabled={selectedIds.size === 0} className="rounded px-2 py-1 font-medium text-[#697469] hover:underline disabled:opacity-40 dark:text-[#8fa991]">{t("findings.clear")}</button>

          <span className="mx-1 h-4 w-px bg-[#dfe5dc] dark:bg-[#2a3a30]" aria-hidden="true" />
          <span className="text-[#697469] dark:text-[#8fa991]">{t("findings.apply_to_selected")}</span>
          <button type="button" onClick={() => void bulkSetStatus("accepted_risk")} disabled={selectedIds.size === 0 || bulkBusy} className="rounded border border-[#dfe5dc] bg-white px-2 py-1 font-medium hover:bg-[#edf1ea] disabled:opacity-40 dark:border-[#2a3a30] dark:bg-[#1a2620] dark:hover:bg-[#22302a]">{t("findings.accept_risk")}</button>
          <button type="button" onClick={() => void bulkSetStatus("remediated")} disabled={selectedIds.size === 0 || bulkBusy} className="rounded border border-[#dfe5dc] bg-white px-2 py-1 font-medium hover:bg-[#edf1ea] disabled:opacity-40 dark:border-[#2a3a30] dark:bg-[#1a2620] dark:hover:bg-[#22302a]">{t("findings.mark_remediated")}</button>
          <button type="button" onClick={() => void bulkSetStatus("false_positive")} disabled={selectedIds.size === 0 || bulkBusy} className="rounded border border-[#dfe5dc] bg-white px-2 py-1 font-medium hover:bg-[#edf1ea] disabled:opacity-40 dark:border-[#2a3a30] dark:bg-[#1a2620] dark:hover:bg-[#22302a]">{t("findings.false_positive")}</button>
          {bulkMsg && <span className="text-[#4d594f] dark:text-[#8fa991]" role="status">{bulkMsg}</span>}

          {canAnalyze && (
            <>
              <span className="mx-1 h-4 w-px bg-[#dfe5dc] dark:bg-[#2a3a30]" aria-hidden="true" />
              <button
                type="button"
                onClick={analyzeSelected}
                disabled={selectedIds.size === 0 || analyzing}
                className="rounded bg-[#2f6fed] px-3 py-1 font-semibold text-white hover:bg-[#2560d0] disabled:opacity-50"
              >
                {analyzing ? t("findings.analyzing") : `${t("findings.analyze_selected")}${selectedIds.size ? tf("findings.count_suffix", { count: formatNumber(selectedIds.size) }) : ""}`}
              </button>
              {analyzeMsg && <span className="text-[#4d594f] dark:text-[#8fa991]" role="status">{analyzeMsg}</span>}
            </>
          )}
        </div>
      )}

      {serverError && (
        <div role="alert" className="rounded border border-[#efd2c8] bg-[#fff4ee] px-3 py-2 text-xs text-[#8b2d16] dark:border-[#5a2a22] dark:bg-[#2a1512] dark:text-[#f87171]">
          {serverError}
        </div>
      )}

      <div className="max-h-[60vh] overflow-auto" aria-busy={serverMode && serverLoading}>
        <table className="w-full min-w-[820px] text-left text-sm" role="table">
          <thead className="sticky top-0 z-10 border-b border-[#dfe5dc] bg-white text-xs uppercase text-[#697469] dark:border-[#2a3a30] dark:bg-[#1a2620] dark:text-[#8fa991]">
            <tr>
              {canManage && (
                <th className="py-2 pr-2" scope="col">
                  <input
                    type="checkbox"
                    aria-label={t("findings.select_all_visible_aria")}
                    checked={paginatedFindings.length > 0 && paginatedFindings.every(f => selectedIds.has(f.finding_id))}
                    onChange={e => e.target.checked ? selectAllVisible() : setSelectedIds(new Set())}
                  />
                </th>
              )}
              <th
                onClick={() => handleSort("severity")}
                className={`py-2 pr-3 cursor-pointer select-none hover:text-[#17211c] dark:hover:text-[#e8ede9] ${
                  sortCol === "severity"
                    ? (sortDir === "asc" ? "sorted asc ascending" : "sorted desc descending")
                    : ""
                }`}
                data-sort-col="severity"
                scope="col"
                aria-sort={sortCol === "severity" ? (sortDir === "asc" ? "ascending" : "descending") : "none"}
              >
                {t("label.severity")} {sortCol === "severity" ? (sortDir === "asc" ? <ChevronUp size={12} className="inline" /> : <ChevronDown size={12} className="inline" />) : null}
              </th>
              <th className="py-2 pr-3" scope="col">{t("findings.column_finding")}</th>
              <th className="py-2 pr-3" scope="col">{t("findings.column_asset")}</th>
              <th
                onClick={() => handleSort("algorithm")}
                className={`py-2 pr-3 cursor-pointer select-none hover:text-[#17211c] dark:hover:text-[#e8ede9] ${
                  sortCol === "algorithm"
                    ? (sortDir === "asc" ? "sorted asc ascending" : "sorted desc descending")
                    : ""
                }`}
                data-sort-col="algorithm"
                scope="col"
                aria-sort={sortCol === "algorithm" ? (sortDir === "asc" ? "ascending" : "descending") : "none"}
              >
                {t("label.algorithm")} {sortCol === "algorithm" ? (sortDir === "asc" ? <ChevronUp size={12} className="inline" /> : <ChevronDown size={12} className="inline" />) : null}
              </th>
              <th className="py-2 pr-3" scope="col">{t("findings.column_rule")}</th>
              <th className="py-2" scope="col"><span className="sr-only">{t("findings.column_history")}</span></th>
            </tr>
          </thead>
          <tbody>
            {paginatedFindings.map((finding) => {
              const status = statuses[finding.finding_id] || normalizeFindingStatus(finding.status);
              let rowClass = "border-b border-[#edf1ea] hover:bg-[#edf1ea]/40 cursor-pointer transition-colors dark:border-[#2a3a30] dark:hover:bg-[#22302a]/40";
              if (status === "accepted_risk") {
                rowClass += " opacity-50 muted accepted";
              } else if (status === "remediated") {
                rowClass += " opacity-50 muted remediated";
              } else if (status === "false_positive") {
                rowClass += " opacity-50 muted false-positive";
              }

              const comp = components.find(c => c.bom_ref === finding.asset_ref);
              const filePath = comp ? comp.file_path : null;

              return (
                <tr
                  key={finding.finding_id}
                  className={rowClass}
                  onClick={() => setSelected(finding)}
                >
                  {canManage && (
                    <td className="py-2 pr-2" onClick={e => e.stopPropagation()}>
                      <input
                        type="checkbox"
                        aria-label={tf("findings.select_finding_aria", { title: finding.title })}
                        checked={selectedIds.has(finding.finding_id)}
                        onChange={() => toggleSelect(finding.finding_id)}
                      />
                    </td>
                  )}
                  <td className="py-2 pr-3"><SeverityBadge severity={finding.severity} /></td>
                  <td className="py-2 pr-3">
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={(event) => {
                          event.stopPropagation();
                          setSelected(finding);
                        }}
                        className="text-left font-medium hover:underline focus:outline-none focus-visible:ring-2 focus-visible:ring-[#17211c] dark:text-[#e8ede9]"
                        aria-label={tf("findings.open_finding_aria", { title: finding.title, severity: finding.severity })}
                      >
                        {finding.title}
                      </button>
                      <UsageContextBadge description={finding.description} />
                      {verdicts[finding.finding_id] && <VerdictBadge v={verdicts[finding.finding_id]} />}
                      {status === "accepted_risk" && <span className="badge bg-[#edf1ea] text-[#4d594f] text-xs px-2 py-0.5 rounded font-medium dark:bg-[#22302a] dark:text-[#6b7e6f]">{t("findings.badge_accepted")}</span>}
                      {status === "false_positive" && <span className="badge bg-[#edf1ea] text-[#4d594f] text-xs px-2 py-0.5 rounded font-medium dark:bg-[#22302a] dark:text-[#6b7e6f]">{t("action.false_positive")}</span>}
                      {status === "remediated" && <span className="badge bg-[#edf1ea] text-[#4d594f] text-xs px-2 py-0.5 rounded font-medium dark:bg-[#22302a] dark:text-[#6b7e6f]">{t("action.remediated")}</span>}
                    </div>
                    <div className="max-w-[420px] truncate text-xs text-[#697469] dark:text-[#8fa991]">{finding.description}</div>
                    {filePath && (
                      <div className="text-[11px] font-mono text-[#11845b] mt-0.5 truncate max-w-[420px] dark:text-[#3da06a]" title={filePath}>
                        {filePath}
                      </div>
                    )}
                  </td>
                  <td className="py-2 pr-3 max-w-[240px] truncate dark:text-[#8fa991]">{finding.asset_ref}</td>
                  <td className="py-2 pr-3 dark:text-[#e8ede9]">{finding.algorithm || t("findings.unknown")}</td>
                  <td className="py-2 pr-3 font-mono text-xs dark:text-[#8fa991]">{finding.policy_rule_id}</td>
                  <td className="py-2">
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        setTimelineFindingId(finding.finding_id);
                      }}
                      className="flex h-7 w-7 items-center justify-center rounded border border-[#dfe5dc] bg-white text-[#697469] hover:bg-[#edf1ea] hover:text-[#17211c] dark:border-[#2a3a30] dark:bg-[#1a2620] dark:text-[#6b7e6f] dark:hover:bg-[#22302a] dark:hover:text-[#e8ede9]"
                      aria-label={tf("findings.view_history_aria", { title: finding.title })}
                      title={t("findings.view_history_title")}
                    >
                      <Clock size={13} aria-hidden="true" />
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {totalCount === 0 && <Empty label={t("findings.no_findings")} />}

      {totalCount > 0 && (
        <div className="flex items-center justify-between border-t border-[#dfe5dc] pt-4 mt-4 dark:border-[#2a3a30]">
          <span className="text-xs text-[#697469] dark:text-[#8fa991]" data-testid="findings-pagination-summary">
            {tf("findings.pagination_summary", { start: formatNumber(shownStart), end: formatNumber(shownEnd), total: formatNumber(totalCount) })}
            {serverMode && serverLoading ? t("cbom.loading_suffix") : ""}
          </span>
          <div className="flex gap-2">
            <button
              onClick={() => setPage(p => Math.max(1, p - 1))}
              disabled={page === 1}
              data-action="prev-page"
              className="h-8 px-3 rounded border border-[#dfe5dc] bg-white text-xs font-medium text-[#4d594f] hover:bg-[#edf1ea] disabled:opacity-50 disabled:cursor-not-allowed dark:border-[#2a3a30] dark:bg-[#1a2620] dark:text-[#6b7e6f] dark:hover:bg-[#22302a]"
              type="button"
              aria-label={t("findings.previous_page_aria")}
            >
              {t("cbom.previous")}
            </button>
            <button
              onClick={() => setPage(p => Math.min(totalPages, p + 1))}
              disabled={page === totalPages}
              data-action="next-page"
              className="h-8 px-3 rounded border border-[#dfe5dc] bg-white text-xs font-medium text-[#4d594f] hover:bg-[#edf1ea] disabled:opacity-50 disabled:cursor-not-allowed dark:border-[#2a3a30] dark:bg-[#1a2620] dark:text-[#6b7e6f] dark:hover:bg-[#22302a]"
              type="button"
              aria-label={t("findings.next_page_aria")}
            >
              {t("cbom.next")}
            </button>
          </div>
        </div>
      )}

      {timelineFindingId && (
        <FindingTimeline
          findingId={timelineFindingId}
          onClose={() => setTimelineFindingId(null)}
        />
      )}

      {currentSelected && resolution && (
        <FocusTrap active={!!currentSelected} onEscape={() => setSelected(null)}>
          <div className="finding-drawer fixed inset-y-0 inset-0 z-50 flex justify-end bg-black/40 backdrop-blur-sm transition-opacity dark:bg-black/55" data-testid="finding-drawer" onClick={() => setSelected(null)} role="dialog" aria-modal="true" aria-labelledby="finding-drawer-title">
            <div className="h-full w-full max-w-xl bg-white p-6 shadow-2xl overflow-y-auto animate-slide-in flex flex-col text-[#17211c] dark:bg-[#1a2620] dark:text-[#e8ede9]" onClick={(e) => e.stopPropagation()}>
              <div className="flex items-start justify-between border-b border-[#dfe5dc] pb-4 mb-4 dark:border-[#2a3a30]">
                <div>
                  <h3 id="finding-drawer-title" className="text-lg font-bold tracking-tight">{currentSelected.title}</h3>
                  <div className="flex gap-2 items-center mt-2">
                    <SeverityBadge severity={currentSelected.severity} />
                    <span className="font-mono text-xs text-[#697469] dark:text-[#8fa991]">{currentSelected.policy_rule_id}</span>
                  </div>
                </div>
                <button
                  onClick={() => setSelected(null)}
                  className="p-1 rounded-md text-[#4d594f] hover:bg-[#edf1ea] dark:text-[#6b7e6f] dark:hover:bg-[#22302a]"
                  type="button"
                  aria-label={t("findings.drawer_close_aria")}
                >
                  <X size={20} aria-hidden="true" />
                </button>
              </div>

              <div className="space-y-4 flex-1">
                <div className="rounded border border-[#dfe5dc] bg-[#f7f8f5] p-3 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210]">
                  <div className="mb-2 font-semibold uppercase tracking-wider text-[#697469] dark:text-[#8fa991]">{t("findings.scan_provenance")}</div>
                  <div className="grid grid-cols-2 gap-2">
                    <div><strong>{t("findings.provenance_agent")}</strong> {currentSelectedAgent?.hostname || currentSelected.hostname || currentSelected.host_uuid}</div>
                    <div><strong>{t("findings.provenance_agent_version")}</strong> {currentSelectedAgent?.agent_version || currentSelected.agent_version || t("findings.unknown")}</div>
                    <div><strong>{t("findings.provenance_os")}</strong> {currentSelectedAgent ? `${currentSelectedAgent.os_name} ${currentSelectedAgent.os_version}` : t("findings.unknown")}</div>
                    <div><strong>{t("findings.provenance_ip_dns")}</strong> {currentSelectedAgent?.observed_ip || t("findings.unknown")} / {currentSelectedAgent?.dns_name || t("findings.unknown")}</div>
                    <div><strong>{t("findings.provenance_scan_id")}</strong> <span className="font-mono">{currentSelected.telemetry_id || currentSelectedAgent?.last_scan_id || t("findings.unknown")}</span></div>
                    <div><strong>{t("findings.provenance_observed")}</strong> {formatDate(currentSelected.scan_finished || currentSelected.created_at, "n/a")}</div>
                  </div>
                </div>
                <div>
                  <span className="block text-xs font-semibold text-[#697469] uppercase tracking-wider mb-1 dark:text-[#8fa991]">{t("findings.impacted_asset")}</span>
                  <span className="font-mono text-sm block bg-[#f7f8f5] p-2 rounded border border-[#dfe5dc] max-w-full overflow-x-auto dark:bg-[#0d1210] dark:border-[#2a3a30] dark:text-[#e8ede9]">{currentSelected.asset_ref}</span>
                </div>

                {currentSelectedFilePath && (
                  <div>
                    <span className="block text-xs font-semibold text-[#697469] uppercase tracking-wider mb-1 dark:text-[#8fa991]">{t("findings.source_file_path")}</span>
                    <span className="font-mono text-sm block bg-[#f7f8f5] p-2 rounded border border-[#dfe5dc] max-w-full overflow-x-auto text-[#11845b] dark:bg-[#0d1210] dark:border-[#2a3a30] dark:text-[#3da06a]">{currentSelectedFilePath}</span>
                  </div>
                )}

                <div>
                  <span className="block text-xs font-semibold text-[#697469] uppercase tracking-wider mb-1 dark:text-[#8fa991]">{t("findings.algorithm_observed")}</span>
                  <span className="font-medium text-sm dark:text-[#e8ede9]">{currentSelected.algorithm || t("findings.unknown")}</span>
                </div>

                <div>
                  <span className="block text-xs font-semibold text-[#697469] uppercase tracking-wider mb-1 dark:text-[#8fa991]">{t("findings.scanner_confidence")}</span>
                  <div className="flex items-center gap-2">
                    <span className="font-medium text-sm dark:text-[#e8ede9]" data-testid="confidence-rating">
                      {formatPercent(currentSelected.confidence || 0.82, { maximumFractionDigits: 0 })}
                    </span>
                    {currentSelected.confidence && currentSelected.confidence >= 0.85 ? (
                      <span className="inline-block rounded bg-green-100 text-green-800 text-[10px] px-1.5 py-0.5 font-semibold dark:bg-[#0f2a1a] dark:text-[#4ade80]">
                        {t("findings.confidence_high")}
                      </span>
                    ) : currentSelected.confidence && currentSelected.confidence >= 0.5 ? (
                      <span className="inline-block rounded bg-sky-100 text-sky-800 text-[10px] px-1.5 py-0.5 font-semibold dark:bg-[#152238] dark:text-[#60a5fa]">
                        {t("findings.confidence_medium")}
                      </span>
                    ) : (
                      <span className="inline-block rounded bg-amber-100 text-amber-800 text-[10px] px-1.5 py-0.5 font-semibold dark:bg-[#2d2010] dark:text-[#fbbf24]">
                        {t("findings.confidence_low")}
                      </span>
                    )}
                  </div>
                  <UsageContextBadge description={currentSelected.description} />
                </div>

                <div>
                  <span className="block text-xs font-semibold text-[#697469] uppercase tracking-wider mb-1 dark:text-[#8fa991]">{t("findings.telemetry_context")}</span>
                  <p className="text-sm text-[#4d594f] mt-1 dark:text-[#6b7e6f]">{currentSelected.description}</p>
                </div>

                <div className="border-t border-[#dfe5dc] pt-4 dark:border-[#2a3a30]">
                  <span className="block text-xs font-semibold text-[#697469] uppercase tracking-wider mb-2 dark:text-[#8fa991]">{t("findings.remediation_blueprint")}</span>
                  <div className="bg-[#eef2ec] border border-[#cbd5c7] rounded-md p-3 text-sm font-medium mb-3 text-[#17211c] dark:bg-[#22302a] dark:border-[#2a3a30] dark:text-[#e8ede9]">
                    {resolution.recommendation}
                  </div>
                  <span className="block text-xs font-semibold text-[#697469] uppercase tracking-wider mb-2 dark:text-[#8fa991]">{t("findings.resolution_steps")}</span>
                  <ul className="list-disc pl-5 text-sm text-[#4d594f] space-y-2 dark:text-[#6b7e6f]">
                    {resolution.steps.map((step, idx) => (
                      <li key={idx}>{step}</li>
                    ))}
                  </ul>
                </div>

                <div>
                  <span className="block text-xs font-semibold text-[#697469] uppercase tracking-wider mb-2 dark:text-[#8fa991]">{t("findings.remediation_example")}</span>
                  <pre className="bg-[#17211c] text-white p-3 rounded-md font-mono text-xs overflow-x-auto leading-relaxed dark:bg-[#0d1210]">
                    <code>{resolution.code}</code>
                  </pre>
                </div>
              </div>

              <div className="border-t border-[#dfe5dc] pt-4 mt-6 flex flex-wrap gap-2 justify-between items-center dark:border-[#2a3a30]">
                <div className="flex gap-2">
                  <button
                    onClick={() => applyStatus(currentSelected, "accepted_risk")}
                    data-action="accept-risk"
                    className="h-9 px-3 rounded bg-amber-500 text-white text-xs font-medium hover:bg-amber-600"
                    type="button"
                    aria-label={t("findings.accept_risk_aria")}
                  >
                    {t("action.accept_risk")}
                  </button>
                  <button
                    onClick={() => applyStatus(currentSelected, "false_positive")}
                    data-action="false-positive"
                    className="h-9 px-3 rounded bg-blue-500 text-white text-xs font-medium hover:bg-blue-600"
                    type="button"
                    aria-label={t("findings.mark_false_positive_aria")}
                  >
                    {t("findings.mark_false_positive")}
                  </button>
                  <button
                    onClick={() => applyStatus(currentSelected, "remediated")}
                    data-action="remediated"
                    className="h-9 px-3 rounded bg-[#11845b] text-white text-xs font-medium hover:bg-[#159a6b] dark:bg-[#0e6b4a] dark:hover:bg-[#0d8055]"
                    type="button"
                    aria-label={t("findings.mark_remediated_aria")}
                  >
                    {t("findings.mark_remediated_button")}
                  </button>
                </div>
                <button
                  onClick={() => setSelected(null)}
                  className="h-9 px-4 rounded bg-[#17211c] text-white text-sm font-medium hover:bg-[#25322b] dark:bg-[#2a3a32] dark:hover:bg-[#3a4a42]"
                  type="button"
                  aria-label={t("findings.close_blueprint_aria")}
                >
                  {t("findings.close_blueprint")}
                </button>
              </div>
            </div>
          </div>
        </FocusTrap>
      )}

      {undoState && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-4 right-4 z-[60] flex items-center gap-3 rounded-md border border-[#dfe5dc] bg-white px-3 py-2 text-xs shadow-lg dark:border-[#2a3a30] dark:bg-[#1a2620] dark:text-[#e8ede9]"
        >
          <span>{undoState.label}</span>
          <button
            type="button"
            onClick={() => void undoLastTriage()}
            data-action="undo-last-triage"
            className="rounded border border-[#dfe5dc] bg-[#f7f8f5] px-2 py-1 font-semibold hover:bg-[#edf1ea] dark:border-[#2a3a30] dark:bg-[#0d1210] dark:hover:bg-[#22302a]"
          >
            {t("findings.undo")}
          </button>
        </div>
      )}
    </div>
  );
}
