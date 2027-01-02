import { useCallback, useEffect, useState, type FormEvent } from "react";
import { errorMessage } from "../apiError";
import { isStepUpRequiredResponse, requestStepUpToken } from "../stepUp";
import { StepUpForm } from "./StepUpForm";
import { useFormat } from "../i18n";

type Scenario = {
  id: string;
  name: string;
  severity: string;
  urgency: string;
  summary: string;
  affected_algorithms: string[];
  safe_algorithms?: string[];
  replacement_targets: Record<string, string>;
  default_replacement: string;
  recommended_profile?: string;
  containment_steps: string[];
};

type PriorityFactor = { code: string; points: number; detail: string };

type CrisisAction = {
  action_id?: string;
  finding_id: string;
  host_uuid: string;
  hostname?: string;
  business_service: string;
  owner?: string;
  criticality: string;
  title: string;
  algorithm?: string;
  target_algorithm: string;
  severity: number;
  asset_ref?: string;
  config_path?: string;
  service?: string;
  migration_profile?: string;
  automation: string;
  automation_reason: string;
  suggestion_id?: string;
  recipe_id?: string;
  recipe_version?: number;
  recipe_title?: string;
  recipe_summary?: string;
  priority_score: number;
  priority_rank: number;
  priority_level: string;
  priority_label: string;
  priority_factors: PriorityFactor[];
  recommended_steps: string[];
  status: string;
  command_id?: string;
  case_id?: string;
  last_error?: string;
  verified_at?: string;
  verified_by?: string;
  verification_note?: string;
  sla_hours?: number;
  sla_due_at?: string;
  sla_breached?: boolean;
};

type BusinessService = {
  business_service: string;
  priority_rank: number;
  priority_score: number;
  priority_level: string;
  criticality: string;
  owners: string[];
  assets_total: number;
  assets_affected: number;
  open_findings: number;
  critical_findings: number;
  high_findings: number;
  medium_findings: number;
  low_findings: number;
  auto_actions: number;
  assisted_actions: number;
  manual_actions: number;
  in_flight_migrations: number;
};

type CrisisSummary = {
  assets_total: number;
  assets_affected: number;
  decommissioned_assets_excluded: number;
  business_services_affected: number;
  open_findings: number;
  critical_findings: number;
  high_findings: number;
  medium_findings: number;
  low_findings: number;
  info_findings: number;
  auto_actions: number;
  assisted_actions: number;
  manual_actions: number;
  priority_counts: Record<string, number>;
  in_flight_migrations: number;
  top_priority_level: string;
};

type CrisisAssessment = {
  schema_version: string;
  generated_at: string;
  scenario: Scenario;
  summary: CrisisSummary;
  business_services: BusinessService[];
  actions: CrisisAction[];
};

type TrafficBlockRule = {
  cidr: string;
  direction: string;
  protocol: string;
  port: number;
};

type CrisisTrafficBlocksView = {
  plan_id: string;
  rules: TrafficBlockRule[];
  policy_version: string;
  containment_active: boolean;
  effective: boolean;
};

type CrisisPlan = {
  plan_id: string;
  title: string;
  status: string;
  change_ticket?: string;
  created_by?: string;
  created_at: string;
  updated_at: string;
  resolved_at?: string;
  schema_version: string;
  scenario: Scenario;
  summary: CrisisSummary;
  business_services: BusinessService[];
  actions: CrisisAction[];
  progress?: {
    open: number;
    in_progress: number;
    blocked: number;
    done: number;
    dismissed: number;
    auto_with_command: number;
    with_case: number;
    sla_breached?: number;
  };
  containment_policy_version?: string;
  previous_policy_version?: string;
  containment_activated_at?: string;
  containment_activated_by?: string;
  traffic_blocks?: TrafficBlockRule[];
  traffic_policy_version?: string;
  traffic_blocking_active?: boolean;
};

type ExecuteResponse = {
  plan_id: string;
  dry_run: boolean;
  attempted: number;
  enqueued: number;
  blocked: number;
  skipped: number;
  results: Array<{ action_id: string; finding_id?: string; status: string; command_id?: string; http_status?: number; reason?: string }>;
};

type CasesResponse = {
  plan_id: string;
  created: number;
  actions_linked: number;
  cases: Array<{ case_id: string; business_service: string; priority: string; action_count: number; finding_count: number }>;
};

type CrisisDrillCheck = {
  name: string;
  status: string;
  detail: string;
};

type CrisisDrillReadiness = {
  ready: boolean;
  status: string;
  score: number;
  passed: number;
  warnings: number;
  failed: number;
  checks: CrisisDrillCheck[];
  gaps: string[];
};

type CrisisDrillResponse = {
  schema_version: string;
  drill_id: string;
  run_at: string;
  tenant_id: string;
  run_by?: string;
  title: string;
  scenario: Scenario;
  summary: CrisisSummary;
  business_services: BusinessService[];
  actions: CrisisAction[];
  readiness: CrisisDrillReadiness;
  persisted: boolean;
};

type CrisisDrillSummary = {
  drill_id: string;
  tenant_id: string;
  actor: string;
  title: string;
  scenario_id: string;
  ready: boolean;
  status: string;
  score: number;
  passed: number;
  warnings: number;
  failed: number;
  created_at: string;
};

type CrisisTriggerRule = {
  rule_id: string;
  tenant_id?: string;
  name: string;
  enabled: boolean;
  scenario_id?: string;
  affected_algorithms: string[];
  title?: string;
  min_severity: number;
  min_findings: number;
  auto_contain: boolean;
  cooldown_minutes: number;
  created_by?: string;
  created_at: string;
  updated_at: string;
  last_triggered_at?: string;
  last_plan_id?: string;
};

type CrisisTriggerOutcome = {
  rule_id: string;
  rule_name?: string;
  tenant_id?: string;
  status: string;
  reason?: string;
  matched_findings: number;
  min_findings: number;
  min_severity: number;
  plan_id?: string;
  containment_policy_version?: string;
  containment_error?: string;
};

type CrisisNarrativeResponse = {
  schema_version: string;
  narrative_id?: string;
  plan_id: string;
  generated_at: string;
  source: string;
  llm_used: boolean;
  advisory_only: boolean;
  human_review_required: boolean;
  model?: string;
  audience?: string;
  edited?: boolean;
  edited_by?: string;
  edited_at?: string;
  edit_count?: number;
  executive_summary: string;
  key_risks: string[];
  recommended_next_steps: string[];
  citations: string[];
  fallback_reason?: string;
  review_status?: string;
  review_note?: string;
  reviewed_by?: string;
  reviewed_at?: string;
  evidence_sha256: string;
  guardrails: {
    bounded_evidence: boolean;
    max_evidence_bytes: number;
    dlp_sanitized: boolean;
    injection_detected: boolean;
    injection_marker_count: number;
    llm_attempted: boolean;
    llm_validated: boolean;
    schema_valid: boolean;
    citations_valid: boolean;
    citation_count: number;
    prompt_name: string;
    prompt_version: string;
  };
};

type CrisisPortfolioService = {
  business_service: string;
  criticality: string;
  plans: number;
  open_findings: number;
  critical_findings: number;
  high_findings: number;
  assets_affected: number;
  actions_total: number;
  actions_open: number;
  actions_blocked: number;
  actions_done: number;
  auto_actions: number;
  sla_breached_actions: number;
};

type CrisisPortfolio = {
  schema_version: string;
  tenant_id: string;
  generated_at: string;
  summary: {
    plans_total: number;
    plans_by_status: Record<string, number>;
    plans_by_severity: Record<string, number>;
    open_plans: number;
    containment_active_plans: number;
    oldest_open_plan_age_seconds: number;
    actions_total: number;
    actions_by_status: Record<string, number>;
    actions_by_automation: Record<string, number>;
    open_actions: number;
    blocked_actions: number;
    verified_actions: number;
    sla_breached_actions: number;
    linked_cases: number;
    open_linked_cases: number;
  };
  services: CrisisPortfolioService[];
  services_truncated: boolean;
};

type CrisisNarrativeRevision = {
  revision_id: string;
  narrative_id: string;
  revision_number: number;
  edited_by?: string;
  edit_note?: string;
  created_at: string;
};

function authHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

function automationClass(mode: string) {
  switch (mode) {
    case "auto":
      return "bg-[#dff3e9] text-[#0f6847] dark:bg-[#0f2a1a] dark:text-[#4ade80]";
    case "assisted":
      return "bg-[#fff0d6] text-[#7a3e00] dark:bg-[#2d1f0f] dark:text-[#fbbf24]";
    default:
      return "bg-[#edf1ea] text-[#4d594f] dark:bg-[#22302a] dark:text-[#a8bbab]";
  }
}

function priorityClass(level: string) {
  switch (level) {
    case "P0":
      return "bg-[#8b2d16] text-white dark:bg-[#f87171] dark:text-[#1a0f0d]";
    case "P1":
      return "bg-[#ffe3dc] text-[#8b2d16] dark:bg-[#2d1518] dark:text-[#f87171]";
    case "P2":
      return "bg-[#fff0d6] text-[#7a3e00] dark:bg-[#2d1f0f] dark:text-[#fbbf24]";
    default:
      return "bg-[#edf1ea] text-[#4d594f] dark:bg-[#22302a] dark:text-[#a8bbab]";
  }
}

function statusClass(status: string) {
  switch (status) {
    case "resolved":
      return "bg-[#dff3e9] text-[#0f6847] dark:bg-[#0f2a1a] dark:text-[#4ade80]";
    case "mitigating":
      return "bg-[#fff0d6] text-[#7a3e00] dark:bg-[#2d1f0f] dark:text-[#fbbf24]";
    default:
      return "bg-[#dbeafe] text-[#1e40af] dark:bg-[#152238] dark:text-[#60a5fa]";
  }
}

function drillStatusClass(status: string) {
  return status === "ready"
    ? "bg-[#dff3e9] text-[#0f6847] dark:bg-[#0f2a1a] dark:text-[#4ade80]"
    : "bg-[#fff0d6] text-[#7a3e00] dark:bg-[#2d1f0f] dark:text-[#fbbf24]";
}

function checkStatusClass(status: string) {
  switch (status) {
    case "pass":
      return "bg-[#dff3e9] text-[#0f6847] dark:bg-[#0f2a1a] dark:text-[#4ade80]";
    case "warn":
      return "bg-[#fff0d6] text-[#7a3e00] dark:bg-[#2d1f0f] dark:text-[#fbbf24]";
    default:
      return "bg-[#ffe3dc] text-[#8b2d16] dark:bg-[#2d1518] dark:text-[#f87171]";
  }
}


function coerceTrafficRule(raw: unknown): TrafficBlockRule {
  const value = (raw && typeof raw === "object" ? raw : {}) as Partial<TrafficBlockRule>;
  return {
    cidr: String(value.cidr || ""),
    direction: String(value.direction || "both"),
    protocol: String(value.protocol || "any"),
    port: Number(value.port || 0),
  };
}

function normalizeTrafficView(data: unknown, fallbackPlan?: CrisisPlan | null): CrisisTrafficBlocksView {
  if (data && typeof data === "object" && !Array.isArray(data)) {
    const view = data as Partial<CrisisTrafficBlocksView>;
    return {
      plan_id: String(view.plan_id || fallbackPlan?.plan_id || ""),
      rules: Array.isArray(view.rules) ? view.rules.map(coerceTrafficRule) : [],
      policy_version: String(view.policy_version || "crisis-traffic-none"),
      containment_active: Boolean(view.containment_active),
      effective: Boolean(view.effective),
    };
  }
  const planRules = Array.isArray(fallbackPlan?.traffic_blocks)
    ? fallbackPlan!.traffic_blocks!.map(coerceTrafficRule)
    : [];
  const containment = Boolean(fallbackPlan?.containment_policy_version) && fallbackPlan?.status !== "resolved";
  return {
    plan_id: fallbackPlan?.plan_id || "",
    rules: planRules,
    policy_version: fallbackPlan?.traffic_policy_version || "crisis-traffic-none",
    containment_active: containment,
    effective: Boolean(fallbackPlan?.traffic_blocking_active),
  };
}

const cardClass = "rounded border border-[#dfe5dc] bg-[#f7f8f5] p-2 dark:border-[#2a3a30] dark:bg-[#0d1210]";

export function CrisisResponsePanel() {
  const { formatDateTime: formatTime, formatPercentValue } = useFormat();
  const role = (typeof localStorage !== "undefined" && localStorage.getItem("janus_role")) || "";
  const canManage = ["operator", "admin"].includes(role);
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [selectedScenarioId, setSelectedScenarioId] = useState("");
  const [customAlgorithms, setCustomAlgorithms] = useState("");
  const [customTitle, setCustomTitle] = useState("");
  const [planTitle, setPlanTitle] = useState("");
  const [changeTicket, setChangeTicket] = useState("");
  const [plans, setPlans] = useState<CrisisPlan[]>([]);
  const [assessment, setAssessment] = useState<CrisisAssessment | null>(null);
  const [plan, setPlan] = useState<CrisisPlan | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadingPlans, setLoadingPlans] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [executeResult, setExecuteResult] = useState<ExecuteResponse | null>(null);
  const [casesResult, setCasesResult] = useState<CasesResponse | null>(null);
  const [drillResult, setDrillResult] = useState<CrisisDrillResponse | null>(null);
  const [drills, setDrills] = useState<CrisisDrillSummary[]>([]);
  const [triggers, setTriggers] = useState<CrisisTriggerRule[]>([]);
  const [triggerName, setTriggerName] = useState("");
  const [triggerScenarioId, setTriggerScenarioId] = useState("qday_public_key");
  const [triggerAlgorithms, setTriggerAlgorithms] = useState("");
  const [triggerTitle, setTriggerTitle] = useState("");
  const [triggerMinSeverity, setTriggerMinSeverity] = useState(5);
  const [triggerMinFindings, setTriggerMinFindings] = useState(1);
  const [triggerAutoContain, setTriggerAutoContain] = useState(false);
  const [triggerCooldown, setTriggerCooldown] = useState(60);
  const [triggerEnabled, setTriggerEnabled] = useState(true);
  const [editingTriggerId, setEditingTriggerId] = useState("");
  const [triggerOutcome, setTriggerOutcome] = useState<CrisisTriggerOutcome | null>(null);
  const [portfolio, setPortfolio] = useState<CrisisPortfolio | null>(null);
  const [narrative, setNarrative] = useState<CrisisNarrativeResponse | null>(null);
  const [narrativeAudience, setNarrativeAudience] = useState<"executive" | "technical" | "regulatory">("executive");
  const [narrativeReviewNote, setNarrativeReviewNote] = useState("");
  const [narrativeEditOpen, setNarrativeEditOpen] = useState(false);
  const [narrativeEditSummary, setNarrativeEditSummary] = useState("");
  const [narrativeEditRisks, setNarrativeEditRisks] = useState("");
  const [narrativeEditSteps, setNarrativeEditSteps] = useState("");
  const [narrativeEditNote, setNarrativeEditNote] = useState("");
  const [narrativeRevisions, setNarrativeRevisions] = useState<CrisisNarrativeRevision[]>([]);
  const [trafficView, setTrafficView] = useState<CrisisTrafficBlocksView | null>(null);
  const [trafficRules, setTrafficRules] = useState<TrafficBlockRule[]>([]);
  const [stepUpOpen, setStepUpOpen] = useState(false);
  const [stepUpBusy, setStepUpBusy] = useState(false);
  const [stepUpError, setStepUpError] = useState("");

  const clearNarrative = () => {
    setNarrative(null);
    setNarrativeReviewNote("");
    setNarrativeEditOpen(false);
    setNarrativeEditSummary("");
    setNarrativeEditRisks("");
    setNarrativeEditSteps("");
    setNarrativeEditNote("");
    setNarrativeRevisions([]);
  };

  const clearTraffic = () => {
    setTrafficView(null);
    setTrafficRules([]);
  };

  const loadScenarios = useCallback(async () => {
    const res = await fetch("/api/crisis/scenarios", { headers: authHeaders() });
    if (!res.ok) throw new Error(await errorMessage(res));
    const data = (await res.json()) as { scenarios?: Scenario[] };
    const list = Array.isArray(data.scenarios) ? data.scenarios : [];
    setScenarios(list);
    setSelectedScenarioId(prev => prev || list[0]?.id || "");
  }, []);

  const loadDrills = useCallback(async () => {
    const res = await fetch("/api/crisis/drills?limit=10", { headers: authHeaders() });
    if (!res.ok) throw new Error(await errorMessage(res));
    const data = (await res.json()) as { drills?: CrisisDrillSummary[] };
    setDrills(Array.isArray(data.drills) ? data.drills : []);
  }, []);

  const loadTriggers = useCallback(async () => {
    const res = await fetch("/api/crisis/triggers", { headers: authHeaders() });
    if (!res.ok) throw new Error(await errorMessage(res));
    const data = (await res.json()) as { triggers?: CrisisTriggerRule[] } | CrisisTriggerRule[];
    setTriggers(Array.isArray(data) ? data : Array.isArray(data.triggers) ? data.triggers : []);
  }, []);

  const loadPortfolio = useCallback(async () => {
    const res = await fetch("/api/crisis/portfolio", { headers: authHeaders() });
    if (!res.ok) throw new Error(await errorMessage(res));
    setPortfolio((await res.json()) as CrisisPortfolio);
  }, []);

  const loadPlans = useCallback(async () => {
    setLoadingPlans(true);
    try {
      const res = await fetch("/api/crisis/plans", { headers: authHeaders() });
      if (!res.ok) throw new Error(await errorMessage(res));
      const data: unknown = await res.json();
      setPlans(Array.isArray(data) ? (data as CrisisPlan[]) : []);
      await loadPortfolio();
    } finally {
      setLoadingPlans(false);
    }
  }, [loadPortfolio]);

  const loadPlan = useCallback(async (planId: string) => {
    const res = await fetch(`/api/crisis/plans/${encodeURIComponent(planId)}`, { headers: authHeaders() });
    if (!res.ok) throw new Error(await errorMessage(res));
    const data = (await res.json()) as CrisisPlan;
    setPlan(data);
    setAssessment(null);
    return data;
  }, []);

  const loadTrafficBlocks = useCallback(async (planId: string, fallbackPlan?: CrisisPlan | null) => {
    const res = await fetch(`/api/crisis/plans/${encodeURIComponent(planId)}/traffic-blocks`, { headers: authHeaders() });
    if (!res.ok) throw new Error(await errorMessage(res));
    const data: unknown = await res.json().catch(() => null);
    const view = normalizeTrafficView(data, fallbackPlan);
    setTrafficView(view);
    setTrafficRules(view.rules);
  }, []);

  const refreshTrafficForPlan = useCallback(
    async (planData: CrisisPlan) => {
      try {
        await loadTrafficBlocks(planData.plan_id, planData);
      } catch (trafficErr) {
        const fallback = normalizeTrafficView(null, planData);
        setTrafficView(fallback);
        setTrafficRules(fallback.rules);
        setError(trafficErr instanceof Error ? trafficErr.message : "Could not load traffic block rules");
      }
    },
    [loadTrafficBlocks],
  );

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        await Promise.all([loadScenarios(), loadPlans(), loadDrills(), loadTriggers()]);
      } catch (err) {
        if (!cancelled) setError(err instanceof Error ? err.message : "Could not load crisis response data");
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [loadScenarios, loadPlans, loadDrills, loadTriggers]);

  const scenarioBody = () => {
    const ticket = changeTicket.trim();
    if (selectedScenarioId === "custom") {
      const algorithms = customAlgorithms
        .split(/[\s,]+/)
        .map(v => v.trim())
        .filter(Boolean);
      return {
        affected_algorithms: algorithms,
        title: customTitle.trim(),
        ...(ticket ? { change_ticket: ticket } : {}),
      };
    }
    return {
      scenario_id: selectedScenarioId,
      ...(planTitle.trim() ? { title: planTitle.trim() } : {}),
      ...(ticket ? { change_ticket: ticket } : {}),
    };
  };

  const runAssess = async () => {
    setError("");
    setNotice("");
    setExecuteResult(null);
    setCasesResult(null);
    clearNarrative();
    setStepUpOpen(false);
    setLoading(true);
    try {
      const res = await fetch("/api/crisis/assess", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(scenarioBody()),
      });
      if (!res.ok) throw new Error(await errorMessage(res));
      const data = (await res.json()) as CrisisAssessment;
      setAssessment(data);
      setPlan(null);
      clearTraffic();
      setNotice(`Exposure assessed for ${data.scenario.name}: ${data.summary.open_findings} action(s) across ${data.summary.business_services_affected} business service(s).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Crisis assessment failed");
    } finally {
      setLoading(false);
    }
  };

  const runDrill = async () => {
    setError("");
    setNotice("");
    setDrillResult(null);
    setLoading(true);
    try {
      const res = await fetch("/api/crisis/drills", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(scenarioBody()),
      });
      if (!res.ok) throw new Error(await errorMessage(res));
      const data = (await res.json()) as CrisisDrillResponse;
      setDrillResult(data);
      setNotice(
        `Tabletop drill for ${data.scenario.name}: ${data.readiness.status} ` +
          `(${formatPercentValue(data.readiness.score, { maximumFractionDigits: 0 })} ready, ${data.readiness.gaps.length} gap(s)).`,
      );
      await loadDrills();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Crisis tabletop drill failed");
    } finally {
      setLoading(false);
    }
  };

  const viewDrill = async (drillId: string) => {
    setError("");
    setLoading(true);
    try {
      const res = await fetch(`/api/crisis/drills/${encodeURIComponent(drillId)}`, { headers: authHeaders() });
      if (!res.ok) throw new Error(await errorMessage(res));
      const data = (await res.json()) as CrisisDrillResponse;
      setDrillResult(data);
      setNotice(`Loaded tabletop drill ${data.title} (${data.readiness.status}, score ${formatPercentValue(data.readiness.score, { maximumFractionDigits: 0 })}).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Loading crisis tabletop drill failed");
    } finally {
      setLoading(false);
    }
  };

  const exportDrill = async (drillId: string) => {
    setError("");
    setLoading(true);
    try {
      const res = await fetch(`/api/crisis/drills/${encodeURIComponent(drillId)}/export`, { headers: authHeaders() });
      if (!res.ok) throw new Error(await errorMessage(res));
      const blob = await res.blob();
      if (typeof URL !== "undefined" && typeof URL.createObjectURL === "function") {
        const url = URL.createObjectURL(blob);
        const anchor = document.createElement("a");
        anchor.href = url;
        anchor.download = `crisis-drill-${drillId}.json`;
        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();
        setTimeout(() => URL.revokeObjectURL(url), 0);
      }
      setNotice(`Exported tabletop drill ${drillId}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Exporting crisis tabletop drill failed");
    } finally {
      setLoading(false);
    }
  };

  const resetTriggerForm = () => {
    setEditingTriggerId("");
    setTriggerName("");
    setTriggerScenarioId(scenarios[0]?.id || "qday_public_key");
    setTriggerAlgorithms("");
    setTriggerTitle("");
    setTriggerMinSeverity(5);
    setTriggerMinFindings(1);
    setTriggerAutoContain(false);
    setTriggerCooldown(60);
    setTriggerEnabled(true);
  };

  const editTrigger = (rule: CrisisTriggerRule) => {
    setError("");
    setEditingTriggerId(rule.rule_id);
    setTriggerName(rule.name);
    setTriggerScenarioId(rule.scenario_id || "custom");
    setTriggerAlgorithms((rule.affected_algorithms || []).join(", "));
    setTriggerTitle(rule.title || "");
    setTriggerMinSeverity(rule.min_severity);
    setTriggerMinFindings(rule.min_findings);
    setTriggerAutoContain(rule.auto_contain);
    setTriggerCooldown(rule.cooldown_minutes);
    setTriggerEnabled(rule.enabled);
  };

  const triggerPayload = () => {
    const base = {
      name: triggerName.trim(),
      enabled: triggerEnabled,
      title: triggerTitle.trim(),
      min_severity: Number(triggerMinSeverity),
      min_findings: Number(triggerMinFindings),
      auto_contain: triggerAutoContain,
      cooldown_minutes: Number(triggerCooldown),
    };
    if (triggerScenarioId === "custom") {
      return {
        ...base,
        affected_algorithms: triggerAlgorithms
          .split(/[\s,]+/)
          .map(v => v.trim())
          .filter(Boolean),
      };
    }
    return { ...base, scenario_id: triggerScenarioId };
  };

  const saveTrigger = async () => {
    setError("");
    setNotice("");
    setLoading(true);
    try {
      const editing = editingTriggerId !== "";
      const res = await fetch(editing ? `/api/crisis/triggers/${encodeURIComponent(editingTriggerId)}` : "/api/crisis/triggers", {
        method: editing ? "PUT" : "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(triggerPayload()),
      });
      if (!res.ok) throw new Error(await errorMessage(res));
      const saved = (await res.json()) as CrisisTriggerRule;
      setNotice(
        `${editing ? "Updated" : "Created"} automatic trigger rule ${saved.name} ` +
          `(>=${saved.min_severity} severity, ${saved.min_findings}+ finding(s)${saved.auto_contain ? ", auto-contain" : ""}).`,
      );
      resetTriggerForm();
      await loadTriggers();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Saving crisis trigger rule failed");
    } finally {
      setLoading(false);
    }
  };

  const toggleTrigger = async (rule: CrisisTriggerRule) => {
    setError("");
    setNotice("");
    setLoading(true);
    try {
      const res = await fetch(`/api/crisis/triggers/${encodeURIComponent(rule.rule_id)}`, {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ enabled: !rule.enabled }),
      });
      if (!res.ok) throw new Error(await errorMessage(res));
      const saved = (await res.json()) as CrisisTriggerRule;
      setNotice(`Automatic trigger rule ${saved.name} ${saved.enabled ? "enabled" : "disabled"}.`);
      await loadTriggers();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Updating crisis trigger rule failed");
    } finally {
      setLoading(false);
    }
  };

  const deleteTrigger = async (rule: CrisisTriggerRule) => {
    setError("");
    setNotice("");
    setLoading(true);
    try {
      const res = await fetch(`/api/crisis/triggers/${encodeURIComponent(rule.rule_id)}`, {
        method: "DELETE",
        headers: authHeaders(),
      });
      if (!res.ok) throw new Error(await errorMessage(res));
      setNotice(`Deleted automatic trigger rule ${rule.name}.`);
      if (editingTriggerId === rule.rule_id) resetTriggerForm();
      await loadTriggers();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Deleting crisis trigger rule failed");
    } finally {
      setLoading(false);
    }
  };

  const evaluateTrigger = async (rule: CrisisTriggerRule) => {
    setError("");
    setNotice("");
    setLoading(true);
    try {
      const res = await fetch(`/api/crisis/triggers/${encodeURIComponent(rule.rule_id)}/evaluate`, {
        method: "POST",
        headers: authHeaders(),
      });
      if (!res.ok) throw new Error(await errorMessage(res));
      const outcome = (await res.json()) as CrisisTriggerOutcome;
      setTriggerOutcome(outcome);
      setNotice(
        `Trigger evaluation ${outcome.status}${outcome.reason ? ` (${outcome.reason})` : ""}: ` +
          `${outcome.matched_findings} matching finding(s)` +
          (outcome.plan_id ? `, plan ${outcome.plan_id}` : "") +
          (outcome.containment_policy_version ? `, containment ${outcome.containment_policy_version}` : "") +
          (outcome.containment_error ? `, containment error: ${outcome.containment_error}` : "") +
          ".",
      );
      await loadTriggers();
      if (outcome.status === "triggered") await loadPlans();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Evaluating crisis trigger rule failed");
    } finally {
      setLoading(false);
    }
  };

  const savePlan = async () => {
    setError("");
    setNotice("");
    setExecuteResult(null);
    setCasesResult(null);
    clearNarrative();
    clearTraffic();
    setStepUpOpen(false);
    setLoading(true);
    try {
      const res = await fetch("/api/crisis/plans", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(scenarioBody()),
      });
      if (!res.ok) throw new Error(await errorMessage(res));
      const saved = (await res.json()) as CrisisPlan;
      setPlan(saved);
      setAssessment(null);
      await refreshTrafficForPlan(saved);
      setNotice(`Saved crisis action plan ${saved.plan_id} with ${saved.actions.length} prioritized action(s).`);
      await loadPlans();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Saving crisis plan failed");
    } finally {
      setLoading(false);
    }
  };

  const refreshPlans = async () => {
    setError("");
    try {
      await loadPlans();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not refresh crisis plans");
    }
  };

  const selectPlan = async (planId: string) => {
    setError("");
    setNotice("");
    setExecuteResult(null);
    setCasesResult(null);
    clearNarrative();
    clearTraffic();
    setStepUpOpen(false);
    if (!planId) {
      setPlan(null);
      return;
    }
    setLoading(true);
    try {
      const loaded = await loadPlan(planId);
      await refreshTrafficForPlan(loaded);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load crisis plan");
    } finally {
      setLoading(false);
    }
  };

  const executePlan = async (planId: string, dryRun: boolean, stepUpToken = "") => {
    setError("");
    setNotice("");
    setCasesResult(null);
    setLoading(true);
    try {
      const headers = authHeaders({ "Content-Type": "application/json", ...(stepUpToken ? { "X-Janus-Step-Up": stepUpToken } : {}) });
      const res = await fetch(`/api/crisis/plans/${encodeURIComponent(planId)}/execute`, {
        method: "POST",
        headers,
        body: JSON.stringify({ dry_run: dryRun }),
      });
      if (!res.ok) {
        if (!dryRun && !stepUpToken && (await isStepUpRequiredResponse(res))) {
          setStepUpOpen(true);
          setStepUpError("");
          return;
        }
        throw new Error(await errorMessage(res));
      }
      const data = (await res.json()) as ExecuteResponse;
      setExecuteResult(data);
      setStepUpOpen(false);
      setNotice(
        `Auto execution (${dryRun ? "dry-run" : "active"}): ${data.enqueued} enqueued, ${data.blocked} blocked, ${data.skipped} skipped.`,
      );
      await Promise.all([loadPlan(planId), loadPlans()]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Executing crisis plan failed");
    } finally {
      setLoading(false);
    }
  };

  const submitStepUp = async (password: string, code: string) => {
    if (!plan) return;
    setStepUpBusy(true);
    setStepUpError("");
    try {
      const { token } = await requestStepUpToken(password, code);
      await executePlan(plan.plan_id, false, token);
    } catch (err) {
      setStepUpError(err instanceof Error ? err.message : "Step-up failed");
    } finally {
      setStepUpBusy(false);
    }
  };

  const createCases = async (planId: string) => {
    setError("");
    setNotice("");
    setExecuteResult(null);
    setLoading(true);
    try {
      const res = await fetch(`/api/crisis/plans/${encodeURIComponent(planId)}/cases`, {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({}),
      });
      if (!res.ok) throw new Error(await errorMessage(res));
      const data = (await res.json()) as CasesResponse;
      setCasesResult(data);
      setNotice(`Created ${data.created} case(s) covering ${data.actions_linked} manual/assisted action(s).`);
      await Promise.all([loadPlan(planId), loadPlans()]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Creating crisis cases failed");
    } finally {
      setLoading(false);
    }
  };

  const verifyPlan = async (planId: string) => {
    setError("");
    setNotice("");
    setLoading(true);
    try {
      const res = await fetch(`/api/crisis/plans/${encodeURIComponent(planId)}/verify`, {
        method: "POST",
        headers: authHeaders(),
      });
      if (!res.ok) throw new Error(await errorMessage(res));
      const data = (await res.json()) as {
        verified: number;
        blocked: number;
        in_progress: number;
        reopened: number;
        open: number;
        dismissed: number;
        auto_resolved: boolean;
        plan?: CrisisPlan;
      };
      if (data.plan) setPlan(data.plan);
      setNotice(
        `Verification complete: ${data.verified} verified, ${data.blocked} blocked, ${data.in_progress} in progress, ` +
          `${data.reopened} reopened, ${data.open} open, ${data.dismissed} dismissed.` +
          (data.auto_resolved ? " Plan auto-resolved." : ""),
      );
      await loadPlans();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Verifying crisis plan failed");
    } finally {
      setLoading(false);
    }
  };

  const loadNarrativeRevisions = async (narrativeId: string) => {
    const res = await fetch(`/api/crisis/narratives/${encodeURIComponent(narrativeId)}/revisions?limit=20`, {
      headers: authHeaders(),
    });
    if (!res.ok) throw new Error(await errorMessage(res));
    const data = (await res.json()) as CrisisNarrativeRevision[];
    setNarrativeRevisions(Array.isArray(data) ? data : []);
  };

  const generateNarrative = async (planId: string) => {
    setError("");
    setNotice("");
    setLoading(true);
    try {
      const res = await fetch(`/api/crisis/plans/${encodeURIComponent(planId)}/narrative`, {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ audience: narrativeAudience }),
      });
      if (!res.ok) throw new Error(await errorMessage(res));
      const data = (await res.json()) as CrisisNarrativeResponse;
      setNarrative(data);
      setNarrativeReviewNote(data.review_note || "");
      setNarrativeEditOpen(false);
      setNarrativeRevisions([]);
      setNotice(
        `Generated advisory narrative (${data.source}${data.fallback_reason ? `: ${data.fallback_reason}` : ""}).`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Generating crisis narrative failed");
    } finally {
      setLoading(false);
    }
  };

  const openNarrativeEdit = () => {
    if (!narrative) return;
    setNarrativeEditSummary(narrative.executive_summary || "");
    setNarrativeEditRisks((narrative.key_risks || []).join("\n"));
    setNarrativeEditSteps((narrative.recommended_next_steps || []).join("\n"));
    setNarrativeEditNote("");
    setNarrativeEditOpen(true);
  };

  const saveNarrativeEdit = async () => {
    if (!narrative?.narrative_id) return;
    const summary = narrativeEditSummary.trim();
    const risks = narrativeEditRisks.split(/\r?\n/).map(item => item.trim()).filter(Boolean);
    const steps = narrativeEditSteps.split(/\r?\n/).map(item => item.trim()).filter(Boolean);
    if (!summary) {
      setError("Narrative summary is required.");
      return;
    }
    if (risks.length === 0 || risks.length > 8) {
      setError("Provide between 1 and 8 key risks, one per line.");
      return;
    }
    if (steps.length === 0 || steps.length > 10) {
      setError("Provide between 1 and 10 next steps, one per line.");
      return;
    }
    setError("");
    setNotice("");
    setLoading(true);
    try {
      const res = await fetch(`/api/crisis/narratives/${encodeURIComponent(narrative.narrative_id)}`, {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          executive_summary: summary,
          key_risks: risks,
          recommended_next_steps: steps,
          note: narrativeEditNote.trim(),
        }),
      });
      if (!res.ok) throw new Error(await errorMessage(res));
      const data = (await res.json()) as CrisisNarrativeResponse;
      setNarrative(data);
      setNarrativeReviewNote(data.review_note || "");
      setNarrativeEditOpen(false);
      setNotice(`Narrative ${data.narrative_id || narrative.narrative_id} edited; review reset to pending.`);
      try {
        await loadNarrativeRevisions(data.narrative_id || narrative.narrative_id);
      } catch {
        setNarrativeRevisions([]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Saving crisis narrative edit failed");
    } finally {
      setLoading(false);
    }
  };

  const reviewNarrative = async (decision: "approved" | "rejected") => {
    if (!narrative?.narrative_id) return;
    setError("");
    setNotice("");
    setLoading(true);
    try {
      const res = await fetch(`/api/crisis/narratives/${encodeURIComponent(narrative.narrative_id)}/review`, {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ decision, note: narrativeReviewNote.trim() }),
      });
      if (!res.ok) throw new Error(await errorMessage(res));
      const data = (await res.json()) as CrisisNarrativeResponse;
      setNarrative(data);
      setNarrativeReviewNote(data.review_note || "");
      setNotice(`Narrative ${data.narrative_id || narrative.narrative_id} ${data.review_status}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Reviewing crisis narrative failed");
    } finally {
      setLoading(false);
    }
  };

  const notifyPlan = async (planId: string) => {
    setError("");
    setNotice("");
    setLoading(true);
    try {
      const res = await fetch(`/api/crisis/plans/${encodeURIComponent(planId)}/notify`, {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ event: "summary" }),
      });
      if (!res.ok) throw new Error(await errorMessage(res));
      const data = (await res.json()) as {
        event: string;
        delivered: number;
        queued: number;
        skipped: number;
        failed: number;
      };
      setNotice(
        `Notification (${data.event}): ${data.delivered} delivered, ${data.queued} queued, ` +
          `${data.skipped} skipped, ${data.failed} failed.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Notifying crisis routes failed");
    } finally {
      setLoading(false);
    }
  };

  const updateContainment = async (planId: string, action: "activate" | "revert") => {
    setError("");
    setNotice("");
    setLoading(true);
    try {
      const res = await fetch(`/api/crisis/plans/${encodeURIComponent(planId)}/containment/${action}`, {
        method: "POST",
        headers: authHeaders(),
      });
      if (!res.ok) throw new Error(await errorMessage(res));
      const updated = (await res.json()) as CrisisPlan;
      setPlan(updated);
      await refreshTrafficForPlan(updated);
      setNotice(
        action === "activate"
          ? `Containment policy ${updated.containment_policy_version} activated; tenant policy now denies ${updated.scenario.affected_algorithms.join(", ")}.`
          : "Containment policy reverted to the previous tenant policy." +
              (updated.containment_policy_version ? "" : " No containment policy is active for this plan."),
      );
      await loadPlans();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Updating containment policy failed");
    } finally {
      setLoading(false);
    }
  };

  const updatePlanStatus = async (planId: string, status: string) => {
    setError("");
    setNotice("");
    setLoading(true);
    try {
      const res = await fetch(`/api/crisis/plans/${encodeURIComponent(planId)}`, {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ status }),
      });
      if (!res.ok) throw new Error(await errorMessage(res));
      const updated = (await res.json()) as CrisisPlan;
      setPlan(updated);
      await refreshTrafficForPlan(updated);
      setNotice(`Crisis plan status updated to ${updated.status}.`);
      await loadPlans();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Updating crisis plan status failed");
    } finally {
      setLoading(false);
    }
  };

  const addTrafficRule = () => {
    setTrafficRules(prev => [...prev, { cidr: "", direction: "both", protocol: "any", port: 0 }]);
  };

  const updateTrafficRule = (index: number, patch: Partial<TrafficBlockRule>) => {
    setTrafficRules(prev => prev.map((rule, i) => (i === index ? { ...rule, ...patch } : rule)));
  };

  const removeTrafficRule = (index: number) => {
    setTrafficRules(prev => prev.filter((_, i) => i !== index));
  };

  const resetTrafficDraft = () => {
    setTrafficRules(trafficView?.rules ?? []);
    setError("");
    setNotice("");
  };

  const saveTrafficBlocks = async (planId: string) => {
    setError("");
    setNotice("");
    const invalid = trafficRules.findIndex(rule => !rule.cidr.trim());
    if (invalid >= 0) {
      setError(`Traffic block rule ${invalid + 1} requires a CIDR or IP address.`);
      return;
    }
    setLoading(true);
    try {
      const res = await fetch(`/api/crisis/plans/${encodeURIComponent(planId)}/traffic-blocks`, {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          rules: trafficRules.map(rule => ({
            cidr: rule.cidr.trim(),
            direction: rule.direction,
            protocol: rule.protocol,
            port: Number(rule.port) || 0,
          })),
        }),
      });
      if (!res.ok) throw new Error(await errorMessage(res));
      const data: unknown = await res.json();
      const view = normalizeTrafficView(data, plan);
      setTrafficView(view);
      setTrafficRules(view.rules);
      setPlan(prev =>
        prev && prev.plan_id === planId
          ? {
              ...prev,
              traffic_blocks: view.rules,
              traffic_policy_version: view.policy_version,
              traffic_blocking_active: view.effective,
            }
          : prev,
      );
      setNotice(
        `Saved ${view.rules.length} traffic block rule(s) (${view.policy_version}); ` +
          (view.effective
            ? "enforced on tenant agents via /api/agent/config."
            : "staged until crisis containment is active for this unresolved plan."),
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Saving traffic block rules failed");
    } finally {
      setLoading(false);
    }
  };

  const currentScenario: Scenario | null = plan?.scenario ?? assessment?.scenario ?? null;
  const currentSummary: CrisisSummary | null = plan?.summary ?? assessment?.summary ?? null;
  const currentServices: BusinessService[] = plan?.business_services ?? assessment?.business_services ?? [];
  const currentActions: CrisisAction[] = plan?.actions ?? assessment?.actions ?? [];
  const currentTraffic = plan ? (trafficView ?? normalizeTrafficView(null, plan)) : null;

  return (
    <div className="space-y-4">
      <section
        aria-labelledby="crisis-response-heading"
        data-testid="crisis-response-panel"
        className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]"
      >
        <div>
          <h2 id="crisis-response-heading" className="text-base font-semibold dark:text-[#e8ede9]">
            Crypto Crisis Response
          </h2>
          <p className="mt-0.5 text-xs text-[#4d594f] dark:text-[#8fa991]">
            Assess a cryptographic break scenario against business services and assets, rank remediation actions P0-P3, and
            execute approved agent-remediable actions or materialize manual work into SOC cases.
          </p>
        </div>

        {portfolio && (
          <div
            data-testid="crisis-portfolio"
            className="mt-3 rounded border border-[#dfe5dc] bg-[#f7f8f5] p-3 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210]"
          >
            <div className="flex flex-wrap items-start justify-between gap-2">
              <h3 className="text-sm font-semibold dark:text-[#e8ede9]">Crisis portfolio</h3>
              <span className="text-[#4d594f] dark:text-[#8fa991]">
                {portfolio.services_truncated
                  ? "Top business services (truncated)"
                  : `${portfolio.services.length} business service(s)`}{" "}
                · updated {formatTime(portfolio.generated_at)}
              </span>
            </div>
            <div className="mt-2 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
              <div className="rounded bg-white p-2 dark:bg-[#141f19]">
                <div className="text-[11px] uppercase tracking-wide text-[#4d594f] dark:text-[#8fa991]">Plans</div>
                <div className="mt-0.5 text-sm font-semibold dark:text-[#e8ede9]">
                  {portfolio.summary.plans_total} total · {portfolio.summary.open_plans} open
                </div>
                <div className="text-[#4d594f] dark:text-[#8fa991]">
                  {portfolio.summary.containment_active_plans} contained · {portfolio.summary.plans_by_status.resolved || 0}{" "}
                  resolved
                </div>
              </div>
              <div className="rounded bg-white p-2 dark:bg-[#141f19]">
                <div className="text-[11px] uppercase tracking-wide text-[#4d594f] dark:text-[#8fa991]">Actions</div>
                <div className="mt-0.5 text-sm font-semibold dark:text-[#e8ede9]">
                  {portfolio.summary.actions_total} total · {portfolio.summary.open_actions} open
                </div>
                <div className="text-[#4d594f] dark:text-[#8fa991]">
                  {portfolio.summary.blocked_actions} blocked · {portfolio.summary.verified_actions} verified
                </div>
              </div>
              <div className="rounded bg-white p-2 dark:bg-[#141f19]">
                <div className="text-[11px] uppercase tracking-wide text-[#4d594f] dark:text-[#8fa991]">SLA</div>
                <div className="mt-0.5 text-sm font-semibold dark:text-[#e8ede9]">
                  {portfolio.summary.sla_breached_actions} breached
                </div>
                <div className="text-[#4d594f] dark:text-[#8fa991]">
                  oldest open plan {portfolio.summary.oldest_open_plan_age_seconds}s
                </div>
              </div>
              <div className="rounded bg-white p-2 dark:bg-[#141f19]">
                <div className="text-[11px] uppercase tracking-wide text-[#4d594f] dark:text-[#8fa991]">Linked cases</div>
                <div className="mt-0.5 text-sm font-semibold dark:text-[#e8ede9]">
                  {portfolio.summary.linked_cases} linked · {portfolio.summary.open_linked_cases} open
                </div>
                <div className="text-[#4d594f] dark:text-[#8fa991]">
                  {portfolio.summary.actions_by_automation.auto || 0} auto ·{" "}
                  {portfolio.summary.actions_by_automation.assisted || 0} assisted ·{" "}
                  {portfolio.summary.actions_by_automation.manual || 0} manual
                </div>
              </div>
            </div>
            {portfolio.services.length > 0 && (
              <div className="mt-2 overflow-x-auto">
                <table aria-label="Crisis portfolio services" className="w-full min-w-[680px] text-left text-xs">
                  <thead className="text-[#4d594f] dark:text-[#8fa991]">
                    <tr>
                      <th className="pr-2 font-medium">Service</th>
                      <th className="pr-2 font-medium">Criticality</th>
                      <th className="pr-2 font-medium">Plans</th>
                      <th className="pr-2 font-medium">Open findings</th>
                      <th className="pr-2 font-medium">Open actions</th>
                      <th className="pr-2 font-medium">Blocked</th>
                      <th className="font-medium">SLA breached</th>
                    </tr>
                  </thead>
                  <tbody>
                    {portfolio.services.slice(0, 5).map(svc => (
                      <tr key={svc.business_service} className="border-t border-[#edf1ea] dark:border-[#22302a]">
                        <td className="py-1 pr-2 font-medium dark:text-[#e8ede9]">{svc.business_service}</td>
                        <td className="pr-2">{svc.criticality || "—"}</td>
                        <td className="pr-2">{svc.plans}</td>
                        <td className="pr-2">{svc.open_findings}</td>
                        <td className="pr-2">{svc.actions_open}</td>
                        <td className="pr-2">{svc.actions_blocked}</td>
                        <td>{svc.sla_breached_actions}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {!canManage && (
          <p className="mt-3 rounded border border-[#f0d8a8] bg-[#fff8e8] px-3 py-2 text-xs text-[#6b4e0a] dark:border-[#5a4720] dark:bg-[#2b2413] dark:text-[#fbbf24]">
            Operator or admin role is required to assess scenarios and manage crisis plans.
          </p>
        )}

        {canManage && (
          <form
            className="mt-3 grid gap-3 text-xs sm:grid-cols-2 lg:grid-cols-4"
            aria-label="Crisis assessment form"
            onSubmit={(event: FormEvent) => {
              event.preventDefault();
              void runAssess();
            }}
          >
            <label className="flex flex-col gap-1">
              <span className="font-medium">Crisis scenario</span>
              <select
                aria-label="Crisis scenario"
                value={selectedScenarioId}
                onChange={event => setSelectedScenarioId(event.target.value)}
                className="h-8 rounded border border-[#dfe5dc] bg-white px-2 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
              >
                {scenarios.map(scenario => (
                  <option key={scenario.id} value={scenario.id}>
                    {scenario.name} ({scenario.severity})
                  </option>
                ))}
                <option value="custom">Custom affected algorithms</option>
              </select>
            </label>
            {selectedScenarioId === "custom" ? (
              <>
                <label className="flex flex-col gap-1">
                  <span className="font-medium">Affected algorithms</span>
                  <input
                    aria-label="Crisis affected algorithms"
                    value={customAlgorithms}
                    onChange={event => setCustomAlgorithms(event.target.value)}
                    placeholder="Comma separated, e.g. RSA, CUSTOM-ALG"
                    className="h-8 rounded border border-[#dfe5dc] bg-white px-2 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                  />
                </label>
                <label className="flex flex-col gap-1">
                  <span className="font-medium">Crisis title</span>
                  <input
                    aria-label="Crisis title"
                    value={customTitle}
                    onChange={event => setCustomTitle(event.target.value)}
                    placeholder="e.g. Vendor algorithm break"
                    className="h-8 rounded border border-[#dfe5dc] bg-white px-2 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                  />
                </label>
              </>
            ) : (
              <label className="flex flex-col gap-1">
                <span className="font-medium">Plan title override</span>
                <input
                  aria-label="Crisis plan title"
                  value={planTitle}
                  onChange={event => setPlanTitle(event.target.value)}
                  placeholder="Optional"
                  className="h-8 rounded border border-[#dfe5dc] bg-white px-2 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                />
              </label>
            )}
            <label className="flex flex-col gap-1">
              <span className="font-medium">Change ticket</span>
              <input
                aria-label="Crisis change ticket"
                value={changeTicket}
                maxLength={128}
                onChange={event => setChangeTicket(event.target.value)}
                placeholder="Optional ITSM ticket"
                className="h-8 rounded border border-[#dfe5dc] bg-white px-2 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
              />
            </label>
            <div className="flex flex-wrap items-end gap-2 sm:col-span-2 lg:col-span-4">
              <button
                type="submit"
                disabled={loading}
                className="rounded bg-[#17211c] px-3 py-1.5 font-medium text-white disabled:opacity-50 dark:bg-[#2a3a32]"
              >
                Assess exposure
              </button>
              <button
                type="button"
                disabled={loading}
                onClick={() => void runDrill()}
                className="rounded border border-[#f0d8a8] bg-[#fff8e8] px-3 py-1.5 font-medium text-[#6b4e0a] disabled:opacity-50 dark:border-[#5a4720] dark:bg-[#2b2413] dark:text-[#fbbf24]"
              >
                Run tabletop drill
              </button>
              <button
                type="button"
                disabled={loading}
                onClick={() => void savePlan()}
                className="rounded border border-[#17211c] px-3 py-1.5 font-medium disabled:opacity-50 dark:border-[#60a5fa] dark:text-[#60a5fa]"
              >
                Save action plan
              </button>
              <label className="ml-auto flex items-center gap-2">
                <span className="font-medium">Saved plans</span>
                <select
                  aria-label="Saved crisis plans"
                  value={plan?.plan_id ?? ""}
                  onChange={event => void selectPlan(event.target.value)}
                  disabled={loadingPlans}
                  className="h-8 min-w-48 rounded border border-[#dfe5dc] bg-white px-2 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                >
                  <option value="">Select a saved plan</option>
                  {plans.map(item => (
                    <option key={item.plan_id} value={item.plan_id}>
                      {item.title} ({item.status})
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  onClick={() => void refreshPlans()}
                  disabled={loadingPlans}
                  className="rounded border border-[#dfe5dc] px-2.5 py-1.5 font-medium disabled:opacity-50 dark:border-[#2a3a30]"
                >
                  Refresh plans
                </button>
              </label>
            </div>
          </form>
        )}

        {error && (
          <div role="alert" className="mt-3 rounded border border-[#efb7a5] bg-[#fff4ee] px-3 py-2 text-xs text-[#8b2d16] dark:border-[#f87171] dark:text-[#f87171]">
            {error}
          </div>
        )}
        {notice && (
          <div role="status" className="mt-3 rounded border border-[#cfe3d4] bg-[#eef7f0] px-3 py-2 text-xs text-[#287243] dark:border-[#2f6638] dark:bg-[#16281e] dark:text-[#4ade80]">
            {notice}
          </div>
        )}
      </section>

      {(drillResult || drills.length > 0) && (
        <section
          aria-labelledby="crisis-drill-heading"
          data-testid="crisis-drill-section"
          className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]"
        >
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <h2 id="crisis-drill-heading" className="text-base font-semibold dark:text-[#e8ede9]">
                Pre-crisis tabletop drills
              </h2>
              <p className="mt-0.5 text-xs text-[#4d594f] dark:text-[#8fa991]">
                Readiness checks cover assets, exposure, ownership, action automation, containment policy and responder
                routing. Drills never create plans, queue commands, send notifications or change policy.
              </p>
            </div>
          </div>

          {drillResult && (
            <div className="mt-3 rounded border border-[#dfe5dc] p-3 text-xs dark:border-[#2a3a30]" data-testid="crisis-drill-result">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold dark:text-[#e8ede9]">{drillResult.title}</h3>
                  <p className="mt-0.5 text-[#4d594f] dark:text-[#8fa991]">
                    Drill {drillResult.drill_id} · scenario {drillResult.scenario.id} · run by {drillResult.run_by || "-"} at{" "}
                    {formatTime(drillResult.run_at)}
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    data-testid="crisis-drill-status"
                    className={`rounded px-2 py-0.5 text-[10px] font-semibold uppercase ${drillStatusClass(drillResult.readiness.status)}`}
                  >
                    {drillResult.readiness.status}
                  </span>
                  <span className="font-semibold dark:text-[#e8ede9]" data-testid="crisis-drill-score">
                    Score {formatPercentValue(drillResult.readiness.score, { maximumFractionDigits: 0 })}
                  </span>
                  <button
                    type="button"
                    disabled={loading}
                    onClick={() => void exportDrill(drillResult.drill_id)}
                    className="rounded border border-[#dfe5dc] px-2.5 py-1 font-medium disabled:opacity-50 dark:border-[#2a3a30]"
                  >
                    Download JSON
                  </button>
                </div>
              </div>
              <p className="mt-2 text-[#4d594f] dark:text-[#8fa991]" data-testid="crisis-drill-counts">
                {drillResult.readiness.passed} passed · {drillResult.readiness.warnings} warnings ·{" "}
                {drillResult.readiness.failed} failed · {drillResult.actions.length} planned action(s) across{" "}
                {drillResult.business_services.length} business service(s) · stored for history
              </p>
              <ul className="mt-2 space-y-1" aria-label="Crisis drill readiness checks">
                {drillResult.readiness.checks.map(check => (
                  <li
                    key={check.name}
                    data-testid={`crisis-drill-check-${check.name}`}
                    className="flex flex-wrap items-start gap-2 rounded border border-[#edf1ea] p-2 dark:border-[#22302a]"
                  >
                    <span className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${checkStatusClass(check.status)}`}>
                      {check.status}
                    </span>
                    <span className="font-mono font-medium dark:text-[#e8ede9]">{check.name}</span>
                    <span className="text-[#4d594f] dark:text-[#8fa991]">{check.detail}</span>
                  </li>
                ))}
              </ul>
              {drillResult.readiness.gaps.length > 0 && (
                <div
                  data-testid="crisis-drill-gaps"
                  className="mt-2 rounded border border-[#f0d8a8] bg-[#fff8e8] p-2 text-[#6b4e0a] dark:border-[#5a4720] dark:bg-[#2b2413] dark:text-[#fbbf24]"
                >
                  <p className="font-semibold">Readiness gaps</p>
                  <ul className="mt-1 list-disc space-y-0.5 pl-5">
                    {drillResult.readiness.gaps.map(gap => (
                      <li key={gap}>{gap}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}

          {drills.length > 0 && (
            <div className="mt-3 overflow-x-auto">
              <h3 className="text-xs font-semibold dark:text-[#e8ede9]">Recent drills</h3>
              <table aria-label="Crisis tabletop drill history" className="mt-1 w-full min-w-[760px] text-left text-xs">
                <thead className="text-[#4d594f] dark:text-[#8fa991]">
                  <tr>
                    <th scope="col" className="p-2">Run</th>
                    <th scope="col" className="p-2">Title</th>
                    <th scope="col" className="p-2">Scenario</th>
                    <th scope="col" className="p-2">Readiness</th>
                    <th scope="col" className="p-2">Score</th>
                    <th scope="col" className="p-2">Checks</th>
                    <th scope="col" className="p-2">Actor</th>
                    <th scope="col" className="p-2">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {drills.map(drill => (
                    <tr
                      key={drill.drill_id}
                      data-testid={`crisis-drill-history-${drill.drill_id}`}
                      className="border-t border-[#edf1ea] dark:border-[#22302a]"
                    >
                      <td className="p-2">{formatTime(drill.created_at)}</td>
                      <td className="p-2 font-medium dark:text-[#e8ede9]">{drill.title}</td>
                      <td className="p-2 font-mono">{drill.scenario_id}</td>
                      <td className="p-2">
                        <span className={`rounded px-2 py-0.5 text-[10px] font-semibold uppercase ${drillStatusClass(drill.status)}`}>
                          {drill.status}
                        </span>
                      </td>
                      <td className="p-2">{formatPercentValue(drill.score, { maximumFractionDigits: 0 })}</td>
                      <td className="p-2">
                        {drill.passed} passed / {drill.warnings} warn / {drill.failed} fail
                      </td>
                      <td className="p-2">{drill.actor}</td>
                      <td className="p-2">
                        <div className="flex flex-wrap gap-1">
                          <button
                            type="button"
                            disabled={loading}
                            onClick={() => void viewDrill(drill.drill_id)}
                            className="rounded border border-[#dfe5dc] px-2 py-0.5 font-medium disabled:opacity-50 dark:border-[#2a3a30]"
                          >
                            View
                          </button>
                          <button
                            type="button"
                            disabled={loading}
                            onClick={() => void exportDrill(drill.drill_id)}
                            className="rounded border border-[#dfe5dc] px-2 py-0.5 font-medium disabled:opacity-50 dark:border-[#2a3a30]"
                          >
                            Export
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {canManage && (
        <section
          aria-labelledby="crisis-trigger-heading"
          data-testid="crisis-trigger-section"
          className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]"
        >
          <div>
            <h2 id="crisis-trigger-heading" className="text-base font-semibold dark:text-[#e8ede9]">
              Crisis containment triggers
            </h2>
            <p className="mt-0.5 text-xs text-[#4d594f] dark:text-[#8fa991]">
              Automatically evaluate tenant findings on a schedule. When a rule&apos;s severity and count thresholds are
              met, Janus creates a crisis action plan and can activate a containment policy. Rules respect cooldown and
              skip while an active plan already exists for the scenario.
            </p>
          </div>

          <form
            className="mt-3 grid gap-3 text-xs sm:grid-cols-2 lg:grid-cols-4"
            aria-label="Crisis trigger rule form"
            onSubmit={(event: FormEvent) => {
              event.preventDefault();
              void saveTrigger();
            }}
          >
            <label className="flex flex-col gap-1">
              <span className="font-medium">Trigger name</span>
              <input
                aria-label="Trigger name"
                value={triggerName}
                onChange={event => setTriggerName(event.target.value)}
                placeholder="e.g. Q-Day auto response"
                className="h-8 rounded border border-[#dfe5dc] bg-white px-2 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
              />
            </label>
            <label className="flex flex-col gap-1">
              <span className="font-medium">Trigger scenario</span>
              <select
                aria-label="Trigger scenario"
                value={triggerScenarioId}
                onChange={event => setTriggerScenarioId(event.target.value)}
                className="h-8 rounded border border-[#dfe5dc] bg-white px-2 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
              >
                {scenarios.map(scenario => (
                  <option key={scenario.id} value={scenario.id}>
                    {scenario.name} ({scenario.severity})
                  </option>
                ))}
                <option value="custom">Custom affected algorithms</option>
              </select>
            </label>
            {triggerScenarioId === "custom" && (
              <label className="flex flex-col gap-1">
                <span className="font-medium">Trigger affected algorithms</span>
                <input
                  aria-label="Trigger affected algorithms"
                  value={triggerAlgorithms}
                  onChange={event => setTriggerAlgorithms(event.target.value)}
                  placeholder="Comma separated, e.g. RSA, X-CUSTOM"
                  className="h-8 rounded border border-[#dfe5dc] bg-white px-2 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                />
              </label>
            )}
            <label className="flex flex-col gap-1">
              <span className="font-medium">Trigger plan title</span>
              <input
                aria-label="Trigger plan title"
                value={triggerTitle}
                onChange={event => setTriggerTitle(event.target.value)}
                placeholder="Optional title override"
                className="h-8 rounded border border-[#dfe5dc] bg-white px-2 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
              />
            </label>
            <label className="flex flex-col gap-1">
              <span className="font-medium">Trigger min severity (1-5)</span>
              <input
                aria-label="Trigger min severity"
                type="number"
                min={1}
                max={5}
                value={triggerMinSeverity}
                onChange={event => setTriggerMinSeverity(Number(event.target.value))}
                className="h-8 rounded border border-[#dfe5dc] bg-white px-2 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
              />
            </label>
            <label className="flex flex-col gap-1">
              <span className="font-medium">Trigger min findings</span>
              <input
                aria-label="Trigger min findings"
                type="number"
                min={1}
                max={1000}
                value={triggerMinFindings}
                onChange={event => setTriggerMinFindings(Number(event.target.value))}
                className="h-8 rounded border border-[#dfe5dc] bg-white px-2 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
              />
            </label>
            <label className="flex flex-col gap-1">
              <span className="font-medium">Trigger cooldown minutes</span>
              <input
                aria-label="Trigger cooldown minutes"
                type="number"
                min={0}
                max={10080}
                value={triggerCooldown}
                onChange={event => setTriggerCooldown(Number(event.target.value))}
                className="h-8 rounded border border-[#dfe5dc] bg-white px-2 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
              />
            </label>
            <div className="flex flex-wrap items-end gap-4 sm:col-span-2 lg:col-span-4">
              <label className="flex items-center gap-2">
                <input
                  aria-label="Trigger auto contain"
                  type="checkbox"
                  checked={triggerAutoContain}
                  onChange={event => setTriggerAutoContain(event.target.checked)}
                />
                <span className="font-medium">Auto-activate containment policy</span>
              </label>
              <label className="flex items-center gap-2">
                <input
                  aria-label="Trigger enabled"
                  type="checkbox"
                  checked={triggerEnabled}
                  onChange={event => setTriggerEnabled(event.target.checked)}
                />
                <span className="font-medium">Enabled</span>
              </label>
              <button
                type="submit"
                disabled={loading}
                className="rounded bg-[#17211c] px-3 py-1.5 font-medium text-white disabled:opacity-50 dark:bg-[#2a3a32]"
              >
                {editingTriggerId ? "Save trigger rule" : "Create trigger rule"}
              </button>
              {editingTriggerId && (
                <button
                  type="button"
                  disabled={loading}
                  onClick={resetTriggerForm}
                  className="rounded border border-[#dfe5dc] px-3 py-1.5 font-medium disabled:opacity-50 dark:border-[#2a3a30]"
                >
                  Cancel edit
                </button>
              )}
            </div>
          </form>

          {triggerOutcome && (
            <div
              data-testid="crisis-trigger-outcome"
              className="mt-3 rounded border border-[#dfe5dc] bg-[#f7f8f5] p-2 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210]"
            >
              <p className="font-medium dark:text-[#e8ede9]">
                Trigger result for {triggerOutcome.rule_name || triggerOutcome.rule_id}: {triggerOutcome.status}
                {triggerOutcome.reason ? ` (${triggerOutcome.reason})` : ""}
              </p>
              <p className="mt-1 text-[#4d594f] dark:text-[#8fa991]">
                {triggerOutcome.matched_findings} matching finding(s) at severity &gt;={triggerOutcome.min_severity} ·
                threshold {triggerOutcome.min_findings}
                {triggerOutcome.plan_id ? ` · plan ${triggerOutcome.plan_id}` : ""}
                {triggerOutcome.containment_policy_version ? ` · containment ${triggerOutcome.containment_policy_version}` : ""}
                {triggerOutcome.containment_error ? ` · containment error: ${triggerOutcome.containment_error}` : ""}
              </p>
            </div>
          )}

          {triggers.length > 0 && (
            <div className="mt-3 overflow-x-auto">
              <h3 className="text-xs font-semibold dark:text-[#e8ede9]">Automatic trigger rules</h3>
              <table aria-label="Crisis automatic trigger rules" className="mt-1 w-full min-w-[900px] text-left text-xs">
                <thead className="text-[#4d594f] dark:text-[#8fa991]">
                  <tr>
                    <th scope="col" className="p-2">Name</th>
                    <th scope="col" className="p-2">Scenario</th>
                    <th scope="col" className="p-2">Threshold</th>
                    <th scope="col" className="p-2">Containment</th>
                    <th scope="col" className="p-2">Cooldown</th>
                    <th scope="col" className="p-2">Status</th>
                    <th scope="col" className="p-2">Last triggered</th>
                    <th scope="col" className="p-2">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {triggers.map(rule => (
                    <tr
                      key={rule.rule_id}
                      data-testid={`crisis-trigger-row-${rule.rule_id}`}
                      className="border-t border-[#edf1ea] align-top dark:border-[#22302a]"
                    >
                      <td className="p-2">
                        <span className="font-medium dark:text-[#e8ede9]">{rule.name}</span>
                        {rule.title && <span className="block text-[#697469] dark:text-[#8fa991]">{rule.title}</span>}
                      </td>
                      <td className="p-2 font-mono">
                        {rule.scenario_id || `custom: ${(rule.affected_algorithms || []).join(", ")}`}
                      </td>
                      <td className="p-2">
                        severity &gt;= {rule.min_severity}, {rule.min_findings}+ finding(s)
                      </td>
                      <td className="p-2">{rule.auto_contain ? "auto-contain" : "plan only"}</td>
                      <td className="p-2">{rule.cooldown_minutes}m</td>
                      <td className="p-2">
                        <span
                          className={`rounded px-2 py-0.5 text-[10px] font-semibold uppercase ${
                            rule.enabled
                              ? "bg-[#dff3e9] text-[#0f6847] dark:bg-[#0f2a1a] dark:text-[#4ade80]"
                              : "bg-[#edf1ea] text-[#4d594f] dark:bg-[#22302a] dark:text-[#a8bbab]"
                          }`}
                        >
                          {rule.enabled ? "enabled" : "disabled"}
                        </span>
                      </td>
                      <td className="p-2">
                        {rule.last_triggered_at ? (
                          <>
                            {formatTime(rule.last_triggered_at)}
                            {rule.last_plan_id && <span className="block font-mono">plan {rule.last_plan_id}</span>}
                          </>
                        ) : (
                          "never"
                        )}
                      </td>
                      <td className="p-2">
                        <div className="flex flex-wrap gap-1">
                          <button
                            type="button"
                            disabled={loading}
                            onClick={() => editTrigger(rule)}
                            className="rounded border border-[#dfe5dc] px-2 py-0.5 font-medium disabled:opacity-50 dark:border-[#2a3a30]"
                          >
                            Edit
                          </button>
                          <button
                            type="button"
                            disabled={loading}
                            onClick={() => void toggleTrigger(rule)}
                            className="rounded border border-[#dfe5dc] px-2 py-0.5 font-medium disabled:opacity-50 dark:border-[#2a3a30]"
                          >
                            {rule.enabled ? "Disable" : "Enable"}
                          </button>
                          <button
                            type="button"
                            disabled={loading}
                            onClick={() => void evaluateTrigger(rule)}
                            className="rounded border border-[#dfe5dc] px-2 py-0.5 font-medium disabled:opacity-50 dark:border-[#2a3a30]"
                          >
                            Evaluate now
                          </button>
                          <button
                            type="button"
                            disabled={loading}
                            onClick={() => void deleteTrigger(rule)}
                            className="rounded border border-[#efb7a5] px-2 py-0.5 font-medium text-[#8b2d16] disabled:opacity-50 dark:border-[#f87171] dark:text-[#f87171]"
                          >
                            Delete
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {currentScenario && currentSummary && (
        <section
          aria-labelledby="crisis-plan-heading"
          data-testid="crisis-result"
          className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]"
        >
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <h2 id="crisis-plan-heading" className="text-base font-semibold dark:text-[#e8ede9]">
                {plan ? plan.title : currentScenario.name}
              </h2>
              <p className="mt-0.5 text-xs text-[#4d594f] dark:text-[#8fa991]">
                {currentScenario.summary}
              </p>
              <p className="mt-1 text-xs text-[#4d594f] dark:text-[#8fa991]" data-testid="crisis-scenario-meta">
                Scenario {currentScenario.id} · severity {currentScenario.severity} · urgency {currentScenario.urgency} ·
                affected: {(currentScenario.affected_algorithms ?? []).join(", ")}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs">
              {plan && (
                <>
                  <span data-testid="crisis-plan-status" className={`rounded px-2 py-1 font-semibold uppercase ${statusClass(plan.status)}`}>
                    {plan.status}
                  </span>
                  {plan.status !== "mitigating" && plan.status !== "resolved" && (
                    <button
                      type="button"
                      disabled={loading}
                      onClick={() => void updatePlanStatus(plan.plan_id, "mitigating")}
                      className="rounded border border-[#dfe5dc] px-2.5 py-1 font-medium disabled:opacity-50 dark:border-[#2a3a30]"
                    >
                      Mark mitigating
                    </button>
                  )}
                  {plan.status !== "resolved" && (
                    <button
                      type="button"
                      disabled={loading}
                      onClick={() => void updatePlanStatus(plan.plan_id, "resolved")}
                      className="rounded border border-[#dfe5dc] px-2.5 py-1 font-medium disabled:opacity-50 dark:border-[#2a3a30]"
                    >
                      Resolve plan
                    </button>
                  )}
                  {plan.status === "resolved" && (
                    <button
                      type="button"
                      disabled={loading}
                      onClick={() => void updatePlanStatus(plan.plan_id, "active")}
                      className="rounded border border-[#dfe5dc] px-2.5 py-1 font-medium disabled:opacity-50 dark:border-[#2a3a30]"
                    >
                      Reopen plan
                    </button>
                  )}
                </>
              )}
              <span className="text-[#697469] dark:text-[#8fa991]">
                {plan ? `Plan ${plan.plan_id}` : `Draft · ${formatTime(assessment?.generated_at)}`}
              </span>
            </div>
          </div>

          {currentScenario.containment_steps.length > 0 && (
            <div className="mt-3 rounded border border-[#f0d8a8] bg-[#fff8e8] p-3 text-xs dark:border-[#5a4720] dark:bg-[#2b2413]">
              <h3 className="font-semibold text-[#6b4e0a] dark:text-[#fbbf24]">Immediate containment steps</h3>
              <ol data-testid="crisis-containment-steps" className="mt-1 list-decimal space-y-0.5 pl-5 text-[#6b4e0a] dark:text-[#fbbf24]">
                {currentScenario.containment_steps.map(step => (
                  <li key={step}>{step}</li>
                ))}
              </ol>
              <p className="mt-2 text-[#6b4e0a] dark:text-[#fbbf24]">
                Replacement guidance: {currentScenario.default_replacement}
              </p>
            </div>
          )}

          <dl className="mt-3 grid grid-cols-2 gap-2 text-xs sm:grid-cols-4 lg:grid-cols-7" aria-label="Crisis exposure summary">
            <div className={cardClass}>
              <dt className="text-[#697469] dark:text-[#8fa991]">Services</dt>
              <dd className="font-semibold dark:text-[#e8ede9]" data-testid="crisis-summary-services">{currentSummary.business_services_affected}</dd>
            </div>
            <div className={cardClass}>
              <dt className="text-[#697469] dark:text-[#8fa991]">Assets affected</dt>
              <dd className="font-semibold dark:text-[#e8ede9]" data-testid="crisis-summary-assets">
                {currentSummary.assets_affected}
                <span className="ml-1 font-normal text-[#697469] dark:text-[#8fa991]">/ {currentSummary.assets_total}</span>
              </dd>
            </div>
            <div className={cardClass}>
              <dt className="text-[#697469] dark:text-[#8fa991]">Open findings</dt>
              <dd className="font-semibold dark:text-[#e8ede9]" data-testid="crisis-summary-findings">
                {currentSummary.open_findings}
                <span className="ml-1 font-normal text-[#697469] dark:text-[#8fa991]">({currentSummary.critical_findings} critical / {currentSummary.high_findings} high)</span>
              </dd>
            </div>
            <div className={cardClass}>
              <dt className="text-[#697469] dark:text-[#8fa991]">Auto actions</dt>
              <dd className="font-semibold dark:text-[#e8ede9]" data-testid="crisis-summary-auto">{currentSummary.auto_actions}</dd>
            </div>
            <div className={cardClass}>
              <dt className="text-[#697469] dark:text-[#8fa991]">Assisted</dt>
              <dd className="font-semibold dark:text-[#e8ede9]" data-testid="crisis-summary-assisted">{currentSummary.assisted_actions}</dd>
            </div>
            <div className={cardClass}>
              <dt className="text-[#697469] dark:text-[#8fa991]">Manual</dt>
              <dd className="font-semibold dark:text-[#e8ede9]" data-testid="crisis-summary-manual">{currentSummary.manual_actions}</dd>
            </div>
            <div className={cardClass}>
              <dt className="text-[#697469] dark:text-[#8fa991]">Top priority</dt>
              <dd className="font-semibold dark:text-[#e8ede9]" data-testid="crisis-summary-top-priority">{currentSummary.top_priority_level || "-"}</dd>
            </div>
          </dl>

          {plan && plan.progress && (
            <div className="mt-3 flex flex-wrap items-center gap-2 text-xs">
              <span className="text-[#4d594f] dark:text-[#8fa991]" data-testid="crisis-plan-progress">
                Progress: {plan.progress.open} open · {plan.progress.in_progress} in progress · {plan.progress.blocked} blocked ·{" "}
                {plan.progress.done} done · {plan.progress.dismissed} dismissed · {plan.progress.auto_with_command} with command ·{" "}
                {plan.progress.with_case} with case · {plan.progress.sla_breached ?? 0} SLA breached
              </span>
              {plan.change_ticket && (
                <span className="rounded bg-[#edf1ea] px-2 py-0.5 text-[#4d594f] dark:bg-[#22302a] dark:text-[#a8bbab]">
                  Change ticket: {plan.change_ticket}
                </span>
              )}
            </div>
          )}

          {plan && (
            <div
              className="mt-3 rounded border border-[#f0d8a8] bg-[#fff8e8] p-3 text-xs text-[#6b4e0a] dark:border-[#5a4720] dark:bg-[#2b2413] dark:text-[#fbbf24]"
              data-testid="crisis-containment-status"
            >
              {plan.containment_policy_version ? (
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p>
                    <strong>Containment policy active:</strong> {plan.containment_policy_version}
                    {plan.previous_policy_version ? ` (previous ${plan.previous_policy_version})` : ""} · denies{" "}
                    {plan.scenario.affected_algorithms.join(", ")}
                    {plan.containment_activated_by ? ` · activated by ${plan.containment_activated_by}` : ""}
                    {plan.containment_activated_at ? ` at ${formatTime(plan.containment_activated_at)}` : ""}
                  </p>
                  {canManage && (
                    <button
                      type="button"
                      disabled={loading}
                      onClick={() => void updateContainment(plan.plan_id, "revert")}
                      className="rounded border border-[#f0d8a8] bg-white px-2.5 py-1 font-medium text-[#6b4e0a] disabled:opacity-50 dark:border-[#5a4720] dark:bg-[#111e17] dark:text-[#fbbf24]"
                    >
                      Revert containment policy
                    </button>
                  )}
                </div>
              ) : (
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p>
                    <strong>Containment policy inactive.</strong> Activating switches the tenant policy profile to deny the
                    scenario&apos;s affected algorithms; matching telemetry raises JANUS-CONTAIN findings.
                  </p>
                  {canManage && plan.status !== "resolved" && (
                    <button
                      type="button"
                      disabled={loading}
                      onClick={() => void updateContainment(plan.plan_id, "activate")}
                      className="rounded border border-[#f0d8a8] bg-white px-2.5 py-1 font-medium text-[#6b4e0a] disabled:opacity-50 dark:border-[#5a4720] dark:bg-[#111e17] dark:text-[#fbbf24]"
                    >
                      Activate containment policy
                    </button>
                  )}
                </div>
              )}
            </div>
          )}

          {plan && currentTraffic && (
            <div
              data-testid="crisis-traffic-blocking"
              className="mt-3 rounded border border-[#dfe5dc] p-3 text-xs dark:border-[#2a3a30]"
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold dark:text-[#e8ede9]">Active traffic blocking (firewall)</h3>
                  <p className="mt-0.5 text-[#4d594f] dark:text-[#8fa991]">
                    Rules are pushed to tenant agents via /api/agent/config and enforced with Linux nftables or Windows
                    firewall rules only while this plan has active containment and is unresolved; agents clear them after
                    containment revert or plan resolution.
                  </p>
                  <p className="mt-1 text-[#4d594f] dark:text-[#8fa991]" data-testid="crisis-traffic-policy-version">
                    Policy {currentTraffic.policy_version} · {currentTraffic.rules.length} rule(s) · containment{" "}
                    {currentTraffic.containment_active ? "active" : "inactive"}
                  </p>
                </div>
                <span
                  data-testid="crisis-traffic-status"
                  className={`rounded px-2 py-0.5 text-[10px] font-semibold uppercase ${
                    currentTraffic.effective
                      ? "bg-[#dbeafe] text-[#1e40af] dark:bg-[#152238] dark:text-[#60a5fa]"
                      : "bg-[#edf1ea] text-[#4d594f] dark:bg-[#22302a] dark:text-[#a8bbab]"
                  }`}
                >
                  {currentTraffic.effective ? "effective" : "staged"}
                </span>
              </div>

              {currentTraffic.rules.length > 0 ? (
                <div className="mt-2 overflow-x-auto">
                  <table aria-label="Crisis traffic block rules" className="w-full min-w-[560px] text-left text-xs">
                    <thead className="text-[#4d594f] dark:text-[#8fa991]">
                      <tr>
                        <th scope="col" className="p-2">CIDR / IP</th>
                        <th scope="col" className="p-2">Direction</th>
                        <th scope="col" className="p-2">Protocol</th>
                        <th scope="col" className="p-2">Port</th>
                      </tr>
                    </thead>
                    <tbody>
                      {currentTraffic.rules.map((rule, index) => (
                        <tr
                          key={`${rule.cidr}-${rule.direction}-${rule.protocol}-${rule.port}-${index}`}
                          data-testid={`crisis-traffic-rule-${index}`}
                          className="border-t border-[#edf1ea] dark:border-[#22302a]"
                        >
                          <td className="p-2 font-mono dark:text-[#e8ede9]">{rule.cidr}</td>
                          <td className="p-2">{rule.direction}</td>
                          <td className="p-2">{rule.protocol}</td>
                          <td className="p-2">{rule.port > 0 ? rule.port : "all"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p
                  data-testid="crisis-traffic-empty"
                  className="mt-2 rounded border border-[#edf1ea] p-2 text-[#4d594f] dark:border-[#22302a] dark:text-[#8fa991]"
                >
                  No traffic block rules staged for this plan.
                </p>
              )}

              {canManage && plan.status !== "resolved" && (
                <div className="mt-3 space-y-2" data-testid="crisis-traffic-editor">
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      disabled={loading || trafficRules.length >= 64}
                      onClick={addTrafficRule}
                      className="rounded border border-[#dfe5dc] px-2.5 py-1 font-medium disabled:opacity-50 dark:border-[#2a3a30]"
                    >
                      Add traffic block rule
                    </button>
                    <button
                      type="button"
                      disabled={loading}
                      onClick={() => void saveTrafficBlocks(plan.plan_id)}
                      className="rounded bg-[#17211c] px-2.5 py-1 font-medium text-white disabled:opacity-50 dark:bg-[#2a3a32]"
                    >
                      Save traffic blocks
                    </button>
                    <button
                      type="button"
                      disabled={loading}
                      onClick={resetTrafficDraft}
                      className="rounded border border-[#dfe5dc] px-2.5 py-1 font-medium disabled:opacity-50 dark:border-[#2a3a30]"
                    >
                      Reset traffic blocks
                    </button>
                    <span className="text-[#4d594f] dark:text-[#8fa991]">
                      Up to 64 rules; port 0 allows all ports and requires tcp/udp when set.
                    </span>
                  </div>
                  {trafficRules.length === 0 && (
                    <p className="text-[#4d594f] dark:text-[#8fa991]" data-testid="crisis-traffic-editor-empty">
                      No staged rules in the editor. Add a rule to block traffic while containment is active.
                    </p>
                  )}
                  {trafficRules.map((rule, index) => (
                    <div
                      key={index}
                      data-testid={`crisis-traffic-editor-rule-${index}`}
                      className="grid items-end gap-2 rounded border border-[#edf1ea] p-2 dark:border-[#22302a] sm:grid-cols-[minmax(0,2fr)_repeat(3,minmax(0,1fr))_auto]"
                    >
                      <label className="flex flex-col gap-1">
                        <span className="font-medium">Rule {index + 1} CIDR / IP</span>
                        <input
                          aria-label={`Traffic block rule ${index + 1} CIDR`}
                          value={rule.cidr}
                          maxLength={64}
                          placeholder="203.0.113.7 or 198.51.100.0/24"
                          onChange={event => updateTrafficRule(index, { cidr: event.target.value })}
                          className="h-8 rounded border border-[#dfe5dc] bg-white px-2 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                        />
                      </label>
                      <label className="flex flex-col gap-1">
                        <span className="font-medium">Rule {index + 1} direction</span>
                        <select
                          aria-label={`Traffic block rule ${index + 1} direction`}
                          value={rule.direction}
                          onChange={event => updateTrafficRule(index, { direction: event.target.value })}
                          className="h-8 rounded border border-[#dfe5dc] bg-white px-2 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                        >
                          <option value="both">both</option>
                          <option value="inbound">inbound</option>
                          <option value="outbound">outbound</option>
                        </select>
                      </label>
                      <label className="flex flex-col gap-1">
                        <span className="font-medium">Rule {index + 1} protocol</span>
                        <select
                          aria-label={`Traffic block rule ${index + 1} protocol`}
                          value={rule.protocol}
                          onChange={event => updateTrafficRule(index, { protocol: event.target.value })}
                          className="h-8 rounded border border-[#dfe5dc] bg-white px-2 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                        >
                          <option value="any">any</option>
                          <option value="tcp">tcp</option>
                          <option value="udp">udp</option>
                        </select>
                      </label>
                      <label className="flex flex-col gap-1">
                        <span className="font-medium">Rule {index + 1} port</span>
                        <input
                          aria-label={`Traffic block rule ${index + 1} port`}
                          type="number"
                          min={0}
                          max={65535}
                          value={rule.port}
                          onChange={event => updateTrafficRule(index, { port: Number(event.target.value) || 0 })}
                          className="h-8 rounded border border-[#dfe5dc] bg-white px-2 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                        />
                      </label>
                      <button
                        type="button"
                        aria-label={`Remove traffic block rule ${index + 1}`}
                        disabled={loading}
                        onClick={() => removeTrafficRule(index)}
                        className="h-8 rounded border border-[#efb7a5] px-2 font-medium text-[#8b2d16] disabled:opacity-50 dark:border-[#f87171] dark:text-[#f87171]"
                      >
                        Remove
                      </button>
                    </div>
                  ))}
                </div>
              )}
              {canManage && plan.status === "resolved" && (
                <p
                  data-testid="crisis-traffic-resolved-note"
                  className="mt-2 text-[#4d594f] dark:text-[#8fa991]"
                >
                  Plan is resolved; reopen it before editing traffic block rules.
                </p>
              )}
            </div>
          )}

          {plan && canManage && (
            <div className="mt-3 flex flex-wrap items-center gap-2 text-xs">
              <button
                type="button"
                disabled={loading || plan.status === "resolved"}
                onClick={() => void executePlan(plan.plan_id, true)}
                className="rounded bg-[#17211c] px-3 py-1.5 font-medium text-white disabled:opacity-50 dark:bg-[#2a3a32]"
              >
                Execute auto actions (dry-run)
              </button>
              <button
                type="button"
                disabled={loading || plan.status === "resolved"}
                onClick={() => void executePlan(plan.plan_id, false)}
                className="rounded border border-[#17211c] px-3 py-1.5 font-medium disabled:opacity-50 dark:border-[#60a5fa] dark:text-[#60a5fa]"
              >
                Execute auto actions (active)
              </button>
              <button
                type="button"
                disabled={loading || plan.status === "resolved"}
                onClick={() => void createCases(plan.plan_id)}
                className="rounded border border-[#dfe5dc] px-3 py-1.5 font-medium disabled:opacity-50 dark:border-[#2a3a30]"
              >
                Create cases for manual actions
              </button>
              <button
                type="button"
                disabled={loading || plan.status === "resolved"}
                onClick={() => void verifyPlan(plan.plan_id)}
                className="rounded border border-[#dfe5dc] px-3 py-1.5 font-medium disabled:opacity-50 dark:border-[#2a3a30]"
              >
                Verify progress
              </button>
              <button
                type="button"
                disabled={loading}
                onClick={() => void notifyPlan(plan.plan_id)}
                className="rounded border border-[#dfe5dc] px-3 py-1.5 font-medium disabled:opacity-50 dark:border-[#2a3a30]"
              >
                Notify responders
              </button>
              <label className="flex items-center gap-1">
                <span className="text-[#4d594f] dark:text-[#8fa991]">Audience</span>
                <select
                  aria-label="Narrative audience"
                  value={narrativeAudience}
                  onChange={event =>
                    setNarrativeAudience(event.target.value as "executive" | "technical" | "regulatory")
                  }
                  className="h-8 rounded border border-[#dfe5dc] bg-white px-2 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                >
                  <option value="executive">executive</option>
                  <option value="technical">technical</option>
                  <option value="regulatory">regulatory</option>
                </select>
              </label>
              <button
                type="button"
                disabled={loading}
                onClick={() => void generateNarrative(plan.plan_id)}
                className="rounded border border-[#dfe5dc] px-3 py-1.5 font-medium disabled:opacity-50 dark:border-[#2a3a30]"
              >
                Generate narrative
              </button>
            </div>
          )}

          {stepUpOpen && (
            <StepUpForm busy={stepUpBusy} error={stepUpError} onSubmit={submitStepUp} onCancel={() => setStepUpOpen(false)} />
          )}

          {executeResult && (
            <div className="mt-3 rounded border border-[#dfe5dc] p-2 text-xs dark:border-[#2a3a30]" data-testid="crisis-execute-result">
              <p className="font-medium dark:text-[#e8ede9]">
                Execution results ({executeResult.dry_run ? "dry-run" : "active"}): {executeResult.enqueued} enqueued ·{" "}
                {executeResult.blocked} blocked · {executeResult.skipped} skipped
              </p>
              {executeResult.results.length > 0 && (
                <ul className="mt-1 space-y-0.5">
                  {executeResult.results.map(result => (
                    <li key={result.action_id}>
                      {result.status}
                      {result.command_id ? ` — command ${result.command_id}` : ""}
                      {result.reason ? ` — ${result.reason}` : ""}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}

          {casesResult && (
            <div className="mt-3 rounded border border-[#dfe5dc] p-2 text-xs dark:border-[#2a3a30]" data-testid="crisis-cases-result">
              <p className="font-medium dark:text-[#e8ede9]">
                Created {casesResult.created} case(s) for {casesResult.actions_linked} action(s).
              </p>
              {casesResult.cases.length > 0 && (
                <ul className="mt-1 space-y-0.5">
                  {casesResult.cases.map(item => (
                    <li key={item.case_id}>
                      {item.business_service}: {item.priority} case {item.case_id} ({item.action_count} action(s), {item.finding_count} finding(s))
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}

          {narrative && plan && narrative.plan_id === plan.plan_id && (
            <div
              data-testid="crisis-narrative"
              className="mt-3 rounded border border-[#dfe5dc] bg-[#f7f8f5] p-3 text-xs dark:border-[#2a3a30] dark:bg-[#0d1210]"
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold dark:text-[#e8ede9]">Advisory crisis narrative</h3>
                  <p className="mt-0.5 text-[#4d594f] dark:text-[#8fa991]">
                    {narrative.narrative_id ? `Narrative ${narrative.narrative_id} · ` : ""}
                    {narrative.llm_used ? "LLM-assisted" : "Deterministic fallback"}
                    {narrative.model ? ` · model ${narrative.model}` : ""}
                    {narrative.fallback_reason ? ` · fallback ${narrative.fallback_reason}` : ""}
                    {` · generated ${formatTime(narrative.generated_at)}`}
                  </p>
                  <p className="mt-0.5 text-[#4d594f] dark:text-[#8fa991]" data-testid="crisis-narrative-audience">
                    Audience: {narrative.audience || "executive"}
                    {narrative.edited || (narrative.edit_count || 0) > 0
                      ? ` · edited by ${narrative.edited_by || "unknown"}${narrative.edited_at ? ` at ${formatTime(narrative.edited_at)}` : ""} (${narrative.edit_count || 1} edit${(narrative.edit_count || 1) === 1 ? "" : "s"})`
                      : ""}
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-1">
                  <span className="rounded bg-[#dbeafe] px-2 py-0.5 text-[10px] font-semibold uppercase text-[#1e40af] dark:bg-[#152238] dark:text-[#60a5fa]">
                    {narrative.llm_used ? "LLM-assisted" : "deterministic fallback"}
                  </span>
                  {narrative.review_status && (
                    <span
                      data-testid="crisis-narrative-review-status"
                      className={`rounded px-2 py-0.5 text-[10px] font-semibold uppercase ${
                        narrative.review_status === "approved"
                          ? "bg-[#dff3e9] text-[#0f6847] dark:bg-[#0f2a1a] dark:text-[#4ade80]"
                          : narrative.review_status === "rejected"
                            ? "bg-[#ffe3dc] text-[#8b2d16] dark:bg-[#2d1518] dark:text-[#f87171]"
                            : "bg-[#fff0d6] text-[#7a3e00] dark:bg-[#2d1f0f] dark:text-[#fbbf24]"
                      }`}
                    >
                      {narrative.review_status.replace("_", " ")}
                    </span>
                  )}
                </div>
              </div>
              <p className="mt-2 text-[#17211c] dark:text-[#e8ede9]" data-testid="crisis-narrative-summary">
                {narrative.executive_summary}
              </p>
              <div className="mt-2 grid gap-2 md:grid-cols-2">
                <div data-testid="crisis-narrative-risks">
                  <h4 className="font-semibold dark:text-[#e8ede9]">Key risks</h4>
                  <ul className="mt-1 list-disc space-y-0.5 pl-5 text-[#4d594f] dark:text-[#8fa991]">
                    {narrative.key_risks.map(risk => (
                      <li key={risk}>{risk}</li>
                    ))}
                  </ul>
                </div>
                <div data-testid="crisis-narrative-steps">
                  <h4 className="font-semibold dark:text-[#e8ede9]">Recommended next steps</h4>
                  <ol className="mt-1 list-decimal space-y-0.5 pl-5 text-[#4d594f] dark:text-[#8fa991]">
                    {narrative.recommended_next_steps.map(step => (
                      <li key={step}>{step}</li>
                    ))}
                  </ol>
                </div>
              </div>
              <div className="mt-2" data-testid="crisis-narrative-citations">
                <h4 className="font-semibold dark:text-[#e8ede9]">Citations</h4>
                <ul className="mt-1 flex flex-wrap gap-1" aria-label="Crisis narrative citations">
                  {narrative.citations.map(citation => (
                    <li key={citation} className="rounded bg-[#edf1ea] px-2 py-0.5 font-mono text-[11px] text-[#4d594f] dark:bg-[#22302a] dark:text-[#a8bbab]">
                      {citation}
                    </li>
                  ))}
                </ul>
              </div>
              <p className="mt-2 text-[11px] text-[#4d594f] dark:text-[#8fa991]" data-testid="crisis-narrative-guardrails">
                Advisory only · human review required · DLP sanitized · bounded evidence ({narrative.guardrails.max_evidence_bytes} B) ·{" "}
                schema validated · citations valid · injection markers {narrative.guardrails.injection_marker_count}
                {narrative.guardrails.injection_detected ? " (detected)" : ""}
              </p>
              {narrative.narrative_id && narrativeEditOpen && (
                <div
                  data-testid="crisis-narrative-edit-form"
                  className="mt-2 grid gap-2 rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30]"
                >
                  <label className="flex flex-col gap-1">
                    <span className="font-medium dark:text-[#e8ede9]">Executive summary</span>
                    <textarea
                      aria-label="Narrative edit summary"
                      value={narrativeEditSummary}
                      maxLength={1200}
                      rows={3}
                      onChange={event => setNarrativeEditSummary(event.target.value)}
                      className="rounded border border-[#dfe5dc] px-2 py-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                    />
                  </label>
                  <div className="grid gap-2 md:grid-cols-2">
                    <label className="flex flex-col gap-1">
                      <span className="font-medium dark:text-[#e8ede9]">Key risks (one per line)</span>
                      <textarea
                        aria-label="Narrative edit risks"
                        value={narrativeEditRisks}
                        rows={4}
                        onChange={event => setNarrativeEditRisks(event.target.value)}
                        className="rounded border border-[#dfe5dc] px-2 py-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                      />
                    </label>
                    <label className="flex flex-col gap-1">
                      <span className="font-medium dark:text-[#e8ede9]">Recommended next steps (one per line)</span>
                      <textarea
                        aria-label="Narrative edit steps"
                        value={narrativeEditSteps}
                        rows={4}
                        onChange={event => setNarrativeEditSteps(event.target.value)}
                        className="rounded border border-[#dfe5dc] px-2 py-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                      />
                    </label>
                  </div>
                  <label className="flex flex-col gap-1">
                    <span className="font-medium dark:text-[#e8ede9]">Edit note</span>
                    <input
                      aria-label="Narrative edit note"
                      value={narrativeEditNote}
                      maxLength={500}
                      onChange={event => setNarrativeEditNote(event.target.value)}
                      className="h-8 rounded border border-[#dfe5dc] px-2 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                    />
                  </label>
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      disabled={loading}
                      onClick={() => void saveNarrativeEdit()}
                      className="rounded bg-[#17211c] px-3 py-1.5 font-medium text-white disabled:opacity-50 dark:bg-[#2a3a32]"
                    >
                      Save narrative
                    </button>
                    <button
                      type="button"
                      disabled={loading}
                      onClick={() => setNarrativeEditOpen(false)}
                      className="rounded border border-[#dfe5dc] px-3 py-1.5 font-medium disabled:opacity-50 dark:border-[#2a3a30]"
                    >
                      Cancel narrative edit
                    </button>
                  </div>
                </div>
              )}
              {narrativeRevisions.length > 0 && (
                <div className="mt-2 rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30]" data-testid="crisis-narrative-revisions">
                  <h4 className="font-semibold dark:text-[#e8ede9]">Revision history</h4>
                  <ul className="mt-1 space-y-0.5 text-[#4d594f] dark:text-[#8fa991]">
                    {narrativeRevisions.map(revision => (
                      <li key={revision.revision_id}>
                        Revision {revision.revision_number} · {revision.edited_by || "unknown"} ·{" "}
                        {formatTime(revision.created_at)}
                        {revision.edit_note ? ` · ${revision.edit_note}` : ""}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {narrative.narrative_id && (
                <div className="mt-2 flex flex-wrap items-end gap-2 rounded border border-[#dfe5dc] p-2 dark:border-[#2a3a30]">
                  <label className="flex min-w-64 flex-1 flex-col gap-1">
                    <span className="font-medium dark:text-[#e8ede9]">Narrative review note</span>
                    <input
                      aria-label="Narrative review note"
                      value={narrativeReviewNote}
                      maxLength={500}
                      onChange={event => setNarrativeReviewNote(event.target.value)}
                      placeholder="Required when rejecting"
                      className="h-8 rounded border border-[#dfe5dc] px-2 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9]"
                    />
                  </label>
                  {!narrativeEditOpen && (
                    <button
                      type="button"
                      disabled={loading}
                      onClick={openNarrativeEdit}
                      className="rounded border border-[#dfe5dc] px-3 py-1.5 font-medium disabled:opacity-50 dark:border-[#2a3a30]"
                    >
                      Edit narrative
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={loading}
                    onClick={() => void reviewNarrative("approved")}
                    className="rounded bg-[#17211c] px-3 py-1.5 font-medium text-white disabled:opacity-50 dark:bg-[#2a3a32]"
                  >
                    Approve narrative
                  </button>
                  <button
                    type="button"
                    disabled={loading}
                    onClick={() => void reviewNarrative("rejected")}
                    className="rounded border border-[#efb7a5] px-3 py-1.5 font-medium text-[#8b2d16] disabled:opacity-50 dark:border-[#f87171] dark:text-[#f87171]"
                  >
                    Reject narrative
                  </button>
                  {(narrative.reviewed_by || narrative.review_note) && (
                    <p className="text-[11px] text-[#4d594f] dark:text-[#8fa991]" data-testid="crisis-narrative-review-meta">
                      {narrative.reviewed_by ? `Reviewed by ${narrative.reviewed_by}` : ""}
                      {narrative.reviewed_at ? ` at ${formatTime(narrative.reviewed_at)}` : ""}
                      {narrative.review_note ? ` · ${narrative.review_note}` : ""}
                    </p>
                  )}
                </div>
              )}
            </div>
          )}

          <div className="mt-4 overflow-x-auto">
            <h3 className="text-xs font-semibold dark:text-[#e8ede9]">Business services</h3>
            <table aria-label="Crisis business services" className="mt-1 w-full min-w-[820px] text-left text-xs">
              <thead className="text-[#4d594f] dark:text-[#8fa991]">
                <tr>
                  <th scope="col" className="p-2">Rank</th>
                  <th scope="col" className="p-2">Business service</th>
                  <th scope="col" className="p-2">Criticality</th>
                  <th scope="col" className="p-2">Owners</th>
                  <th scope="col" className="p-2">Assets affected</th>
                  <th scope="col" className="p-2">Open findings</th>
                  <th scope="col" className="p-2">Auto / assisted / manual</th>
                  <th scope="col" className="p-2">In-flight migrations</th>
                  <th scope="col" className="p-2">Priority</th>
                </tr>
              </thead>
              <tbody>
                {currentServices.map(service => (
                  <tr key={service.business_service} data-testid={`crisis-service-${service.business_service}`} className="border-t border-[#edf1ea] align-top dark:border-[#22302a]">
                    <td className="p-2">#{service.priority_rank}</td>
                    <td className="p-2 font-medium dark:text-[#e8ede9]">{service.business_service}</td>
                    <td className="p-2">{service.criticality}</td>
                    <td className="p-2">{service.owners.length > 0 ? service.owners.join(", ") : "-"}</td>
                    <td className="p-2">{service.assets_affected} / {service.assets_total}</td>
                    <td className="p-2">{service.open_findings} ({service.critical_findings} critical / {service.high_findings} high)</td>
                    <td className="p-2">{service.auto_actions} / {service.assisted_actions} / {service.manual_actions}</td>
                    <td className="p-2">{service.in_flight_migrations}</td>
                    <td className="p-2">
                      <span className={`rounded px-2 py-0.5 text-[10px] font-semibold ${priorityClass(service.priority_level)}`}>
                        {service.priority_level} · {service.priority_score}
                      </span>
                    </td>
                  </tr>
                ))}
                {currentServices.length === 0 && (
                  <tr>
                    <td colSpan={9} className="p-3 text-center text-[#697469] dark:text-[#8fa991]">
                      No affected business services found for this scenario.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          <div className="mt-4 overflow-x-auto">
            <h3 className="text-xs font-semibold dark:text-[#e8ede9]">Prioritized action plan</h3>
            <table aria-label="Crisis action plan" className="mt-1 w-full min-w-[980px] text-left text-xs">
              <thead className="text-[#4d594f] dark:text-[#8fa991]">
                <tr>
                  <th scope="col" className="p-2">Priority</th>
                  <th scope="col" className="p-2">Service / host</th>
                  <th scope="col" className="p-2">Finding and target</th>
                  <th scope="col" className="p-2">Automation</th>
                  <th scope="col" className="p-2">Owner</th>
                  <th scope="col" className="p-2">Status</th>
                  <th scope="col" className="p-2">Steps</th>
                </tr>
              </thead>
              <tbody>
                {currentActions.map(action => (
                  <tr
                    key={action.action_id || action.finding_id}
                    data-testid={`crisis-action-${action.finding_id}`}
                    className="border-t border-[#edf1ea] align-top dark:border-[#22302a]"
                  >
                    <td className="p-2">
                      <span className={`rounded px-2 py-0.5 text-[10px] font-semibold ${priorityClass(action.priority_level)}`}>
                        {action.priority_level} · {action.priority_label} · {action.priority_score}
                      </span>
                      <div className="mt-0.5 text-[10px] text-[#697469] dark:text-[#8fa991]">rank {action.priority_rank}</div>
                    </td>
                    <td className="p-2">
                      <div className="font-medium dark:text-[#e8ede9]">{action.business_service}</div>
                      <div className="text-[11px] text-[#697469] dark:text-[#8fa991]">
                        {action.hostname || action.host_uuid} · {action.criticality}
                      </div>
                    </td>
                    <td className="p-2">
                      <div className="font-medium dark:text-[#e8ede9]">{action.title}</div>
                      <div className="text-[11px] text-[#697469] dark:text-[#8fa991]">
                        {action.algorithm || "unknown"} → {action.target_algorithm}
                      </div>
                      {action.asset_ref && (
                        <div className="font-mono text-[10px] text-[#697469] dark:text-[#8fa991]">{action.asset_ref}</div>
                      )}
                    </td>
                    <td className="p-2">
                      <span className={`rounded px-2 py-0.5 text-[10px] font-semibold uppercase ${automationClass(action.automation)}`}>
                        {action.automation}
                      </span>
                      <div className="mt-0.5 text-[10px] text-[#697469] dark:text-[#8fa991]">{action.automation_reason}</div>
                      {action.suggestion_id && (
                        <div className="text-[10px] text-[#697469] dark:text-[#8fa991]">Suggestion {action.suggestion_id}</div>
                      )}
                      {action.recipe_id && (
                        <div className="text-[10px] text-[#697469] dark:text-[#8fa991]">
                          Recipe {action.recipe_id} v{action.recipe_version}
                          {action.recipe_title ? ` · ${action.recipe_title}` : ""}
                        </div>
                      )}
                    </td>
                    <td className="p-2">{action.owner || "unassigned"}</td>
                    <td className="p-2">
                      <div>{action.status}</div>
                      {action.sla_due_at && (
                        <div
                          data-testid={`crisis-action-sla-${action.finding_id}`}
                          className={`text-[10px] ${
                            action.sla_breached
                              ? "font-semibold text-[#8b2d16] dark:text-[#f87171]"
                              : "text-[#697469] dark:text-[#8fa991]"
                          }`}
                        >
                          {action.sla_breached
                            ? `SLA breached (due ${formatTime(action.sla_due_at)})`
                            : `SLA due ${formatTime(action.sla_due_at)}${action.sla_hours ? ` (${action.sla_hours}h)` : ""}`}
                        </div>
                      )}
                      {action.command_id && <div className="font-mono text-[10px] text-[#697469] dark:text-[#8fa991]">command {action.command_id}</div>}
                      {action.case_id && <div className="font-mono text-[10px] text-[#697469] dark:text-[#8fa991]">case {action.case_id}</div>}
                      {action.last_error && <div className="text-[10px] text-[#8b2d16] dark:text-[#f87171]">{action.last_error}</div>}
                      {action.verification_note && (
                        <div
                          className="text-[10px] text-[#4d594f] dark:text-[#8fa991]"
                          data-testid={`crisis-action-verification-${action.finding_id}`}
                        >
                          {action.verification_note}
                        </div>
                      )}
                      {action.verified_by && (
                        <div className="text-[10px] text-[#697469] dark:text-[#8fa991]">
                          Verified by {action.verified_by}
                          {action.verified_at ? ` at ${formatTime(action.verified_at)}` : ""}
                        </div>
                      )}
                    </td>
                    <td className="p-2">
                      <details>
                        <summary className="cursor-pointer text-[#1e40af] dark:text-[#60a5fa]">View steps</summary>
                        <ol className="mt-1 list-decimal space-y-0.5 pl-4 text-[11px]">
                          {action.recommended_steps.map(step => (
                            <li key={step}>{step}</li>
                          ))}
                        </ol>
                      </details>
                    </td>
                  </tr>
                ))}
                {currentActions.length === 0 && (
                  <tr>
                    <td colSpan={7} className="p-3 text-center text-[#697469] dark:text-[#8fa991]">
                      No matching open findings for this scenario.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
