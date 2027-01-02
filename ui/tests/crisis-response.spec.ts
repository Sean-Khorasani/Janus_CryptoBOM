import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

const qdayScenario = {
  id: "qday_public_key",
  name: "Q-Day public-key break",
  severity: "critical",
  urgency: "immediate",
  summary: "Classical public-key cryptography is assumed broken; move all key establishment and signatures to PQC or hybrid algorithms.",
  affected_algorithms: ["RSA", "ECDSA", "ECDH", "EDDSA", "X25519", "X448", "DSA", "DIFFIE-HELLMAN"],
  replacement_targets: { RSA: "ML-KEM-768/1024 and ML-DSA-65/87", ECDSA: "ML-DSA-65/87" },
  default_replacement: "Hybrid X25519MLKEM768 + ML-DSA-65/87",
  recommended_profile: "hybrid-tls13-mlkem-mldsa",
  containment_steps: [
    "Freeze issuance or renewal of classical-only certificates and code-signing artifacts",
    "Disable classical-only key exchange and signature algorithms at TLS terminators",
    "Rotate long-lived keys, certificates and secrets protected only by classical public-key cryptography",
  ],
};

const summary = {
  assets_total: 3, assets_affected: 3, decommissioned_assets_excluded: 0, business_services_affected: 2,
  open_findings: 3, critical_findings: 1, high_findings: 2, medium_findings: 0, low_findings: 0, info_findings: 0,
  auto_actions: 1, assisted_actions: 1, manual_actions: 1,
  priority_counts: { P0: 1, P1: 1, P2: 1, P3: 0 }, in_flight_migrations: 1, top_priority_level: "P0",
};

const businessServices = [
  {
    business_service: "Payments", priority_rank: 1, priority_score: 82, priority_level: "P0", criticality: "critical",
    owners: ["alice"], assets_total: 2, assets_affected: 2, open_findings: 2, critical_findings: 1, high_findings: 1,
    medium_findings: 0, low_findings: 0, auto_actions: 1, assisted_actions: 1, manual_actions: 0, in_flight_migrations: 1,
  },
  {
    business_service: "Internal", priority_rank: 2, priority_score: 45, priority_level: "P2", criticality: "high",
    owners: ["bob"], assets_total: 1, assets_affected: 1, open_findings: 1, critical_findings: 0, high_findings: 1,
    medium_findings: 0, low_findings: 0, auto_actions: 0, assisted_actions: 0, manual_actions: 1, in_flight_migrations: 0,
  },
];

const baseActions = [
  {
    action_id: "act-1", finding_id: "f1", host_uuid: "h1", hostname: "web-1", business_service: "Payments",
    owner: "alice", criticality: "critical", title: "RSA TLS key exchange", algorithm: "RSA-2048",
    target_algorithm: "ML-KEM-768/1024 for key establishment and ML-DSA-65/87 for signatures", severity: 5,
    asset_ref: "/etc/nginx/nginx.conf:12", config_path: "/etc/nginx/nginx.conf", service: "nginx",
    migration_profile: "hybrid", automation: "auto",
    automation_reason: "deterministic recipe nginx.tls_protocols v1 (Nginx TLS 1.3 protocols): replace ssl_protocols directives with TLSv1.3",
    recipe_id: "nginx.tls_protocols", recipe_version: 1, recipe_title: "Nginx TLS 1.3 protocols",
    recipe_summary: "replace ssl_protocols directives with TLSv1.3",
    priority_score: 80, priority_rank: 1, priority_level: "P0", priority_label: "immediate",
    priority_factors: [
      { code: "business_criticality", points: 40, detail: "business service Payments criticality critical" },
      { code: "finding_severity", points: 35, detail: "finding severity critical" },
    ],
    recommended_steps: [
      "Confirm approved suggestion s1 targets /etc/nginx/nginx.conf (nginx)",
      "Queue a dry-run signed migration command and verify the agent-validated patch plan",
      "Execute the active command in an allowed change window (approval, change-ticket and step-up gates apply)",
    ],
    status: "open",
  },
  {
    action_id: "act-2", finding_id: "f2", host_uuid: "h3", hostname: "app-1", business_service: "Internal",
    owner: "bob", criticality: "high", title: "ECDSA source key", algorithm: "ECDSA-P256",
    target_algorithm: "ML-DSA-65/87", severity: 4, asset_ref: "src/auth.go:10", automation: "assisted",
    automation_reason: "agent-mutable config file; generate and approve a validated remediation suggestion",
    suggestion_id: "s2", priority_score: 59, priority_rank: 2, priority_level: "P1", priority_label: "high",
    priority_factors: [{ code: "finding_severity", points: 25, detail: "finding severity high" }],
    recommended_steps: ["Generate and validate a remediation suggestion", "Apply via agent with a distinct executor"],
    status: "open",
  },
  {
    action_id: "act-3", finding_id: "f3", host_uuid: "h4", hostname: "web-2", business_service: "Payments",
    owner: "carol", criticality: "medium", title: "RSA source app", algorithm: "RSA-2048",
    target_algorithm: "ML-KEM-768/1024 for key establishment and ML-DSA-65/87 for signatures", severity: 4,
    asset_ref: "src/app.go", automation: "manual",
    automation_reason: "not an agent-mutable config file; requires manual code/config/vendor change",
    priority_score: 45, priority_rank: 3, priority_level: "P2", priority_label: "medium",
    priority_factors: [{ code: "finding_severity", points: 25, detail: "finding severity high" }],
    recommended_steps: ["Assign to service owner for Payments", "Replace RSA-2048 with ML-KEM/ML-DSA in src/app.go"],
    status: "open",
  },
];

const assessment = {
  schema_version: "janus-crisis-plan-v1",
  generated_at: "2027-07-01T09:00:00Z",
  scenario: qdayScenario,
  summary,
  business_services: businessServices,
  actions: baseActions,
};

test("Crisis response assesses exposure, saves a plan, executes auto actions and creates manual cases", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "admin-crisis");
    localStorage.setItem("janus_role", "admin");
  });
  let planSaved = false;
  let executed = false;
  let casesCreated = false;
  let containmentActive = false;
  let verified = false;
  let planStatus = "active";
  let trafficBlocks: Array<{ cidr: string; direction: string; protocol: string; port: number }> = [];
  let trafficVersion = "crisis-traffic-none";
  const normalizeTraffic = (rules: Array<Record<string, unknown>>) =>
    rules
      .map(raw => {
        const cidr = String(raw.cidr || "").trim();
        return {
          cidr: cidr.includes("/") ? cidr : `${cidr}/32`,
          direction: String(raw.direction || "both"),
          protocol: String(raw.protocol || "any"),
          port: Number(raw.port || 0),
        };
      })
      .sort(
        (a, b) =>
          a.cidr.localeCompare(b.cidr) ||
          a.direction.localeCompare(b.direction) ||
          a.protocol.localeCompare(b.protocol) ||
          a.port - b.port,
      );
  const trafficEffective = () => containmentActive && planStatus !== "resolved" && trafficBlocks.length > 0;
  const captured = {
    assess: [] as Array<Record<string, unknown>>,
    planPost: [] as Array<Record<string, unknown>>,
    execute: [] as Array<{ body: Record<string, unknown>; stepUp: string }>,
    cases: [] as Array<Record<string, unknown>>,
    statusPuts: [] as Array<Record<string, unknown>>,
    stepUp: [] as Array<Record<string, unknown>>,
    containment: [] as string[],
    verify: [] as Array<Record<string, unknown>>,
    notify: [] as Array<Record<string, unknown>>,
    drills: [] as Array<Record<string, unknown>>,
    drillDetails: [] as string[],
    drillExports: [] as string[],
    narratives: [] as Array<{ plan_id: string; body: Record<string, unknown> }>,
    narrativeReviews: [] as Array<{ id: string; body: Record<string, unknown> }>,
    narrativeEdits: [] as Array<{ id: string; body: Record<string, unknown> }>,
    revisionLoads: [] as string[],
    trafficPuts: [] as Array<Record<string, unknown>>,
  };
  const drillHistory: Array<Record<string, unknown>> = [];
  const drillReports = new Map<string, Record<string, unknown>>();

  const currentPlan = () => {
    const actions = baseActions.map(action => {
      let next = { ...action };
      if (action.action_id === "act-1" && verified) {
        next = {
          ...next, status: "done", command_id: "cmd-1",
          verified_by: "admin-crisis", verified_at: "2027-07-01T09:25:00Z",
          verification_note: "finding f1 is remediated; migration cmd-1 succeeded",
        };
      } else if (action.action_id === "act-1" && executed) {
        next = { ...next, status: "in_progress", command_id: "cmd-1" };
      } else if ((action.action_id === "act-2" || action.action_id === "act-3") && casesCreated) {
        next = { ...next, status: "in_progress", case_id: "case-1" };
      }
      const slaHours = action.priority_level === "P0" ? 4 : action.priority_level === "P1" ? 24 : 72;
      const slaDue = action.priority_level === "P0"
        ? "2027-07-01T13:05:00Z"
        : action.priority_level === "P1"
          ? "2027-07-02T09:05:00Z"
          : "2027-07-01T08:00:00Z";
      return {
        ...next,
        sla_hours: slaHours,
        sla_due_at: slaDue,
        sla_breached: action.priority_level === "P2" && next.status !== "done" && next.status !== "dismissed",
      };
    });
    return {
      plan_id: "plan-1",
      tenant_id: "default",
      title: "Q-Day response",
      scenario_id: "qday_public_key",
      severity: "critical",
      status: planStatus,
      change_ticket: "CHG-9",
      created_by: "admin-crisis",
      created_at: "2027-07-01T09:05:00Z",
      updated_at: "2027-07-01T09:05:00Z",
      ...(planStatus === "resolved" ? { resolved_at: "2027-07-01T09:30:00Z" } : {}),
      schema_version: "janus-crisis-plan-v1",
      scenario: qdayScenario,
      summary,
      business_services: businessServices,
      actions,
      progress: {
        open: actions.filter(a => a.status === "open").length,
        in_progress: actions.filter(a => a.status === "in_progress").length,
        blocked: 0,
        done: actions.filter(a => a.status === "done").length,
        dismissed: 0,
        auto_with_command: executed ? 1 : 0,
        with_case: casesCreated ? 2 : 0,
        sla_breached: actions.filter(a => a.sla_breached && a.status !== "done" && a.status !== "dismissed").length,
      },
      ...(containmentActive
        ? {
            containment_policy_version: "crisis-plan-1",
            previous_policy_version: "t",
            containment_activated_at: "2027-07-01T09:20:00Z",
            containment_activated_by: "admin-crisis",
          }
        : {}),
      traffic_blocks: trafficBlocks,
      traffic_policy_version: trafficVersion,
      traffic_blocking_active: trafficEffective(),
    };
  };

  const narrativeBase = () => ({
    schema_version: "janus-crisis-narrative-v1",
    narrative_id: "narr-1",
    plan_id: "plan-1",
    generated_at: "2027-07-01T09:25:30Z",
    source: "llm",
    llm_used: true,
    advisory_only: true,
    human_review_required: true,
    model: "gpt-4o-mini",
    audience: "executive",
    edited: false,
    edit_count: 0,
    executive_summary: "Prioritize Payments and verify remediation before resolving the Q-Day plan.",
    key_risks: ["RSA exposure remains in Payments.", "Containment policy is inactive."],
    recommended_next_steps: ["Activate containment if approved.", "Run fresh scans and review verification evidence."],
    citations: ["plan:plan-1", "scenario:qday_public_key", "service:Payments"],
    evidence_sha256: "a".repeat(64),
    review_status: "pending_review",
    guardrails: {
      bounded_evidence: true, max_evidence_bytes: 65536, dlp_sanitized: true,
      injection_detected: false, injection_marker_count: 0, llm_attempted: true,
      llm_validated: true, schema_valid: true, citations_valid: true, citation_count: 3,
      prompt_name: "crisis-narrative", prompt_version: "1.1",
    },
  });
  let narrativeState: Record<string, unknown> = { ...narrativeBase() };

  await page.route("**/api/**", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    const method = request.method();
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/migrations") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/crisis/scenarios" && method === "GET") {
      return route.fulfill({ status: 200, json: { schema_version: "janus-crisis-plan-v1", scenarios: [qdayScenario] } });
    }
    if (path === "/api/crisis/portfolio" && method === "GET") {
      return route.fulfill({
        status: 200,
        json: {
          schema_version: "janus-crisis-portfolio-v1",
          tenant_id: "tenant-a",
          generated_at: "2027-07-01T09:15:00Z",
          summary: {
            plans_total: 2,
            plans_by_status: { active: 1, mitigating: 0, resolved: 1 },
            plans_by_severity: { critical: 1, high: 1 },
            open_plans: 1,
            containment_active_plans: 1,
            oldest_open_plan_age_seconds: 3600,
            actions_total: 4,
            actions_by_status: { open: 1, in_progress: 1, blocked: 1, done: 1, dismissed: 0 },
            actions_by_automation: { auto: 1, assisted: 1, manual: 2 },
            open_actions: 3,
            blocked_actions: 1,
            verified_actions: 1,
            sla_breached_actions: 1,
            linked_cases: 1,
            open_linked_cases: 1,
          },
          services: [
            {
              business_service: "Payments",
              criticality: "critical",
              plans: 1,
              open_findings: 3,
              critical_findings: 1,
              high_findings: 2,
              assets_affected: 2,
              actions_total: 3,
              actions_open: 2,
              actions_blocked: 1,
              actions_done: 1,
              auto_actions: 1,
              sla_breached_actions: 1,
            },
          ],
          services_truncated: false,
        },
      });
    }
    if (path === "/api/crisis/drills" && method === "GET") {
      return route.fulfill({ status: 200, json: { schema_version: "janus-crisis-drill-v1", drills: drillHistory } });
    }
    if (path === "/api/crisis/drills" && method === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      captured.drills.push(body);
      const drillId = `drill-${drillReports.size + 1}`;
      const report = {
        schema_version: "janus-crisis-drill-v1",
        drill_id: drillId,
        run_at: "2027-07-01T08:55:00Z",
        tenant_id: "default",
        run_by: "admin-crisis",
        title: String(body.title || "Quarterly tabletop drill"),
        scenario: qdayScenario,
        summary,
        business_services: businessServices,
        actions: baseActions,
        readiness: {
          ready: false,
          status: "gaps",
          score: 71,
          passed: 5,
          warnings: 1,
          failed: 1,
          checks: [
            { name: "active_assets", status: "pass", detail: "3 active asset(s) in tenant" },
            { name: "affected_exposure", status: "pass", detail: "3 open finding(s) match scenario qday_public_key across 2 service(s)" },
            { name: "ownership", status: "pass", detail: "all 2 affected business service(s) have owner metadata" },
            { name: "action_plan", status: "pass", detail: "3 action(s) generated (auto=1 assisted=1 manual=1)" },
            { name: "automation_paths", status: "pass", detail: "1 deterministic recipe action(s), 1 reviewed suggestion action(s), 1 auto total" },
            { name: "active_policy", status: "warn", detail: "active policy t has no containment deny list configured" },
            { name: "notification_routes", status: "fail", detail: "no enabled notification routes; responders cannot be paged during a crisis" },
          ],
          gaps: [
            "active_policy: active policy t has no containment deny list configured",
            "notification_routes: no enabled notification routes; responders cannot be paged during a crisis",
          ],
        },
        persisted: true,
      };
      drillReports.set(drillId, report);
      drillHistory.unshift({
        drill_id: drillId, tenant_id: "default", actor: "admin-crisis", title: report.title,
        scenario_id: String(body.scenario_id || "custom"), ready: false, status: "gaps", score: 71,
        passed: 5, warnings: 1, failed: 1, created_at: "2027-07-01T08:55:00Z",
      });
      return route.fulfill({ status: 200, json: report });
    }
    if (path.startsWith("/api/crisis/drills/") && method === "GET") {
      const rest = path.slice("/api/crisis/drills/".length);
      const [drillId, sub] = rest.split("/");
      const report = drillReports.get(drillId);
      if (!report) return route.fulfill({ status: 404, json: { error: "crisis drill not found" } });
      if (!sub) {
        captured.drillDetails.push(drillId);
        return route.fulfill({ status: 200, json: report });
      }
      if (sub === "export") {
        captured.drillExports.push(drillId);
        return route.fulfill({
          status: 200,
          contentType: "application/json",
          headers: { "Content-Disposition": `attachment; filename="crisis-drill-${drillId}.json"` },
          body: JSON.stringify(report),
        });
      }
      return route.fulfill({ status: 404, json: { error: "crisis drill route not found" } });
    }
    if (path === "/api/crisis/assess" && method === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      captured.assess.push(body);
      if (Array.isArray(body.affected_algorithms)) {
        const customScenario = {
          ...qdayScenario,
          id: "custom",
          name: String(body.title || "Custom crypto crisis"),
          summary: "Custom crypto crisis scenario affecting: VENDOR-ALG",
          affected_algorithms: body.affected_algorithms as string[],
        };
        return route.fulfill({ status: 200, json: { ...assessment, scenario: customScenario } });
      }
      return route.fulfill({ status: 200, json: assessment });
    }
    if (path === "/api/crisis/plans" && method === "GET") {
      return route.fulfill({ status: 200, json: planSaved ? [currentPlan()] : [] });
    }
    if (path === "/api/crisis/plans" && method === "POST") {
      captured.planPost.push(request.postDataJSON() as Record<string, unknown>);
      planSaved = true;
      return route.fulfill({ status: 201, json: currentPlan() });
    }
    if (path === "/api/crisis/plans/plan-1" && method === "GET") {
      return route.fulfill({ status: 200, json: currentPlan() });
    }
    if (path === "/api/crisis/plans/plan-1" && method === "PUT") {
      const body = request.postDataJSON() as Record<string, unknown>;
      captured.statusPuts.push(body);
      planStatus = String(body.status || "active");
      return route.fulfill({ status: 200, json: currentPlan() });
    }
    if (path === "/api/crisis/plans/plan-1/execute" && method === "POST") {
      const body = (request.postDataJSON() || {}) as Record<string, unknown>;
      const stepUp = request.headers()["x-janus-step-up"] || "";
      captured.execute.push({ body, stepUp });
      const dryRun = body.dry_run !== false;
      if (!dryRun && !stepUp) {
        return route.fulfill({ status: 403, json: { error: "step-up authentication required", code: "step_up_required" } });
      }
      executed = true;
      return route.fulfill({
        status: 200,
        json: {
          plan_id: "plan-1", dry_run: dryRun, attempted: 1, enqueued: 1, blocked: 0, skipped: 0,
          results: [{ action_id: "act-1", finding_id: "f1", status: "enqueued", command_id: "cmd-1" }],
        },
      });
    }
    if (path === "/api/crisis/plans/plan-1/verify" && method === "POST") {
      captured.verify.push((request.postDataJSON() || {}) as Record<string, unknown>);
      verified = true;
      return route.fulfill({
        status: 200,
        json: {
          plan_id: "plan-1", verified_at: "2027-07-01T09:25:00Z", verified_by: "admin-crisis",
          checked: 3, verified: 1, blocked: 0, in_progress: 2, reopened: 0, open: 0, dismissed: 0,
          auto_resolved: false, plan_status: "active",
          results: [
            { action_id: "act-1", finding_id: "f1", previous_status: "in_progress", status: "done", outcome: "verified", finding_status: "remediated", command_id: "cmd-1", command_state: "succeeded", note: "finding f1 is remediated; migration cmd-1 succeeded" },
            { action_id: "act-2", finding_id: "f2", previous_status: "in_progress", status: "in_progress", outcome: "in_progress", finding_status: "open", note: "migration cmd-1 is applying; finding f2 is still open" },
            { action_id: "act-3", finding_id: "f3", previous_status: "in_progress", status: "in_progress", outcome: "in_progress", finding_status: "open", note: "finding f3 is still open" },
          ],
          plan: currentPlan(),
        },
      });
    }
    if (path === "/api/crisis/plans/plan-1/narrative" && method === "POST") {
      const body = (request.postDataJSON() || {}) as Record<string, unknown>;
      captured.narratives.push({ plan_id: "plan-1", body });
      narrativeState = { ...narrativeBase(), audience: String(body.audience || "executive") };
      return route.fulfill({ status: 200, json: narrativeState });
    }
    if (path === "/api/crisis/narratives/narr-1/revisions" && method === "GET") {
      captured.revisionLoads.push(url.search);
      return route.fulfill({
        status: 200,
        json: [
          {
            revision_id: "rev-1", narrative_id: "narr-1", revision_number: 1,
            edited_by: "admin-crisis", edit_note: "Clarify response",
            created_at: "2027-07-01T09:28:00Z", report: narrativeState,
          },
        ],
      });
    }
    if (path === "/api/crisis/narratives/narr-1" && method === "PUT") {
      const body = (request.postDataJSON() || {}) as Record<string, unknown>;
      captured.narrativeEdits.push({ id: "narr-1", body });
      narrativeState = {
        ...narrativeState,
        executive_summary: String(body.executive_summary || ""),
        key_risks: Array.isArray(body.key_risks) ? body.key_risks : [],
        recommended_next_steps: Array.isArray(body.recommended_next_steps) ? body.recommended_next_steps : [],
        review_status: "pending_review",
        review_note: "",
        reviewed_by: "",
        edited: true,
        edited_by: "admin-crisis",
        edited_at: "2027-07-01T09:28:00Z",
        edit_count: Number(narrativeState.edit_count || 0) + 1,
      };
      return route.fulfill({ status: 200, json: narrativeState });
    }
    if (path === "/api/crisis/narratives/narr-1/review" && method === "POST") {
      const body = (request.postDataJSON() || {}) as Record<string, unknown>;
      captured.narrativeReviews.push({ id: "narr-1", body });
      narrativeState = {
        ...narrativeState,
        review_status: String(body.decision || "pending_review"),
        review_note: String(body.note || ""),
        reviewed_by: "admin-crisis",
        reviewed_at: "2027-07-01T09:27:00Z",
      };
      return route.fulfill({ status: 200, json: narrativeState });
    }
    if (path === "/api/crisis/plans/plan-1/notify" && method === "POST") {
      const body = (request.postDataJSON() || {}) as Record<string, unknown>;
      captured.notify.push(body);
      return route.fulfill({
        status: 200,
        json: {
          plan_id: "plan-1", event: body.event ?? "summary", dry_run: false, severity: 5,
          finding_id: "crisis-plan-1-summary",
          alert: {
            title: "Crypto crisis plan: Q-Day response", severity: 5, hostname: "crisis-response",
            host_uuid: "plan-1", algorithm: "RSA,ECDSA", finding_id: "crisis-plan-1-summary",
            description: "Plan summary", policy_rule: "JANUS-CRISIS-PLAN", tenant_id: "tenant-a",
          },
          delivered: 2, queued: 0, skipped: 1, failed: 0,
          results: [
            { route_id: "r-slack", channel: "slack", status: "success", delivery_id: "d1" },
            { route_id: "r-jira", channel: "jira", status: "success", delivery_id: "d2" },
            { route_id: "r-off", channel: "webhook", status: "skipped", reason: "disabled" },
          ],
        },
      });
    }
    if (path === "/api/crisis/plans/plan-1/traffic-blocks" && method === "GET") {
      return route.fulfill({
        status: 200,
        json: {
          plan_id: "plan-1",
          rules: trafficBlocks,
          policy_version: trafficVersion,
          containment_active: containmentActive && planStatus !== "resolved",
          effective: trafficEffective(),
        },
      });
    }
    if (path === "/api/crisis/plans/plan-1/traffic-blocks" && method === "PUT") {
      const body = request.postDataJSON() as { rules?: Array<Record<string, unknown>> };
      captured.trafficPuts.push(body as Record<string, unknown>);
      const rawRules = Array.isArray(body.rules) ? body.rules : [];
      if (rawRules.some(rule => String(rule.cidr || "").includes("0.0.0.0/0"))) {
        return route.fulfill({
          status: 400,
          json: { error: "rule 1: cidr is too broad; minimum prefix is /8 for IPv4 and /16 for IPv6" },
        });
      }
      trafficBlocks = normalizeTraffic(rawRules);
      trafficVersion = trafficBlocks.length > 0 ? `crisis-traffic-test${trafficBlocks.length}` : "crisis-traffic-none";
      return route.fulfill({
        status: 200,
        json: {
          plan_id: "plan-1",
          rules: trafficBlocks,
          policy_version: trafficVersion,
          containment_active: containmentActive && planStatus !== "resolved",
          effective: trafficEffective(),
        },
      });
    }
    if (path === "/api/crisis/plans/plan-1/containment/activate" && method === "POST") {
      captured.containment.push("activate");
      containmentActive = true;
      return route.fulfill({ status: 200, json: currentPlan() });
    }
    if (path === "/api/crisis/plans/plan-1/containment/revert" && method === "POST") {
      captured.containment.push("revert");
      containmentActive = false;
      return route.fulfill({ status: 200, json: currentPlan() });
    }
    if (path === "/api/crisis/plans/plan-1/cases" && method === "POST") {
      captured.cases.push((request.postDataJSON() || {}) as Record<string, unknown>);
      casesCreated = true;
      return route.fulfill({
        status: 200,
        json: {
          plan_id: "plan-1", created: 1, actions_linked: 2,
          cases: [{ case_id: "case-1", business_service: "Payments", priority: "medium", action_count: 2, finding_count: 2 }],
        },
      });
    }
    if (path === "/api/auth/step-up" && method === "POST") {
      captured.stepUp.push(request.postDataJSON() as Record<string, unknown>);
      return route.fulfill({ status: 200, json: { step_up_token: "stepup-token-1", expires_at: "2027-07-01T10:00:00Z" } });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-crisis") !== null);
  await page.evaluate(() => document.getElementById("tab-crisis")?.click());
  const panel = page.getByTestId("crisis-response-panel");
  await expect(panel).toBeVisible();
  await expect(panel.getByRole("heading", { name: "Crypto Crisis Response" })).toBeVisible();
  const portfolio = page.getByTestId("crisis-portfolio");
  await expect(portfolio).toBeVisible();
  await expect(portfolio).toContainText("Crisis portfolio");
  await expect(portfolio).toContainText("2 total · 1 open");
  await expect(portfolio).toContainText("1 contained · 1 resolved");
  await expect(portfolio).toContainText("4 total · 3 open");
  await expect(portfolio).toContainText("1 breached");
  await expect(portfolio.getByRole("table", { name: "Crisis portfolio services" })).toContainText("Payments");
  await expect(portfolio.getByRole("table", { name: "Crisis portfolio services" })).toContainText("critical");
  await expect(page.getByLabel("Crisis scenario")).toHaveValue("qday_public_key");
  await expect(page.getByTestId("crisis-drill-section")).toHaveCount(0);

  // Run a tabletop drill, review readiness/gaps, view history and export the report.
  await page.getByRole("button", { name: "Run tabletop drill" }).click();
  await expect(page.getByTestId("crisis-drill-section")).toBeVisible();
  await expect(page.getByTestId("crisis-drill-result")).toContainText("Quarterly tabletop drill");
  await expect(page.getByTestId("crisis-drill-status")).toHaveText("gaps");
  await expect(page.getByTestId("crisis-drill-score")).toHaveText("Score 71%");
  await expect(page.getByTestId("crisis-drill-check-active_assets")).toContainText("pass");
  await expect(page.getByTestId("crisis-drill-check-active_assets")).toContainText("3 active asset(s) in tenant");
  await expect(page.getByTestId("crisis-drill-check-notification_routes")).toContainText("fail");
  await expect(page.getByTestId("crisis-drill-gaps")).toContainText("notification_routes:");
  await expect(page.getByTestId("crisis-drill-counts")).toContainText(
    "5 passed · 1 warnings · 1 failed · 3 planned action(s) across 2 business service(s) · stored for history",
  );
  expect(captured.drills).toEqual([{ scenario_id: "qday_public_key" }]);
  const drillRow = page.getByTestId("crisis-drill-history-drill-1");
  await expect(drillRow).toContainText("Quarterly tabletop drill");
  await expect(drillRow).toContainText("gaps");
  await expect(drillRow).toContainText("5 passed / 1 warn / 1 fail");
  await expect(drillRow).toContainText("admin-crisis");
  await drillRow.getByRole("button", { name: "View" }).click();
  await expect(page.getByTestId("crisis-response-panel").getByRole("status")).toContainText(
    "Loaded tabletop drill Quarterly tabletop drill (gaps, score 71%).",
  );
  expect(captured.drillDetails).toEqual(["drill-1"]);
  const drillDownloadPromise = page.waitForEvent("download");
  await drillRow.getByRole("button", { name: "Export" }).click();
  const drillDownload = await drillDownloadPromise;
  expect(drillDownload.suggestedFilename()).toBe("crisis-drill-drill-1.json");
  await expect(page.getByTestId("crisis-response-panel").getByRole("status")).toContainText("Exported tabletop drill drill-1.");
  expect(captured.drillExports).toEqual(["drill-1"]);

  // Assess exposure: read-only draft with prioritized services/actions and containment steps.
  await page.getByRole("button", { name: "Assess exposure" }).click();
  await expect(page.getByTestId("crisis-result")).toBeVisible();
  expect(captured.assess).toEqual([{ scenario_id: "qday_public_key" }]);
  await expect(page.getByTestId("crisis-scenario-meta")).toContainText("Scenario qday_public_key · severity critical · urgency immediate");
  await expect(page.getByTestId("crisis-containment-steps")).toContainText("Freeze issuance or renewal of classical-only certificates");
  await expect(page.getByTestId("crisis-summary-services")).toHaveText("2");
  await expect(page.getByTestId("crisis-summary-assets")).toContainText("3");
  await expect(page.getByTestId("crisis-summary-findings")).toContainText("3");
  await expect(page.getByTestId("crisis-summary-findings")).toContainText("(1 critical / 2 high)");
  await expect(page.getByTestId("crisis-summary-auto")).toHaveText("1");
  await expect(page.getByTestId("crisis-summary-assisted")).toHaveText("1");
  await expect(page.getByTestId("crisis-summary-manual")).toHaveText("1");
  await expect(page.getByTestId("crisis-summary-top-priority")).toHaveText("P0");

  const paymentsRow = page.getByTestId("crisis-service-Payments");
  await expect(paymentsRow).toContainText("critical");
  await expect(paymentsRow).toContainText("alice");
  await expect(paymentsRow).toContainText("2 / 2");
  await expect(paymentsRow).toContainText("2 (1 critical / 1 high)");
  await expect(paymentsRow).toContainText("1 / 1 / 0");
  await expect(paymentsRow).toContainText("P0 · 82");
  const internalRow = page.getByTestId("crisis-service-Internal");
  await expect(internalRow).toContainText("P2 · 45");

  const action1 = page.getByTestId("crisis-action-f1");
  await expect(action1).toContainText("P0 · immediate · 80");
  await expect(action1).toContainText("web-1");
  await expect(action1).toContainText("RSA-2048 → ML-KEM-768/1024");
  await expect(action1).toContainText("auto");
  await expect(action1).toContainText("Recipe nginx.tls_protocols v1 · Nginx TLS 1.3 protocols");
  await expect(action1).toContainText("open");
  await expect(page.getByTestId("crisis-action-f2")).toContainText("assisted");
  await expect(page.getByTestId("crisis-action-f3")).toContainText("manual");

  const axeDraft = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const seriousDraft = axeDraft.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(
    seriousDraft,
    `crisis draft accessibility violations:\n` +
      seriousDraft.map(v => `${v.id} (${v.impact}): ${v.nodes.slice(0, 5).map(n => n.target.join(" ")).join(" ; ")}`).join("\n"),
  ).toEqual([]);

  // Save the plan with a change ticket.
  await page.getByLabel("Crisis change ticket").fill("CHG-9");
  await page.getByRole("button", { name: "Save action plan" }).click();
  await expect(page.getByTestId("crisis-plan-status")).toHaveText("active");
  expect(captured.planPost).toEqual([{ scenario_id: "qday_public_key", change_ticket: "CHG-9" }]);
  await expect(page.getByTestId("crisis-result").getByRole("heading", { name: "Q-Day response" })).toBeVisible();
  await expect(page.getByTestId("crisis-plan-progress")).toContainText("3 open");
  await expect(page.getByTestId("crisis-plan-progress")).toContainText("1 SLA breached");
  await expect(page.getByTestId("crisis-action-sla-f1")).toContainText("SLA due");
  await expect(page.getByTestId("crisis-action-sla-f1")).toContainText("(4h)");
  await expect(page.getByTestId("crisis-action-sla-f2")).toContainText("(24h)");
  await expect(page.getByTestId("crisis-action-sla-f3")).toContainText("SLA breached");

  // Execute auto actions (dry-run) updates the action and progress from refreshed plan.
  await page.getByRole("button", { name: "Execute auto actions (dry-run)" }).click();
  await expect(page.getByTestId("crisis-execute-result")).toContainText("Execution results (dry-run): 1 enqueued · 0 blocked · 0 skipped");
  await expect(page.getByTestId("crisis-execute-result")).toContainText("enqueued — command cmd-1");
  await expect(page.getByTestId("crisis-action-f1")).toContainText("in_progress");
  await expect(page.getByTestId("crisis-action-f1")).toContainText("command cmd-1");
  await expect(page.getByTestId("crisis-plan-progress")).toContainText("1 in progress");
  await expect(page.getByTestId("crisis-plan-progress")).toContainText("1 with command");

  // Active execution triggers step-up and retries with the step-up token header.
  await page.getByRole("button", { name: "Execute auto actions (active)" }).click();
  await expect(page.getByRole("form", { name: "Step-up authentication" })).toBeVisible();
  await page.getByLabel("Step-up password").fill("admin-pass");
  await page.getByLabel("Step-up authenticator code").fill("123456");
  await page.getByRole("button", { name: "Confirm step-up" }).click();
  await expect(page.getByTestId("crisis-execute-result")).toContainText(
    "Execution results (active): 1 enqueued · 0 blocked · 0 skipped",
  );
  expect(captured.stepUp).toEqual([{ password: "admin-pass", code: "123456" }]);
  const activeCalls = captured.execute.filter(call => call.body.dry_run === false);
  expect(activeCalls.length).toBeGreaterThanOrEqual(2);
  expect(activeCalls[0].stepUp).toBe("");
  expect(activeCalls[activeCalls.length - 1].stepUp).toBe("stepup-token-1");
  await expect(page.getByTestId("crisis-response-panel").getByRole("status")).toContainText("Auto execution (active): 1 enqueued, 0 blocked, 0 skipped.");

  // Materialize manual/assisted actions into a SOC case.
  await page.getByRole("button", { name: "Create cases for manual actions" }).click();
  await expect(page.getByTestId("crisis-cases-result")).toContainText("Created 1 case(s) for 2 action(s).");
  await expect(page.getByTestId("crisis-cases-result")).toContainText("Payments: medium case case-1");
  await expect(page.getByTestId("crisis-action-f2")).toContainText("case case-1");
  await expect(page.getByTestId("crisis-action-f3")).toContainText("case case-1");
  expect(captured.cases).toEqual([{}]);

  // Verify progress re-checks findings/commands and updates action verification metadata.
  await page.getByRole("button", { name: "Verify progress" }).click();
  await expect(page.getByTestId("crisis-response-panel").getByRole("status")).toContainText(
    "Verification complete: 1 verified, 0 blocked, 2 in progress, 0 reopened, 0 open, 0 dismissed.",
  );
  await expect(page.getByTestId("crisis-action-f1")).toContainText("done");
  await expect(page.getByTestId("crisis-action-verification-f1")).toContainText(
    "finding f1 is remediated; migration cmd-1 succeeded",
  );
  await expect(page.getByTestId("crisis-action-f1")).toContainText("Verified by admin-crisis");
  await expect(page.getByTestId("crisis-plan-progress")).toContainText("1 done");
  expect(captured.verify).toHaveLength(1);

  // Stage active traffic-block firewall rules; validation errors keep the draft and enforcement waits for containment.
  const traffic = page.getByTestId("crisis-traffic-blocking");
  await expect(traffic).toBeVisible();
  await expect(page.getByTestId("crisis-traffic-status")).toHaveText("staged");
  await expect(page.getByTestId("crisis-traffic-empty")).toContainText("No traffic block rules staged");
  await page.getByRole("button", { name: "Add traffic block rule" }).click();
  await page.getByLabel("Traffic block rule 1 CIDR").fill("0.0.0.0/0");
  await page.getByLabel("Traffic block rule 1 direction").selectOption("inbound");
  await page.getByLabel("Traffic block rule 1 protocol").selectOption("tcp");
  await page.getByLabel("Traffic block rule 1 port").fill("443");
  await page.getByRole("button", { name: "Save traffic blocks" }).click();
  await expect(page.getByRole("alert")).toContainText("too broad");
  await page.getByLabel("Traffic block rule 1 CIDR").fill("203.0.113.7");
  await page.getByRole("button", { name: "Add traffic block rule" }).click();
  await page.getByLabel("Traffic block rule 2 CIDR").fill("198.51.100.0/24");
  await page.getByRole("button", { name: "Remove traffic block rule 2" }).click();
  await expect(page.getByLabel("Traffic block rule 2 CIDR")).toHaveCount(0);
  await page.getByRole("button", { name: "Save traffic blocks" }).click();
  await expect(page.getByTestId("crisis-response-panel").getByRole("status")).toContainText(
    "Saved 1 traffic block rule(s) (crisis-traffic-test1); staged until crisis containment is active for this unresolved plan.",
  );
  await expect(page.getByTestId("crisis-traffic-policy-version")).toContainText("crisis-traffic-test1");
  await expect(page.getByTestId("crisis-traffic-policy-version")).toContainText("containment inactive");
  await expect(page.getByTestId("crisis-traffic-rule-0")).toContainText("203.0.113.7/32");
  await expect(page.getByTestId("crisis-traffic-rule-0")).toContainText("inbound");
  await expect(page.getByTestId("crisis-traffic-rule-0")).toContainText("tcp");
  await expect(page.getByTestId("crisis-traffic-rule-0")).toContainText("443");
  expect(captured.trafficPuts).toHaveLength(2);
  expect(captured.trafficPuts[1]).toEqual({
    rules: [{ cidr: "203.0.113.7", direction: "inbound", protocol: "tcp", port: 443 }],
  });

  // Activate and revert the tenant containment policy profile.
  const containment = page.getByTestId("crisis-containment-status");
  await expect(containment).toContainText("Containment policy inactive.");
  await page.getByRole("button", { name: "Activate containment policy" }).click();
  await expect(containment).toContainText("Containment policy active: crisis-plan-1");
  await expect(containment).toContainText("previous t");
  await expect(containment).toContainText("denies RSA, ECDSA");
  await expect(containment).toContainText("activated by admin-crisis");
  await expect(page.getByTestId("crisis-traffic-status")).toHaveText("effective");
  await expect(page.getByTestId("crisis-traffic-policy-version")).toContainText("containment active");
  await expect(page.getByTestId("crisis-response-panel").getByRole("status")).toContainText(
    "Containment policy crisis-plan-1 activated; tenant policy now denies RSA",
  );
  await page.getByRole("button", { name: "Revert containment policy" }).click();
  await expect(containment).toContainText("Containment policy inactive.");
  await expect(page.getByTestId("crisis-traffic-status")).toHaveText("staged");
  await expect(page.getByTestId("crisis-response-panel").getByRole("status")).toContainText("Containment policy reverted");
  expect(captured.containment).toEqual(["activate", "revert"]);

  // Notify tenant notification routes (chat/SIEM/ITSM) with the crisis summary.
  await page.getByRole("button", { name: "Notify responders" }).click();
  await expect(page.getByTestId("crisis-response-panel").getByRole("status")).toContainText(
    "Notification (summary): 2 delivered, 0 queued, 1 skipped, 0 failed.",
  );
  expect(captured.notify).toEqual([{ event: "summary" }]);

  // Generate an advisory narrative with citation and guardrail display.
  await page.getByRole("button", { name: "Generate narrative" }).click();
  const narrativePanel = page.getByTestId("crisis-narrative");
  await expect(narrativePanel).toBeVisible();
  await expect(narrativePanel).toContainText("Advisory crisis narrative");
  await expect(narrativePanel).toContainText("LLM-assisted");
  await expect(narrativePanel).toContainText("model gpt-4o-mini");
  await expect(page.getByTestId("crisis-narrative-summary")).toContainText(
    "Prioritize Payments and verify remediation before resolving the Q-Day plan.",
  );
  await expect(page.getByTestId("crisis-narrative-risks")).toContainText("RSA exposure remains in Payments.");
  await expect(page.getByTestId("crisis-narrative-steps")).toContainText("Activate containment if approved.");
  await expect(page.getByTestId("crisis-narrative-citations")).toContainText("plan:plan-1");
  await expect(page.getByTestId("crisis-narrative-citations")).toContainText("service:Payments");
  await expect(page.getByTestId("crisis-narrative-guardrails")).toContainText("Advisory only");
  await expect(page.getByTestId("crisis-narrative-guardrails")).toContainText("human review required");
  await expect(page.getByTestId("crisis-narrative-guardrails")).toContainText("bounded evidence (65536 B)");
  await expect(page.getByTestId("crisis-narrative-audience")).toContainText("Audience: executive");
  await expect(page.getByTestId("crisis-narrative-guardrails")).toContainText("injection markers 0");
  await expect(page.getByTestId("crisis-response-panel").getByRole("status")).toContainText(
    "Generated advisory narrative (llm).",
  );
  expect(captured.narratives).toEqual([{ plan_id: "plan-1", body: { audience: "executive" } }]);
  await expect(page.getByTestId("crisis-narrative-review-status")).toHaveText("pending review");
  await page.getByLabel("Narrative review note").fill("Reviewed by incident commander");
  await page.getByRole("button", { name: "Approve narrative" }).click();
  await expect(page.getByTestId("crisis-narrative-review-status")).toHaveText("approved");
  await expect(page.getByTestId("crisis-narrative-review-meta")).toContainText("Reviewed by admin-crisis");
  await expect(page.getByTestId("crisis-narrative-review-meta")).toContainText("Reviewed by incident commander");
  await expect(page.getByTestId("crisis-response-panel").getByRole("status")).toContainText("Narrative narr-1 approved.");

  // Generate a technical-audience variant, then manually edit it with revision snapshot and review reset.
  await page.getByLabel("Narrative audience").selectOption("technical");
  await page.getByRole("button", { name: "Generate narrative" }).click();
  await expect(page.getByTestId("crisis-narrative-audience")).toContainText("Audience: technical");
  await expect(page.getByTestId("crisis-narrative-review-status")).toHaveText("pending review");
  expect(captured.narratives).toEqual([
    { plan_id: "plan-1", body: { audience: "executive" } },
    { plan_id: "plan-1", body: { audience: "technical" } },
  ]);
  await page.getByRole("button", { name: "Edit narrative" }).click();
  await expect(page.getByTestId("crisis-narrative-edit-form")).toBeVisible();
  await page.getByLabel("Narrative edit summary").fill("Manually clarified summary.");
  await page.getByLabel("Narrative edit risks").fill("Edited risk one\nEdited risk two");
  await page.getByLabel("Narrative edit steps").fill("Edited step one\nEdited step two");
  await page.getByLabel("Narrative edit note").fill("Clarify response");
  await page.getByRole("button", { name: "Save narrative" }).click();
  await expect(page.getByTestId("crisis-narrative-edit-form")).toBeHidden();
  await expect(page.getByTestId("crisis-narrative-summary")).toHaveText("Manually clarified summary.");
  await expect(page.getByTestId("crisis-narrative-risks")).toContainText("Edited risk one");
  await expect(page.getByTestId("crisis-narrative-risks")).toContainText("Edited risk two");
  await expect(page.getByTestId("crisis-narrative-steps")).toContainText("Edited step one");
  await expect(page.getByTestId("crisis-narrative-steps")).toContainText("Edited step two");
  await expect(page.getByTestId("crisis-narrative-audience")).toContainText("Audience: technical");
  await expect(page.getByTestId("crisis-narrative-audience")).toContainText("edited by admin-crisis");
  await expect(page.getByTestId("crisis-narrative-audience")).toContainText("(1 edit)");
  await expect(page.getByTestId("crisis-narrative-review-status")).toHaveText("pending review");
  await expect(page.getByTestId("crisis-narrative-revisions")).toContainText("Revision 1");
  await expect(page.getByTestId("crisis-narrative-revisions")).toContainText("Clarify response");
  await expect(page.getByTestId("crisis-response-panel").getByRole("status")).toContainText(
    "Narrative narr-1 edited; review reset to pending.",
  );
  expect(captured.narrativeEdits).toEqual([
    {
      id: "narr-1",
      body: {
        executive_summary: "Manually clarified summary.",
        key_risks: ["Edited risk one", "Edited risk two"],
        recommended_next_steps: ["Edited step one", "Edited step two"],
        note: "Clarify response",
      },
    },
  ]);
  expect(captured.revisionLoads).toEqual(["?limit=20"]);
  await page.getByLabel("Narrative review note").fill("Final approval");
  await page.getByRole("button", { name: "Approve narrative" }).click();
  await expect(page.getByTestId("crisis-narrative-review-status")).toHaveText("approved");
  await expect(page.getByTestId("crisis-narrative-summary")).toHaveText("Manually clarified summary.");
  await expect(page.getByTestId("crisis-narrative-review-meta")).toContainText("Reviewed by admin-crisis");
  expect(captured.narrativeReviews).toEqual([
    { id: "narr-1", body: { decision: "approved", note: "Reviewed by incident commander" } },
    { id: "narr-1", body: { decision: "approved", note: "Final approval" } },
  ]);

  // Resolve and reopen plan status.
  await page.getByRole("button", { name: "Resolve plan" }).click();
  await expect(page.getByTestId("crisis-plan-status")).toHaveText("resolved");
  await expect(page.getByTestId("crisis-traffic-resolved-note")).toBeVisible();
  await expect(page.getByTestId("crisis-traffic-editor")).toHaveCount(0);
  expect(captured.statusPuts).toContainEqual({ status: "resolved" });
  await page.getByRole("button", { name: "Reopen plan" }).click();
  await expect(page.getByTestId("crisis-plan-status")).toHaveText("active");
  await expect(page.getByTestId("crisis-traffic-resolved-note")).toHaveCount(0);
  await expect(page.getByTestId("crisis-traffic-editor")).toBeVisible();
  expect(captured.statusPuts).toContainEqual({ status: "active" });

  // Custom scenario uses affected_algorithms from the form.
  await page.getByLabel("Crisis scenario").selectOption("custom");
  await page.getByLabel("Crisis affected algorithms").fill("VENDOR-ALG");
  await page.getByLabel("Crisis title").fill("Vendor break");
  await page.getByRole("button", { name: "Assess exposure" }).click();
  await expect(page.getByTestId("crisis-result").getByRole("heading", { name: "Vendor break" })).toBeVisible();
  expect(captured.assess[captured.assess.length - 1]).toEqual({ affected_algorithms: ["VENDOR-ALG"], title: "Vendor break", change_ticket: "CHG-9" });

  const axeFinal = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const seriousFinal = axeFinal.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(
    seriousFinal,
    `crisis final accessibility violations:\n` +
      seriousFinal.map(v => `${v.id} (${v.impact}): ${v.nodes.slice(0, 5).map(n => n.target.join(" ")).join(" ; ")}`).join("\n"),
  ).toEqual([]);
});
