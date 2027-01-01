import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

const asset = {
  host_uuid: "agent-a11y", hostname: "a11y-linux-01", os_name: "Linux", os_version: "24.04",
  arch: "x86_64", execution_mode: 1, last_seen: "2027-01-01T00:00:00Z", scan_progress: 100,
  current_scan_path: "/srv/app", cpu_usage: 1, mem_usage: 20, status: "Idle", total_files_scanned: 120,
  agent_version: "0.14.0", observed_ip: "10.0.0.8", dns_name: "a11y-linux-01.example.test",
  first_registered_at: "2026-12-01T00:00:00Z", last_registered_at: "2027-01-01T00:00:00Z",
  last_scan_id: "scan-a11y", last_scan_finished: "2027-01-01T00:00:00Z", last_scan_severity: 5,
  open_findings: 2,
};

const findings = [
  {
    finding_id: "f-a11y-1", host_uuid: "agent-a11y", severity: 5, title: "RSA-2048 signature is quantum-vulnerable",
    description: "Legacy RSA signature on the edge listener.", algorithm: "RSA-2048", asset_ref: "nginx.conf:12",
    status: "open", policy_rule_id: "JANUS-PQC-001", confidence: 0.94,
    created_at: "2027-01-01T00:00:00Z", updated_at: "2027-01-01T00:00:00Z",
  },
  {
    finding_id: "f-a11y-2", host_uuid: "agent-a11y", severity: 4, title: "TLS 1.2 allowed on public listener",
    description: "TLS 1.3 is required by the active policy.", algorithm: "TLS1.2", asset_ref: "nginx.conf:20",
    status: "open", policy_rule_id: "JANUS-TLS-001", confidence: 0.88,
    created_at: "2027-01-01T00:00:00Z", updated_at: "2027-01-01T00:00:00Z",
  },
];

async function mockApi(page: Page) {
  await page.route("**/api/**", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({
        status: 200,
        json: {
          assets: 1, components: 2, findings: 2, critical_findings: 1, high_findings: 1,
          open_migrations: 1, readiness_score: 62, stalled_agents: 0, algorithm_histogram: { "RSA-2048": 1, "ML-KEM-768": 1 },
        },
      });
    }
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "1" }, json: [asset] });
    if (path === "/api/components") {
      return route.fulfill({
        status: 200, headers: { "X-Total-Count": "1" },
        json: [{ component_id: "c1", bom_ref: "pkg:generic/demo@1.0", name: "demo", version: "1.0", component_type: "library", file_path: "/srv/app/package.json" }],
      });
    }
    if (path === "/api/findings") return route.fulfill({ status: 200, headers: { "X-Total-Count": "2" }, json: findings });
    if (path === "/api/policies") {
      return route.fulfill({
        status: 200,
        json: {
          active: "nist-pqc-2026.1",
          available: [{ version: "nist-pqc-2026.1", minimum_rsa_key_bits: 3072, require_tls_13: true, require_hybrid_pq_tls_13: true, preferred_kem: "X25519MLKEM768", preferred_signature: "ML-DSA-65" }],
        },
      });
    }
    if (path === "/api/tenant/settings") {
      return route.fulfill({
        status: 200,
        json: { tenant_id: "default", display_name: "Acme SOC", primary_color: "#11845b", support_email: "soc@example.test", support_url: "https://support.example.test", max_api_tokens: 10, max_local_users: 20, legal_hold: false, updated_by: "admin" },
      });
    }
    if (path === "/api/tenant/update-policy") return route.fulfill({ status: 200, json: { tenant_id: "default", channel: "stable", rollout_percent: 100, paused: false } });
    if (path === "/api/fleet/config") return route.fulfill({ status: 200, json: { exclude_dirs: "", min_key_size: 2048, scan_schedule: "daily" } });
    if (path === "/api/retention") return route.fulfill({ status: 200, json: { retention_days: 90, auto_purge: true } });
    if (path === "/api/admin/release-check") {
      return route.fulfill({ status: 200, json: { release_ready: true, checks: [{ name: "database", status: "pass", detail: "database is reachable" }] } });
    }
    if (path === "/api/admin/users") return route.fulfill({ status: 200, json: [{ username: "alice", role: "operator", status: "active", mfa_enabled: true }] });
    if (path === "/api/admin/api-tokens") return route.fulfill({ status: 200, json: [{ token_id: "t1", name: "ci", prefix: "jn_abc123", role: "viewer", created_at: "2027-01-01T00:00:00Z" }] });
    if (path === "/api/tenants") return route.fulfill({ status: 200, json: [{ tenant_id: "default", name: "Default", status: "active", created_at: "2026-12-01T00:00:00Z" }] });
    if (path === "/api/audit-logs") return route.fulfill({ status: 200, json: [{ log_id: "l1", username: "admin", action: "ADD_WEBHOOK", details: "webhook added", created_at: "2027-01-01T00:00:00Z" }] });
    if (path === "/api/admin/enrollment-tokens") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/webhooks") return route.fulfill({ status: 200, json: [{ webhook_id: "wh1", url: "https://hooks.example.test/janus", active: true }] });
    if (path === "/api/webhooks/deliveries") return route.fulfill({ status: 200, json: [{ delivery_id: "d1", webhook_id: "wh1", event_type: "janus.webhook.test", status: "delivered", attempts: 1 }] });
    if (path === "/api/notifications/routes" || path === "/api/notifications/deliveries") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/agility/scorecard") {
      return route.fulfill({ status: 200, json: { fleet_score: 64, hardcode_index: 2, average_blast_radius: 3, negotiation_coverage: 0.5, findings_by_severity: { high: 1, critical: 1 } } });
    }
    return route.fulfill({ status: 200, json: [] });
  });
}

async function scan(page: Page, label: string) {
  // Let CSS color transitions (tab active state / theme toggle) settle before scanning.
  await page.waitForTimeout(250);
  const results = await new AxeBuilder({ page }).analyze();
  const serious = results.violations.filter(violation => violation.impact === "critical" || violation.impact === "serious");
  expect(
    serious,
    `${label} accessibility violations:\n` + serious.map(v => `${v.id} (${v.impact}): ${v.nodes.slice(0, 8).map(n => {
      const data = n.any?.[0]?.data as Record<string, unknown> | undefined;
      const extra = data && data.contrastRatio !== undefined ? ` [${data.fgColor} on ${data.bgColor} ratio ${data.contrastRatio}]` : "";
      return `${n.target.join(" ")}${extra}`;
    }).join(" ; ")}`).join("\n")
  ).toEqual([]);
}

test("critical dashboard flows have zero serious/critical axe violations", async ({ page }) => {
  await mockApi(page);
  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-overview") !== null);
  await expect(page.getByRole("heading", { name: "Agent Status" })).toBeVisible();
  await scan(page, "overview");

  await page.evaluate(() => document.getElementById("tab-fleet")?.click());
  await expect(page.getByRole("heading", { name: "Agent Inventory" })).toBeVisible();
  await scan(page, "fleet");

  await page.evaluate(() => document.getElementById("tab-admin")?.click());
  await expect(page.getByRole("heading", { name: "Settings & Admin" })).toBeVisible();
  await scan(page, "admin");

  await page.evaluate(() => document.getElementById("tab-compliance")?.click());
  await expect(page.getByRole("heading", { name: "Compliance Posture Matrix" })).toBeVisible();
  await scan(page, "compliance");

  await page.evaluate(() => document.getElementById("tab-overview")?.click());
  await page.getByRole("button", { name: "Theme: Light - switch to dark mode" }).click();
  await scan(page, "overview-dark");
});
