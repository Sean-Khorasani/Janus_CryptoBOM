import { expect, test, type Page } from "@playwright/test";

type Baseline = {
  baseline_id: string;
  asset_ref: string;
  policy_rule_id: string;
  algorithm: string;
  reason: string;
  status: string;
  expires_at?: string;
  created_by: string;
  created_at: string;
};

async function mockApi(page: Page, state: { baselines: Baseline[]; posts: Record<string, unknown>[]; deletes: string[] }) {
  await page.route("**/api/**", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    const method = request.method();
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({
        status: 200,
        json: { assets: 1, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} },
      });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") {
      return route.fulfill({
        status: 200, headers: { "X-Total-Count": "1" },
        json: [{ host_uuid: "h1", hostname: "host-1", os_name: "Linux", os_version: "24.04", arch: "x86_64", execution_mode: 1, last_seen: "2027-01-01T00:00:00Z", status: "Idle" }],
      });
    }
    if (path === "/api/findings" && method === "GET") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/components") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/compliance/exceptions") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/finding-baselines" && method === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(state.baselines.length) }, json: state.baselines });
    }
    if (path === "/api/finding-baselines" && method === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      state.posts.push(body);
      const saved: Baseline = {
        baseline_id: `b-${state.baselines.length + 1}`,
        asset_ref: String(body.asset_ref || "").replace(/#L\d+$/, ""),
        policy_rule_id: String(body.policy_rule_id || ""),
        algorithm: String(body.algorithm || ""),
        reason: String(body.reason || ""),
        status: "active",
        created_by: "admin",
        created_at: "2027-01-01T00:00:00Z",
      };
      if (Number(body.ttl_hours) > 0) saved.expires_at = "2027-01-03T00:00:00Z";
      state.baselines = [...state.baselines, saved];
      return route.fulfill({ status: 200, json: saved });
    }
    const revoke = path.match(/^\/api\/finding-baselines\/([^/]+)$/);
    if (revoke && method === "DELETE") {
      const id = decodeURIComponent(revoke[1]);
      state.deletes.push(id);
      state.baselines = state.baselines.map(item => item.baseline_id === id ? { ...item, status: "revoked" } : item);
      return route.fulfill({ status: 200, json: { ...state.baselines.find(item => item.baseline_id === id), revoked_at: "2027-01-01T01:00:00Z" } });
    }
    if (path === "/api/sla/metrics") return route.fulfill({ status: 200, json: { sla_assignments: { breach_finding_ids: [] } } });
    if (path === "/api/llm/status") return route.fulfill({ status: 200, json: { enabled: false } });
    return route.fulfill({ status: 200, json: [] });
  });
}

test.describe("Finding baselines management UI", () => {
  test("lists, creates and revokes finding baselines", async ({ page }) => {
    const state = {
      baselines: [{
        baseline_id: "b0", asset_ref: "src/app.go", policy_rule_id: "JANUS-PQC-002", algorithm: "RSA",
        reason: "legacy exposure", status: "active", created_by: "admin", created_at: "2027-01-01T00:00:00Z",
      }] as Baseline[],
      posts: [] as Record<string, unknown>[],
      deletes: [] as string[],
    };
    await mockApi(page, state);
    await page.goto("/");
    await page.getByRole("tab", { name: "Compliance" }).click();

    const panel = page.getByTestId("finding-baselines");
    await expect(panel.getByRole("heading", { name: "Finding Baselines & Suppression" })).toBeVisible();
    await expect(panel.getByText("src/app.go")).toBeVisible();
    await expect(panel.getByText("legacy exposure")).toBeVisible();

    await panel.getByLabel("Baseline asset ref").fill("src/other.go");
    await panel.getByLabel("Baseline policy rule").fill("JANUS-PQC-004");
    await panel.getByLabel("Baseline algorithm").fill("AES-128");
    await panel.getByLabel("Baseline TTL hours").fill("48");
    await panel.getByLabel("Baseline reason").fill("temporary acceptance");
    await panel.getByRole("button", { name: "Add baseline" }).click();

    await expect(panel.getByText("Baseline registered for src/other.go (JANUS-PQC-004).")).toBeVisible();
    expect(state.posts).toHaveLength(1);
    expect(state.posts[0]).toMatchObject({
      asset_ref: "src/other.go", policy_rule_id: "JANUS-PQC-004", algorithm: "AES-128",
      reason: "temporary acceptance", ttl_hours: 48,
    });
    await expect(page.getByTestId("finding-baseline-b-2")).toContainText("src/other.go");

    await panel.getByRole("button", { name: "Revoke baseline src/app.go JANUS-PQC-002" }).click();
    await expect(panel.getByText("Baseline revoked for src/app.go (JANUS-PQC-002).")).toBeVisible();
    expect(state.deletes).toEqual(["b0"]);
    await expect(page.getByTestId("finding-baseline-b0")).toContainText("revoked");
  });

  test("viewer can inspect baselines but cannot add or revoke", async ({ page }) => {
    const state = {
      baselines: [{
        baseline_id: "b0", asset_ref: "src/app.go", policy_rule_id: "JANUS-PQC-002", algorithm: "RSA",
        reason: "legacy exposure", status: "active", created_by: "admin", created_at: "2027-01-01T00:00:00Z",
      }] as Baseline[],
      posts: [] as Record<string, unknown>[],
      deletes: [] as string[],
    };
    await mockApi(page, state);
    await page.goto("/");
    await page.evaluate(() => localStorage.setItem("janus_role", "viewer"));
    await page.reload();
    await page.getByRole("tab", { name: "Compliance" }).click();

    const panel = page.getByTestId("finding-baselines");
    await expect(panel.getByText(/Operator or admin role is required to add or revoke finding baselines/)).toBeVisible();
    await expect(panel.getByText("src/app.go")).toBeVisible();
    await expect(panel.getByRole("button", { name: "Add baseline" })).toHaveCount(0);
    await expect(panel.getByRole("button", { name: /Revoke baseline/ })).toHaveCount(0);
  });
});
