import { expect, test } from "@playwright/test";

test.describe("Findings saved views and triage undo", () => {
  type MockFinding = {
    finding_id: string;
    host_uuid: string;
    severity: number;
    title: string;
    description: string;
    asset_ref: string;
    algorithm: string;
    policy_rule_id: string;
    created_at: string;
    confidence: number;
    status: string;
  };
  const baseFindings: MockFinding[] = [
    { finding_id: "finding-101", host_uuid: "h1", severity: 4, title: "Weak Key Length", description: "RSA 1024-bit key", asset_ref: "host-prod-01", algorithm: "RSA", policy_rule_id: "JANUS-PQC-002", created_at: "2026-06-03T12:00:00Z", confidence: 0.95, status: "open" },
    { finding_id: "finding-102", host_uuid: "h1", severity: 5, title: "Deprecated Hash", description: "SHA-1 used", asset_ref: "host-prod-01", algorithm: "SHA-1", policy_rule_id: "JANUS-CLASSICAL-003", created_at: "2026-06-03T12:00:00Z", confidence: 0.55, status: "open" }
  ];
  type ServerView = {
    view_id: string;
    name: string;
    search: string;
    sla_only: boolean;
    min_confidence: number;
    sort_col: string;
    sort_dir: string;
  };
  let findings: MockFinding[];
  let statusCalls: { id: string; status: string }[];
  let bulkCalls: { finding_id: string; status: string }[][];
  let serverViews: ServerView[];

  test.beforeEach(async ({ page }) => {
    findings = baseFindings.map(f => ({ ...f }));
    statusCalls = [];
    bulkCalls = [];
    serverViews = [];
    await page.route("**/api/**", route => {
      const request = route.request();
      const url = new URL(request.url());
      const path = url.pathname;
      const method = request.method();
      if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
      if (path === "/api/overview") {
        return route.fulfill({ status: 200, json: { assets: 1, components: 1, findings: 2, critical_findings: 1, high_findings: 1, open_migrations: 0, algorithm_histogram: {} } });
      }
      if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
      if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "1" }, json: [{ host_uuid: "h1", hostname: "host-1", os_name: "Linux", os_version: "6", arch: "amd64", last_seen: "2027-01-01T00:00:00Z", status: "active" }] });
      if (path === "/api/components") return route.fulfill({ status: 200, json: [] });
      if (path === "/api/findings" && method === "GET") return route.fulfill({ status: 200, json: findings });
      if (path === "/api/findings/views" && method === "GET") {
        return route.fulfill({ status: 200, headers: { "X-Total-Count": String(serverViews.length) }, json: serverViews });
      }
      if (path === "/api/findings/views" && method === "POST") {
        const body = request.postDataJSON() as {
          name: string; search: string; sla_only: boolean; min_confidence: number; sort_col: string; sort_dir: string;
        };
        const existing = serverViews.find(view => view.name === body.name);
        const saved: ServerView = {
          view_id: existing?.view_id || `view-${serverViews.length + 1}`,
          name: body.name,
          search: body.search || "",
          sla_only: Boolean(body.sla_only),
          min_confidence: Number(body.min_confidence || 0),
          sort_col: body.sort_col || "",
          sort_dir: body.sort_dir || "",
        };
        serverViews = existing
          ? serverViews.map(view => view.view_id === existing.view_id ? saved : view)
          : [...serverViews, saved];
        return route.fulfill({ status: 200, json: saved });
      }
      const viewMatch = path.match(/^\/api\/findings\/views\/([^/]+)$/);
      if (viewMatch && method === "DELETE") {
        const id = decodeURIComponent(viewMatch[1]);
        serverViews = serverViews.filter(view => view.view_id !== id);
        return route.fulfill({ status: 200, json: { deleted: true, view_id: id } });
      }
      const statusMatch = path.match(/^\/api\/findings\/([^/]+)\/status$/);
      if (statusMatch && method === "PUT") {
        const id = decodeURIComponent(statusMatch[1]);
        const body = request.postDataJSON() as { status: string };
        statusCalls.push({ id, status: body.status });
        findings = findings.map(f => (f.finding_id === id ? { ...f, status: body.status } : f));
        return route.fulfill({ status: 200, json: { finding_id: id, status: body.status, updated_by: "admin" } });
      }
      if (path === "/api/findings/bulk-update" && method === "POST") {
        const updates = request.postDataJSON() as { finding_id: string; status: string }[];
        bulkCalls.push(updates);
        findings = findings.map(f => {
          const update = updates.find(u => u.finding_id === f.finding_id);
          return update ? { ...f, status: update.status } : f;
        });
        return route.fulfill({ status: 200, json: { updated: updates.length, failed: 0 } });
      }
      if (path === "/api/sla/metrics") {
        return route.fulfill({ status: 200, json: { sla_assignments: { breach_finding_ids: ["finding-102"] } } });
      }
      if (path === "/api/llm/status") return route.fulfill({ status: 200, json: { enabled: false } });
      return route.fulfill({ status: 200, json: [] });
    });
  });

  test("saves, applies, persists and deletes a findings view", async ({ page }) => {
    await page.goto("/");
    const search = page.getByLabel("Search findings");
    await expect(page.getByRole("region", { name: "Saved finding views" })).toBeVisible();

    await search.fill("SHA-1");
    await page.getByLabel("Saved view name").fill("hash triage");
    await page.getByRole("button", { name: "Save current view" }).click();
    await expect(page.getByText('Saved view "hash triage"')).toBeVisible();
    expect(serverViews).toHaveLength(1);
    expect(serverViews[0]).toMatchObject({ name: "hash triage", search: "SHA-1", sla_only: false, min_confidence: 0 });
    await expect(page.getByRole("button", { name: /Open finding Weak Key Length/ })).toHaveCount(0);
    await expect(page.getByRole("button", { name: /Open finding Deprecated Hash/ })).toBeVisible();

    await search.fill("");
    await expect(page.getByRole("button", { name: /Open finding Weak Key Length/ })).toBeVisible();
    await page.getByLabel("Saved views", { exact: true }).selectOption({ label: "hash triage" });
    await expect(page.getByText('Applied saved view "hash triage"')).toBeVisible();
    await expect(search).toHaveValue("SHA-1");
    await expect(page.getByRole("button", { name: /Open finding Weak Key Length/ })).toHaveCount(0);

    await page.reload();
    await page.getByLabel("Saved views", { exact: true }).selectOption({ label: "hash triage" });
    await expect(page.getByLabel("Search findings")).toHaveValue("SHA-1");
    await page.getByRole("button", { name: "Delete view" }).click();
    await expect(page.getByText('Deleted saved view "hash triage"')).toBeVisible();
    expect(serverViews).toHaveLength(0);
    await expect(page.getByLabel("Saved views", { exact: true }).locator("option", { hasText: "hash triage" })).toHaveCount(0);
  });

  test("filters findings by minimum confidence threshold", async ({ page }) => {
    await page.goto("/");
    await expect(page.getByRole("button", { name: /Open finding Weak Key Length/ })).toBeVisible();
    await expect(page.getByRole("button", { name: /Open finding Deprecated Hash/ })).toBeVisible();

    await page.getByLabel("Minimum finding confidence").selectOption("0.85");
    await expect(page.getByRole("button", { name: /Open finding Weak Key Length/ })).toBeVisible();
    await expect(page.getByRole("button", { name: /Open finding Deprecated Hash/ })).toHaveCount(0);

    await page.getByLabel("Minimum finding confidence").selectOption("0.5");
    await expect(page.getByRole("button", { name: /Open finding Deprecated Hash/ })).toBeVisible();
    await page.getByLabel("Minimum finding confidence").selectOption("0.7");
    await expect(page.getByRole("button", { name: /Open finding Deprecated Hash/ })).toHaveCount(0);
  });

  test("single triage change shows an undo toast that restores the prior status", async ({ page }) => {
    await page.goto("/");
    await page.locator('tr:has-text("Weak Key Length")').click();
    await page.locator('[data-action="accept-risk"]').click();
    await expect(page.locator('tr:has-text("Weak Key Length")')).toHaveClass(/accepted/);
    expect(statusCalls[statusCalls.length - 1]).toEqual({ id: "finding-101", status: "accepted_risk" });
    await expect(page.getByText('Updated "Weak Key Length"')).toBeVisible();

    await page.locator('[data-action="undo-last-triage"]').click();
    await expect.poll(() => statusCalls[statusCalls.length - 1]).toEqual({ id: "finding-101", status: "open" });
    await expect(page.getByText('Restored "Weak Key Length" to open')).toBeVisible();
    await expect(page.locator('tr:has-text("Weak Key Length")')).not.toHaveClass(/accepted/);
  });

  test("bulk triage change can be undone with original statuses", async ({ page }) => {
    await page.goto("/");
    await page.getByRole("button", { name: "Select page" }).click();
    await page.getByRole("button", { name: "Mark remediated" }).click();
    await expect.poll(() => bulkCalls.length).toBe(1);
    expect(bulkCalls[0]).toEqual([
      { finding_id: "finding-101", status: "remediated" },
      { finding_id: "finding-102", status: "remediated" }
    ]);
    await expect(page.getByText("Updated 2 findings", { exact: true })).toBeVisible();

    await page.locator('[data-action="undo-last-triage"]').click();
    await expect.poll(() => bulkCalls.length).toBe(2);
    expect(bulkCalls[1]).toEqual([
      { finding_id: "finding-101", status: "open" },
      { finding_id: "finding-102", status: "open" }
    ]);
    await expect(page.getByText("Restored previous status for 2 findings.")).toBeVisible();
  });
});
