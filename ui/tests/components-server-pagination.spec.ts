import { expect, test, type Page } from "@playwright/test";

const asset = {
  host_uuid: "h1", hostname: "host-1", os_name: "Linux", os_version: "24.04", arch: "x86_64",
  execution_mode: 1, last_seen: "2027-01-01T00:00:00Z", scan_progress: 100, current_scan_path: "/srv/app",
  cpu_usage: 1, mem_usage: 20, status: "Idle", total_files_scanned: 100, agent_version: "test",
  observed_ip: "10.0.0.1", dns_name: "host-1.example.test", first_registered_at: "2027-01-01T00:00:00Z",
  last_registered_at: "2027-01-01T00:00:00Z", last_scan_id: "scan-1", last_scan_finished: "2027-01-01T00:00:00Z",
  last_scan_severity: 4, open_findings: 0,
};

const components = Array.from({ length: 60 }, (_, index) => {
  const n = index + 1;
  const padded = String(n).padStart(2, "0");
  return {
    host_uuid: "h1",
    telemetry_id: "scan-1",
    bom_ref: `pkg:generic/component-${padded}@1`,
    name: `component-${padded}`,
    version: "1",
    component_type: n % 2 === 0 ? "library" : "binary",
    file_path: `/srv/app/file-${padded}.bin`,
    language: "go",
    algorithms: n % 3 === 0 ? ["SHA-1"] : ["RSA"],
    dependencies: [],
    reachable: false,
    scan_finished_unix: 1767225600,
  };
});

async function mockApi(page: Page, componentRequests: URL[]) {
  await page.route("**/api/**", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({
        status: 200,
        json: {
          assets: 1, components: 60, findings: 0, critical_findings: 0, high_findings: 0,
          open_migrations: 0, readiness_score: 88, stalled_agents: 0, algorithm_histogram: { RSA: 40, "SHA-1": 20 },
        },
      });
    }
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "1" }, json: [asset] });
    if (path === "/api/findings" && request.method() === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    }
    if (path === "/api/components" && request.method() === "GET") {
      componentRequests.push(url);
      const limit = Number(url.searchParams.get("limit") || "100");
      const offset = Number(url.searchParams.get("offset") || "0");
      const search = (url.searchParams.get("search") || "").toLowerCase();
      const sort = url.searchParams.get("sort") || "name";
      const order = url.searchParams.get("order") || "asc";
      let rows = components.filter(c => {
        if (!search) return true;
        return [c.name, c.file_path, c.bom_ref].some(value => value.toLowerCase().includes(search));
      });
      rows = [...rows].sort((a, b) => {
        let cmp = 0;
        if (sort === "component_type") cmp = a.component_type.localeCompare(b.component_type) || a.name.localeCompare(b.name);
        else if (sort === "file_path") cmp = a.file_path.localeCompare(b.file_path);
        else cmp = a.name.localeCompare(b.name);
        return order === "asc" ? cmp : -cmp;
      });
      const total = rows.length;
      return route.fulfill({
        status: 200,
        headers: { "X-Total-Count": String(total) },
        json: rows.slice(offset, offset + limit),
      });
    }
    if (path === "/api/migrations") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/sla/metrics") return route.fulfill({ status: 200, json: { sla_assignments: { breach_finding_ids: [] } } });
    if (path === "/api/llm/status") return route.fulfill({ status: 200, json: { enabled: false } });
    return route.fulfill({ status: 200, json: [] });
  });
}

test.describe("CBOM component server-side pagination", () => {
  test("paginates, searches and sorts components through the components API", async ({ page }) => {
    const componentRequests: URL[] = [];
    await mockApi(page, componentRequests);
    await page.goto("/");
    await page.getByRole("tab", { name: "CBOM" }).click();

    const summary = page.getByTestId("components-pagination-summary");
    await expect(summary).toHaveText("Showing 1 to 12 of 60 components");
    await expect(page.getByText("component-01", { exact: true })).toBeVisible();
    await expect(page.getByText("component-13", { exact: true })).toHaveCount(0);

    await page.getByRole("button", { name: "Next component page" }).click();
    await expect(summary).toHaveText("Showing 13 to 24 of 60 components");
    await expect.poll(() => componentRequests.some(u =>
      u.searchParams.get("limit") === "12" && u.searchParams.get("offset") === "12"
    )).toBe(true);

    await page.getByRole("button", { name: "Previous component page" }).click();
    await expect(summary).toHaveText("Showing 1 to 12 of 60 components");

    await page.getByLabel("Search CBOM components").fill("component-60");
    await expect(summary).toHaveText("Showing 1 to 1 of 1 components");
    await expect(page.getByText("component-60", { exact: true })).toBeVisible();
    await expect.poll(() => componentRequests.some(u => u.searchParams.get("search") === "component-60")).toBe(true);

    await page.getByLabel("Search CBOM components").fill("");
    await expect(summary).toHaveText("Showing 1 to 12 of 60 components");
    await page.locator('th[data-sort-col="component-name"]').click();
    await expect.poll(() => componentRequests.some(u =>
      u.searchParams.get("sort") === "name" && u.searchParams.get("order") === "asc"
    )).toBe(true);
    await page.locator('th[data-sort-col="component-type"]').click();
    await expect.poll(() => componentRequests.some(u =>
      u.searchParams.get("sort") === "component_type" && u.searchParams.get("order") === "asc"
    )).toBe(true);
  });
});
