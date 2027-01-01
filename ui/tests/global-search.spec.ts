import { expect, test } from "@playwright/test";

test("Global search queries /api/search, shows grouped hits and navigates", async ({ page }) => {
  const queries: string[] = [];
  const assetHit = {
    type: "asset", id: "asset-1", title: "host-web-01", subtitle: "Ubuntu 24.04 · 10.0.0.5",
    host_uuid: "asset-1", hostname: "host-web-01", status: "active", lifecycle_status: "active",
  };
  const findingHit = {
    type: "finding", id: "f-1", title: "Weak RSA Key", subtitle: "RSA-1024 · TLS",
    host_uuid: "asset-1", hostname: "host-web-01", severity: 4, status: "open",
  };
  const componentHit = {
    type: "component", id: "c-1", title: "openssl 1.1.1", subtitle: "libcrypto",
    host_uuid: "asset-1", hostname: "host-web-01",
  };
  const certificateHit = {
    type: "certificate", id: "cert-1", title: "edge.example.com", subtitle: "CN=edge",
    host_uuid: "asset-1", hostname: "host-web-01",
  };

  await page.route("**/api/**", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 1, components: 1, findings: 1, critical_findings: 0, high_findings: 1, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "1" }, json: [assetHit] });
    if (path === "/api/search") {
      const q = url.searchParams.get("q") || "";
      queries.push(q);
      if (q === "web") {
        return route.fulfill({
          status: 200,
          json: { query: q, limit: 10, total: 4, assets: [assetHit], findings: [findingHit], components: [componentHit], certificates: [certificateHit] },
        });
      }
      if (q === "openssl") {
        return route.fulfill({ status: 200, json: { query: q, limit: 10, total: 1, assets: [], findings: [], components: [componentHit], certificates: [] } });
      }
      if (q === "Weak") {
        return route.fulfill({ status: 200, json: { query: q, limit: 10, total: 1, assets: [], findings: [findingHit], components: [], certificates: [] } });
      }
      return route.fulfill({ status: 200, json: { query: q, limit: 10, total: 0, assets: [], findings: [], components: [], certificates: [] } });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-overview") !== null);
  const search = page.getByRole("searchbox", { name: "Global search" });
  await expect(search).toBeVisible();

  await page.keyboard.press("Control+k");
  await expect(search).toBeFocused();
  await search.fill("web");
  await expect.poll(() => queries).toContain("web");
  const results = page.getByRole("region", { name: "Global search results" });
  await expect(results).toContainText("Assets (1)");
  await expect(results).toContainText("Findings (1)");
  await expect(results).toContainText("Components (1)");
  await expect(results).toContainText("Certificates (1)");
  await expect(results).toContainText("host-web-01");
  await expect(results).toContainText("Weak RSA Key");
  await expect(results).toContainText("openssl 1.1.1");
  await expect(results).toContainText("edge.example.com");

  await results.getByRole("button", { name: /^host-web-01/ }).click();
  await expect(page.getByRole("tab", { name: "Fleet Command" })).toHaveAttribute("aria-selected", "true");
  await expect.poll(() => new URL(page.url()).searchParams.get("agent")).toBe("asset-1");
  await expect(page.getByRole("searchbox", { name: "Global search" })).toHaveValue("");
  const agentDialog = page.locator('[role="dialog"][aria-modal="true"]');
  if (await agentDialog.count()) {
    await agentDialog.click({ position: { x: 5, y: 5 } });
    await expect(agentDialog).toHaveCount(0);
  }

  await page.keyboard.press("Control+k");
  await search.fill("zzzz");
  await expect(page.getByText('No results for "zzzz"')).toBeVisible();
  await search.press("Escape");
  await expect(page.getByRole("region", { name: "Global search results" })).toHaveCount(0);

  await search.fill("openssl");
  await expect(page.getByRole("region", { name: "Global search results" }).getByRole("button", { name: /openssl 1\.1\.1/ })).toBeVisible();
  await page.getByRole("region", { name: "Global search results" }).getByRole("button", { name: /openssl 1\.1\.1/ }).click();
  await expect(page.getByRole("tab", { name: "CBOM" })).toHaveAttribute("aria-selected", "true");

  await page.getByRole("searchbox", { name: "Global search" }).fill("Weak");
  await expect(page.getByRole("region", { name: "Global search results" }).getByRole("button", { name: /Weak RSA Key/ })).toBeVisible();
  await page.getByRole("region", { name: "Global search results" }).getByRole("button", { name: /Weak RSA Key/ }).click();
  await expect(page.getByRole("tab", { name: "Overview" })).toHaveAttribute("aria-selected", "true");
});
