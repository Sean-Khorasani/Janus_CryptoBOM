import { expect, test } from "@playwright/test";

test("settings and admin manages retention, purge, legal hold, DSAR export and tenant archive", async ({ page }) => {
  let legalHold = false;
  const retentionPosts: Record<string, unknown>[] = [];
  const stepUpPosts: Record<string, unknown>[] = [];
  const retention = { retention_days: 90, auto_purge: true };
  const captured: Record<string, string> = {};
  let tenantStatus = "active";
  const tenants = [{ tenant_id: "default", name: "Default", status: "active", created_at: "2026-01-01T00:00:00Z" }];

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
    if (path === "/api/admin/release-check") return route.fulfill({ status: 200, json: { release_ready: true, checks: [] } });
    if (path === "/api/retention") {
      if (method === "GET") return route.fulfill({ status: 200, json: retention });
      if (method === "POST") {
        const body = request.postDataJSON() as Record<string, unknown>;
        retentionPosts.push(body);
        retention.retention_days = Number(body.retention_days) || 90;
        retention.auto_purge = Boolean(body.auto_purge);
        return route.fulfill({ status: 200, json: { status: "ok", purged_records: body.trigger_purge ? 4 : 0 } });
      }
    }
    if (path === "/api/tenant/settings") {
      return route.fulfill({
        status: 200,
        json: {
          tenant_id: "default", display_name: "Default", primary_color: "#11845b",
          support_email: "", support_url: "", max_api_tokens: 0, max_local_users: 0,
          legal_hold: legalHold, legal_hold_reason: legalHold ? "litigation hold 2027-01" : "",
        },
      });
    }
    if (path === "/api/tenants") {
      tenants[0].status = tenantStatus;
      return route.fulfill({ status: 200, json: tenants });
    }
    if (path === "/api/auth/step-up" && method === "POST") {
      stepUpPosts.push(request.postDataJSON() as Record<string, unknown>);
      return route.fulfill({ status: 200, json: { step_up_token: "su_test-token", expires_at: "2027-01-01T00:15:00Z", ttl_seconds: 300 } });
    }
    if (path === "/api/tenant/archive" && method === "POST") {
      if (request.headers()["x-janus-step-up"] !== "su_test-token") {
        return route.fulfill({ status: 403, json: { error: "step-up authentication required", code: "step_up_required" } });
      }
      captured.archiveConfirm = url.searchParams.get("confirm") || "";
      tenantStatus = "archived";
      return route.fulfill({ status: 200, json: { tenant_id: "default", name: "Default", status: "archived" } });
    }
    if (path === "/api/tenant/restore" && method === "POST") {
      if (request.headers()["x-janus-step-up"] !== "su_test-token") {
        return route.fulfill({ status: 403, json: { error: "step-up authentication required", code: "step_up_required" } });
      }
      captured.restoreConfirm = url.searchParams.get("confirm") || "";
      tenantStatus = "active";
      return route.fulfill({ status: 200, json: { tenant_id: "default", name: "Default", status: "active" } });
    }
    if (path === "/api/tenant/data-export") {
      captured.dataExport = "requested";
      return route.fulfill({ status: 200, headers: { "Content-Type": "application/json" }, json: { tenant_id: "default", sections: {} } });
    }
    if (path === "/api/tenant/ropa") {
      captured.ropa = "requested";
      return route.fulfill({ status: 200, headers: { "Content-Type": "application/json" }, json: { schema_version: "janus-ropa-v1", tenant_id: "default", activities: [] } });
    }
    if (path === "/api/audit-pack") {
      captured.auditPack = "requested";
      return route.fulfill({ status: 200, headers: { "Content-Type": "application/json" }, json: { schema_version: "janus-audit-pack-v1", tenant: "default", frameworks: [] } });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.evaluate(() => document.getElementById("tab-admin")?.click());
  await expect(page.getByRole("heading", { name: "Data lifecycle, retention and backup" })).toBeVisible();
  await expect(page.getByText("No legal hold")).toBeVisible();
  await expect(page.getByLabel("Retention days")).toHaveValue("90");

  await page.getByLabel("Retention days").fill("30");
  await page.getByLabel("Auto-purge retention").uncheck();
  await page.getByRole("button", { name: "Save retention" }).click();
  await expect(page.getByText("Retention policy saved (30 days, auto-purge off)")).toBeVisible();
  expect(retentionPosts[0]).toMatchObject({ retention_days: 30, auto_purge: false });

  await page.getByRole("button", { name: "Purge expired data now" }).click();
  await expect(page.getByText(/This permanently deletes expired telemetry/)).toBeVisible();
  await page.getByRole("button", { name: "Confirm purge for default" }).click();
  await expect(page.getByText("Purged 4 expired records for tenant default")).toBeVisible();
  expect(retentionPosts[1]).toMatchObject({ retention_days: 30, auto_purge: false, trigger_purge: true });

  legalHold = true;
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(page.getByText("Legal hold active")).toBeVisible();
  await expect(page.getByText(/Reason: litigation hold 2027-01/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Purge expired data now" })).toBeDisabled();

  const popupPromise = page.waitForEvent("popup");
  await page.getByRole("button", { name: "Export tenant data (DSAR)" }).click();
  const popup = await popupPromise;
  await expect(page.getByText("Tenant data export opened for default")).toBeVisible();
  expect(captured.dataExport).toBe("requested");
  await popup.close();

  const ropaPopupPromise = page.waitForEvent("popup");
  await page.getByRole("button", { name: "Download ROPA record" }).click();
  const ropaPopup = await ropaPopupPromise;
  await expect(page.getByText("ROPA record opened for default")).toBeVisible();
  expect(captured.ropa).toBe("requested");
  await ropaPopup.close();

  const auditPackPopupPromise = page.waitForEvent("popup");
  await page.getByRole("button", { name: "Download audit pack" }).click();
  const auditPackPopup = await auditPackPopupPromise;
  await expect(page.getByText("Audit pack opened for default")).toBeVisible();
  expect(captured.auditPack).toBe("requested");
  await auditPackPopup.close();

  await page.getByRole("button", { name: "Archive tenant" }).click();
  await page.getByLabel("Confirm tenant id").fill("default");
  await page.getByRole("button", { name: "Confirm archive" }).click();
  await expect(page.getByText("Step-up authentication required")).toBeVisible();
  await page.getByLabel("Step-up password").fill("long-password-123");
  await page.getByLabel("Step-up authenticator code").fill("123456");
  await page.getByRole("button", { name: "Confirm step-up" }).click();
  await expect(page.getByText("Tenant default archived")).toBeVisible();
  expect(stepUpPosts[0]).toEqual({ password: "long-password-123", code: "123456" });
  expect(captured.archiveConfirm).toBe("default");
  await expect(page.getByText("Tenant lifecycle (status: archived)")).toBeVisible();
  await expect(page.getByRole("button", { name: "Restore tenant" })).toBeVisible();

  await page.getByRole("button", { name: "Restore tenant" }).click();
  await page.getByLabel("Confirm tenant id").fill("default");
  await page.getByRole("button", { name: "Confirm restore" }).click();
  await expect(page.getByText("Step-up authentication required")).toBeVisible();
  await page.getByLabel("Step-up password").fill("long-password-123");
  await page.getByLabel("Step-up authenticator code").fill("654321");
  await page.getByRole("button", { name: "Confirm step-up" }).click();
  await expect(page.getByText("Tenant default restored")).toBeVisible();
  expect(stepUpPosts[1]).toEqual({ password: "long-password-123", code: "654321" });
  expect(captured.restoreConfirm).toBe("default");
  await expect(page.getByText("Tenant lifecycle (status: active)")).toBeVisible();
  await expect(page.getByText(/scripts\/backup-postgres\.sh \/secure\/backups/)).toBeVisible();
});
