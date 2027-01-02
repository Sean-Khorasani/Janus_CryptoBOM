import { expect, test } from "@playwright/test";

test("settings and admin console manages users, tokens, tenants, audit and diagnostics", async ({ page }) => {
  const users: Array<{ username: string; role: string; status: string; mfa_enabled?: boolean; last_login_at?: string; permission_group_id?: string | null }> = [
    { username: "alice", role: "viewer", status: "active", mfa_enabled: false, last_login_at: "2027-01-01T00:00:00Z" },
  ];
  const groups: Array<Record<string, unknown>> = [];
  const breakGlass: Array<Record<string, unknown>> = [];
  const stepUpBodies: Record<string, unknown>[] = [];
  const breakGlassPassword = ["bg", "emergency", "pass"].join("-");
  const permissions = [
    { name: "cases:read", description: "View SOC cases and evidence" },
    { name: "cases:write", description: "Manage SOC cases and evidence" },
    { name: "findings:read", description: "View findings and analytics" },
  ];
  const oauthClients: Array<{ client_id: string; name: string; role: string; permission_group_id?: string | null; token_ttl_seconds: number; created_at: string }> = [];
  const tokens: Array<{ token_id: string; name: string; prefix: string; role: string; permission_group_id?: string | null; rate_limit_per_minute?: number; created_at: string }> = [
    { token_id: "tok-existing", name: "existing-ci", prefix: "jn_abc123456", role: "viewer", rate_limit_per_minute: 0, created_at: "2027-01-01T00:00:00Z" },
  ];
  const tenants = [
    { tenant_id: "default", name: "Default", status: "active", created_at: "2026-12-01T00:00:00Z" },
  ];
  const audit = [
    { log_id: "log-1", username: "admin", action: "IAM_USER_CREATE", details: "user=alice", created_at: "2027-01-01T00:00:00Z" },
    { log_id: "log-2", username: "admin", action: "TENANT_CREATE", details: "tenant_id=default", created_at: "2027-01-01T00:00:01Z" },
  ];
  const enrollments = [
    { token_id: "enr-existing", label: "old-runner", host_uuid: "host-old", status: "active", expires_at: "2099-01-01T00:00:00Z" },
  ];
  const captured: Record<string, unknown> = {};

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
    if (path === "/api/admin/release-check") {
      return route.fulfill({ status: 200, json: { release_ready: true, checks: [{ name: "database", status: "pass", detail: "database is reachable" }] } });
    }
    if (path === "/api/admin/permissions") return route.fulfill({ status: 200, json: { permissions } });
    if (path === "/api/admin/permission-groups") {
      if (method === "GET") return route.fulfill({ status: 200, json: groups });
      if (method === "POST") {
        captured.group = request.postDataJSON();
        const body = captured.group as { name: string; description: string; permissions: string[] };
        const saved = { group_id: "pg-new", name: body.name, description: body.description, permissions: body.permissions };
        groups.push(saved);
        return route.fulfill({ status: 201, json: saved });
      }
    }
    if (path.startsWith("/api/admin/permission-groups/")) {
      const groupID = decodeURIComponent(path.slice("/api/admin/permission-groups/".length));
      const idx = groups.findIndex(group => group.group_id === groupID);
      if (method === "PUT") {
        captured.groupUpdate = request.postDataJSON();
        const body = captured.groupUpdate as { name: string; description: string; permissions: string[] };
        if (idx >= 0) groups[idx] = { ...groups[idx], ...body };
        return route.fulfill({ status: 200, json: groups[idx] });
      }
      if (method === "DELETE") {
        captured.groupDelete = groupID;
        if (idx >= 0) groups.splice(idx, 1);
        return route.fulfill({ status: 200, json: { deleted: true, group_id: groupID } });
      }
    }
    if (path === "/api/auth/step-up" && method === "POST") {
      stepUpBodies.push(request.postDataJSON() as Record<string, unknown>);
      return route.fulfill({ status: 200, json: { step_up_token: "su_test-token", expires_at: "2027-01-01T01:15:00Z", ttl_seconds: 300 } });
    }
    if (path === "/api/admin/break-glass") {
      if (method === "GET") return route.fulfill({ status: 200, json: breakGlass });
      if (method === "POST") {
        if (request.headers()["x-janus-step-up"] !== "su_test-token") {
          return route.fulfill({ status: 403, json: { error: "step-up authentication required", code: "step_up_required" } });
        }
        captured.breakGlass = request.postDataJSON();
        const body = captured.breakGlass as { reason: string; ttl_minutes: number };
        const saved = {
          username: "breakglass-abc123", reason: body.reason, created_by: "admin",
          expires_at: "2027-01-01T02:00:00Z", created_at: "2027-01-01T01:00:00Z",
          revoked_at: null, status: "active", active: true,
        };
        breakGlass.push(saved);
        return route.fulfill({
          status: 201,
          json: {
            username: saved.username, password: breakGlassPassword, role: "admin",
            reason: saved.reason, expires_at: saved.expires_at,
          },
        });
      }
    }
    if (path.startsWith("/api/admin/break-glass/") && method === "DELETE") {
      if (request.headers()["x-janus-step-up"] !== "su_test-token") {
        return route.fulfill({ status: 403, json: { error: "step-up authentication required", code: "step_up_required" } });
      }
      const username = decodeURIComponent(path.slice("/api/admin/break-glass/".length));
      captured.breakGlassRevoke = username;
      const target = breakGlass.find(account => account.username === username);
      if (target) Object.assign(target, { revoked_at: "2027-01-01T01:05:00Z", status: "revoked", active: false });
      return route.fulfill({ status: 200, json: { status: "revoked", username } });
    }
    if (path === "/api/admin/users") {
      if (method === "GET") return route.fulfill({ status: 200, json: users });
      if (method === "POST") {
        captured.user = request.postDataJSON();
        const body = captured.user as { username: string; role: string; status: string; permission_group_id?: string };
        users.push({ username: body.username, role: body.role, status: body.status, mfa_enabled: false, permission_group_id: body.permission_group_id || null });
        return route.fulfill({ status: 200, json: { username: body.username, role: body.role, status: body.status, permission_group_id: body.permission_group_id || null } });
      }
    }
    if (path.startsWith("/api/admin/users/") && path.endsWith("/revoke-sessions") && method === "POST") {
      const username = decodeURIComponent(path.slice("/api/admin/users/".length, -"/revoke-sessions".length));
      captured.revokeSessionUser = username;
      return route.fulfill({ status: 200, json: { status: "revoked", username } });
    }
    if (path.startsWith("/api/admin/users/") && method === "DELETE") {
      const username = decodeURIComponent(path.slice("/api/admin/users/".length));
      const idx = users.findIndex(user => user.username === username);
      if (idx >= 0) users.splice(idx, 1);
      return route.fulfill({ status: 200, json: { status: "deleted", username } });
    }
    if (path === "/api/admin/oauth-clients") {
      if (method === "GET") return route.fulfill({ status: 200, headers: { "X-Total-Count": String(oauthClients.length) }, json: oauthClients });
      if (method === "POST") {
        captured.oauthClient = request.postDataJSON();
        const body = captured.oauthClient as { name: string; role: string; permission_group_id?: string; token_ttl_seconds?: number };
        const client = {
          client_id: "oc_new-1", name: body.name, role: body.role,
          permission_group_id: body.permission_group_id || null, token_ttl_seconds: body.token_ttl_seconds || 3600,
          created_at: "2027-01-01T01:00:00Z",
        };
        oauthClients.push(client);
        return route.fulfill({
          status: 201,
          json: {
            ...client, client_secret: "jcs_new-client-secret-value", secret_prefix: "jcs_new-clie", tenant_id: "default",
          },
        });
      }
      if (method === "DELETE") {
        captured.revokeOAuthClientId = url.searchParams.get("id");
        const idx = oauthClients.findIndex(client => client.client_id === captured.revokeOAuthClientId);
        if (idx >= 0) oauthClients.splice(idx, 1);
        return route.fulfill({ status: 200, json: { status: "revoked" } });
      }
    }
    if (path === "/api/admin/api-tokens") {
      if (method === "GET") return route.fulfill({ status: 200, json: tokens });
      if (method === "POST") {
        captured.token = request.postDataJSON();
        const body = captured.token as { name: string; role: string; permission_group_id?: string; rate_limit_per_minute?: number };
        const tokenId = `tok-new-${tokens.length + 1}`;
        tokens.push({
          token_id: tokenId, name: body.name, prefix: "jn_new123456", role: body.role,
          permission_group_id: body.permission_group_id || null, rate_limit_per_minute: body.rate_limit_per_minute || 0,
          created_at: "2027-01-01T01:00:00Z",
        });
        return route.fulfill({
          status: 201,
          json: {
            token: "jn_new-secret-token-value", token_id: tokenId, name: body.name, prefix: "jn_new123456",
            role: body.role, tenant_id: "default", permission_group_id: body.permission_group_id || null,
            rate_limit_per_minute: body.rate_limit_per_minute || 0,
          },
        });
      }
      if (method === "DELETE") {
        captured.revokeTokenId = url.searchParams.get("id");
        const idx = tokens.findIndex(token => token.token_id === captured.revokeTokenId);
        if (idx >= 0) tokens.splice(idx, 1);
        return route.fulfill({ status: 200, json: { status: "revoked" } });
      }
    }
    if (path.startsWith("/api/admin/api-tokens/") && path.endsWith("/rotate") && method === "POST") {
      const tokenId = decodeURIComponent(path.slice("/api/admin/api-tokens/".length, -"/rotate".length));
      captured.rotateTokenId = tokenId;
      return route.fulfill({
        status: 200,
        json: {
          token: "jn_rotated-token-value", token_id: tokenId, name: "existing-ci", prefix: "jn_rotated1",
          role: "viewer", tenant_id: "default", expires_at: null,
        },
      });
    }
    if (path === "/api/tenants") {
      if (method === "GET") return route.fulfill({ status: 200, json: tenants });
      if (method === "POST") {
        captured.tenant = request.postDataJSON();
        const body = captured.tenant as { tenant_id: string; name: string };
        tenants.push({ tenant_id: body.tenant_id, name: body.name, status: "active", created_at: "2027-01-01T01:00:00Z" });
        return route.fulfill({ status: 201, json: { tenant_id: body.tenant_id, name: body.name, status: "active" } });
      }
    }
    if (path === "/api/audit-logs") return route.fulfill({ status: 200, json: audit });
    if (path === "/api/audit-logs/verify") return route.fulfill({ status: 200, json: { valid: true, entries_checked: 2 } });
    if (path === "/api/admin/enrollment-tokens") {
      if (method === "GET") return route.fulfill({ status: 200, json: enrollments });
      if (method === "POST") {
        captured.enrollment = request.postDataJSON();
        const body = captured.enrollment as { label: string; host_uuid: string };
        enrollments.push({ token_id: "enr-new", label: body.label, host_uuid: body.host_uuid, status: "active", expires_at: "2099-01-01T00:00:00Z" });
        return route.fulfill({ status: 201, json: { token: "jen_new-enrollment-secret", token_id: "enr-new", label: body.label, host_uuid: body.host_uuid } });
      }
      if (method === "DELETE") {
        const idx = enrollments.findIndex(token => token.token_id === url.searchParams.get("id"));
        if (idx >= 0) enrollments.splice(idx, 1);
        return route.fulfill({ status: 200, json: { status: "revoked" } });
      }
    }
    if (path === "/api/agent/diagnostics") {
      return route.fulfill({ status: 200, json: { host_uuid: url.searchParams.get("host_uuid"), logs: "agent log line 1\nagent log line 2" } });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.evaluate(() => document.getElementById("tab-admin")?.click());
  await expect(page.getByRole("heading", { name: "Settings & Admin" })).toBeVisible();
  await expect(page.getByText("connected", { exact: true })).toBeVisible();
  await expect(page.getByText("database is reachable")).toBeVisible();

  await expect(page.getByRole("cell", { name: "alice", exact: true })).toBeVisible();

  await page.getByLabel("Permission group name").fill("SOC Analyst");
  await page.getByLabel("Permission group description").fill("Case triage only");
  await page.getByLabel("Permission cases:read").check();
  await page.getByLabel("Permission cases:write").check();
  await page.getByRole("button", { name: "Create permission group" }).click();
  await expect(page.getByText("Created permission group SOC Analyst")).toBeVisible();
  expect(captured.group).toEqual({ name: "SOC Analyst", description: "Case triage only", permissions: ["cases:read", "cases:write"], department_id: "" });
  await expect(page.getByRole("cell", { name: "SOC Analyst", exact: true })).toBeVisible();

  await page.getByLabel("User username").fill("bob");
  await page.getByLabel("User password").fill("long-password-123");
  await page.getByLabel("User role").selectOption("operator");
  await page.getByLabel("User permission group").selectOption("pg-new");
  await page.getByRole("button", { name: "Save user" }).click();
  await expect(page.getByText("Saved user bob (operator/active)")).toBeVisible();
  expect(captured.user).toMatchObject({ username: "bob", password: "long-password-123", role: "operator", status: "active", permission_group_id: "pg-new" });
  await expect(page.getByRole("cell", { name: "bob", exact: true })).toBeVisible();
  await expect(page.getByRole("row").filter({ hasText: "bob" })).toContainText("SOC Analyst");

  await page.getByRole("button", { name: "Edit permission group SOC Analyst" }).click();
  await expect(page.getByText("Editing permission group SOC Analyst")).toBeVisible();
  await page.getByLabel("Permission cases:write").uncheck();
  await page.getByLabel("Permission findings:read").check();
  await page.getByRole("button", { name: "Update permission group" }).click();
  await expect(page.getByText("Updated permission group SOC Analyst")).toBeVisible();
  expect(captured.groupUpdate).toEqual({ name: "SOC Analyst", description: "Case triage only", permissions: ["cases:read", "findings:read"], department_id: "" });

  await page.getByLabel("API token name").fill("scoped-ci");
  await page.getByLabel("API token role").selectOption("viewer");
  await page.getByLabel("API token permission group").selectOption("pg-new");
  await page.getByRole("button", { name: "Create API token" }).click();
  await expect(page.getByText("Created API token scoped-ci; it is shown once below.")).toBeVisible();
  expect(captured.token).toMatchObject({ name: "scoped-ci", role: "viewer", permission_group_id: "pg-new" });
  await expect(page.getByRole("row").filter({ hasText: "scoped-ci" })).toContainText("SOC Analyst");

  await page.getByRole("button", { name: "Delete permission group SOC Analyst" }).click();
  await expect(page.getByText("Deleted permission group SOC Analyst")).toBeVisible();
  expect(captured.groupDelete).toBe("pg-new");

  await page.getByLabel("Break-glass reason").fill("SEV-1 admin lockout");
  await page.getByLabel("Break-glass TTL minutes").fill("30");
  await page.getByRole("button", { name: "Create break-glass account" }).click();
  await expect(page.getByText("Step-up authentication required")).toBeVisible();
  await page.getByLabel("Step-up password").fill("long-password-123");
  await page.getByLabel("Step-up authenticator code").fill("123456");
  await page.getByRole("button", { name: "Confirm step-up" }).click();
  await expect(page.getByText("Created break-glass account breakglass-abc123; password shown once below.")).toBeVisible();
  await expect(page.getByText(breakGlassPassword)).toBeVisible();
  expect(stepUpBodies[0]).toEqual({ password: "long-password-123", code: "123456" });
  expect(captured.breakGlass).toMatchObject({ reason: "SEV-1 admin lockout", ttl_minutes: 30 });
  await expect(page.getByRole("cell", { name: "breakglass-abc123", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Revoke break-glass account breakglass-abc123" }).click();
  await expect(page.getByText("Step-up authentication required")).toBeVisible();
  await page.getByLabel("Step-up password").fill("long-password-123");
  await page.getByLabel("Step-up authenticator code").fill("654321");
  await page.getByRole("button", { name: "Confirm step-up" }).click();
  await expect(page.getByText("Revoked break-glass account breakglass-abc123")).toBeVisible();
  expect(stepUpBodies[1]).toEqual({ password: "long-password-123", code: "654321" });
  expect(captured.breakGlassRevoke).toBe("breakglass-abc123");

  await page.getByRole("button", { name: "Revoke sessions for alice" }).click();
  await expect(page.getByText("Revoked sessions for alice")).toBeVisible();
  expect(captured.revokeSessionUser).toBe("alice");
  await page.getByRole("button", { name: "Delete user alice" }).click();
  await expect(page.getByText("Deleted user alice")).toBeVisible();

  await page.getByLabel("API token name").fill("automation");
  await page.getByLabel("API token role").selectOption("operator");
  await page.getByLabel("API token expiry hours").fill("24");
  await page.getByLabel("API token rate limit per minute").fill("120");
  await page.getByRole("button", { name: "Create API token" }).click();
  await expect(page.getByText("jn_new-secret-token-value")).toBeVisible();
  expect(captured.token).toMatchObject({ name: "automation", role: "operator", expires_in_hours: 24, rate_limit_per_minute: 120 });
  await expect(page.getByText("automation", { exact: true })).toBeVisible();
  await expect(page.getByRole("row", { name: /automation/ })).toContainText("120/min");
  await page.getByRole("button", { name: "Revoke API token automation" }).click();
  await expect(page.getByText("Revoked API token automation")).toBeVisible();
  expect(captured.revokeTokenId).toBe("tok-new-3");
  await page.getByRole("button", { name: "Rotate API token existing-ci" }).click();
  await expect(page.getByText("jn_rotated-token-value")).toBeVisible();
  await expect(page.getByText("Rotated API token existing-ci; the previous token is immediately invalid.")).toBeVisible();
  expect(captured.rotateTokenId).toBe("tok-existing");

  await page.getByLabel("Permission group name").fill("OAuth Group");
  await page.getByRole("button", { name: "Create permission group" }).click();
  await expect(page.getByText("Created permission group OAuth Group")).toBeVisible();
  await page.getByLabel("OAuth client name").fill("ci-automation");
  await page.getByLabel("OAuth client role").selectOption("operator");
  await page.getByLabel("OAuth client permission group").selectOption("pg-new");
  await page.getByLabel("OAuth client token TTL seconds").fill("900");
  await page.getByRole("button", { name: "Create OAuth client" }).click();
  await expect(page.getByText("jcs_new-client-secret-value")).toBeVisible();
  expect(captured.oauthClient).toMatchObject({
    name: "ci-automation", role: "operator", permission_group_id: "pg-new", token_ttl_seconds: 900,
  });
  await expect(page.getByRole("row", { name: /ci-automation/ })).toContainText("900s");
  await page.getByRole("button", { name: "Revoke OAuth client ci-automation" }).click();
  await expect(page.getByText("Revoked OAuth client ci-automation")).toBeVisible();
  expect(captured.revokeOAuthClientId).toBe("oc_new-1");

  await page.getByLabel("New tenant id").fill("team-alpha");
  await page.getByLabel("New tenant name").fill("Team Alpha");
  await page.getByRole("button", { name: "Create tenant" }).click();
  await expect(page.getByText("Created tenant team-alpha")).toBeVisible();
  expect(captured.tenant).toMatchObject({ tenant_id: "team-alpha", name: "Team Alpha" });
  await expect(page.getByRole("cell", { name: "team-alpha", exact: true })).toBeVisible();

  await page.getByLabel("Filter audit entries").fill("IAM_");
  await expect(page.getByText("Showing 1 of 2 most recent entries.")).toBeVisible();
  await page.getByRole("button", { name: "Verify chain" }).click();
  await expect(page.getByText("Audit chain intact across 2 entries")).toBeVisible();
  await expect(page.getByText("Hash chain valid (2 entries)")).toBeVisible();
  await page.getByLabel("Filter audit entries").fill("");

  await page.getByLabel("Enrollment token label").fill("builder-1");
  await page.getByLabel("Enrollment host uuid").fill("host-1");
  await page.getByLabel("Enrollment TTL minutes").fill("30");
  await page.getByRole("button", { name: "Mint enrollment token" }).click();
  await expect(page.getByText("jen_new-enrollment-secret")).toBeVisible();
  expect(captured.enrollment).toMatchObject({ label: "builder-1", host_uuid: "host-1", expires_in_minutes: 30 });
  await expect(page.getByText("builder-1")).toBeVisible();
  await page.getByRole("button", { name: "Revoke enrollment token builder-1" }).click();
  await expect(page.getByText("Revoked enrollment token builder-1")).toBeVisible();

  await page.getByLabel("Diagnostics host uuid").fill("host-1");
  await page.getByRole("button", { name: "Load diagnostics" }).click();
  await expect(page.getByText("Loaded diagnostics for host-1")).toBeVisible();
  await expect(page.getByText("agent log line 1")).toBeVisible();
  await expect(page.getByRole("button", { name: "Download logs" })).toBeEnabled();
});

test("settings and admin console hides admin sections for non-admin roles", async ({ page }) => {
  let adminCalls = 0;
  await page.route("**/api/**", route => {
    const path = new URL(route.request().url()).pathname;
    if (path.startsWith("/api/admin/") && path !== "/api/admin/release-check") adminCalls += 1;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/tenants") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/audit-logs") return route.fulfill({ status: 200, json: [] });
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.evaluate(() => localStorage.setItem("janus_role", "viewer"));
  await page.reload();
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.evaluate(() => document.getElementById("tab-admin")?.click());
  await expect(page.getByText("Administrator access required")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Local users" })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "System status" })).toBeVisible();
  expect(adminCalls).toBe(0);
});
