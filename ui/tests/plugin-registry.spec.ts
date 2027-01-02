import { expect, test } from "@playwright/test";

test("plugin registry catalogs versions, health and signed manifests", async ({ page }) => {
  let plugins: Array<Record<string, unknown>> = [];
  const posts: Array<Record<string, unknown>> = [];
  const deletes: string[] = [];
  const manifestRequests: string[] = [];
  let failNextSave = false;

  await page.route("**/api/**", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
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
        status: 200,
        headers: { "X-Total-Count": "1" },
        json: [
          {
            host_uuid: "host-1", hostname: "agent-1", os_name: "Linux", os_version: "24.04",
            arch: "x86_64", execution_mode: 1, last_seen: "2026-06-11T00:00:00Z", scan_progress: 0,
            current_scan_path: "", cpu_usage: 0, mem_usage: 0, status: "Idle", total_files_scanned: 0,
          },
        ],
      });
    }
    if (path === "/api/fleet/config") {
      return route.fulfill({ status: 200, json: { exclude_dirs: "", min_key_size: 2048, scan_schedule: "daily" } });
    }
    if (path === "/api/fleet/plugins" && request.method() === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(plugins.length) }, json: plugins });
    }
    if (path === "/api/fleet/plugins" && request.method() === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      posts.push(body);
      if (failNextSave) {
        failNextSave = false;
        return route.fulfill({ status: 409, json: { error: "plugin name/version already exists in tenant" } });
      }
      const pluginId = (body.plugin_id as string) || "plugin-1";
      const saved = {
        plugin_id: pluginId,
        name: body.name,
        version: body.version,
        description: body.description,
        command: body.command,
        args: body.args || [],
        timeout_seconds: body.timeout_seconds,
        max_memory_mb: body.max_memory_mb,
        max_cpu_percent: body.max_cpu_percent,
        enabled: body.enabled,
        agents_reporting: 0,
        health: body.enabled ? "no_data" : "disabled",
      };
      plugins = body.plugin_id
        ? plugins.map(p => (p.plugin_id === pluginId ? saved : p))
        : [saved];
      return route.fulfill({ status: 200, json: saved });
    }
    if (path === "/api/fleet/plugins" && request.method() === "DELETE") {
      const id = url.searchParams.get("id") || "";
      deletes.push(id);
      plugins = plugins.filter(p => p.plugin_id !== id);
      return route.fulfill({ status: 200, json: { deleted: true, plugin_id: id } });
    }
    if (path.startsWith("/api/fleet/plugins/") && path.endsWith("/manifest") && request.method() === "GET") {
      const id = path.split("/")[4];
      manifestRequests.push(id);
      return route.fulfill({
        status: 200,
        json: {
          plugin_id: id,
          name: "cng-probe",
          version: "1.2.0",
          enabled: true,
          manifest_toml: 'name = "cng-probe"\ncommand = "/usr/bin/certutil"\nargs = ["-csplist", "-v"]\ntimeout_seconds = 45\nmax_memory_mb = 1024\nmax_cpu_percent = 75\n',
          sha256: "abc123sha256",
          signature: "deadbeefsignature",
          signature_algorithm: "hmac-sha256",
          key_source: "command_signing_key",
          signed_at: "2026-06-11T00:00:00Z",
        },
      });
    }
    if (path === "/api/retention") return route.fulfill({ status: 200, json: { retention_days: 90, auto_purge: true } });
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-fleet") !== null);
  await page.evaluate(() => document.getElementById("tab-fleet")?.click());

  const panel = page.getByTestId("plugin-registry-panel");
  await expect(panel.getByRole("heading", { name: "Plugin Registry" })).toBeVisible();
  await expect(panel).toContainText("No plugins registered.");

  await panel.getByLabel("Plugin name").fill("cng-probe");
  await panel.getByLabel("Version").fill("1.2.0");
  await panel.getByLabel("Description").fill("Windows CNG probe");
  await panel.getByLabel("Command").fill("/usr/bin/certutil");
  await panel.getByLabel("Arguments (one per line)").fill("-csplist\n-v\n");
  await panel.getByLabel("Timeout (s)").fill("45");
  await panel.getByLabel("Max memory (MB)").fill("1024");
  await panel.getByLabel("Max CPU (%)").fill("75");
  await expect(panel.getByLabel("Plugin enabled")).toBeChecked();
  await panel.getByRole("button", { name: "Create plugin" }).click();

  await expect(panel.getByRole("status")).toContainText("Created plugin cng-probe 1.2.0 (no_data, enabled).");
  expect(posts).toHaveLength(1);
  expect(posts[0]).toEqual({
    name: "cng-probe",
    version: "1.2.0",
    description: "Windows CNG probe",
    command: "/usr/bin/certutil",
    args: ["-csplist", "-v"],
    timeout_seconds: 45,
    max_memory_mb: 1024,
    max_cpu_percent: 75,
    enabled: true,
  });
  const list = panel.getByRole("list", { name: "Registered plugins" });
  await expect(list).toContainText("cng-probe 1.2.0 [no_data · enabled]");
  await expect(list).toContainText("/usr/bin/certutil -csplist -v · Windows CNG probe");
  await expect(list).toContainText("Limits: 45s / 1,024 MB / 75% CPU · 0 agent(s) reporting");

  await panel.getByRole("button", { name: "View signed manifest for cng-probe" }).click();
  await expect(panel.getByRole("status")).toContainText("Signed manifest loaded for cng-probe 1.2.0.");
  const manifest = panel.getByTestId("plugin-manifest-panel");
  await expect(manifest).toContainText("cng-probe 1.2.0 signed manifest (hmac-sha256, command_signing_key)");
  await expect(manifest).toContainText("sha256=abc123sha256");
  await expect(manifest).toContainText("signature=deadbeefsignature");
  await expect(manifest).toContainText('name = "cng-probe"');
  expect(manifestRequests).toEqual(["plugin-1"]);

  await panel.getByRole("button", { name: "Edit plugin cng-probe" }).click();
  await expect(panel.getByRole("button", { name: "Save plugin" })).toBeVisible();
  await panel.getByLabel("Version").fill("1.2.1");
  await panel.getByLabel("Plugin enabled").uncheck();
  await panel.getByRole("button", { name: "Save plugin" }).click();
  await expect(panel.getByRole("status")).toContainText("Updated plugin cng-probe 1.2.1 (disabled, disabled).");
  expect(posts).toHaveLength(2);
  expect(posts[1]).toMatchObject({ plugin_id: "plugin-1", version: "1.2.1", enabled: false });
  await expect(list).toContainText("cng-probe 1.2.1 [disabled · disabled]");

  await panel.getByRole("button", { name: "Delete plugin cng-probe" }).click();
  await expect(panel.getByRole("status")).toContainText("Deleted plugin cng-probe 1.2.1.");
  expect(deletes).toEqual(["plugin-1"]);
  await expect(list).toContainText("No plugins registered.");
  await expect(panel.getByTestId("plugin-manifest-panel")).toHaveCount(0);

  failNextSave = true;
  await panel.getByLabel("Plugin name").fill("cng-probe");
  await panel.getByLabel("Version").fill("1.2.1");
  await panel.getByLabel("Command").fill("/usr/bin/certutil");
  await panel.getByRole("button", { name: "Create plugin" }).click();
  await expect(panel.getByRole("alert")).toContainText("plugin name/version already exists in tenant");
});
