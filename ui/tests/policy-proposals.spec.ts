import { expect, test, type Page } from "@playwright/test";

type Proposal = {
  proposal_id: string;
  version: string;
  action: string;
  profile: Record<string, unknown>;
  note?: string;
  status: string;
  requested_by: string;
  requested_at: string;
  decided_by?: string;
  decided_at?: string;
  decision_note?: string;
};

const policies = {
  active: "nist-pqc-2026.1",
  available: [
    {
      version: "nist-pqc-2026.1",
      minimum_rsa_key_bits: 3072,
      minimum_dh_safe_prime_bits: 3072,
      require_tls_13: true,
      require_hybrid_pq_tls_13: true,
      preferred_kem: "X25519MLKEM768",
      preferred_signature: "ML-DSA-65",
    },
  ],
};

async function mockApi(page: Page, state: { proposals: Proposal[]; posts: Record<string, unknown>[]; decisions: string[] }) {
  await page.route("**/api/**", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    const method = request.method();
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: policies });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/findings") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/sla/metrics") return route.fulfill({ status: 200, json: { sla_assignments: { breach_finding_ids: [] } } });
    if (path === "/api/llm/status") return route.fulfill({ status: 200, json: { enabled: false } });
    const listMatch = path.match(/^\/api\/policies\/([^/]+)\/proposals$/);
    if (listMatch && method === "GET") {
      return route.fulfill({
        status: 200, headers: { "X-Total-Count": String(state.proposals.length) },
        json: { version: decodeURIComponent(listMatch[1]), proposals: state.proposals },
      });
    }
    if (listMatch && method === "POST") {
      const body = request.postDataJSON() as { profile: Record<string, unknown>; note?: string; action?: string };
      state.posts.push(body);
      const created: Proposal = {
        proposal_id: `prop-${state.proposals.length + 1}`,
        version: decodeURIComponent(listMatch[1]),
        action: body.action || "update",
        profile: body.profile,
        note: body.note,
        status: "pending",
        requested_by: "alice",
        requested_at: "2027-01-01T00:00:00Z",
      };
      state.proposals = [...state.proposals, created];
      return route.fulfill({ status: 201, json: created });
    }
    const decisionMatch = path.match(/^\/api\/policies\/([^/]+)\/proposals\/([^/]+)\/(approve|reject)$/);
    if (decisionMatch && method === "POST") {
      const id = decodeURIComponent(decisionMatch[2]);
      const action = decisionMatch[3];
      state.decisions.push(`${id}:${action}`);
      state.proposals = state.proposals.map(item => item.proposal_id === id ? {
        ...item,
        status: action === "approve" ? "approved" : "rejected",
        decided_by: "admin",
        decided_at: "2027-01-01T01:00:00Z",
      } : item);
      return route.fulfill({ status: 200, json: state.proposals.find(item => item.proposal_id === id) });
    }
    return route.fulfill({ status: 200, json: [] });
  });
}

test.describe("Policy Studio proposals UI", () => {
  test("admin proposes, approves and rejects policy changes", async ({ page }) => {
    const state = {
      proposals: [{
        proposal_id: "prop-1", version: "nist-pqc-2026.1", action: "update",
        profile: { ...policies.available[0], minimum_rsa_key_bits: 4096 },
        note: "raise RSA floor", status: "pending", requested_by: "alice",
        requested_at: "2027-01-01T00:00:00Z",
      }] as Proposal[],
      posts: [] as Record<string, unknown>[],
      decisions: [] as string[],
    };
    await mockApi(page, state);
    await page.goto("/");
    await page.getByRole("tab", { name: "Policy Studio" }).click();

    const panel = page.getByTestId("policy-proposals");
    await expect(panel.getByRole("heading", { name: "Policy Change Proposals (Maker-Checker)" })).toBeVisible();
    await expect(panel.getByTestId("policy-proposal-prop-1")).toContainText("raise RSA floor");
    const draft = JSON.parse(await panel.getByLabel("Proposal profile JSON").inputValue()) as Record<string, unknown>;
    draft.minimum_rsa_key_bits = 4096;
    await panel.getByLabel("Proposal profile JSON").fill(JSON.stringify(draft, null, 2));
    await panel.getByLabel("Proposal note").fill("raise DH floor too");
    await panel.getByRole("button", { name: "Propose change" }).click();
    await expect(panel.getByText("Policy change proposed for review.")).toBeVisible();
    expect(state.posts).toHaveLength(1);
    expect(state.posts[0]).toMatchObject({
      action: "update",
      note: "raise DH floor too",
      profile: { version: "nist-pqc-2026.1", minimum_rsa_key_bits: 4096 },
    });
    await expect(panel.getByTestId("policy-proposal-prop-2")).toContainText("raise DH floor too");

    await panel.getByRole("button", { name: "Approve proposal prop-1" }).click();
    await expect(panel.getByText("Policy proposal approved and applied.")).toBeVisible();
    expect(state.decisions).toContain("prop-1:approve");
    await expect(panel.getByTestId("policy-proposal-prop-1")).toContainText("approved");

    await panel.getByRole("button", { name: "Reject proposal prop-2" }).click();
    await expect(panel.getByText("Policy proposal rejected.")).toBeVisible();
    expect(state.decisions).toContain("prop-2:reject");
    await expect(panel.getByTestId("policy-proposal-prop-2")).toContainText("rejected");
  });

  test("operator can propose but does not see approve controls", async ({ page }) => {
    const state = {
      proposals: [{
        proposal_id: "prop-1", version: "nist-pqc-2026.1", action: "update",
        profile: { ...policies.available[0] }, note: "pending change", status: "pending",
        requested_by: "alice", requested_at: "2027-01-01T00:00:00Z",
      }] as Proposal[],
      posts: [] as Record<string, unknown>[],
      decisions: [] as string[],
    };
    await mockApi(page, state);
    await page.goto("/");
    await page.evaluate(() => localStorage.setItem("janus_role", "operator"));
    await page.reload();
    await page.getByRole("tab", { name: "Policy Studio" }).click();

    const panel = page.getByTestId("policy-proposals");
    await expect(panel.getByRole("button", { name: "Propose change" })).toBeVisible();
    await expect(panel.getByTestId("policy-proposal-prop-1")).toContainText("pending change");
    await expect(panel.getByRole("button", { name: /Approve proposal/ })).toHaveCount(0);
    await expect(panel.getByRole("button", { name: /Reject proposal/ })).toHaveCount(0);
  });
});
