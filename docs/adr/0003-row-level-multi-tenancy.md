# ADR 0003: Row-level multi-tenancy

## Context

Different departments or customers must not see each other's assets, findings,
reports, or real-time updates. A separate database per tenant adds operational
overhead and complicates cross-tenant administration.

## Decision

- Keep one database with row-level tenant scoping. Assets carry `tenant_id`;
  agent credentials carry `tenant_id` assigned at enrollment and stamp the asset's
  tenant on first registration only.
- All authoritative read queries and writes join/filter assets by the caller's
  tenant (JWT `tenant` claim; `JANUS_<ROLE>_TENANT` for env-configured logins).
  Child routes (finding status/timeline/comments/assignment, agent detail/config/
  commands, diagnostics) check ownership and return 404 for cross-tenant IDs.
- WebSocket connections are tagged with the tenant from their single-use ticket;
  cross-replica events carry the tenant and only reach matching clients.
- Tenant-scoped global configuration (policies, notifications, webhooks,
  retention, LLM settings) and tenant-scoped audit queries remain roadmap items;
  shared admin actions should be restricted accordingly.

## Consequences

- Cross-tenant queries require careful ownership checks on every new child route
  and a negative-test matrix.
- Future org/department hierarchy and delegated tenant administration can build on
  the `tenant_id` fields without splitting deployment infrastructure.