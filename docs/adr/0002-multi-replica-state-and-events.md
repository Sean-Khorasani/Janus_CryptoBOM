# ADR 0002: Multi-replica state and event delivery

## Context

Early deployments kept WebSocket event fan-out, migration command queues, and
password-change revocation caches in process memory. Behind a round-robin load
balancer, commands accepted by one replica could be lost on restart or never
delivered to an agent connected to another replica, and live events were not seen
by clients attached to a different replica.

## Decision

- Use PostgreSQL as the shared coordination substrate:
  - migration commands are persisted with their signed payload and a
    `delivery_status` queue; any replica claims queued commands with
    `FOR UPDATE SKIP LOCKED`, marks them delivered, and requeues on send failure;
  - single-use WebSocket tickets and migration-command state live in the database;
  - locally originated WebSocket events are published with `pg_notify` on
    `janus_events` and replayed to local clients by other replicas with origin
    deduplication;
  - password-change revocation cutoffs are refreshed from
    `credential_overrides` with a short cache TTL so changes propagate without a
    restart;
  - retention auto-purge is idempotent and bounded by timestamp while audit logs
    remain append-only.
- Replicas still need an external TLS/load-balancing front door (for example
  Arremon).

## Consequences

- PostgreSQL becomes the availability boundary; monitor connections, locks, and
  notification load.
- Events larger than the NOTIFY payload limit are dropped for remote replicas
  (local delivery still occurs) and should be kept small.