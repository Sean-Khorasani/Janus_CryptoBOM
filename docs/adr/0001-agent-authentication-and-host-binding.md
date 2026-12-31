# ADR 0001: Agent authentication and host binding

## Context

Agents register over gRPC and use HTTP endpoints for configuration, scan commands,
heartbeats, and diagnostics. A shared per-fleet HMAC key was the initial bootstrap
mechanism. It is simple to deploy but allows one compromised agent to act as
another host unless identity is bound to the asset.

## Decision

- Keep the shared HMAC mode only as a legacy development option
  (`JANUS_AGENT_AUTH_MODE=shared`); production deployments should use
  `per-agent` identities derived from a server-side master key
  (`JANUS_AGENT_KEY_MASTER[_FILE]`) and enrolled via
  `janus-server agent enroll --host-uuid <uuid> [--tenant <id>]`. Enrollment
  requires `--host-uuid`.
- Every agent HTTP request carries `?host_uuid=` plus either the shared token or
  per-agent HMAC headers. Credentials must be active and bound to the claimed
  host UUID.
- gRPC per-agent authentication checks the request metadata; handlers additionally
  verify that the authenticated credential owns the `host_uuid` in
  registration/telemetry/migration-status messages on every message, so revocation
  takes effect on open streams.
- Active migration commands are HMAC-signed (optionally ML-DSA/CA-chained), checked
  against the local host UUID, replay-window bounded, and deduplicated by a
  persistent executed-command ledger. Plaintext gRPC on non-loopback addresses is
  refused unless `JANUS_ALLOW_INSECURE_GRPC=true` is explicitly set for local
  development.

## Consequences

- Enrollment needs the asset host UUID up front; one-time enrollment tokens and
  certificate rotation remain future work.
- Default shared mode remains for backward compatibility but should not be used
  on untrusted networks.