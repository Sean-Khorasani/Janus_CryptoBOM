# Governance

Janus CryptoBOM is a maintainer-led open-source project. This document describes
how decisions are made today and how that can evolve.

## Current model

- Maintainers are listed in [MAINTAINERS.md](MAINTAINERS.md). The lead maintainer
  has final responsibility for releases, security response, and repository access.
- Day-to-day changes use lazy consensus on issues and pull requests.
- Larger changes (HTTP/protobuf contract changes, database schema changes,
  security-sensitive behavior, new core dependencies, licensing changes) require
  maintainer review and should document alternatives, compatibility, tests, and
  migration impact.
- Releases follow semantic versioning for the platform where practical; the
  protobuf agent protocol, HTTP API, and database schema are versioned explicitly
  in `VERSION.env` and migrations.
- Security fixes may be backported at maintainer discretion; supported versions
  are listed in [SECURITY.md](SECURITY.md).
- Significant architecture decisions should be recorded in public docs or ADR
  notes.

## Becoming a maintainer

Regular contributors who demonstrate good judgment, sustained high-quality
contributions, and constructive review behavior may be invited as reviewers or
maintainers by the lead maintainer. Areas of ownership can include server, agent,
dashboard, security, documentation, packaging, and testing.

## Changes to governance

This document may be updated by a pull request approved by the lead maintainer
after reasonable public notice. Forks are welcome under the Apache-2.0 license.