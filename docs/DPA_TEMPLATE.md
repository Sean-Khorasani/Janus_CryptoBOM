# Data Processing Agreement Template

This template is provided for operators who need a written data-processing
agreement with their own customers or subprocessors. Bracketed placeholders must
be completed and reviewed by qualified counsel; it is not legal advice.

## Parties and roles

- **Customer / data controller:** [legal name, address, contact]
- **Operator / processor:** [legal name, address, contact]
- **Services:** self-hosted Janus CryptoBOM deployment at [region/environment]

## Subject matter, duration and purpose

The processor processes fleet cryptographic inventory, findings, policy results,
agent telemetry, authentication records, audit logs and configuration solely to
operate the services for the duration of the agreement.

## Data categories and data subjects

[Customer employees/endpoints, cryptographic certificates/keys metadata, IP
addresses, usernames/emails if OIDC/local users are enabled, audit records.]
Sensitive production secrets must not be placed in free-text finding fields.

## Security measures

Access control and least-privilege roles, TLS/mTLS where configured, encrypted
backups, audit logging and monitoring, vulnerability patching, secret rotation,
tenant isolation and technical redaction controls for outbound LLM evidence
and diagnostic bundles configured in the deployment. Describe actual operator
controls here: [controls].

## Subprocessors

[List hosting, database, IdP, notification, SIEM, LLM or other subprocessors and
locations; configure outbound integrations only when approved by the customer.]

## Retention and deletion

Data is retained according to the configured per-tenant retention policy
(`GET/POST /api/retention`); audit logs are append-only and may require separate
legal-hold handling. On termination, export data using documented APIs and
delete database and backup copies according to [schedule/procedure].

## Assistance, breach notification and audits

Processor will assist with data-subject requests and notify the controller
without undue delay after confirming a personal-data breach. Audit rights,
liability, governing law and breach-notification timing: [complete with counsel].