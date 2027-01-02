# janus.cryptobom Ansible collection

Ansible modules for automating Janus CryptoBOM operations through the HTTP API.
The collection has no Python third-party dependencies beyond Ansible itself
(`plugins/module_utils/janus_api.py` uses only the Python standard library) and
supports JWT login or `jn_` bearer API tokens.

## Installation

```bash
ansible-galaxy collection install ./ansible/collections
```

Or add the collection path to `ANSIBLE_COLLECTIONS_PATH`:

```bash
export ANSIBLE_COLLECTIONS_PATH="$PWD/ansible/collections:$ANSIBLE_COLLECTIONS_PATH"
```

## Modules

| Module | Purpose |
|---|---|
| `janus.cryptobom.janus_overview` | Read `/api/health` and `/api/overview`; optionally fail when `readiness_score` is below a threshold (CI gate). |
| `janus.cryptobom.janus_finding_status` | Update a finding lifecycle status (`open`, `accepted_risk`, `false_positive`, `remediated`) via `PUT /api/findings/{id}/status`. Supports check mode. |
| `janus.cryptobom.janus_plugin` | Idempotently manage tenant plugin registry entries (`/api/fleet/plugins`), matching by `plugin_id` or `name`/`version`; supports `state: present/absent` and check mode. |
| `janus.cryptobom.janus_agent_group` | Idempotently manage tenant agent groups (`/api/fleet/groups`) with static/dynamic selectors, priority and optional config profile; supports `state: present/absent` and check mode. |

Common connection arguments: `url` (or `JANUS_URL`), `token` (or `JANUS_TOKEN`),
or `username`/`password` (+ optional `totp_code`) for JWT login; optional
`api_prefix` (for example `/api/v1`) and `timeout`.

## Examples

```yaml
- name: Gate deployment on Janus readiness
  hosts: localhost
  tasks:
    - name: Require readiness score >= 80
      janus.cryptobom.janus_overview:
        url: "{{ janus_url }}"
        token: "{{ janus_token }}"
        fail_below_readiness: 80
      register: posture

    - name: Register a signed plugin version
      janus.cryptobom.janus_plugin:
        url: "{{ janus_url }}"
        token: "{{ janus_token }}"
        name: cng-probe
        version: 1.2.0
        command: /usr/bin/certutil
        args: ["-csplist", "-v"]
        timeout_seconds: 45
        max_memory_mb: 1024
        max_cpu_percent: 75

    - name: Target Finance Windows agents
      janus.cryptobom.janus_agent_group:
        url: "{{ janus_url }}"
        token: "{{ janus_token }}"
        name: Finance Windows
        priority: 10
        match_os: [Windows]
        match_business_services: [Finance]
        match_tags: [production]
```

## Tests

The unit suite exercises the stdlib API client and resource helpers against a
local HTTP server and runs without Ansible installed:

```bash
python3 -B -m unittest discover -s ansible/collections/ansible_collections/janus/cryptobom/tests/unit -v
python3 -m py_compile ansible/collections/ansible_collections/janus/cryptobom/plugins/modules/*.py ansible/collections/ansible_collections/janus/cryptobom/plugins/module_utils/*.py
```

`janus_finding_status` reports `changed=true` after a non-check-mode update
because the API exposes the status update as a write endpoint (check mode reports
the planned update without calling the API).
