#!/usr/bin/python
# -*- coding: utf-8 -*-

DOCUMENTATION = r'''
---
module: janus_plugin
short_description: Manage a Janus tenant plugin registry entry
description:
  - Idempotently creates, updates or deletes an entry in the tenant plugin
    registry via C(GET/POST/DELETE /api/fleet/plugins).
  - Matches existing entries by C(plugin_id) when supplied, otherwise by
    C(name) and C(version).
options:
  plugin_id:
    description: Existing plugin registry id for updates.
    type: str
  name:
    description: Plugin name.
    type: str
    required: true
  version:
    description: Plugin version.
    type: str
    required: true
  description:
    description: Optional plugin description.
    type: str
    default: ""
  command:
    description: Executable or script path.
    type: str
    required: true
  args:
    description: Command arguments.
    type: list
    elements: str
    default: []
  timeout_seconds:
    description: Plugin timeout (1-3600).
    type: int
    default: 30
  max_memory_mb:
    description: Memory limit in MB (64-65536).
    type: int
    default: 512
  max_cpu_percent:
    description: CPU limit percent (1-100).
    type: int
    default: 50
  enabled:
    description: Whether the plugin entry is enabled.
    type: bool
    default: true
  state:
    description: C(present) or C(absent).
    type: str
    default: present
    choices: [present, absent]
  url:
    description: Janus server URL (or set C(JANUS_URL)).
    type: str
  token:
    description: Bearer token (JWT or C(jn_) API token); falls back to C(JANUS_TOKEN).
    type: str
  username:
    description: Username for login when no token is supplied.
    type: str
  password:
    description: Password for login when no token is supplied.
    type: str
  totp_code:
    description: Optional TOTP code for login.
    type: str
  api_prefix:
    description: Override API prefix (for example C(/api/v1)).
    type: str
  timeout:
    description: HTTP timeout in seconds.
    type: int
    default: 30
author:
  - Janus CryptoBOM
'''

EXAMPLES = r'''
- name: Register a plugin version
  janus.cryptobom.janus_plugin:
    url: https://janus.example.com
    token: "{{ janus_token }}"
    name: cng-probe
    version: 1.2.0
    command: /usr/bin/certutil
    args: ["-csplist", "-v"]
    timeout_seconds: 45
    max_memory_mb: 1024
    max_cpu_percent: 75

- name: Remove a plugin version
  janus.cryptobom.janus_plugin:
    url: https://janus.example.com
    token: "{{ janus_token }}"
    name: cng-probe
    version: 1.2.0
    command: /usr/bin/certutil
    state: absent
'''

RETURN = r'''
plugin:
  description: Plugin entry returned by the API (or matched existing entry).
  returned: when present or unchanged
  type: dict
plan:
  description: Planned plugin payload in check mode.
  returned: when changed in check mode
  type: dict
'''

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.janus.cryptobom.plugins.module_utils.janus_api import (
    JanusAPIError,
    api_from_module,
    connection_arguments,
    find_plugin,
    plugin_needs_update,
)


def main():
    args = connection_arguments()
    args.update(
        {
            "plugin_id": {"type": "str", "default": ""},
            "name": {"type": "str", "required": True},
            "version": {"type": "str", "required": True},
            "description": {"type": "str", "default": ""},
            "command": {"type": "str", "required": True},
            "args": {"type": "list", "elements": "str", "default": []},
            "timeout_seconds": {"type": "int", "default": 30},
            "max_memory_mb": {"type": "int", "default": 512},
            "max_cpu_percent": {"type": "int", "default": 50},
            "enabled": {"type": "bool", "default": True},
            "state": {"type": "str", "default": "present", "choices": ["present", "absent"]},
        }
    )
    module = AnsibleModule(argument_spec=args, supports_check_mode=True)
    name = module.params["name"].strip()
    version = module.params["version"].strip()
    plugin_id = (module.params.get("plugin_id") or "").strip()
    state = module.params["state"]
    desired = {
        "name": name,
        "version": version,
        "description": (module.params.get("description") or "").strip(),
        "command": module.params["command"].strip(),
        "args": list(module.params.get("args") or []),
        "timeout_seconds": int(module.params["timeout_seconds"]),
        "max_memory_mb": int(module.params["max_memory_mb"]),
        "max_cpu_percent": int(module.params["max_cpu_percent"]),
        "enabled": bool(module.params["enabled"]),
    }
    try:
        api = api_from_module(module)
        existing = find_plugin(api.list_fleet_plugins(), plugin_id=plugin_id, name=name, version=version)
    except (JanusAPIError, ValueError) as exc:
        module.fail_json(msg=str(exc), status=getattr(exc, "status", 0), code=getattr(exc, "code", "") )

    if state == "absent":
        if existing is None:
            module.exit_json(changed=False, plugin=None)
        if module.check_mode:
            module.exit_json(changed=True, plugin_id=existing.get("plugin_id"), plugin=existing)
        try:
            api.delete_fleet_plugin(existing["plugin_id"])
        except JanusAPIError as exc:
            module.fail_json(msg=str(exc), status=exc.status, code=exc.code)
        module.exit_json(changed=True, plugin_id=existing["plugin_id"], deleted=True)

    if existing is not None and not plugin_needs_update(existing, desired):
        module.exit_json(changed=False, plugin=existing)
    payload = dict(desired)
    if existing is not None:
        payload["plugin_id"] = existing["plugin_id"]
    if module.check_mode:
        module.exit_json(changed=True, planned=payload, plugin=existing)
    try:
        saved = api.save_fleet_plugin(payload)
    except JanusAPIError as exc:
        module.fail_json(msg=str(exc), status=exc.status, code=exc.code)
    module.exit_json(changed=True, plugin=saved)


if __name__ == "__main__":
    main()
