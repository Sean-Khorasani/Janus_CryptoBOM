#!/usr/bin/python
# -*- coding: utf-8 -*-

DOCUMENTATION = r'''
---
module: janus_agent_group
short_description: Manage a Janus tenant agent group
description:
  - Idempotently creates, updates or deletes an agent group via
    C(GET/POST/DELETE /api/fleet/groups).
  - Matches existing groups by C(group_id) when supplied, otherwise by
    case-insensitive C(name).
options:
  group_id:
    description: Existing group ID for updates.
    type: str
  name:
    description: Group name.
    type: str
    required: true
  description:
    description: Optional group description.
    type: str
    default: ""
  priority:
    description: Precedence (1-1000, lower wins).
    type: int
    default: 100
  enabled:
    description: Whether the group is enabled.
    type: bool
    default: true
  profile_id:
    description: Optional config profile ID.
    type: str
    default: ""
  match_tags:
    description: Dynamic tag selectors (all non-empty selectors must match).
    type: list
    elements: str
    default: []
  match_business_services:
    description: Dynamic business-service selectors.
    type: list
    elements: str
    default: []
  match_criticalities:
    description: Dynamic criticality selectors.
    type: list
    elements: str
    default: []
  match_os:
    description: Dynamic OS substring selectors.
    type: list
    elements: str
    default: []
  static_host_uuids:
    description: Static host UUID members.
    type: list
    elements: str
    default: []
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
- name: Target Finance Windows agents
  janus.cryptobom.janus_agent_group:
    url: https://janus.example.com
    token: "{{ janus_token }}"
    name: Finance Windows
    priority: 10
    match_os: [Windows]
    match_business_services: [Finance]
    match_tags: [production]
'''

RETURN = r'''
group:
  description: Agent group returned by the API (or matched existing group).
  returned: when present or unchanged
  type: dict
plan:
  description: Planned group payload in check mode.
  returned: when changed in check mode
  type: dict
'''

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.janus.cryptobom.plugins.module_utils.janus_api import (
    JanusAPIError,
    agent_group_needs_update,
    api_from_module,
    connection_arguments,
    find_agent_group,
)


def main():
    args = connection_arguments()
    args.update(
        {
            "group_id": {"type": "str", "default": ""},
            "name": {"type": "str", "required": True},
            "description": {"type": "str", "default": ""},
            "priority": {"type": "int", "default": 100},
            "enabled": {"type": "bool", "default": True},
            "profile_id": {"type": "str", "default": ""},
            "match_tags": {"type": "list", "elements": "str", "default": []},
            "match_business_services": {"type": "list", "elements": "str", "default": []},
            "match_criticalities": {"type": "list", "elements": "str", "default": []},
            "match_os": {"type": "list", "elements": "str", "default": []},
            "static_host_uuids": {"type": "list", "elements": "str", "default": []},
            "state": {"type": "str", "default": "present", "choices": ["present", "absent"]},
        }
    )
    module = AnsibleModule(argument_spec=args, supports_check_mode=True)
    group_id = (module.params.get("group_id") or "").strip()
    name = module.params["name"].strip()
    desired = {
        "name": name,
        "description": (module.params.get("description") or "").strip(),
        "priority": int(module.params["priority"]),
        "enabled": bool(module.params["enabled"]),
        "profile_id": (module.params.get("profile_id") or "").strip(),
        "match_tags": list(module.params.get("match_tags") or []),
        "match_business_services": list(module.params.get("match_business_services") or []),
        "match_criticalities": list(module.params.get("match_criticalities") or []),
        "match_os": list(module.params.get("match_os") or []),
        "static_host_uuids": list(module.params.get("static_host_uuids") or []),
    }
    try:
        api = api_from_module(module)
        existing = find_agent_group(api.list_agent_groups(), group_id=group_id, name=name)
    except (JanusAPIError, ValueError) as exc:
        module.fail_json(msg=str(exc), status=getattr(exc, "status", 0), code=getattr(exc, "code", ""))

    if module.params["state"] == "absent":
        if existing is None:
            module.exit_json(changed=False, group=None)
        if module.check_mode:
            module.exit_json(changed=True, group_id=existing.get("group_id"), group=existing)
        try:
            api.delete_agent_group(existing["group_id"])
        except JanusAPIError as exc:
            module.fail_json(msg=str(exc), status=exc.status, code=exc.code)
        module.exit_json(changed=True, group_id=existing["group_id"], deleted=True)

    if existing is not None and not agent_group_needs_update(existing, desired):
        module.exit_json(changed=False, group=existing)
    payload = dict(desired)
    if existing is not None:
        payload["group_id"] = existing["group_id"]
    if module.check_mode:
        module.exit_json(changed=True, planned=payload, group=existing)
    try:
        saved = api.save_agent_group(payload)
    except JanusAPIError as exc:
        module.fail_json(msg=str(exc), status=exc.status, code=exc.code)
    module.exit_json(changed=True, group=saved)


if __name__ == "__main__":
    main()
