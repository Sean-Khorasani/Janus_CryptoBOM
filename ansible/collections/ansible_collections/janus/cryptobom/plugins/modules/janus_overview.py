#!/usr/bin/python
# -*- coding: utf-8 -*-

DOCUMENTATION = r'''
---
module: janus_overview
short_description: Read Janus CryptoBOM health and posture overview
description:
  - Fetches C(GET /api/health) and C(GET /api/overview) from a Janus CryptoBOM server.
  - Optionally fails the task when C(readiness_score) is below a threshold (CI gate use).
options:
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
  fail_below_readiness:
    description: Fail when readiness_score is lower than this value (-1 disables).
    type: int
    default: -1
author:
  - Janus CryptoBOM
'''

EXAMPLES = r'''
- name: Check Janus posture readiness
  janus.cryptobom.janus_overview:
    url: https://janus.example.com
    token: "{{ janus_token }}"
    fail_below_readiness: 80
  register: janus
'''

RETURN = r'''
overview:
  description: Posture overview document from GET /api/overview.
  returned: always
  type: dict
health:
  description: Health document from GET /api/health.
  returned: always
  type: dict
'''

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.janus.cryptobom.plugins.module_utils.janus_api import (
    JanusAPIError,
    api_from_module,
    connection_arguments,
)


def main():
    args = connection_arguments()
    args["fail_below_readiness"] = {"type": "int", "default": -1}
    module = AnsibleModule(argument_spec=args, supports_check_mode=True)
    try:
        api = api_from_module(module)
        health = api.health()
        overview = api.get_overview()
    except (JanusAPIError, ValueError) as exc:
        module.fail_json(msg=str(exc), status=getattr(exc, "status", 0), code=getattr(exc, "code", ""))
    threshold = module.params.get("fail_below_readiness", -1)
    score = overview.get("readiness_score")
    if threshold is not None and threshold >= 0:
        if not isinstance(score, (int, float)) or score < threshold:
            module.fail_json(
                msg=f"readiness_score {score} is below threshold {threshold}",
                overview=overview,
                health=health,
                readiness_score=score,
            )
    module.exit_json(changed=False, overview=overview, health=health, readiness_score=score)


if __name__ == "__main__":
    main()
