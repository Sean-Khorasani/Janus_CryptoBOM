#!/usr/bin/python
# -*- coding: utf-8 -*-

DOCUMENTATION = r'''
---
module: janus_finding_status
short_description: Update a Janus CryptoBOM finding lifecycle status
description:
  - Calls C(PUT /api/findings/{finding_id}/status) with the requested status.
  - Supports check mode (reports the planned update without calling the API).
options:
  finding_id:
    description: Finding identifier.
    type: str
    required: true
  status:
    description: Desired finding status.
    type: str
    required: true
    choices: [open, accepted_risk, false_positive, remediated]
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
- name: Mark finding remediated
  janus.cryptobom.janus_finding_status:
    url: https://janus.example.com
    token: "{{ janus_token }}"
    finding_id: finding-1
    status: remediated
'''

RETURN = r'''
finding:
  description: API response for the updated finding status.
  returned: when not in check mode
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
    args.update(
        {
            "finding_id": {"type": "str", "required": True},
            "status": {
                "type": "str",
                "required": True,
                "choices": ["open", "accepted_risk", "false_positive", "remediated"],
            },
        }
    )
    module = AnsibleModule(argument_spec=args, supports_check_mode=True)
    finding_id = module.params["finding_id"].strip()
    status = module.params["status"]
    if not finding_id:
        module.fail_json(msg="finding_id must be non-empty")
    if module.check_mode:
        module.exit_json(changed=True, finding_id=finding_id, status=status, check_mode=True)
    try:
        api = api_from_module(module)
        result = api.update_finding_status(finding_id, status)
    except (JanusAPIError, ValueError) as exc:
        module.fail_json(msg=str(exc), status=getattr(exc, "status", 0), code=getattr(exc, "code", ""))
    module.exit_json(changed=True, finding_id=finding_id, status=status, finding=result)


if __name__ == "__main__":
    main()
