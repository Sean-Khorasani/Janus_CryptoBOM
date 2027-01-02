# Terraform provider for Janus CryptoBOM

First-party Terraform provider (`janus/janus`) for automating Janus CryptoBOM
posture checks, plugin registry entries and agent groups through the REST API.
The provider is written in Go against `terraform-plugin-sdk/v2` and ships in
this repository at `terraform/provider`.

## Build

```bash
cd terraform/provider
go build -o terraform-provider-janus .
```

For local development, configure Terraform CLI dev overrides pointing at the
directory containing the built binary:

```hcl
# ~/.terraformrc
provider_installation {
  dev_overrides {
    "janus/janus" = "/absolute/path/to/terraform/provider"
  }
  direct {}
}
```

## Provider configuration

```hcl
provider "janus" {
  url    = "https://janus.example.com" # or JANUS_URL
  token  = var.janus_token            # or JANUS_TOKEN (JWT or jn_ API token)
  # Alternatively log in with username/password (+ optional totp_code):
  # username = "automation"
  # password = var.janus_password
  # api_prefix = "/api/v1"            # optional override; origin//api//api/v1 accepted
  # timeout_seconds = 30
}
```

Requests never follow HTTP redirects (bearer tokens are not leaked across
hosts). API errors surface status, code and message in Terraform diagnostics.

## Resources and data sources

| Type | Kind | Operations |
|---|---|---|
| `janus_overview` | data source | Reads `/api/health` + `/api/overview` (assets, findings, readiness score/breakdown/formula, stalled agents, algorithm histogram). |
| `janus_plugin` | resource | Create/update/read/delete tenant plugin registry entries (`/api/fleet/plugins`); matches by `plugin_id` on read and exposes computed `health`, `agents_reporting`, `last_reported_at`; supports `terraform import janus_plugin.cng <plugin_id>`. |
| `janus_agent_group` | resource | Create/update/read/delete tenant agent groups (`/api/fleet/groups`) with static/dynamic selectors, priority, enabled flag and optional config profile; supports `terraform import janus_agent_group.finance <group_id>`. |

## Example

```hcl
terraform {
  required_providers {
    janus = {
      source = "janus/janus"
    }
  }
}

provider "janus" {
  url   = var.janus_url
  token = var.janus_token
}

data "janus_overview" "current" {}

resource "janus_agent_group" "finance_windows" {
  name                    = "Finance Windows"
  priority                = 10
  match_os                = ["Windows"]
  match_business_services = ["Finance"]
  match_tags              = ["production"]
}

resource "janus_plugin" "cng_probe" {
  name            = "cng-probe"
  version         = "1.2.0"
  description     = "Windows CNG probe"
  command         = "/usr/bin/certutil"
  args            = ["-csplist", "-v"]
  timeout_seconds = 45
  max_memory_mb   = 1024
  max_cpu_percent = 75
}

output "readiness_score" {
  value = data.janus_overview.current.readiness_score
}
```

## Tests

Provider unit tests (fake Janus HTTP server; no Terraform CLI required):

```bash
cd terraform/provider
go test -mod=readonly -count=1 ./...
```
