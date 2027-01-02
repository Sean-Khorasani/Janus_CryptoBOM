terraform {
  required_providers {
    janus = {
      source = "janus/janus"
    }
  }
}

variable "janus_url" {
  type        = string
  description = "Janus CryptoBOM server URL (origin, /api or /api/v1)."
}

variable "janus_token" {
  type        = string
  sensitive   = true
  description = "Bearer JWT or jn_ API token."
}

provider "janus" {
  url   = var.janus_url
  token = var.janus_token
}

data "janus_overview" "current" {}

resource "janus_agent_group" "finance_windows" {
  name                    = "Finance Windows"
  description             = "Finance Windows servers"
  priority                = 10
  enabled                 = true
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
  enabled         = true
}

output "janus_readiness_score" {
  value = data.janus_overview.current.readiness_score
}
