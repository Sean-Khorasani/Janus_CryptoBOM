# Verify native Windows service install -> start -> health/logs -> upgrade -> stop -> uninstall.
# Requires an elevated PowerShell session (GitHub-hosted Windows runners are elevated).
[CmdletBinding()]
param(
  [string]$Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path,
  [string]$AgentExe = "",
  [string]$ServiceName = "JanusCryptoBOMAgent"
)

$ErrorActionPreference = "Stop"

function Fail([string]$Message) {
  Write-Error "verify-windows-service: $Message"
  exit 1
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Fail "requires an elevated PowerShell session (Administrator)"
}

$sourceExe = if ($AgentExe) { $AgentExe } else { Join-Path $Root "bin\janus-agent.exe" }
if (!(Test-Path -LiteralPath $sourceExe)) { Fail "agent binary not found: $sourceExe (build the agent or pass -AgentExe)" }
# Install under the canonical Program Files location so the least-privilege
# service account can read/execute the binary through inherited ACLs.
$installDir = Join-Path $env:ProgramFiles "Janus CryptoBOM\Agent"
New-Item -ItemType Directory -Force -Path $installDir | Out-Null
$exe = Join-Path $installDir "janus-agent.exe"
Copy-Item -Force -LiteralPath $sourceExe -Destination $exe

$dataRoot = Join-Path $env:ProgramData "JanusAgent"
$configDir = Join-Path $dataRoot "config"
$config = Join-Path $configDir "janus-agent.toml"
$stateDir = Join-Path $dataRoot "state"
$logFile = Join-Path $dataRoot "logs\agent.log"
$scanDir = Join-Path $env:ProgramData "JanusAgentCiScan"
$installScript = Join-Path $Root "scripts\install-agent-windows-service.ps1"
$uninstallScript = Join-Path $Root "scripts\uninstall-agent-windows-service.ps1"

if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
  Fail "service $ServiceName already exists; refusing to overwrite an existing installation"
}

try {
  New-Item -ItemType Directory -Force -Path $configDir, $stateDir, $scanDir | Out-Null
  New-Item -ItemType Directory -Force -Path (Split-Path -Parent $logFile) | Out-Null
  & icacls.exe $scanDir /grant:r "*S-1-5-19:(OI)(CI)(RX)" | Out-Null
  if ($LASTEXITCODE -ne 0) { Fail "icacls failed to grant the service account read access to $scanDir" }
  Set-Content -Path (Join-Path $scanDir "main.go") -Value "package main`nfunc main() {}"
  # TOML basic strings require escaped backslashes; escape the complete paths
  # (including filename suffixes) so no single backslash remains.
  $scanRootToml = $scanDir.Replace('\', '\\')
  $cachePathToml = (Join-Path $stateDir "agent.sqlite3").Replace('\', '\\')
  $hostIdPathToml = (Join-Path $stateDir "host-id").Replace('\', '\\')
  $backupDirToml = (Join-Path $stateDir "backups").Replace('\', '\\')
  $configBody = @"
controller_endpoint = "http://127.0.0.1:29443"
http_controller_endpoint = "http://127.0.0.1:28081"
execution_mode = "passive"
cache_path = "$cachePathToml"
host_uuid_path = "$hostIdPathToml"
report_path = ""
sarif_path = ""
scan_interval_seconds = 900
max_file_bytes = 2097152
max_binary_bytes = 16777216
command_signing_key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
scan_roots = ["$scanRootToml"]
exclude_dirs = [".git", "node_modules", "target"]
network_targets = []

[active]
allowed_services = []
allowed_config_roots = []
backup_dir = "$backupDirToml"
"@
  Set-Content -Path $config -Value $configBody -Encoding UTF8

  & $installScript -AgentExe $exe -ConfigPath $config -LogFile $logFile -StateDir $stateDir -ServiceName $ServiceName -Start
  $svc = Get-Service -Name $ServiceName
  if ($svc.Status -ne "Running") { Fail "service did not reach Running (status=$($svc.Status))" }

  # Give the service a few seconds to start its daemon, write logs, and register host-id.
  $deadline = (Get-Date).AddSeconds(20)
  do {
    Start-Sleep -Milliseconds 500
    $running = (Get-Service -Name $ServiceName).Status -eq "Running"
    $hasLog = (Test-Path -LiteralPath $logFile) -and (Get-Item -LiteralPath $logFile).Length -gt 0
    $hasHostId = Test-Path -LiteralPath (Join-Path $stateDir "host-id")
  } while ((Get-Date) -lt $deadline -and !($running -and $hasLog -and $hasHostId))
  if ((Get-Service -Name $ServiceName).Status -ne "Running") { Fail "service exited after start" }
  if (!(Test-Path -LiteralPath (Join-Path $stateDir "host-id"))) { Fail "agent did not create host-id under state dir" }
  if (!(Test-Path -LiteralPath $logFile)) { Fail "agent did not create service log file" }
  $logLines = Get-Content -LiteralPath $logFile
  if (!($logLines | Where-Object { $_ -match '"service":"janus-agent"' })) {
    Fail "service log is not structured agent JSON"
  }
  $hostIdBefore = Get-Content -LiteralPath (Join-Path $stateDir "host-id") -Raw

  # Upgrade/repair: re-run installer with the same binary and config; state must survive.
  & $installScript -AgentExe $exe -ConfigPath $config -LogFile $logFile -StateDir $stateDir -ServiceName $ServiceName -Start
  if ((Get-Service -Name $ServiceName).Status -ne "Running") { Fail "service not Running after upgrade" }
  if ((Get-Content -LiteralPath (Join-Path $stateDir "host-id") -Raw) -ne $hostIdBefore) {
    Fail "host-id changed across upgrade"
  }

  Stop-Service -Name $ServiceName -Force
  (Get-Service -Name $ServiceName).WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))

  # Uninstall preserving data, then remove data.
  & $uninstallScript -ServiceName $ServiceName
  if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) { Fail "service still registered after uninstall" }
  if (!(Test-Path -LiteralPath $config)) { Fail "uninstall without -RemoveData deleted config" }
  if (!(Test-Path -LiteralPath $logFile)) { Fail "uninstall without -RemoveData deleted logs" }

  & $uninstallScript -ServiceName $ServiceName -RemoveData
  if (Test-Path -LiteralPath $dataRoot) { Fail "-RemoveData did not delete ProgramData data root" }

  Write-Output "verify-windows-service: PASS (install/start/log/upgrade/stop/uninstall/remove-data)"
} finally {
  try {
    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
      Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
      & sc.exe delete $ServiceName | Out-Null
    }
    if (Test-Path -LiteralPath $dataRoot) {
      Remove-Item -LiteralPath $dataRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $scanDir) {
      Remove-Item -LiteralPath $scanDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $installDir) {
      Remove-Item -LiteralPath $installDir -Recurse -Force -ErrorAction SilentlyContinue
    }
  } catch {}
}