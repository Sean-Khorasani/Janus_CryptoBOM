<#
.SYNOPSIS
  Install or upgrade the Janus CryptoBOM agent as a native Windows service.

.DESCRIPTION
  Registers janus-agent.exe with the Service Control Manager using native
  service mode (`--service`), configures delayed automatic start plus restart
  recovery actions, applies least-privilege ACLs to the data directory, and
  optionally starts the service.

  Default layout:
    binary:      %ProgramFiles%\Janus CryptoBOM\Agent\janus-agent.exe
    config:      %ProgramData%\JanusAgent\config\janus-agent.toml (read-only to service account)
    logs:        %ProgramData%\JanusAgent\logs\agent.log (size-rotated JSON logs)
    state/cache: %ProgramData%\JanusAgent\state

  Use -ServiceCredential for a custom (non-built-in) low-privilege account.
  Re-running the script upgrades in place: the service is stopped, recreated and
  started with the newly supplied binary/config.

.EXAMPLE
  .\install-agent-windows-service.ps1 -Start

.EXAMPLE
  .\install-agent-windows-service.ps1 -AgentExe .\janus-agent.exe -ConfigPath .\janus-agent.toml -Start
#>
[CmdletBinding()]
param(
  [string]$AgentExe = (Join-Path $env:ProgramFiles "Janus CryptoBOM\Agent\janus-agent.exe"),
  [string]$ConfigPath = (Join-Path $env:ProgramData "JanusAgent\config\janus-agent.toml"),
  [string]$LogFile = (Join-Path $env:ProgramData "JanusAgent\logs\agent.log"),
  [string]$StateDir = (Join-Path $env:ProgramData "JanusAgent\state"),
  [string]$ServiceName = "JanusCryptoBOMAgent",
  [string]$DisplayName = "Janus CryptoBOM Agent",
  [string]$ServiceAccount = "NT AUTHORITY\LocalService",
  [System.Management.Automation.PSCredential]$ServiceCredential,
  [switch]$Start
)

$ErrorActionPreference = "Stop"

if (!(Test-Path -LiteralPath $AgentExe)) {
  throw "Agent executable not found: $AgentExe"
}
if (!(Test-Path -LiteralPath $ConfigPath)) {
  throw "Agent config not found: $ConfigPath. Create it from janus-agent.example.toml first."
}

$AgentExe = (Resolve-Path -LiteralPath $AgentExe).Path
$ConfigPath = (Resolve-Path -LiteralPath $ConfigPath).Path
$LogFile = [System.IO.Path]::GetFullPath($LogFile)
$StateDir = [System.IO.Path]::GetFullPath($StateDir)
$DataRoot = Join-Path $env:ProgramData "JanusAgent"
$ConfigDir = Split-Path -Parent $ConfigPath
$LogDir = Split-Path -Parent $LogFile

function Get-AccountSid([string]$Account) {
  switch -Regex ($Account.Trim()) {
    '^(NT AUTHORITY\\(LocalSystem|SYSTEM)|SYSTEM|LocalSystem)$' { return '*S-1-5-18' }
    '^(NT AUTHORITY\\(LocalService|Local Service)|LocalService)$' { return '*S-1-5-19' }
    '^(NT AUTHORITY\\(NetworkService|Network Service)|NetworkService)$' { return '*S-1-5-20' }
    default { return $Account.Trim() }
  }
}

function Test-BuiltInAccount([string]$Account) {
  return $Account.Trim() -match '^(NT AUTHORITY\\(LocalSystem|SYSTEM|LocalService|Local Service|NetworkService|Network Service)|SYSTEM|LocalSystem|LocalService|NetworkService)$'
}

$builtIn = Test-BuiltInAccount $ServiceAccount
if (!$builtIn -and !$ServiceCredential) {
  throw "-ServiceAccount '$ServiceAccount' is a custom account; supply -ServiceCredential (PSCredential)."
}
$effectiveAccount = if ($builtIn) { $ServiceAccount.Trim() } else { $ServiceCredential.UserName }
$accountSid = Get-AccountSid $effectiveAccount

function Set-AdminOnlyAcl([string]$Path, [switch]$Directory) {
  $inherit = if ($Directory) { "(OI)(CI)" } else { "" }
  & icacls.exe $Path /inheritance:r /grant:r "*S-1-5-18:${inherit}(F)" "*S-1-5-32-544:${inherit}(F)" | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "icacls failed on $Path" }
}

function Add-AccountAcl([string]$Path, [string]$Rights, [switch]$Directory) {
  $inherit = if ($Directory) { "(OI)(CI)" } else { "" }
  & icacls.exe $Path /grant:r "${accountSid}:${inherit}(${Rights})" | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "icacls failed on $Path" }
}

# Lock down the ProgramData tree, then grant the service account only what it needs:
# modify on logs/state, read-only on config.
if (!(Test-Path -LiteralPath $DataRoot)) {
  New-Item -ItemType Directory -Force -Path $DataRoot | Out-Null
}
Set-AdminOnlyAcl $DataRoot -Directory
foreach ($dir in @($LogDir, $StateDir)) {
  if (!(Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
}
if (!(Test-Path -LiteralPath $ConfigDir)) {
  New-Item -ItemType Directory -Force -Path $ConfigDir | Out-Null
}
if ($ConfigDir.StartsWith($DataRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
  Set-AdminOnlyAcl $ConfigDir -Directory
  Add-AccountAcl $ConfigDir "R" -Directory
} elseif ($StateDir.StartsWith($DataRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
  Set-AdminOnlyAcl $StateDir -Directory
}
if ($LogDir.StartsWith($DataRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
  Set-AdminOnlyAcl $LogDir -Directory
  Add-AccountAcl $LogDir "M" -Directory
}
if ($StateDir.StartsWith($DataRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
  Set-AdminOnlyAcl $StateDir -Directory
  Add-AccountAcl $StateDir "M" -Directory
}
# Config file is readable by the service account but not writable by it.
Set-AdminOnlyAcl $ConfigPath
Add-AccountAcl $ConfigPath "R"
# The service account must be able to read/execute the installed agent binary even
# when the operator placed it outside world-readable Program Files.
Add-AccountAcl $AgentExe "RX"

$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
  if ($existing.Status -ne "Stopped") {
    Stop-Service -Name $ServiceName -Force
    (Get-Service -Name $ServiceName).WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
  }
  & sc.exe delete $ServiceName | Out-Null
  Start-Sleep -Seconds 2
}

$binPath = "`"$AgentExe`" --service --config `"$ConfigPath`" --log-file `"$LogFile`""
& sc.exe create $ServiceName binPath= $binPath start= delayed-auto DisplayName= $DisplayName | Out-Null
if ($LASTEXITCODE -ne 0) { throw "sc.exe create failed for $ServiceName" }
& sc.exe description $ServiceName "Janus CryptoBOM endpoint agent for Windows cryptographic posture and PQC migration telemetry." | Out-Null

if ($builtIn) {
  & sc.exe config $ServiceName obj= "$effectiveAccount" password= "" | Out-Null
} else {
  $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($ServiceCredential.Password)
  try {
    $plain = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
    & sc.exe config $ServiceName obj= "$effectiveAccount" password= "$plain" | Out-Null
  } finally {
    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    if ($plain) { $plain = $null }
  }
}
if ($LASTEXITCODE -ne 0) { throw "sc.exe config failed for service account $effectiveAccount" }

# Restart on failure: 5s, 15s, 60s; reset failure counter after 24h.
& sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/15000/restart/60000 | Out-Null
if ($LASTEXITCODE -ne 0) { throw "sc.exe failure recovery configuration failed" }
& sc.exe failureflag $ServiceName 1 | Out-Null

if ($Start) {
  try {
    Start-Service -Name $ServiceName -ErrorAction Stop
    (Get-Service -Name $ServiceName).WaitForStatus("Running", [TimeSpan]::FromSeconds(30))
  } catch {
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    $status = if ($svc) { $svc.Status } else { "missing" }
    $logTail = ""
    if (Test-Path -LiteralPath $LogFile) {
      $logTail = (Get-Content -LiteralPath $LogFile -Tail 10 -ErrorAction SilentlyContinue) -join " | "
    }
    $query = (& sc.exe queryex $ServiceName 2>&1 | Out-String).Trim()
    throw "Service $ServiceName did not start (status=$status). Verify $effectiveAccount can read/execute '$AgentExe' and read '$ConfigPath', and can write '$LogDir' and '$StateDir'. Log tail: $logTail. SCM: $query. $($_.Exception.Message)"
  }
}

Get-Service -Name $ServiceName | Format-Table -AutoSize Name, Status, StartType, DisplayName
Write-Host "Config: $ConfigPath"
Write-Host "Log:    $LogFile (rotates at 10 MiB to $LogFile.1)"
Write-Host "State:  $StateDir"