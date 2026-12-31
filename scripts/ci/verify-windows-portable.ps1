# Verify the Windows portable agent bundle end-to-end:
# build bundle -> extract -> inspect scripts/config -> run agent --version/--help/check.
# Usage: pwsh -File scripts/ci/verify-windows-portable.ps1 [-AgentExe path\to\janus-agent.exe]
[CmdletBinding()]
param(
  [string]$Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path,
  [string]$AgentExe = ""
)

$ErrorActionPreference = "Stop"

function Fail([string]$Message) {
  Write-Error "verify-windows-portable: $Message"
  exit 1
}

if ($AgentExe) {
  if (!(Test-Path -LiteralPath $AgentExe)) { Fail "agent binary not found: $AgentExe" }
  New-Item -ItemType Directory -Force -Path (Join-Path $Root "bin") | Out-Null
  Copy-Item -Force -LiteralPath $AgentExe -Destination (Join-Path $Root "bin\janus-agent.exe")
}
$exe = Join-Path $Root "bin\janus-agent.exe"
if (!(Test-Path -LiteralPath $exe)) {
  Fail "bin\janus-agent.exe missing; build the agent or pass -AgentExe"
}

# Parse both service lifecycle scripts so syntax regressions fail before packaging.
$parseErrors = $null
foreach ($script in @("install-agent-windows-service.ps1", "uninstall-agent-windows-service.ps1")) {
  $path = Join-Path $Root "scripts\$script"
  [void][System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$parseErrors)
  if ($parseErrors -and $parseErrors.Count -gt 0) {
    Fail "$script has parse errors: $($parseErrors[0].Message)"
  }
}

$global:LASTEXITCODE = 0
& (Join-Path $Root "packaging\windows\build-portable-agent.ps1") -Root $Root
if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) { Fail "build-portable-agent.ps1 failed" }

$zip = Get-ChildItem (Join-Path $Root "dist\portable") -Filter "janus-agent-*-windows-x86_64.zip" |
  Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (!$zip) { Fail "portable agent zip was not produced" }
$sums = Join-Path $Root "dist\portable\SHA256SUMS"
if (!(Test-Path -LiteralPath $sums)) { Fail "SHA256SUMS was not produced" }
$expected = (Get-FileHash -Algorithm SHA256 $zip.FullName).Hash.ToLower()
$listed = (Get-Content $sums | Where-Object { $_ -match "  $([regex]::Escape($zip.Name))$" } | Select-Object -First 1)
if (!$listed -or !$listed.StartsWith($expected)) { Fail "SHA256SUMS does not match the produced zip" }

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("janus-portable-verify-" + [guid]::NewGuid())
try {
  Expand-Archive -LiteralPath $zip.FullName -DestinationPath $tmp -Force
  $bundle = Get-ChildItem $tmp -Directory | Select-Object -First 1
  if (!$bundle) { Fail "extracted bundle directory missing" }

  foreach ($required in @(
      "bin\janus-agent.exe", "run.ps1", "janus-agent.toml.template", "janus.env",
      "README.md", "scripts\install-agent-windows-service.ps1", "scripts\uninstall-agent-windows-service.ps1"
    )) {
    if (!(Test-Path -LiteralPath (Join-Path $bundle.FullName $required))) {
      Fail "bundle missing required file: $required"
    }
  }

  $bundledExe = Join-Path $bundle.FullName "bin\janus-agent.exe"
  $versionOut = & $bundledExe --version 2>&1
  if ($LASTEXITCODE -ne 0 -or -not ($versionOut -match "^janus-agent\s+\d+\.\d+\.\d+")) {
    Fail "bundled agent --version failed: $versionOut"
  }
  $helpOut = & $bundledExe --help 2>&1
  if ($LASTEXITCODE -ne 0 -or -not (($helpOut -join "`n") -match "--service")) {
    Fail "bundled agent --help missing --service flag"
  }

  # Offline check scan + file logging smoke test on a tiny source tree.
  $scanDir = Join-Path $tmp "scan"
  New-Item -ItemType Directory -Force -Path $scanDir | Out-Null
  Set-Content -Path (Join-Path $scanDir "main.go") -Value "package main`nfunc main() {}"
  $logFile = Join-Path $tmp "agent.log"
  & $bundledExe --log-file $logFile check $scanDir 2>$null | Out-Null
  if ($LASTEXITCODE -ne 0) { Fail "bundled agent check failed with exit code $LASTEXITCODE" }
  if (!(Test-Path -LiteralPath $logFile)) { Fail "bundled agent did not create --log-file output" }

  # Native service mode must fail cleanly when launched outside the SCM (exit != 0, no hang).
  $serviceOut = & $bundledExe --service --config (Join-Path $tmp "missing.toml") 2>&1
  if ($LASTEXITCODE -eq 0 -or -not (($serviceOut -join "`n") -match "StartServiceCtrlDispatcherW")) {
    Fail "--service outside SCM did not report the expected dispatcher error: $serviceOut"
  }

  Write-Output "verify-windows-portable: PASS ($($zip.Name), version $($versionOut.Trim()))"
} finally {
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}