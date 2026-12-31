<#
.SYNOPSIS
  Stop and uninstall the Janus CryptoBOM Windows service.

.DESCRIPTION
  Removes the service registration. By default configuration, logs and state
  under %ProgramData%\JanusAgent are preserved; pass -RemoveData to delete them.
#>
[CmdletBinding()]
param(
  [string]$ServiceName = "JanusCryptoBOMAgent",
  [string]$DataRoot = (Join-Path $env:ProgramData "JanusAgent"),
  [switch]$RemoveData
)

$ErrorActionPreference = "Stop"

$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if (!$existing) {
  Write-Host "Service $ServiceName is not installed."
} else {
  if ($existing.Status -ne "Stopped") {
    Stop-Service -Name $ServiceName -Force
    try {
      (Get-Service -Name $ServiceName).WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
    } catch {
      Write-Warning "Service $ServiceName did not report Stopped within 30s."
    }
  }
  & sc.exe delete $ServiceName | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "sc.exe delete failed for $ServiceName" }
  Write-Host "Service $ServiceName removed."
}

if ($RemoveData) {
  if (Test-Path -LiteralPath $DataRoot) {
    Remove-Item -LiteralPath $DataRoot -Recurse -Force
    Write-Host "Removed data directory $DataRoot."
  } else {
    Write-Host "Data directory $DataRoot not present."
  }
} else {
  Write-Host "Preserved $DataRoot (use -RemoveData to delete config, logs and state)."
}