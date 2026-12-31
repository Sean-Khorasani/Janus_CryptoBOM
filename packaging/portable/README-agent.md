# Janus Agent — portable bundle

No package manager required. Copy this bundle to the target host, unpack, set
your values, and run.

## Linux

(macOS is not a supported release target; the portable archive is built for
Windows and Linux.)

```bash
tar xzf janus-agent-*.tar.gz        # or: unzip janus-agent-*.zip
cd janus-agent-*/
$EDITOR janus.env                   # set JANUS_COMMAND_SIGNING_KEY + endpoints
./run.sh                            # renders janus-agent.toml, then runs
```

`./run.sh --once` runs a single scan and exits; `./run.sh check ./path` is the
CI-gate mode.

## Windows

```powershell
Expand-Archive janus-agent-*-windows-*.zip -DestinationPath .
cd janus-agent-*-windows-*
notepad janus.env                   # set JANUS_COMMAND_SIGNING_KEY + endpoints
.\run.ps1
```

### Install as a native Windows service

The agent implements the Service Control Manager dispatcher natively
(`--service`); no wrapper is needed. From an elevated PowerShell session, render
the config once (or edit `janus-agent.toml`), then install. Use **absolute** state
paths in the TOML when running as a service (for example
`cache_path = "C:\\ProgramData\\JanusAgent\\state\\agent.db"`,
`host_uuid_path = "C:\\ProgramData\\JanusAgent\\state\\host-id"`):

```powershell
.\scripts\install-agent-windows-service.ps1 `
  -AgentExe .\bin\janus-agent.exe `
  -ConfigPath .\janus-agent.toml `
  -StateDir "$env:ProgramData\JanusAgent\state" -Start
```

Without overrides the installer expects the binary under
`%ProgramFiles%\Janus CryptoBOM\Agent` and config under
`%ProgramData%\JanusAgent\config`. It restricts `%ProgramData%\JanusAgent` ACLs,
runs as `NT AUTHORITY\LocalService` by default (pass `-ServiceAccount` +
`-ServiceCredential` for a custom account), configures delayed automatic start
and restart-on-failure recovery, and writes rotated JSON logs to
`%ProgramData%\JanusAgent\logs\agent.log`. Re-run the installer to upgrade the
binary in place; remove with `.\scripts\uninstall-agent-windows-service.ps1`
(add `-RemoveData` to also delete config, logs and state).

## How configuration works

`run.sh` / `run.ps1` read **janus.env** and, on first run, render
**janus-agent.toml** from `janus-agent.toml.template`. After that the `.toml`
is the source of truth — edit it directly for anything not exposed in
`janus.env`. Delete the `.toml` to re-render from `janus.env`.

Required: `JANUS_COMMAND_SIGNING_KEY` (32-byte hex, shared with the server —
`openssl rand -hex 32`). The agent will not start without it.

State (SQLite offline queue, host-id, reports, backups) is written under
`JANUS_STATE_DIR` (default `state/`, relative to the bundle).

## Production note

To keep upgrades simple, point the signing key and the agent state at locations
**outside** this bundle folder before going live — set
`JANUS_COMMAND_SIGNING_KEY_FILE` (a file holding the key) and `JANUS_STATE_DIR`
in `janus.env`. Then upgrading is just "unpack the new bundle and run"; your key
and queued data are never touched.
