package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/janus-cbom/janus/server/internal/version"
)

const cliUsage = `Usage:
  janus-server [--version|--help]
  janus-server version [--json]
  janus-server config validate [--json]
  janus-server gen-hmac-key [--json]
  janus-server hsm <info|keygen|list|pubkey|rm> ...
  janus-server agent <enroll|revoke|disable|activate|list|token|bulk-enroll|rotate> ...
  janus-server pki <init|command-ca|...> ...

Start the server with no arguments. Configuration is read from the environment
and optional JANUS_CONFIG_FILE (see server/janus-server.env.example).`

// runCLIIfRequested handles admin CLI subcommands before server startup.
// Returns true when it handled a subcommand and the server must not start.
// Unrecognized flags or subcommands exit with status 2 instead of silently
// booting a server.
func runCLIIfRequested() bool {
	return runCLIArgs(os.Args[1:], os.Stdout, os.Stderr)
}

func runCLIArgs(args []string, stdout, stderr io.Writer) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "--version", "-version":
		if len(args) > 1 {
			fmt.Fprintf(stderr, "janus-server: unexpected arguments after %s\n%s\n", args[0], cliUsage)
			os.Exit(2)
		}
		fmt.Fprintf(stdout, "janus-server %s\n", version.Full())
		return true
	case "version":
		jsonOut, ok := parseOptionalJSONFlag(args[1:])
		if !ok {
			fmt.Fprintf(stderr, "janus-server: invalid arguments for version\n%s\n", cliUsage)
			os.Exit(2)
		}
		if jsonOut {
			_ = json.NewEncoder(stdout).Encode(map[string]string{
				"name":                   "janus-server",
				"version":                version.Full(),
				"api_version":            version.APIVersion,
				"agent_protocol_version": version.AgentProtocolVersion,
			})
		} else {
			fmt.Fprintf(stdout, "janus-server %s\n", version.Full())
		}
		return true
	case "--help", "-h", "help":
		if len(args) > 1 {
			fmt.Fprintf(stderr, "janus-server: unexpected arguments after %s\n%s\n", args[0], cliUsage)
			os.Exit(2)
		}
		fmt.Fprintln(stdout, cliUsage)
		return true
	case "config":
		runConfigCLI(args[1:])
		return true
	case "gen-hmac-key":
		jsonOut, ok := parseOptionalJSONFlag(args[1:])
		if !ok {
			fmt.Fprintf(stderr, "janus-server: invalid arguments for gen-hmac-key\n%s\n", cliUsage)
			os.Exit(2)
		}
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			fmt.Fprintln(stderr, "gen-hmac-key:", err)
			os.Exit(1)
		}
		hexKey := hex.EncodeToString(b)
		if jsonOut {
			_ = json.NewEncoder(stdout).Encode(map[string]string{"command_signing_key": hexKey})
		} else {
			fmt.Fprintln(stdout, hexKey)
		}
		return true
	case "hsm":
		runHSMCLI(args[1:]) // platform-specific (cgo vs stub)
		return true
	case "agent":
		runAgentCLI(args[1:]) // per-agent identity management (WP-029 P1)
		return true
	case "pki":
		runPKICLI(args[1:]) // Root CA + server cert for one-way TLS (WP-029 P2)
		return true
	default:
		fmt.Fprintf(stderr, "janus-server: unknown subcommand or flag %q\n\n%s\n", args[0], cliUsage)
		os.Exit(2)
		return true
	}
}

func parseOptionalJSONFlag(args []string) (jsonOut, ok bool) {
	if len(args) == 0 {
		return false, true
	}
	if len(args) == 1 && (args[0] == "--json" || args[0] == "-json") {
		return true, true
	}
	return false, false
}
