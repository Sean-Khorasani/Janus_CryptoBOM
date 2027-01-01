package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestCLIHelperSubprocess(t *testing.T) {
	if os.Getenv("JANUS_CLI_HELPER_PROCESS") != "1" {
		return
	}
	args := []string{}
	if idx := slicesIndex(os.Args, "--"); idx >= 0 {
		args = os.Args[idx+1:]
	}
	os.Args = append([]string{"janus-server"}, args...)
	if runCLIIfRequested() {
		os.Exit(0)
	}
	// Server mode would be entered: signal that with a distinctive exit code.
	os.Exit(99)
}

func slicesIndex(items []string, want string) int {
	for i, item := range items {
		if item == want {
			return i
		}
	}
	return -1
}

func runServerCLI(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmdArgs := append([]string{"-test.run=TestCLIHelperSubprocess", "--"}, args...)
	cmd := exec.Command(os.Args[0], cmdArgs...)
	cmd.Env = append(os.Environ(), "JANUS_CLI_HELPER_PROCESS=1")
	var outBuf, errBuf strings.Builder
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	code = 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("run CLI helper: %v", err)
		}
	}
	return outBuf.String(), errBuf.String(), code
}

func TestCLIHelpVersionJSONAndUnknownExitCodes(t *testing.T) {
	// No args means server mode (handled=false -> helper exits 99 without starting server).
	stdout, stderr, code := runServerCLI(t)
	if code != 99 {
		t.Fatalf("no args exit code = %d, want 99 (server mode)", code)
	}

	// Help and --version exit 0 without entering server mode.
	for _, flag := range []string{"--help", "-h", "help"} {
		out, _, helpCode := runServerCLI(t, flag)
		if helpCode != 0 || !strings.Contains(out, "Usage:") || !strings.Contains(out, "janus-server version [--json]") {
			t.Fatalf("%s = code %d stdout %q", flag, helpCode, out)
		}
	}
	stdout, _, code = runServerCLI(t, "--version")
	if code != 0 || !strings.HasPrefix(strings.TrimSpace(stdout), "janus-server ") {
		t.Fatalf("--version = code %d stdout %q", code, stdout)
	}

	// JSON version output.
	stdout, stderr, code = runServerCLI(t, "version", "--json")
	if code != 0 {
		t.Fatalf("version --json exit = %d stderr=%q", code, stderr)
	}
	var ver struct {
		Name        string `json:"name"`
		Version     string `json:"version"`
		APIVersion  string `json:"api_version"`
		ProtocolVer string `json:"agent_protocol_version"`
	}
	if err := json.Unmarshal([]byte(stdout), &ver); err != nil {
		t.Fatalf("version --json parse = %v (%s)", err, stdout)
	}
	if ver.Name != "janus-server" || ver.Version == "" || ver.APIVersion == "" || ver.ProtocolVer == "" {
		t.Fatalf("version --json fields = %+v", ver)
	}

	// gen-hmac-key plain hex and JSON outputs.
	stdout, _, code = runServerCLI(t, "gen-hmac-key")
	trimmed := strings.TrimSpace(stdout)
	decoded, decErr := hex.DecodeString(trimmed)
	if code != 0 || decErr != nil || len(decoded) != 32 {
		t.Fatalf("gen-hmac-key = code %d out %q", code, stdout)
	}
	stdout, _, code = runServerCLI(t, "gen-hmac-key", "--json")
	if code != 0 {
		t.Fatalf("gen-hmac-key --json exit = %d", code)
	}
	var keyObj map[string]string
	if err := json.Unmarshal([]byte(stdout), &keyObj); err != nil || len(keyObj["command_signing_key"]) != 64 {
		t.Fatalf("gen-hmac-key --json = %v %s", err, stdout)
	}

	// Unknown flags, unknown subcommands and bad flag combinations exit 2 without booting server.
	for _, args := range [][]string{
		{"--bogus-flag"},
		{"bogus-subcommand"},
		{"--version", "--extra"},
		{"version", "--yaml"},
		{"gen-hmac-key", "unexpected"},
	} {
		_, stderr, code := runServerCLI(t, args...)
		if code != 2 || !strings.Contains(stderr, "Usage:") {
			t.Fatalf("args %v = exit %d stderr %q, want exit 2 with usage", args, code, stderr)
		}
	}
}
