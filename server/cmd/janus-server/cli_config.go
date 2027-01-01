package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/version"
)

type configValidationSummary struct {
	OK            bool   `json:"ok"`
	Version       string `json:"version"`
	ConfigFile    bool   `json:"config_file_configured"`
	AgentAuthMode string `json:"agent_auth_mode"`
	DisableAuth   bool   `json:"disable_auth"`
	RequireTLS    bool   `json:"require_tls"`
	RequireMTLS   bool   `json:"require_mtls"`
	HTTPSEnabled  bool   `json:"https_enabled"`
	LLMConfigured bool   `json:"llm_configured"`
	Error         string `json:"error,omitempty"`
}

func summarizeValidatedConfig(cfg config.Config) configValidationSummary {
	return configValidationSummary{
		OK:            true,
		Version:       version.Full(),
		ConfigFile:    strings.TrimSpace(os.Getenv("JANUS_CONFIG_FILE")) != "",
		AgentAuthMode: cfg.AgentAuthMode,
		DisableAuth:   cfg.DisableAuth,
		RequireTLS:    cfg.RequireTLS,
		RequireMTLS:   cfg.RequireMTLS,
		HTTPSEnabled:  cfg.TLSCertFile != "" && cfg.TLSKeyFile != "",
		LLMConfigured: cfg.LLM.BaseURL != "" && cfg.LLM.APIKey() != "",
	}
}

// validateServerConfig runs config.FromEnv() with panic recovery so the CLI can
// report configuration errors as an exit status instead of crashing the process.
func validateServerConfig() (cfg config.Config, err error) {
	defer func() {
		if r := recover(); r != nil {
			switch v := r.(type) {
			case error:
				err = v
			default:
				err = fmt.Errorf("%v", v)
			}
		}
	}()
	cfg = config.FromEnv()
	return cfg, nil
}

func runConfigCLI(args []string) {
	if len(args) == 0 || args[0] != "validate" {
		fmt.Fprintln(os.Stderr, "usage: janus-server config validate [--json]")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("config validate", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	jsonOut := fs.Bool("json", false, "print a machine-readable JSON summary")
	if err := fs.Parse(args[1:]); err != nil {
		os.Exit(2)
	}
	cfg, err := validateServerConfig()
	if err != nil {
		if *jsonOut {
			data, _ := json.Marshal(configValidationSummary{OK: false, Version: version.Full(), Error: err.Error()})
			fmt.Println(string(data))
		} else {
			fmt.Fprintln(os.Stderr, "configuration invalid:", err)
		}
		os.Exit(1)
	}
	summary := summarizeValidatedConfig(cfg)
	if *jsonOut {
		data, _ := json.Marshal(summary)
		fmt.Println(string(data))
		return
	}
	fmt.Printf("configuration valid (agent_auth_mode=%s llm_configured=%t require_tls=%t require_mtls=%t https=%t)\n",
		summary.AgentAuthMode, summary.LLMConfigured, summary.RequireTLS, summary.RequireMTLS, summary.HTTPSEnabled)
}
