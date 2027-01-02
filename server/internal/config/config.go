package config

import (
	"fmt"
	"math"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/janus-cbom/janus/server/internal/netguard"
)

// Default configuration values, used when neither an environment variable nor the
// optional config file provides a value. Resolution order is:
//
//	environment variable  >  config file (JANUS_CONFIG_FILE)  >  these constants
const (
	DefaultDatabaseURL              = "postgres://janus:janus@localhost:5432/janus?sslmode=disable"
	DefaultGRPCAddr                 = "127.0.0.1:9443"
	DefaultHTTPAddr                 = "127.0.0.1:8080"
	DefaultUIDir                    = ""
	DefaultCORSOrigin               = "http://localhost:5173"
	DefaultLogLevel                 = "info"
	DefaultDBMaxConns               = 25
	DefaultDBMinConns               = 5
	DefaultDBMaxConnLifetime        = 30 * time.Minute
	DefaultDBMaxConnIdleTime        = 5 * time.Minute
	DefaultDBStatementTimeoutMs     = 30000
	DefaultAgentStallSeconds        = 300
	DefaultCertAlertInterval        = 12 * time.Hour
	DefaultExportWorkerInterval     = 2 * time.Second
	DefaultLLMBatchWorkerInterval   = 2 * time.Second
	DefaultLLMBatchTTL              = 7 * 24 * time.Hour
	DefaultWebhookWorkerInterval    = 2 * time.Second
	DefaultWebhookRetryBase         = 5 * time.Second
	DefaultReportWorkerInterval     = 60 * time.Second
	DefaultPolicyScheduleInterval   = 15 * time.Second
	DefaultAgentlessWorkerInterval  = 5 * time.Second
	DefaultCrisisVerifyInterval     = 5 * time.Minute
	DefaultCrisisTriggerInterval    = 1 * time.Minute
	DefaultCaseSLAInterval          = 5 * time.Minute
	DefaultCaseTicketSyncInterval   = 5 * time.Minute
	DefaultGRPCMaxRecvBytes         = 32 * 1024 * 1024
	DefaultGRPCMaxConcurrentStreams = 256
	DefaultGRPCMaxConnectionIdle    = 15 * time.Minute
	DefaultGRPCMaxConnectionAge     = 1 * time.Hour
	DefaultGracefulShutdownSeconds  = 30
	// DefaultAPIRateLimitPerMin caps requests per client IP per minute across the whole
	// REST API (OPS-002). Generous so normal dashboard polling/WS-fallback is unaffected;
	// set JANUS_API_RATE_LIMIT_PER_MIN=0 to disable. Auth endpoints keep a stricter 20/min.
	DefaultAPIRateLimitPerMin = 600
	// DefaultTenantMaxInflight / DefaultUserMaxInflight cap simultaneous in-flight
	// HTTP requests per tenant and per user (JT-027); 0 disables. Protects server
	// goroutines and the DB pool from one tenant's burst of slow/wedged requests.
	DefaultTenantMaxInflight      = 256
	DefaultUserMaxInflight        = 64
	DefaultAgentAuthMode          = "shared"
	DefaultAgentAuthWindowSeconds = 300
	// DefaultTenant is the tenant a login (and pre-existing data) belongs to when no
	// per-role tenant is configured (WP-020 multi-tenancy, row-level).
	DefaultTenant              = "default"
	DefaultLLMAPIKeyEnv        = "JANUS_LLM_API_KEY"
	DefaultLLMModelAnalysis    = "gpt-4o-mini"
	DefaultLLMModelRemediation = "gpt-4o"
	DefaultLLMTimeoutSeconds   = 30
	DefaultLLMMaxRetries       = 2
	DefaultLLMMaxConcurrent    = 4
	DefaultLLMCapabilityMode   = "analysis_only"
	// Command-signing scheme defaults (consumed in cmd/janus-server/main.go via the
	// config resolver so JANUS_CONFIG_FILE covers them too).
	DefaultCommandSigScheme   = "hmac"
	DefaultCommandSigAlg      = "ML-DSA-65"
	DefaultCommandSigKeyLabel = "janus-command-mldsa"
)

// LLMConfig holds server-side LLM provider configuration.
// The API key is never stored as a value — only a file path or env var name is kept.
type LLMConfig struct {
	Enabled                 bool
	BaseURL                 string  // JANUS_LLM_BASE_URL, validated as https:// or http://localhost
	APIKeyEnv               string  // JANUS_LLM_API_KEY_ENV: name of env var holding the actual key
	APIKeyFile              string  // JANUS_LLM_API_KEY_FILE: path to file containing the key (takes precedence)
	APIKeyValue             string  // In-memory resolved key (per-tenant config); never persisted or logged
	ModelAnalysis           string  // JANUS_LLM_MODEL_ANALYSIS
	ModelRemediation        string  // JANUS_LLM_MODEL_REMEDIATION
	TimeoutSeconds          int     // JANUS_LLM_TIMEOUT_SECONDS
	MaxRetries              int     // JANUS_LLM_MAX_RETRIES
	MaxConcurrent           int     // JANUS_LLM_MAX_CONCURRENT
	CapabilityMode          string  // JANUS_LLM_CAPABILITY_MODE: "disabled" | "analysis_only" | "suggest_remediation"
	MaxTokensPerRequest     int     // JANUS_LLM_MAX_TOKENS_PER_REQUEST: per-call output token cap (0 = no limit)
	MaxRequestsPerMinute    int     // JANUS_LLM_MAX_REQUESTS_PER_MINUTE: rate limit guard (0 = no limit)
	MaxTokensPerDay         int     // JANUS_LLM_MAX_TOKENS_PER_DAY: per-tenant daily token budget (0 = no limit)
	MaxTokensPerUserPerDay  int     // JANUS_LLM_MAX_TOKENS_PER_USER_PER_DAY: per-user daily token budget (0 = no limit)
	InputCostPerMillionUSD  float64 // JANUS_LLM_INPUT_COST_PER_MILLION_USD: provider input token price for cost budgets
	OutputCostPerMillionUSD float64 // JANUS_LLM_OUTPUT_COST_PER_MILLION_USD: provider output token price for cost budgets
	MaxCostUSDPerDay        float64 // JANUS_LLM_MAX_COST_USD_PER_DAY: per-tenant daily USD budget (0 = no limit)
	MaxCostUSDPerUserPerDay float64 // JANUS_LLM_MAX_COST_USD_PER_USER_PER_DAY: per-creator daily USD budget (0 = no limit)
	AirGapped               bool    // JANUS_LLM_AIR_GAPPED: restrict provider calls to loopback/private/link-local addresses
	ProviderRegion          string  // JANUS_LLM_PROVIDER_REGION: operator-declared provider region for residency checks
	TenantID                string  // internal: tenant scope for quota attribution (not read from env)
}

// APIKey resolves the LLM API key at call time from an in-memory override,
// a file, or an env var. Returns empty string if not configured.
func (c *LLMConfig) APIKey() string {
	if c.APIKeyValue != "" {
		return c.APIKeyValue
	}
	if c.APIKeyFile != "" {
		raw, err := os.ReadFile(c.APIKeyFile)
		if err != nil {
			return ""
		}
		return strings.TrimRight(string(raw), "\r\n")
	}
	if c.APIKeyEnv != "" {
		return os.Getenv(c.APIKeyEnv)
	}
	return ""
}

// validateLLMBaseURL checks that the URL is safe to use as an LLM provider endpoint.
// Requires https:// scheme, or http://localhost / http://127. for dev.
// Rejects private ranges and known metadata endpoints.
func validateLLMBaseURL(rawURL string) error {
	if rawURL == "" {
		return fmt.Errorf("JANUS_LLM_BASE_URL must not be empty")
	}
	if err := netguard.ValidateURL(rawURL); err != nil {
		return fmt.Errorf("JANUS_LLM_BASE_URL: %w", err)
	}
	return nil
}

type Config struct {
	DatabaseURL string
	GRPCAddr    string
	HTTPAddr    string
	// UIDir optionally points at a built dashboard bundle (index.html + assets).
	// When set, the HTTP server serves the SPA for non-/api GET requests so the
	// server can run standalone without a separate static file server.
	UIDir             string
	TLSCertFile       string
	TLSKeyFile        string
	ClientCAFile      string
	CommandSigningKey []byte
	// JWTSecret signs dashboard session tokens (AUTH-03). It is separated from
	// CommandSigningKey so a leaked session secret cannot forge migration commands and
	// vice-versa. Defaults to CommandSigningKey when JANUS_JWT_SECRET is unset.
	JWTSecret []byte
	// RequireTLS/RequireMTLS fail startup if gRPC TLS / client-cert verification is not
	// configured (AUTH-01) — production profiles set these so a misconfigured deploy
	// cannot silently fall back to plaintext / unauthenticated agents.
	RequireTLS               bool
	RequireMTLS              bool
	AllowInsecureGRPC        bool
	DisableAuth              bool
	CORSOrigin               string
	DBMaxConns               int
	DBMinConns               int
	DBMaxConnLifetime        time.Duration
	DBMaxConnIdleTime        time.Duration
	DBStatementTimeoutMs     int
	LogLevel                 string
	AgentStallSeconds        int
	GRPCMaxRecvBytes         int
	GRPCMaxConcurrentStreams int
	GRPCMaxConnectionIdle    time.Duration
	GRPCMaxConnectionAge     time.Duration
	// GracefulShutdownSeconds bounds how long the server waits for in-flight
	// HTTP requests, gRPC telemetry streams, and pending webhook dispatches to
	// drain on SIGTERM/SIGINT before forcing exit (OPS-001).
	GracefulShutdownSeconds int
	// APIRateLimitPerMin caps requests per client IP per minute across the REST API
	// (OPS-002). 0 disables the global limiter; auth endpoints keep their own stricter cap.
	APIRateLimitPerMin int
	// TenantMaxInflight caps concurrent in-flight HTTP requests per tenant
	// (JANUS_TENANT_MAX_INFLIGHT, default 256; 0 disables). /api/ws is exempt.
	TenantMaxInflight int
	// UserMaxInflight caps concurrent in-flight HTTP requests per user within a
	// tenant (JANUS_USER_MAX_INFLIGHT, default 64; 0 disables).
	UserMaxInflight int
	// TrustedProxies holds normalized CIDR strings for reverse proxies whose
	// X-Forwarded-For chain is trusted to resolve the real client IP for rate
	// limiting and login audit records (JT-059). Empty means never trust XFF.
	TrustedProxies []string
	// MetricsAddr, when set, serves /metrics on a dedicated listener (OPS-006) in
	// addition to the main HTTP server, so scraping can be isolated from the API.
	MetricsAddr string
	// MetricsToken, when set, requires scrapers to present it as a bearer token on
	// /metrics. Empty (default) keeps /metrics open for backward compatibility, so
	// deployments that expose the port publicly should set it (SEC).
	MetricsToken string
	// OTLPEndpoint, when set (for example http://otel-collector:4318/v1/traces),
	// enables OTLP/HTTP JSON trace export. Empty disables tracing (default).
	OTLPEndpoint string
	// TraceSampleRatio clamps 0..1 for root spans (default 1.0 = sample all).
	TraceSampleRatio float64
	// CertAlertInterval controls how often the background worker scans TLS
	// certificates for expiry alerts (JANUS_CERT_ALERT_INTERVAL; <=0 disables).
	CertAlertInterval time.Duration
	// ExportWorkerInterval controls how often the background worker polls for
	// pending async export jobs (JANUS_EXPORT_WORKER_INTERVAL; <=0 disables).
	ExportWorkerInterval time.Duration
	// LLMBatchWorkerInterval controls how often the durable LLM batch worker
	// polls for queued batch items (JANUS_LLM_BATCH_WORKER_INTERVAL; <=0 disables).
	LLMBatchWorkerInterval time.Duration
	// LLMBatchTTL is how long durable LLM batch metadata/items are retained
	// before pruning (JANUS_LLM_BATCH_TTL; default 7 days).
	LLMBatchTTL time.Duration
	// WebhookWorkerInterval controls how often the durable signed webhook
	// worker claims due deliveries (JANUS_WEBHOOK_WORKER_INTERVAL; <=0 disables).
	WebhookWorkerInterval time.Duration
	// WebhookRetryBase is the base delay for exponential webhook retry backoff
	// (JANUS_WEBHOOK_RETRY_BASE; default 5s).
	WebhookRetryBase time.Duration
	// ReportWorkerInterval controls how often the scheduled-report worker
	// claims due tenant report schedules (JANUS_REPORT_WORKER_INTERVAL; <=0
	// disables automatic delivery; manual run still works).
	ReportWorkerInterval time.Duration
	// PolicyScheduleWorkerInterval controls how often due scheduled tenant
	// policy activations are applied (JANUS_POLICY_SCHEDULE_WORKER_INTERVAL; <=0 disables).
	PolicyScheduleWorkerInterval time.Duration
	// AgentlessWorkerInterval controls how often due agentless scan schedules
	// are enqueued and queued agentless jobs are executed
	// (JANUS_AGENTLESS_WORKER_INTERVAL; <=0 disables).
	AgentlessWorkerInterval time.Duration
	// CrisisVerifyInterval controls background re-verification of open crisis
	// plans whose actions have not been verified within the interval
	// (JANUS_CRISIS_VERIFY_INTERVAL; <=0 disables).
	CrisisVerifyInterval time.Duration
	// CrisisTriggerInterval controls how often automatic crisis containment
	// trigger rules are evaluated against tenant exposure
	// (JANUS_CRISIS_TRIGGER_INTERVAL; <=0 disables).
	CrisisTriggerInterval time.Duration
	// CaseSLAInterval controls how often overdue open SOC cases are claimed
	// and escalated through tenant notification routes
	// (JANUS_CASE_SLA_INTERVAL; <=0 disables).
	CaseSLAInterval time.Duration
	// CaseTicketSyncInterval controls how often linked Jira/ServiceNow tickets
	// are refreshed by the background sync worker
	// (JANUS_CASE_TICKET_SYNC_INTERVAL; <=0 disables).
	CaseTicketSyncInterval time.Duration
	// AgentUpdateDir optionally holds signed-update artifacts named
	// janus-agent-<linux|windows>-<amd64|arm64>[.exe]; its hashes/sizes are
	// advertised in the signed update manifest and downloadable by agents.
	AgentUpdateDir string
	// AgentUpdateVersion overrides the recommended agent version in the update
	// manifest (defaults to the server version).
	AgentUpdateVersion string
	// Per-agent authentication (WP-029 P1). AgentAuthMode is "shared" (legacy single
	// command-key agent token) or "per-agent" (per-agent HMAC keys derived from
	// AgentKeyMaster, with per-agent revocation). AgentKeyMaster is required in
	// per-agent mode; AgentAuthWindowSeconds bounds request-token freshness.
	AgentAuthMode          string
	AgentKeyMaster         []byte
	AgentAuthWindowSeconds int
	// SecretEncryptionKey is the optional KEK for tenant-owned encrypted secrets
	// (currently per-tenant LLM API keys). JANUS_SECRET_ENCRYPTION_KEY(_FILE);
	// defaults to the command signing key so existing deployments need no new
	// secret, but a distinct key is recommended. Rotating it requires re-entering
	// tenant secrets.
	SecretEncryptionKey []byte
	LLM                 LLMConfig
	// Notify holds operator notification-channel settings (OPS-003). All optional;
	// a channel is enabled only when its settings are present.
	Notify NotifyConfig
	// Credentials are the configured dashboard logins (S1). Loaded from env per
	// role; there are NO compiled-in default passwords. Empty + auth enabled means
	// login is disabled (fail closed) until an operator configures credentials.
	Credentials []Credential
}

// NotifyConfig carries operator notification-channel settings (OPS-003), resolved from
// JANUS_NOTIFY_* settings. It is intentionally dependency-free; cmd/janus-server maps it
// onto the notify package's Config when building the dispatcher.
type NotifyConfig struct {
	SlackWebhookURL string   // JANUS_NOTIFY_SLACK_WEBHOOK_URL
	SMTPAddr        string   // JANUS_NOTIFY_SMTP_ADDR (host:port)
	SMTPFrom        string   // JANUS_NOTIFY_SMTP_FROM
	SMTPTo          []string // JANUS_NOTIFY_SMTP_TO (comma-separated)
	SMTPUsername    string   // JANUS_NOTIFY_SMTP_USERNAME
	SMTPPassword    string   // JANUS_NOTIFY_SMTP_PASSWORD
	PagerDutyKey    string   // JANUS_NOTIFY_PAGERDUTY_ROUTING_KEY
	MinSeverity     int      // JANUS_NOTIFY_MIN_SEVERITY (default 5)
}

// parseTrustedProxies parses JANUS_TRUSTED_PROXIES as comma-separated IPs or
// CIDRs and normalizes each entry to a network in CIDR form. Invalid entries
// fail startup closed rather than silently trusting or ignoring proxies.
func parseTrustedProxies(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		entry := strings.TrimSpace(part)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			_, network, err := net.ParseCIDR(entry)
			if err != nil {
				panic("JANUS_TRUSTED_PROXIES contains invalid CIDR: " + entry)
			}
			out = append(out, network.String())
			continue
		}
		ip := net.ParseIP(entry)
		if ip == nil {
			panic("JANUS_TRUSTED_PROXIES contains invalid IP: " + entry)
		}
		if v4 := ip.To4(); v4 != nil {
			out = append(out, v4.String()+"/32")
		} else {
			out = append(out, ip.String()+"/128")
		}
	}
	return out
}

// Credential is one dashboard login: a username, its role, a bcrypt hash, and the tenant it
// belongs to (WP-020). TenantID scopes what fleet/finding data the login can see — it flows
// into the JWT tenant claim and every tenant-scoped query/broadcast; defaults to DefaultTenant.
type Credential struct {
	Username string
	Role     string
	Hash     []byte
	TenantID string
}

// loadCredentials reads per-role credentials from the environment (S1). For each
// role it prefers JANUS_<ROLE>_PASSWORD_HASH (a bcrypt hash, so no plaintext is
// ever in the environment); otherwise it accepts JANUS_<ROLE>_PASSWORD (plaintext,
// hashed at startup). Username defaults to the role name, overridable via
// JANUS_<ROLE>_USERNAME. Roles with neither variable set simply cannot log in.
func loadCredentials() []Credential {
	var creds []Credential
	for _, role := range []string{"admin", "operator", "viewer"} {
		up := strings.ToUpper(role)
		username := env("JANUS_"+up+"_USERNAME", role)
		tenant := env("JANUS_"+up+"_TENANT", DefaultTenant)
		if h := strings.TrimSpace(getStr("JANUS_" + up + "_PASSWORD_HASH")); h != "" {
			creds = append(creds, Credential{Username: username, Role: role, Hash: []byte(h), TenantID: tenant})
			continue
		}
		if hf := strings.TrimSpace(getStr("JANUS_" + up + "_PASSWORD_HASH_FILE")); hf != "" {
			raw, err := os.ReadFile(hf)
			if err != nil {
				panic(fmt.Sprintf("read JANUS_%s_PASSWORD_HASH_FILE: %v", up, err))
			}
			creds = append(creds, Credential{Username: username, Role: role, Hash: []byte(strings.TrimSpace(string(raw))), TenantID: tenant})
			continue
		}
		p := getStr("JANUS_" + up + "_PASSWORD")
		if pf := strings.TrimSpace(getStr("JANUS_" + up + "_PASSWORD_FILE")); pf != "" {
			raw, err := os.ReadFile(pf)
			if err != nil {
				panic(fmt.Sprintf("read JANUS_%s_PASSWORD_FILE: %v", up, err))
			}
			p = strings.TrimRight(string(raw), "\r\n")
		}
		if p != "" {
			hash, err := bcrypt.GenerateFromPassword([]byte(p), bcrypt.DefaultCost)
			if err != nil {
				panic(fmt.Sprintf("hash JANUS_%s_PASSWORD: %v", up, err))
			}
			creds = append(creds, Credential{Username: username, Role: role, Hash: hash, TenantID: tenant})
		}
	}
	return creds
}

// loadNotify reads operator notification-channel settings (OPS-003). Every channel is
// optional; absent settings leave the corresponding channel disabled.
func loadNotify() NotifyConfig {
	var to []string
	for _, addr := range strings.Split(getStr("JANUS_NOTIFY_SMTP_TO"), ",") {
		if a := strings.TrimSpace(addr); a != "" {
			to = append(to, a)
		}
	}
	return NotifyConfig{
		SlackWebhookURL: getStr("JANUS_NOTIFY_SLACK_WEBHOOK_URL"),
		SMTPAddr:        getStr("JANUS_NOTIFY_SMTP_ADDR"),
		SMTPFrom:        getStr("JANUS_NOTIFY_SMTP_FROM"),
		SMTPTo:          to,
		SMTPUsername:    getStr("JANUS_NOTIFY_SMTP_USERNAME"),
		SMTPPassword:    getStr("JANUS_NOTIFY_SMTP_PASSWORD"),
		PagerDutyKey:    getStr("JANUS_NOTIFY_PAGERDUTY_ROUTING_KEY"),
		MinSeverity:     intEnv("JANUS_NOTIFY_MIN_SEVERITY", 5),
	}
}

func FromEnv() Config {
	// Optional config file (JANUS_CONFIG_FILE): KEY=VALUE using the same keys as the
	// environment variables. Precedence is env var > config file > constant default.
	fileVals = loadConfigFile()
	fileValsLoaded = true

	commandSigningKey := []byte(getStr("JANUS_COMMAND_SIGNING_KEY"))
	if path := getStr("JANUS_COMMAND_SIGNING_KEY_FILE"); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			panic(fmt.Sprintf("read JANUS_COMMAND_SIGNING_KEY_FILE: %v", err))
		}
		commandSigningKey = []byte(strings.TrimRight(string(raw), "\r\n"))
	}

	// Session/JWT signing key (AUTH-03): distinct knob, defaults to the command key.
	jwtSecret := []byte(getStr("JANUS_JWT_SECRET"))
	if path := getStr("JANUS_JWT_SECRET_FILE"); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			panic(fmt.Sprintf("read JANUS_JWT_SECRET_FILE: %v", err))
		}
		jwtSecret = []byte(strings.TrimRight(string(raw), "\r\n"))
	}
	if len(jwtSecret) == 0 {
		jwtSecret = commandSigningKey
	}
	requireMTLS := getStr("JANUS_REQUIRE_MTLS") == "true"
	allowInsecureGRPC := getStr("JANUS_ALLOW_INSECURE_GRPC") == "true"

	// Per-agent auth master key (WP-029 P1): derives per-agent HMAC keys. Optional
	// unless AgentAuthMode is "per-agent" (validated below).
	agentKeyMaster := []byte(getStr("JANUS_AGENT_KEY_MASTER"))
	if path := getStr("JANUS_AGENT_KEY_MASTER_FILE"); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			panic(fmt.Sprintf("read JANUS_AGENT_KEY_MASTER_FILE: %v", err))
		}
		agentKeyMaster = []byte(strings.TrimRight(string(raw), "\r\n"))
	}

	secretEncryptionKey := []byte(getStr("JANUS_SECRET_ENCRYPTION_KEY"))
	if path := getStr("JANUS_SECRET_ENCRYPTION_KEY_FILE"); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			panic(fmt.Sprintf("read JANUS_SECRET_ENCRYPTION_KEY_FILE: %v", err))
		}
		secretEncryptionKey = []byte(strings.TrimRight(string(raw), "\r\n"))
	}
	if len(secretEncryptionKey) == 0 {
		secretEncryptionKey = commandSigningKey
	}

	databaseURL := env("JANUS_DATABASE_URL", DefaultDatabaseURL)
	if path := getStr("JANUS_DATABASE_URL_FILE"); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			panic(fmt.Sprintf("read JANUS_DATABASE_URL_FILE: %v", err))
		}
		databaseURL = strings.TrimSpace(string(raw))
	}
	cfg := Config{
		DatabaseURL:                  databaseURL,
		GRPCAddr:                     env("JANUS_GRPC_ADDR", DefaultGRPCAddr),
		HTTPAddr:                     env("JANUS_HTTP_ADDR", DefaultHTTPAddr),
		UIDir:                        env("JANUS_UI_DIR", DefaultUIDir),
		TLSCertFile:                  getStr("JANUS_TLS_CERT_FILE"),
		TLSKeyFile:                   getStr("JANUS_TLS_KEY_FILE"),
		ClientCAFile:                 getStr("JANUS_CLIENT_CA_FILE"),
		CommandSigningKey:            commandSigningKey,
		JWTSecret:                    jwtSecret,
		RequireTLS:                   getStr("JANUS_REQUIRE_TLS") == "true" || requireMTLS,
		RequireMTLS:                  requireMTLS,
		AllowInsecureGRPC:            allowInsecureGRPC,
		DisableAuth:                  getStr("JANUS_DISABLE_AUTH") == "true",
		CORSOrigin:                   env("JANUS_CORS_ORIGIN", DefaultCORSOrigin),
		DBMaxConns:                   intEnv("JANUS_DB_MAX_CONNS", DefaultDBMaxConns),
		DBMinConns:                   intEnv("JANUS_DB_MIN_CONNS", DefaultDBMinConns),
		DBMaxConnLifetime:            durationEnv("JANUS_DB_MAX_CONN_LIFETIME", DefaultDBMaxConnLifetime),
		DBMaxConnIdleTime:            durationEnv("JANUS_DB_MAX_CONN_IDLE_TIME", DefaultDBMaxConnIdleTime),
		DBStatementTimeoutMs:         intEnv("JANUS_DB_STATEMENT_TIMEOUT_MS", DefaultDBStatementTimeoutMs),
		LogLevel:                     env("JANUS_LOG_LEVEL", DefaultLogLevel),
		AgentStallSeconds:            intEnv("JANUS_AGENT_STALL_SECONDS", DefaultAgentStallSeconds),
		GRPCMaxRecvBytes:             intEnv("JANUS_GRPC_MAX_RECV_BYTES", DefaultGRPCMaxRecvBytes),
		GRPCMaxConcurrentStreams:     intEnv("JANUS_GRPC_MAX_CONCURRENT_STREAMS", DefaultGRPCMaxConcurrentStreams),
		GRPCMaxConnectionIdle:        durationEnv("JANUS_GRPC_MAX_CONNECTION_IDLE", DefaultGRPCMaxConnectionIdle),
		GRPCMaxConnectionAge:         durationEnv("JANUS_GRPC_MAX_CONNECTION_AGE", DefaultGRPCMaxConnectionAge),
		GracefulShutdownSeconds:      intEnv("JANUS_GRACEFUL_SHUTDOWN_SECONDS", DefaultGracefulShutdownSeconds),
		APIRateLimitPerMin:           intEnv("JANUS_API_RATE_LIMIT_PER_MIN", DefaultAPIRateLimitPerMin),
		TenantMaxInflight:            intEnv("JANUS_TENANT_MAX_INFLIGHT", DefaultTenantMaxInflight),
		UserMaxInflight:              intEnv("JANUS_USER_MAX_INFLIGHT", DefaultUserMaxInflight),
		TrustedProxies:               parseTrustedProxies(getStr("JANUS_TRUSTED_PROXIES")),
		MetricsAddr:                  getStr("JANUS_METRICS_ADDR"),
		MetricsToken:                 getStr("JANUS_METRICS_TOKEN"),
		OTLPEndpoint:                 getStr("JANUS_OTLP_ENDPOINT"),
		TraceSampleRatio:             floatEnv("JANUS_TRACES_SAMPLE_RATIO", 1.0),
		CertAlertInterval:            durationEnv("JANUS_CERT_ALERT_INTERVAL", DefaultCertAlertInterval),
		ExportWorkerInterval:         durationEnv("JANUS_EXPORT_WORKER_INTERVAL", DefaultExportWorkerInterval),
		LLMBatchWorkerInterval:       durationEnv("JANUS_LLM_BATCH_WORKER_INTERVAL", DefaultLLMBatchWorkerInterval),
		LLMBatchTTL:                  durationEnv("JANUS_LLM_BATCH_TTL", DefaultLLMBatchTTL),
		WebhookWorkerInterval:        durationEnv("JANUS_WEBHOOK_WORKER_INTERVAL", DefaultWebhookWorkerInterval),
		WebhookRetryBase:             durationEnv("JANUS_WEBHOOK_RETRY_BASE", DefaultWebhookRetryBase),
		ReportWorkerInterval:         durationEnv("JANUS_REPORT_WORKER_INTERVAL", DefaultReportWorkerInterval),
		PolicyScheduleWorkerInterval: durationEnv("JANUS_POLICY_SCHEDULE_WORKER_INTERVAL", DefaultPolicyScheduleInterval),
		AgentlessWorkerInterval:      durationEnv("JANUS_AGENTLESS_WORKER_INTERVAL", DefaultAgentlessWorkerInterval),
		CrisisVerifyInterval:         durationEnv("JANUS_CRISIS_VERIFY_INTERVAL", DefaultCrisisVerifyInterval),
		CrisisTriggerInterval:        durationEnv("JANUS_CRISIS_TRIGGER_INTERVAL", DefaultCrisisTriggerInterval),
		CaseSLAInterval:              durationEnv("JANUS_CASE_SLA_INTERVAL", DefaultCaseSLAInterval),
		CaseTicketSyncInterval:       durationEnv("JANUS_CASE_TICKET_SYNC_INTERVAL", DefaultCaseTicketSyncInterval),
		AgentUpdateDir:               getStr("JANUS_AGENT_UPDATE_DIR"),
		AgentUpdateVersion:           getStr("JANUS_AGENT_UPDATE_VERSION"),
		AgentAuthMode:                env("JANUS_AGENT_AUTH_MODE", DefaultAgentAuthMode),
		AgentKeyMaster:               agentKeyMaster,
		AgentAuthWindowSeconds:       intEnv("JANUS_AGENT_AUTH_WINDOW_SECONDS", DefaultAgentAuthWindowSeconds),
		SecretEncryptionKey:          secretEncryptionKey,
		Notify:                       loadNotify(),
		Credentials:                  loadCredentials(),
	}

	// Validate command signing key is set (no default fallback — fail on startup)
	if len(cfg.CommandSigningKey) == 0 {
		panic("JANUS_COMMAND_SIGNING_KEY environment variable is required. Generate a strong 32-byte random key.")
	}
	if len(cfg.CommandSigningKey) < 16 {
		panic("JANUS_COMMAND_SIGNING_KEY must be at least 16 bytes (recommended: 32 bytes)")
	}
	if len(cfg.JWTSecret) < 16 {
		panic("JANUS_JWT_SECRET must be at least 16 bytes (recommended: 32 bytes)")
	}
	if cfg.GRPCMaxRecvBytes < 4*1024*1024 {
		panic("JANUS_GRPC_MAX_RECV_BYTES must be at least 4194304 (4 MiB)")
	}
	if cfg.GRPCMaxConcurrentStreams < 1 {
		cfg.GRPCMaxConcurrentStreams = 1
	}
	if cfg.GRPCMaxConcurrentStreams > 65535 {
		cfg.GRPCMaxConcurrentStreams = 65535
	}
	if cfg.GRPCMaxConnectionIdle < 0 {
		cfg.GRPCMaxConnectionIdle = 0
	}
	if cfg.GRPCMaxConnectionAge < 0 {
		cfg.GRPCMaxConnectionAge = 0
	}
	// Clamp graceful-shutdown window to a sane range (OPS-001). Zero or negative
	// disables draining entirely, which would defeat the purpose; cap the upper
	// bound so a misconfiguration cannot hang a rolling update indefinitely.
	if cfg.GracefulShutdownSeconds < 1 {
		cfg.GracefulShutdownSeconds = 1
	}
	if cfg.GracefulShutdownSeconds > 300 {
		cfg.GracefulShutdownSeconds = 300
	}
	// A negative rate limit is meaningless; treat it as "disabled" (0) (OPS-002).
	if cfg.APIRateLimitPerMin < 0 {
		cfg.APIRateLimitPerMin = 0
	}
	if cfg.TenantMaxInflight < 0 {
		cfg.TenantMaxInflight = 0
	}
	if cfg.UserMaxInflight < 0 {
		cfg.UserMaxInflight = 0
	}

	// Per-agent auth (WP-029 P1) requires a master key to derive per-agent keys.
	if cfg.AgentAuthMode != "shared" && cfg.AgentAuthMode != "per-agent" {
		panic("JANUS_AGENT_AUTH_MODE must be 'shared' or 'per-agent'")
	}
	if cfg.AgentAuthMode == "per-agent" && len(cfg.AgentKeyMaster) == 0 {
		panic("JANUS_AGENT_AUTH_MODE=per-agent requires JANUS_AGENT_KEY_MASTER (or JANUS_AGENT_KEY_MASTER_FILE)")
	}

	// LLM provider configuration — optional
	baseURL := getStr("JANUS_LLM_BASE_URL")
	if baseURL != "" {
		if err := validateLLMBaseURL(baseURL); err != nil {
			panic(err.Error())
		}
		apiKeyEnv := env("JANUS_LLM_API_KEY_ENV", DefaultLLMAPIKeyEnv)
		timeout := intEnv("JANUS_LLM_TIMEOUT_SECONDS", DefaultLLMTimeoutSeconds)
		if timeout < 5 {
			timeout = 5
		} else if timeout > 300 {
			timeout = 300
		}
		maxRetries := intEnv("JANUS_LLM_MAX_RETRIES", DefaultLLMMaxRetries)
		if maxRetries < 0 {
			maxRetries = 0
		} else if maxRetries > 5 {
			maxRetries = 5
		}
		maxConcurrent := intEnv("JANUS_LLM_MAX_CONCURRENT", DefaultLLMMaxConcurrent)
		if maxConcurrent < 1 {
			maxConcurrent = 1
		} else if maxConcurrent > 32 {
			maxConcurrent = 32
		}
		maxTokens := intEnv("JANUS_LLM_MAX_TOKENS_PER_REQUEST", 0)
		if maxTokens < 0 {
			maxTokens = 0
		}
		maxRPM := intEnv("JANUS_LLM_MAX_REQUESTS_PER_MINUTE", 0)
		if maxRPM < 0 {
			maxRPM = 0
		}
		maxTokensPerDay := intEnv("JANUS_LLM_MAX_TOKENS_PER_DAY", 0)
		if maxTokensPerDay < 0 {
			maxTokensPerDay = 0
		}
		maxTokensPerUserPerDay := intEnv("JANUS_LLM_MAX_TOKENS_PER_USER_PER_DAY", 0)
		if maxTokensPerUserPerDay < 0 {
			maxTokensPerUserPerDay = 0
		}
		inputCost := floatEnv("JANUS_LLM_INPUT_COST_PER_MILLION_USD", 0)
		if inputCost < 0 {
			inputCost = 0
		}
		outputCost := floatEnv("JANUS_LLM_OUTPUT_COST_PER_MILLION_USD", 0)
		if outputCost < 0 {
			outputCost = 0
		}
		maxCostPerDay := floatEnv("JANUS_LLM_MAX_COST_USD_PER_DAY", 0)
		if maxCostPerDay < 0 {
			maxCostPerDay = 0
		}
		maxCostPerUserDay := floatEnv("JANUS_LLM_MAX_COST_USD_PER_USER_PER_DAY", 0)
		if maxCostPerUserDay < 0 {
			maxCostPerUserDay = 0
		}
		providerRegion := strings.TrimSpace(getStr("JANUS_LLM_PROVIDER_REGION"))
		if providerRegion != "" && !providerRegionPattern.MatchString(providerRegion) {
			panic("JANUS_LLM_PROVIDER_REGION must be 1-64 characters of letters, digits, _, ., : or -")
		}
		cfg.LLM = LLMConfig{
			Enabled:                 true,
			BaseURL:                 baseURL,
			APIKeyEnv:               apiKeyEnv,
			APIKeyFile:              getStr("JANUS_LLM_API_KEY_FILE"),
			ModelAnalysis:           env("JANUS_LLM_MODEL_ANALYSIS", DefaultLLMModelAnalysis),
			ModelRemediation:        env("JANUS_LLM_MODEL_REMEDIATION", DefaultLLMModelRemediation),
			TimeoutSeconds:          timeout,
			MaxRetries:              maxRetries,
			MaxConcurrent:           maxConcurrent,
			CapabilityMode:          env("JANUS_LLM_CAPABILITY_MODE", DefaultLLMCapabilityMode),
			MaxTokensPerRequest:     maxTokens,
			MaxRequestsPerMinute:    maxRPM,
			MaxTokensPerDay:         maxTokensPerDay,
			MaxTokensPerUserPerDay:  maxTokensPerUserPerDay,
			InputCostPerMillionUSD:  inputCost,
			OutputCostPerMillionUSD: outputCost,
			MaxCostUSDPerDay:        maxCostPerDay,
			MaxCostUSDPerUserPerDay: maxCostPerUserDay,
			AirGapped:               BoolValue("JANUS_LLM_AIR_GAPPED"),
			ProviderRegion:          providerRegion,
		}
	}

	return cfg
}

var providerRegionPattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)

// fileVals holds KEY=VALUE pairs from the optional config file (JANUS_CONFIG_FILE).
// FromEnv populates it; callers that resolve settings outside FromEnv (e.g. the hsm
// package, command-signing setup) trigger a lazy load via ensureFileVals so the config
// file applies to every setting, not just those read inside FromEnv.
var (
	fileVals       map[string]string
	fileValsLoaded bool
)

// ensureFileVals lazily loads the config file once if FromEnv has not already done so.
func ensureFileVals() {
	if fileValsLoaded {
		return
	}
	fileVals = loadConfigFile()
	fileValsLoaded = true
}

// ReloadFile forces a fresh read of JANUS_CONFIG_FILE into the file layer. FromEnv loads it
// implicitly; alternate entrypoints and tests call this to refresh after changing the env.
func ReloadFile() {
	fileValsLoaded = false
	ensureFileVals()
}

// Value resolves a config key with precedence env var > config file (JANUS_CONFIG_FILE) > "".
// Public so packages outside config (hsm, command-signing setup) honor the file too.
func Value(key string) string { return lookup(key) }

// ValueOr is Value with a default fallback when neither the env var nor the file sets key.
func ValueOr(key, def string) string { return env(key, def) }

// BoolValue resolves key as a boolean (strconv.ParseBool semantics: true/1/t/...). False when unset.
func BoolValue(key string) bool {
	b, _ := strconv.ParseBool(strings.TrimSpace(lookup(key)))
	return b
}

// loadConfigFile reads JANUS_CONFIG_FILE — a KEY=VALUE file using the same keys as the
// environment variables (`#` comments, optional `export ` prefix, and optional surrounding
// quotes are supported). Returns nil when the variable is unset; panics if the file is set
// but unreadable (a misconfiguration we want surfaced at startup).
func loadConfigFile() map[string]string {
	path := os.Getenv("JANUS_CONFIG_FILE")
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		panic(fmt.Sprintf("read JANUS_CONFIG_FILE %q: %v", path, err))
	}
	return parseConfigFile(string(raw))
}

func parseConfigFile(s string) map[string]string {
	m := make(map[string]string)
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		k := strings.TrimSpace(line[:eq])
		v := strings.TrimSpace(line[eq+1:])
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		if k != "" {
			m[k] = v
		}
	}
	return m
}

// lookup resolves a config key with precedence env var > config file > "".
// A non-empty environment variable always wins; an empty/unset one falls through to
// the config file (matching the prior `os.Getenv(key) != ""` semantics).
func lookup(key string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	ensureFileVals()
	if v, ok := fileVals[key]; ok {
		return v
	}
	return ""
}

// getStr returns the resolved value for key (env > file), or "" if neither sets it.
func getStr(key string) string { return lookup(key) }

func env(key, fallback string) string {
	if v := lookup(key); v != "" {
		return v
	}
	return fallback
}

func intEnv(key string, fallback int) int {
	if v := lookup(key); v != "" {
		var val int
		if _, err := fmt.Sscanf(v, "%d", &val); err == nil {
			return val
		}
	}
	return fallback
}

func floatEnv(key string, fallback float64) float64 {
	if v := strings.TrimSpace(lookup(key)); v != "" {
		if val, err := strconv.ParseFloat(v, 64); err == nil && val == val && !math.IsInf(val, 0) {
			return val
		}
	}
	return fallback
}

func durationEnv(key string, fallback time.Duration) time.Duration {
	if v := lookup(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return fallback
}
