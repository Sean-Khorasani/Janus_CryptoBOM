package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCommandSigningKeyFileOverridesEnvironment(t *testing.T) {
	path := filepath.Join(t.TempDir(), "command-signing-key")
	if err := os.WriteFile(path, []byte("file-based-command-signing-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("JANUS_COMMAND_SIGNING_KEY", "environment-command-signing-key")
	t.Setenv("JANUS_COMMAND_SIGNING_KEY_FILE", path)

	cfg := FromEnv()

	if got, want := string(cfg.CommandSigningKey), "file-based-command-signing-key"; got != want {
		t.Fatalf("CommandSigningKey = %q, want %q", got, want)
	}
}

func TestMissingCommandSigningKeyFileFailsClosed(t *testing.T) {
	t.Setenv("JANUS_COMMAND_SIGNING_KEY", "environment-command-signing-key")
	t.Setenv("JANUS_COMMAND_SIGNING_KEY_FILE", filepath.Join(t.TempDir(), "missing"))

	defer func() {
		if recover() == nil {
			t.Fatal("FromEnv did not panic for missing signing key file")
		}
	}()
	FromEnv()
}

func TestCertAlertIntervalConfig(t *testing.T) {
	t.Setenv("JANUS_COMMAND_SIGNING_KEY", "environment-command-signing-key")
	t.Setenv("JANUS_COMMAND_SIGNING_KEY_FILE", "")

	t.Setenv("JANUS_CERT_ALERT_INTERVAL", "")
	if got := FromEnv().CertAlertInterval; got != DefaultCertAlertInterval {
		t.Fatalf("default CertAlertInterval = %v, want %v", got, DefaultCertAlertInterval)
	}
	t.Setenv("JANUS_CERT_ALERT_INTERVAL", "30m")
	if got := FromEnv().CertAlertInterval; got != 30*time.Minute {
		t.Fatalf("explicit CertAlertInterval = %v, want 30m", got)
	}
	t.Setenv("JANUS_CERT_ALERT_INTERVAL", "0s")
	if got := FromEnv().CertAlertInterval; got != 0 {
		t.Fatalf("disabled CertAlertInterval = %v, want 0", got)
	}
	t.Setenv("JANUS_CERT_ALERT_INTERVAL", "not-a-duration")
	if got := FromEnv().CertAlertInterval; got != DefaultCertAlertInterval {
		t.Fatalf("invalid CertAlertInterval = %v, want default %v", got, DefaultCertAlertInterval)
	}
}

func TestCaseSLAIntervalConfig(t *testing.T) {
	t.Setenv("JANUS_COMMAND_SIGNING_KEY", "environment-command-signing-key")
	t.Setenv("JANUS_COMMAND_SIGNING_KEY_FILE", "")
	t.Setenv("JANUS_CASE_SLA_INTERVAL", "")
	if got := FromEnv().CaseSLAInterval; got != DefaultCaseSLAInterval {
		t.Fatalf("default CaseSLAInterval = %v, want %v", got, DefaultCaseSLAInterval)
	}
	t.Setenv("JANUS_CASE_SLA_INTERVAL", "30s")
	if got := FromEnv().CaseSLAInterval; got != 30*time.Second {
		t.Fatalf("explicit CaseSLAInterval = %v, want 30s", got)
	}
	t.Setenv("JANUS_CASE_SLA_INTERVAL", "0s")
	if got := FromEnv().CaseSLAInterval; got != 0 {
		t.Fatalf("disabled CaseSLAInterval = %v, want 0", got)
	}
	t.Setenv("JANUS_CASE_SLA_INTERVAL", "not-a-duration")
	if got := FromEnv().CaseSLAInterval; got != DefaultCaseSLAInterval {
		t.Fatalf("invalid CaseSLAInterval = %v, want default %v", got, DefaultCaseSLAInterval)
	}
}

func TestExportWorkerIntervalConfig(t *testing.T) {
	t.Setenv("JANUS_COMMAND_SIGNING_KEY", "environment-command-signing-key")
	t.Setenv("JANUS_COMMAND_SIGNING_KEY_FILE", "")
	t.Setenv("JANUS_EXPORT_WORKER_INTERVAL", "")
	if got := FromEnv().ExportWorkerInterval; got != DefaultExportWorkerInterval {
		t.Fatalf("default ExportWorkerInterval = %v, want %v", got, DefaultExportWorkerInterval)
	}
	t.Setenv("JANUS_EXPORT_WORKER_INTERVAL", "5s")
	if got := FromEnv().ExportWorkerInterval; got != 5*time.Second {
		t.Fatalf("explicit ExportWorkerInterval = %v, want 5s", got)
	}
	t.Setenv("JANUS_EXPORT_WORKER_INTERVAL", "0s")
	if got := FromEnv().ExportWorkerInterval; got != 0 {
		t.Fatalf("disabled ExportWorkerInterval = %v, want 0", got)
	}
}

func TestLLMBatchWorkerAndTTLConfig(t *testing.T) {
	t.Setenv("JANUS_COMMAND_SIGNING_KEY", "environment-command-signing-key")
	t.Setenv("JANUS_COMMAND_SIGNING_KEY_FILE", "")
	t.Setenv("JANUS_LLM_BATCH_WORKER_INTERVAL", "")
	t.Setenv("JANUS_LLM_BATCH_TTL", "")
	cfg := FromEnv()
	if cfg.LLMBatchWorkerInterval != DefaultLLMBatchWorkerInterval || cfg.LLMBatchTTL != DefaultLLMBatchTTL {
		t.Fatalf("defaults = %v/%v", cfg.LLMBatchWorkerInterval, cfg.LLMBatchTTL)
	}
	t.Setenv("JANUS_LLM_BATCH_WORKER_INTERVAL", "5s")
	t.Setenv("JANUS_LLM_BATCH_TTL", "48h")
	cfg = FromEnv()
	if cfg.LLMBatchWorkerInterval != 5*time.Second || cfg.LLMBatchTTL != 48*time.Hour {
		t.Fatalf("explicit = %v/%v", cfg.LLMBatchWorkerInterval, cfg.LLMBatchTTL)
	}
	t.Setenv("JANUS_LLM_BATCH_WORKER_INTERVAL", "0s")
	if got := FromEnv().LLMBatchWorkerInterval; got != 0 {
		t.Fatalf("disabled LLMBatchWorkerInterval = %v", got)
	}
}

func TestPolicyScheduleWorkerConfig(t *testing.T) {
	t.Setenv("JANUS_COMMAND_SIGNING_KEY", "environment-command-signing-key")
	t.Setenv("JANUS_COMMAND_SIGNING_KEY_FILE", "")
	t.Setenv("JANUS_POLICY_SCHEDULE_WORKER_INTERVAL", "")
	if got := FromEnv().PolicyScheduleWorkerInterval; got != DefaultPolicyScheduleInterval {
		t.Fatalf("default PolicyScheduleWorkerInterval = %v", got)
	}
	t.Setenv("JANUS_POLICY_SCHEDULE_WORKER_INTERVAL", "5s")
	if got := FromEnv().PolicyScheduleWorkerInterval; got != 5*time.Second {
		t.Fatalf("explicit PolicyScheduleWorkerInterval = %v", got)
	}
}

func TestLLMCostBudgetConfig(t *testing.T) {
	t.Setenv("JANUS_COMMAND_SIGNING_KEY", "environment-command-signing-key")
	t.Setenv("JANUS_COMMAND_SIGNING_KEY_FILE", "")
	t.Setenv("JANUS_LLM_BASE_URL", "https://provider.example/v1")
	t.Setenv("JANUS_LLM_INPUT_COST_PER_MILLION_USD", "1.25")
	t.Setenv("JANUS_LLM_OUTPUT_COST_PER_MILLION_USD", "5")
	t.Setenv("JANUS_LLM_MAX_COST_USD_PER_DAY", "-3")
	cfg := FromEnv()
	if cfg.LLM.InputCostPerMillionUSD != 1.25 || cfg.LLM.OutputCostPerMillionUSD != 5 || cfg.LLM.MaxCostUSDPerDay != 0 {
		t.Fatalf("cost config = %+v", cfg.LLM)
	}
}

func TestLLMProviderRegionConfig(t *testing.T) {
	t.Setenv("JANUS_COMMAND_SIGNING_KEY", "environment-command-signing-key")
	t.Setenv("JANUS_COMMAND_SIGNING_KEY_FILE", "")
	t.Setenv("JANUS_LLM_BASE_URL", "https://provider.example/v1")
	t.Setenv("JANUS_LLM_PROVIDER_REGION", " eu-central-1 ")
	if got := FromEnv().LLM.ProviderRegion; got != "eu-central-1" {
		t.Fatalf("ProviderRegion = %q, want eu-central-1", got)
	}
	t.Setenv("JANUS_LLM_PROVIDER_REGION", "bad region")
	defer func() {
		if recover() == nil {
			t.Fatal("FromEnv did not panic for invalid JANUS_LLM_PROVIDER_REGION")
		}
	}()
	FromEnv()
}

func TestWebhookWorkerConfig(t *testing.T) {
	t.Setenv("JANUS_COMMAND_SIGNING_KEY", "environment-command-signing-key")
	t.Setenv("JANUS_COMMAND_SIGNING_KEY_FILE", "")
	t.Setenv("JANUS_WEBHOOK_WORKER_INTERVAL", "")
	t.Setenv("JANUS_WEBHOOK_RETRY_BASE", "")
	cfg := FromEnv()
	if cfg.WebhookWorkerInterval != DefaultWebhookWorkerInterval || cfg.WebhookRetryBase != DefaultWebhookRetryBase {
		t.Fatalf("webhook defaults = %v/%v", cfg.WebhookWorkerInterval, cfg.WebhookRetryBase)
	}
	t.Setenv("JANUS_WEBHOOK_WORKER_INTERVAL", "3s")
	t.Setenv("JANUS_WEBHOOK_RETRY_BASE", "250ms")
	cfg = FromEnv()
	if cfg.WebhookWorkerInterval != 3*time.Second || cfg.WebhookRetryBase != 250*time.Millisecond {
		t.Fatalf("webhook explicit = %v/%v", cfg.WebhookWorkerInterval, cfg.WebhookRetryBase)
	}
	t.Setenv("JANUS_WEBHOOK_WORKER_INTERVAL", "0s")
	if got := FromEnv().WebhookWorkerInterval; got != 0 {
		t.Fatalf("disabled WebhookWorkerInterval = %v", got)
	}
}

func TestGRPCMaxRecvBytesIsBoundedAndConfigurable(t *testing.T) {
	t.Setenv("JANUS_COMMAND_SIGNING_KEY", "environment-command-signing-key")
	t.Setenv("JANUS_COMMAND_SIGNING_KEY_FILE", "")
	t.Setenv("JANUS_GRPC_MAX_RECV_BYTES", "33554432")

	cfg := FromEnv()

	if cfg.GRPCMaxRecvBytes != 32*1024*1024 {
		t.Fatalf("GRPCMaxRecvBytes = %d", cfg.GRPCMaxRecvBytes)
	}
}

func TestGRPCStreamAndConnectionLimitsConfig(t *testing.T) {
	t.Setenv("JANUS_COMMAND_SIGNING_KEY", "environment-command-signing-key")
	t.Setenv("JANUS_COMMAND_SIGNING_KEY_FILE", "")
	t.Setenv("JANUS_GRPC_MAX_CONCURRENT_STREAMS", "")
	t.Setenv("JANUS_GRPC_MAX_CONNECTION_IDLE", "")
	t.Setenv("JANUS_GRPC_MAX_CONNECTION_AGE", "")
	cfg := FromEnv()
	if cfg.GRPCMaxConcurrentStreams != DefaultGRPCMaxConcurrentStreams ||
		cfg.GRPCMaxConnectionIdle != DefaultGRPCMaxConnectionIdle ||
		cfg.GRPCMaxConnectionAge != DefaultGRPCMaxConnectionAge {
		t.Fatalf("defaults = %d/%v/%v", cfg.GRPCMaxConcurrentStreams, cfg.GRPCMaxConnectionIdle, cfg.GRPCMaxConnectionAge)
	}
	t.Setenv("JANUS_GRPC_MAX_CONCURRENT_STREAMS", "1024")
	t.Setenv("JANUS_GRPC_MAX_CONNECTION_IDLE", "5m")
	t.Setenv("JANUS_GRPC_MAX_CONNECTION_AGE", "2h")
	cfg = FromEnv()
	if cfg.GRPCMaxConcurrentStreams != 1024 || cfg.GRPCMaxConnectionIdle != 5*time.Minute || cfg.GRPCMaxConnectionAge != 2*time.Hour {
		t.Fatalf("explicit = %d/%v/%v", cfg.GRPCMaxConcurrentStreams, cfg.GRPCMaxConnectionIdle, cfg.GRPCMaxConnectionAge)
	}
	t.Setenv("JANUS_GRPC_MAX_CONCURRENT_STREAMS", "999999")
	t.Setenv("JANUS_GRPC_MAX_CONNECTION_IDLE", "-1s")
	t.Setenv("JANUS_GRPC_MAX_CONNECTION_AGE", "-5m")
	cfg = FromEnv()
	if cfg.GRPCMaxConcurrentStreams != 65535 || cfg.GRPCMaxConnectionIdle != 0 || cfg.GRPCMaxConnectionAge != 0 {
		t.Fatalf("clamped = %d/%v/%v", cfg.GRPCMaxConcurrentStreams, cfg.GRPCMaxConnectionIdle, cfg.GRPCMaxConnectionAge)
	}
	t.Setenv("JANUS_GRPC_MAX_CONCURRENT_STREAMS", "0")
	if got := FromEnv().GRPCMaxConcurrentStreams; got != 1 {
		t.Fatalf("zero streams clamped to %d, want 1", got)
	}
}

// OPS-002: the global API rate limit defaults sensibly, honors an explicit value, and
// treats negatives as "disabled" (0).
func TestAPIRateLimitConfig(t *testing.T) {
	t.Setenv("JANUS_COMMAND_SIGNING_KEY", "environment-command-signing-key")
	t.Setenv("JANUS_COMMAND_SIGNING_KEY_FILE", "")

	t.Setenv("JANUS_API_RATE_LIMIT_PER_MIN", "")
	if got := FromEnv().APIRateLimitPerMin; got != DefaultAPIRateLimitPerMin {
		t.Fatalf("default APIRateLimitPerMin = %d, want %d", got, DefaultAPIRateLimitPerMin)
	}

	t.Setenv("JANUS_API_RATE_LIMIT_PER_MIN", "120")
	if got := FromEnv().APIRateLimitPerMin; got != 120 {
		t.Fatalf("explicit APIRateLimitPerMin = %d, want 120", got)
	}

	t.Setenv("JANUS_API_RATE_LIMIT_PER_MIN", "0")
	if got := FromEnv().APIRateLimitPerMin; got != 0 {
		t.Fatalf("disabled APIRateLimitPerMin = %d, want 0", got)
	}

	t.Setenv("JANUS_API_RATE_LIMIT_PER_MIN", "-5")
	if got := FromEnv().APIRateLimitPerMin; got != 0 {
		t.Fatalf("negative APIRateLimitPerMin = %d, want clamped to 0", got)
	}
}

func TestInflightConcurrencyQuotaConfig(t *testing.T) {
	t.Setenv("JANUS_COMMAND_SIGNING_KEY", "environment-command-signing-key")
	t.Setenv("JANUS_COMMAND_SIGNING_KEY_FILE", "")

	t.Setenv("JANUS_TENANT_MAX_INFLIGHT", "")
	t.Setenv("JANUS_USER_MAX_INFLIGHT", "")
	cfg := FromEnv()
	if DefaultTenantMaxInflight != 256 || cfg.TenantMaxInflight != DefaultTenantMaxInflight {
		t.Fatalf("default TenantMaxInflight = %d (const %d), want 256", cfg.TenantMaxInflight, DefaultTenantMaxInflight)
	}
	if DefaultUserMaxInflight != 64 || cfg.UserMaxInflight != DefaultUserMaxInflight {
		t.Fatalf("default UserMaxInflight = %d (const %d), want 64", cfg.UserMaxInflight, DefaultUserMaxInflight)
	}

	t.Setenv("JANUS_TENANT_MAX_INFLIGHT", "512")
	t.Setenv("JANUS_USER_MAX_INFLIGHT", "128")
	cfg = FromEnv()
	if cfg.TenantMaxInflight != 512 || cfg.UserMaxInflight != 128 {
		t.Fatalf("explicit in-flight limits = %d/%d, want 512/128", cfg.TenantMaxInflight, cfg.UserMaxInflight)
	}

	t.Setenv("JANUS_TENANT_MAX_INFLIGHT", "0")
	t.Setenv("JANUS_USER_MAX_INFLIGHT", "0")
	cfg = FromEnv()
	if cfg.TenantMaxInflight != 0 || cfg.UserMaxInflight != 0 {
		t.Fatalf("disabled in-flight limits = %d/%d, want 0/0", cfg.TenantMaxInflight, cfg.UserMaxInflight)
	}

	t.Setenv("JANUS_TENANT_MAX_INFLIGHT", "-10")
	t.Setenv("JANUS_USER_MAX_INFLIGHT", "-1")
	cfg = FromEnv()
	if cfg.TenantMaxInflight != 0 || cfg.UserMaxInflight != 0 {
		t.Fatalf("negative in-flight limits must clamp to 0, got %d/%d", cfg.TenantMaxInflight, cfg.UserMaxInflight)
	}
}
