package llm

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/store"
)

type quotaMockStore struct {
	store.Store
	usage      map[string]int64
	split      map[string]store.LLMTokenUsage
	calls      int
	splitCalls int
	err        error
}

func (m *quotaMockStore) LLMTokenUsageSince(_ context.Context, tenantID, createdBy string, since time.Time) (int64, error) {
	m.calls++
	if m.err != nil {
		return 0, m.err
	}
	if since.Location() != time.UTC {
		return 0, errors.New("expected UTC since")
	}
	key := tenantID + "|" + createdBy
	return m.usage[key], nil
}

func (m *quotaMockStore) LLMTokenUsageSplitSince(_ context.Context, tenantID, createdBy string, since time.Time) (store.LLMTokenUsage, error) {
	m.splitCalls++
	if m.err != nil {
		return store.LLMTokenUsage{}, m.err
	}
	if since.Location() != time.UTC {
		return store.LLMTokenUsage{}, errors.New("expected UTC since")
	}
	return m.split[tenantID+"|"+createdBy], nil
}

func TestEnforceTokenBudgetsTenantAndUser(t *testing.T) {
	job := &store.LLMAnalysisJob{JobID: "j1", FindingID: "f1", CreatedBy: "alice"}
	mock := &quotaMockStore{usage: map[string]int64{"acme|": 120, "acme|alice": 60, "acme|bob": 10}}
	svc := &Service{
		store: mock,
		cfg: config.Config{LLM: config.LLMConfig{
			TenantID: "acme", MaxTokensPerDay: 100, MaxTokensPerUserPerDay: 50,
		}},
	}
	err := svc.enforceTokenBudgets(context.Background(), job)
	if err == nil || !strings.Contains(err.Error(), "daily token budget exceeded for tenant acme") {
		t.Fatalf("tenant over budget err = %v", err)
	}

	mock.usage["acme|"] = 40
	err = svc.enforceTokenBudgets(context.Background(), job)
	if err == nil || !strings.Contains(err.Error(), "daily token budget exceeded for user alice") {
		t.Fatalf("user over budget err = %v", err)
	}

	bob := &store.LLMAnalysisJob{JobID: "j2", FindingID: "f2", CreatedBy: "bob"}
	if err := svc.enforceTokenBudgets(context.Background(), bob); err != nil {
		t.Fatalf("bob under budget err = %v", err)
	}
	// Tenant total checked first, then per-user.
	if mock.calls != 5 {
		t.Fatalf("usage queries = %d, want 5", mock.calls)
	}

	// Zero limits are unlimited and do not query the store.
	mock.calls = 0
	svc.cfg.LLM.MaxTokensPerDay = 0
	svc.cfg.LLM.MaxTokensPerUserPerDay = 0
	if err := svc.enforceTokenBudgets(context.Background(), job); err != nil || mock.calls != 0 {
		t.Fatalf("unlimited budgets err=%v calls=%d", err, mock.calls)
	}

	// Store failures fail closed.
	svc.cfg.LLM.MaxTokensPerDay = 100
	mock.err = errors.New("db down")
	if err := svc.enforceTokenBudgets(context.Background(), job); err == nil || !strings.Contains(err.Error(), "budget check failed") {
		t.Fatalf("store error err = %v", err)
	}

	// No job creator skips the per-user check.
	mock.err = nil
	mock.usage["acme|"] = 10
	svc.cfg.LLM.MaxTokensPerUserPerDay = 50
	anon := &store.LLMAnalysisJob{JobID: "j3", FindingID: "f3"}
	if err := svc.enforceTokenBudgets(context.Background(), anon); err != nil {
		t.Fatalf("anonymous job err = %v", err)
	}

	// Budgets without a usage store fail closed.
	noStore := &Service{cfg: config.Config{LLM: config.LLMConfig{MaxTokensPerDay: 10}}}
	if err := noStore.enforceTokenBudgets(context.Background(), job); err == nil || !strings.Contains(err.Error(), "without a usage store") {
		t.Fatalf("nil store err = %v", err)
	}
}

func TestEnforceDailyCostBudget(t *testing.T) {
	job := &store.LLMAnalysisJob{JobID: "j1", FindingID: "f1", CreatedBy: "alice"}
	mock := &quotaMockStore{split: map[string]store.LLMTokenUsage{
		"acme|": {Input: 400_000, Output: 100_000},
	}}
	svc := &Service{
		store: mock,
		cfg: config.Config{LLM: config.LLMConfig{
			TenantID: "acme", MaxCostUSDPerDay: 2.0,
			InputCostPerMillionUSD: 1.0, OutputCostPerMillionUSD: 10.0,
		}},
	}
	// 400k*$1/M + 100k*$10/M = $1.40, under the $2 budget.
	if err := svc.enforceTokenBudgets(context.Background(), job); err != nil {
		t.Fatalf("under cost budget err = %v", err)
	}
	if mock.splitCalls != 1 || mock.calls != 0 {
		t.Fatalf("usage calls split=%d total=%d, want 1/0", mock.splitCalls, mock.calls)
	}
	mock.split["acme|"] = store.LLMTokenUsage{Input: 1_500_000, Output: 100_000} // $2.50
	err := svc.enforceTokenBudgets(context.Background(), job)
	if err == nil || !strings.Contains(err.Error(), "daily cost budget exceeded for tenant acme") {
		t.Fatalf("over cost budget err = %v", err)
	}
	// Cost budget without pricing fails closed; store errors fail closed.
	svc.cfg.LLM.InputCostPerMillionUSD = 0
	svc.cfg.LLM.OutputCostPerMillionUSD = 0
	if err := svc.enforceTokenBudgets(context.Background(), job); err == nil || !strings.Contains(err.Error(), "requires non-zero token prices") {
		t.Fatalf("missing prices err = %v", err)
	}
	svc.cfg.LLM.InputCostPerMillionUSD = 1
	mock.err = errors.New("db down")
	if err := svc.enforceTokenBudgets(context.Background(), job); err == nil || !strings.Contains(err.Error(), "cost budget check failed") {
		t.Fatalf("store error err = %v", err)
	}
}

func TestProviderCallBlockedByDailyTokenBudget(t *testing.T) {
	var providerCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		providerCalls++
		chatCompletion(w, `{"verdict":"confirmed","adjusted_severity":null,"confidence":0.9,"reasoning":"ok","evidence_citations":["ev-1"],"abstention_reason":null}`)
	}))
	defer srv.Close()
	mock := &quotaMockStore{usage: map[string]int64{"acme|": 200}}
	svc := &Service{
		store:  mock,
		mode:   ModeAnalysisOnly,
		client: srv.Client(),
		cfg: config.Config{LLM: config.LLMConfig{
			BaseURL: srv.URL, APIKeyValue: "test-key", ModelAnalysis: "m",
			CapabilityMode: "analysis_only", TenantID: "acme", MaxTokensPerDay: 100,
		}},
	}
	job := &store.LLMAnalysisJob{JobID: "j1", FindingID: "f1", CreatedBy: "alice"}
	_, _, err := svc.callLLMForVerdict(context.Background(), job, []byte(`{}`), "false-positive-triage")
	if err == nil || !strings.Contains(err.Error(), "daily token budget exceeded for tenant acme") {
		t.Fatalf("callLLMForVerdict err = %v", err)
	}
	if providerCalls != 0 {
		t.Fatalf("provider called %d times despite exhausted budget", providerCalls)
	}
	// Remediation path is gated too.
	_, _, err = svc.callLLMForRemediation(context.Background(), job, []byte(`{}`))
	if err == nil || !strings.Contains(err.Error(), "daily token budget exceeded") {
		t.Fatalf("callLLMForRemediation err = %v", err)
	}
	if providerCalls != 0 {
		t.Fatalf("provider called %d times despite exhausted remediation budget", providerCalls)
	}
}

func TestEnforceDailyUserCostBudget(t *testing.T) {
	job := &store.LLMAnalysisJob{JobID: "j1", FindingID: "f1", CreatedBy: "alice"}
	mock := &quotaMockStore{split: map[string]store.LLMTokenUsage{
		"acme|alice": {Input: 300_000, Output: 50_000},
	}}
	svc := &Service{
		store: mock,
		cfg: config.Config{LLM: config.LLMConfig{
			TenantID: "acme", MaxCostUSDPerUserPerDay: 1.0,
			InputCostPerMillionUSD: 1.0, OutputCostPerMillionUSD: 10.0,
		}},
	}
	// alice: 0.3M*$1 + 0.05M*$10 = $0.80, under the $1.00 per-user budget.
	if err := svc.enforceTokenBudgets(context.Background(), job); err != nil {
		t.Fatalf("under user cost budget err = %v", err)
	}
	if mock.splitCalls != 1 || mock.calls != 0 {
		t.Fatalf("usage calls split=%d total=%d, want 1/0 (tenant budget disabled)", mock.splitCalls, mock.calls)
	}
	// Another user with no usage is unaffected.
	bob := &store.LLMAnalysisJob{JobID: "j2", FindingID: "f2", CreatedBy: "bob"}
	if err := svc.enforceTokenBudgets(context.Background(), bob); err != nil {
		t.Fatalf("bob under user cost budget err = %v", err)
	}
	// alice exceeds the per-user budget: 1.2M input + 0.05M output = $1.70.
	mock.split["acme|alice"] = store.LLMTokenUsage{Input: 1_200_000, Output: 50_000}
	err := svc.enforceTokenBudgets(context.Background(), job)
	if err == nil || !strings.Contains(err.Error(), "daily cost budget exceeded for user alice") {
		t.Fatalf("over user cost budget err = %v", err)
	}
	// Tenant cost budget is checked first and reported separately.
	mock.split["acme|"] = store.LLMTokenUsage{Input: 5_000_000}
	svc.cfg.LLM.MaxCostUSDPerDay = 2.0
	err = svc.enforceTokenBudgets(context.Background(), job)
	if err == nil || !strings.Contains(err.Error(), "daily cost budget exceeded for tenant acme") {
		t.Fatalf("tenant cost budget precedence err = %v", err)
	}
	svc.cfg.LLM.MaxCostUSDPerDay = 0
	// Missing pricing fails closed for per-user budgets.
	svc.cfg.LLM.InputCostPerMillionUSD = 0
	svc.cfg.LLM.OutputCostPerMillionUSD = 0
	if err := svc.enforceTokenBudgets(context.Background(), job); err == nil || !strings.Contains(err.Error(), "user cost budget requires non-zero token prices") {
		t.Fatalf("missing prices err = %v", err)
	}
	svc.cfg.LLM.InputCostPerMillionUSD = 1.0
	// Store failures fail closed.
	mock.err = errors.New("db down")
	if err := svc.enforceTokenBudgets(context.Background(), job); err == nil || !strings.Contains(err.Error(), "user cost budget check failed") {
		t.Fatalf("store error err = %v", err)
	}
	mock.err = nil
	// Jobs without a creator skip the per-user check without querying splits.
	mock.splitCalls = 0
	anon := &store.LLMAnalysisJob{JobID: "j3", FindingID: "f3"}
	if err := svc.enforceTokenBudgets(context.Background(), anon); err != nil || mock.splitCalls != 0 {
		t.Fatalf("anonymous user cost check err=%v splitCalls=%d", err, mock.splitCalls)
	}
	if err := svc.enforceTokenBudgets(context.Background(), nil); err != nil || mock.splitCalls != 0 {
		t.Fatalf("nil job user cost check err=%v splitCalls=%d", err, mock.splitCalls)
	}
}

func TestNewServiceAirGappedMode(t *testing.T) {
	// Standard mode requires an API key.
	standard := NewService(nil, config.Config{LLM: config.LLMConfig{
		BaseURL: "https://provider.example/v1", CapabilityMode: "analysis_only",
	}})
	if standard.Mode() != ModeDisabled {
		t.Fatalf("standard mode without key = %q, want disabled", standard.Mode())
	}
	// Air-gapped local endpoint works without an API key and uses a local-only client.
	airGapped := NewService(nil, config.Config{LLM: config.LLMConfig{
		BaseURL: "http://127.0.0.1:11434/v1", CapabilityMode: "analysis_only", AirGapped: true,
	}})
	if airGapped.Mode() != ModeAnalysisOnly {
		t.Fatalf("air-gapped mode without key = %q, want analysis_only", airGapped.Mode())
	}
	if airGapped.client == nil {
		t.Fatal("air-gapped service must configure an HTTP client")
	}
	// Air-gapped still requires a base URL.
	noURL := NewService(nil, config.Config{LLM: config.LLMConfig{CapabilityMode: "analysis_only", AirGapped: true}})
	if noURL.Mode() != ModeDisabled {
		t.Fatalf("air-gapped without base URL = %q, want disabled", noURL.Mode())
	}
}
