package llm

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

// defaultMaxTokens is the per-call output token cap used when the operator has not
// set JANUS_LLM_MAX_TOKENS_PER_REQUEST.
const defaultMaxTokens = 800

// rateLimiter is a simple sliding-window limiter: at most `limit` events per
// `window`. A limit <= 0 disables limiting (allow always returns true). It is the
// cost/abuse guard behind JANUS_LLM_MAX_REQUESTS_PER_MINUTE (LLM-002/004).
type rateLimiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	events []time.Time
	now    func() time.Time // injectable for deterministic tests
}

func newRateLimiter(limit int, window time.Duration) *rateLimiter {
	return &rateLimiter{limit: limit, window: window, now: time.Now}
}

// allow reports whether an event may proceed now, recording it if so. It evicts
// events older than the window before checking the limit. Safe for concurrent use.
func (r *rateLimiter) allow() bool {
	if r == nil || r.limit <= 0 {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cutoff := r.now().Add(-r.window)
	kept := r.events[:0]
	for _, t := range r.events {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	r.events = kept
	if len(r.events) >= r.limit {
		return false
	}
	r.events = append(r.events, r.now())
	return true
}

// maxTokens resolves the per-call output token cap from config, falling back to
// the default when unset (0).
func maxTokens(configured int) int {
	if configured > 0 {
		return configured
	}
	return defaultMaxTokens
}

// enforceTokenBudgets blocks provider calls when the tenant's or the job
// creator's cumulative token usage since UTC midnight has reached the
// configured daily quota. Limits <= 0 are unlimited. The usage query is
// tenant-scoped through the finding's asset tenant. USD cost budgets are
// enforced for the tenant (MaxCostUSDPerDay) and per job creator
// (MaxCostUSDPerUserPerDay) using input/output token prices.
func (s *Service) enforceTokenBudgets(ctx context.Context, job *store.LLMAnalysisJob) error {
	tenantLimit := s.cfg.LLM.MaxTokensPerDay
	userLimit := s.cfg.LLM.MaxTokensPerUserPerDay
	costLimit := s.cfg.LLM.MaxCostUSDPerDay
	userCostLimit := s.cfg.LLM.MaxCostUSDPerUserPerDay
	if tenantLimit <= 0 && userLimit <= 0 && costLimit <= 0 && userCostLimit <= 0 {
		return nil
	}
	if s.store == nil {
		return fmt.Errorf("LLM budget cannot be enforced without a usage store")
	}
	tenant := s.cfg.LLM.TenantID
	if tenant == "" {
		tenant = "default"
	}
	now := time.Now().UTC()
	since := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	if tenantLimit > 0 {
		used, err := s.store.LLMTokenUsageSince(ctx, tenant, "", since)
		if err != nil {
			return fmt.Errorf("LLM token budget check failed: %w", err)
		}
		if used >= int64(tenantLimit) {
			return fmt.Errorf("LLM daily token budget exceeded for tenant %s: %d/%d tokens today", tenant, used, tenantLimit)
		}
	}
	if userLimit > 0 && job != nil && job.CreatedBy != "" {
		used, err := s.store.LLMTokenUsageSince(ctx, tenant, job.CreatedBy, since)
		if err != nil {
			return fmt.Errorf("LLM token budget check failed: %w", err)
		}
		if used >= int64(userLimit) {
			return fmt.Errorf("LLM daily token budget exceeded for user %s: %d/%d tokens today", job.CreatedBy, used, userLimit)
		}
	}
	if costLimit > 0 || (userCostLimit > 0 && job != nil && job.CreatedBy != "") {
		inputRate := s.cfg.LLM.InputCostPerMillionUSD
		outputRate := s.cfg.LLM.OutputCostPerMillionUSD
		if inputRate <= 0 && outputRate <= 0 {
			if costLimit > 0 {
				return fmt.Errorf("LLM cost budget requires non-zero token prices")
			}
			return fmt.Errorf("LLM user cost budget requires non-zero token prices")
		}
		if costLimit > 0 {
			usage, err := s.store.LLMTokenUsageSplitSince(ctx, tenant, "", since)
			if err != nil {
				return fmt.Errorf("LLM cost budget check failed: %w", err)
			}
			cost := (float64(usage.Input)*inputRate + float64(usage.Output)*outputRate) / 1_000_000
			if cost >= costLimit {
				return fmt.Errorf("LLM daily cost budget exceeded for tenant %s: $%.4f/$%.2f today", tenant, cost, costLimit)
			}
		}
		if userCostLimit > 0 && job != nil && job.CreatedBy != "" {
			usage, err := s.store.LLMTokenUsageSplitSince(ctx, tenant, job.CreatedBy, since)
			if err != nil {
				return fmt.Errorf("LLM user cost budget check failed: %w", err)
			}
			cost := (float64(usage.Input)*inputRate + float64(usage.Output)*outputRate) / 1_000_000
			if cost >= userCostLimit {
				return fmt.Errorf("LLM daily cost budget exceeded for user %s: $%.4f/$%.2f today", job.CreatedBy, cost, userCostLimit)
			}
		}
	}
	return nil
}
