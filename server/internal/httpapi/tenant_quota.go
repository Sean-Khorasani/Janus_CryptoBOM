package httpapi

import (
	"context"
	"net/http"
	"strconv"
	"time"
)

type tenantQuotaLimitEntry struct {
	limit     int
	expiresAt time.Time
}

const tenantQuotaCacheTTL = 15 * time.Second

// tenantAPIRateLimit resolves the caller tenant's optional per-minute request
// quota, caching settings briefly so the guard does not hit the store on every
// request. Store errors fail open (0) so a settings outage cannot block all
// tenant traffic; the global per-IP limiter still applies.
func (a *API) tenantAPIRateLimit(ctx context.Context, tenant string) int {
	if tenant == "" {
		return 0
	}
	a.tenantQuotaMu.Lock()
	if a.tenantQuotaLimits != nil {
		if entry, ok := a.tenantQuotaLimits[tenant]; ok && time.Now().Before(entry.expiresAt) {
			a.tenantQuotaMu.Unlock()
			return entry.limit
		}
	}
	a.tenantQuotaMu.Unlock()
	if a.store == nil {
		return 0
	}
	settings, err := a.store.GetTenantSettings(ctx, tenant)
	if err != nil {
		return 0
	}
	limit := 0
	if settings != nil {
		limit = settings.APIRateLimitPerMinute
		if limit < 0 || limit > 100000 {
			limit = 0
		}
	}
	a.tenantQuotaMu.Lock()
	if a.tenantQuotaLimits == nil {
		a.tenantQuotaLimits = map[string]tenantQuotaLimitEntry{}
	}
	a.tenantQuotaLimits[tenant] = tenantQuotaLimitEntry{limit: limit, expiresAt: time.Now().Add(tenantQuotaCacheTTL)}
	a.tenantQuotaMu.Unlock()
	return limit
}

func (a *API) tenantQuotaLimiter() *tokenQuotaLimiter {
	a.tenantQuotaMu.Lock()
	defer a.tenantQuotaMu.Unlock()
	if a.tenantQuotas == nil {
		a.tenantQuotas = newTokenQuotaLimiter()
	}
	return a.tenantQuotas
}

// tenantRequestQuotaGuard enforces each tenant's configured API rate quota
// (tenant_settings.api_rate_limit_per_minute, 0 = no tenant-level limit) with
// a fixed one-minute window and Retry-After on exhaustion. Only authenticated
// requests with a tenant context are counted.
func (a *API) tenantRequestQuotaGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tenant, _ := r.Context().Value(TenantContextKey).(string)
		if tenant != "" {
			limit := a.tenantAPIRateLimit(r.Context(), tenant)
			if limit > 0 {
				allowed, remaining, retryAfter, resetUnix := a.tenantQuotaLimiter().Allow("tenant:"+tenant, limit, time.Now())
				w.Header().Set("X-Tenant-RateLimit-Limit", strconv.Itoa(limit))
				w.Header().Set("X-Tenant-RateLimit-Remaining", strconv.Itoa(remaining))
				w.Header().Set("X-Tenant-RateLimit-Reset", strconv.FormatInt(resetUnix, 10))
				if !allowed {
					w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
					writeJSON(w, http.StatusTooManyRequests, map[string]string{
						"error":       "tenant rate limit exceeded",
						"retry_after": strconv.Itoa(retryAfter),
					})
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}
