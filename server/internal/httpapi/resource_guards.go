package httpapi

import (
	"log/slog"
	"net/http"
	"sync"
)

// concurrencyGuard enforces per-tenant and per-user concurrent (in-flight) HTTP
// request limits (JT-027). Unlike the per-IP per-minute RateLimit middleware
// (which bounds request rate over a minute), this bounds simultaneous in-flight
// work so a burst of slow or wedged requests from one tenant or user cannot
// exhaust server goroutines/DB pool capacity for other tenants.
//
// Limits of 0 disable the corresponding dimension (and negative values are
// clamped to 0 by config.FromEnv and treated as disabled here too).
// Long-lived WebSocket upgrades (/api/ws, which hijacks the connection and can
// legitimately stay open for hours) are exempt, matching bodyLimit and
// requestLogger.
type concurrencyGuard struct {
	tenantMax int
	userMax   int

	mu      sync.Mutex
	tenants map[string]int // tenant ID -> active count (entries deleted at 0)
	users   map[string]int // tenant + "\x00" + username -> active count (deleted at 0)
}

func newConcurrencyGuard(tenantMax, userMax int) *concurrencyGuard {
	if tenantMax < 0 {
		tenantMax = 0
	}
	if userMax < 0 {
		userMax = 0
	}
	return &concurrencyGuard{
		tenantMax: tenantMax,
		userMax:   userMax,
		tenants:   make(map[string]int),
		users:     make(map[string]int),
	}
}

func (g *concurrencyGuard) activeCounts() (int, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.tenants), len(g.users)
}

// release decrements tracked counters and removes zeroed keys so memory stays
// bounded to currently in-flight tenants/users rather than all seen identities.
func (g *concurrencyGuard) release(tenant, userKey string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if tenant != "" {
		if n := g.tenants[tenant] - 1; n <= 0 {
			delete(g.tenants, tenant)
		} else {
			g.tenants[tenant] = n
		}
	}
	if userKey != "" {
		if n := g.users[userKey] - 1; n <= 0 {
			delete(g.users, userKey)
		} else {
			g.users[userKey] = n
		}
	}
}

func writeConcurrencyRejected(w http.ResponseWriter, code, message string) {
	w.Header().Set("Retry-After", "1")
	writeJSON(w, http.StatusTooManyRequests, map[string]string{
		"error": message,
		"code":  code,
	})
}

func (g *concurrencyGuard) handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if (g.tenantMax <= 0 && g.userMax <= 0) || r.URL.Path == "/api/ws" {
			next.ServeHTTP(w, r)
			return
		}

		tenant := TenantFromContext(r.Context())
		username, _ := r.Context().Value(UserContextKey).(string)
		userKey := ""
		if username != "" {
			userKey = tenant + "\x00" + username
		}

		// Atomic check-and-increment under one mutex: concurrent arrivals can
		// never observe a stale count and exceed either limit.
		g.mu.Lock()
		if g.tenantMax > 0 && g.tenants[tenant] >= g.tenantMax {
			g.mu.Unlock()
			slog.Debug("tenant HTTP concurrency limit reached", "tenant", tenant)
			writeConcurrencyRejected(w, "tenant_concurrency_limit", "tenant concurrent request limit exceeded; retry shortly")
			return
		}
		if g.userMax > 0 && userKey != "" && g.users[userKey] >= g.userMax {
			g.mu.Unlock()
			slog.Debug("user HTTP concurrency limit reached", "tenant", tenant)
			writeConcurrencyRejected(w, "user_concurrency_limit", "user concurrent request limit exceeded; retry shortly")
			return
		}
		if tenant != "" {
			g.tenants[tenant]++
		}
		if userKey != "" {
			g.users[userKey]++
		}
		g.mu.Unlock()

		// Deferred release guarantees slot reclamation on normal return AND on
		// panic unwinding (before panicRecovery converts the panic to 500).
		defer g.release(tenant, userKey)
		next.ServeHTTP(w, r)
	})
}

// (a *API) concurrencyGuard wraps next with the API's shared concurrency limiter,
// initialized lazily so tests constructing API structs directly work too.
func (a *API) concurrencyGuard(next http.Handler) http.Handler {
	a.concInit.Do(func() {
		a.conc = newConcurrencyGuard(a.cfg.TenantMaxInflight, a.cfg.UserMaxInflight)
	})
	return a.conc.handler(next)
}
