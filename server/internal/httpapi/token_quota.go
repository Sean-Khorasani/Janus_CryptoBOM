package httpapi

import (
	"sync"
	"time"
)

type tokenQuotaWindow struct {
	count   int
	resetAt time.Time
}

// tokenQuotaLimiter enforces per-API-token fixed one-minute request quotas.
// Each token gets its own window keyed by token_id; expired windows are swept
// when the map grows so churned or revoked tokens do not leak memory.
type tokenQuotaLimiter struct {
	mu      sync.Mutex
	windows map[string]*tokenQuotaWindow
}

func newTokenQuotaLimiter() *tokenQuotaLimiter {
	return &tokenQuotaLimiter{windows: map[string]*tokenQuotaWindow{}}
}

// Allow records one request for tokenID. It returns whether the request is
// allowed, the remaining requests in the current window (or -1 when limit <= 0),
// Retry-After seconds when denied, and the window reset unix timestamp.
func (l *tokenQuotaLimiter) Allow(tokenID string, limit int, now time.Time) (bool, int, int, int64) {
	if limit <= 0 {
		return true, -1, 0, 0
	}
	if tokenID == "" {
		tokenID = "unknown-token"
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.windows == nil {
		l.windows = map[string]*tokenQuotaWindow{}
	}
	if len(l.windows) > 4096 {
		for key, window := range l.windows {
			if !now.Before(window.resetAt) {
				delete(l.windows, key)
			}
		}
	}
	window := l.windows[tokenID]
	if window == nil || !now.Before(window.resetAt) {
		window = &tokenQuotaWindow{resetAt: now.Add(time.Minute)}
		l.windows[tokenID] = window
	}
	if window.count >= limit {
		retry := int(window.resetAt.Sub(now).Seconds() + 0.999)
		if retry < 1 {
			retry = 1
		}
		return false, 0, retry, window.resetAt.Unix()
	}
	window.count++
	return true, limit - window.count, 0, window.resetAt.Unix()
}
