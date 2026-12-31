package httpapi

import (
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net/http"
	"time"
)

// wsTicketTTL bounds how long a freshly minted WebSocket ticket is valid before
// it must be redeemed. Short by design — the dashboard requests one immediately
// before connecting.
const wsTicketTTL = 30 * time.Second

// WebSocket tickets are single-use credentials that authorize exactly one
// /api/ws upgrade (SEC). Browsers cannot set an Authorization header on a
// WebSocket, so the alternative was putting the session JWT in the query string
// where it leaks into proxy/access logs and browser history. Instead the client
// calls POST /api/ws/ticket with its bearer token (header-authed) and connects
// with ?ticket=. Tickets are stored in the shared database (store.Store) rather
// than process memory so a ticket issued by one HA replica can be consumed by
// another, and are removed atomically on first use so a leaked URL cannot be
// replayed.

func newWSTicketID() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// wsTicketIssue (POST /api/ws/ticket) returns a single-use ticket for the
// authenticated caller. It runs behind AuthMiddleware, so the bearer JWT is read
// from the Authorization header — never the URL.
func (a *API) wsTicketIssue(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a.store == nil {
		http.Error(w, "ticket store unavailable", http.StatusServiceUnavailable)
		return
	}
	user, _ := r.Context().Value(UserContextKey).(string)
	role, _ := r.Context().Value(RoleContextKey).(string)
	tenant := TenantFromContext(r.Context())
	id, err := newWSTicketID()
	if err == nil {
		err = a.store.IssueWSTicket(r.Context(), id, user, role, tenant, time.Now().Add(wsTicketTTL))
	}
	if err != nil {
		slog.Error("issue websocket ticket", "error", err)
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ticket":     id,
		"expires_in": int(wsTicketTTL.Seconds()),
	})
}

// serveWS validates the single-use ticket from ?ticket= and hands off to the
// hub. /api/ws bypasses JWT auth in AuthMiddleware precisely because the ticket
// is the credential here.
func (a *API) serveWS(w http.ResponseWriter, r *http.Request) {
	if a.store == nil {
		http.Error(w, "ticket store unavailable", http.StatusServiceUnavailable)
		return
	}
	_, _, tenant, ok, err := a.store.ConsumeWSTicket(r.Context(), r.URL.Query().Get("ticket"), time.Now())
	if err != nil {
		slog.Error("consume websocket ticket", "error", err)
		http.Error(w, "websocket ticket validation failed", http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "invalid or expired websocket ticket", http.StatusUnauthorized)
		return
	}
	a.wsHub.ServeWS(w, r, tenant)
}
