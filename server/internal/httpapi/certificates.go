package httpapi

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

var validCertificateStates = map[string]bool{
	"expired":      true,
	"expiring_30d": true,
	"expiring_90d": true,
	"valid":        true,
	"unknown":      true,
}

// certificates handles GET /api/certificates: tenant-scoped TLS certificate
// inventory with expiry state, host/text filtering and limit/offset paging.
func (a *API) certificates(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	stateFilter := strings.ToLower(strings.TrimSpace(q.Get("state")))
	if stateFilter != "" && !validCertificateStates[stateFilter] {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "state must be expired, expiring_30d, expiring_90d, valid or unknown"})
		return
	}
	limit := 100
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 500 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be an integer between 1 and 500"})
			return
		}
		limit = n
	}
	offset := 0
	if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "offset must be a non-negative integer"})
			return
		}
		offset = n
	}
	var cursor *certificateCursor
	if rawCursor := strings.TrimSpace(q.Get("cursor")); rawCursor != "" {
		if offset != 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cursor pagination requires offset=0"})
			return
		}
		decoded, err := decodeCertificateCursor(rawCursor)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		cursor = decoded
	}
	hostFilter := strings.TrimSpace(q.Get("host_uuid"))
	search := strings.ToLower(strings.TrimSpace(q.Get("q")))

	tenant := TenantFromContext(r.Context())
	certs, err := a.store.ListCertificatesForTenant(r.Context(), tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	now := time.Now()
	filtered := make([]store.TLSCertificate, 0, len(certs))
	for _, c := range certs {
		state, days := store.ComputeCertificateExpiry(c.NotAfter, now)
		c.State = state
		c.DaysUntilExpiry = days
		if stateFilter != "" && c.State != stateFilter {
			continue
		}
		if hostFilter != "" && c.HostUUID != hostFilter {
			continue
		}
		if search != "" {
			hay := strings.ToLower(c.Subject + " " + c.Issuer + " " + c.Target + " " + c.CipherSuite + " " + c.Hostname + " " + c.CertID + " " + c.HostUUID)
			if !strings.Contains(hay, search) {
				continue
			}
		}
		filtered = append(filtered, c)
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		return certificateInventoryBefore(filtered[i], filtered[j])
	})
	total := len(filtered)
	if cursor != nil {
		start := 0
		for start < len(filtered) && !certificateInventoryAfterCursor(filtered[start], *cursor) {
			start++
		}
		filtered = filtered[start:]
	}
	if offset > len(filtered) {
		offset = len(filtered)
	}
	end := offset + limit
	if end > len(filtered) {
		end = len(filtered)
	}
	page := filtered[offset:end]
	w.Header().Set("X-Total-Count", fmt.Sprintf("%d", total))
	if len(page) > 0 && len(page) == limit {
		last := page[len(page)-1]
		w.Header().Set("X-Next-Cursor", encodeCertificateCursor(last.NotAfter, last.CertID))
	}
	writeJSON(w, http.StatusOK, page)
}

// certificateInventoryBefore defines the deterministic certificate inventory
// order: soonest expiry first with unknown expiry last, then cert_id ascending.
func certificateInventoryBefore(a, b store.TLSCertificate) bool {
	if a.NotAfter == nil && b.NotAfter == nil {
		return a.CertID < b.CertID
	}
	if a.NotAfter == nil {
		return false
	}
	if b.NotAfter == nil {
		return true
	}
	if a.NotAfter.Equal(*b.NotAfter) {
		return a.CertID < b.CertID
	}
	return a.NotAfter.Before(*b.NotAfter)
}

func certificateInventoryAfterCursor(c store.TLSCertificate, cursor certificateCursor) bool {
	if c.NotAfter == nil && cursor.NotAfter == nil {
		return c.CertID > cursor.CertID
	}
	if c.NotAfter == nil {
		return cursor.NotAfter != nil
	}
	if cursor.NotAfter == nil {
		return false
	}
	if c.NotAfter.Equal(*cursor.NotAfter) {
		return c.CertID > cursor.CertID
	}
	return c.NotAfter.After(*cursor.NotAfter)
}
