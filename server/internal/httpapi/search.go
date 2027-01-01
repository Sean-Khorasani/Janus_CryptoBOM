package httpapi

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/janus-cbom/janus/server/internal/store"
)

var validSearchTypes = map[string]bool{
	"asset":       true,
	"finding":     true,
	"component":   true,
	"certificate": true,
}

// search handles GET /api/search: a tenant-scoped global search across assets
// (including lifecycle metadata owner/business service/tags), findings,
// latest-scan components and TLS certificates.
func (a *API) search(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "q is required"})
		return
	}
	if len(q) > 200 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "q must be at most 200 characters"})
		return
	}
	limit := 20
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 50 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be an integer between 1 and 50"})
			return
		}
		limit = n
	}
	var typeFilter map[string]bool
	if raw := strings.TrimSpace(r.URL.Query().Get("type")); raw != "" {
		typeFilter = map[string]bool{}
		for _, part := range strings.Split(raw, ",") {
			t := strings.ToLower(strings.TrimSpace(part))
			if t == "" {
				continue
			}
			if !validSearchTypes[t] {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "type must be asset, finding, component or certificate"})
				return
			}
			typeFilter[t] = true
		}
		if len(typeFilter) == 0 {
			typeFilter = nil
		}
	}
	tenant := TenantFromContext(r.Context())
	res, err := a.store.SearchTenant(r.Context(), tenant, q, limit)
	if err != nil {
		writeError(w, err)
		return
	}
	if res == nil {
		res = &store.SearchResults{
			Query: q, Limit: limit,
			Assets: []store.SearchHit{}, Findings: []store.SearchHit{},
			Components: []store.SearchHit{}, Certificates: []store.SearchHit{},
		}
	}
	if typeFilter != nil {
		filtered := &store.SearchResults{
			Query:        res.Query,
			Limit:        res.Limit,
			Assets:       []store.SearchHit{},
			Findings:     []store.SearchHit{},
			Components:   []store.SearchHit{},
			Certificates: []store.SearchHit{},
		}
		if typeFilter["asset"] {
			filtered.Assets = res.Assets
		}
		if typeFilter["finding"] {
			filtered.Findings = res.Findings
		}
		if typeFilter["component"] {
			filtered.Components = res.Components
		}
		if typeFilter["certificate"] {
			filtered.Certificates = res.Certificates
		}
		filtered.Total = len(filtered.Assets) + len(filtered.Findings) + len(filtered.Components) + len(filtered.Certificates)
		res = filtered
	}
	res.Query = q
	res.Limit = limit
	writeJSON(w, http.StatusOK, res)
}
