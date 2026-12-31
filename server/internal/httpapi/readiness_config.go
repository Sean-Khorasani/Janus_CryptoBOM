package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"
	"github.com/janus-cbom/janus/server/internal/readiness"
	"github.com/janus-cbom/janus/server/internal/store"
)

// readinessConfig handles GET/PUT /api/readiness/config. GET returns the caller
// tenant's effective scoring config (defaults if never customized); PUT/POST
// updates it for operator/admin callers only.
func (a *API) readinessConfig(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	switch r.Method {
	case http.MethodGet:
		cfg, err := a.store.GetReadinessConfig(r.Context(), tenant)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			writeError(w, err)
			return
		}
		if cfg == nil {
			c := readiness.DefaultConfig()
			cfg = &c
		}
		cfg.TenantID = tenant
		writeJSON(w, http.StatusOK, cfg)
	case http.MethodPut, http.MethodPost:
		if !requireWriteRole(w, r) {
			return
		}
		var cfg readiness.Config
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<15)).Decode(&cfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if cfg.FormulaVersion == "" {
			cfg.FormulaVersion = readiness.FormulaVersion
		}
		if err := readiness.Validate(cfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		actor := auditActor(r)
		cfg.TenantID = tenant
		if err := a.store.UpdateReadinessConfig(r.Context(), tenant, &cfg, actor); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor,
			Action:   "UPDATE_READINESS_CONFIG",
			Details:  "formula=" + cfg.FormulaVersion,
		})
		writeJSON(w, http.StatusOK, cfg)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}
