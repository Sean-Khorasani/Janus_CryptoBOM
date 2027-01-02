package httpapi

import (
	"net/http"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

const crisisPortfolioSchemaVersion = "janus-crisis-portfolio-v1"

type crisisPortfolioResponse struct {
	SchemaVersion     string                         `json:"schema_version"`
	TenantID          string                         `json:"tenant_id"`
	GeneratedAt       time.Time                      `json:"generated_at"`
	Summary           store.CrisisPortfolioSummary   `json:"summary"`
	Services          []store.CrisisPortfolioService `json:"services"`
	ServicesTruncated bool                           `json:"services_truncated"`
}

// crisisPortfolio handles GET /api/crisis/portfolio: a tenant-scoped,
// SQL-aggregated portfolio view across crisis plans, actions, SLA breaches
// and open business-service exposure.
func (a *API) crisisPortfolio(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	portfolio, err := a.store.CrisisPortfolio(r.Context(), tenant, time.Now().UTC())
	if err != nil {
		writeError(w, err)
		return
	}
	if portfolio.Services == nil {
		portfolio.Services = []store.CrisisPortfolioService{}
	}
	writeJSON(w, http.StatusOK, crisisPortfolioResponse{
		SchemaVersion:     crisisPortfolioSchemaVersion,
		TenantID:          portfolio.TenantID,
		GeneratedAt:       portfolio.GeneratedAt,
		Summary:           portfolio.Summary,
		Services:          portfolio.Services,
		ServicesTruncated: portfolio.ServicesTruncated,
	})
}
