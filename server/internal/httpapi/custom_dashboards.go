package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

const (
	maxDashboardsPerTenant = 50
	maxDashboardWidgets    = 30
)

var dashboardWidgetTypes = map[string]bool{
	"overview":             true,
	"posture_trends":       true,
	"remediation":          true,
	"mitigation_windows":   true,
	"risk_register":        true,
	"findings_by_severity": true,
	"asset_posture":        true,
	"compliance_matrix":    true,
}

type customDashboardRequest struct {
	Name        string                  `json:"name"`
	Description string                  `json:"description"`
	Widgets     []store.DashboardWidget `json:"widgets"`
}

func validateCustomDashboardRequest(req *customDashboardRequest) string {
	req.Name = strings.TrimSpace(req.Name)
	req.Description = strings.TrimSpace(req.Description)
	if !validRiskText(req.Name, 120, false, false) {
		return "name must be 1-120 characters without control characters"
	}
	if !validRiskText(req.Description, 512, true, true) {
		return "description must be at most 512 characters"
	}
	if len(req.Widgets) == 0 {
		return "at least one widget is required"
	}
	if len(req.Widgets) > maxDashboardWidgets {
		return fmt.Sprintf("at most %d widgets are allowed", maxDashboardWidgets)
	}
	for i := range req.Widgets {
		widget := &req.Widgets[i]
		widget.Type = strings.ToLower(strings.TrimSpace(widget.Type))
		widget.Title = strings.TrimSpace(widget.Title)
		widget.Width = strings.ToLower(strings.TrimSpace(widget.Width))
		if widget.Width == "" {
			widget.Width = "full"
		}
		if !dashboardWidgetTypes[widget.Type] {
			return fmt.Sprintf("widgets[%d].type is not supported", i)
		}
		if !validRiskText(widget.Title, 120, true, false) {
			return fmt.Sprintf("widgets[%d].title must be at most 120 characters", i)
		}
		if widget.Width != "full" && widget.Width != "half" {
			return fmt.Sprintf("widgets[%d].width must be full or half", i)
		}
	}
	return ""
}

func dashboardNameTaken(list []store.CustomDashboard, name, exceptID string) bool {
	for _, dashboard := range list {
		if dashboard.Name == name && dashboard.DashboardID != exceptID {
			return true
		}
	}
	return false
}

// customDashboards handles GET/POST /api/dashboards: tenant-scoped saved
// dashboard layouts. Reads are available to authenticated users; writes
// require operator/admin.
func (a *API) customDashboards(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	switch r.Method {
	case http.MethodGet:
		dashboards, err := a.store.ListCustomDashboards(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		if dashboards == nil {
			dashboards = []store.CustomDashboard{}
		}
		w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(dashboards)))
		writeJSON(w, http.StatusOK, dashboards)
	case http.MethodPost:
		if !requireWriteRole(w, r) {
			return
		}
		var req customDashboardRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if problem := validateCustomDashboardRequest(&req); problem != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
			return
		}
		existing, err := a.store.ListCustomDashboards(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		if dashboardNameTaken(existing, req.Name, "") {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "dashboard name already exists"})
			return
		}
		if len(existing) >= maxDashboardsPerTenant {
			writeJSON(w, http.StatusConflict, map[string]string{"error": fmt.Sprintf("dashboard limit reached (%d)", maxDashboardsPerTenant)})
			return
		}
		actor := auditActor(r)
		saved, err := a.store.CreateCustomDashboard(r.Context(), &store.CustomDashboard{
			TenantID: tenant, Name: req.Name, Description: req.Description,
			Widgets: req.Widgets, CreatedBy: actor, UpdatedBy: actor,
		})
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Action:  "DASHBOARD_CREATE",
			Details: fmt.Sprintf("dashboard_id=%s name=%s widgets=%d", saved.DashboardID, saved.Name, len(saved.Widgets)),
		})
		writeJSON(w, http.StatusCreated, saved)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// customDashboardItem handles GET/PUT/DELETE /api/dashboards/{dashboard_id}.
func (a *API) customDashboardItem(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	rawID := strings.TrimPrefix(r.URL.Path, "/api/dashboards/")
	dashboardID, err := url.PathUnescape(rawID)
	if err != nil || strings.TrimSpace(dashboardID) == "" || strings.Contains(dashboardID, "/") || len(dashboardID) > 128 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "dashboard not found"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		dashboard, err := a.store.GetCustomDashboard(r.Context(), tenant, dashboardID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "dashboard not found"})
				return
			}
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, dashboard)
	case http.MethodPut:
		if !requireWriteRole(w, r) {
			return
		}
		var req customDashboardRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if problem := validateCustomDashboardRequest(&req); problem != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
			return
		}
		if _, err := a.store.GetCustomDashboard(r.Context(), tenant, dashboardID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "dashboard not found"})
				return
			}
			writeError(w, err)
			return
		}
		existing, err := a.store.ListCustomDashboards(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		if dashboardNameTaken(existing, req.Name, dashboardID) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "dashboard name already exists"})
			return
		}
		saved, err := a.store.UpdateCustomDashboard(r.Context(), &store.CustomDashboard{
			TenantID: tenant, DashboardID: dashboardID, Name: req.Name,
			Description: req.Description, Widgets: req.Widgets, UpdatedBy: auditActor(r),
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "dashboard not found"})
				return
			}
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Action:  "DASHBOARD_UPDATE",
			Details: fmt.Sprintf("dashboard_id=%s name=%s widgets=%d", saved.DashboardID, saved.Name, len(saved.Widgets)),
		})
		writeJSON(w, http.StatusOK, saved)
	case http.MethodDelete:
		if !requireWriteRole(w, r) {
			return
		}
		deleted, err := a.store.DeleteCustomDashboard(r.Context(), tenant, dashboardID)
		if err != nil {
			writeError(w, err)
			return
		}
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "dashboard not found"})
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Action:  "DASHBOARD_DELETE",
			Details: fmt.Sprintf("dashboard_id=%s", dashboardID),
		})
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "dashboard_id": dashboardID})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}
