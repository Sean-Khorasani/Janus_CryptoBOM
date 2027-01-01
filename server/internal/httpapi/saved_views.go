package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/janus-cbom/janus/server/internal/store"
)

const maxSavedViewsPerTenant = 100

type findingSavedViewRequest struct {
	Name          string  `json:"name"`
	Search        string  `json:"search"`
	SlaOnly       bool    `json:"sla_only"`
	MinConfidence float64 `json:"min_confidence"`
	SortCol       string  `json:"sort_col"`
	SortDir       string  `json:"sort_dir"`
}

func validateFindingSavedView(req *findingSavedViewRequest) string {
	req.Name = strings.TrimSpace(req.Name)
	req.Search = strings.TrimSpace(req.Search)
	req.SortCol = strings.ToLower(strings.TrimSpace(req.SortCol))
	req.SortDir = strings.ToLower(strings.TrimSpace(req.SortDir))
	if req.Name == "" || utf8.RuneCountInString(req.Name) > 64 {
		return "name must be 1-64 characters"
	}
	if utf8.RuneCountInString(req.Search) > 200 {
		return "search must be at most 200 characters"
	}
	if !(req.MinConfidence >= 0 && req.MinConfidence <= 1) {
		return "min_confidence must be between 0 and 1"
	}
	if req.SortCol != "" && req.SortCol != "severity" && req.SortCol != "algorithm" {
		return "sort_col must be empty, severity or algorithm"
	}
	if req.SortDir != "" && req.SortDir != "asc" && req.SortDir != "desc" {
		return "sort_dir must be empty, asc or desc"
	}
	if (req.SortCol == "") != (req.SortDir == "") {
		return "sort_col and sort_dir must both be set or both empty"
	}
	return ""
}

// findingViews handles GET/POST /api/findings/views: tenant-shared saved
// findings views. Reads are available to authenticated users; writes require
// operator/admin.
func (a *API) findingViews(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	switch r.Method {
	case http.MethodGet:
		views, err := a.store.ListFindingSavedViews(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		if views == nil {
			views = []store.FindingSavedView{}
		}
		w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(views)))
		writeJSON(w, http.StatusOK, views)
	case http.MethodPost:
		if !requireWriteRole(w, r) {
			return
		}
		var req findingSavedViewRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if msg := validateFindingSavedView(&req); msg != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
		existing, err := a.store.ListFindingSavedViews(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		foundByName := false
		for _, view := range existing {
			if view.Name == req.Name {
				foundByName = true
				break
			}
		}
		if !foundByName && len(existing) >= maxSavedViewsPerTenant {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "saved view limit reached (100)"})
			return
		}
		saved, err := a.store.UpsertFindingSavedView(r.Context(), &store.FindingSavedView{
			TenantID:      tenant,
			Name:          req.Name,
			Search:        req.Search,
			SlaOnly:       req.SlaOnly,
			MinConfidence: req.MinConfidence,
			SortCol:       req.SortCol,
			SortDir:       req.SortDir,
		}, auditActor(r))
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Action:  "FINDING_VIEW_SAVE",
			Details: fmt.Sprintf("view_id=%s name=%s", saved.ViewID, saved.Name),
		})
		writeJSON(w, http.StatusOK, saved)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// findingViewItem handles DELETE /api/findings/views/{id}.
func (a *API) findingViewItem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	rawID := strings.TrimPrefix(r.URL.Path, "/api/findings/views/")
	viewID, err := url.PathUnescape(rawID)
	if err != nil || strings.TrimSpace(viewID) == "" || strings.Contains(viewID, "/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "saved view not found"})
		return
	}
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	deleted, err := a.store.DeleteFindingSavedView(r.Context(), tenant, viewID)
	if err != nil {
		writeError(w, err)
		return
	}
	if !deleted {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "saved view not found"})
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Action:  "FINDING_VIEW_DELETE",
		Details: fmt.Sprintf("view_id=%s", viewID),
	})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "view_id": viewID})
}
