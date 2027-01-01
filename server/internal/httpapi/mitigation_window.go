package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/janus-cbom/janus/server/internal/store"
)

type mitigationWindowRequest struct {
	Label       string `json:"label"`
	Description string `json:"description"`
	Kind        string `json:"kind"`
	StartsAt    string `json:"starts_at"`
	EndsAt      string `json:"ends_at"`
}

var mitigationWindowKinds = map[string]bool{
	"annotation":  true,
	"blackout":    true,
	"maintenance": true,
}

// mitigationWindows handles GET/POST /api/analytics/mitigation-windows.
func (a *API) mitigationWindows(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	switch r.Method {
	case http.MethodGet:
		var from, to *time.Time
		if raw := strings.TrimSpace(r.URL.Query().Get("from")); raw != "" {
			t, err := time.Parse(time.RFC3339, raw)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "from must be an RFC3339 timestamp"})
				return
			}
			from = &t
		}
		if raw := strings.TrimSpace(r.URL.Query().Get("to")); raw != "" {
			t, err := time.Parse(time.RFC3339, raw)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "to must be an RFC3339 timestamp"})
				return
			}
			to = &t
		}
		if from != nil && to != nil && from.After(*to) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "from must be before to"})
			return
		}
		kindFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("kind")))
		if kindFilter != "" && !mitigationWindowKinds[kindFilter] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "kind must be annotation, blackout or maintenance"})
			return
		}
		windows, err := a.store.ListMitigationWindows(r.Context(), tenant, from, to)
		if err != nil {
			writeError(w, err)
			return
		}
		filtered := make([]store.MitigationWindow, 0, len(windows))
		for _, w := range windows {
			kind := w.Kind
			if kind == "" {
				kind = "annotation"
			}
			w.Kind = kind
			if kindFilter != "" && kind != kindFilter {
				continue
			}
			filtered = append(filtered, w)
		}
		windows = filtered
		w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(windows)))
		writeJSON(w, http.StatusOK, windows)
	case http.MethodPost:
		if !requireWriteRole(w, r) {
			return
		}
		var req mitigationWindowRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		req.Label = strings.TrimSpace(req.Label)
		req.Description = strings.TrimSpace(req.Description)
		if !validBaselineText(req.Label, 120) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "label must be 1-120 characters"})
			return
		}
		if utf8.RuneCountInString(req.Description) > 512 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "description must be at most 512 characters"})
			return
		}
		kind := strings.ToLower(strings.TrimSpace(req.Kind))
		if kind == "" {
			kind = "annotation"
		}
		if !mitigationWindowKinds[kind] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "kind must be annotation, blackout or maintenance"})
			return
		}
		startsAt, err := time.Parse(time.RFC3339, strings.TrimSpace(req.StartsAt))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "starts_at must be an RFC3339 timestamp"})
			return
		}
		endsAt, err := time.Parse(time.RFC3339, strings.TrimSpace(req.EndsAt))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ends_at must be an RFC3339 timestamp"})
			return
		}
		startsAt = startsAt.UTC()
		endsAt = endsAt.UTC()
		if !endsAt.After(startsAt) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ends_at must be after starts_at"})
			return
		}
		saved, err := a.store.CreateMitigationWindow(r.Context(), &store.MitigationWindow{
			TenantID: tenant, Label: req.Label, Description: req.Description, Kind: kind,
			StartsAt: startsAt, EndsAt: endsAt, CreatedBy: auditActor(r),
		})
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Action:  "MITIGATION_WINDOW_CREATE",
			Details: fmt.Sprintf("window_id=%s label=%s kind=%s starts_at=%s ends_at=%s", saved.WindowID, saved.Label, kind, startsAt.Format(time.RFC3339), endsAt.Format(time.RFC3339)),
		})
		writeJSON(w, http.StatusCreated, saved)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// mitigationWindowItem handles DELETE /api/analytics/mitigation-windows/{id}.
func (a *API) mitigationWindowItem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	rawID := strings.TrimPrefix(r.URL.Path, "/api/analytics/mitigation-windows/")
	windowID, err := url.PathUnescape(rawID)
	if err != nil || strings.TrimSpace(windowID) == "" || strings.Contains(windowID, "/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "mitigation window not found"})
		return
	}
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	deleted, err := a.store.DeleteMitigationWindow(r.Context(), tenant, windowID)
	if err != nil {
		writeError(w, err)
		return
	}
	if !deleted {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "mitigation window not found"})
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Action:  "MITIGATION_WINDOW_DELETE",
		Details: fmt.Sprintf("window_id=%s", windowID),
	})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "window_id": windowID})
}
