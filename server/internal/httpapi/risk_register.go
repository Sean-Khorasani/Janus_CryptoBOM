package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

type riskRegisterRequest struct {
	Title       string `json:"title"`
	Description string `json:"description"`
	Category    string `json:"category"`
	Owner       string `json:"owner"`
	Status      string `json:"status"`
	Likelihood  int    `json:"likelihood"`
	Impact      int    `json:"impact"`
	Treatment   string `json:"treatment"`
	AssetRef    string `json:"asset_ref"`
	FindingID   string `json:"finding_id"`
	ReviewDueAt string `json:"review_due_at"`
}

var riskRegisterStatuses = map[string]bool{
	"open":        true,
	"in_progress": true,
	"accepted":    true,
	"mitigated":   true,
	"closed":      true,
}

func validRiskText(value string, maxRunes int, allowEmpty, allowNewlines bool) bool {
	if value == "" {
		return allowEmpty
	}
	if !utf8.ValidString(value) || utf8.RuneCountInString(value) > maxRunes {
		return false
	}
	for _, r := range value {
		if r == '\n' || r == '\r' {
			if !allowNewlines {
				return false
			}
			continue
		}
		if r < 0x20 && r != '\t' {
			return false
		}
	}
	return true
}

// parseRiskRegisterRequest decodes and validates a create/update payload.
// defaultStatus is used by create when status is omitted.
func parseRiskRegisterRequest(r *http.Request, defaultStatus string) (*store.RiskRegisterEntry, string) {
	var req riskRegisterRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		return nil, "invalid JSON body"
	}
	req.Title = strings.TrimSpace(req.Title)
	req.Description = strings.TrimSpace(req.Description)
	req.Category = strings.TrimSpace(req.Category)
	req.Owner = strings.TrimSpace(req.Owner)
	req.Status = strings.TrimSpace(req.Status)
	req.Treatment = strings.TrimSpace(req.Treatment)
	req.AssetRef = strings.TrimSpace(req.AssetRef)
	req.FindingID = strings.TrimSpace(req.FindingID)
	if req.Status == "" {
		req.Status = defaultStatus
	}
	if !validRiskText(req.Title, 200, false, false) {
		return nil, "title must be 1-200 characters without control characters"
	}
	if !validRiskText(req.Description, 2000, true, true) {
		return nil, "description must be at most 2000 characters"
	}
	if !validRiskText(req.Category, 64, true, false) {
		return nil, "category must be at most 64 characters"
	}
	if !validRiskText(req.Owner, 120, true, false) {
		return nil, "owner must be at most 120 characters"
	}
	if !riskRegisterStatuses[req.Status] {
		return nil, "status must be one of open, in_progress, accepted, mitigated, closed"
	}
	if req.Likelihood < 1 || req.Likelihood > 5 {
		return nil, "likelihood must be between 1 and 5"
	}
	if req.Impact < 1 || req.Impact > 5 {
		return nil, "impact must be between 1 and 5"
	}
	if !validRiskText(req.Treatment, 2000, true, true) {
		return nil, "treatment must be at most 2000 characters"
	}
	if !validRiskText(req.AssetRef, 1024, true, false) {
		return nil, "asset_ref must be at most 1024 characters"
	}
	if !validRiskText(req.FindingID, 128, true, false) {
		return nil, "finding_id must be at most 128 characters"
	}
	var reviewDue *time.Time
	if raw := strings.TrimSpace(req.ReviewDueAt); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return nil, "review_due_at must be an RFC3339 timestamp"
		}
		t = t.UTC()
		reviewDue = &t
	}
	return &store.RiskRegisterEntry{
		Title: req.Title, Description: req.Description, Category: req.Category,
		Owner: req.Owner, Status: req.Status, Likelihood: req.Likelihood,
		Impact: req.Impact, Score: req.Likelihood * req.Impact,
		Treatment: req.Treatment, AssetRef: req.AssetRef, FindingID: req.FindingID,
		ReviewDueAt: reviewDue,
	}, ""
}

// riskRegisterCollection handles GET/POST /api/risk-register.
func (a *API) riskRegisterCollection(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	switch r.Method {
	case http.MethodGet:
		filter := store.RiskRegisterFilter{}
		if raw := strings.TrimSpace(r.URL.Query().Get("status")); raw != "" {
			if !riskRegisterStatuses[raw] {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid status filter"})
				return
			}
			filter.Status = raw
		}
		if raw := strings.TrimSpace(r.URL.Query().Get("owner")); raw != "" {
			if !validRiskText(raw, 120, false, false) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "owner filter must be at most 120 characters"})
				return
			}
			filter.Owner = raw
		}
		if raw := strings.TrimSpace(r.URL.Query().Get("min_score")); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 || n > 25 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "min_score must be between 1 and 25"})
				return
			}
			filter.MinScore = n
		}
		if raw := strings.TrimSpace(r.URL.Query().Get("q")); raw != "" {
			if !validRiskText(raw, 200, false, true) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "q must be at most 200 characters"})
				return
			}
			filter.Query = raw
		}
		entries, err := a.store.ListRiskRegisterEntries(r.Context(), tenant, filter)
		if err != nil {
			writeError(w, err)
			return
		}
		if entries == nil {
			entries = []store.RiskRegisterEntry{}
		}
		w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(entries)))
		writeJSON(w, http.StatusOK, entries)
	case http.MethodPost:
		if !requireWriteRole(w, r) {
			return
		}
		entry, problem := parseRiskRegisterRequest(r, "open")
		if problem != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
			return
		}
		actor := auditActor(r)
		entry.TenantID = tenant
		entry.CreatedBy = actor
		entry.UpdatedBy = actor
		saved, err := a.store.CreateRiskRegisterEntry(r.Context(), entry)
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Action:  "RISK_REGISTER_CREATE",
			Details: fmt.Sprintf("entry_id=%s score=%d status=%s", saved.EntryID, saved.Score, saved.Status),
		})
		writeJSON(w, http.StatusCreated, saved)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// riskRegisterItem handles GET/PUT/DELETE /api/risk-register/{entry_id}.
func (a *API) riskRegisterItem(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	rawID := strings.TrimPrefix(r.URL.Path, "/api/risk-register/")
	entryID, err := url.PathUnescape(rawID)
	if err != nil || strings.TrimSpace(entryID) == "" || strings.Contains(entryID, "/") || len(entryID) > 128 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "risk register entry not found"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		entry, err := a.store.GetRiskRegisterEntry(r.Context(), tenant, entryID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "risk register entry not found"})
				return
			}
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, entry)
	case http.MethodPut:
		if !requireWriteRole(w, r) {
			return
		}
		entry, problem := parseRiskRegisterRequest(r, "")
		if problem != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
			return
		}
		entry.TenantID = tenant
		entry.EntryID = entryID
		entry.UpdatedBy = auditActor(r)
		saved, err := a.store.UpdateRiskRegisterEntry(r.Context(), entry)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "risk register entry not found"})
				return
			}
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Action:  "RISK_REGISTER_UPDATE",
			Details: fmt.Sprintf("entry_id=%s score=%d status=%s", saved.EntryID, saved.Score, saved.Status),
		})
		writeJSON(w, http.StatusOK, saved)
	case http.MethodDelete:
		if !requireWriteRole(w, r) {
			return
		}
		deleted, err := a.store.DeleteRiskRegisterEntry(r.Context(), tenant, entryID)
		if err != nil {
			writeError(w, err)
			return
		}
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "risk register entry not found"})
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Action:  "RISK_REGISTER_DELETE",
			Details: fmt.Sprintf("entry_id=%s", entryID),
		})
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "entry_id": entryID})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}
