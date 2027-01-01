package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

type caseEvidenceRequest struct {
	Kind    string `json:"kind"`
	Label   string `json:"label"`
	Content string `json:"content"`
}

func validateCaseEvidenceRequest(req *caseEvidenceRequest) (*store.CaseEvidence, string) {
	req.Kind = strings.ToLower(strings.TrimSpace(req.Kind))
	if req.Kind != "note" && req.Kind != "link" {
		return nil, "kind must be note or link"
	}
	req.Label = strings.TrimSpace(req.Label)
	if !validRiskText(req.Label, 120, true, false) {
		return nil, "label must be at most 120 characters without control characters"
	}
	if req.Kind == "note" {
		content := strings.TrimSpace(req.Content)
		if !validRiskText(content, 4000, false, true) {
			return nil, "note content must be 1-4000 characters with no control characters other than newlines/tabs"
		}
		req.Content = content
	} else {
		content := strings.TrimSpace(req.Content)
		if !validRiskText(content, 2048, false, false) {
			return nil, "link must be 1-2048 characters without control characters"
		}
		parsed, err := url.Parse(content)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return nil, "link must be a valid http or https URL"
		}
		req.Content = content
	}
	return &store.CaseEvidence{Kind: req.Kind, Label: req.Label, Content: req.Content}, ""
}

// socCaseEvidence handles GET/POST /api/cases/{case_id}/evidence.
func (a *API) socCaseEvidence(w http.ResponseWriter, r *http.Request, caseID string) {
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	if _, err := a.store.GetSOCCase(r.Context(), tenant, caseID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "case not found"})
			return
		}
		writeError(w, err)
		return
	}
	switch r.Method {
	case http.MethodGet:
		list, err := a.store.ListCaseEvidence(r.Context(), tenant, caseID)
		if err != nil {
			writeError(w, err)
			return
		}
		if list == nil {
			list = []store.CaseEvidence{}
		}
		w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(list)))
		writeJSON(w, http.StatusOK, list)
	case http.MethodPost:
		if !requireWriteRole(w, r) {
			return
		}
		var req caseEvidenceRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		entry, problem := validateCaseEvidenceRequest(&req)
		if problem != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
			return
		}
		entry.TenantID = tenant
		entry.CaseID = caseID
		entry.CreatedBy = auditActor(r)
		saved, err := a.store.CreateCaseEvidence(r.Context(), entry)
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Action:  "CASE_EVIDENCE_ADD",
			Details: fmt.Sprintf("evidence_id=%s case_id=%s kind=%s", saved.EvidenceID, saved.CaseID, saved.Kind),
		})
		writeJSON(w, http.StatusCreated, saved)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// caseEvidenceItem handles DELETE /api/case-evidence/{evidence_id}.
func (a *API) caseEvidenceItem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	rawID := strings.TrimPrefix(r.URL.Path, "/api/case-evidence/")
	evidenceID, err := url.PathUnescape(rawID)
	if err != nil || strings.TrimSpace(evidenceID) == "" || strings.Contains(evidenceID, "/") || len(evidenceID) > 128 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "case evidence not found"})
		return
	}
	deleted, err := a.store.DeleteCaseEvidence(r.Context(), tenant, evidenceID)
	if err != nil {
		writeError(w, err)
		return
	}
	if !deleted {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "case evidence not found"})
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Action:  "CASE_EVIDENCE_DELETE",
		Details: fmt.Sprintf("evidence_id=%s", evidenceID),
	})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "evidence_id": evidenceID})
}
