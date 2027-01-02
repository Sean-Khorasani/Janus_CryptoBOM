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
	"unicode"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

func crisisNarrativeResponseFromRecord(rec *store.CrisisNarrativeRecord) (*crisisNarrativeResponse, error) {
	if rec == nil {
		return nil, errors.New("nil crisis narrative record")
	}
	var resp crisisNarrativeResponse
	if len(rec.Report) > 0 {
		if err := json.Unmarshal(rec.Report, &resp); err != nil {
			return nil, fmt.Errorf("decode stored crisis narrative: %w", err)
		}
	}
	resp.NarrativeID = rec.NarrativeID
	resp.PlanID = rec.PlanID
	resp.ReviewStatus = rec.ReviewStatus
	resp.ReviewNote = rec.ReviewNote
	resp.ReviewedBy = rec.ReviewedBy
	resp.ReviewedAt = rec.ReviewedAt
	if resp.SchemaVersion == "" {
		resp.SchemaVersion = crisisNarrativeSchemaVersion
	}
	if resp.KeyRisks == nil {
		resp.KeyRisks = []string{}
	}
	if resp.RecommendedNextSteps == nil {
		resp.RecommendedNextSteps = []string{}
	}
	if resp.Citations == nil {
		resp.Citations = []string{}
	}
	return &resp, nil
}

// crisisPlanNarratives handles GET /api/crisis/plans/{plan_id}/narratives.
func (a *API) crisisPlanNarratives(w http.ResponseWriter, r *http.Request, tenant, planID string) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if _, ok := a.loadCrisisPlanForRequest(w, r, tenant, planID); !ok {
		return
	}
	limit := 20
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 100 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be an integer between 1 and 100"})
			return
		}
		limit = n
	}
	records, err := a.store.ListCrisisNarratives(r.Context(), tenant, planID, limit)
	if err != nil {
		writeError(w, err)
		return
	}
	if records == nil {
		records = []store.CrisisNarrativeRecord{}
	}
	w.Header().Set("X-Total-Count", strconv.Itoa(len(records)))
	writeJSON(w, http.StatusOK, records)
}

// crisisNarrativeByID handles GET /api/crisis/narratives/{narrative_id} and
// POST /api/crisis/narratives/{narrative_id}/review.
func (a *API) crisisNarrativeByID(w http.ResponseWriter, r *http.Request) {
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/crisis/narratives/"), "/")
	if rest == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis narrative not found"})
		return
	}
	parts := strings.Split(rest, "/")
	if len(parts) > 2 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis narrative not found"})
		return
	}
	narrativeID, err := url.PathUnescape(parts[0])
	if err != nil || narrativeID == "" || strings.Contains(narrativeID, "/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis narrative not found"})
		return
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	if len(parts) == 1 {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		rec, err := a.store.GetCrisisNarrative(r.Context(), tenant, narrativeID)
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis narrative not found"})
			return
		}
		if err != nil {
			writeError(w, err)
			return
		}
		resp, err := crisisNarrativeResponseFromRecord(rec)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}
	if parts[1] != "review" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis narrative route not found"})
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Decision string `json:"decision"`
		Note     string `json:"note"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	decision := strings.ToLower(strings.TrimSpace(req.Decision))
	if decision != "approved" && decision != "rejected" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "decision must be approved or rejected"})
		return
	}
	note := strings.TrimSpace(req.Note)
	if len([]rune(note)) > 500 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "note must be at most 500 characters"})
		return
	}
	for _, ch := range note {
		if unicode.IsControl(ch) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "note must not contain control characters"})
			return
		}
	}
	if decision == "rejected" && note == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "note is required when rejecting a narrative"})
		return
	}
	actor := auditActor(r)
	updated, err := a.store.ReviewCrisisNarrative(r.Context(), tenant, narrativeID, decision, note, actor, time.Now().UTC())
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis narrative not found"})
		return
	}
	if err != nil {
		writeError(w, err)
		return
	}
	rec, gerr := a.store.GetCrisisNarrative(r.Context(), tenant, narrativeID)
	if gerr != nil {
		writeError(w, gerr)
		return
	}
	resp, err := crisisNarrativeResponseFromRecord(rec)
	if err != nil {
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "CRISIS_NARRATIVE_REVIEW",
		Details: fmt.Sprintf("narrative_id=%s plan_id=%s decision=%s reviewer=%s note_chars=%d tenant=%s",
			updated.NarrativeID, updated.PlanID, decision, actor, len([]rune(note)), tenant),
	})
	writeJSON(w, http.StatusOK, resp)
}
