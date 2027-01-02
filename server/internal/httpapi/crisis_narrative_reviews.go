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
	"unicode/utf8"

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
	if rec.Audience != "" {
		resp.Audience = rec.Audience
	}
	if resp.Audience == "" {
		resp.Audience = crisisNarrativeAudienceExecutive
	}
	if rec.EditCount > 0 {
		resp.EditCount = rec.EditCount
		resp.Edited = true
	}
	if rec.EditedBy != "" {
		resp.EditedBy = rec.EditedBy
	}
	if rec.EditedAt != nil {
		resp.EditedAt = rec.EditedAt
	}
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
		switch r.Method {
		case http.MethodGet:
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
		case http.MethodPut:
			a.editCrisisNarrative(w, r, tenant, narrativeID)
			return
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
	}
	if parts[1] == "revisions" {
		a.listCrisisNarrativeRevisions(w, r, tenant, narrativeID)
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

const (
	crisisNarrativeMaxManualSummaryRunes = 1200
	crisisNarrativeMaxManualRisks        = 8
	crisisNarrativeMaxManualRiskRunes    = 240
	crisisNarrativeMaxManualSteps        = 10
	crisisNarrativeMaxManualStepRunes    = 300
	crisisNarrativeMaxEditBodyBytes      = 64 << 10
)

func normalizeCrisisNarrativeManualText(raw string, maxRunes int, field string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("%s must be non-empty", field)
	}
	var b strings.Builder
	for _, r := range raw {
		switch r {
		case '\r', '\n', '\t':
			b.WriteRune(' ')
		default:
			if unicode.IsControl(r) {
				return "", fmt.Errorf("%s must not contain control characters", field)
			}
			b.WriteRune(r)
		}
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	if out == "" {
		return "", fmt.Errorf("%s must be non-empty", field)
	}
	if utf8.RuneCountInString(out) > maxRunes {
		return "", fmt.Errorf("%s must be at most %d characters", field, maxRunes)
	}
	return out, nil
}

func normalizeCrisisNarrativeManualList(items []string, maxItems, maxRunes int, field string) ([]string, error) {
	if len(items) == 0 {
		return nil, fmt.Errorf("%s must contain at least one item", field)
	}
	if len(items) > maxItems {
		return nil, fmt.Errorf("%s must contain at most %d items", field, maxItems)
	}
	out := make([]string, 0, len(items))
	seen := map[string]bool{}
	for i, item := range items {
		text, err := normalizeCrisisNarrativeManualText(item, maxRunes, fmt.Sprintf("%s[%d]", field, i))
		if err != nil {
			return nil, err
		}
		if seen[text] {
			continue
		}
		seen[text] = true
		out = append(out, text)
	}
	return out, nil
}

func (a *API) editCrisisNarrative(w http.ResponseWriter, r *http.Request, tenant, narrativeID string) {
	var req struct {
		ExecutiveSummary     string   `json:"executive_summary"`
		KeyRisks             []string `json:"key_risks"`
		RecommendedNextSteps []string `json:"recommended_next_steps"`
		Note                 string   `json:"note"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, crisisNarrativeMaxEditBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body: expected a single object"})
		return
	}
	summary, err := normalizeCrisisNarrativeManualText(req.ExecutiveSummary, crisisNarrativeMaxManualSummaryRunes, "executive_summary")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	risks, err := normalizeCrisisNarrativeManualList(req.KeyRisks, crisisNarrativeMaxManualRisks, crisisNarrativeMaxManualRiskRunes, "key_risks")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	steps, err := normalizeCrisisNarrativeManualList(req.RecommendedNextSteps, crisisNarrativeMaxManualSteps, crisisNarrativeMaxManualStepRunes, "recommended_next_steps")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	note := strings.TrimSpace(req.Note)
	if utf8.RuneCountInString(note) > 500 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "note must be at most 500 characters"})
		return
	}
	for _, ch := range note {
		if unicode.IsControl(ch) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "note must not contain control characters"})
			return
		}
	}
	existing, err := a.store.GetCrisisNarrative(r.Context(), tenant, narrativeID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis narrative not found"})
		return
	}
	if err != nil {
		writeError(w, err)
		return
	}
	resp, err := crisisNarrativeResponseFromRecord(existing)
	if err != nil {
		writeError(w, err)
		return
	}
	actor := auditActor(r)
	now := time.Now().UTC()
	resp.ExecutiveSummary = summary
	resp.KeyRisks = risks
	resp.RecommendedNextSteps = steps
	resp.Edited = true
	resp.EditedBy = actor
	resp.EditedAt = &now
	resp.EditCount = existing.EditCount + 1
	resp.ReviewStatus = "pending_review"
	resp.ReviewNote = ""
	resp.ReviewedBy = ""
	resp.ReviewedAt = nil
	report, err := json.Marshal(resp)
	if err != nil {
		writeError(w, err)
		return
	}
	updated, err := a.store.EditCrisisNarrative(r.Context(), tenant, narrativeID, report, actor, note, now)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis narrative not found"})
		return
	}
	if err != nil {
		writeError(w, err)
		return
	}
	rec, err := a.store.GetCrisisNarrative(r.Context(), tenant, narrativeID)
	if err != nil {
		writeError(w, err)
		return
	}
	edited, err := crisisNarrativeResponseFromRecord(rec)
	if err != nil {
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "CRISIS_NARRATIVE_EDIT",
		Details: fmt.Sprintf("narrative_id=%s plan_id=%s editor=%s edit_count=%d review_reset=true note_chars=%d audience=%s tenant=%s",
			updated.NarrativeID, updated.PlanID, actor, updated.EditCount, len([]rune(note)), edited.Audience, tenant),
	})
	writeJSON(w, http.StatusOK, edited)
}

func (a *API) listCrisisNarrativeRevisions(w http.ResponseWriter, r *http.Request, tenant, narrativeID string) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if _, err := a.store.GetCrisisNarrative(r.Context(), tenant, narrativeID); errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis narrative not found"})
		return
	} else if err != nil {
		writeError(w, err)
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
	revisions, err := a.store.ListCrisisNarrativeRevisions(r.Context(), tenant, narrativeID, limit)
	if err != nil {
		writeError(w, err)
		return
	}
	if revisions == nil {
		revisions = []store.CrisisNarrativeRevision{}
	}
	w.Header().Set("X-Total-Count", strconv.Itoa(len(revisions)))
	writeJSON(w, http.StatusOK, revisions)
}
