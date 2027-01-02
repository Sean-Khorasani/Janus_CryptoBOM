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

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

const (
	maxCaseFindingIDs       = 50
	socCaseDefaultPageLimit = 50
	socCaseMaxPageLimit     = 200
)

var socCaseStatuses = map[string]bool{
	"new":              true,
	"triaged":          true,
	"in_progress":      true,
	"pending_approval": true,
	"resolved":         true,
	"closed":           true,
}

var socCasePriorities = map[string]bool{
	"low":      true,
	"medium":   true,
	"high":     true,
	"critical": true,
}

type socCaseRequest struct {
	Title      string   `json:"title"`
	Summary    string   `json:"summary"`
	Status     string   `json:"status"`
	Priority   string   `json:"priority"`
	Queue      string   `json:"queue"`
	Assignee   string   `json:"assignee"`
	DueAt      string   `json:"due_at"`
	FindingIDs []string `json:"finding_ids"`
}

func parseSOCCaseRequest(r *http.Request, defaultStatus, defaultPriority, defaultQueue string) (*store.SOCCase, string) {
	var req socCaseRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		return nil, "invalid JSON body"
	}
	req.Title = strings.TrimSpace(req.Title)
	req.Summary = strings.TrimSpace(req.Summary)
	req.Status = strings.TrimSpace(req.Status)
	req.Priority = strings.TrimSpace(req.Priority)
	req.Queue = strings.TrimSpace(req.Queue)
	req.Assignee = strings.TrimSpace(req.Assignee)
	if req.Status == "" {
		req.Status = defaultStatus
	}
	if req.Priority == "" {
		req.Priority = defaultPriority
	}
	if req.Queue == "" {
		req.Queue = defaultQueue
	}
	if !validRiskText(req.Title, 200, false, false) {
		return nil, "title must be 1-200 characters without control characters"
	}
	if !validRiskText(req.Summary, 2000, true, true) {
		return nil, "summary must be at most 2000 characters"
	}
	if !socCaseStatuses[req.Status] {
		return nil, "status must be one of new, triaged, in_progress, pending_approval, resolved, closed"
	}
	if !socCasePriorities[req.Priority] {
		return nil, "priority must be one of low, medium, high, critical"
	}
	if !validRiskText(req.Queue, 64, false, false) {
		return nil, "queue must be 1-64 characters without control characters"
	}
	if !validRiskText(req.Assignee, 120, true, false) {
		return nil, "assignee must be at most 120 characters"
	}
	var dueAt *time.Time
	if raw := strings.TrimSpace(req.DueAt); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return nil, "due_at must be an RFC3339 timestamp"
		}
		t = t.UTC()
		dueAt = &t
	}
	if len(req.FindingIDs) > maxCaseFindingIDs {
		return nil, fmt.Sprintf("finding_ids must contain at most %d IDs", maxCaseFindingIDs)
	}
	seen := make(map[string]bool, len(req.FindingIDs))
	findingIDs := make([]string, 0, len(req.FindingIDs))
	for _, raw := range req.FindingIDs {
		id := strings.TrimSpace(raw)
		if !validRiskText(id, 128, false, false) {
			return nil, "finding_ids must contain non-empty IDs of at most 128 characters"
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		findingIDs = append(findingIDs, id)
	}
	return &store.SOCCase{
		Title: req.Title, Summary: req.Summary, Status: req.Status,
		Priority: req.Priority, Queue: req.Queue, Assignee: req.Assignee,
		DueAt: dueAt, FindingIDs: findingIDs,
	}, ""
}

// socCases handles GET/POST /api/cases: tenant-scoped SOC case queue.
func (a *API) socCases(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	switch r.Method {
	case http.MethodGet:
		filter := store.SOCCaseFilter{}
		if raw := strings.TrimSpace(r.URL.Query().Get("status")); raw != "" {
			if !socCaseStatuses[raw] {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid status filter"})
				return
			}
			filter.Status = raw
		}
		if raw := strings.TrimSpace(r.URL.Query().Get("priority")); raw != "" {
			if !socCasePriorities[raw] {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid priority filter"})
				return
			}
			filter.Priority = raw
		}
		if raw := strings.TrimSpace(r.URL.Query().Get("queue")); raw != "" {
			if !validRiskText(raw, 64, false, false) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "queue filter must be at most 64 characters"})
				return
			}
			filter.Queue = raw
		}
		if raw := strings.TrimSpace(r.URL.Query().Get("assignee")); raw != "" {
			if !validRiskText(raw, 120, false, false) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "assignee filter must be at most 120 characters"})
				return
			}
			filter.Assignee = raw
		}
		if raw := strings.TrimSpace(r.URL.Query().Get("overdue")); raw != "" {
			switch strings.ToLower(raw) {
			case "true":
				value := true
				filter.Overdue = &value
			case "false":
				value := false
				filter.Overdue = &value
			default:
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "overdue must be true or false"})
				return
			}
		}
		if raw := strings.TrimSpace(r.URL.Query().Get("q")); raw != "" {
			if !validRiskText(raw, 200, false, true) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "q must be at most 200 characters"})
				return
			}
			filter.Query = raw
		}
		limit := socCaseDefaultPageLimit
		if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 || n > socCaseMaxPageLimit {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be an integer between 1 and 200"})
				return
			}
			limit = n
		}
		offset := 0
		if raw := strings.TrimSpace(r.URL.Query().Get("offset")); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 0 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "offset must be a non-negative integer"})
				return
			}
			offset = n
		}
		filter.Limit = limit
		filter.Offset = offset
		scope, err := a.departmentScopeSet(r)
		if err != nil {
			writeError(w, err)
			return
		}
		if scope != nil {
			if len(scope) == 0 {
				w.Header().Set("X-Total-Count", "0")
				w.Header().Set("X-Limit", strconv.Itoa(limit))
				w.Header().Set("X-Offset", strconv.Itoa(offset))
				writeJSON(w, http.StatusOK, []store.SOCCase{})
				return
			}
			filter.DepartmentIDs = departmentScopeSortedIDs(scope)
		}
		total, err := a.store.CountSOCCases(r.Context(), tenant, filter)
		if err != nil {
			writeError(w, err)
			return
		}
		cases, err := a.store.ListSOCCases(r.Context(), tenant, filter)
		if err != nil {
			writeError(w, err)
			return
		}
		if cases == nil {
			cases = []store.SOCCase{}
		}
		for i := range cases {
			cases[i].ETag = computeSOCCaseETag(&cases[i])
		}
		w.Header().Set("X-Total-Count", strconv.FormatInt(total, 10))
		w.Header().Set("X-Limit", strconv.Itoa(limit))
		w.Header().Set("X-Offset", strconv.Itoa(offset))
		if next := offset + len(cases); int64(next) < total {
			w.Header().Set("X-Next-Offset", strconv.Itoa(next))
		}
		writeJSON(w, http.StatusOK, cases)
	case http.MethodPost:
		if !requireWriteRole(w, r) {
			return
		}
		entry, problem := parseSOCCaseRequest(r, "new", "medium", "triage")
		if problem != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
			return
		}
		if len(entry.FindingIDs) > 0 {
			missing, err := a.store.FindMissingTenantFindingIDs(r.Context(), tenant, entry.FindingIDs)
			if err != nil {
				writeError(w, err)
				return
			}
			if len(missing) > 0 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("unknown finding_ids for tenant: %s", strings.Join(missing, ", "))})
				return
			}
		}
		if !a.checkCaseFindingScope(w, r, tenant, entry.FindingIDs) {
			return
		}
		slaApplied := false
		if entry.DueAt == nil {
			policy, pErr := a.store.GetCaseSLAPolicy(r.Context(), tenant, entry.Priority)
			if pErr == nil && policy != nil && policy.ResolutionHours > 0 {
				due := time.Now().UTC().Add(time.Duration(policy.ResolutionHours) * time.Hour)
				entry.DueAt = &due
				slaApplied = true
			} else if pErr != nil && !errors.Is(pErr, pgx.ErrNoRows) {
				writeError(w, pErr)
				return
			}
		}
		assignmentApplied := false
		if entry.Assignee == "" {
			assignee, found, err := a.store.NextCaseAssignment(r.Context(), tenant, entry.Queue)
			if err != nil {
				writeError(w, err)
				return
			}
			if found {
				entry.Assignee = assignee
				assignmentApplied = true
			}
		}
		actor := auditActor(r)
		entry.TenantID = tenant
		entry.CreatedBy = actor
		entry.UpdatedBy = actor
		saved, err := a.store.CreateSOCCase(r.Context(), entry)
		if err != nil {
			writeError(w, err)
			return
		}
		details := fmt.Sprintf("case_id=%s priority=%s status=%s queue=%s", saved.CaseID, saved.Priority, saved.Status, saved.Queue)
		if slaApplied {
			details += " sla_policy=true"
		}
		if assignmentApplied {
			details += " assignment_rule=true assignee=" + saved.Assignee
		}
		a.insertAudit(r, &store.AuditLog{
			Action:  "CASE_CREATE",
			Details: details,
		})
		saved.ETag = computeSOCCaseETag(saved)
		w.Header().Set("ETag", saved.ETag)
		writeJSON(w, http.StatusCreated, saved)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// socCaseItem handles GET/PUT/DELETE /api/cases/{case_id}.
func (a *API) socCaseItem(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	rawPath := strings.TrimPrefix(r.URL.Path, "/api/cases/")
	if strings.HasSuffix(rawPath, "/approval") {
		rawCaseID := strings.TrimSuffix(rawPath, "/approval")
		caseID, err := url.PathUnescape(rawCaseID)
		if err != nil || strings.TrimSpace(caseID) == "" || strings.Contains(caseID, "/") || len(caseID) > 128 {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "case not found"})
			return
		}
		a.socCaseApproval(w, r, caseID)
		return
	}
	if strings.HasSuffix(rawPath, "/merge") {
		rawCaseID := strings.TrimSuffix(rawPath, "/merge")
		caseID, err := url.PathUnescape(rawCaseID)
		if err != nil || strings.TrimSpace(caseID) == "" || strings.Contains(caseID, "/") || len(caseID) > 128 {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "case not found"})
			return
		}
		a.socCaseMerge(w, r, caseID)
		return
	}
	if strings.HasSuffix(rawPath, "/evidence") {
		rawCaseID := strings.TrimSuffix(rawPath, "/evidence")
		caseID, err := url.PathUnescape(rawCaseID)
		if err != nil || strings.TrimSpace(caseID) == "" || strings.Contains(caseID, "/") || len(caseID) > 128 {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "case not found"})
			return
		}
		a.socCaseEvidence(w, r, caseID)
		return
	}
	if strings.HasSuffix(rawPath, "/auto-assign") {
		rawCaseID := strings.TrimSuffix(rawPath, "/auto-assign")
		caseID, err := url.PathUnescape(rawCaseID)
		if err != nil || strings.TrimSpace(caseID) == "" || strings.Contains(caseID, "/") || len(caseID) > 128 {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "case not found"})
			return
		}
		a.socCaseAutoAssign(w, r, caseID)
		return
	}
	if strings.HasSuffix(rawPath, "/comments") {
		rawCaseID := strings.TrimSuffix(rawPath, "/comments")
		caseID, err := url.PathUnescape(rawCaseID)
		if err != nil || strings.TrimSpace(caseID) == "" || strings.Contains(caseID, "/") || len(caseID) > 128 {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "case not found"})
			return
		}
		a.socCaseComments(w, r, caseID)
		return
	}
	if strings.HasSuffix(rawPath, "/watchers") {
		rawCaseID := strings.TrimSuffix(rawPath, "/watchers")
		caseID, err := url.PathUnescape(rawCaseID)
		if err != nil || strings.TrimSpace(caseID) == "" || strings.Contains(caseID, "/") || len(caseID) > 128 {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "case not found"})
			return
		}
		a.socCaseWatchers(w, r, caseID)
		return
	}
	if idx := strings.LastIndex(rawPath, "/tickets"); idx > 0 && (idx+len("/tickets") == len(rawPath) || rawPath[idx+len("/tickets")] == '/') {
		rawCaseID := rawPath[:idx]
		caseID, err := url.PathUnescape(rawCaseID)
		if err != nil || strings.TrimSpace(caseID) == "" || strings.Contains(caseID, "/") || len(caseID) > 128 {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "case not found"})
			return
		}
		rest := rawPath[idx+len("/tickets"):]
		if rest == "" {
			a.caseTickets(w, r, caseID)
			return
		}
		seg := strings.TrimPrefix(rest, "/")
		if strings.HasSuffix(seg, "/sync") || strings.HasSuffix(seg, "/push") {
			push := strings.HasSuffix(seg, "/push")
			suffix := "/sync"
			if push {
				suffix = "/push"
			}
			linkRaw := strings.TrimSuffix(seg, suffix)
			linkID, err := url.PathUnescape(linkRaw)
			if err != nil || strings.TrimSpace(linkID) == "" || strings.Contains(linkID, "/") || len(linkID) > 128 {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "ticket link not found"})
				return
			}
			if push {
				a.caseTicketPush(w, r, caseID, linkID)
			} else {
				a.caseTicketSync(w, r, caseID, linkID)
			}
			return
		}
		linkID, err := url.PathUnescape(seg)
		if err != nil || strings.TrimSpace(linkID) == "" || strings.Contains(linkID, "/") || len(linkID) > 128 {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "ticket link not found"})
			return
		}
		a.caseTicketItem(w, r, caseID, linkID)
		return
	}
	rawID := rawPath
	caseID, err := url.PathUnescape(rawID)
	if err != nil || strings.TrimSpace(caseID) == "" || strings.Contains(caseID, "/") || len(caseID) > 128 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "case not found"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		entry, ok := a.getSOCCaseScoped(w, r, tenant, caseID)
		if !ok {
			return
		}
		entry.ETag = computeSOCCaseETag(entry)
		w.Header().Set("ETag", entry.ETag)
		if etagListMatches(r.Header.Get("If-None-Match"), entry.ETag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		writeJSON(w, http.StatusOK, entry)
	case http.MethodPut:
		if !requireWriteRole(w, r) {
			return
		}
		existing, ok := a.getSOCCaseScoped(w, r, tenant, caseID)
		if !ok {
			return
		}
		currentETag := computeSOCCaseETag(existing)
		if present, allowed := ifMatchAllowsMutation(r.Header.Get("If-Match"), currentETag); present && !allowed {
			w.Header().Set("ETag", currentETag)
			writeJSON(w, http.StatusPreconditionFailed, map[string]string{
				"error": "case precondition failed: If-Match does not match current ETag",
				"code":  "precondition_failed",
			})
			return
		}
		entry, problem := parseSOCCaseRequest(r, "", "", "")
		if problem != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
			return
		}
		if len(entry.FindingIDs) > 0 {
			missing, err := a.store.FindMissingTenantFindingIDs(r.Context(), tenant, entry.FindingIDs)
			if err != nil {
				writeError(w, err)
				return
			}
			if len(missing) > 0 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("unknown finding_ids for tenant: %s", strings.Join(missing, ", "))})
				return
			}
		}
		if !a.checkCaseFindingScope(w, r, tenant, entry.FindingIDs) {
			return
		}
		entry.TenantID = tenant
		entry.CaseID = caseID
		entry.UpdatedBy = auditActor(r)
		saved, err := a.store.UpdateSOCCase(r.Context(), entry)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "case not found"})
				return
			}
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Action:  "CASE_UPDATE",
			Details: fmt.Sprintf("case_id=%s priority=%s status=%s queue=%s", saved.CaseID, saved.Priority, saved.Status, saved.Queue),
		})
		saved.ETag = computeSOCCaseETag(saved)
		w.Header().Set("ETag", saved.ETag)
		writeJSON(w, http.StatusOK, saved)
	case http.MethodDelete:
		if !requireWriteRole(w, r) {
			return
		}
		existing, ok := a.getSOCCaseScoped(w, r, tenant, caseID)
		if !ok {
			return
		}
		currentETag := computeSOCCaseETag(existing)
		if present, allowed := ifMatchAllowsMutation(r.Header.Get("If-Match"), currentETag); present && !allowed {
			w.Header().Set("ETag", currentETag)
			writeJSON(w, http.StatusPreconditionFailed, map[string]string{
				"error": "case precondition failed: If-Match does not match current ETag",
				"code":  "precondition_failed",
			})
			return
		}
		deleted, err := a.store.DeleteSOCCase(r.Context(), tenant, caseID)
		if err != nil {
			writeError(w, err)
			return
		}
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "case not found"})
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Action:  "CASE_DELETE",
			Details: fmt.Sprintf("case_id=%s", caseID),
		})
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "case_id": caseID})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

type socCaseApprovalRequest struct {
	Decision string `json:"decision"`
	Note     string `json:"note"`
}

// socCaseApproval handles POST /api/cases/{case_id}/approval: admin-only
// separation-of-duties approval/rejection of a pending_approval case.
func (a *API) socCaseApproval(w http.ResponseWriter, r *http.Request, caseID string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !requireAdminRole(w, r) {
		return
	}
	var req socCaseApprovalRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	decision := strings.ToLower(strings.TrimSpace(req.Decision))
	if decision != "approve" && decision != "reject" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "decision must be approve or reject"})
		return
	}
	note := strings.TrimSpace(req.Note)
	if !validRiskText(note, 500, true, true) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "note must be at most 500 characters"})
		return
	}
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	current, ok := a.getSOCCaseScoped(w, r, tenant, caseID)
	if !ok {
		return
	}
	if current.Status != "pending_approval" {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "case must be pending_approval"})
		return
	}
	actor := auditActor(r)
	if current.CreatedBy != "" && actor == current.CreatedBy {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "approver must differ from case creator"})
		return
	}
	required := 1
	policy, pErr := a.store.GetCaseApprovalPolicy(r.Context(), tenant)
	if pErr != nil && !errors.Is(pErr, pgx.ErrNoRows) {
		writeError(w, pErr)
		return
	}
	if policy != nil && policy.RequiredApprovals > 0 {
		required = policy.RequiredApprovals
	}
	saved, votes, err := a.store.DecideSOCCaseWithPolicy(r.Context(), tenant, caseID, decision, actor, note, time.Now().UTC(), required)
	if err != nil {
		if errors.Is(err, store.ErrSOCCaseAlreadyVoted) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "approver has already voted on this case"})
			return
		}
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "case approval conflict"})
			return
		}
		writeError(w, err)
		return
	}
	action := "CASE_REJECT"
	if decision == "approve" {
		action = "CASE_APPROVE"
	}
	a.insertAudit(r, &store.AuditLog{
		Action: action,
		Details: fmt.Sprintf("case_id=%s decision=%s status=%s approval_count=%d approval_required=%d",
			saved.CaseID, saved.ApprovalDecision, saved.Status, votes, saved.ApprovalRequired),
	})
	writeJSON(w, http.StatusOK, saved)
}

type socCaseMergeRequest struct {
	TargetCaseID string `json:"target_case_id"`
}

func socCaseTerminal(status string) bool {
	return status == "resolved" || status == "closed"
}

// socCaseMerge handles POST /api/cases/{case_id}/merge: closes the source case
// into a target case, unioning linked findings (max 50) and recording an audit.
func (a *API) socCaseMerge(w http.ResponseWriter, r *http.Request, sourceCaseID string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	var req socCaseMergeRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	targetID := strings.TrimSpace(req.TargetCaseID)
	if !validRiskText(targetID, 128, false, false) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target_case_id is required"})
		return
	}
	if targetID == sourceCaseID {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target_case_id must differ from source case"})
		return
	}
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	source, ok := a.getSOCCaseScoped(w, r, tenant, sourceCaseID)
	if !ok {
		return
	}
	if source.MergedIntoCaseID != "" {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "source case already merged"})
		return
	}
	if socCaseTerminal(source.Status) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "source case is closed"})
		return
	}
	target, ok := a.getSOCCaseScoped(w, r, tenant, targetID)
	if !ok {
		return
	}
	if target.MergedIntoCaseID != "" {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "target case has been merged"})
		return
	}
	if socCaseTerminal(target.Status) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "target case is closed"})
		return
	}
	updatedTarget, updatedSource, err := a.store.MergeSOCCase(r.Context(), tenant, sourceCaseID, targetID, auditActor(r), time.Now().UTC())
	if err != nil {
		if errors.Is(err, store.ErrSOCCaseFindingLimit) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "merged case would exceed 50 linked findings"})
			return
		}
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "case merge conflict"})
			return
		}
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Action:  "CASE_MERGE",
		Details: fmt.Sprintf("source_case_id=%s target_case_id=%s findings=%d", updatedSource.CaseID, updatedTarget.CaseID, len(updatedTarget.FindingIDs)),
	})
	writeJSON(w, http.StatusOK, map[string]any{"target": updatedTarget, "source": updatedSource})
}
