package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

type socCaseMockStore struct {
	*handlerMockStore
	cases            map[string][]store.SOCCase
	policies         map[string]map[string]store.CaseSLAPolicy
	approvalPolicies map[string]store.CaseApprovalPolicy
	approvals        map[string]map[string][]store.CaseApproval
	assignmentRules  map[string]store.CaseAssignmentRule
	findings         map[string]map[string]bool
	nextID           int
	audits           []store.AuditLog
}

func newSOCCaseMockStore() *socCaseMockStore {
	return &socCaseMockStore{
		handlerMockStore: &handlerMockStore{},
		cases:            map[string][]store.SOCCase{},
		policies:         map[string]map[string]store.CaseSLAPolicy{},
		approvalPolicies: map[string]store.CaseApprovalPolicy{},
		approvals:        map[string]map[string][]store.CaseApproval{},
		assignmentRules:  map[string]store.CaseAssignmentRule{},
		findings:         map[string]map[string]bool{},
	}
}

func (m *socCaseMockStore) ListCaseAssignmentRules(_ context.Context, tenantID string) ([]store.CaseAssignmentRule, error) {
	out := []store.CaseAssignmentRule{}
	for _, rule := range m.assignmentRules {
		if rule.TenantID == tenantID {
			out = append(out, rule)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Queue < out[j].Queue })
	return out, nil
}

func (m *socCaseMockStore) GetCaseAssignmentRule(_ context.Context, tenantID, queue string) (*store.CaseAssignmentRule, error) {
	if rule, ok := m.assignmentRules[tenantID+"|"+queue]; ok {
		copied := rule
		copied.Assignees = append([]string(nil), rule.Assignees...)
		return &copied, nil
	}
	return nil, pgx.ErrNoRows
}

func (m *socCaseMockStore) UpsertCaseAssignmentRule(_ context.Context, rule *store.CaseAssignmentRule) (*store.CaseAssignmentRule, error) {
	saved := *rule
	saved.Assignees = append([]string(nil), rule.Assignees...)
	saved.NextIndex = 0
	now := time.Now().UTC()
	saved.UpdatedAt = &now
	m.assignmentRules[rule.TenantID+"|"+rule.Queue] = saved
	copied := saved
	copied.Assignees = append([]string(nil), saved.Assignees...)
	return &copied, nil
}

func (m *socCaseMockStore) DeleteCaseAssignmentRule(_ context.Context, tenantID, queue string) (bool, error) {
	key := tenantID + "|" + queue
	if _, ok := m.assignmentRules[key]; !ok {
		return false, nil
	}
	delete(m.assignmentRules, key)
	return true, nil
}

func (m *socCaseMockStore) NextCaseAssignment(_ context.Context, tenantID, queue string) (string, bool, error) {
	key := tenantID + "|" + queue
	rule, ok := m.assignmentRules[key]
	if !ok || len(rule.Assignees) == 0 {
		return "", false, nil
	}
	idx := rule.NextIndex % len(rule.Assignees)
	assignee := rule.Assignees[idx]
	rule.NextIndex = (idx + 1) % len(rule.Assignees)
	m.assignmentRules[key] = rule
	return assignee, true, nil
}

func (m *socCaseMockStore) AssignSOCCase(_ context.Context, tenantID, caseID, assignee, actor string) (*store.SOCCase, error) {
	for i := range m.cases[tenantID] {
		if m.cases[tenantID][i].CaseID == caseID {
			m.cases[tenantID][i].Assignee = assignee
			m.cases[tenantID][i].UpdatedBy = actor
			m.cases[tenantID][i].UpdatedAt = time.Now().UTC()
			copied := m.cases[tenantID][i]
			return &copied, nil
		}
	}
	return nil, pgx.ErrNoRows
}

func (m *socCaseMockStore) GetCaseApprovalPolicy(_ context.Context, tenantID string) (*store.CaseApprovalPolicy, error) {
	if policy, ok := m.approvalPolicies[tenantID]; ok {
		copied := policy
		return &copied, nil
	}
	return nil, pgx.ErrNoRows
}

func (m *socCaseMockStore) UpsertCaseApprovalPolicy(_ context.Context, policy *store.CaseApprovalPolicy) (*store.CaseApprovalPolicy, error) {
	saved := *policy
	now := time.Now().UTC()
	saved.UpdatedAt = &now
	m.approvalPolicies[policy.TenantID] = saved
	copied := saved
	return &copied, nil
}

func (m *socCaseMockStore) DeleteCaseApprovalPolicy(_ context.Context, tenantID string) (bool, error) {
	if _, ok := m.approvalPolicies[tenantID]; !ok {
		return false, nil
	}
	delete(m.approvalPolicies, tenantID)
	return true, nil
}

func (m *socCaseMockStore) DeleteCaseApprovals(_ context.Context, tenantID, caseID string) error {
	delete(m.approvals[tenantID], caseID)
	return nil
}

func (m *socCaseMockStore) annotateCase(tenantID string, c *store.SOCCase) {
	votes := m.approvals[tenantID][c.CaseID]
	if len(votes) > 0 {
		c.Approvals = append([]store.CaseApproval(nil), votes...)
	}
	if c.Status != "pending_approval" {
		return
	}
	required := 1
	if policy, ok := m.approvalPolicies[tenantID]; ok && policy.RequiredApprovals > 0 {
		required = policy.RequiredApprovals
	}
	c.ApprovalCount = len(votes)
	c.ApprovalRequired = required
}

func (m *socCaseMockStore) ListCaseSLAPolicies(_ context.Context, tenantID string) ([]store.CaseSLAPolicy, error) {
	out := []store.CaseSLAPolicy{}
	for _, priority := range socCaseSLAPriorityOrder {
		if policy, ok := m.policies[tenantID][priority]; ok {
			out = append(out, policy)
		}
	}
	return out, nil
}

func (m *socCaseMockStore) GetCaseSLAPolicy(_ context.Context, tenantID, priority string) (*store.CaseSLAPolicy, error) {
	if policy, ok := m.policies[tenantID][priority]; ok {
		copied := policy
		return &copied, nil
	}
	return nil, pgx.ErrNoRows
}

func (m *socCaseMockStore) UpsertCaseSLAPolicy(_ context.Context, p *store.CaseSLAPolicy) (*store.CaseSLAPolicy, error) {
	if m.policies[p.TenantID] == nil {
		m.policies[p.TenantID] = map[string]store.CaseSLAPolicy{}
	}
	saved := *p
	now := time.Now().UTC()
	saved.UpdatedAt = &now
	m.policies[p.TenantID][p.Priority] = saved
	copied := saved
	return &copied, nil
}

func (m *socCaseMockStore) DeleteCaseSLAPolicy(_ context.Context, tenantID, priority string) (bool, error) {
	if _, ok := m.policies[tenantID][priority]; !ok {
		return false, nil
	}
	delete(m.policies[tenantID], priority)
	return true, nil
}

func (m *socCaseMockStore) caseOverdue(c store.SOCCase) bool {
	return c.DueAt != nil && c.Status != "resolved" && c.Status != "closed" && c.DueAt.Before(time.Now().UTC())
}

func (m *socCaseMockStore) ListSOCCases(_ context.Context, tenantID string, filter store.SOCCaseFilter) ([]store.SOCCase, error) {
	var out []store.SOCCase
	for _, c := range m.cases[tenantID] {
		if filter.Status != "" && c.Status != filter.Status {
			continue
		}
		if filter.Priority != "" && c.Priority != filter.Priority {
			continue
		}
		if filter.Queue != "" && c.Queue != filter.Queue {
			continue
		}
		if filter.Assignee != "" && c.Assignee != filter.Assignee {
			continue
		}
		if filter.Overdue != nil && m.caseOverdue(c) != *filter.Overdue {
			continue
		}
		if filter.Query != "" {
			haystack := strings.ToLower(c.Title + c.Summary + c.Queue + c.Assignee)
			if !strings.Contains(haystack, strings.ToLower(filter.Query)) {
				continue
			}
		}
		c.Overdue = m.caseOverdue(c)
		m.annotateCase(tenantID, &c)
		out = append(out, c)
	}
	if filter.Offset > 0 {
		if filter.Offset >= len(out) {
			return []store.SOCCase{}, nil
		}
		out = out[filter.Offset:]
	}
	if filter.Limit > 0 && len(out) > filter.Limit {
		out = out[:filter.Limit]
	}
	return out, nil
}

func (m *socCaseMockStore) CountSOCCases(ctx context.Context, tenantID string, filter store.SOCCaseFilter) (int64, error) {
	filter.Limit = 0
	filter.Offset = 0
	rows, err := m.ListSOCCases(ctx, tenantID, filter)
	if err != nil {
		return 0, err
	}
	return int64(len(rows)), nil
}

func (m *socCaseMockStore) GetSOCCase(_ context.Context, tenantID, caseID string) (*store.SOCCase, error) {
	for i := range m.cases[tenantID] {
		if m.cases[tenantID][i].CaseID == caseID {
			c := m.cases[tenantID][i]
			c.Overdue = m.caseOverdue(c)
			m.annotateCase(tenantID, &c)
			return &c, nil
		}
	}
	return nil, pgx.ErrNoRows
}

func (m *socCaseMockStore) CreateSOCCase(_ context.Context, c *store.SOCCase) (*store.SOCCase, error) {
	m.nextID++
	saved := *c
	saved.CaseID = fmt.Sprintf("case-%d", m.nextID)
	saved.Overdue = m.caseOverdue(saved)
	saved.CreatedAt = time.Now().UTC()
	saved.UpdatedAt = saved.CreatedAt
	m.cases[saved.TenantID] = append(m.cases[saved.TenantID], saved)
	m.annotateCase(saved.TenantID, &saved)
	return &saved, nil
}

func (m *socCaseMockStore) UpdateSOCCase(_ context.Context, c *store.SOCCase) (*store.SOCCase, error) {
	for i := range m.cases[c.TenantID] {
		if m.cases[c.TenantID][i].CaseID == c.CaseID {
			saved := *c
			saved.CreatedBy = m.cases[c.TenantID][i].CreatedBy
			saved.CreatedAt = m.cases[c.TenantID][i].CreatedAt
			if saved.Status == "pending_approval" {
				delete(m.approvals[c.TenantID], c.CaseID)
				saved.ApprovalDecision = ""
				saved.ApprovalBy = ""
				saved.ApprovalAt = nil
				saved.ApprovalNote = ""
			}
			saved.Overdue = m.caseOverdue(saved)
			saved.UpdatedAt = time.Now().UTC()
			m.cases[c.TenantID][i] = saved
			m.annotateCase(c.TenantID, &saved)
			return &saved, nil
		}
	}
	return nil, pgx.ErrNoRows
}

func (m *socCaseMockStore) BulkUpdateSOCCases(_ context.Context, tenantID string, caseIDs []string, patch store.SOCCaseBulkPatch, actor string) ([]store.SOCCase, error) {
	// Pre-validate all IDs so the mock mirrors the PostgreSQL transaction's
	// all-or-nothing behavior when any ID is missing or cross-tenant.
	indexByID := make(map[string]int, len(caseIDs))
	for i := range m.cases[tenantID] {
		indexByID[m.cases[tenantID][i].CaseID] = i
	}
	for _, id := range caseIDs {
		if _, ok := indexByID[id]; !ok {
			return nil, store.ErrSOCCaseNotFound
		}
	}
	updated := make([]store.SOCCase, 0, len(caseIDs))
	for _, id := range caseIDs {
		c := &m.cases[tenantID][indexByID[id]]
		prevStatus := c.Status
		if patch.Status != nil {
			c.Status = *patch.Status
		}
		if patch.Priority != nil {
			c.Priority = *patch.Priority
		}
		if patch.Queue != nil {
			c.Queue = *patch.Queue
		}
		if patch.Assignee != nil {
			c.Assignee = *patch.Assignee
		}
		if patch.Status != nil && c.Status == "pending_approval" && prevStatus != "pending_approval" {
			delete(m.approvals[tenantID], id)
			c.ApprovalDecision = ""
			c.ApprovalBy = ""
			c.ApprovalAt = nil
			c.ApprovalNote = ""
		}
		c.UpdatedBy = actor
		c.UpdatedAt = time.Now().UTC()
		saved := *c
		m.annotateCase(tenantID, &saved)
		updated = append(updated, saved)
	}
	return updated, nil
}

func (m *socCaseMockStore) DeleteSOCCase(_ context.Context, tenantID, caseID string) (bool, error) {
	rows := m.cases[tenantID]
	for i := range rows {
		if rows[i].CaseID == caseID {
			m.cases[tenantID] = append(rows[:i], rows[i+1:]...)
			delete(m.approvals[tenantID], caseID)
			return true, nil
		}
	}
	return false, nil
}

func (m *socCaseMockStore) FindMissingTenantFindingIDs(_ context.Context, tenantID string, ids []string) ([]string, error) {
	var missing []string
	for _, id := range ids {
		if !m.findings[tenantID][id] {
			missing = append(missing, id)
		}
	}
	return missing, nil
}

func (m *socCaseMockStore) DecideSOCCase(ctx context.Context, tenantID, caseID, decision, actor, note string, decidedAt time.Time) (*store.SOCCase, error) {
	c, _, err := m.DecideSOCCaseWithPolicy(ctx, tenantID, caseID, decision, actor, note, decidedAt, 1)
	return c, err
}

func (m *socCaseMockStore) DecideSOCCaseWithPolicy(_ context.Context, tenantID, caseID, decision, actor, note string, decidedAt time.Time, requiredApprovals int) (*store.SOCCase, int, error) {
	if requiredApprovals < 1 {
		requiredApprovals = 1
	}
	if requiredApprovals > 5 {
		requiredApprovals = 5
	}
	for i := range m.cases[tenantID] {
		c := &m.cases[tenantID][i]
		if c.CaseID != caseID {
			continue
		}
		if c.Status != "pending_approval" {
			return nil, 0, pgx.ErrNoRows
		}
		if m.approvals[tenantID] == nil {
			m.approvals[tenantID] = map[string][]store.CaseApproval{}
		}
		for _, existing := range m.approvals[tenantID][caseID] {
			if existing.Approver == actor {
				return nil, 0, store.ErrSOCCaseAlreadyVoted
			}
		}
		m.approvals[tenantID][caseID] = append(m.approvals[tenantID][caseID], store.CaseApproval{
			TenantID: tenantID, CaseID: caseID, Approver: actor, Decision: decision, Note: note, CreatedAt: decidedAt,
		})
		votes := append([]store.CaseApproval(nil), m.approvals[tenantID][caseID]...)
		approveCount := 0
		for _, vote := range votes {
			if vote.Decision == "approve" {
				approveCount++
			}
		}
		switch {
		case decision == "reject":
			c.Status = "in_progress"
			c.ApprovalDecision = "rejected"
			c.ApprovalBy = actor
			c.ApprovalAt = &decidedAt
			c.ApprovalNote = note
		case approveCount >= requiredApprovals:
			c.Status = "resolved"
			c.ApprovalDecision = "approved"
			c.ApprovalBy = actor
			c.ApprovalAt = &decidedAt
			c.ApprovalNote = note
		}
		c.UpdatedBy = actor
		c.UpdatedAt = decidedAt
		c.Overdue = m.caseOverdue(*c)
		c.ApprovalCount = len(votes)
		c.ApprovalRequired = requiredApprovals
		c.Approvals = votes
		copied := *c
		return &copied, len(votes), nil
	}
	return nil, 0, pgx.ErrNoRows
}

func (m *socCaseMockStore) MergeSOCCase(_ context.Context, tenantID, sourceCaseID, targetCaseID, actor string, mergedAt time.Time) (*store.SOCCase, *store.SOCCase, error) {
	rows := m.cases[tenantID]
	sourceIdx, targetIdx := -1, -1
	for i := range rows {
		if rows[i].CaseID == sourceCaseID {
			sourceIdx = i
		}
		if rows[i].CaseID == targetCaseID {
			targetIdx = i
		}
	}
	if sourceIdx < 0 || targetIdx < 0 {
		return nil, nil, pgx.ErrNoRows
	}
	source, target := &rows[sourceIdx], &rows[targetIdx]
	if source.MergedIntoCaseID != "" || target.MergedIntoCaseID != "" ||
		source.Status == "closed" || source.Status == "resolved" ||
		target.Status == "closed" || target.Status == "resolved" {
		return nil, nil, pgx.ErrNoRows
	}
	seen := map[string]bool{}
	merged := []string{}
	for _, list := range [][]string{target.FindingIDs, source.FindingIDs} {
		for _, id := range list {
			if id != "" && !seen[id] {
				seen[id] = true
				merged = append(merged, id)
			}
		}
	}
	if len(merged) > 50 {
		return nil, nil, store.ErrSOCCaseFindingLimit
	}
	target.FindingIDs = merged
	target.UpdatedBy = actor
	target.UpdatedAt = mergedAt
	target.Overdue = m.caseOverdue(*target)
	source.Status = "closed"
	source.MergedIntoCaseID = target.CaseID
	source.MergedAt = &mergedAt
	source.UpdatedBy = actor
	source.UpdatedAt = mergedAt
	source.Overdue = false
	targetCopy, sourceCopy := *target, *source
	return &targetCopy, &sourceCopy, nil
}

func (m *socCaseMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, *al)
	return nil
}

func TestSOCCasesCRUDFiltersValidationAndAudit(t *testing.T) {
	st := newSOCCaseMockStore()
	past := time.Now().UTC().Add(-time.Hour)
	st.cases["tenant-a"] = []store.SOCCase{
		{CaseID: "case-existing", TenantID: "tenant-a", Title: "Legacy RSA exposure", Summary: "Triage host", Status: "new", Priority: "high", Queue: "triage", Assignee: "alice", DueAt: &past, FindingIDs: []string{"f-a"}, CreatedBy: "alice"},
	}
	st.cases["tenant-b"] = []store.SOCCase{
		{CaseID: "case-other", TenantID: "tenant-b", Title: "Other case", Status: "new", Priority: "low", Queue: "triage", FindingIDs: []string{}, CreatedBy: "bob"},
	}
	st.findings["tenant-a"] = map[string]bool{"f-a": true, "f-a2": true}
	st.findings["tenant-b"] = map[string]bool{"f-b": true}
	api := &API{store: st}

	// Tenant-scoped list and filters.
	w := httptest.NewRecorder()
	api.socCases(w, iamCtxRequest(http.MethodGet, "/api/cases", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "1" || !strings.Contains(w.Body.String(), "Legacy RSA exposure") || strings.Contains(w.Body.String(), "Other case") || !strings.Contains(w.Body.String(), `"overdue":true`) {
		t.Fatalf("list = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	for _, query := range []string{"?status=new", "?priority=high", "?queue=triage", "?assignee=alice", "?overdue=true", "?q=rsa"} {
		w = httptest.NewRecorder()
		api.socCases(w, iamCtxRequest(http.MethodGet, "/api/cases"+query, "", "viewer", "viewer", "tenant-a"))
		if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "1" {
			t.Fatalf("filter %q = %d %q %s", query, w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
		}
	}
	w = httptest.NewRecorder()
	api.socCases(w, iamCtxRequest(http.MethodGet, "/api/cases?overdue=false", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "0" {
		t.Fatalf("overdue=false = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	for _, query := range []string{"?status=bogus", "?priority=bogus", "?queue=" + strings.Repeat("q", 65), "?assignee=" + strings.Repeat("a", 121), "?overdue=maybe", "?q=" + strings.Repeat("z", 201), "?limit=0", "?limit=201", "?limit=x", "?offset=-1", "?offset=x"} {
		w = httptest.NewRecorder()
		api.socCases(w, iamCtxRequest(http.MethodGet, "/api/cases"+query, "", "viewer", "viewer", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad filter %q = %d", query, w.Code)
		}
	}

	// Server-side pagination headers and offset slicing.
	for i := 2; i <= 5; i++ {
		st.cases["tenant-a"] = append(st.cases["tenant-a"], store.SOCCase{
			CaseID: "case-page-" + strconv.Itoa(i), TenantID: "tenant-a",
			Title: "Paged case " + strconv.Itoa(i), Status: "new", Priority: "medium",
			Queue: "triage", FindingIDs: []string{}, CreatedBy: "alice",
		})
	}
	w = httptest.NewRecorder()
	api.socCases(w, iamCtxRequest(http.MethodGet, "/api/cases?limit=2&offset=1", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "5" ||
		w.Header().Get("X-Limit") != "2" || w.Header().Get("X-Offset") != "1" ||
		w.Header().Get("X-Next-Offset") != "3" {
		t.Fatalf("paged cases headers = %d %v %s", w.Code, w.Header(), w.Body.String())
	}
	var paged []store.SOCCase
	if err := json.Unmarshal(w.Body.Bytes(), &paged); err != nil || len(paged) != 2 {
		t.Fatalf("paged cases body = %s err=%v", w.Body.String(), err)
	}
	if paged[0].CaseID != "case-page-2" || paged[1].CaseID != "case-page-3" {
		t.Fatalf("paged cases ids = %+v", paged)
	}
	w = httptest.NewRecorder()
	api.socCases(w, iamCtxRequest(http.MethodGet, "/api/cases?limit=2&offset=4", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "5" ||
		w.Header().Get("X-Next-Offset") != "" {
		t.Fatalf("last page headers = %d %v", w.Code, w.Header())
	}
	w = httptest.NewRecorder()
	api.socCases(w, iamCtxRequest(http.MethodGet, "/api/cases?limit=2&offset=1&queue=triage&status=new", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "5" {
		t.Fatalf("filtered paged headers = %d %v", w.Code, w.Header())
	}
	w = httptest.NewRecorder()
	api.socCases(w, iamCtxRequest(http.MethodGet, "/api/cases?limit=2&offset=1&priority=high", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "1" ||
		w.Header().Get("X-Next-Offset") != "" {
		t.Fatalf("filtered count headers = %d %v %s", w.Code, w.Header(), w.Body.String())
	}

	// Viewer cannot write.
	body := `{"title":"New incident","summary":"Investigate","priority":"critical","queue":"incident","assignee":"bob","due_at":"2030-01-01T00:00:00Z","finding_ids":["f-a"]}`
	w = httptest.NewRecorder()
	api.socCases(w, iamCtxRequest(http.MethodPost, "/api/cases", body, "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer POST = %d", w.Code)
	}

	manyIDs := make([]string, 51)
	for i := range manyIDs {
		manyIDs[i] = fmt.Sprintf(`"id-%d"`, i)
	}
	for _, bad := range []string{
		`not-json`,
		`{"title":"","priority":"high"}`,
		fmt.Sprintf(`{"title":"%s","priority":"high"}`, strings.Repeat("t", 201)),
		fmt.Sprintf(`{"title":"x","summary":"%s","priority":"high"}`, strings.Repeat("s", 2001)),
		`{"title":"x","status":"bogus","priority":"high"}`,
		`{"title":"x","priority":"bogus"}`,
		fmt.Sprintf(`{"title":"x","priority":"high","queue":"%s"}`, strings.Repeat("q", 65)),
		fmt.Sprintf(`{"title":"x","priority":"high","assignee":"%s"}`, strings.Repeat("a", 121)),
		`{"title":"x","priority":"high","due_at":"tomorrow"}`,
		`{"title":"x","priority":"high","finding_ids":[""]}`,
		`{"title":"x","priority":"high","finding_ids":[` + strings.Join(manyIDs, ",") + `]}`,
	} {
		w = httptest.NewRecorder()
		api.socCases(w, iamCtxRequest(http.MethodPost, "/api/cases", bad, "op-a", "operator", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad body %q = %d %s", bad, w.Code, w.Body.String())
		}
	}
	for _, ids := range []string{`["unknown-id"]`, `["f-b"]`} {
		w = httptest.NewRecorder()
		api.socCases(w, iamCtxRequest(http.MethodPost, "/api/cases", `{"title":"x","priority":"high","finding_ids":`+ids+`}`, "op-a", "operator", "tenant-a"))
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "unknown finding_ids for tenant") {
			t.Fatalf("unknown findings %s = %d %s", ids, w.Code, w.Body.String())
		}
	}

	// Create defaults status/priority/queue and dedupes finding IDs.
	w = httptest.NewRecorder()
	api.socCases(w, iamCtxRequest(http.MethodPost, "/api/cases",
		`{"title":"New incident","summary":"Investigate","queue":"incident","assignee":"bob","due_at":"2030-01-01T00:00:00Z","finding_ids":["f-a","f-a"," f-a2 "]}`, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", w.Code, w.Body.String())
	}
	resp := w.Body.String()
	for _, want := range []string{`"case_id":"case-1"`, `"status":"new"`, `"priority":"medium"`, `"queue":"incident"`, `"overdue":false`, `"finding_ids":["f-a","f-a2"]`, `"created_by":"op-a"`, `"updated_by":"op-a"`} {
		if !strings.Contains(resp, want) {
			t.Fatalf("create response missing %s: %s", want, resp)
		}
	}
	if len(st.audits) != 1 || st.audits[0].Action != "CASE_CREATE" || !strings.Contains(st.audits[0].Details, "case_id=case-1 priority=medium status=new queue=incident") {
		t.Fatalf("create audit = %+v", st.audits)
	}

	// Get single + tenant isolation.
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodGet, "/api/cases/case-1", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "New incident") {
		t.Fatalf("get = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodGet, "/api/cases/case-other", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant get = %d", w.Code)
	}

	// Update validation, roles, tenant isolation and success.
	updateBody := `{"title":"New incident","summary":"Investigated","status":"pending_approval","priority":"high","queue":"incident","assignee":"carol","due_at":"2030-06-01T00:00:00Z","finding_ids":["f-a2"]}`
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPut, "/api/cases/case-1", updateBody, "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer PUT = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPut, "/api/cases/case-1", `{"title":"x","priority":"high","queue":"q"}`, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("PUT missing status = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPut, "/api/cases/missing", updateBody, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("missing PUT = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPut, "/api/cases/case-1", `{"title":"x","status":"triaged","priority":"low","queue":"triage","finding_ids":["f-b"]}`, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("PUT cross-tenant findings = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPut, "/api/cases/case-1", updateBody, "op-b", "operator", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"pending_approval"`) || !strings.Contains(w.Body.String(), `"updated_by":"op-b"`) || !strings.Contains(w.Body.String(), `"finding_ids":["f-a2"]`) {
		t.Fatalf("update = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPut, "/api/cases/case-other", updateBody, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant update = %d", w.Code)
	}

	// Delete + tenant isolation.
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodDelete, "/api/cases/case-other", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant delete = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodDelete, "/api/cases/case-1", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"deleted":true`) {
		t.Fatalf("delete = %d %s", w.Code, w.Body.String())
	}
	if len(st.audits) != 3 || st.audits[1].Action != "CASE_UPDATE" || st.audits[2].Action != "CASE_DELETE" || !strings.Contains(st.audits[2].Details, "case_id=case-1") {
		t.Fatalf("audits = %+v", st.audits)
	}

	w = httptest.NewRecorder()
	api.socCases(w, iamCtxRequest(http.MethodPatch, "/api/cases", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PATCH collection = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-1", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST item = %d", w.Code)
	}
}

func TestSOCCaseApprovalRolesSeparationAndAudit(t *testing.T) {
	st := newSOCCaseMockStore()
	st.cases["tenant-a"] = []store.SOCCase{
		{CaseID: "case-p", TenantID: "tenant-a", Title: "Pending case", Status: "pending_approval", Priority: "high", Queue: "incident", FindingIDs: []string{}, CreatedBy: "alice"},
		{CaseID: "case-r", TenantID: "tenant-a", Title: "Reject case", Status: "pending_approval", Priority: "medium", Queue: "triage", FindingIDs: []string{}, CreatedBy: "bob"},
		{CaseID: "case-own", TenantID: "tenant-a", Title: "Own case", Status: "pending_approval", Priority: "high", Queue: "triage", FindingIDs: []string{}, CreatedBy: "admin-a"},
		{CaseID: "case-new", TenantID: "tenant-a", Title: "Open case", Status: "new", Priority: "low", Queue: "triage", FindingIDs: []string{}, CreatedBy: "alice"},
	}
	st.cases["tenant-b"] = []store.SOCCase{
		{CaseID: "case-other", TenantID: "tenant-b", Title: "Other case", Status: "pending_approval", Priority: "high", Queue: "triage", FindingIDs: []string{}, CreatedBy: "bob"},
	}
	api := &API{store: st}

	// Only POST; admin role required.
	w := httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodGet, "/api/cases/case-p/approval", "", "admin-b", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET approval = %d", w.Code)
	}
	for _, role := range []string{"viewer", "operator"} {
		w = httptest.NewRecorder()
		api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-p/approval", `{"decision":"approve"}`, "u-"+role, role, "tenant-a"))
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s approval = %d", role, w.Code)
		}
	}

	// Validation, missing, cross-tenant and status/creator conflicts.
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-p/approval", `not-json`, "admin-b", "admin", "tenant-a"))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid JSON approval = %d", w.Code)
	}
	for _, bad := range []string{
		`{"decision":"maybe"}`,
		fmt.Sprintf(`{"decision":"approve","note":"%s"}`, strings.Repeat("n", 501)),
	} {
		w = httptest.NewRecorder()
		api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-p/approval", bad, "admin-b", "admin", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad approval %q = %d %s", bad, w.Code, w.Body.String())
		}
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/missing/approval", `{"decision":"approve"}`, "admin-b", "admin", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("missing approval = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-other/approval", `{"decision":"approve"}`, "admin-b", "admin", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant approval = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-new/approval", `{"decision":"approve"}`, "admin-b", "admin", "tenant-a"))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "case must be pending_approval") {
		t.Fatalf("non-pending approval = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-own/approval", `{"decision":"approve"}`, "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "approver must differ from case creator") {
		t.Fatalf("self approval = %d %s", w.Code, w.Body.String())
	}

	// Approve by a different admin.
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-p/approval", `{"decision":"APPROVE","note":"Approved change window"}`, "admin-b", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	for _, want := range []string{`"status":"resolved"`, `"approval_decision":"approved"`, `"approval_by":"admin-b"`, `"approval_note":"Approved change window"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("approve response missing %s: %s", want, body)
		}
	}
	if len(st.audits) != 1 || st.audits[0].Action != "CASE_APPROVE" || !strings.Contains(st.audits[0].Details, "case_id=case-p decision=approved status=resolved") {
		t.Fatalf("approve audit = %+v", st.audits)
	}

	// Reject another pending case.
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-r/approval", `{"decision":"reject","note":"Need more evidence"}`, "admin-c", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"in_progress"`) || !strings.Contains(w.Body.String(), `"approval_decision":"rejected"`) || !strings.Contains(w.Body.String(), `"approval_by":"admin-c"`) {
		t.Fatalf("reject = %d %s", w.Code, w.Body.String())
	}
	if len(st.audits) != 2 || st.audits[1].Action != "CASE_REJECT" || !strings.Contains(st.audits[1].Details, "decision=rejected status=in_progress") {
		t.Fatalf("reject audit = %+v", st.audits)
	}
}

func TestSOCCaseMergeValidationAndSuccess(t *testing.T) {
	st := newSOCCaseMockStore()
	st.cases["tenant-a"] = []store.SOCCase{
		{CaseID: "case-target", TenantID: "tenant-a", Title: "Target case", Status: "in_progress", Priority: "high", Queue: "incident", FindingIDs: []string{"f2", "f3"}, CreatedBy: "bob"},
		{CaseID: "case-source", TenantID: "tenant-a", Title: "Source case", Status: "new", Priority: "medium", Queue: "triage", FindingIDs: []string{"f1", "f2"}, CreatedBy: "alice"},
		{CaseID: "case-closed", TenantID: "tenant-a", Title: "Closed case", Status: "closed", Priority: "low", Queue: "triage", FindingIDs: []string{}, CreatedBy: "alice"},
		{CaseID: "case-merged", TenantID: "tenant-a", Title: "Merged case", Status: "closed", Priority: "low", Queue: "triage", MergedIntoCaseID: "case-target", FindingIDs: []string{}, CreatedBy: "alice"},
	}
	limitTargetIDs := make([]string, 30)
	limitSourceIDs := make([]string, 30)
	for i := 0; i < 30; i++ {
		limitTargetIDs[i] = fmt.Sprintf("target-%d", i)
		limitSourceIDs[i] = fmt.Sprintf("source-%d", i)
	}
	st.cases["tenant-a"] = append(st.cases["tenant-a"],
		store.SOCCase{CaseID: "case-limit-target", TenantID: "tenant-a", Title: "Limit target", Status: "new", Priority: "low", Queue: "triage", FindingIDs: limitTargetIDs},
		store.SOCCase{CaseID: "case-limit-source", TenantID: "tenant-a", Title: "Limit source", Status: "new", Priority: "low", Queue: "triage", FindingIDs: limitSourceIDs},
	)
	api := &API{store: st}

	w := httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodGet, "/api/cases/case-source/merge", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET merge = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-source/merge", `{"target_case_id":"case-target"}`, "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer merge = %d", w.Code)
	}
	for _, bad := range []string{`not-json`, `{}`, `{"target_case_id":"case-source"}`} {
		w = httptest.NewRecorder()
		api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-source/merge", bad, "op-a", "operator", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad merge body %q = %d %s", bad, w.Code, w.Body.String())
		}
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/missing/merge", `{"target_case_id":"case-target"}`, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("missing source merge = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-source/merge", `{"target_case_id":"missing"}`, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("missing target merge = %d", w.Code)
	}
	for _, tc := range []struct {
		source, target, want, contains string
	}{
		{"case-closed", "case-target", "409", "source case is closed"},
		{"case-source", "case-closed", "409", "target case is closed"},
		{"case-merged", "case-target", "409", "source case already merged"},
		{"case-source", "case-merged", "409", "target case has been merged"},
		{"case-limit-source", "case-limit-target", "409", "would exceed 50 linked findings"},
	} {
		w = httptest.NewRecorder()
		api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/"+tc.source+"/merge", fmt.Sprintf(`{"target_case_id":%q}`, tc.target), "op-a", "operator", "tenant-a"))
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), tc.contains) {
			t.Fatalf("merge %s->%s = %d %s", tc.source, tc.target, w.Code, w.Body.String())
		}
	}

	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-source/merge", `{"target_case_id":"case-target"}`, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("merge = %d %s", w.Code, w.Body.String())
	}
	var resp struct {
		Target store.SOCCase `json:"target"`
		Source store.SOCCase `json:"source"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if strings.Join(resp.Target.FindingIDs, ",") != "f2,f3,f1" || resp.Target.UpdatedBy != "op-a" {
		t.Fatalf("merged target = %+v", resp.Target)
	}
	if resp.Source.Status != "closed" || resp.Source.MergedIntoCaseID != "case-target" || resp.Source.MergedAt == nil {
		t.Fatalf("merged source = %+v", resp.Source)
	}
	if len(st.audits) != 1 || st.audits[0].Action != "CASE_MERGE" || !strings.Contains(st.audits[0].Details, "source_case_id=case-source target_case_id=case-target findings=3") {
		t.Fatalf("merge audit = %+v", st.audits)
	}
}
