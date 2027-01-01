// Package janusclient provides an official Go client for the Janus CryptoBOM
// HTTP API. It supports bearer JWT or API-token authentication, username/password
// (+ optional TOTP) login, MFA step-up tokens, offset and keyset cursor pagination,
// Idempotency-Key on writes, ETag/If-Match optimistic concurrency on SOC cases,
// step-up headers on active migrations, and bounded automatic retries.
package janusclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/janus-cbom/janus/server/internal/version"
)

const (
	defaultTimeout   = 30 * time.Second
	maxResponseBytes = 32 << 20
	defaultMaxRetry  = 2
	maxRetrySleep    = 10 * time.Second
)

// Error is a structured API or transport error returned by Client methods.
// For HTTP error responses StatusCode is the HTTP status; for transport failures
// before a response was received StatusCode is 0.
type Error struct {
	StatusCode int
	Code       string
	Message    string
	Body       string
}

func (e *Error) Error() string {
	if e.StatusCode > 0 {
		if e.Code != "" {
			return fmt.Sprintf("janus api error: status %d code %s: %s", e.StatusCode, e.Code, e.Message)
		}
		return fmt.Sprintf("janus api error: status %d: %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("janus transport error: %s", e.Message)
}

// IsStatus reports whether err (or any wrapped error) is an *Error with the
// given HTTP status code.
func IsStatus(err error, status int) bool {
	var apiErr *Error
	return errors.As(err, &apiErr) && apiErr.StatusCode == status
}

// Client is a concurrency-safe Janus API client.
type Client struct {
	baseURL    string
	apiPrefix  string
	httpClient *http.Client
	maxRetries int
	userAgent  string

	mu    sync.RWMutex
	token string
}

type clientOptions struct {
	token      string
	httpClient *http.Client
	apiPrefix  string
	prefixSet  bool
	maxRetries int
	userAgent  string
}

// Option customizes a Client.
type Option func(*clientOptions)

// WithToken configures a static bearer token (JWT or jn_ API token).
func WithToken(token string) Option {
	return func(o *clientOptions) { o.token = strings.TrimSpace(token) }
}

// WithHTTPClient supplies a custom *http.Client (e.g. mTLS transport or custom
// timeout/proxy policy). When omitted, a client with a 30s timeout is used.
func WithHTTPClient(hc *http.Client) Option {
	return func(o *clientOptions) {
		if hc != nil {
			o.httpClient = hc
		}
	}
}

// WithAPIPrefix overrides the API path prefix (default "/api"; use "/api/v1" for
// the versioned alias). A prefix of "/api" or "/api/v1" embedded in baseURL is
// detected automatically unless WithAPIPrefix is explicitly provided.
func WithAPIPrefix(prefix string) Option {
	return func(o *clientOptions) { o.apiPrefix = prefix; o.prefixSet = true }
}

// WithMaxRetries sets the maximum retry attempts on 429 and (for idempotent
// requests) 502/503/504 responses or transient network errors. Negative values
// disable retries. Default is 2.
func WithMaxRetries(n int) Option {
	return func(o *clientOptions) {
		if n < 0 {
			n = 0
		}
		o.maxRetries = n
	}
}

// WithUserAgent overrides the default User-Agent header.
func WithUserAgent(ua string) Option {
	return func(o *clientOptions) {
		if strings.TrimSpace(ua) != "" {
			o.userAgent = strings.TrimSpace(ua)
		}
	}
}

// New constructs a Client for a Janus server base URL. baseURL may be the server
// origin (for example http://localhost:8080), or end in /api or /api/v1.
func New(baseURL string, opts ...Option) (*Client, error) {
	o := clientOptions{
		maxRetries: defaultMaxRetry,
		userAgent:  "janus-go-sdk/" + version.Version,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	raw := strings.TrimSpace(baseURL)
	if raw == "" {
		return nil, errors.New("janusclient: base URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("janusclient: invalid base URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("janusclient: base URL scheme must be http or https, got %q", u.Scheme)
	}
	if u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("janusclient: base URL must include a host and no query or fragment")
	}
	p := strings.TrimRight(u.Path, "/")
	detectedPrefix := ""
	for _, candidate := range []string{"/api/v1", "/api"} {
		if strings.HasSuffix(p, candidate) {
			detectedPrefix = candidate
			p = strings.TrimSuffix(p, candidate)
			break
		}
	}
	u.Path = p
	u.RawPath = ""
	prefix := "/api"
	if detectedPrefix != "" {
		prefix = detectedPrefix
	}
	if o.prefixSet {
		prefix = strings.TrimSpace(o.apiPrefix)
		if prefix == "" || prefix == "/" {
			return nil, errors.New("janusclient: API prefix must be a non-empty path such as /api")
		}
		if !strings.HasPrefix(prefix, "/") {
			prefix = "/" + prefix
		}
		prefix = strings.TrimRight(prefix, "/")
	}
	hc := o.httpClient
	if hc == nil {
		hc = &http.Client{Timeout: defaultTimeout}
	}
	return &Client{
		baseURL:    strings.TrimRight(u.String(), "/"),
		apiPrefix:  prefix,
		httpClient: hc,
		maxRetries: o.maxRetries,
		userAgent:  o.userAgent,
		token:      o.token,
	}, nil
}

// SetToken sets the bearer token used by subsequent requests.
func (c *Client) SetToken(token string) {
	c.mu.Lock()
	c.token = strings.TrimSpace(token)
	c.mu.Unlock()
}

// Token returns the currently configured bearer token.
func (c *Client) Token() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.token
}

func escapeSegment(id string) (string, error) {
	s := strings.TrimSpace(id)
	if s == "" || strings.ContainsAny(s, "/\x00\r\n") {
		return "", errors.New("janusclient: identifier must be non-empty and contain no slashes or control characters")
	}
	return url.PathEscape(s), nil
}

func (c *Client) sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func retryDelay(h http.Header, attempt int) time.Duration {
	ra := strings.TrimSpace(h.Get("Retry-After"))
	if ra != "" {
		if secs, err := strconv.Atoi(ra); err == nil {
			d := time.Duration(secs) * time.Second
			if d < 0 {
				return 0
			}
			if d > maxRetrySleep {
				return maxRetrySleep
			}
			return d
		}
		if when, err := http.ParseTime(ra); err == nil {
			d := time.Until(when)
			if d < 0 {
				return 0
			}
			if d > maxRetrySleep {
				return maxRetrySleep
			}
			return d
		}
	}
	d := time.Duration(200*(1<<min(attempt, 6))) * time.Millisecond
	if d > 2*time.Second {
		d = 2 * time.Second
	}
	return d
}

// rawDo executes an HTTP request with bounded retries. Non-2xx responses are
// returned to the caller with their body bytes for status handling.
func (c *Client) rawDo(ctx context.Context, method, path string, query url.Values, bodyBytes []byte, headers map[string]string, idempotent bool) (int, http.Header, []byte, error) {
	full := c.baseURL + c.apiPrefix + path
	if len(query) > 0 {
		full += "?" + query.Encode()
	}
	retryableTransport := method == http.MethodGet || method == http.MethodHead || idempotent
	var lastErr error
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		var reader io.Reader
		if bodyBytes != nil {
			reader = bytes.NewReader(bodyBytes)
		}
		req, err := http.NewRequestWithContext(ctx, method, full, reader)
		if err != nil {
			return 0, nil, nil, &Error{Message: err.Error()}
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", c.userAgent)
		if bodyBytes != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range headers {
			if v != "" {
				req.Header.Set(k, v)
			}
		}
		if tok := c.Token(); tok != "" && req.Header.Get("Authorization") == "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = &Error{Message: err.Error()}
			if ctx.Err() != nil {
				return 0, nil, nil, ctx.Err()
			}
			if retryableTransport && attempt < c.maxRetries {
				if serr := c.sleep(ctx, retryDelay(http.Header{}, attempt)); serr != nil {
					return 0, nil, nil, serr
				}
				continue
			}
			return 0, nil, nil, lastErr
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
		_ = resp.Body.Close()
		if readErr != nil {
			if ctx.Err() != nil {
				return 0, nil, nil, ctx.Err()
			}
			return resp.StatusCode, resp.Header, nil, &Error{StatusCode: resp.StatusCode, Message: "read response body: " + readErr.Error()}
		}
		if len(data) > maxResponseBytes {
			return resp.StatusCode, resp.Header, nil, &Error{StatusCode: resp.StatusCode, Message: "response body exceeds client limit"}
		}
		st := resp.StatusCode
		shouldRetryStatus := st == http.StatusTooManyRequests || (retryableTransport && (st == http.StatusBadGateway || st == http.StatusServiceUnavailable || st == http.StatusGatewayTimeout))
		if shouldRetryStatus && attempt < c.maxRetries {
			if serr := c.sleep(ctx, retryDelay(resp.Header, attempt)); serr != nil {
				return 0, nil, nil, serr
			}
			continue
		}
		return st, resp.Header, data, nil
	}
	if lastErr != nil {
		return 0, nil, nil, lastErr
	}
	return 0, nil, nil, &Error{Message: "request failed"}
}

func parseAPIError(status int, h http.Header, body []byte) *Error {
	e := &Error{StatusCode: status}
	trimmed := strings.TrimSpace(string(body))
	var payload struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}
	if len(body) > 0 && json.Unmarshal(body, &payload) == nil && (payload.Error != "" || payload.Code != "") {
		e.Message = payload.Error
		e.Code = payload.Code
	} else {
		e.Message = trimmed
	}
	if e.Message == "" {
		e.Message = http.StatusText(status)
	}
	if len(e.Message) > 1024 {
		e.Message = e.Message[:1024]
	}
	e.Body = trimmed
	if len(e.Body) > 4096 {
		e.Body = e.Body[:4096]
	}
	return e
}

func (c *Client) call(ctx context.Context, method, path string, query url.Values, body any, headers map[string]string, idempotent bool, out any, extraStatus ...int) (int, http.Header, error) {
	var bodyBytes []byte
	if body != nil {
		var err error
		bodyBytes, err = json.Marshal(body)
		if err != nil {
			return 0, nil, fmt.Errorf("janusclient: encode request body: %w", err)
		}
	}
	status, h, data, err := c.rawDo(ctx, method, path, query, bodyBytes, headers, idempotent)
	if err != nil {
		return 0, nil, err
	}
	if status >= 200 && status < 300 {
		if out != nil && len(bytes.TrimSpace(data)) > 0 {
			if err := json.Unmarshal(data, out); err != nil {
				return status, h, &Error{StatusCode: status, Message: "decode response JSON: " + err.Error()}
			}
		}
		return status, h, nil
	}
	for _, allowed := range extraStatus {
		if status == allowed {
			return status, h, nil
		}
	}
	return status, h, parseAPIError(status, h, data)
}

// LoginResponse is the successful login response.
type LoginResponse struct {
	Token           string   `json:"token"`
	Role            string   `json:"role"`
	Scoped          bool     `json:"scoped,omitempty"`
	PermissionGroup string   `json:"permission_group,omitempty"`
	DepartmentID    string   `json:"department_id,omitempty"`
	Permissions     []string `json:"permissions,omitempty"`
}

// Login authenticates with username/password and optional TOTP code, stores the
// returned JWT on the client and returns the login response.
func (c *Client) Login(ctx context.Context, username, password, totpCode string) (*LoginResponse, error) {
	payload := map[string]string{"username": username, "password": password}
	if totpCode != "" {
		payload["totp_code"] = totpCode
	}
	var out LoginResponse
	if _, _, err := c.call(ctx, http.MethodPost, "/auth/login", nil, payload, nil, false, &out); err != nil {
		return nil, err
	}
	if out.Token != "" {
		c.SetToken(out.Token)
	}
	return &out, nil
}

// StepUp exchanges the signed-in local user's password and TOTP code for a
// short-lived step-up token (X-Janus-Step-Up). The client's bearer token is not
// modified.
func (c *Client) StepUp(ctx context.Context, password, totpCode string) (string, error) {
	payload := map[string]string{"password": password, "code": totpCode}
	var out struct {
		StepUpToken string `json:"step_up_token"`
	}
	if _, _, err := c.call(ctx, http.MethodPost, "/auth/step-up", nil, payload, nil, false, &out); err != nil {
		return "", err
	}
	return out.StepUpToken, nil
}

// Health returns the public server health payload.
func (c *Client) Health(ctx context.Context) (map[string]string, error) {
	out := map[string]string{}
	_, _, err := c.call(ctx, http.MethodGet, "/health", nil, nil, nil, true, &out)
	return out, err
}

// Overview is the tenant posture summary returned by GET /api/overview.
type Overview struct {
	Assets             int64            `json:"assets"`
	Components         int64            `json:"components"`
	Findings           int64            `json:"findings"`
	CriticalFindings   int64            `json:"critical_findings"`
	HighFindings       int64            `json:"high_findings"`
	MediumFindings     int64            `json:"medium_findings"`
	LowFindings        int64            `json:"low_findings"`
	OpenMigrations     int64            `json:"open_migrations"`
	StalledAgents      int64            `json:"stalled_agents"`
	ReadinessScore     int              `json:"readiness_score"`
	ReadinessFormula   string           `json:"readiness_formula,omitempty"`
	ReadinessBreakdown map[string]int   `json:"readiness_breakdown,omitempty"`
	AlgorithmHistogram map[string]int64 `json:"algorithm_histogram,omitempty"`
}

// GetOverview fetches the caller-tenant posture summary.
func (c *Client) GetOverview(ctx context.Context) (*Overview, error) {
	var out Overview
	if _, _, err := c.call(ctx, http.MethodGet, "/overview", nil, nil, nil, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Page is a single page of list results with total count and next cursor.
type Page[T any] struct {
	Items      []T
	Total      int64
	NextCursor string
}

// Asset is a discovered host asset.
type Asset struct {
	HostUUID         string     `json:"host_uuid"`
	Hostname         string     `json:"hostname"`
	OSName           string     `json:"os_name"`
	OSVersion        string     `json:"os_version"`
	Arch             string     `json:"arch"`
	LastSeen         time.Time  `json:"last_seen"`
	ScanProgress     int        `json:"scan_progress"`
	Status           string     `json:"status"`
	AgentVersion     string     `json:"agent_version"`
	ObservedIP       string     `json:"observed_ip"`
	DNSName          string     `json:"dns_name"`
	LastScanID       string     `json:"last_scan_id"`
	LastScanFinished *time.Time `json:"last_scan_finished,omitempty"`
	LastScanSeverity int        `json:"last_scan_severity"`
	OpenFindings     int        `json:"open_findings"`
}

// AssetFilter narrows ListAssets queries. Default ordering (last_seen desc)
// supports keyset Cursor pagination via the X-Next-Cursor response header.
type AssetFilter struct {
	Limit    int
	Offset   int
	Search   string
	Status   string
	OSName   string
	Severity int
	Sort     string
	Order    string
	Cursor   string
}

func (f AssetFilter) values(defaultLimit int) url.Values {
	q := url.Values{}
	limit := f.Limit
	if limit <= 0 {
		limit = defaultLimit
	}
	q.Set("limit", strconv.Itoa(limit))
	q.Set("offset", strconv.Itoa(max(f.Offset, 0)))
	if f.Search != "" {
		q.Set("search", f.Search)
	}
	if f.Status != "" {
		q.Set("status", f.Status)
	}
	if f.OSName != "" {
		q.Set("os_name", f.OSName)
	}
	if f.Severity != 0 {
		q.Set("severity", strconv.Itoa(f.Severity))
	}
	if f.Sort != "" {
		q.Set("sort", f.Sort)
	}
	if f.Order != "" {
		q.Set("order", f.Order)
	}
	if f.Cursor != "" {
		q.Set("cursor", f.Cursor)
	}
	return q
}

func parseTotal(h http.Header, got int) int64 {
	if raw := strings.TrimSpace(h.Get("X-Total-Count")); raw != "" {
		if n, err := strconv.ParseInt(raw, 10, 64); err == nil && n >= 0 {
			return n
		}
	}
	return int64(got)
}

// ListAssets fetches one page of caller-tenant assets.
func (c *Client) ListAssets(ctx context.Context, filter AssetFilter) (*Page[Asset], error) {
	var items []Asset
	_, h, err := c.call(ctx, http.MethodGet, "/assets", filter.values(500), nil, nil, true, &items)
	if err != nil {
		return nil, err
	}
	if items == nil {
		items = []Asset{}
	}
	return &Page[Asset]{Items: items, Total: parseTotal(h, len(items)), NextCursor: h.Get("X-Next-Cursor")}, nil
}

// IterAssets iterates all matching assets page by page (using keyset cursors
// when the server emits X-Next-Cursor and offset pagination otherwise).
func (c *Client) IterAssets(ctx context.Context, filter AssetFilter, yield func(Asset) error) error {
	if yield == nil {
		return errors.New("janusclient: nil yield callback")
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = 500
	}
	cursor := filter.Cursor
	offset := filter.Offset
	seen := 0
	for {
		pageFilter := filter
		pageFilter.Limit = limit
		pageFilter.Offset = offset
		pageFilter.Cursor = cursor
		page, err := c.ListAssets(ctx, pageFilter)
		if err != nil {
			return err
		}
		for _, item := range page.Items {
			if err := yield(item); err != nil {
				return err
			}
			seen++
		}
		if len(page.Items) == 0 {
			return nil
		}
		if page.NextCursor != "" {
			if page.NextCursor == cursor {
				return errors.New("janusclient: server returned a non-advancing pagination cursor")
			}
			cursor = page.NextCursor
			offset = 0
			continue
		}
		offset += len(page.Items)
		if page.Total > 0 && int64(seen) >= page.Total {
			return nil
		}
		if page.Total == 0 && len(page.Items) < limit {
			return nil
		}
	}
}

// Finding is a policy finding.
type Finding struct {
	FindingID        string     `json:"finding_id"`
	HostUUID         string     `json:"host_uuid"`
	Severity         int32      `json:"severity"`
	Title            string     `json:"title"`
	Description      string     `json:"description"`
	AssetRef         string     `json:"asset_ref"`
	Algorithm        string     `json:"algorithm"`
	PolicyRuleID     string     `json:"policy_rule_id"`
	MigrationProfile string     `json:"migration_profile"`
	Status           string     `json:"status"`
	UpdatedBy        string     `json:"updated_by"`
	UpdatedAt        time.Time  `json:"updated_at"`
	CreatedAt        time.Time  `json:"created_at"`
	Confidence       float64    `json:"confidence"`
	Hostname         string     `json:"hostname,omitempty"`
	ScanFinished     *time.Time `json:"scan_finished,omitempty"`
}

// FindingFilter narrows ListFindings queries. Default limit is 200 (server
// maximum for findings is 500).
type FindingFilter struct {
	Limit         int
	Offset        int
	Search        string
	Status        string
	SeverityGte   int
	SeverityLte   int
	MinConfidence *float64
	Sort          string
	Order         string
	Cursor        string
}

// ListFindings fetches one page of caller-tenant findings. Canonical status
// values are open, accepted_risk, false_positive, remediated.
func (c *Client) ListFindings(ctx context.Context, filter FindingFilter) (*Page[Finding], error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = 200
	}
	q := url.Values{}
	q.Set("limit", strconv.Itoa(limit))
	q.Set("offset", strconv.Itoa(max(filter.Offset, 0)))
	if filter.Search != "" {
		q.Set("search", filter.Search)
	}
	if filter.Status != "" {
		q.Set("status", filter.Status)
	}
	if filter.SeverityGte != 0 {
		q.Set("severity_gte", strconv.Itoa(filter.SeverityGte))
	}
	if filter.SeverityLte != 0 {
		q.Set("severity_lte", strconv.Itoa(filter.SeverityLte))
	}
	if filter.MinConfidence != nil {
		q.Set("min_confidence", strconv.FormatFloat(*filter.MinConfidence, 'f', -1, 64))
	}
	if filter.Sort != "" {
		q.Set("sort", filter.Sort)
	}
	if filter.Order != "" {
		q.Set("order", filter.Order)
	}
	if filter.Cursor != "" {
		q.Set("cursor", filter.Cursor)
	}
	var items []Finding
	_, h, err := c.call(ctx, http.MethodGet, "/findings", q, nil, nil, true, &items)
	if err != nil {
		return nil, err
	}
	if items == nil {
		items = []Finding{}
	}
	return &Page[Finding]{Items: items, Total: parseTotal(h, len(items)), NextCursor: h.Get("X-Next-Cursor")}, nil
}

// FindingStatusResult is the response of PUT /api/findings/{id}/status.
type FindingStatusResult struct {
	FindingID string `json:"finding_id"`
	Status    string `json:"status"`
	UpdatedBy string `json:"updated_by"`
}

// UpdateFindingStatus updates a finding's lifecycle status. Status must be one
// of open, accepted_risk, false_positive, remediated. The actor is derived by the
// server from the authenticated session.
func (c *Client) UpdateFindingStatus(ctx context.Context, findingID, status string) (*FindingStatusResult, error) {
	seg, err := escapeSegment(findingID)
	if err != nil {
		return nil, err
	}
	var out FindingStatusResult
	payload := map[string]string{"status": status}
	if _, _, err := c.call(ctx, http.MethodPut, "/findings/"+seg+"/status", nil, payload, nil, false, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Case is a SOC case.
type Case struct {
	CaseID           string     `json:"case_id"`
	TenantID         string     `json:"tenant_id,omitempty"`
	Title            string     `json:"title"`
	Summary          string     `json:"summary,omitempty"`
	Status           string     `json:"status"`
	Priority         string     `json:"priority"`
	Queue            string     `json:"queue"`
	Assignee         string     `json:"assignee,omitempty"`
	DueAt            *time.Time `json:"due_at,omitempty"`
	Overdue          bool       `json:"overdue"`
	FindingIDs       []string   `json:"finding_ids"`
	EscalationCount  int        `json:"escalation_count"`
	ApprovalDecision string     `json:"approval_decision,omitempty"`
	ApprovalBy       string     `json:"approval_by,omitempty"`
	ApprovalNote     string     `json:"approval_note,omitempty"`
	ApprovalCount    int        `json:"approval_count,omitempty"`
	ApprovalRequired int        `json:"approval_required,omitempty"`
	CreatedBy        string     `json:"created_by,omitempty"`
	UpdatedBy        string     `json:"updated_by,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
	ETag             string     `json:"etag,omitempty"`
}

// CaseInput is the full-replacement body for POST /api/cases and PUT /api/cases/{id}.
// Server statuses: new, triaged, in_progress, pending_approval, resolved, closed.
// Priorities: low, medium, high, critical.
type CaseInput struct {
	Title      string   `json:"title"`
	Summary    string   `json:"summary"`
	Status     string   `json:"status,omitempty"`
	Priority   string   `json:"priority,omitempty"`
	Queue      string   `json:"queue,omitempty"`
	Assignee   string   `json:"assignee"`
	DueAt      string   `json:"due_at,omitempty"`
	FindingIDs []string `json:"finding_ids"`
}

// Input converts a Case into a CaseInput preserving mutable fields so callers
// can modify a copy and send it back with UpdateCase (with If-Match).
func (c *Case) Input() CaseInput {
	due := ""
	if c.DueAt != nil {
		due = c.DueAt.UTC().Format(time.RFC3339)
	}
	ids := append([]string(nil), c.FindingIDs...)
	return CaseInput{
		Title: c.Title, Summary: c.Summary, Status: c.Status, Priority: c.Priority,
		Queue: c.Queue, Assignee: c.Assignee, DueAt: due, FindingIDs: ids,
	}
}

// CaseFilter narrows ListCases queries.
type CaseFilter struct {
	Status   string
	Priority string
	Queue    string
	Assignee string
	Overdue  *bool
	Query    string
}

// ListCases returns caller-tenant SOC cases matching filter.
func (c *Client) ListCases(ctx context.Context, filter CaseFilter) ([]Case, error) {
	q := url.Values{}
	if filter.Status != "" {
		q.Set("status", filter.Status)
	}
	if filter.Priority != "" {
		q.Set("priority", filter.Priority)
	}
	if filter.Queue != "" {
		q.Set("queue", filter.Queue)
	}
	if filter.Assignee != "" {
		q.Set("assignee", filter.Assignee)
	}
	if filter.Overdue != nil {
		q.Set("overdue", strconv.FormatBool(*filter.Overdue))
	}
	if filter.Query != "" {
		q.Set("q", filter.Query)
	}
	var out []Case
	if _, _, err := c.call(ctx, http.MethodGet, "/cases", q, nil, nil, true, &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = []Case{}
	}
	return out, nil
}

func etagFromResponse(h http.Header, bodyETag string) string {
	if et := strings.TrimSpace(h.Get("ETag")); et != "" {
		return et
	}
	return bodyETag
}

// CreateCase creates a SOC case. Pass a non-empty idempotencyKey to safely retry
// creation across network failures without creating duplicate cases.
func (c *Client) CreateCase(ctx context.Context, input CaseInput, idempotencyKey string) (*Case, error) {
	var out Case
	headers := map[string]string{}
	if idempotencyKey != "" {
		headers["Idempotency-Key"] = idempotencyKey
	}
	_, h, err := c.call(ctx, http.MethodPost, "/cases", nil, input, headers, idempotencyKey != "", &out)
	if err != nil {
		return nil, err
	}
	out.ETag = etagFromResponse(h, out.ETag)
	return &out, nil
}

// GetCase fetches a SOC case by ID. If ifNoneMatch is non-empty it is sent as
// If-None-Match; when the server responds 304 Not Modified, notModified is true
// and the returned *Case is nil.
func (c *Client) GetCase(ctx context.Context, caseID, ifNoneMatch string) (entry *Case, notModified bool, err error) {
	seg, err := escapeSegment(caseID)
	if err != nil {
		return nil, false, err
	}
	headers := map[string]string{}
	if ifNoneMatch != "" {
		headers["If-None-Match"] = ifNoneMatch
	}
	var out Case
	st, h, err := c.call(ctx, http.MethodGet, "/cases/"+seg, nil, nil, headers, true, &out, http.StatusNotModified)
	if err != nil {
		return nil, false, err
	}
	if st == http.StatusNotModified {
		return nil, true, nil
	}
	out.ETag = etagFromResponse(h, out.ETag)
	return &out, false, nil
}

// UpdateCase replaces a SOC case (PUT). Provide Title, Status, Priority and Queue
// (or start from Case.Input()). If ifMatch is non-empty, sends If-Match and the
// server responds 412 *Error (Code "precondition_failed") on a concurrent edit.
func (c *Client) UpdateCase(ctx context.Context, caseID string, input CaseInput, ifMatch string) (*Case, error) {
	seg, err := escapeSegment(caseID)
	if err != nil {
		return nil, err
	}
	headers := map[string]string{}
	if ifMatch != "" {
		headers["If-Match"] = ifMatch
	}
	var out Case
	_, h, err := c.call(ctx, http.MethodPut, "/cases/"+seg, nil, input, headers, false, &out)
	if err != nil {
		return nil, err
	}
	out.ETag = etagFromResponse(h, out.ETag)
	return &out, nil
}

// MigrationEnqueueRequest is the body for POST /api/migrations/enqueue.
type MigrationEnqueueRequest struct {
	HostUUID         string `json:"host_uuid"`
	TargetService    string `json:"target_service"`
	MigrationProfile string `json:"migration_profile"`
	ConfigPath       string `json:"config_path"`
	PatchUnifiedDiff string `json:"patch_unified_diff,omitempty"`
	DryRun           bool   `json:"dry_run"`
}

// MigrationEnqueueResult describes the queued command and m-of-n hold status.
type MigrationEnqueueResult struct {
	CommandID        string `json:"command_id"`
	HostUUID         string `json:"host_uuid"`
	TargetService    string `json:"target_service"`
	MigrationProfile string `json:"migration_profile"`
	DryRun           bool   `json:"dry_run"`
	ApprovalStatus   string `json:"-"`
}

// EnqueueMigration enqueues a migration command (dry_run=true for safe preview).
// For dry_run=false, pass a valid X-Janus-Step-Up token in stepUpToken when MFA
// step-up is enforced. Active commands held by a tenant m-of-n policy return
// ApprovalStatus == "pending" (X-Janus-Approval-Status header) and are never
// delivered to agents until approved.
func (c *Client) EnqueueMigration(ctx context.Context, req MigrationEnqueueRequest, stepUpToken string) (*MigrationEnqueueResult, error) {
	headers := map[string]string{}
	if stepUpToken != "" {
		headers["X-Janus-Step-Up"] = stepUpToken
	}
	var out MigrationEnqueueResult
	_, h, err := c.call(ctx, http.MethodPost, "/migrations/enqueue", nil, req, headers, false, &out)
	if err != nil {
		return nil, err
	}
	out.ApprovalStatus = h.Get("X-Janus-Approval-Status")
	if out.ApprovalStatus == "" {
		out.ApprovalStatus = "not_required"
	}
	return &out, nil
}
