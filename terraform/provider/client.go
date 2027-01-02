package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const providerMaxResponseBytes = 32 << 20

type apiError struct {
	Status  int
	Code    string
	Message string
	Body    string
}

func (e *apiError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("janus api error %d (%s): %s", e.Status, e.Code, e.Message)
	}
	return fmt.Sprintf("janus api error %d: %s", e.Status, e.Message)
}

type janusClient struct {
	baseURL string
	token   string
	http    *http.Client
}

type providerConfig struct {
	URL            string
	Token          string
	Username       string
	Password       string
	TOTPCode       string
	APIPrefix      string
	TimeoutSeconds int
}

func normalizeProviderBaseURL(raw, apiPrefix string) (string, error) {
	raw = strings.TrimSpace(strings.TrimRight(raw, "/"))
	if raw == "" {
		return "", fmt.Errorf("url is required")
	}
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", fmt.Errorf("url must be an http:// or https:// URL with a host")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("url must not include a query string or fragment")
	}
	path := strings.TrimRight(parsed.Path, "/")
	detected := ""
	for _, candidate := range []string{"/api/v1", "/api"} {
		if strings.HasSuffix(path, candidate) {
			detected = candidate
			path = strings.TrimSuffix(path, candidate)
			break
		}
	}
	prefix := ""
	if strings.TrimSpace(apiPrefix) != "" {
		prefix = strings.TrimSpace(apiPrefix)
		if !strings.HasPrefix(prefix, "/") {
			prefix = "/" + prefix
		}
		prefix = strings.TrimRight(prefix, "/")
	} else {
		prefix = detected
		if prefix == "" {
			prefix = "/api"
		}
	}
	return parsed.Scheme + "://" + parsed.Host + strings.TrimRight(path, "/") + prefix, nil
}

func newJanusClient(cfg providerConfig) (*janusClient, error) {
	base, err := normalizeProviderBaseURL(cfg.URL, cfg.APIPrefix)
	if err != nil {
		return nil, err
	}
	timeout := cfg.TimeoutSeconds
	if timeout <= 0 {
		timeout = 30
	}
	client := &janusClient{
		baseURL: base,
		token:   strings.TrimSpace(cfg.Token),
		http: &http.Client{
			Timeout: time.Duration(timeout) * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	if client.token == "" && strings.TrimSpace(cfg.Username) != "" {
		if err := client.login(context.Background(), strings.TrimSpace(cfg.Username), cfg.Password, cfg.TOTPCode); err != nil {
			return nil, err
		}
	}
	if client.token == "" {
		return nil, fmt.Errorf("either token or username/password must be configured")
	}
	return client, nil
}

func (c *janusClient) login(ctx context.Context, username, password, totpCode string) error {
	body := map[string]string{"username": username, "password": password}
	if totpCode != "" {
		body["totp_code"] = totpCode
	}
	var response struct {
		Token string `json:"token"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/auth/login", nil, body, nil, &response); err != nil {
		return fmt.Errorf("janus login failed: %w", err)
	}
	if response.Token == "" {
		return fmt.Errorf("janus login returned an empty token")
	}
	c.token = response.Token
	return nil
}

func (c *janusClient) doJSON(
	ctx context.Context,
	method, path string,
	query url.Values,
	body any,
	headers map[string]string,
	out any,
) error {
	target := c.baseURL + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "terraform-provider-janus")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	for key, value := range headers {
		if value != "" {
			req.Header.Set(key, value)
		}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("janus request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, providerMaxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("read janus response: %w", err)
	}
	if len(raw) > providerMaxResponseBytes {
		return fmt.Errorf("janus response body exceeds %d bytes", providerMaxResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &apiError{Status: resp.StatusCode, Body: string(raw)}
		var payload struct {
			Error string `json:"error"`
			Code  string `json:"code"`
		}
		if json.Unmarshal(raw, &payload) == nil {
			apiErr.Message = payload.Error
			apiErr.Code = payload.Code
		}
		if apiErr.Message == "" {
			apiErr.Message = strings.TrimSpace(string(raw))
		}
		if len(apiErr.Message) > 1024 {
			apiErr.Message = apiErr.Message[:1024]
		}
		return apiErr
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode janus response: %w", err)
		}
	}
	return nil
}

type overviewResponse struct {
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
	ReadinessFormula   string           `json:"readiness_formula"`
	ReadinessBreakdown map[string]int   `json:"readiness_breakdown"`
	AlgorithmHistogram map[string]int64 `json:"algorithm_histogram"`
}

func (c *janusClient) health(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	if err := c.doJSON(ctx, http.MethodGet, "/health", nil, nil, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *janusClient) overview(ctx context.Context) (*overviewResponse, error) {
	var out overviewResponse
	if err := c.doJSON(ctx, http.MethodGet, "/overview", nil, nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

type pluginEntry struct {
	PluginID        string   `json:"plugin_id"`
	Name            string   `json:"name"`
	Version         string   `json:"version"`
	Description     string   `json:"description"`
	Command         string   `json:"command"`
	Args            []string `json:"args"`
	TimeoutSeconds  int      `json:"timeout_seconds"`
	MaxMemoryMB     int      `json:"max_memory_mb"`
	MaxCPUPercent   int      `json:"max_cpu_percent"`
	Enabled         bool     `json:"enabled"`
	AgentsReporting int      `json:"agents_reporting"`
	LastReportedAt  string   `json:"last_reported_at"`
	Health          string   `json:"health"`
}

func (c *janusClient) listPlugins(ctx context.Context) ([]pluginEntry, error) {
	var out []pluginEntry
	if err := c.doJSON(ctx, http.MethodGet, "/fleet/plugins", nil, nil, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *janusClient) savePlugin(ctx context.Context, payload map[string]any) (*pluginEntry, error) {
	var out pluginEntry
	if err := c.doJSON(ctx, http.MethodPost, "/fleet/plugins", nil, payload, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *janusClient) deletePlugin(ctx context.Context, pluginID string) error {
	query := url.Values{"id": []string{pluginID}}
	return c.doJSON(ctx, http.MethodDelete, "/fleet/plugins", query, nil, nil, nil)
}

type agentGroup struct {
	GroupID               string   `json:"group_id"`
	Name                  string   `json:"name"`
	Description           string   `json:"description"`
	Priority              int      `json:"priority"`
	Enabled               bool     `json:"enabled"`
	ProfileID             string   `json:"profile_id"`
	MatchTags             []string `json:"match_tags"`
	MatchBusinessServices []string `json:"match_business_services"`
	MatchCriticalities    []string `json:"match_criticalities"`
	MatchOS               []string `json:"match_os"`
	StaticHostUUIDs       []string `json:"static_host_uuids"`
}

func (c *janusClient) listAgentGroups(ctx context.Context) ([]agentGroup, error) {
	var out []agentGroup
	if err := c.doJSON(ctx, http.MethodGet, "/fleet/groups", nil, nil, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *janusClient) saveAgentGroup(ctx context.Context, payload map[string]any) (*agentGroup, error) {
	var out agentGroup
	if err := c.doJSON(ctx, http.MethodPost, "/fleet/groups", nil, payload, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *janusClient) deleteAgentGroup(ctx context.Context, groupID string) error {
	query := url.Values{"id": []string{groupID}}
	return c.doJSON(ctx, http.MethodDelete, "/fleet/groups", query, nil, nil, nil)
}
