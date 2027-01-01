// Package ldapdir implements read-only LDAP/Active Directory directory lookup,
// user authentication and group-to-role mapping for tenant LDAP connectors.
package ldapdir

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

const DefaultUserFilter = "(|(uid={username})(sAMAccountName={username})(mail={username}))"

var (
	// ErrInvalidCredentials indicates the directory rejected the user bind or
	// the supplied username/password was empty.
	ErrInvalidCredentials = errors.New("invalid LDAP credentials")
	// ErrUserNotFound indicates the directory search matched no user.
	ErrUserNotFound = errors.New("LDAP user not found")
)

var (
	ldapAttributeRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9.;_-]{0,63}$`)
	validRoles      = map[string]bool{"viewer": true, "operator": true, "admin": true}
)

// Config is the per-tenant LDAP/AD directory connector configuration.
type Config struct {
	TenantID               string            `json:"tenant_id"`
	Enabled                bool              `json:"enabled"`
	URL                    string            `json:"url"`
	StartTLS               bool              `json:"start_tls"`
	BindDN                 string            `json:"bind_dn"`
	BindPassword           string            `json:"bind_password,omitempty"`
	BindPasswordConfigured bool              `json:"bind_password_configured,omitempty"`
	BaseDN                 string            `json:"base_dn"`
	UserFilter             string            `json:"user_filter"`
	UsernameAttribute      string            `json:"username_attribute"`
	EmailAttribute         string            `json:"email_attribute"`
	DisplayNameAttribute   string            `json:"display_name_attribute"`
	GroupAttribute         string            `json:"group_attribute"`
	DefaultRole            string            `json:"default_role"`
	GroupRoleMappings      map[string]string `json:"group_role_mappings,omitempty"`
	UpdatedBy              string            `json:"updated_by,omitempty"`
	UpdatedAt              time.Time         `json:"updated_at,omitempty"`
	LastSyncAt             *time.Time        `json:"last_sync_at,omitempty"`
	LastSyncStatus         string            `json:"last_sync_status,omitempty"`
	LastSyncError          string            `json:"last_sync_error,omitempty"`
	LastSyncCreated        int               `json:"last_sync_created"`
	LastSyncUpdated        int               `json:"last_sync_updated"`
	LastSyncDisabled       int               `json:"last_sync_disabled"`
	LastSyncSkipped        int               `json:"last_sync_skipped"`
	LastSyncSeen           int               `json:"last_sync_seen"`
}

// DefaultConfig returns sane LDAP/AD connector defaults.
func DefaultConfig() Config {
	return Config{
		Enabled:              true,
		UserFilter:           DefaultUserFilter,
		UsernameAttribute:    "uid",
		EmailAttribute:       "mail",
		DisplayNameAttribute: "cn",
		GroupAttribute:       "memberOf",
		DefaultRole:          "viewer",
		GroupRoleMappings:    map[string]string{},
	}
}

func hasControlChars(value string) bool {
	return strings.ContainsAny(value, "\r\n\x00")
}

func isLoopbackHost(host string) bool {
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}

// ValidateConfig validates operator-supplied LDAP settings.
func ValidateConfig(cfg Config) error {
	if !cfg.Enabled {
		return nil
	}
	rawURL := strings.TrimSpace(cfg.URL)
	if rawURL == "" {
		return fmt.Errorf("url is required")
	}
	if hasControlChars(rawURL) || len(rawURL) > 512 {
		return fmt.Errorf("url must be a valid LDAP URL")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("url must be a valid ldap:// or ldaps:// URL without credentials, query or fragment")
	}
	parsed.Path = strings.TrimSuffix(parsed.Path, "/")
	if parsed.Path != "" {
		return fmt.Errorf("url must not include a path")
	}
	switch strings.ToLower(parsed.Scheme) {
	case "ldaps":
		if cfg.StartTLS {
			return fmt.Errorf("start_tls cannot be used with ldaps://")
		}
	case "ldap":
		if !isLoopbackHost(parsed.Hostname()) && !cfg.StartTLS {
			return fmt.Errorf("ldap:// requires start_tls=true for non-local hosts")
		}
	default:
		return fmt.Errorf("url scheme must be ldap or ldaps")
	}
	cfg.BindDN = strings.TrimSpace(cfg.BindDN)
	if len(cfg.BindDN) > 512 || hasControlChars(cfg.BindDN) {
		return fmt.Errorf("bind_dn must be at most 512 characters without control characters")
	}
	if len(cfg.BindPassword) > 1024 || hasControlChars(cfg.BindPassword) {
		return fmt.Errorf("bind_password must be at most 1024 characters without control characters")
	}
	cfg.BaseDN = strings.TrimSpace(cfg.BaseDN)
	if cfg.BaseDN == "" || len(cfg.BaseDN) > 512 || hasControlChars(cfg.BaseDN) {
		return fmt.Errorf("base_dn is required and must be at most 512 characters without control characters")
	}
	if hasControlChars(cfg.UserFilter) {
		return fmt.Errorf("user_filter must include {username} and be at most 512 characters without control characters")
	}
	userFilter := strings.TrimSpace(cfg.UserFilter)
	if userFilter == "" {
		userFilter = DefaultUserFilter
	}
	if len(userFilter) > 512 || !strings.Contains(userFilter, "{username}") {
		return fmt.Errorf("user_filter must include {username} and be at most 512 characters without control characters")
	}
	for name, value := range map[string]string{
		"username_attribute":     cfg.UsernameAttribute,
		"email_attribute":        cfg.EmailAttribute,
		"display_name_attribute": cfg.DisplayNameAttribute,
		"group_attribute":        cfg.GroupAttribute,
	} {
		if value == "" {
			continue
		}
		if !ldapAttributeRE.MatchString(value) {
			return fmt.Errorf("%s must be a valid LDAP attribute name", name)
		}
	}
	role := strings.ToLower(strings.TrimSpace(cfg.DefaultRole))
	if role == "" {
		role = "viewer"
	}
	if !validRoles[role] {
		return fmt.Errorf("default_role must be viewer, operator or admin")
	}
	if len(cfg.GroupRoleMappings) > 200 {
		return fmt.Errorf("group_role_mappings supports at most 200 entries")
	}
	for group, mapped := range cfg.GroupRoleMappings {
		if strings.TrimSpace(group) == "" || len(group) > 512 || hasControlChars(group) {
			return fmt.Errorf("group_role_mappings keys must be non-empty and at most 512 characters without control characters")
		}
		if !validRoles[strings.ToLower(strings.TrimSpace(mapped))] {
			return fmt.Errorf("group_role_mappings values must be viewer, operator or admin")
		}
	}
	return nil
}

// NormalizeConfig applies defaults and canonical form to a validated config.
func NormalizeConfig(cfg Config) Config {
	cfg.URL = strings.TrimRight(strings.TrimSpace(cfg.URL), "/")
	cfg.BindDN = strings.TrimSpace(cfg.BindDN)
	cfg.BaseDN = strings.TrimSpace(cfg.BaseDN)
	cfg.UserFilter = strings.TrimSpace(cfg.UserFilter)
	if cfg.UserFilter == "" {
		cfg.UserFilter = DefaultUserFilter
	}
	if cfg.UsernameAttribute == "" {
		cfg.UsernameAttribute = "uid"
	}
	if cfg.EmailAttribute == "" {
		cfg.EmailAttribute = "mail"
	}
	if cfg.DisplayNameAttribute == "" {
		cfg.DisplayNameAttribute = "cn"
	}
	if cfg.GroupAttribute == "" {
		cfg.GroupAttribute = "memberOf"
	}
	cfg.DefaultRole = strings.ToLower(strings.TrimSpace(cfg.DefaultRole))
	if cfg.DefaultRole == "" {
		cfg.DefaultRole = "viewer"
	}
	mappings := map[string]string{}
	for group, mapped := range cfg.GroupRoleMappings {
		group = strings.TrimSpace(group)
		if group == "" {
			continue
		}
		mappings[group] = strings.ToLower(strings.TrimSpace(mapped))
	}
	cfg.GroupRoleMappings = mappings
	return cfg
}

// FilterForUser builds the LDAP search filter for one escaped username.
func FilterForUser(cfg Config, username string) string {
	filter := cfg.UserFilter
	if filter == "" {
		filter = DefaultUserFilter
	}
	return strings.ReplaceAll(filter, "{username}", ldap.EscapeFilter(username))
}

// FilterForList builds the LDAP search filter used to enumerate users.
func FilterForList(cfg Config) string {
	filter := cfg.UserFilter
	if filter == "" {
		filter = DefaultUserFilter
	}
	return strings.ReplaceAll(filter, "{username}", "*")
}

// Entry is a user record mapped from an LDAP search result.
type Entry struct {
	Username    string
	Email       string
	DisplayName string
	DN          string
	Groups      []string
}

// Client abstracts directory operations for handlers and tests.
type Client interface {
	Authenticate(ctx context.Context, cfg Config, username, password string) (*Entry, error)
	ListUsers(ctx context.Context, cfg Config) ([]Entry, error)
}

// LDAPClient is the go-ldap backed directory client.
type LDAPClient struct{}

// DefaultClient returns the production LDAP directory client.
func DefaultClient() Client { return LDAPClient{} }

func connect(ctx context.Context, cfg Config) (*ldap.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	conn, err := ldap.DialURL(cfg.URL, ldap.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}))
	if err != nil {
		return nil, err
	}
	if cfg.StartTLS {
		parsed, parseErr := url.Parse(cfg.URL)
		if parseErr != nil {
			_ = conn.Close()
			return nil, parseErr
		}
		if err := conn.StartTLS(&tls.Config{MinVersion: tls.VersionTLS12, ServerName: parsed.Hostname()}); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	return conn, nil
}

func roleRank(role string) int {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "admin":
		return 3
	case "operator":
		return 2
	case "viewer":
		return 1
	default:
		return 0
	}
}

func groupCN(dn string) string {
	trimmed := strings.TrimSpace(dn)
	if len(trimmed) < 3 || !strings.EqualFold(trimmed[:3], "cn=") {
		return ""
	}
	rest := trimmed[3:]
	escaped := false
	for i := 0; i < len(rest); i++ {
		ch := rest[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if ch == ',' {
			return strings.TrimSpace(rest[:i])
		}
	}
	return strings.TrimSpace(rest)
}

func groupMatches(mappingKey, group string) bool {
	key := strings.TrimSpace(mappingKey)
	group = strings.TrimSpace(group)
	if key == "" || group == "" {
		return false
	}
	if strings.EqualFold(key, group) {
		return true
	}
	if cn := groupCN(group); cn != "" && strings.EqualFold(key, cn) {
		return true
	}
	return false
}

// RoleForGroups resolves the highest-privilege role matched by the configured
// group role mappings, falling back to the configured default role.
func RoleForGroups(cfg Config, groups []string) string {
	best := strings.ToLower(strings.TrimSpace(cfg.DefaultRole))
	if !validRoles[best] {
		best = "viewer"
	}
	for groupKey, mapped := range cfg.GroupRoleMappings {
		role := strings.ToLower(strings.TrimSpace(mapped))
		if !validRoles[role] || roleRank(role) <= roleRank(best) {
			continue
		}
		for _, group := range groups {
			if groupMatches(groupKey, group) {
				best = role
				break
			}
		}
	}
	return best
}

func entryFromLDAP(cfg Config, e *ldap.Entry) (Entry, bool) {
	if e == nil {
		return Entry{}, false
	}
	username := strings.TrimSpace(e.GetAttributeValue(cfg.UsernameAttribute))
	if username == "" {
		return Entry{}, false
	}
	return Entry{
		Username:    username,
		Email:       strings.TrimSpace(e.GetAttributeValue(cfg.EmailAttribute)),
		DisplayName: strings.TrimSpace(e.GetAttributeValue(cfg.DisplayNameAttribute)),
		DN:          strings.TrimSpace(e.DN),
		Groups:      e.GetAttributeValues(cfg.GroupAttribute),
	}, true
}

// Authenticate performs a service-account search and verifies the user's
// password with a bind as the matched user DN.
func (LDAPClient) Authenticate(ctx context.Context, cfg Config, username, password string) (*Entry, error) {
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return nil, ErrInvalidCredentials
	}
	conn, err := connect(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.Bind(cfg.BindDN, cfg.BindPassword); err != nil {
		return nil, fmt.Errorf("ldap service bind: %w", err)
	}
	searchReq := ldap.NewSearchRequest(cfg.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 10, false,
		FilterForUser(cfg, username),
		[]string{cfg.UsernameAttribute, cfg.EmailAttribute, cfg.DisplayNameAttribute, cfg.GroupAttribute}, nil)
	result, err := conn.Search(searchReq)
	if err != nil {
		return nil, fmt.Errorf("ldap user search: %w", err)
	}
	if len(result.Entries) == 0 {
		return nil, ErrUserNotFound
	}
	if len(result.Entries) > 1 {
		return nil, fmt.Errorf("ldap user search matched %d entries", len(result.Entries))
	}
	entry, ok := entryFromLDAP(cfg, result.Entries[0])
	if !ok || entry.DN == "" {
		return nil, ErrUserNotFound
	}
	if err := conn.Bind(entry.DN, password); err != nil {
		return nil, ErrInvalidCredentials
	}
	return &entry, nil
}

// ListUsers enumerates all directory entries matching the configured filter.
func (LDAPClient) ListUsers(ctx context.Context, cfg Config) ([]Entry, error) {
	conn, err := connect(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.Bind(cfg.BindDN, cfg.BindPassword); err != nil {
		return nil, fmt.Errorf("ldap service bind: %w", err)
	}
	searchReq := ldap.NewSearchRequest(cfg.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 30, false,
		FilterForList(cfg),
		[]string{cfg.UsernameAttribute, cfg.EmailAttribute, cfg.DisplayNameAttribute, cfg.GroupAttribute}, nil)
	result, err := conn.SearchWithPaging(searchReq, 200)
	if err != nil {
		return nil, fmt.Errorf("ldap list users: %w", err)
	}
	out := make([]Entry, 0, len(result.Entries))
	seen := map[string]bool{}
	for _, raw := range result.Entries {
		entry, ok := entryFromLDAP(cfg, raw)
		if !ok || seen[strings.ToLower(entry.Username)] {
			continue
		}
		seen[strings.ToLower(entry.Username)] = true
		out = append(out, entry)
	}
	return out, nil
}
