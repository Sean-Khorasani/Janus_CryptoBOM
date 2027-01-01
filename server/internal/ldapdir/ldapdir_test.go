package ldapdir

import (
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

func TestLDAPConfigValidationAndNormalization(t *testing.T) {
	if err := ValidateConfig(Config{}); err != nil {
		t.Fatalf("disabled empty config should validate: %v", err)
	}
	valid := DefaultConfig()
	valid.URL = "ldaps://ldap.example.com:636/"
	valid.BindDN = "cn=svc,dc=example,dc=com"
	valid.BindPassword = "service-password"
	valid.BaseDN = "dc=example,dc=com"
	if err := ValidateConfig(valid); err != nil {
		t.Fatalf("valid ldaps config: %v", err)
	}
	if norm := NormalizeConfig(valid); norm.URL != "ldaps://ldap.example.com:636" || norm.DefaultRole != "viewer" ||
		norm.UserFilter != DefaultUserFilter {
		t.Fatalf("normalized config = %+v", norm)
	}
	local := DefaultConfig()
	local.URL = "ldap://127.0.0.1:389"
	local.BaseDN = "dc=local"
	if err := ValidateConfig(local); err != nil {
		t.Fatalf("local ldap config without start_tls should validate: %v", err)
	}
	local.URL = "ldap://ldap.example.com"
	if err := ValidateConfig(local); err == nil || !strings.Contains(err.Error(), "start_tls") {
		t.Fatalf("remote plain ldap error = %v", err)
	}
	local.StartTLS = true
	if err := ValidateConfig(local); err != nil {
		t.Fatalf("remote ldap with start_tls: %v", err)
	}
	for name, mutate := range map[string]func(*Config){
		"missing url":         func(c *Config) { c.URL = "" },
		"bad scheme":          func(c *Config) { c.URL = "https://ldap.example.com" },
		"userinfo":            func(c *Config) { c.URL = "ldaps://user:pass@ldap.example.com" },
		"query":               func(c *Config) { c.URL = "ldaps://ldap.example.com?x=1" },
		"path":                func(c *Config) { c.URL = "ldaps://ldap.example.com/base" },
		"ldaps start_tls":     func(c *Config) { c.URL = "ldaps://ldap.example.com"; c.StartTLS = true },
		"missing base_dn":     func(c *Config) { c.BaseDN = "" },
		"missing placeholder": func(c *Config) { c.UserFilter = "(uid=admin)" },
		"bad filter newline":  func(c *Config) { c.UserFilter = "(uid={username})\n" },
		"bad username attr":   func(c *Config) { c.UsernameAttribute = "bad attr" },
		"bad default role":    func(c *Config) { c.DefaultRole = "superuser" },
		"bad mapping role":    func(c *Config) { c.GroupRoleMappings = map[string]string{"admins": "owner"} },
		"empty mapping key":   func(c *Config) { c.GroupRoleMappings = map[string]string{" ": "admin"} },
		"bad bind password":   func(c *Config) { c.BindPassword = "bad\npass" },
		"bad bind dn":         func(c *Config) { c.BindDN = strings.Repeat("x", 513) },
	} {
		cfg := DefaultConfig()
		cfg.URL = "ldaps://ldap.example.com"
		cfg.BaseDN = "dc=example,dc=com"
		mutate(&cfg)
		if err := ValidateConfig(cfg); err == nil {
			t.Fatalf("expected validation error for %s", name)
		}
	}
}

func TestLDAPFilterRoleMappingAndEntryMapping(t *testing.T) {
	cfg := DefaultConfig()
	cfg.GroupRoleMappings = map[string]string{
		"CN=SOC Admins,OU=Groups,DC=example,DC=com": "admin",
		"Platform": "operator",
		"viewers":  "viewer",
	}
	filter := FilterForUser(cfg, "alice*)(uid=*)")
	if strings.Contains(filter, "uid=*)") && !strings.Contains(filter, `\2a`) {
		t.Fatalf("username was not escaped in filter %q", filter)
	}
	if listFilter := FilterForList(cfg); listFilter != "(|(uid=*)(sAMAccountName=*)(mail=*))" {
		t.Fatalf("list filter = %q", listFilter)
	}
	if role := RoleForGroups(cfg, nil); role != "viewer" {
		t.Fatalf("default role = %q", role)
	}
	if role := RoleForGroups(cfg, []string{"CN=Platform,OU=Groups,DC=example,DC=com"}); role != "operator" {
		t.Fatalf("cn group role = %q", role)
	}
	if role := RoleForGroups(cfg, []string{"CN=Platform,DC=example", "CN=SOC Admins,OU=Groups,DC=example,DC=com"}); role != "admin" {
		t.Fatalf("precedence role = %q", role)
	}
	entry := &ldap.Entry{
		DN: "CN=Alice,OU=People,DC=example,DC=com",
		Attributes: []*ldap.EntryAttribute{
			{Name: "uid", Values: []string{"alice"}},
			{Name: "mail", Values: []string{"alice@example.com"}},
			{Name: "cn", Values: []string{"Alice Smith"}},
			{Name: "memberOf", Values: []string{"CN=Platform,DC=example,DC=com", "CN=SOC Admins,DC=example,DC=com"}},
		},
	}
	mapped, ok := entryFromLDAP(cfg, entry)
	if !ok || mapped.Username != "alice" || mapped.Email != "alice@example.com" || mapped.DisplayName != "Alice Smith" ||
		mapped.DN != entry.DN || len(mapped.Groups) != 2 {
		t.Fatalf("mapped entry = %+v ok=%v", mapped, ok)
	}
	if _, ok := entryFromLDAP(cfg, &ldap.Entry{DN: "CN=Empty", Attributes: []*ldap.EntryAttribute{{Name: "uid"}}}); ok {
		t.Fatal("empty username should not map")
	}
}
