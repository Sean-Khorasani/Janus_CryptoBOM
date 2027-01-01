package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/samlsp"
)

// SAMLAuthState is a single-use SP-initiated SAML login state.
type SAMLAuthState struct {
	StateHash string
	TenantID  string
	RequestID string
	ExpiresAt time.Time
}

// GetSAMLConfig returns a tenant's SAML config (pgx.ErrNoRows if absent).
func (p *Postgres) GetSAMLConfig(ctx context.Context, tenantID string) (*samlsp.Config, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	cfg := samlsp.DefaultConfig()
	cfg.TenantID = tenantID
	var rawDomains []byte
	var updatedBy string
	var updatedAt time.Time
	err := p.pool.QueryRow(ctx, `SELECT enabled, idp_entity_id, idp_sso_url, idp_certificate_pem,
  sp_entity_id, acs_url, allowed_domains, group_attribute, admin_group, operator_group,
  email_attribute, display_name_attribute, default_role, updated_by, updated_at
FROM tenant_saml_configs WHERE tenant_id=$1`, tenantID).Scan(
		&cfg.Enabled, &cfg.IDPEntityID, &cfg.IDPSSOURL, &cfg.IDPCertificatePEM,
		&cfg.SPEntityID, &cfg.ACSURL, &rawDomains, &cfg.GroupAttribute, &cfg.AdminGroup,
		&cfg.OperatorGroup, &cfg.EmailAttribute, &cfg.DisplayNameAttribute,
		&cfg.DefaultRole, &updatedBy, &updatedAt)
	if err != nil {
		return nil, err
	}
	if len(rawDomains) > 0 {
		_ = json.Unmarshal(rawDomains, &cfg.AllowedDomains)
	}
	cfg = samlsp.NormalizeConfig(cfg)
	cfg.TenantID = tenantID
	cfg.UpdatedBy = updatedBy
	cfg.UpdatedAt = updatedAt
	return &cfg, nil
}

// UpdateSAMLConfig upserts a tenant's SAML SP configuration.
func (p *Postgres) UpdateSAMLConfig(ctx context.Context, tenantID string, cfg *samlsp.Config, updatedBy string) error {
	if tenantID == "" {
		tenantID = "default"
	}
	if cfg == nil {
		return errors.New("saml config is required")
	}
	normalized := samlsp.NormalizeConfig(*cfg)
	if err := samlsp.ValidateConfig(normalized); err != nil {
		return err
	}
	rawDomains, err := json.Marshal(normalized.AllowedDomains)
	if err != nil {
		return err
	}
	err = p.pool.QueryRow(ctx, `INSERT INTO tenant_saml_configs
(tenant_id, enabled, idp_entity_id, idp_sso_url, idp_certificate_pem, sp_entity_id, acs_url,
 allowed_domains, group_attribute, admin_group, operator_group, email_attribute,
 display_name_attribute, default_role, updated_by, updated_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11,$12,$13,$14,$15,now())
ON CONFLICT (tenant_id) DO UPDATE SET
  enabled=EXCLUDED.enabled,
  idp_entity_id=EXCLUDED.idp_entity_id,
  idp_sso_url=EXCLUDED.idp_sso_url,
  idp_certificate_pem=EXCLUDED.idp_certificate_pem,
  sp_entity_id=EXCLUDED.sp_entity_id,
  acs_url=EXCLUDED.acs_url,
  allowed_domains=EXCLUDED.allowed_domains,
  group_attribute=EXCLUDED.group_attribute,
  admin_group=EXCLUDED.admin_group,
  operator_group=EXCLUDED.operator_group,
  email_attribute=EXCLUDED.email_attribute,
  display_name_attribute=EXCLUDED.display_name_attribute,
  default_role=EXCLUDED.default_role,
  updated_by=EXCLUDED.updated_by,
  updated_at=now()
RETURNING updated_at`,
		tenantID, normalized.Enabled, normalized.IDPEntityID, normalized.IDPSSOURL,
		normalized.IDPCertificatePEM, normalized.SPEntityID, normalized.ACSURL,
		string(rawDomains), normalized.GroupAttribute, normalized.AdminGroup,
		normalized.OperatorGroup, normalized.EmailAttribute, normalized.DisplayNameAttribute,
		normalized.DefaultRole, updatedBy).Scan(&normalized.UpdatedAt)
	if err != nil {
		return err
	}
	normalized.TenantID = tenantID
	normalized.UpdatedBy = updatedBy
	*cfg = normalized
	return nil
}

// DeleteSAMLConfig removes a tenant's SAML configuration.
func (p *Postgres) DeleteSAMLConfig(ctx context.Context, tenantID string) error {
	if tenantID == "" {
		tenantID = "default"
	}
	_, err := p.pool.Exec(ctx, `DELETE FROM tenant_saml_configs WHERE tenant_id=$1`, tenantID)
	return err
}

// CreateSAMLAuthState stores a single-use SP-initiated SAML auth state.
func (p *Postgres) CreateSAMLAuthState(ctx context.Context, state *SAMLAuthState) error {
	if state == nil || state.StateHash == "" || state.TenantID == "" || state.RequestID == "" {
		return fmt.Errorf("invalid SAML auth state")
	}
	_, _ = p.pool.Exec(ctx, `DELETE FROM saml_auth_states WHERE expires_at < now()`)
	_, err := p.pool.Exec(ctx, `INSERT INTO saml_auth_states (state_hash, tenant_id, request_id, expires_at)
VALUES ($1,$2,$3,$4)`, state.StateHash, state.TenantID, state.RequestID, state.ExpiresAt)
	return err
}

// ConsumeSAMLAuthState atomically fetches and deletes a SAML auth state.
func (p *Postgres) ConsumeSAMLAuthState(ctx context.Context, stateHash string, now time.Time) (*SAMLAuthState, error) {
	if stateHash == "" {
		return nil, pgx.ErrNoRows
	}
	state := &SAMLAuthState{StateHash: stateHash}
	err := p.pool.QueryRow(ctx, `DELETE FROM saml_auth_states WHERE state_hash=$1
RETURNING tenant_id, request_id, expires_at`, stateHash).Scan(
		&state.TenantID, &state.RequestID, &state.ExpiresAt)
	if err != nil {
		return nil, err
	}
	if !state.ExpiresAt.After(now) {
		return nil, pgx.ErrNoRows
	}
	return state, nil
}

// ProvisionSAMLUser maps a SAML NameID to a local user via JIT provisioning
// and refreshes role/login metadata on subsequent logins.
func (p *Postgres) ProvisionSAMLUser(ctx context.Context, tenantID, issuer, subject, email, displayName, role string) (*LocalUser, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	switch role {
	case "viewer", "operator", "admin":
	default:
		role = "viewer"
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	user := &LocalUser{}
	err = tx.QueryRow(ctx, `SELECT u.user_id, u.username, u.password_hash, u.role, u.tenant_id, u.status,
  u.mfa_secret, u.mfa_enabled, u.failed_attempts, u.locked_until, u.last_login_at, u.created_at, u.updated_at
FROM saml_identities i JOIN local_users u ON u.user_id=i.user_id
WHERE i.tenant_id=$1 AND i.issuer=$2 AND i.subject=$3`, tenantID, issuer, subject).Scan(
		&user.UserID, &user.Username, &user.PasswordHash, &user.Role, &user.TenantID, &user.Status,
		&user.MFASecret, &user.MFAEnabled, &user.FailedAttempts, &user.LockedUntil, &user.LastLoginAt, &user.CreatedAt, &user.UpdatedAt)
	if err == nil {
		if _, err := tx.Exec(ctx, `UPDATE saml_identities SET email=$4, updated_at=now(), last_login_at=now()
WHERE tenant_id=$1 AND issuer=$2 AND subject=$3`, tenantID, issuer, subject, email); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `UPDATE local_users SET role=$2, last_login_at=now(), updated_at=now() WHERE user_id=$1`, user.UserID, role); err != nil {
			return nil, err
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		user.Role = role
		return user, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}

	base := sanitizeSSOUsernameBase(email)
	if at := strings.Index(email, "@"); at > 0 {
		base = sanitizeSSOUsernameBase(email[:at])
	}
	if base == "" {
		base = sanitizeSSOUsernameBase(displayName)
	}
	if base == "" {
		base = sanitizeSSOUsernameBase(subject)
	}
	if base == "" {
		base = "sso"
	}
	sum := sha256.Sum256([]byte(issuer + "\x00" + subject))
	base = base + "-" + hex.EncodeToString(sum[:5])
	for attempt := 0; attempt < 5; attempt++ {
		username := base
		if attempt > 0 {
			username = base + "-" + uuid.NewString()[:6]
		}
		userID := uuid.NewString()
		created := &LocalUser{}
		err := tx.QueryRow(ctx, `INSERT INTO local_users (user_id, username, password_hash, role, tenant_id, status)
VALUES ($1,$2,'!sso',$3,$4,'active')
ON CONFLICT (username) DO NOTHING
RETURNING created_at, updated_at`, userID, username, role, tenantID).Scan(&created.CreatedAt, &created.UpdatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO saml_identities (tenant_id, issuer, subject, user_id, email, last_login_at)
VALUES ($1,$2,$3,$4,$5,now())`, tenantID, issuer, subject, userID, email); err != nil {
			return nil, err
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		created.UserID = userID
		created.Username = username
		created.PasswordHash = "!sso"
		created.Role = role
		created.TenantID = tenantID
		created.Status = "active"
		return created, nil
	}
	return nil, fmt.Errorf("could not allocate a unique SSO username")
}
