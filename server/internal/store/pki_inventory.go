package store

import (
	"context"
	"fmt"
	"time"
)

// TenantPKICertificate is one certificate cached from an external PKI
// inventory sync (for example Vault PKI mount certificate listing).
type TenantPKICertificate struct {
	TenantID       string     `json:"tenant_id,omitempty"`
	Provider       string     `json:"provider"`
	SerialNumber   string     `json:"serial_number"`
	CommonName     string     `json:"common_name,omitempty"`
	Subject        string     `json:"subject,omitempty"`
	Issuer         string     `json:"issuer,omitempty"`
	NotBefore      *time.Time `json:"not_before,omitempty"`
	NotAfter       *time.Time `json:"not_after,omitempty"`
	RevokedAt      *time.Time `json:"revoked_at,omitempty"`
	CertificatePEM string     `json:"certificate_pem,omitempty"`
	SyncedAt       time.Time  `json:"synced_at"`
}

const pkiCertColumns = `tenant_id, provider, serial_number, common_name, subject, issuer,
  not_before, not_after, revoked_at, certificate_pem, synced_at`

// RecordTenantPKIInventorySync records the outcome of a PKI inventory sync attempt.
func (p *Postgres) RecordTenantPKIInventorySync(ctx context.Context, tenantID, status, errMsg string, count int, syncedAt time.Time) error {
	if tenantID == "" {
		tenantID = "default"
	}
	_, err := p.pool.Exec(ctx, `UPDATE tenant_pki_configs
SET last_inventory_synced_at=$2, last_inventory_status=$3, last_inventory_error=$4, last_inventory_count=$5
WHERE tenant_id=$1`, tenantID, syncedAt, status, errMsg, count)
	return err
}

// ReplaceTenantPKICertificates replaces a tenant/provider certificate inventory
// in one transaction (removing rows no longer present upstream).
func (p *Postgres) ReplaceTenantPKICertificates(ctx context.Context, tenantID, provider string, certs []TenantPKICertificate, syncedAt time.Time) error {
	if tenantID == "" {
		tenantID = "default"
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	seen := make([]string, 0, len(certs))
	for i := range certs {
		c := &certs[i]
		if c.TenantID == "" {
			c.TenantID = tenantID
		}
		if c.Provider == "" {
			c.Provider = provider
		}
		c.SyncedAt = syncedAt
		seen = append(seen, c.SerialNumber)
		if _, err := tx.Exec(ctx, `INSERT INTO tenant_pki_certificates
(tenant_id, provider, serial_number, common_name, subject, issuer, not_before, not_after,
 revoked_at, certificate_pem, synced_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
ON CONFLICT (tenant_id, provider, serial_number) DO UPDATE SET
  common_name=EXCLUDED.common_name,
  subject=EXCLUDED.subject,
  issuer=EXCLUDED.issuer,
  not_before=EXCLUDED.not_before,
  not_after=EXCLUDED.not_after,
  revoked_at=EXCLUDED.revoked_at,
  certificate_pem=EXCLUDED.certificate_pem,
  synced_at=EXCLUDED.synced_at`,
			c.TenantID, c.Provider, c.SerialNumber, c.CommonName, c.Subject, c.Issuer,
			c.NotBefore, c.NotAfter, c.RevokedAt, c.CertificatePEM, c.SyncedAt); err != nil {
			return err
		}
	}
	if len(seen) == 0 {
		if _, err := tx.Exec(ctx, `DELETE FROM tenant_pki_certificates WHERE tenant_id=$1 AND provider=$2`, tenantID, provider); err != nil {
			return err
		}
	} else if _, err := tx.Exec(ctx, `DELETE FROM tenant_pki_certificates
WHERE tenant_id=$1 AND provider=$2 AND NOT (serial_number = ANY($3::text[]))`, tenantID, provider, seen); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ListTenantPKICertificates lists cached certificates for a tenant (optionally by provider).
func (p *Postgres) ListTenantPKICertificates(ctx context.Context, tenantID, provider string) ([]TenantPKICertificate, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT `+pkiCertColumns+`
FROM tenant_pki_certificates
WHERE tenant_id=$1 AND ($2='' OR provider=$2)
ORDER BY not_after ASC NULLS LAST, serial_number ASC`, tenantID, provider)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TenantPKICertificate{}
	for rows.Next() {
		var c TenantPKICertificate
		if err := rows.Scan(&c.TenantID, &c.Provider, &c.SerialNumber, &c.CommonName, &c.Subject,
			&c.Issuer, &c.NotBefore, &c.NotAfter, &c.RevokedAt, &c.CertificatePEM, &c.SyncedAt); err != nil {
			return nil, fmt.Errorf("scan pki certificate: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
