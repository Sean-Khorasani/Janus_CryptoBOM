package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

// External inventory endpoints (PKI certificates, KMS keys) are capped by the
// sync limits (500 records), so the default page returns the full cached
// inventory for backward compatibility while explicit smaller limits expose
// stable keyset pagination through X-Next-Cursor.
const (
	defaultInventoryPageLimit = 500
	maxInventoryPageLimit     = 500
)

func parseInventoryPageLimit(q url.Values) (int, error) {
	raw := strings.TrimSpace(q.Get("limit"))
	if raw == "" {
		return defaultInventoryPageLimit, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > maxInventoryPageLimit {
		return 0, errors.New("limit must be an integer between 1 and 500")
	}
	return n, nil
}

type kmsKeyCursor struct {
	KeyID    string
	Provider string
}

type kmsKeyCursorPayload struct {
	Version  string `json:"v"`
	KeyID    string `json:"key_id"`
	Provider string `json:"provider"`
}

func encodeKMSKeyCursor(keyID, provider string) string {
	data, _ := json.Marshal(kmsKeyCursorPayload{Version: listCursorVersion, KeyID: keyID, Provider: provider})
	return base64.RawURLEncoding.EncodeToString(data)
}

func decodeKMSKeyCursor(raw string) (*kmsKeyCursor, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return nil, errors.New("invalid cursor encoding")
	}
	var payload kmsKeyCursorPayload
	if err := json.Unmarshal(decoded, &payload); err != nil || payload.Version != listCursorVersion {
		return nil, errors.New("invalid cursor payload")
	}
	if payload.KeyID == "" || len(payload.KeyID) > 256 || payload.Provider == "" || len(payload.Provider) > 128 {
		return nil, errors.New("invalid cursor payload")
	}
	return &kmsKeyCursor{KeyID: payload.KeyID, Provider: payload.Provider}, nil
}

func sortKMSKeys(keys []store.TenantKMSKey) {
	sort.SliceStable(keys, func(i, j int) bool {
		if keys[i].KeyID != keys[j].KeyID {
			return keys[i].KeyID < keys[j].KeyID
		}
		return keys[i].Provider < keys[j].Provider
	})
}

func kmsKeyAfterCursor(k store.TenantKMSKey, cursor kmsKeyCursor) bool {
	if k.KeyID != cursor.KeyID {
		return k.KeyID > cursor.KeyID
	}
	return k.Provider > cursor.Provider
}

type pkiCertificateCursor struct {
	NotAfter     *time.Time
	Provider     string
	SerialNumber string
}

type pkiCertificateCursorPayload struct {
	Version      string     `json:"v"`
	NotAfter     *time.Time `json:"not_after,omitempty"`
	Provider     string     `json:"provider"`
	SerialNumber string     `json:"serial_number"`
}

func encodePKICertificateCursor(notAfter *time.Time, provider, serialNumber string) string {
	payload := pkiCertificateCursorPayload{
		Version: listCursorVersion, Provider: provider, SerialNumber: serialNumber,
	}
	if notAfter != nil {
		utc := notAfter.UTC()
		payload.NotAfter = &utc
	}
	data, _ := json.Marshal(payload)
	return base64.RawURLEncoding.EncodeToString(data)
}

func decodePKICertificateCursor(raw string) (*pkiCertificateCursor, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return nil, errors.New("invalid cursor encoding")
	}
	var payload pkiCertificateCursorPayload
	if err := json.Unmarshal(decoded, &payload); err != nil || payload.Version != listCursorVersion {
		return nil, errors.New("invalid cursor payload")
	}
	if payload.SerialNumber == "" || len(payload.SerialNumber) > 256 || payload.Provider == "" || len(payload.Provider) > 128 {
		return nil, errors.New("invalid cursor payload")
	}
	if payload.NotAfter != nil {
		utc := payload.NotAfter.UTC()
		payload.NotAfter = &utc
	}
	return &pkiCertificateCursor{
		NotAfter: payload.NotAfter, Provider: payload.Provider, SerialNumber: payload.SerialNumber,
	}, nil
}

// pkiCertificateInventoryBefore defines deterministic inventory order: soonest
// expiry first with unknown expiry last, then serial number and provider as
// tie-breakers.
func pkiCertificateInventoryBefore(a, b store.TenantPKICertificate) bool {
	if a.NotAfter == nil && b.NotAfter == nil {
		return pkiCertificateTieBreakBefore(a, b)
	}
	if a.NotAfter == nil {
		return false
	}
	if b.NotAfter == nil {
		return true
	}
	if a.NotAfter.Equal(*b.NotAfter) {
		return pkiCertificateTieBreakBefore(a, b)
	}
	return a.NotAfter.Before(*b.NotAfter)
}

func pkiCertificateTieBreakBefore(a, b store.TenantPKICertificate) bool {
	if a.SerialNumber != b.SerialNumber {
		return a.SerialNumber < b.SerialNumber
	}
	return a.Provider < b.Provider
}

func pkiCertificateAfterCursor(c store.TenantPKICertificate, cursor pkiCertificateCursor) bool {
	if c.NotAfter == nil && cursor.NotAfter == nil {
		return pkiCertificateTieBreakAfter(c, cursor)
	}
	if c.NotAfter == nil {
		return cursor.NotAfter != nil
	}
	if cursor.NotAfter == nil {
		return false
	}
	if c.NotAfter.Equal(*cursor.NotAfter) {
		return pkiCertificateTieBreakAfter(c, cursor)
	}
	return c.NotAfter.After(*cursor.NotAfter)
}

func pkiCertificateTieBreakAfter(c store.TenantPKICertificate, cursor pkiCertificateCursor) bool {
	if c.SerialNumber != cursor.SerialNumber {
		return c.SerialNumber > cursor.SerialNumber
	}
	return c.Provider > cursor.Provider
}
