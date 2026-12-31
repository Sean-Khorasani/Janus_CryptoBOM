// Package totp implements RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30s step) for
// local-user multi-factor authentication without external dependencies.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	PeriodSeconds = 30
	Digits        = 6
	SecretBytes   = 20
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateSecret returns a random base32-encoded TOTP secret.
func GenerateSecret() (string, error) {
	buf := make([]byte, SecretBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return b32.EncodeToString(buf), nil
}

// Code computes the 6-digit TOTP code for secret at time t.
func Code(secret string, t time.Time) (string, error) {
	key, err := decodeSecret(secret)
	if err != nil {
		return "", err
	}
	counter := uint64(t.Unix() / PeriodSeconds)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", code%1000000), nil
}

// Verify validates a 6-digit code against +-skew periods (skew=1 allows 30s either way).
func Verify(secret, code string, now time.Time, skew int) bool {
	code = strings.TrimSpace(code)
	if len(code) != Digits {
		return false
	}
	if skew < 0 {
		skew = 0
	}
	if skew > 5 {
		skew = 5
	}
	matched := 0
	for offset := -skew; offset <= skew; offset++ {
		t := now.Add(time.Duration(offset) * PeriodSeconds * time.Second)
		expected, err := Code(secret, t)
		if err != nil {
			return false
		}
		matched |= subtle.ConstantTimeCompare([]byte(code), []byte(expected))
	}
	return matched == 1
}

func decodeSecret(secret string) ([]byte, error) {
	secret = strings.ToUpper(strings.TrimSpace(secret))
	secret = strings.ReplaceAll(secret, " ", "")
	secret = strings.TrimRight(secret, "=")
	if secret == "" {
		return nil, fmt.Errorf("totp secret is empty")
	}
	key, err := b32.DecodeString(secret)
	if err != nil {
		return nil, fmt.Errorf("invalid totp secret: %w", err)
	}
	return key, nil
}

// ProvisioningURI builds the otpauth:// URI consumed by authenticator apps.
func ProvisioningURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", strings.ReplaceAll(secret, "=", ""))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(Digits))
	q.Set("period", fmt.Sprint(PeriodSeconds))
	return "otpauth://totp/" + label + "?" + q.Encode()
}
