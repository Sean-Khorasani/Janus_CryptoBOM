package totp

import (
	"strings"
	"testing"
	"time"
)

func TestCodeVerifyAndProvisioningURI(t *testing.T) {
	secret, err := GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret: %v", err)
	}
	if strings.Contains(secret, "=") || len(secret) != 32 {
		t.Fatalf("unexpected secret format: %q", secret)
	}
	now := time.Unix(1_792_000_000, 0).UTC()
	code, err := Code(secret, now)
	if err != nil || len(code) != 6 {
		t.Fatalf("Code = %q, %v", code, err)
	}
	if !Verify(secret, code, now, 1) {
		t.Fatal("fresh code should verify")
	}
	if !Verify(secret, code, now.Add(30*time.Second), 1) {
		t.Fatal("code within one period skew should verify")
	}
	if Verify(secret, code, now.Add(90*time.Second), 1) {
		t.Fatal("stale code should not verify")
	}
	if Verify(secret, "000000", now, 1) && code != "000000" {
		t.Fatal("wrong code verified")
	}
	if Verify(secret, "abc", now, 1) {
		t.Fatal("non-numeric code verified")
	}
	if Verify("not-base32!!", code, now, 1) {
		t.Fatal("invalid secret verified")
	}
	if _, err := Code("", now); err == nil {
		t.Fatal("empty secret should fail")
	}
	uri := ProvisioningURI("Janus CryptoBOM", "alice", secret)
	if !strings.HasPrefix(uri, "otpauth://totp/Janus%20CryptoBOM:alice?") || !strings.Contains(uri, "secret="+secret) {
		t.Fatalf("unexpected provisioning URI: %s", uri)
	}
}

func TestRFC6238SHA1Vector(t *testing.T) {
	// RFC 6238 SHA1 seed "12345678901234567890" (base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ).
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	// RFC times are 59, 1111111109... with 8 digits; truncate to 6 digits.
	cases := map[int64]string{
		59:         "287082",
		1111111109: "081804",
		1234567890: "005924",
		2000000000: "279037",
	}
	for unix, want := range cases {
		got, err := Code(secret, time.Unix(unix, 0).UTC())
		if err != nil || got != want {
			t.Errorf("Code(%d) = %q, %v; want %q", unix, got, err, want)
		}
	}
}
