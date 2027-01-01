package config

import (
	"reflect"
	"testing"
)

func TestParseTrustedProxiesNormalizesEntries(t *testing.T) {
	got := parseTrustedProxies("127.0.0.1, 10.0.0.0/8, ::1, , 2001:db8::/32")
	want := []string{"127.0.0.1/32", "10.0.0.0/8", "::1/128", "2001:db8::/32"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseTrustedProxies = %v, want %v", got, want)
	}
	if empty := parseTrustedProxies("  "); len(empty) != 0 {
		t.Fatalf("blank trusted proxies = %v, want empty", empty)
	}
}

func TestParseTrustedProxiesPanicsOnInvalidEntries(t *testing.T) {
	for _, raw := range []string{"not-an-ip", "10.0.0.0/99", "10.0.0.1, bad"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("parseTrustedProxies(%q) did not panic", raw)
				}
			}()
			_ = parseTrustedProxies(raw)
		}()
	}
}
