package grpcserver

import "testing"

func TestRedactURLEmovesSecrets(t *testing.T) {
	cases := map[string]string{
		"https://hooks.example.com/services/T000/B000/XXXX?token=secret": "https://hooks.example.com/[redacted]",
		"https://user:pass@example.com/path":                             "https://example.com/[redacted]",
		"not a url":                                                      "[redacted-url]",
	}
	for raw, want := range cases {
		if got := redactURL(raw); got != want {
			t.Errorf("redactURL(%q) = %q, want %q", raw, got, want)
		}
	}
}
