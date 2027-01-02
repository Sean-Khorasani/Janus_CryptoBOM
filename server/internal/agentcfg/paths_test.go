package agentcfg

import "testing"

func TestWillApplyPathAndPatch(t *testing.T) {
	cases := []struct {
		path string
		ok   bool
	}{
		{"/etc/nginx/nginx.conf", true},
		{"/etc/ssh/sshd_config", true},
		{"C:\\ProgramData\\nginx\\nginx.conf", true},
		{"app/config.yaml", true},
		{"java.security", true}, // known extensionless dot-containing config file
		{"C:\\Windows\\System32\\drivers\\etc\\hosts", false},
		{"src/app.go", false},
		{"handler.ts", false},
		{"", false},
	}
	for _, tc := range cases {
		ok, reason := WillApplyPath(tc.path)
		if ok != tc.ok {
			t.Fatalf("WillApplyPath(%q) = %v (%s), want %v", tc.path, ok, reason, tc.ok)
		}
		if !ok && reason == "" {
			t.Fatalf("WillApplyPath(%q) rejection missing reason", tc.path)
		}
	}
	patch := "--- a/src/app.go\n+++ b/src/app.go\n@@ -1 +1 @@\n-a\n+b\n"
	if target, ok, reason := WillApplyPatch(patch); ok || target != "src/app.go" || reason == "" {
		t.Fatalf("WillApplyPatch(source patch) = %q %v %q", target, ok, reason)
	}
	patch = "--- a/etc/nginx/nginx.conf\n+++ b/etc/nginx/nginx.conf\n@@ -1 +1 @@\n-a\n+b\n"
	if target, ok, reason := WillApplyPatch(patch); !ok || target != "etc/nginx/nginx.conf" || reason != "" {
		t.Fatalf("WillApplyPatch(config patch) = %q %v %q", target, ok, reason)
	}
	if target, ok, _ := WillApplyPatch("no diff here"); ok || target != "" {
		t.Fatalf("WillApplyPatch(empty patch) = %q %v", target, ok)
	}
}
