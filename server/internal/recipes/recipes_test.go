package recipes

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMatchSSHPQCSignatureRecipe(t *testing.T) {
	plan, ok := Match(Finding{
		ConfigPath: "/etc/ssh/sshd_config", Service: "ssh",
		Algorithm: "RSA-2048", PolicyRuleID: "JANUS-PQC-SSH-001",
		Title: "SSH host key authentication lacks hybrid ML-DSA signature support",
	})
	if !ok || plan.RecipeID != IDSSHPQC || plan.Service != "ssh" || plan.ConfigPath != "/etc/ssh/sshd_config" ||
		plan.Version != 1 || !strings.Contains(plan.Summary, "ML-DSA") {
		t.Fatalf("ssh pqc plan = %+v ok=%v", plan, ok)
	}
	var doc struct {
		Schema     string         `json:"schema"`
		RecipeID   string         `json:"recipe_id"`
		Version    int            `json:"version"`
		Parameters map[string]any `json:"parameters"`
	}
	if err := json.Unmarshal([]byte(plan.Payload), &doc); err != nil {
		t.Fatalf("decode ssh pqc recipe payload: %v (%s)", err, plan.Payload)
	}
	if doc.Schema != SchemaV1 || doc.RecipeID != IDSSHPQC || doc.Version != 1 {
		t.Fatalf("ssh pqc recipe document = %+v", doc)
	}
	for _, key := range []string{"host_key_algorithms", "pubkey_algorithms", "casignature_algorithms", "hostbased_algorithms"} {
		value, _ := doc.Parameters[key].(string)
		if !strings.HasPrefix(value, "ssh-mldsa44-ed25519,ssh-mldsa87-p384,") ||
			!strings.Contains(value, "rsa-sha2-512") || !strings.Contains(value, "ssh-ed25519") {
			t.Fatalf("ssh pqc %s = %q", key, value)
		}
	}
	// Legacy SSH findings still select the broader SSH hardening recipe.
	legacy, ok := Match(Finding{
		ConfigPath: "/etc/ssh/sshd_config", Service: "ssh",
		Algorithm: "3DES", PolicyRuleID: "JANUS-SSH-001", Title: "Legacy SSH cipher",
	})
	if !ok || legacy.RecipeID != IDSSHHardening {
		t.Fatalf("legacy ssh plan = %+v ok=%v", legacy, ok)
	}
}

func TestCatalogIsCompleteAndUnique(t *testing.T) {
	cat := Catalog()
	if len(cat) != 10 {
		t.Fatalf("catalog size = %d, want 10", len(cat))
	}
	seen := map[string]bool{}
	for _, info := range cat {
		if info.ID == "" || info.Title == "" || info.Service == "" || info.PayloadSchema == "" || info.Description == "" || info.AppliesWhen == "" || info.Version <= 0 {
			t.Fatalf("incomplete recipe info: %+v", info)
		}
		if seen[info.ID] {
			t.Fatalf("duplicate recipe id %s", info.ID)
		}
		seen[info.ID] = true
	}
}

func TestMatchNginxAndApacheProtocolAndCipherRecipes(t *testing.T) {
	plan, ok := Match(Finding{
		ConfigPath: "/etc/nginx/nginx.conf", Service: "nginx",
		Algorithm: "TLSv1.1", PolicyRuleID: "JANUS-TLS-001", Title: "Legacy TLS protocol",
	})
	if !ok || plan.RecipeID != IDNginxTLSProtocols || plan.Version != 1 || plan.Service != "nginx" ||
		plan.ConfigPath != "/etc/nginx/nginx.conf" || !strings.Contains(plan.Summary, "ssl_protocols") {
		t.Fatalf("nginx protocol plan = %+v ok=%v", plan, ok)
	}
	var doc struct {
		Schema     string         `json:"schema"`
		RecipeID   string         `json:"recipe_id"`
		Version    int            `json:"version"`
		Parameters map[string]any `json:"parameters"`
	}
	if err := json.Unmarshal([]byte(plan.Payload), &doc); err != nil {
		t.Fatalf("decode recipe payload: %v (%s)", err, plan.Payload)
	}
	if doc.Schema != SchemaV1 || doc.RecipeID != IDNginxTLSProtocols || doc.Version != 1 {
		t.Fatalf("nginx recipe document = %+v", doc)
	}
	protos, _ := doc.Parameters["protocols"].([]any)
	if len(protos) != 1 || protos[0] != "TLSv1.3" {
		t.Fatalf("nginx protocols param = %+v", doc.Parameters)
	}

	plan, ok = Match(Finding{
		ConfigPath: "/etc/nginx/conf.d/site.conf", Service: "nginx",
		Algorithm: "RC4", Title: "Weak TLS cipher",
	})
	if !ok || plan.RecipeID != IDNginxTLSCiphers {
		t.Fatalf("nginx cipher plan = %+v ok=%v", plan, ok)
	}
	if err := json.Unmarshal([]byte(plan.Payload), &doc); err != nil || doc.Parameters["ciphers"] != nginxHardenedCiphers {
		t.Fatalf("nginx cipher document = %+v err=%v", doc, err)
	}

	plan, ok = Match(Finding{
		ConfigPath: "/etc/apache2/apache2.conf", Service: "apache",
		Algorithm: "TLSv1.0", Title: "SSLv3/TLS1.0 enabled",
	})
	if !ok || plan.RecipeID != IDApacheTLSProtocols || plan.Service != "apache" {
		t.Fatalf("apache protocol plan = %+v ok=%v", plan, ok)
	}
	if err := json.Unmarshal([]byte(plan.Payload), &doc); err != nil || doc.Parameters["protocol"] != apacheHardenedProtocol {
		t.Fatalf("apache protocol document = %+v err=%v", doc, err)
	}

	plan, ok = Match(Finding{
		ConfigPath: "/etc/apache2/apache2.conf", Service: "apache",
		Algorithm: "3DES", Title: "Weak TLS cipher suite",
	})
	if !ok || plan.RecipeID != IDApacheTLSCiphers || plan.Service != "apache" ||
		plan.ConfigPath != "/etc/apache2/apache2.conf" || !strings.Contains(plan.Summary, "SSLCipherSuite") {
		t.Fatalf("apache cipher plan = %+v ok=%v", plan, ok)
	}
	if err := json.Unmarshal([]byte(plan.Payload), &doc); err != nil || doc.RecipeID != IDApacheTLSCiphers || doc.Parameters["ciphers"] != apacheHardenedCiphers {
		t.Fatalf("apache cipher document = %+v err=%v", doc, err)
	}
}

func TestMatchSSHWindowsSchannelAndExclusions(t *testing.T) {
	plan, ok := Match(Finding{
		ConfigPath: "/etc/ssh/sshd_config", Service: "ssh",
		Algorithm: "RSA-2048", PolicyRuleID: "JANUS-PQC-002", Title: "ssh-rsa host key",
	})
	if !ok || plan.RecipeID != IDSSHHardening || plan.Service != "ssh" || plan.ConfigPath != "/etc/ssh/sshd_config" || plan.Version != 1 {
		t.Fatalf("ssh plan = %+v ok=%v", plan, ok)
	}
	var doc struct {
		Schema     string         `json:"schema"`
		RecipeID   string         `json:"recipe_id"`
		Parameters map[string]any `json:"parameters"`
	}
	if err := json.Unmarshal([]byte(plan.Payload), &doc); err != nil || doc.Schema != SchemaV1 || doc.RecipeID != IDSSHHardening {
		t.Fatalf("ssh recipe document = %+v err=%v", doc, err)
	}
	for key, want := range map[string]string{
		"kex_algorithms":      sshKexAlgorithms,
		"ciphers":             sshCiphers,
		"macs":                sshMACs,
		"host_key_algorithms": sshHostKeyAlgorithms,
		"pubkey_algorithms":   sshPubkeyAlgorithms,
	} {
		if doc.Parameters[key] != want {
			t.Fatalf("ssh parameter %s = %v, want %s", key, doc.Parameters[key], want)
		}
	}
	if !strings.Contains(sshKexAlgorithms, "mlkem768x25519-sha256") || strings.Contains(sshMACs, "sha1") {
		t.Fatalf("ssh lists not hardened as expected: kex=%s macs=%s", sshKexAlgorithms, sshMACs)
	}

	schannelPath := `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server`
	plan, ok = Match(Finding{
		AssetRef: schannelPath, ConfigPath: schannelPath,
		Algorithm: "TLSv1.0", Title: "Schannel TLS 1.0 enabled",
	})
	if !ok || plan.RecipeID != IDWindowsSchannel || plan.Service != "windows-schannel-policy" ||
		plan.ConfigPath != SchannelRegistryRoot {
		t.Fatalf("schannel plan = %+v ok=%v", plan, ok)
	}
	var changes []schannelChange
	if err := json.Unmarshal([]byte(plan.Payload), &changes); err != nil {
		t.Fatalf("decode schannel payload: %v", err)
	}
	if len(changes) == 0 {
		t.Fatal("schannel payload is empty")
	}
	seenDisableTLS10, seenEnableTLS12, seenRC4 := false, false, false
	for _, change := range changes {
		if !strings.HasPrefix(strings.ToUpper(change.Path), strings.ToUpper(SchannelRegistryRoot)) {
			t.Fatalf("schannel path outside root: %+v", change)
		}
		if change.Name != "Enabled" && change.Name != "DisabledByDefault" {
			t.Fatalf("unexpected schannel value name: %+v", change)
		}
		if change.Value > 1 {
			t.Fatalf("unexpected schannel value: %+v", change)
		}
		if change.Path == SchannelRegistryRoot+`\Protocols\TLS 1.0\Server` && change.Name == "Enabled" && change.Value == 0 {
			seenDisableTLS10 = true
		}
		if change.Path == SchannelRegistryRoot+`\Protocols\TLS 1.2\Server` && change.Name == "Enabled" && change.Value == 1 {
			seenEnableTLS12 = true
		}
		if change.Path == SchannelRegistryRoot+`\Ciphers\RC4 128/128` && change.Value == 0 {
			seenRC4 = true
		}
	}
	if !seenDisableTLS10 || !seenEnableTLS12 || !seenRC4 {
		t.Fatalf("schannel payload missing expected changes: tls10=%v tls12=%v rc4=%v", seenDisableTLS10, seenEnableTLS12, seenRC4)
	}

	javaPlan, ok := Match(Finding{
		ConfigPath: "/opt/java/openjdk/conf/security/java.security", Service: "java-security",
		Algorithm: "TLSv1.1", Title: "Java security properties weak TLS protocol",
	})
	if !ok || javaPlan.RecipeID != IDJavaSecurity || javaPlan.Service != "java-security" ||
		javaPlan.ConfigPath != "/opt/java/openjdk/conf/security/java.security" || javaPlan.Version != 1 {
		t.Fatalf("java security plan = %+v ok=%v", javaPlan, ok)
	}
	if err := json.Unmarshal([]byte(javaPlan.Payload), &doc); err != nil || doc.Schema != SchemaV1 ||
		doc.RecipeID != IDJavaSecurity || doc.Parameters["tls_disabled_algorithms"] != javaTLSDisabledAlgorithms ||
		doc.Parameters["certpath_disabled_algorithms"] != javaCertpathDisabledAlgorithms {
		t.Fatalf("java recipe document = %+v err=%v payload=%s", doc, err, javaPlan.Payload)
	}
	if !strings.Contains(javaTLSDisabledAlgorithms, "TLSv1.1") || !strings.Contains(javaCertpathDisabledAlgorithms, "MD5") {
		t.Fatalf("java disabled algorithm lists not hardened: %s / %s", javaTLSDisabledAlgorithms, javaCertpathDisabledAlgorithms)
	}
	if plan, ok := Match(Finding{
		ConfigPath: "/opt/java/openjdk/conf/security/java.security", Algorithm: "ML-DSA-65", Title: "PQC already present",
	}); ok {
		t.Fatalf("safe PQC java finding unexpectedly matched %+v", plan)
	}

	opensslPlan, ok := Match(Finding{
		ConfigPath: "/etc/ssl/openssl.cnf", Service: "openssl",
		Algorithm: "TLSv1.1", Title: "OpenSSL system_default MinProtocol allows legacy TLS",
	})
	if !ok || opensslPlan.RecipeID != IDOpenSSLConfig || opensslPlan.Service != "openssl" ||
		opensslPlan.ConfigPath != "/etc/ssl/openssl.cnf" || opensslPlan.Version != 1 {
		t.Fatalf("openssl config plan = %+v ok=%v", opensslPlan, ok)
	}
	if err := json.Unmarshal([]byte(opensslPlan.Payload), &doc); err != nil || doc.Schema != SchemaV1 ||
		doc.RecipeID != IDOpenSSLConfig || doc.Parameters["section"] != opensslSection ||
		doc.Parameters["min_protocol"] != opensslMinProtocol ||
		doc.Parameters["cipher_string"] != opensslHardenedCipherString ||
		doc.Parameters["ciphersuites"] != opensslHardenedCiphersuites {
		t.Fatalf("openssl recipe document = %+v err=%v payload=%s", doc, err, opensslPlan.Payload)
	}
	if plan, ok := Match(Finding{
		ConfigPath: "/etc/ssl/openssl.cnf", Service: "openssl", Algorithm: "ML-KEM-768", Title: "PQC group",
	}); ok {
		t.Fatalf("safe PQC openssl finding unexpectedly matched %+v", plan)
	}

	// Exclusions: safe PQC algorithms, non-mutable source files, unrelated
	// findings on mutable config files, and findings without paths.
	for name, f := range map[string]Finding{
		"safe algorithm":  {ConfigPath: "/etc/ssh/sshd_config", Algorithm: "ML-DSA-65", Title: "ssh-rsa mention in title"},
		"source file":     {ConfigPath: "src/app.go", Algorithm: "RSA-2048", Title: "RSA in source"},
		"nginx rsa cert":  {ConfigPath: "/etc/nginx/nginx.conf", Algorithm: "RSA-2048", Title: "RSA certificate"},
		"unknown service": {ConfigPath: "/etc/app/app.conf", Algorithm: "TLSv1.0", Title: "legacy TLS"},
		"empty path":      {Algorithm: "TLSv1.0", Title: "legacy TLS"},
	} {
		if plan, ok := Match(f); ok {
			t.Fatalf("case %q unexpectedly matched %+v", name, plan)
		}
	}
}
