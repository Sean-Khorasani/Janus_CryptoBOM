// Package recipes implements the deterministic remediation recipe catalog:
// versioned, LLM-free config transformations that produce signed migration
// payloads the agent can apply with backup/validate/reload/rollback semantics.
package recipes

import (
	"encoding/json"
	"path"
	"strings"

	"github.com/janus-cbom/janus/server/internal/agentcfg"
)

// SchemaV1 identifies the JSON recipe document understood by the agent.
const SchemaV1 = "janus-recipe-v1"

// Recipe IDs and versions.
const (
	IDNginxTLSProtocols  = "nginx.tls_protocols"
	IDNginxTLSCiphers    = "nginx.tls_ciphers"
	IDApacheTLSProtocols = "apache.tls_protocols"
	IDApacheTLSCiphers   = "apache.tls_ciphers"
	IDSSHHardening       = "ssh.sshd_crypto_hardening"
	IDSSHPQC             = "ssh.pqc_signature_hardening"
	IDJavaSecurity       = "java.security_hardening"
	IDOpenSSLConfig      = "openssl.config_hardening"
	IDWindowsSchannel    = "windows.schannel_disable_legacy"
	IDWindowsTrustStore  = "windows.trust_store_certificate"
	recipeVersionV1      = 1
	SchannelRegistryRoot = `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL`
)

const (
	nginxHardenedCiphers           = "ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:!aNULL:!MD5:!RC4:!3DES:!SHA1"
	apacheHardenedCiphers          = "ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:!aNULL:!MD5:!RC4:!3DES:!SHA1"
	apacheHardenedProtocol         = "all -SSLv2 -SSLv3 -TLSv1 -TLSv1.1"
	sshKexAlgorithms               = "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512"
	sshCiphers                     = "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr"
	sshMACs                        = "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-512,hmac-sha2-256"
	sshHostKeyAlgorithms           = "ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256"
	sshPubkeyAlgorithms            = "ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256"
	sshPQCAlgorithms               = "ssh-mldsa44-ed25519,ssh-mldsa87-p384,ssh-ed25519,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256"
	javaTLSDisabledAlgorithms      = "SSLv3, TLSv1, TLSv1.1, RC4, DES, MD5withRSA, DH keySize < 1024, EC keySize < 224, 3DES_EDE_CBC, anon, NULL"
	javaCertpathDisabledAlgorithms = "MD2, MD5, SHA1 jdkCA & usage TLSServer, RSA keySize < 1024, DSA keySize < 1024, EC keySize < 224"
	opensslSection                 = "system_default_sect"
	opensslMinProtocol             = "TLSv1.2"
	opensslHardenedCipherString    = "ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:!aNULL:!MD5:!RC4:!3DES:!SHA1"
	opensslHardenedCiphersuites    = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256"
)

// RecipeInfo is machine-readable catalog metadata for one deterministic recipe.
type RecipeInfo struct {
	ID            string `json:"id"`
	Version       int    `json:"version"`
	Title         string `json:"title"`
	Description   string `json:"description"`
	Service       string `json:"service"`
	PayloadSchema string `json:"payload_schema"`
	AppliesWhen   string `json:"applies_when"`
}

// Finding is the finding context used for deterministic recipe matching.
type Finding struct {
	AssetRef     string
	ConfigPath   string
	Service      string
	Algorithm    string
	PolicyRuleID string
	Title        string
}

// Plan is a matched deterministic recipe with the exact payload to persist and
// later enqueue as a signed migration command.
type Plan struct {
	RecipeID   string
	Version    int
	Title      string
	Service    string
	ConfigPath string
	Summary    string
	Payload    string
}

type recipeDocument struct {
	Schema     string         `json:"schema"`
	RecipeID   string         `json:"recipe_id"`
	Version    int            `json:"version"`
	Parameters map[string]any `json:"parameters"`
}

type schannelChange struct {
	Path  string `json:"path"`
	Name  string `json:"name"`
	Value uint32 `json:"value"`
}

// Catalog returns the deterministic recipe catalog in stable order.
func Catalog() []RecipeInfo {
	return []RecipeInfo{
		{
			ID: IDNginxTLSProtocols, Version: recipeVersionV1, Title: "Nginx TLS 1.3 protocols",
			Description: "Replace ssl_protocols directives with TLSv1.3 in nginx server configs.",
			Service:     "nginx", PayloadSchema: SchemaV1,
			AppliesWhen: "nginx config file with a TLS protocol/version finding",
		},
		{
			ID: IDNginxTLSCiphers, Version: recipeVersionV1, Title: "Nginx AEAD cipher suite",
			Description: "Replace ssl_ciphers directives with an AEAD-only cipher list without RC4/3DES/SHA1.",
			Service:     "nginx", PayloadSchema: SchemaV1,
			AppliesWhen: "nginx config file with a legacy cipher finding",
		},
		{
			ID: IDApacheTLSProtocols, Version: recipeVersionV1, Title: "Apache TLS 1.2/1.3 protocols",
			Description: "Replace SSLProtocol directives with all -SSLv2 -SSLv3 -TLSv1 -TLSv1.1.",
			Service:     "apache", PayloadSchema: SchemaV1,
			AppliesWhen: "Apache config file with a TLS protocol/version finding",
		},
		{
			ID: IDApacheTLSCiphers, Version: recipeVersionV1, Title: "Apache AEAD cipher suite",
			Description: "Replace SSLCipherSuite directives with an AEAD-only cipher list without RC4/3DES/SHA1.",
			Service:     "apache", PayloadSchema: SchemaV1,
			AppliesWhen: "Apache config file with a legacy cipher finding",
		},
		{
			ID: IDSSHHardening, Version: recipeVersionV1, Title: "OpenSSH crypto hardening",
			Description: "Update or add global KexAlgorithms, Ciphers, MACs, HostKeyAlgorithms and PubkeyAcceptedAlgorithms directives (hybrid PQ KEX, no SHA-1/CBC/3DES/DSA/ssh-rsa).",
			Service:     "ssh", PayloadSchema: SchemaV1,
			AppliesWhen: "sshd_config/ssh_config file with a legacy SSH algorithm or key finding",
		},
		{
			ID: IDSSHPQC, Version: recipeVersionV1, Title: "OpenSSH PQC hybrid signature hardening",
			Description: "Update or add HostKeyAlgorithms, PubkeyAcceptedAlgorithms, CASignatureAlgorithms and HostbasedAcceptedAlgorithms preferring hybrid ML-DSA signature algorithms (ssh-mldsa44-ed25519, ssh-mldsa87-p384) with modern classical fallbacks.",
			Service:     "ssh", PayloadSchema: SchemaV1,
			AppliesWhen: "sshd_config/ssh_config file with a PQC/signature/host-key finding",
		},
		{
			ID: IDJavaSecurity, Version: recipeVersionV1, Title: "Java security properties crypto hardening",
			Description: "Update or add jdk.tls.disabledAlgorithms and jdk.certpath.disabledAlgorithms in java.security to disable legacy protocols, ciphers and weak key sizes.",
			Service:     "java-security", PayloadSchema: SchemaV1,
			AppliesWhen: "java.security file with a legacy TLS/certpath/cipher or key-size finding",
		},
		{
			ID: IDOpenSSLConfig, Version: recipeVersionV1, Title: "OpenSSL system default TLS hardening",
			Description: "Update MinProtocol, CipherString and Ciphersuites in the OpenSSL system_default_sect section to disable legacy protocols/ciphers.",
			Service:     "openssl", PayloadSchema: SchemaV1,
			AppliesWhen: "openssl.cnf/openssl.conf with system_default_sect and a TLS/cipher finding",
		},
		{
			ID: IDWindowsSchannel, Version: recipeVersionV1, Title: "Windows Schannel legacy protocol/cipher disable",
			Description: "Apply Schannel registry policy changes disabling SSL 2.0/3.0, TLS 1.0/1.1, RC4, 3DES and DES while enabling TLS 1.2.",
			Service:     "windows-schannel-policy", PayloadSchema: "janus-schannel-json-v1",
			AppliesWhen: "Windows Schannel registry finding for legacy protocol or cipher",
		},
		{
			ID: IDWindowsTrustStore, Version: recipeVersionV1, Title: "Windows trust-store certificate import and rotation",
			Description: "Validate a single PEM certificate, import it into an allowed Windows certificate store and optionally remove a superseded thumbprint with backup/rollback.",
			Service:     "windows-trust-store", PayloadSchema: SchemaV1,
			AppliesWhen: "Operator-initiated trust-store certificate rotation/import with PEM certificate and optional replace_thumbprint",
		},
	}
}

func buildRecipeDocument(recipeID string, parameters map[string]any) string {
	raw, _ := json.Marshal(recipeDocument{
		Schema: SchemaV1, RecipeID: recipeID, Version: recipeVersionV1, Parameters: parameters,
	})
	return string(raw)
}

func safeAlgorithm(algorithm string) bool {
	alg := strings.ToUpper(strings.TrimSpace(algorithm))
	if alg == "" {
		return false
	}
	for _, token := range []string{"ML-KEM", "ML-DSA", "SLH-DSA", "X25519MLKEM", "MLKEM"} {
		if strings.Contains(alg, token) {
			return true
		}
	}
	return false
}

func hasAny(text string, tokens ...string) bool {
	for _, token := range tokens {
		if strings.Contains(text, token) {
			return true
		}
	}
	return false
}

func normalizePath(p string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), "\\", "/"))
}

func sshParameters() map[string]any {
	return map[string]any{
		"kex_algorithms":      sshKexAlgorithms,
		"ciphers":             sshCiphers,
		"macs":                sshMACs,
		"host_key_algorithms": sshHostKeyAlgorithms,
		"pubkey_algorithms":   sshPubkeyAlgorithms,
	}
}

func sshPQCParameters() map[string]any {
	return map[string]any{
		"host_key_algorithms":    sshPQCAlgorithms,
		"pubkey_algorithms":      sshPQCAlgorithms,
		"casignature_algorithms": sshPQCAlgorithms,
		"hostbased_algorithms":   sshPQCAlgorithms,
	}
}

func javaSecurityParameters() map[string]any {
	return map[string]any{
		"tls_disabled_algorithms":      javaTLSDisabledAlgorithms,
		"certpath_disabled_algorithms": javaCertpathDisabledAlgorithms,
	}
}

func opensslParameters() map[string]any {
	return map[string]any{
		"section":       opensslSection,
		"min_protocol":  opensslMinProtocol,
		"cipher_string": opensslHardenedCipherString,
		"ciphersuites":  opensslHardenedCiphersuites,
	}
}

func schannelPayload() string {
	root := SchannelRegistryRoot
	changes := []schannelChange{}
	disableProtocol := func(proto string) {
		for _, side := range []string{"Server", "Client"} {
			base := root + `\Protocols\` + proto + `\` + side
			changes = append(changes,
				schannelChange{Path: base, Name: "Enabled", Value: 0},
				schannelChange{Path: base, Name: "DisabledByDefault", Value: 1},
			)
		}
	}
	for _, proto := range []string{"SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1"} {
		disableProtocol(proto)
	}
	for _, side := range []string{"Server", "Client"} {
		base := root + `\Protocols\TLS 1.2\` + side
		changes = append(changes,
			schannelChange{Path: base, Name: "Enabled", Value: 1},
			schannelChange{Path: base, Name: "DisabledByDefault", Value: 0},
		)
	}
	for _, cipher := range []string{"RC4 128/128", "RC4 64/128", "RC4 56/128", "RC4 40/128", "Triple DES 168", "DES 56/56"} {
		changes = append(changes, schannelChange{
			Path: root + `\Ciphers\` + cipher, Name: "Enabled", Value: 0,
		})
	}
	raw, _ := json.Marshal(changes)
	return string(raw)
}

// Match returns the deterministic remediation recipe for a finding, if any.
// Safe PQC algorithms never match, and only agent-mutable config files (or the
// Schannel registry policy) are eligible.
func Match(f Finding) (Plan, bool) {
	if safeAlgorithm(f.Algorithm) {
		return Plan{}, false
	}
	keywords := strings.ToUpper(strings.Join([]string{f.Algorithm, f.PolicyRuleID, f.Title}, " "))
	assetLower := normalizePath(f.AssetRef)
	configPath := strings.TrimSpace(f.ConfigPath)
	pathLower := normalizePath(configPath)

	// Windows Schannel policy (structured registry changes handled by the agent).
	if strings.Contains(assetLower, "schannel") || strings.Contains(pathLower, "schannel") {
		if hasAny(keywords, "TLSV1.0", "TLSV1.1", "TLS 1.0", "TLS 1.1", "SSLV2", "SSLV3", "SSL 2", "SSL 3", "RC4", "3DES", "DES", "CIPHER", "PROTOCOL", "DOWNGRADE") {
			return Plan{
				RecipeID: IDWindowsSchannel, Version: recipeVersionV1,
				Title: "Windows Schannel legacy protocol/cipher disable", Service: "windows-schannel-policy",
				ConfigPath: SchannelRegistryRoot,
				Summary:    "disable SSL 2.0/3.0, TLS 1.0/1.1 and RC4/3DES/DES; enable TLS 1.2 in Schannel registry policy",
				Payload:    schannelPayload(),
			}, true
		}
		return Plan{}, false
	}

	if configPath == "" {
		return Plan{}, false
	}
	if ok, _ := agentcfg.WillApplyPath(configPath); !ok {
		return Plan{}, false
	}
	normalized := strings.ReplaceAll(configPath, "\\", "/")
	base := strings.ToLower(path.Base(normalized))

	// OpenSSH sshd_config / ssh_config.
	if base == "sshd_config" || base == "ssh_config" || strings.Contains(pathLower, "/ssh/") || f.Service == "ssh" {
		sshFinding := strings.ToUpper(f.Algorithm + " " + f.Title)
		ruleKeywords := strings.ToUpper(f.PolicyRuleID)
		if hasAny(sshFinding, "ML-DSA", "MLDSA", "PQC", "POST-QUANTUM", "POST QUANTUM", "SIGNATURE") ||
			hasAny(ruleKeywords, "ML-DSA", "MLDSA", "SSH-PQC", "CASIGNATURE") {
			return Plan{
				RecipeID: IDSSHPQC, Version: recipeVersionV1,
				Title: "OpenSSH PQC hybrid signature hardening", Service: "ssh", ConfigPath: configPath,
				Summary: "update or add global HostKeyAlgorithms/PubkeyAcceptedAlgorithms/CASignatureAlgorithms/HostbasedAcceptedAlgorithms preferring hybrid ML-DSA signatures",
				Payload: buildRecipeDocument(IDSSHPQC, sshPQCParameters()),
			}, true
		}
		if hasAny(keywords, "SSH", "RSA", "DSA", "ECDSA", "SHA-1", "SHA1", "MD5", "3DES", "CBC", "DIFFIE-HELLMAN", "HMAC", "RC4") {
			return Plan{
				RecipeID: IDSSHHardening, Version: recipeVersionV1,
				Title: "OpenSSH crypto hardening", Service: "ssh", ConfigPath: configPath,
				Summary: "update or add global KexAlgorithms/Ciphers/MACs/HostKeyAlgorithms/PubkeyAcceptedAlgorithms hardening directives",
				Payload: buildRecipeDocument(IDSSHHardening, sshParameters()),
			}, true
		}
		return Plan{}, false
	}

	// OpenSSL config files (openssl.cnf / openssl.conf / service openssl).
	if base == "openssl.cnf" || base == "openssl.conf" || strings.Contains(pathLower, "/ssl/openssl") || f.Service == "openssl" {
		if hasAny(keywords, "TLS", "SSL", "CIPHER", "PROTOCOL", "MINPROTOCOL", "CIPHERSTRING", "CIPHERSUITES", "DOWNGRADE", "RC4", "3DES", "MD5", "SHA1", "SHA-1", "CBC", "NULL") {
			return Plan{
				RecipeID: IDOpenSSLConfig, Version: recipeVersionV1,
				Title: "OpenSSL system default TLS hardening", Service: "openssl", ConfigPath: configPath,
				Summary: "set system_default_sect MinProtocol/CipherString/Ciphersuites hardening values",
				Payload: buildRecipeDocument(IDOpenSSLConfig, opensslParameters()),
			}, true
		}
		return Plan{}, false
	}

	// Java security properties (java.security is extensionless but explicitly allowed).
	if base == "java.security" || strings.HasSuffix(pathLower, "/security/java.security") || f.Service == "java-security" || f.Service == "java" {
		if hasAny(keywords, "JAVA", "JAVA.SECURITY", "DISABLEDALGORITHMS", "TLS", "SSL", "RC4", "3DES", "DES", "CBC", "MD5", "SHA1", "SHA-1", "CIPHER", "PROTOCOL", "KEY SIZE", "RSA", "DSA", "ECDSA") {
			return Plan{
				RecipeID: IDJavaSecurity, Version: recipeVersionV1,
				Title: "Java security properties crypto hardening", Service: "java-security", ConfigPath: configPath,
				Summary: "update or add jdk.tls.disabledAlgorithms and jdk.certpath.disabledAlgorithms hardening properties",
				Payload: buildRecipeDocument(IDJavaSecurity, javaSecurityParameters()),
			}, true
		}
		return Plan{}, false
	}

	protocolKeywords := []string{"TLSV1.0", "TLSV1.1", "TLS 1.0", "TLS 1.1", "SSLV2", "SSLV3", "SSL 2", "SSL 3", "PROTOCOL", "DOWNGRADE"}
	cipherKeywords := []string{"RC4", "3DES", "CBC", "EXPORT", "NULL CIPHER", "WEAK CIPHER", "CIPHER"}

	// Nginx.
	if strings.Contains(base, "nginx") || strings.Contains(pathLower, "/nginx/") || f.Service == "nginx" {
		if hasAny(keywords, protocolKeywords...) {
			return Plan{
				RecipeID: IDNginxTLSProtocols, Version: recipeVersionV1,
				Title: "Nginx TLS 1.3 protocols", Service: "nginx", ConfigPath: configPath,
				Summary: "replace ssl_protocols directives with TLSv1.3",
				Payload: buildRecipeDocument(IDNginxTLSProtocols, map[string]any{"protocols": []string{"TLSv1.3"}}),
			}, true
		}
		if hasAny(keywords, cipherKeywords...) {
			return Plan{
				RecipeID: IDNginxTLSCiphers, Version: recipeVersionV1,
				Title: "Nginx AEAD cipher suite", Service: "nginx", ConfigPath: configPath,
				Summary: "replace ssl_ciphers directives with an AEAD-only cipher list",
				Payload: buildRecipeDocument(IDNginxTLSCiphers, map[string]any{"ciphers": nginxHardenedCiphers}),
			}, true
		}
		return Plan{}, false
	}

	// Apache.
	if strings.Contains(base, "apache") || strings.Contains(base, "httpd") || strings.Contains(pathLower, "/apache2/") || f.Service == "apache" {
		if hasAny(keywords, protocolKeywords...) {
			return Plan{
				RecipeID: IDApacheTLSProtocols, Version: recipeVersionV1,
				Title: "Apache TLS 1.2/1.3 protocols", Service: "apache", ConfigPath: configPath,
				Summary: "replace SSLProtocol directives with all -SSLv2 -SSLv3 -TLSv1 -TLSv1.1",
				Payload: buildRecipeDocument(IDApacheTLSProtocols, map[string]any{"protocol": apacheHardenedProtocol}),
			}, true
		}
		if hasAny(keywords, cipherKeywords...) {
			return Plan{
				RecipeID: IDApacheTLSCiphers, Version: recipeVersionV1,
				Title: "Apache AEAD cipher suite", Service: "apache", ConfigPath: configPath,
				Summary: "replace SSLCipherSuite directives with an AEAD-only cipher list",
				Payload: buildRecipeDocument(IDApacheTLSCiphers, map[string]any{"ciphers": apacheHardenedCiphers}),
			}, true
		}
	}
	return Plan{}, false
}
