//! Read-only macOS system cryptographic inventory.
//!
//! Collects public X.509 certificates from the system keychain, the system root
//! trust store and the default user keychain plus macOS version metadata using
//! fixed `/usr/bin/security` and `/usr/bin/sw_vers` invocations. Certificates are
//! parsed with `x509-parser` to emit public-key and signature algorithm posture.
//! No private keys, keychain passwords or secrets are read, logged or emitted;
//! evidence carries only command metadata and the output SHA-256.
//!
//! This collector is intentionally passive/metadata-only. It makes no claim
//! about which TLS groups or PQ capabilities the OS actually negotiates.

use super::ScanResult;
use crate::{
    config::AgentConfig,
    proto::{CbomComponent, CryptoAlgorithm, CryptoRole, Evidence},
};
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::{
    process::Command,
    time::{timeout, Duration},
};
use uuid::Uuid;
use x509_parser::prelude::*;

const SOURCE_TOOL: &str = "janus-agent-macos-collector";

#[allow(dead_code)] // called from the macOS-only discovery branch; body compiles on every target
pub async fn scan(_cfg: &AgentConfig) -> Result<ScanResult> {
    if !cfg!(target_os = "macos") {
        return Ok(ScanResult::default());
    }
    let mut out = ScanResult::default();
    let commands: [(&str, Vec<&str>, &str); 4] = [
        (
            "/usr/bin/security",
            vec![
                "find-certificate",
                "-a",
                "-p",
                "/Library/Keychains/System.keychain",
            ],
            "macos-system-keychain-certificates",
        ),
        (
            "/usr/bin/security",
            vec![
                "find-certificate",
                "-a",
                "-p",
                "/System/Library/Keychains/SystemRootCertificates.keychain",
            ],
            "macos-root-trust-certificates",
        ),
        (
            "/usr/bin/security",
            vec!["find-certificate", "-a", "-p"],
            "macos-user-keychain-certificates",
        ),
        ("/usr/bin/sw_vers", vec![], "macos-os-version"),
    ];
    for (program, args, source_type) in commands {
        if let Ok(raw) = run(program, &args).await {
            ingest_command_output(&mut out, source_type, program, &args, &raw);
        }
    }
    Ok(out)
}

async fn run(program: &str, args: &[&str]) -> Result<String> {
    let output = timeout(
        Duration::from_secs(20),
        Command::new(program).args(args).output(),
    )
    .await??;
    let mut raw = String::new();
    raw.push_str(&String::from_utf8_lossy(&output.stdout));
    raw.push_str(&String::from_utf8_lossy(&output.stderr));
    Ok(raw)
}

pub(crate) fn ingest_command_output(
    out: &mut ScanResult,
    source_type: &str,
    program: &str,
    args: &[&str],
    raw: &str,
) {
    let target = if args.is_empty() {
        program.to_string()
    } else {
        format!("{} {}", program, args.join(" "))
    };
    out.evidence.push(Evidence {
        evidence_id: Uuid::new_v4().to_string(),
        source_type: source_type.to_string(),
        source_tool: SOURCE_TOOL.to_string(),
        target: target.clone(),
        collection_time_unix: now(),
        raw_artifact_sha256: sha256_hex(raw.as_bytes()),
        confidence: 0.82,
        sensitivity_class: "metadata-only".to_string(),
    });

    let components = match source_type {
        "macos-os-version" => parse_sw_vers(raw).into_iter().collect(),
        _ if source_type.ends_with("-certificates") => {
            parse_keychain_certificates(raw, source_type, &target)
        }
        _ => Vec::new(),
    };
    out.components.extend(components);
}

/// Extracts complete `-----BEGIN CERTIFICATE-----` blocks. Other PEM blocks
/// (notably private keys) are deliberately ignored and never parsed or echoed.
fn pem_certificate_blocks(raw: &str) -> Vec<&str> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut blocks = Vec::new();
    let mut rest = raw;
    while let Some(start) = rest.find(BEGIN) {
        let from_begin = &rest[start..];
        let Some(end_offset) = from_begin.find(END) else {
            break;
        };
        let end = end_offset + END.len();
        blocks.push(&from_begin[..end]);
        rest = &from_begin[end..];
    }
    blocks
}

#[derive(Debug, PartialEq, Eq)]
struct AlgorithmClass {
    name: &'static str,
    family: &'static str,
    quantum_vulnerable: bool,
    weak: bool,
}

fn classify_public_key_oid(oid: &str) -> AlgorithmClass {
    match oid {
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => AlgorithmClass {
            name: "RSA",
            family: "RSA",
            quantum_vulnerable: true,
            weak: false,
        },
        "1.2.840.10045.2.1" => AlgorithmClass {
            name: "ECDSA",
            family: "ECC",
            quantum_vulnerable: true,
            weak: false,
        },
        "1.3.101.112" => AlgorithmClass {
            name: "Ed25519",
            family: "EdDSA",
            quantum_vulnerable: true,
            weak: false,
        },
        "1.3.101.113" => AlgorithmClass {
            name: "Ed448",
            family: "EdDSA",
            quantum_vulnerable: true,
            weak: false,
        },
        "1.2.840.10040.4.1" => AlgorithmClass {
            name: "DSA",
            family: "DSA",
            quantum_vulnerable: true,
            weak: false,
        },
        "2.16.840.1.101.3.4.3.17" => AlgorithmClass {
            name: "ML-DSA-44",
            family: "ML-DSA",
            quantum_vulnerable: false,
            weak: false,
        },
        "2.16.840.1.101.3.4.3.18" => AlgorithmClass {
            name: "ML-DSA-65",
            family: "ML-DSA",
            quantum_vulnerable: false,
            weak: false,
        },
        "2.16.840.1.101.3.4.3.19" => AlgorithmClass {
            name: "ML-DSA-87",
            family: "ML-DSA",
            quantum_vulnerable: false,
            weak: false,
        },
        _ => AlgorithmClass {
            name: "Unknown",
            family: "unknown",
            quantum_vulnerable: false,
            weak: false,
        },
    }
}

fn classify_signature_oid(oid: &str) -> AlgorithmClass {
    match oid {
        "1.2.840.113549.1.1.4" => AlgorithmClass {
            name: "MD5withRSA",
            family: "RSA",
            quantum_vulnerable: true,
            weak: true,
        },
        "1.2.840.113549.1.1.5" => AlgorithmClass {
            name: "SHA1withRSA",
            family: "RSA",
            quantum_vulnerable: true,
            weak: true,
        },
        "1.2.840.10045.4.1" => AlgorithmClass {
            name: "ECDSAwithSHA1",
            family: "ECC",
            quantum_vulnerable: true,
            weak: true,
        },
        "1.2.840.113549.1.1.11" => AlgorithmClass {
            name: "SHA256withRSA",
            family: "RSA",
            quantum_vulnerable: true,
            weak: false,
        },
        "1.2.840.113549.1.1.12" => AlgorithmClass {
            name: "SHA384withRSA",
            family: "RSA",
            quantum_vulnerable: true,
            weak: false,
        },
        "1.2.840.113549.1.1.13" => AlgorithmClass {
            name: "SHA512withRSA",
            family: "RSA",
            quantum_vulnerable: true,
            weak: false,
        },
        "1.2.840.10045.4.3.2" => AlgorithmClass {
            name: "ECDSAwithSHA256",
            family: "ECC",
            quantum_vulnerable: true,
            weak: false,
        },
        "1.2.840.10045.4.3.3" => AlgorithmClass {
            name: "ECDSAwithSHA384",
            family: "ECC",
            quantum_vulnerable: true,
            weak: false,
        },
        "1.2.840.10045.4.3.4" => AlgorithmClass {
            name: "ECDSAwithSHA512",
            family: "ECC",
            quantum_vulnerable: true,
            weak: false,
        },
        "1.3.101.112" => AlgorithmClass {
            name: "Ed25519",
            family: "EdDSA",
            quantum_vulnerable: true,
            weak: false,
        },
        "1.3.101.113" => AlgorithmClass {
            name: "Ed448",
            family: "EdDSA",
            quantum_vulnerable: true,
            weak: false,
        },
        "2.16.840.1.101.3.4.3.17" => AlgorithmClass {
            name: "ML-DSA-44",
            family: "ML-DSA",
            quantum_vulnerable: false,
            weak: false,
        },
        "2.16.840.1.101.3.4.3.18" => AlgorithmClass {
            name: "ML-DSA-65",
            family: "ML-DSA",
            quantum_vulnerable: false,
            weak: false,
        },
        "2.16.840.1.101.3.4.3.19" => AlgorithmClass {
            name: "ML-DSA-87",
            family: "ML-DSA",
            quantum_vulnerable: false,
            weak: false,
        },
        _ => AlgorithmClass {
            name: "Unknown",
            family: "unknown",
            quantum_vulnerable: false,
            weak: false,
        },
    }
}

fn public_key_weak(class: &AlgorithmClass, key_bits: usize) -> bool {
    match class.name {
        "RSA" | "DSA" => key_bits > 0 && key_bits < 2048,
        "ECDSA" => key_bits > 0 && key_bits < 256,
        _ => false,
    }
}

pub(crate) fn parse_keychain_certificates(
    raw: &str,
    source_type: &str,
    target: &str,
) -> Vec<CbomComponent> {
    let mut seen = std::collections::HashSet::new();
    let mut components = Vec::new();
    for block in pem_certificate_blocks(raw) {
        let Ok((_, pem)) = x509_parser::pem::parse_x509_pem(block.as_bytes()) else {
            continue;
        };
        if !pem.label.eq_ignore_ascii_case("CERTIFICATE") {
            continue;
        }
        let Ok((_, cert)) = X509Certificate::from_der(&pem.contents) else {
            continue;
        };
        let fingerprint = sha256_hex(&pem.contents);
        if !seen.insert(fingerprint.clone()) {
            continue;
        }
        let subject_cn = cert
            .subject()
            .iter_common_name()
            .next()
            .and_then(|attr| attr.as_str().ok())
            .filter(|cn| !cn.trim().is_empty())
            .unwrap_or("(unnamed certificate)");
        let issuer_cn = cert
            .issuer()
            .iter_common_name()
            .next()
            .and_then(|attr| attr.as_str().ok())
            .unwrap_or("");
        let serial = cert.raw_serial_as_string();
        let not_after = cert.validity().not_after.timestamp();
        let expired = not_after < now();
        let snippet = format!(
            "source={source_type}; subject={subject_cn}; issuer={issuer_cn}; serial={serial}; not_after_unix={not_after}"
        );

        let spki = cert.public_key();
        let pk_oid = spki.algorithm.algorithm.to_id_string();
        let pk_class = classify_public_key_oid(&pk_oid);
        let key_bits = spki.parsed().map(|k| k.key_size()).unwrap_or(0);
        let pk_weak = public_key_weak(&pk_class, key_bits);
        let pk_status = if expired {
            "certificate-expired"
        } else if pk_weak {
            "weak-key"
        } else if !pk_class.quantum_vulnerable && pk_class.family != "unknown" {
            "pq-certificate-key-observed"
        } else {
            "certificate-key-observed"
        };
        let pk_snippet = if pk_weak || expired {
            format!(
                "{snippet}; remediation: reissue with RSA >= 2048, ECDSA P-256+ or ML-DSA before expiry"
            )
        } else {
            snippet.clone()
        };

        let mut algorithms = vec![CryptoAlgorithm {
            name: pk_class.name.to_string(),
            family: pk_class.family.to_string(),
            role: CryptoRole::CertPublicKey as i32,
            status: pk_status.to_string(),
            key_bits: key_bits.min(u32::MAX as usize) as u32,
            curve: String::new(),
            implementation_library: "macOS Security framework".to_string(),
            source_file: target.to_string(),
            source_line: 0,
            source_column: 0,
            symbol: format!("cert-serial:{serial}"),
            confidence: 0.88,
            quantum_vulnerable: pk_class.quantum_vulnerable,
            context_snippet: pk_snippet,
        }];

        let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
        let sig_class = classify_signature_oid(&sig_oid);
        let sig_status = if sig_class.weak {
            "weak-signature-hash"
        } else {
            "certificate-signature-observed"
        };
        let sig_snippet = if sig_class.weak {
            format!(
                "{snippet}; remediation: reissue certificate with a SHA-256+ signature algorithm"
            )
        } else {
            snippet
        };
        algorithms.push(CryptoAlgorithm {
            name: sig_class.name.to_string(),
            family: sig_class.family.to_string(),
            role: CryptoRole::CertSignature as i32,
            status: sig_status.to_string(),
            key_bits: 0,
            curve: String::new(),
            implementation_library: "macOS Security framework".to_string(),
            source_file: target.to_string(),
            source_line: 0,
            source_column: 0,
            symbol: format!("cert-serial:{serial}"),
            confidence: 0.86,
            quantum_vulnerable: sig_class.quantum_vulnerable,
            context_snippet: sig_snippet,
        });

        components.push(CbomComponent {
            bom_ref: format!(
                "macos:cert:{}:{}",
                hash_short(source_type),
                &fingerprint[..16]
            ),
            name: subject_cn.to_string(),
            version: serial,
            component_type: "macos-x509-certificate".to_string(),
            purl: String::new(),
            file_path: target.to_string(),
            language: "x509".to_string(),
            algorithms,
            dependencies: Vec::new(),
            reachable: true,
        });
    }
    components
}

pub(crate) fn parse_sw_vers(raw: &str) -> Option<CbomComponent> {
    let mut product_name = "";
    let mut product_version = "";
    let mut build_version = "";
    for line in raw.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        match key.trim() {
            "ProductName" => product_name = value.trim(),
            "ProductVersion" => product_version = value.trim(),
            "BuildVersion" => build_version = value.trim(),
            _ => {}
        }
    }
    if product_name.is_empty() && product_version.is_empty() && build_version.is_empty() {
        return None;
    }
    let label = if product_name.is_empty() {
        "macOS"
    } else {
        product_name
    };
    let summary = format!("{label} {product_version} (build {build_version})");
    Some(CbomComponent {
        bom_ref: format!("macos:os:{}", hash_short(&summary)),
        name: format!("{label} platform"),
        version: product_version.to_string(),
        component_type: "macos-os-version".to_string(),
        purl: String::new(),
        file_path: "/usr/bin/sw_vers".to_string(),
        language: "macos".to_string(),
        algorithms: vec![CryptoAlgorithm {
            name: "macOS platform TLS".to_string(),
            family: "Apple Secure Transport".to_string(),
            role: CryptoRole::Unspecified as i32,
            status: "platform-version-observed".to_string(),
            key_bits: 0,
            curve: String::new(),
            implementation_library: "macOS".to_string(),
            source_file: "/usr/bin/sw_vers".to_string(),
            source_line: 0,
            source_column: 0,
            symbol: build_version.to_string(),
            confidence: 0.8,
            quantum_vulnerable: false,
            context_snippet: format!(
                "{summary}; platform version metadata only, no TLS group or PQ capability claim"
            ),
        }],
        dependencies: Vec::new(),
        reachable: true,
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn hash_short(raw: &str) -> String {
    sha256_hex(raw.as_bytes())[..16].to_string()
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod macos_collector_tests {
    use super::*;
    use base64::Engine;

    fn fixture_pem_bundle() -> String {
        let raw = include_str!("../../tests/fixtures/ocsp_cert_vector.json");
        let value: serde_json::Value = serde_json::from_str(raw).expect("fixture json");
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut bundle = String::new();
        for field in ["leaf_der_b64", "issuer_der_b64"] {
            let der = b64
                .decode(value[field].as_str().expect("fixture der"))
                .expect("base64");
            bundle.push_str("-----BEGIN CERTIFICATE-----\n");
            bundle.push_str(&b64.encode(&der));
            bundle.push_str("\n-----END CERTIFICATE-----\n");
        }
        bundle
    }

    #[test]
    fn parses_keychain_certificates_and_classifies_classical_algorithms() {
        let pem = fixture_pem_bundle();
        let components = parse_keychain_certificates(
            &pem,
            "macos-system-keychain-certificates",
            "/usr/bin/security find-certificate -a -p /Library/Keychains/System.keychain",
        );
        assert_eq!(components.len(), 2, "leaf + issuer certificates");
        let leaf = components
            .iter()
            .find(|c| c.name == "leaf.janus.example")
            .expect("leaf certificate by subject");
        assert_eq!(leaf.version, "10:92");
        let issuer = components
            .iter()
            .find(|c| c.name == "Janus OCSP Test Issuer")
            .expect("issuer certificate by subject");
        assert_eq!(issuer.version, "01");
        assert_eq!(leaf.component_type, "macos-x509-certificate");
        assert_eq!(leaf.language, "x509");
        assert!(leaf.bom_ref.starts_with("macos:cert:"));
        assert_eq!(leaf.algorithms.len(), 2);
        let pk = leaf
            .algorithms
            .iter()
            .find(|a| a.role == CryptoRole::CertPublicKey as i32)
            .expect("public key algorithm");
        assert_eq!(pk.name, "ECDSA");
        assert_eq!(pk.family, "ECC");
        assert_eq!(pk.key_bits, 256);
        assert!(pk.quantum_vulnerable);
        assert_eq!(pk.status, "certificate-key-observed");
        let sig = leaf
            .algorithms
            .iter()
            .find(|a| a.role == CryptoRole::CertSignature as i32)
            .expect("signature algorithm");
        assert_eq!(sig.name, "ECDSAwithSHA256");
        assert!(sig.quantum_vulnerable);
        assert_eq!(sig.status, "certificate-signature-observed");
        assert!(
            sig.context_snippet.contains("CN=leaf.janus.example")
                || sig.context_snippet.contains("leaf.janus.example")
        );
    }

    #[test]
    fn ignores_garbage_and_private_key_blocks() {
        let raw = "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\nnot a cert";
        assert!(
            parse_keychain_certificates(raw, "macos-system-keychain-certificates", "x").is_empty()
        );
        assert!(parse_keychain_certificates(
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
            "macos-system-keychain-certificates",
            "x"
        )
        .is_empty());
    }

    #[test]
    fn classifies_pq_and_weak_algorithm_oids() {
        let mldsa = classify_public_key_oid("2.16.840.1.101.3.4.3.18");
        assert_eq!(mldsa.name, "ML-DSA-65");
        assert_eq!(mldsa.family, "ML-DSA");
        assert!(!mldsa.quantum_vulnerable);
        let rsa = classify_public_key_oid("1.2.840.113549.1.1.1");
        assert!(rsa.quantum_vulnerable);
        assert!(public_key_weak(&rsa, 1024));
        assert!(!public_key_weak(&rsa, 2048));
        let ecc = classify_public_key_oid("1.2.840.10045.2.1");
        assert!(public_key_weak(&ecc, 192));
        assert!(!public_key_weak(&ecc, 256));
        let sha1 = classify_signature_oid("1.2.840.113549.1.1.5");
        assert_eq!(sha1.name, "SHA1withRSA");
        assert!(sha1.weak);
        let mldsa_sig = classify_signature_oid("2.16.840.1.101.3.4.3.17");
        assert_eq!(mldsa_sig.name, "ML-DSA-44");
        assert!(!mldsa_sig.weak && !mldsa_sig.quantum_vulnerable);
    }

    #[test]
    fn parses_sw_vers_metadata_without_capability_claims() {
        let c =
            parse_sw_vers("ProductName:\tmacOS\nProductVersion:\t15.4\nBuildVersion:\t24E248\n")
                .expect("sw_vers component");
        assert_eq!(c.component_type, "macos-os-version");
        assert_eq!(c.name, "macOS platform");
        assert_eq!(c.version, "15.4");
        assert_eq!(c.algorithms.len(), 1);
        let a = &c.algorithms[0];
        assert_eq!(a.symbol, "24E248");
        assert_eq!(a.status, "platform-version-observed");
        assert!(!a.quantum_vulnerable);
        assert!(a
            .context_snippet
            .contains("no TLS group or PQ capability claim"));
        assert!(parse_sw_vers("garbage output").is_none());
    }

    #[test]
    fn ingest_records_metadata_only_evidence() {
        let mut out = ScanResult::default();
        let pem = fixture_pem_bundle();
        ingest_command_output(
            &mut out,
            "macos-user-keychain-certificates",
            "/usr/bin/security",
            &["find-certificate", "-a", "-p"],
            &pem,
        );
        assert_eq!(out.evidence.len(), 1);
        let evidence = &out.evidence[0];
        assert_eq!(evidence.source_tool, SOURCE_TOOL);
        assert_eq!(evidence.sensitivity_class, "metadata-only");
        assert_eq!(evidence.raw_artifact_sha256.len(), 64);
        assert!(evidence.target.contains("find-certificate"));
        assert_eq!(out.components.len(), 2);
    }
}
