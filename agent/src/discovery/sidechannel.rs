use super::ScanResult;
use crate::{
    config::AgentConfig,
    proto::{CryptoFinding, RiskSeverity},
};
use anyhow::Result;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::{fs, path::Path};
use uuid::Uuid;
use walkdir::WalkDir;

/// A pattern that signals a potential side-channel / constant-time violation.
struct SidePattern {
    regex: Regex,
    severity: RiskSeverity,
    title: &'static str,
    description: &'static str,
}

#[derive(Debug)]
struct SideFinding {
    relative_path: String,
    display_path: String,
    line_idx: usize,
    policy_rule_id: String,
    matched: String,
    file_hash: String,
    severity: RiskSeverity,
    title: &'static str,
    description: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BaselineFinding {
    pub fingerprint: String,
    pub relative_path: String,
    pub policy_rule_id: String,
    pub algorithm: String,
}

fn collect_findings(cfg: &AgentConfig, apply_baseline: bool) -> Result<Vec<SideFinding>> {
    let patterns = build_side_patterns()?;
    let mut findings = Vec::new();

    for root in &cfg.scan_roots {
        let root_path = Path::new(root);
        let ignore_rules = super::ignore::IgnoreRules::load(root_path);
        let baseline = super::ignore::BaselineRules::load(root_path);
        for entry in WalkDir::new(root).into_iter().filter_entry(|e| {
            include_entry(e.path(), cfg)
                && !ignore_rules.is_ignored(root_path, e.path(), e.file_type().is_dir())
        }) {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => continue,
            };

            super::status::update_progress("Side-Channel Analysis", entry.path());
            if super::status::scan_checkpoint() {
                break;
            }

            if !entry.file_type().is_file()
                || !is_source(entry.path())
                || is_test_path(entry.path())
            {
                continue;
            }

            let metadata = match entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            if metadata.len() > cfg.max_file_bytes {
                continue;
            }

            let raw = match fs::read(entry.path()) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let text = String::from_utf8_lossy(&raw);
            let ext = entry
                .path()
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            let stripped = strip_comments(&text, &ext);
            let text_lines: Vec<&str> = text.lines().collect();
            let stripped_lines: Vec<&str> = stripped.lines().collect();
            let relative_path = entry
                .path()
                .strip_prefix(root_path)
                .unwrap_or(entry.path())
                .to_string_lossy()
                .replace('\\', "/");
            let mut file_hash: Option<String> = None;

            for (line_idx, stripped_line) in stripped_lines.iter().enumerate() {
                if stripped_line.trim().is_empty()
                    || super::ignore::line_suppressed(&text_lines, line_idx)
                {
                    continue;
                }
                for pat in &patterns {
                    if let Some(m) = pat.regex.find(stripped_line) {
                        let policy_rule_id = format!(
                            "sidechannel-{}",
                            pat.title.replace(' ', "-").to_ascii_lowercase()
                        );
                        if apply_baseline
                            && baseline.is_suppressed(
                                root_path,
                                entry.path(),
                                &policy_rule_id,
                                "side-channel",
                            )
                        {
                            continue;
                        }
                        let hash = file_hash.get_or_insert_with(|| sha256_hex(&raw)).clone();
                        findings.push(SideFinding {
                            relative_path: relative_path.clone(),
                            display_path: entry.path().display().to_string(),
                            line_idx,
                            policy_rule_id,
                            matched: m.as_str().to_string(),
                            file_hash: hash,
                            severity: pat.severity,
                            title: pat.title,
                            description: pat.description,
                        });
                    }
                }
            }
        }
    }

    Ok(findings)
}

/// Collect stable baseline fingerprints for all current side-channel matches,
/// ignoring any existing `.janusbaseline` so baselines can be regenerated.
pub fn collect_baseline(cfg: &AgentConfig) -> Result<Vec<BaselineFinding>> {
    let findings = collect_findings(cfg, false)?;
    let mut out: Vec<BaselineFinding> = findings
        .into_iter()
        .map(|finding| BaselineFinding {
            fingerprint: super::ignore::finding_fingerprint(
                &finding.relative_path,
                &finding.policy_rule_id,
                "side-channel",
            ),
            relative_path: finding.relative_path,
            policy_rule_id: finding.policy_rule_id,
            algorithm: "side-channel".to_string(),
        })
        .collect();
    out.sort();
    out.dedup();
    Ok(out)
}

/// Scan source files for side-channel leakage patterns and return findings.
pub fn scan(cfg: &AgentConfig) -> Result<ScanResult> {
    let findings = collect_findings(cfg, true)?;
    let mut out = ScanResult::default();
    for finding in findings {
        let evidence_id = Uuid::new_v4().to_string();
        let asset_ref = format!("{}#L{}", finding.display_path, finding.line_idx + 1);
        out.evidence.push(crate::proto::Evidence {
            evidence_id: evidence_id.clone(),
            source_type: "side-channel-analysis".to_string(),
            source_tool: "janus-agent-sidechannel".to_string(),
            target: finding.display_path.clone(),
            collection_time_unix: now(),
            raw_artifact_sha256: finding.file_hash,
            confidence: 0.85,
            sensitivity_class: "security".to_string(),
        });
        out.findings.push(CryptoFinding {
            finding_id: Uuid::new_v4().to_string(),
            severity: finding.severity as i32,
            title: finding.title.to_string(),
            description: format!(
                "{} — matched pattern `{}` on line {} of {}",
                finding.description,
                finding.matched,
                finding.line_idx + 1,
                finding.display_path
            ),
            asset_ref,
            algorithm: "side-channel".to_string(),
            policy_rule_id: finding.policy_rule_id,
            evidence_ids: vec![evidence_id],
            migration_profile: String::new(),
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Side-channel pattern definitions
// ---------------------------------------------------------------------------

fn build_side_patterns() -> Result<Vec<SidePattern>> {
    let defs: [(&str, RiskSeverity, &str, &str); 8] = [
        // CRITICAL — branching directly on raw key bytes
        (
            r"\bif\s*\(.*\b(key|secret|private_key|master_key|secret_key)\s*\[",
            RiskSeverity::Critical,
            "Branch-On-Key-Byte",
            "Branching directly on a raw key byte enables timing side-channel attacks that can recover the key.",
        ),
        // CRITICAL — switch on secret-derived value
        (
            r"\bswitch\s*\(.*\b(mac|hash|signature|ciphertext|auth_tag|digest|key_byte|secret_byte)\s*\[",
            RiskSeverity::Critical,
            "Switch-On-Secret",
            "A switch statement branches on a secret-derived value — control flow depends on cryptographic secrets.",
        ),
        // HIGH — non-constant-time comparison of hashes/MACs
        (
            r"(?i)\b(mac|hmac|tag|auth_tag|signature|digest|computed_hash|expected_hash)\s*(==|!=)\s*(mac|hmac|tag|auth_tag|signature|digest|computed_hash|expected_hash)",
            RiskSeverity::High,
            "NonConstantTime-Compare",
            "Comparison of MAC/hash/digest values using `==` instead of a constant-time comparison function.",
        ),
        // HIGH — likely non-constant-time memory comparison
        (
            r"(?i)\b(memcmp|strcmp|strncmp|Compare|SequenceEqual)\s*\([^)]*",
            RiskSeverity::High,
            "NonConstantTime-Memcmp",
            "Use of memory comparison function that may not execute in constant time (e.g. memcmp, strcmp).",
        ),
        // HIGH - equality comparison of a secret-derived value with early exit (single-line pattern).
        // Require a cryptographic identifier in the condition so ordinary UI/control logic
        // comparisons are not reported as timing side-channel findings.
        (
            r"(?i)\bif\s*\(?[^;\n]*(key|secret|mac|hmac|tag|auth_tag|signature|digest|computed_hash|expected_hash|ciphertext|plaintext|password|token)[^;\n]*(==|!=)[^;\n]*\b(return|break)\b",
            RiskSeverity::High,
            "EarlyExit-Compare",
            "Comparison of a secret/cryptographic value with early exit - a classic non-constant-time timing leak vector.",
        ),
        // MEDIUM — table lookup indexed by secret data
        (
            r"(?i)[a-z_]*box\[[a-z_]*\b(mac|hash|cipher|digest|key_byte|secret|signature)\b",
            RiskSeverity::Medium,
            "Secret-Indexed-Table",
            "Table lookup indexed by a secret-derived value; cache timing can leak the index.",
        ),
        // MEDIUM — array access with secret-derived index
        (
            r"(?i)\b(key|secret|hash|digest)\s*\[[^]]+\]\s*as\s+usize",
            RiskSeverity::Medium,
            "Secret-Array-Index",
            "Using a secret-derived byte as an array index — cache-timing side channel.",
        ),
        // LOW — potential timing leak (e.g. `==` on any crypto field)
        (
            r"(?i)\b(ciphertext|plaintext|encrypted|decrypted)\s*(==|!=)\s*\w+",
            RiskSeverity::Low,
            "Potential-Timing-Leak",
            "Direct equality comparison involving ciphertext or encrypted data — potential timing side-channel.",
        ),
    ];

    defs.iter()
        .map(|(re, sev, title, desc)| {
            Ok(SidePattern {
                regex: Regex::new(re)?,
                severity: *sev,
                title,
                description: desc,
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// File filtering helpers (mirror source.rs)
// ---------------------------------------------------------------------------

fn is_test_path(path: &Path) -> bool {
    let name = path
        .file_stem()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if path.components().any(|c| {
        let c = c.as_os_str().to_string_lossy().to_ascii_lowercase();
        matches!(
            c.as_str(),
            "test" | "tests" | "__tests__" | "testdata" | "test_fixtures" | "spec" | "specs"
        )
    }) {
        return true;
    }
    name.ends_with("_test")
        || name.starts_with("test_")
        || name.ends_with(".test")
        || name.ends_with(".spec")
        || name.contains("_test_")
}

fn include_entry(path: &Path, cfg: &AgentConfig) -> bool {
    !path.components().any(|comp| {
        let comp_str = comp.as_os_str().to_string_lossy();
        cfg.exclude_dirs.iter().any(|d| comp_str == d.as_str())
    })
}

fn is_source(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|s| s.to_str())
            .unwrap_or_default(),
        "rs" | "go"
            | "js"
            | "jsx"
            | "ts"
            | "tsx"
            | "py"
            | "java"
            | "kt"
            | "cs"
            | "c"
            | "h"
            | "cpp"
            | "hpp"
            | "rb"
            | "php"
            | "swift"
            | "m"
            | "mm"
            | "scala"
            | "sh"
    )
}

// ---------------------------------------------------------------------------
// Comment / string stripping (mirrors source.rs logic)
// ---------------------------------------------------------------------------

fn strip_comments(text: &str, ext: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;

    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut in_string = false;
    let mut string_char = '\0';
    let mut is_escaped = false;
    let mut in_triple_string = false;
    let mut triple_char = '\0';
    let mut in_xml_comment = false;

    let is_c_like = matches!(
        ext,
        "rs" | "go"
            | "js"
            | "jsx"
            | "ts"
            | "tsx"
            | "java"
            | "kt"
            | "cs"
            | "c"
            | "h"
            | "cpp"
            | "hpp"
            | "swift"
            | "m"
            | "mm"
            | "scala"
            | "php"
    );
    let is_script = matches!(ext, "py" | "rb" | "sh");
    let is_xml = ext == "xml";

    while i < chars.len() {
        let c = chars[i];

        if c == '\n' || c == '\r' {
            in_line_comment = false;
            if in_string && string_char != '`' {
                in_string = false;
                string_char = '\0';
            }
            out.push(c);
            i += 1;
            continue;
        }

        if in_line_comment {
            out.push(' ');
            i += 1;
            continue;
        }

        if in_block_comment {
            if is_c_like && i + 1 < chars.len() && chars[i] == '*' && chars[i + 1] == '/' {
                out.push(' ');
                out.push(' ');
                i += 2;
                in_block_comment = false;
            } else {
                out.push(' ');
                i += 1;
            }
            continue;
        }

        if in_xml_comment {
            if i + 2 < chars.len() && chars[i] == '-' && chars[i + 1] == '-' && chars[i + 2] == '>'
            {
                out.push(' ');
                out.push(' ');
                out.push(' ');
                i += 3;
                in_xml_comment = false;
            } else {
                out.push(' ');
                i += 1;
            }
            continue;
        }

        if in_triple_string {
            let tc = triple_char;
            if i + 2 < chars.len() && chars[i] == tc && chars[i + 1] == tc && chars[i + 2] == tc {
                out.push(' ');
                out.push(' ');
                out.push(' ');
                i += 3;
                in_triple_string = false;
                triple_char = '\0';
            } else {
                out.push(' ');
                i += 1;
            }
            continue;
        }

        if in_string {
            if is_escaped {
                out.push(' ');
                i += 1;
                is_escaped = false;
            } else if c == '\\' {
                out.push(' ');
                i += 1;
                is_escaped = true;
            } else if c == string_char {
                out.push(' ');
                i += 1;
                in_string = false;
                string_char = '\0';
            } else {
                out.push(' ');
                i += 1;
            }
            continue;
        }

        if is_c_like && i + 1 < chars.len() && chars[i] == '/' && chars[i + 1] == '*' {
            in_block_comment = true;
            out.push(' ');
            out.push(' ');
            i += 2;
            continue;
        }

        if is_xml
            && i + 3 < chars.len()
            && chars[i] == '<'
            && chars[i + 1] == '!'
            && chars[i + 2] == '-'
            && chars[i + 3] == '-'
        {
            in_xml_comment = true;
            out.push(' ');
            out.push(' ');
            out.push(' ');
            out.push(' ');
            i += 4;
            continue;
        }

        if is_c_like && i + 1 < chars.len() && chars[i] == '/' && chars[i + 1] == '/' {
            in_line_comment = true;
            out.push(' ');
            out.push(' ');
            i += 2;
            continue;
        }

        if is_script && c == '#' {
            in_line_comment = true;
            out.push(' ');
            i += 1;
            continue;
        }

        if ext == "py" && i + 2 < chars.len() {
            let tc = chars[i];
            if (tc == '"' || tc == '\'') && chars[i + 1] == tc && chars[i + 2] == tc {
                in_triple_string = true;
                triple_char = tc;
                out.push(' ');
                out.push(' ');
                out.push(' ');
                i += 3;
                continue;
            }
        }

        if c == '"' || c == '\'' || (is_c_like && c == '`') {
            in_string = true;
            string_char = c;
            out.push(' ');
            i += 1;
            continue;
        }

        out.push(c);
        i += 1;
    }

    out
}

// ---------------------------------------------------------------------------
// Utility
// ---------------------------------------------------------------------------

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn early_exit_requires_crypto_context() {
        let patterns = build_side_patterns().unwrap();
        let early = patterns
            .iter()
            .find(|p| p.title == "EarlyExit-Compare")
            .expect("early exit pattern");
        assert!(!early.regex.is_match("if (active === true) return false;"));
        assert!(early
            .regex
            .is_match("if (hmac_tag != expected_hash) return 0;"));
        assert!(early.regex.is_match("if (secret_key == key) break;"));
    }

    #[test]
    fn test_paths_are_skipped() {
        assert!(is_test_path(Path::new("src/components/Foo.test.tsx")));
        assert!(is_test_path(Path::new("pkg/tests/integration.rs")));
        assert!(!is_test_path(Path::new("src/components/Foo.tsx")));
    }

    #[test]
    fn inline_suppression_skips_sidechannel_findings() {
        use crate::config::AgentConfig;
        let dir =
            std::env::temp_dir().join(format!("janus-sidechannel-suppress-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("app")).unwrap();
        fs::write(
            dir.join("app/timing.go"),
            "package app\n// janus:ignore-next-line\nif secret_key[0] == 0 { return }\nif secret_key[1] == 0 { return }\n",
        )
        .unwrap();
        let cfg = AgentConfig {
            scan_roots: vec![dir.display().to_string()],
            report_path: dir.join("report.html").display().to_string(),
            ..AgentConfig::default()
        };
        let result = scan(&cfg).unwrap();
        let refs: Vec<&str> = result
            .findings
            .iter()
            .map(|f| f.asset_ref.as_str())
            .collect();
        assert_eq!(
            refs.len(),
            1,
            "suppressed line must not emit a finding: {refs:?}"
        );
        assert!(
            refs[0].ends_with("#L4"),
            "unsuppressed line should be reported: {refs:?}"
        );
        fs::remove_file(dir.join("app/timing.go")).unwrap();
        fs::write(
            dir.join("app/other.go"),
            "package app\nif secret_key[0] == 0 { return } // janus:ignore\n",
        )
        .unwrap();
        let second = scan(&cfg).unwrap();
        assert!(
            second.findings.is_empty(),
            "same-line janus:ignore marker should suppress: {:?}",
            second.findings
        );

        // Baseline fingerprint suppresses the same finding across rescans.
        fs::write(
            dir.join("app/other.go"),
            "package app\nif secret_key[0] == 0 { return }\n",
        )
        .unwrap();
        let before = scan(&cfg).unwrap();
        assert_eq!(
            before.findings.len(),
            1,
            "expected one unsuppressed finding: {:?}",
            before.findings
        );
        let rule = before.findings[0].policy_rule_id.clone();
        let fp =
            crate::discovery::ignore::finding_fingerprint("app/other.go", &rule, "side-channel");
        fs::write(
            dir.join(".janusbaseline"),
            format!("{fp} accepted in baseline\n"),
        )
        .unwrap();
        let third = scan(&cfg).unwrap();
        assert!(
            third.findings.is_empty(),
            "baseline fingerprint should suppress finding: {:?}",
            third.findings
        );
        let collected = collect_baseline(&cfg).unwrap();
        assert_eq!(collected.len(), 1);
        assert_eq!(collected[0].fingerprint, fp);
        assert_eq!(collected[0].relative_path, "app/other.go");
        assert_eq!(collected[0].algorithm, "side-channel");
        let _ = fs::remove_dir_all(&dir);
    }
}
