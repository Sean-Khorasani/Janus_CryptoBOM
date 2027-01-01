use crate::discovery::sidechannel::BaselineFinding;
use std::collections::BTreeSet;

const HEADER: &str =
    "# Janus baseline fingerprints: SHA-256(relative/path|policy_rule_id|algorithm)";

fn entry_line(entry: &BaselineFinding) -> String {
    format!(
        "sha256:{}  {} {} {}",
        entry.fingerprint, entry.policy_rule_id, entry.algorithm, entry.relative_path
    )
}

/// Render generated fingerprints as a complete `.janusbaseline` file.
pub fn render_entries(entries: &[BaselineFinding]) -> String {
    let mut lines = vec![HEADER.to_string()];
    lines.extend(entries.iter().map(entry_line));
    format!("{}\n", lines.join("\n"))
}

fn normalize_existing_line(raw: &str) -> (String, String) {
    let trimmed = raw.trim();
    let token = trimmed
        .split(|c: char| c.is_whitespace() || c == '#')
        .next()
        .unwrap_or("")
        .trim_start_matches("sha256:")
        .to_ascii_lowercase();
    if token.len() == 64 && token.chars().all(|c| c.is_ascii_hexdigit()) {
        (token, trimmed.to_string())
    } else {
        (String::new(), trimmed.to_string())
    }
}

/// Merge generated fingerprints into existing `.janusbaseline` text, preserving
/// existing valid entries/notes and appending new fingerprints once.
pub fn merge_baseline_text(existing: &str, entries: &[BaselineFinding]) -> String {
    if existing.trim().is_empty() {
        return render_entries(entries);
    }
    let mut seen = BTreeSet::new();
    let mut lines = Vec::new();
    let mut has_header = false;
    for raw in existing.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            if trimmed == HEADER {
                has_header = true;
            }
            lines.push(trimmed.to_string());
            continue;
        }
        let (fingerprint, line) = normalize_existing_line(trimmed);
        if fingerprint.is_empty() || seen.insert(fingerprint) {
            lines.push(line);
        }
    }
    if !has_header {
        lines.insert(0, HEADER.to_string());
    }
    for entry in entries {
        if seen.insert(entry.fingerprint.clone()) {
            lines.push(entry_line(entry));
        }
    }
    format!("{}\n", lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> BaselineFinding {
        BaselineFinding {
            fingerprint: "a".repeat(64),
            relative_path: "src/verify.rs".to_string(),
            policy_rule_id: "sidechannel-nonconstanttime-compare".to_string(),
            algorithm: "side-channel".to_string(),
        }
    }

    #[test]
    fn render_includes_header_and_stable_fields() {
        let text = render_entries(&[sample()]);
        assert!(text.starts_with(HEADER));
        assert!(text.contains(&format!(
            "sha256:{}  sidechannel-nonconstanttime-compare side-channel src/verify.rs",
            "a".repeat(64)
        )));
    }

    #[test]
    fn merge_preserves_existing_notes_and_deduplicates() {
        let existing = format!(
            "# keep my note\nsha256:{}  old note\nnot-a-fingerprint\n",
            "a".repeat(64)
        );
        let mut extra = sample();
        extra.fingerprint = "b".repeat(64);
        extra.relative_path = "src/other.rs".to_string();
        let merged = merge_baseline_text(&existing, &[sample(), extra.clone(), extra]);
        assert!(merged.contains("# keep my note"));
        assert!(merged.contains("old note"));
        assert!(merged.contains("not-a-fingerprint"));
        assert_eq!(merged.matches(&"a".repeat(64)).count(), 1);
        assert_eq!(merged.matches(&"b".repeat(64)).count(), 1);
    }
}
