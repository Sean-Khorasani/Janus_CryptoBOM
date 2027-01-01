//! `.janusignore` support: a small, documented subset of gitignore-style patterns
//! read from the scan root. Lines support `#` comments, trailing `/` for directory
//! patterns, and `*` / `?` wildcards. Patterns without `/` match any path component;
//! patterns with `/` match the path relative to the scan root.

use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

#[derive(Debug, Default)]
pub struct IgnoreRules {
    rules: Vec<Rule>,
}

#[derive(Debug)]
struct Rule {
    regex: Regex,
}

const IGNORE_FILE: &str = ".janusignore";
const BASELINE_FILE: &str = ".janusbaseline";

/// Stable finding fingerprint for `.janusbaseline` suppression: SHA-256 of the
/// relative path, policy rule id and algorithm (no line number, so the
/// suppression survives unrelated edits/moves in the file).
pub(crate) fn finding_fingerprint(
    relative_path: &str,
    policy_rule_id: &str,
    algorithm: &str,
) -> String {
    let normalized = relative_path.replace('\\', "/");
    let mut h = Sha256::new();
    h.update(normalized.as_bytes());
    h.update(b"|");
    h.update(policy_rule_id.as_bytes());
    h.update(b"|");
    h.update(algorithm.as_bytes());
    hex::encode(h.finalize())
}

/// Fingerprint entries from a scan root's `.janusbaseline` file. Each
/// non-comment line starts with a 64-hex SHA-256 fingerprint (optionally
/// prefixed with `sha256:`); text after whitespace/`#` is treated as a note.
#[derive(Debug, Default)]
pub struct BaselineRules {
    fingerprints: HashSet<String>,
}

impl BaselineRules {
    pub fn load(root: &Path) -> Self {
        let mut fingerprints = HashSet::new();
        let Ok(text) = fs::read_to_string(root.join(BASELINE_FILE)) else {
            return Self { fingerprints };
        };
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let token = line
                .split(|c: char| c.is_whitespace() || c == '#')
                .next()
                .unwrap_or("")
                .trim_start_matches("sha256:")
                .to_ascii_lowercase();
            if token.len() == 64 && token.chars().all(|c| c.is_ascii_hexdigit()) {
                fingerprints.insert(token);
            }
        }
        Self { fingerprints }
    }

    pub fn is_suppressed(
        &self,
        root: &Path,
        path: &Path,
        policy_rule_id: &str,
        algorithm: &str,
    ) -> bool {
        if self.fingerprints.is_empty() {
            return false;
        }
        let rel = path.strip_prefix(root).unwrap_or(path).to_string_lossy();
        let fp = finding_fingerprint(&rel, policy_rule_id, algorithm);
        self.fingerprints.contains(&fp)
    }
}

fn glob_to_regex(glob: &str) -> String {
    let mut out = String::new();
    let chars: Vec<char> = glob.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                if i + 1 < chars.len() && chars[i + 1] == '*' {
                    out.push_str(".*");
                    i += 1;
                } else {
                    out.push_str("[^/]*");
                }
            }
            '?' => out.push_str("[^/]"),
            c => {
                if "\\.+()|[]{}^$".contains(c) {
                    out.push('\\');
                }
                out.push(c);
            }
        }
        i += 1;
    }
    out
}

/// Finds the byte offset where a line comment begins, skipping quoted strings
/// (single, double and backtick with backslash escapes) so markers inside string
/// literals are not treated as directives.
fn comment_start(line: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' && q != '`' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == '"' || ch == '\'' || ch == '`' {
            quote = Some(ch);
            continue;
        }
        let rest = &line[idx..];
        if rest.starts_with("//")
            || rest.starts_with('#')
            || rest.starts_with("/*")
            || rest.starts_with("--")
            || rest.starts_with("<!--")
            || rest.starts_with('*')
        {
            return Some(idx);
        }
    }
    None
}

/// Returns the lower-cased comment portion of a source line (from the first
/// comment opener onward) so inline directives can be recognized in comments.
fn comment_tail(line: &str) -> String {
    match comment_start(line) {
        Some(pos) => line[pos..].to_ascii_lowercase(),
        None => String::new(),
    }
}

/// True when a line carries an inline suppression directive in a comment:
/// `janus:ignore` / `janus:ignore-line` suppress the current line, and
/// `janus:ignore-next-line` on the previous line suppresses the following line.
/// Markers must appear in a comment (`//`, `#`, `/*`, `--`, `<!--`, `*`), so
/// ordinary identifiers and string literals are not treated as directives.
pub(crate) fn line_suppressed(text_lines: &[&str], line_idx: usize) -> bool {
    let current = comment_tail(text_lines.get(line_idx).copied().unwrap_or(""));
    let next_directive =
        current.contains("janus:ignore-next-line") || current.contains("janus-ignore-next-line");
    if !next_directive && (current.contains("janus:ignore") || current.contains("janus-ignore")) {
        return true;
    }
    if line_idx > 0 {
        let prev = comment_tail(text_lines[line_idx - 1]);
        if prev.contains("janus:ignore-next-line") || prev.contains("janus-ignore-next-line") {
            return true;
        }
    }
    false
}

impl IgnoreRules {
    pub fn load(root: &Path) -> Self {
        let mut rules = Vec::new();
        let Ok(text) = fs::read_to_string(root.join(IGNORE_FILE)) else {
            return Self { rules };
        };
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let normalized = line.replace('\\', "/");
            let pattern = normalized.trim_end_matches('/').trim_start_matches('/');
            if pattern.is_empty() {
                continue;
            }
            let glob = glob_to_regex(pattern);
            let regex_body = if pattern.contains('/') {
                format!("^{glob}(/.*)?$")
            } else {
                format!("(^|/){glob}(/|$)")
            };
            if let Ok(regex) = Regex::new(&regex_body) {
                rules.push(Rule { regex });
            }
        }
        Self { rules }
    }

    /// Returns true when `path` (relative to the scan root) should be skipped.
    pub fn is_ignored(&self, root: &Path, path: &Path, _is_dir: bool) -> bool {
        if self.rules.is_empty() {
            return false;
        }
        let rel = path.strip_prefix(root).unwrap_or(path);
        let rel_str = rel
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        self.rules.iter().any(|rule| rule.regex.is_match(&rel_str))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_match_components_and_relative_paths() {
        let dir = std::env::temp_dir().join(format!(
            "janus-ignore-test-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(".janusignore"),
            "# comment\n*.min.js\n**/generated/**\nfixtures/\n",
        )
        .unwrap();
        let rules = IgnoreRules::load(&dir);
        assert!(rules.is_ignored(&dir, &dir.join("app.min.js"), false));
        assert!(!rules.is_ignored(&dir, &dir.join("app.js"), false));
        assert!(rules.is_ignored(&dir, &dir.join("src").join("generated").join("x.ts"), false));
        assert!(rules.is_ignored(&dir, &dir.join("fixtures"), true));
        assert!(!rules.is_ignored(&dir, &dir.join("src").join("lib.rs"), false));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn inline_suppression_markers_are_comment_scoped() {
        let lines = [
            "use_rsa(); // janus:ignore",
            "// janus:ignore-next-line",
            "use_rsa_again();",
            "println!(\"// janus:ignore\");",
            "let marker = \"janus:ignore\";",
            "use_rsa(); // janus-ignore-line",
            "/* janus:ignore */ use_rsa();",
            "use_rsa(); // normal comment",
            "// janus:ignore-next-line",
            "use_rsa_after_next();",
        ];
        assert!(line_suppressed(&lines, 0));
        assert!(!line_suppressed(&lines, 1));
        assert!(line_suppressed(&lines, 2));
        assert!(!line_suppressed(&lines, 3));
        assert!(!line_suppressed(&lines, 4));
        assert!(line_suppressed(&lines, 5));
        assert!(line_suppressed(&lines, 6));
        assert!(!line_suppressed(&lines, 7));
        assert!(!line_suppressed(&lines, 8));
        assert!(line_suppressed(&lines, 9));
    }

    #[test]
    fn baseline_fingerprints_suppress_stably() {
        let dir = std::env::temp_dir().join(format!(
            "janus-baseline-test-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rule = "sidechannel-EarlyExit-Compare";
        let fp = finding_fingerprint("src/timing.go", rule, "side-channel");
        assert_eq!(fp.len(), 64);
        assert_eq!(
            fp,
            finding_fingerprint(r"src\timing.go", rule, "side-channel")
        );
        fs::write(
            dir.join(BASELINE_FILE),
            format!("# baseline\nsha256:{fp}  accepted timing noise\nnot-a-fingerprint\n"),
        )
        .unwrap();
        let rules = BaselineRules::load(&dir);
        assert!(rules.is_suppressed(
            &dir,
            &dir.join("src").join("timing.go"),
            rule,
            "side-channel"
        ));
        assert!(!rules.is_suppressed(
            &dir,
            &dir.join("src").join("timing.go"),
            "other-rule",
            "side-channel"
        ));
        assert!(!rules.is_suppressed(
            &dir,
            &dir.join("src").join("other.go"),
            rule,
            "side-channel"
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}
