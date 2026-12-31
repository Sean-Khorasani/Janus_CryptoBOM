//! `.janusignore` support: a small, documented subset of gitignore-style patterns
//! read from the scan root. Lines support `#` comments, trailing `/` for directory
//! patterns, and `*` / `?` wildcards. Patterns without `/` match any path component;
//! patterns with `/` match the path relative to the scan root.

use regex::Regex;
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
}
