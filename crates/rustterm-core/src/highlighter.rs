//! ANSI terminal syntax highlighter with customizable user regex rules (FR-107).

use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

const ANSI_RESET: &str = "\x1b[0m";

#[derive(Debug, Error)]
pub enum HighlightError {
    #[error("invalid syntax rule regex '{name}': {source}")]
    InvalidRegex {
        name: String,
        #[source]
        source: regex::Error,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyntaxRule {
    pub name: String,
    pub pattern: String,
    /// ANSI SGR code, e.g. `"36"` (cyan), `"1;32"` (bold green), `"1;31"` (bold red), `"1;33"` (bold yellow).
    pub ansi_code: String,
}

pub struct CompiledHighlighter {
    rules: Vec<(Regex, String)>,
}

impl CompiledHighlighter {
    pub fn from_rules(rules: &[SyntaxRule]) -> Result<Self, HighlightError> {
        let mut compiled = Vec::with_capacity(rules.len());
        for r in rules {
            let re = Regex::new(&r.pattern).map_err(|e| HighlightError::InvalidRegex {
                name: r.name.clone(),
                source: e,
            })?;
            compiled.push((re, r.ansi_code.clone()));
        }
        Ok(Self { rules: compiled })
    }

    pub fn highlight(&self, input: &str, enabled: bool) -> String {
        if !enabled || input.is_empty() {
            return input.to_string();
        }
        let mut out = input.to_string();
        for (re, code) in &self.rules {
            let replacement = format!("\x1b[{code}m$0{ANSI_RESET}");
            out = re.replace_all(&out, replacement.as_str()).into_owned();
        }
        out
    }
}

pub fn default_rules() -> Vec<SyntaxRule> {
    vec![
        SyntaxRule {
            name: "ipv4_cidr".into(),
            pattern: r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?(?::\d{1,5})?\b".into(),
            ansi_code: "36".into(),
        },
        SyntaxRule {
            name: "error_down".into(),
            pattern: r"(?i)\b(?:administratively down|down|ERROR|FAIL|FAILED|MISMATCH)\b".into(),
            ansi_code: "1;31".into(),
        },
        SyntaxRule {
            name: "ok_up".into(),
            pattern: r"\b(?:FULL/DR|FULL/BDR|trunking|ESTABLISHED|successful|up|OK)\b".into(),
            ansi_code: "1;32".into(),
        },
        SyntaxRule {
            name: "warning".into(),
            pattern: r"\b(?:%SYS-\d-WARN|WARN|WARNING)\b".into(),
            ansi_code: "1;33".into(),
        },
    ]
}

fn default_highlighter() -> &'static CompiledHighlighter {
    static INSTANCE: OnceLock<CompiledHighlighter> = OnceLock::new();
    INSTANCE.get_or_init(|| CompiledHighlighter::from_rules(&default_rules()).expect("valid default rules"))
}

pub fn highlight_line(input: &str, enabled: bool) -> String {
    default_highlighter().highlight(input, enabled)
}

/// Removes ANSI CSI/OSC escape sequences for clean plain-text session logs (FR-108).
pub fn strip_ansi(input: &str) -> String {
    static ANSI_RE: OnceLock<Regex> = OnceLock::new();
    let re = ANSI_RE.get_or_init(|| {
        Regex::new(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))").expect("valid ansi regex")
    });
    re.replace_all(input, "").into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn highlights_ipv4_status_and_warnings_when_enabled() {
        let line = "Gi0/0 10.0.0.1 up WARN down";
        let colored = highlight_line(line, true);
        assert!(colored.contains("\x1b[36m10.0.0.1\x1b[0m"));
        assert!(colored.contains("\x1b[1;32mup\x1b[0m"));
        assert!(colored.contains("\x1b[1;33mWARN\x1b[0m"));
        assert!(colored.contains("\x1b[1;31mdown\x1b[0m"));
        assert_eq!(highlight_line(line, false), line);
        assert_eq!(strip_ansi(&colored), line);
    }

    #[test]
    fn custom_rules_compile_and_reject_invalid_regex() {
        let custom = CompiledHighlighter::from_rules(&[SyntaxRule {
            name: "vlan".into(),
            pattern: r"\bVLAN\d+\b".into(),
            ansi_code: "1;35".into(),
        }])
        .unwrap();
        assert_eq!(
            custom.highlight("Trunk VLAN99 active", true),
            "Trunk \x1b[1;35mVLAN99\x1b[0m active"
        );

        let bad = CompiledHighlighter::from_rules(&[SyntaxRule {
            name: "broken".into(),
            pattern: "[unclosed".into(),
            ansi_code: "31".into(),
        }]);
        assert!(bad.is_err());
    }
}
