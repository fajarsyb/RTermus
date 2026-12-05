//! ANSI-safe terminal syntax highlighter with customizable user regex rules (FR-107).
//!
//! Preserves all existing ANSI CSI/OSC escape sequences (including OSC 7 CWD URIs) verbatim
//! and applies non-overlapping single-pass highlighting only to plain-text spans.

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

fn ansi_escape_regex() -> &'static Regex {
    static ANSI_RE: OnceLock<Regex> = OnceLock::new();
    ANSI_RE.get_or_init(|| {
        Regex::new(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))")
            .expect("valid ansi regex")
    })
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

    /// Highlights a plain-text segment in a single non-overlapping pass so earlier ANSI codes
    /// can never be matched or corrupted by subsequent rules.
    fn highlight_plain_span(&self, span: &str) -> String {
        if span.is_empty() || self.rules.is_empty() {
            return span.to_string();
        }
        // Collect candidate matches with priority = rule index; resolve non-overlapping leftmost-first.
        let mut matches: Vec<(usize, usize, usize)> = Vec::new();
        for (rule_idx, (re, _)) in self.rules.iter().enumerate() {
            for m in re.find_iter(span) {
                if m.start() < m.end() {
                    matches.push((m.start(), m.end(), rule_idx));
                }
            }
        }
        if matches.is_empty() {
            return span.to_string();
        }
        matches.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.cmp(&b.2)).then_with(|| b.1.cmp(&a.1)));

        let mut out = String::with_capacity(span.len() + matches.len() * 12);
        let mut cursor = 0usize;
        for (start, end, rule_idx) in matches {
            if start < cursor {
                continue;
            }
            out.push_str(&span[cursor..start]);
            out.push_str("\x1b[");
            out.push_str(&self.rules[rule_idx].1);
            out.push('m');
            out.push_str(&span[start..end]);
            out.push_str(ANSI_RESET);
            cursor = end;
        }
        out.push_str(&span[cursor..]);
        out
    }

    pub fn highlight(&self, input: &str, enabled: bool) -> String {
        if !enabled || input.is_empty() {
            return input.to_string();
        }
        // Skip highlighting full-screen TUI alt-screen chunks (vim/htop/less)
        if input.contains("\x1b[?1049h") || input.contains("\x1b[?47h") {
            return input.to_string();
        }

        // Tokenize ANSI escape sequences verbatim and only highlight plain-text slices between them.
        let re = ansi_escape_regex();
        let mut out = String::with_capacity(input.len() + 32);
        let mut last = 0usize;
        for m in re.find_iter(input) {
            if m.start() > last {
                out.push_str(&self.highlight_plain_span(&input[last..m.start()]));
            }
            out.push_str(m.as_str());
            last = m.end();
        }
        if last < input.len() {
            out.push_str(&self.highlight_plain_span(&input[last..]));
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
    ansi_escape_regex().replace_all(input, "").into_owned()
}

/// Finds the byte offset in `raw` immediately after `clean_bytes` bytes of non-ANSI text
/// (using the exact same ANSI regex as `strip_ansi`).
pub fn advance_raw_past_clean_bytes(raw: &str, clean_bytes: usize) -> usize {
    if clean_bytes == 0 {
        return 0;
    }
    let mut seen_clean = 0usize;
    let mut cursor = 0usize;
    let mut cut = raw.len();
    let mut found = false;
    for m in ansi_escape_regex().find_iter(raw) {
        let plain_len = m.start() - cursor;
        if seen_clean + plain_len >= clean_bytes {
            cut = cursor + (clean_bytes - seen_clean);
            found = true;
            break;
        }
        seen_clean += plain_len;
        cursor = m.end();
    }
    if !found {
        let rem_plain = raw.len() - cursor;
        if seen_clean + rem_plain >= clean_bytes {
            cut = cursor + (clean_bytes - seen_clean);
        }
    }
    while cut < raw.len() && !raw.is_char_boundary(cut) {
        cut += 1;
    }
    cut
}

/// Incremental UTF-8 decoder that carries trailing incomplete multi-byte sequences across chunk boundaries.
#[derive(Default)]
pub struct Utf8StreamDecoder {
    pending: Vec<u8>,
}

impl Utf8StreamDecoder {
    pub fn push(&mut self, incoming: &[u8]) -> String {
        self.pending.extend_from_slice(incoming);
        let mut out = String::new();
        loop {
            match std::str::from_utf8(&self.pending) {
                Ok(valid) => {
                    out.push_str(valid);
                    self.pending.clear();
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        out.push_str(
                            std::str::from_utf8(&self.pending[..valid_up_to]).unwrap_or_default(),
                        );
                    }
                    if let Some(invalid_len) = err.error_len() {
                        out.push('\u{FFFD}');
                        self.pending.drain(..valid_up_to + invalid_len);
                    } else {
                        // Incomplete multi-byte sequence at tail: retain for next chunk
                        self.pending.drain(..valid_up_to);
                        break;
                    }
                }
            }
        }
        out
    }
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
    fn preserves_osc7_and_csi_escape_sequences_verbatim() {
        let input = "\x1b]7;file://10.0.0.1/var/log/error\x07Host 10.0.0.1 up";
        let colored = highlight_line(input, true);
        assert!(colored.starts_with("\x1b]7;file://10.0.0.1/var/log/error\x07"));
        assert!(colored.contains("Host \x1b[36m10.0.0.1\x1b[0m \x1b[1;32mup\x1b[0m"));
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
