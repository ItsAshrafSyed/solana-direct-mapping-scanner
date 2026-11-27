use crate::rules::{self, Severity};
use serde::Serialize;
use std::path::PathBuf;

/// A single issue found by the scanner.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Finding {
    pub rule_id: &'static str,
    pub rule_name: &'static str,
    pub severity: Severity,
    /// File (or program address / ELF path for deployed-program findings).
    pub location: String,
    pub line: Option<usize>,
    pub column: Option<usize>,
    /// Short, finding-specific message.
    pub message: String,
    pub explanation: &'static str,
    pub fix: &'static str,
    pub runtime_error: &'static str,
    pub source: &'static str,
    /// The offending source line (trimmed), if available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    /// "ast", "regex", "manifest", "elf" or "rpc".
    pub engine: &'static str,
}

impl Finding {
    pub fn new(
        rule_id: &str,
        severity: Option<Severity>,
        location: impl Into<String>,
        message: impl Into<String>,
        engine: &'static str,
    ) -> Self {
        let r = rules::rule(rule_id).unwrap_or_else(|| panic!("unknown rule {rule_id}"));
        Finding {
            rule_id: r.id,
            rule_name: r.name,
            severity: severity.unwrap_or(r.severity),
            location: location.into(),
            line: None,
            column: None,
            message: message.into(),
            explanation: r.explanation,
            fix: r.fix,
            runtime_error: r.runtime_error,
            source: r.source,
            snippet: None,
            engine,
        }
    }
    pub fn at(mut self, line: usize, column: usize) -> Self {
        self.line = Some(line);
        self.column = Some(column);
        self
    }
    pub fn with_snippet(mut self, s: Option<String>) -> Self {
        self.snippet = s;
        self
    }
}

/// Aggregated scan result.
#[derive(Debug, Clone, Serialize, Default)]
pub struct Report {
    pub tool: String,
    pub version: String,
    pub targets: Vec<PathBuf>,
    pub files_scanned: usize,
    /// Files that syn could not parse and were scanned with the regex fallback.
    pub regex_fallback_files: Vec<String>,
    pub findings: Vec<Finding>,
    /// Free-form notes (e.g. detected dependency versions).
    pub notes: Vec<String>,
}

impl Report {
    pub fn new() -> Self {
        Report {
            tool: "dm-scan".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            ..Default::default()
        }
    }
    pub fn max_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }
    pub fn count(&self, s: Severity) -> usize {
        self.findings.iter().filter(|f| f.severity == s).count()
    }
    pub fn sort(&mut self) {
        self.findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.location.cmp(&b.location))
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.column.cmp(&b.column))
                .then_with(|| a.rule_id.cmp(b.rule_id))
        });
        self.findings.dedup_by(|a, b| {
            a.rule_id == b.rule_id
                && a.location == b.location
                && a.line == b.line
                && a.column == b.column
        });
    }
}
