//! Static analysis of Rust program source.

mod ast;
pub mod manifest;
mod regex_fallback;

use crate::finding::{Finding, Report};
use crate::rules::Severity;
use anyhow::{Context, Result};
use serde::Serialize;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub use manifest::DepVersions;

/// Which analysis engine to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Engine {
    /// syn AST, falling back to regex on parse failure.
    #[default]
    Auto,
    /// syn AST only (unparseable files are reported in `regex_fallback_files` but skipped).
    Ast,
    /// Line-based regex only.
    Regex,
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub engine: Engine,
    /// Drop findings below this severity.
    pub min_severity: Severity,
    /// Substrings; any path containing one is skipped.
    pub exclude: Vec<String>,
    /// Include `tests/`, `benches/` and `target/` dirs (default: false).
    pub include_tests: bool,
    /// Override detected anchor-lang version (e.g. "0.30.1").
    pub anchor_version: Option<String>,
    /// Override detected pinocchio version.
    pub pinocchio_version: Option<String>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions {
            engine: Engine::Auto,
            min_severity: Severity::Info,
            exclude: Vec::new(),
            include_tests: false,
            anchor_version: None,
            pinocchio_version: None,
        }
    }
}

/// A source location used for cross-file facts.
#[derive(Debug, Clone)]
pub struct Loc {
    pub file: String,
    pub line: usize,
    pub col: usize,
    pub snippet: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AnchorField {
    pub loc: Loc,
    /// Name of the `#[derive(Accounts)]` struct.
    pub struct_name: String,
    pub field: String,
    pub ty: String,
}

#[derive(Debug, Clone)]
pub struct AnchorRealloc {
    pub loc: Loc,
    pub field: String,
    pub zero: Option<bool>,
}

/// Everything learned from one file.
#[derive(Debug, Default)]
pub struct FileFacts {
    pub findings: Vec<Finding>,
    pub anchor_mut_fields: Vec<AnchorField>,
    pub anchor_reallocs: Vec<AnchorRealloc>,
    /// assign/delegate calls, with the Anchor `Context<X>` struct name of the enclosing handler if any.
    pub reassign_calls: Vec<(Loc, Option<String>)>,
    pub realloc_calls: Vec<Loc>,
}

impl FileFacts {
    fn merge(&mut self, o: FileFacts) {
        self.findings.extend(o.findings);
        self.anchor_mut_fields.extend(o.anchor_mut_fields);
        self.anchor_reallocs.extend(o.anchor_reallocs);
        self.reassign_calls.extend(o.reassign_calls);
        self.realloc_calls.extend(o.realloc_calls);
    }
}

/// A loaded source file plus suppression info.
pub struct SourceFile {
    pub display: String,
    pub lines: Vec<String>,
}

impl SourceFile {
    pub fn new(display: impl Into<String>, text: &str) -> Self {
        SourceFile {
            display: display.into(),
            lines: text.lines().map(str::to_string).collect(),
        }
    }
    pub fn snippet(&self, line: usize) -> Option<String> {
        let l = self.lines.get(line.checked_sub(1)?)?.trim();
        if l.is_empty() {
            return None;
        }
        Some(if l.chars().count() > 160 {
            format!("{}…", l.chars().take(160).collect::<String>())
        } else {
            l.to_string()
        })
    }
    /// `// dm-scan:allow(DM004)` or `// dm-scan:allow(all)` on the same line or the line above.
    pub fn suppressed(&self, rule: &str, line: usize) -> bool {
        let check = |idx: usize| {
            self.lines.get(idx).map(|l| {
                if let Some(pos) = l.find("dm-scan:allow(") {
                    let rest = &l[pos + "dm-scan:allow(".len()..];
                    let inner = rest.split(')').next().unwrap_or("");
                    inner
                        .split(',')
                        .map(str::trim)
                        .any(|r| r.eq_ignore_ascii_case(rule) || r.eq_ignore_ascii_case("all"))
                } else {
                    false
                }
            }) == Some(true)
        };
        line >= 1 && (check(line - 1) || (line >= 2 && check(line - 2)))
    }
}

/// Analyze one file's text. Returns facts and whether the regex fallback was used.
pub fn analyze_text(display: &str, text: &str, engine: Engine) -> (FileFacts, bool) {
    let sf = SourceFile::new(display, text);
    if engine != Engine::Regex {
        match syn::parse_file(text) {
            Ok(file) => return (ast::analyze(&sf, &file), false),
            Err(_) if engine == Engine::Ast => return (FileFacts::default(), true),
            Err(_) => {}
        }
    }
    (regex_fallback::analyze(&sf), true)
}

fn skip_dir(p: &Path, opts: &ScanOptions) -> bool {
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if name == "target" || name == "node_modules" || name.starts_with('.') && name.len() > 1 {
        return true;
    }
    !opts.include_tests && (name == "tests" || name == "benches")
}

fn collect(paths: &[PathBuf], opts: &ScanOptions) -> Result<(Vec<PathBuf>, Vec<PathBuf>)> {
    let mut rs = Vec::new();
    let mut manifests = Vec::new();
    for root in paths {
        if !root.exists() {
            anyhow::bail!("path does not exist: {}", root.display());
        }
        if root.is_file() {
            match root.file_name().and_then(|n| n.to_str()) {
                Some("Cargo.toml") | Some("Cargo.lock") => manifests.push(root.clone()),
                _ => rs.push(root.clone()),
            }
            continue;
        }
        let walker = WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                e.depth() == 0 || !(e.file_type().is_dir() && skip_dir(e.path(), opts))
            });
        for entry in walker {
            let entry = entry?;
            let p = entry.path();
            if !entry.file_type().is_file() {
                continue;
            }
            let ps = p.to_string_lossy();
            if opts.exclude.iter().any(|x| ps.contains(x.as_str())) {
                continue;
            }
            match p.file_name().and_then(|n| n.to_str()) {
                Some("Cargo.toml") | Some("Cargo.lock") => manifests.push(p.to_path_buf()),
                _ if p.extension().and_then(|e| e.to_str()) == Some("rs") => {
                    rs.push(p.to_path_buf())
                }
                _ => {}
            }
        }
        // A Cargo.lock in a parent workspace pins the real versions.
        let mut cur = root.canonicalize().ok();
        for _ in 0..4 {
            cur = cur.and_then(|c| c.parent().map(Path::to_path_buf));
            if let Some(c) = &cur {
                let lock = c.join("Cargo.lock");
                if lock.is_file() {
                    manifests.push(lock);
                    break;
                }
            }
        }
    }
    rs.sort();
    rs.dedup();
    manifests.sort();
    manifests.dedup();
    Ok((rs, manifests))
}

/// Scan files/directories and return a report.
pub fn scan_paths(paths: &[PathBuf], opts: &ScanOptions) -> Result<Report> {
    let (files, manifests) = collect(paths, opts)?;
    let mut report = Report::new();
    report.targets = paths.to_vec();
    let mut facts = FileFacts::default();
    for f in &files {
        let text =
            std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?;
        let (ff, fallback) = analyze_text(&f.to_string_lossy(), &text, opts.engine);
        if fallback {
            report
                .regex_fallback_files
                .push(f.to_string_lossy().into_owned());
        }
        facts.merge(ff);
    }
    report.files_scanned = files.len();
    let mut deps = manifest::read_versions(&manifests);
    let ov = DepVersions::from_strs(
        opts.anchor_version.as_deref(),
        opts.pinocchio_version.as_deref(),
    );
    if ov.anchor_lang.is_some() {
        deps.anchor_lang = ov.anchor_lang;
    }
    if ov.pinocchio.is_some() {
        deps.pinocchio = ov.pinocchio;
    }
    finish(&mut report, facts, &deps, opts);
    Ok(report)
}

/// Scan an in-memory snippet (used by the MCP server and tests).
pub fn scan_source_text(name: &str, text: &str, deps: &DepVersions, opts: &ScanOptions) -> Report {
    let mut report = Report::new();
    report.targets = vec![PathBuf::from(name)];
    report.files_scanned = 1;
    let (ff, fallback) = analyze_text(name, text, opts.engine);
    if fallback {
        report.regex_fallback_files.push(name.to_string());
    }
    finish(&mut report, ff, deps, opts);
    report
}

fn loc_finding(
    rule: &str,
    sev: Option<Severity>,
    loc: &Loc,
    msg: String,
    engine: &'static str,
) -> Finding {
    Finding::new(rule, sev, loc.file.clone(), msg, engine)
        .at(loc.line, loc.col)
        .with_snippet(loc.snippet.clone())
}

/// Cross-file rules that need dependency versions (DM003, DM009, DM010, DM011).
fn finish(report: &mut Report, mut facts: FileFacts, deps: &DepVersions, opts: &ScanOptions) {
    let v1_2_2 = semver::Version::new(1, 2, 2);
    let v0_32 = semver::Version::new(0, 32, 0);
    let v0_9 = semver::Version::new(0, 9, 0);

    if let Some(a) = &deps.anchor_lang {
        report
            .notes
            .push(format!("anchor-lang {} (from {})", a.version, a.source));
    }
    if let Some(p) = &deps.pinocchio {
        report
            .notes
            .push(format!("pinocchio {} (from {})", p.version, p.source));
    }
    if let Some(s) = &deps.solana_program {
        report
            .notes
            .push(format!("solana-program {} (from {})", s.version, s.source));
    }

    let anchor_v = deps.anchor_lang.as_ref().map(|d| &d.version);
    let uses_anchor = deps.anchor_lang.is_some()
        || !facts.anchor_mut_fields.is_empty()
        || !facts.anchor_reallocs.is_empty();

    // DM003: Anchor realloc constraint.
    for r in &facts.anchor_reallocs {
        if r.zero == Some(true) {
            continue;
        }
        match anchor_v {
            Some(v) if *v >= v0_32 => {}
            Some(v) => facts.findings.push(loc_finding("DM003", None, &r.loc, format!("`realloc` constraint on `{}` with anchor-lang {v} (< 0.32) and no `realloc::zero = true`", r.field), "ast")),
            None => facts.findings.push(loc_finding("DM003", Some(Severity::Medium), &r.loc, format!("`realloc` constraint on `{}` without `realloc::zero = true`; anchor-lang version unknown (needs >= 0.32)", r.field), "ast")),
        }
    }

    // DM009: typed mutable account + reassign/delegate CPI on Anchor < 1.2.2.
    let anchor_old = anchor_v.map(|v| *v < v1_2_2);
    if uses_anchor && anchor_old != Some(false) && !facts.reassign_calls.is_empty() {
        let ver = anchor_v
            .map(|v| v.to_string())
            .unwrap_or_else(|| "unknown".into());
        // Calls outside any Anchor handler (helpers) can't be linked to an Accounts struct.
        let unlinked: Vec<&Loc> = facts
            .reassign_calls
            .iter()
            .filter(|(_, c)| c.is_none())
            .map(|(l, _)| l)
            .collect();
        for f in &facts.anchor_mut_fields {
            let direct = facts
                .reassign_calls
                .iter()
                .find(|(_, c)| c.as_deref() == Some(f.struct_name.as_str()));
            let (sev, call) = if let Some((l, _)) = direct {
                (
                    if anchor_old == Some(true) {
                        Severity::High
                    } else {
                        Severity::Medium
                    },
                    l,
                )
            } else if let Some(l) = unlinked.first() {
                (
                    if anchor_old == Some(true) {
                        Severity::Medium
                    } else {
                        Severity::Low
                    },
                    *l,
                )
            } else {
                continue;
            };
            let how = if direct.is_some() {
                format!(
                    "the `{}` handler reassigns/delegates via CPI at {}:{}",
                    f.struct_name, call.file, call.line
                )
            } else {
                format!("a helper outside any handler reassigns/delegates via CPI at {}:{}; verify whether `{}` can be the reassigned account", call.file, call.line, f.field)
            };
            facts.findings.push(loc_finding(
                "DM009",
                Some(sev),
                &f.loc,
                format!("mutable `{}` field `{}` in `{}` (anchor-lang {ver}); {how}. Anchor's exit write into a reassigned account fails", f.ty, f.field, f.struct_name),
                "ast",
            ));
        }
    }

    // DM010: outdated anchor.
    if let (Some(dep), Some(true)) = (&deps.anchor_lang, anchor_old) {
        facts.findings.push(
            Finding::new(
                "DM010",
                None,
                dep.source.clone(),
                format!("anchor-lang {} is older than 1.2.2", dep.version),
                "manifest",
            )
            .at(dep.line.unwrap_or(1), 1),
        );
    }

    // DM011: pinocchio < 0.9 with realloc.
    if let Some(p) = &deps.pinocchio {
        if p.version < v0_9 {
            for l in &facts.realloc_calls {
                facts.findings.push(loc_finding(
                    "DM011",
                    None,
                    l,
                    format!("realloc with pinocchio {} (< 0.9)", p.version),
                    "ast",
                ));
            }
        }
    }

    report.findings = facts
        .findings
        .into_iter()
        .filter(|f| f.severity >= opts.min_severity)
        .collect();
    report.sort();
}

#[cfg(test)]
mod tests;
