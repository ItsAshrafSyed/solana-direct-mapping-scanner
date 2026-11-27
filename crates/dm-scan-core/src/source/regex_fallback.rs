//! Line-based fallback for files syn cannot parse. Less precise than the AST engine.

use super::{FileFacts, Loc, SourceFile};
use crate::finding::Finding;
use regex::Regex;
use std::sync::OnceLock;

struct Pat {
    rule: &'static str,
    re: Regex,
    msg: &'static str,
}

fn pats() -> &'static [Pat] {
    static P: OnceLock<Vec<Pat>> = OnceLock::new();
    P.get_or_init(|| {
        let p = |rule, re: &str, msg| Pat {
            rule,
            re: Regex::new(re).unwrap(),
            msg,
        };
        vec![
            p(
                "DM001",
                r"\.realloc\s*\([^)]*,\s*false\s*\)",
                "realloc(new_len, false): grown bytes are not zero-initialized",
            ),
            p(
                "DM002",
                r"\.realloc\s*\([^)]*,\s*(true|[a-z_][a-z0-9_]*)\s*\)",
                "AccountInfo::realloc is deprecated/removed; use resize",
            ),
            p(
                "DM004",
                r"(as_ptr|as_mut_ptr|ptr)\s*(\(\s*\))?\s*\.\s*(sub|wrapping_sub|byte_sub)\s*\(",
                "pointer walks backwards from a data pointer",
            ),
            p(
                "DM004",
                r"\.(offset|wrapping_offset|byte_offset)\s*\(\s*-",
                "pointer offset with negative value",
            ),
            p(
                "DM005",
                r"\b(copy_nonoverlapping|sol_memcpy_|sol_memmove_|sol_memset_|sol_memcmp_)\s*\(",
                "raw copy / memory syscall: must stay inside one region",
            ),
            p(
                "DM006",
                r"as\s+\*(const|mut)\s+[A-Z][A-Za-z0-9_]*",
                "raw cast of bytes to a struct pointer",
            ),
            p(
                "DM006",
                r"\b(transmute|from_raw_parts(_mut)?|read_unaligned)\b",
                "unchecked reinterpretation of bytes",
            ),
            p(
                "DM007",
                r"\.get_unchecked(_mut)?\s*\(",
                "unchecked indexing",
            ),
            p(
                "DM012",
                r"\b(asm|global_asm)!\s*\(|MM_STACK_START|0x0*2_?0000_?0000\b",
                "stack layout dependence",
            ),
            p(
                "DM013",
                r"MM_INPUT_START|0x0*4_?0000_?0000\b",
                "hard-coded input region address",
            ),
            p("DM014", r"\bunsafe\b", "unsafe code"),
        ]
    })
}

pub fn analyze(sf: &SourceFile) -> FileFacts {
    let mut facts = FileFacts::default();
    let realloc_re = Regex::new(r"\.realloc\s*\(").unwrap();
    for (i, raw) in sf.lines.iter().enumerate() {
        let line = i + 1;
        let code = raw.split("//").next().unwrap_or("");
        if code.trim_start().starts_with('*') {
            continue;
        }
        if let Some(m) = realloc_re.find(code) {
            facts.realloc_calls.push(Loc {
                file: sf.display.clone(),
                line,
                col: m.start() + 1,
                snippet: sf.snippet(line),
            });
        }
        let mut seen = Vec::new();
        for p in pats() {
            if seen.contains(&p.rule) {
                continue;
            }
            if let Some(m) = p.re.find(code) {
                if p.rule == "DM002" && seen.contains(&"DM001") {
                    continue;
                }
                seen.push(p.rule);
                if sf.suppressed(p.rule, line) {
                    continue;
                }
                facts.findings.push(
                    Finding::new(
                        p.rule,
                        None,
                        sf.display.clone(),
                        format!("{} (regex fallback)", p.msg),
                        "regex",
                    )
                    .at(line, m.start() + 1)
                    .with_snippet(sf.snippet(line)),
                );
            }
        }
    }
    facts
}
