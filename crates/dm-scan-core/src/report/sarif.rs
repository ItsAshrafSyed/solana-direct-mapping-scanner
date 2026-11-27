//! SARIF 2.1.0 output for GitHub code scanning and other CI tools.

use crate::finding::Report;
use crate::rules::{GUIDE_URL, RULES};
use serde_json::{json, Value};

fn rel_uri(p: &str) -> String {
    let path = std::path::Path::new(p);
    let rel = std::env::current_dir()
        .ok()
        .and_then(|cwd| path.strip_prefix(&cwd).ok().map(|r| r.to_path_buf()))
        .unwrap_or_else(|| path.to_path_buf());
    rel.to_string_lossy()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

pub fn build(r: &Report) -> Value {
    let rules: Vec<Value> = RULES.iter().map(|rule| json!({
        "id": rule.id,
        "name": rule.name,
        "shortDescription": {"text": rule.name},
        "fullDescription": {"text": rule.explanation},
        "help": {"text": format!("{}\nRuntime error: {}\nSource: {}", rule.fix, rule.runtime_error, rule.source),
                  "markdown": format!("**Fix:** {}\n\n**Runtime error:** `{}`\n\n**Source:** {}", rule.fix, rule.runtime_error, rule.source)},
        "helpUri": GUIDE_URL,
        "defaultConfiguration": {"level": rule.severity.sarif_level()},
        "properties": {"tags": ["solana", "direct-mapping", "SIMD-0460"], "severity": rule.severity.as_str()}
    })).collect();
    let results: Vec<Value> = r.findings.iter().map(|f| {
        let idx = RULES.iter().position(|x| x.id == f.rule_id).unwrap_or(0);
        let mut region = json!({"startLine": f.line.unwrap_or(1)});
        if let Some(c) = f.column { region["startColumn"] = json!(c); }
        if let Some(s) = &f.snippet { region["snippet"] = json!({"text": s}); }
        json!({
            "ruleId": f.rule_id,
            "ruleIndex": idx,
            "level": f.severity.sarif_level(),
            "message": {"text": format!("{} Fix: {}", f.message, f.fix)},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri(&f.location)}, "region": region}}],
            "properties": {"severity": f.severity.as_str(), "engine": f.engine}
        })
    }).collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "dm-scan",
                "version": r.version,
                "informationUri": GUIDE_URL,
                "rules": rules
            }},
            "results": results
        }]
    })
}
