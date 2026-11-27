//! Minimal stdio MCP server (JSON-RPC 2.0, newline-delimited) exposing dm-scan.
//!
//! Tools: scan_source, check_program, check_feature_status, list_rules, explain_rule.
//! Logs go to stderr; stdout carries only protocol messages.

use anyhow::{anyhow, Result};
use dm_scan_core::report::{text, to_json};
use dm_scan_core::source::{scan_paths, scan_source_text, DepVersions, ScanOptions};
use dm_scan_core::{features, program, rpc::RpcClient, rules, Severity};
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::path::PathBuf;

const PROTOCOL_VERSION: &str = "2025-06-18";

fn tools() -> Value {
    json!([
        {
            "name": "scan_source",
            "description": "Statically scan Solana program Rust source for patterns that break under Account Data Direct Mapping / virtual_address_space_adjustments (SIMD-0460): reads past data_len, writes to read-only or foreign accounts, realloc, cross-region pointer accesses, stack-layout dependence, Anchor < 1.2.2 exit-after-CPI-reassign. Pass either `path` (file or directory on this machine) or `code` (a Rust snippet).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "File or directory to scan"},
                    "code": {"type": "string", "description": "Rust source text to scan instead of a path"},
                    "anchor_version": {"type": "string", "description": "anchor-lang version override, e.g. 0.30.1"},
                    "pinocchio_version": {"type": "string", "description": "pinocchio version override"},
                    "min_severity": {"type": "string", "enum": ["info", "low", "medium", "high"], "default": "low"},
                    "format": {"type": "string", "enum": ["json", "text"], "default": "json"}
                }
            }
        },
        {
            "name": "check_program",
            "description": "Analyze a deployed Solana program by address (loader, upgrade authority, sBPF version / stack frame gaps) or a local .so file.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "address": {"type": "string", "description": "Program address (base58)"},
                    "elf_path": {"type": "string", "description": "Local .so path instead of an address"},
                    "cluster": {"type": "string", "description": "mainnet | devnet | testnet | localhost | RPC URL", "default": "mainnet"}
                }
            }
        },
        {
            "name": "check_feature_status",
            "description": "Check activation status of virtual_address_space_adjustments, account_data_direct_mapping and syscall_parameter_address_restrictions on a cluster.",
            "inputSchema": {
                "type": "object",
                "properties": {"cluster": {"type": "string", "default": "mainnet"}}
            }
        },
        {
            "name": "list_rules",
            "description": "List all dm-scan rules with severity, explanation, fix and source.",
            "inputSchema": {"type": "object", "properties": {}}
        },
        {
            "name": "explain_rule",
            "description": "Explain one dm-scan rule (e.g. DM004).",
            "inputSchema": {"type": "object", "properties": {"rule_id": {"type": "string"}}, "required": ["rule_id"]}
        }
    ])
}

fn s<'a>(args: &'a Value, k: &str) -> Option<&'a str> {
    args.get(k)
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
}

fn call_tool(name: &str, args: &Value) -> Result<String> {
    match name {
        "scan_source" => {
            let min = s(args, "min_severity")
                .and_then(Severity::parse)
                .unwrap_or(Severity::Low);
            let opts = ScanOptions {
                min_severity: min,
                anchor_version: s(args, "anchor_version").map(str::to_string),
                pinocchio_version: s(args, "pinocchio_version").map(str::to_string),
                ..Default::default()
            };
            let report = if let Some(code) = s(args, "code") {
                let deps = DepVersions::from_strs(
                    opts.anchor_version.as_deref(),
                    opts.pinocchio_version.as_deref(),
                );
                scan_source_text("snippet.rs", code, &deps, &opts)
            } else if let Some(p) = s(args, "path") {
                scan_paths(&[PathBuf::from(p)], &opts)?
            } else {
                return Err(anyhow!("pass `path` or `code`"));
            };
            Ok(if s(args, "format") == Some("text") {
                text::render(&report, false)
            } else {
                to_json(&report)
            })
        }
        "check_program" => {
            let rep = if let Some(p) = s(args, "elf_path") {
                program::analyze_elf_file(p)?
            } else if let Some(a) = s(args, "address") {
                program::analyze_onchain(
                    &RpcClient::new(s(args, "cluster").unwrap_or("mainnet")),
                    a,
                )?
            } else {
                return Err(anyhow!("pass `address` or `elf_path`"));
            };
            Ok(to_json(&rep))
        }
        "check_feature_status" => Ok(to_json(&features::check(&RpcClient::new(
            s(args, "cluster").unwrap_or("mainnet"),
        ))?)),
        "list_rules" => Ok(to_json(
            &json!({"rules": rules::RULES, "feature_gates": rules::FEATURE_GATES}),
        )),
        "explain_rule" => {
            let id = s(args, "rule_id").ok_or_else(|| anyhow!("rule_id required"))?;
            Ok(to_json(
                rules::rule(id).ok_or_else(|| anyhow!("unknown rule {id}"))?,
            ))
        }
        other => Err(anyhow!("unknown tool {other}")),
    }
}

fn handle(msg: &Value) -> Option<Value> {
    let id = msg.get("id").cloned();
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    // Notifications (no id) get no response.
    let id = id?;
    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": params.get("protocolVersion").and_then(Value::as_str).unwrap_or(PROTOCOL_VERSION),
            "capabilities": {"tools": {"listChanged": false}},
            "serverInfo": {"name": "dm-scan-mcp", "version": env!("CARGO_PKG_VERSION")},
            "instructions": "Use scan_source on a Solana program's source tree first, then check_program for the deployed binary, then check_feature_status for the target cluster. Source: https://solana.com/upgrades/direct-mapping"
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools": tools()})),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            Ok(match call_tool(name, &args) {
                Ok(text) => json!({"content": [{"type": "text", "text": text}], "isError": false}),
                Err(e) => {
                    json!({"content": [{"type": "text", "text": format!("error: {e:#}")}], "isError": true})
                }
            })
        }
        _ => Err(json!({"code": -32601, "message": format!("method not found: {method}")})),
    };
    Some(match result {
        Ok(r) => json!({"jsonrpc": "2.0", "id": id, "result": r}),
        Err(e) => json!({"jsonrpc": "2.0", "id": id, "error": e}),
    })
}

fn main() -> Result<()> {
    eprintln!("dm-scan-mcp {} ready on stdio", env!("CARGO_PKG_VERSION"));
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Value>(&line) {
            Ok(Value::Array(batch)) => {
                let out: Vec<Value> = batch.iter().filter_map(handle).collect();
                if out.is_empty() {
                    None
                } else {
                    Some(Value::Array(out))
                }
            }
            Ok(msg) => handle(&msg),
            Err(e) => Some(
                json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": format!("parse error: {e}")}}),
            ),
        };
        if let Some(r) = resp {
            writeln!(stdout, "{}", serde_json::to_string(&r)?)?;
            stdout.flush()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn initialize_and_list() {
        let r = handle(&json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}})).unwrap();
        assert_eq!(r["result"]["protocolVersion"], "2025-03-26");
        let r = handle(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})).unwrap();
        assert_eq!(r["result"]["tools"].as_array().unwrap().len(), 5);
        assert!(handle(&json!({"jsonrpc":"2.0","method":"notifications/initialized"})).is_none());
    }
    #[test]
    fn scan_snippet_tool() {
        let r = handle(&json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"scan_source","arguments":{"code":"fn f(a:&AccountInfo){a.realloc(9,false).unwrap();}"}}})).unwrap();
        let text = r["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("DM001"));
        assert_eq!(r["result"]["isError"], false);
    }
    #[test]
    fn unknown_method() {
        let r = handle(&json!({"jsonrpc":"2.0","id":4,"method":"nope"})).unwrap();
        assert_eq!(r["error"]["code"], -32601);
    }
}
