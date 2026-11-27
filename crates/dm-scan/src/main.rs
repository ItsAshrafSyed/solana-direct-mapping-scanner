//! dm-scan: Solana Account Data Direct Mapping readiness scanner.
//!
//! Exit codes: 0 = no findings at/above --fail-on, 1 = findings at/above --fail-on, 2 = error.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use dm_scan_core::report::{self, text, Format};
use dm_scan_core::source::{scan_paths, Engine, ScanOptions};
use dm_scan_core::{features, program, rpc::RpcClient, rules, Severity};
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "dm-scan", version, about = "Scan Solana programs for Account Data Direct Mapping (SIMD-0460) breaking changes", long_about = None)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
    /// Disable ANSI colors.
    #[arg(long, global = true)]
    no_color: bool,
}

#[derive(Copy, Clone, ValueEnum)]
enum OutFmt {
    Text,
    Json,
    Sarif,
}

#[derive(Copy, Clone, ValueEnum)]
enum SimpleFmt {
    Text,
    Json,
}

#[derive(Copy, Clone, ValueEnum, PartialEq)]
enum Level {
    Info,
    Low,
    Medium,
    High,
    None,
}

impl Level {
    fn sev(self) -> Option<Severity> {
        match self {
            Level::Info => Some(Severity::Info),
            Level::Low => Some(Severity::Low),
            Level::Medium => Some(Severity::Medium),
            Level::High => Some(Severity::High),
            Level::None => None,
        }
    }
}

#[derive(Copy, Clone, ValueEnum)]
enum EngineArg {
    Auto,
    Ast,
    Regex,
}

#[derive(Subcommand)]
enum Cmd {
    /// Statically scan Rust program source (files or directories).
    Scan {
        /// Files or directories (default: current directory).
        paths: Vec<PathBuf>,
        #[arg(short, long, value_enum, default_value_t = OutFmt::Text)]
        format: OutFmt,
        /// Write the report to a file instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Exit with code 1 if any finding is at or above this severity.
        #[arg(long, value_enum, default_value_t = Level::High)]
        fail_on: Level,
        /// Hide findings below this severity.
        #[arg(long, value_enum, default_value_t = Level::Low)]
        min_severity: Level,
        #[arg(long, value_enum, default_value_t = EngineArg::Auto)]
        engine: EngineArg,
        /// Skip paths containing this substring (repeatable).
        #[arg(long)]
        exclude: Vec<String>,
        /// Also scan tests/ and benches/ directories.
        #[arg(long)]
        include_tests: bool,
        /// Override the detected anchor-lang version.
        #[arg(long)]
        anchor_version: Option<String>,
        /// Override the detected pinocchio version.
        #[arg(long)]
        pinocchio_version: Option<String>,
    },
    /// Analyze a deployed program (by address) or a local .so.
    Program {
        /// Program address (base58). Omit when using --elf.
        address: Option<String>,
        /// Local ELF (.so) file instead of fetching from RPC.
        #[arg(long, conflicts_with = "address")]
        elf: Option<PathBuf>,
        /// RPC URL or moniker: mainnet, devnet, testnet, localhost.
        #[arg(short = 'u', long, default_value = "mainnet")]
        url: String,
        #[arg(short, long, value_enum, default_value_t = SimpleFmt::Text)]
        format: SimpleFmt,
        #[arg(long, value_enum, default_value_t = Level::None)]
        fail_on: Level,
    },
    /// Show activation status of the direct-mapping feature gates on a cluster.
    Features {
        #[arg(short = 'u', long, default_value = "mainnet")]
        url: String,
        #[arg(short, long, value_enum, default_value_t = SimpleFmt::Text)]
        format: SimpleFmt,
    },
    /// List all rules.
    Rules {
        #[arg(short, long, value_enum, default_value_t = SimpleFmt::Text)]
        format: SimpleFmt,
    },
    /// Explain one rule (e.g. DM004).
    Explain { rule: String },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("dm-scan: error: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn emit(s: &str, output: Option<&PathBuf>) -> Result<()> {
    match output {
        Some(p) => std::fs::write(p, s).with_context(|| format!("writing {}", p.display())),
        None => {
            print!("{s}");
            if !s.ends_with('\n') {
                println!();
            }
            Ok(())
        }
    }
}

fn gate(max: Option<Severity>, fail_on: Level) -> u8 {
    match (max, fail_on.sev()) {
        (Some(m), Some(t)) if m >= t => 1,
        _ => 0,
    }
}

fn run(cli: Cli) -> Result<u8> {
    let color =
        !cli.no_color && std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    match cli.cmd {
        Cmd::Scan {
            paths,
            format,
            output,
            fail_on,
            min_severity,
            engine,
            exclude,
            include_tests,
            anchor_version,
            pinocchio_version,
        } => {
            let paths = if paths.is_empty() {
                vec![PathBuf::from(".")]
            } else {
                paths
            };
            let opts = ScanOptions {
                engine: match engine {
                    EngineArg::Auto => Engine::Auto,
                    EngineArg::Ast => Engine::Ast,
                    EngineArg::Regex => Engine::Regex,
                },
                min_severity: min_severity.sev().unwrap_or(Severity::High),
                exclude,
                include_tests,
                anchor_version,
                pinocchio_version,
            };
            let report = scan_paths(&paths, &opts)?;
            let fmt = match format {
                OutFmt::Text => Format::Text,
                OutFmt::Json => Format::Json,
                OutFmt::Sarif => Format::Sarif,
            };
            emit(
                &report::render(&report, fmt, color && output.is_none()),
                output.as_ref(),
            )?;
            Ok(gate(report.max_severity(), fail_on))
        }
        Cmd::Program {
            address,
            elf,
            url,
            format,
            fail_on,
        } => {
            let rep = match (address, elf) {
                (_, Some(path)) => program::analyze_elf_file(&path.to_string_lossy())?,
                (Some(addr), None) => program::analyze_onchain(&RpcClient::new(&url), &addr)?,
                (None, None) => anyhow::bail!("pass a program address or --elf <file.so>"),
            };
            let out = match format {
                SimpleFmt::Text => text::render_program(&rep, color),
                SimpleFmt::Json => report::to_json(&rep),
            };
            emit(&out, None)?;
            Ok(gate(rep.findings.iter().map(|f| f.severity).max(), fail_on))
        }
        Cmd::Features { url, format } => {
            let rep = features::check(&RpcClient::new(&url))?;
            let out = match format {
                SimpleFmt::Text => text::render_features(&rep, color),
                SimpleFmt::Json => report::to_json(&rep),
            };
            emit(&out, None)?;
            Ok(0)
        }
        Cmd::Rules { format } => {
            let out = match format {
                SimpleFmt::Json => report::to_json(&rules::RULES),
                SimpleFmt::Text => {
                    let mut s = String::from("ID      SEVERITY  NAME\n");
                    for r in rules::RULES {
                        s.push_str(&format!(
                            "{:<7} {:<9} {}\n",
                            r.id,
                            r.severity.as_str(),
                            r.name
                        ));
                    }
                    s.push_str("\nFeature gates:\n");
                    for g in rules::FEATURE_GATES {
                        s.push_str(&format!("  {:<40} {}  [{}]\n", g.name, g.id, g.simd));
                    }
                    s
                }
            };
            emit(&out, None)?;
            Ok(0)
        }
        Cmd::Explain { rule } => {
            let r = rules::rule(&rule)
                .ok_or_else(|| anyhow::anyhow!("unknown rule {rule}; run `dm-scan rules`"))?;
            emit(&format!("{} {} (default severity: {})\n\nWhat breaks:\n  {}\n\nFix:\n  {}\n\nRuntime error:\n  {}\n\nSource:\n  {}\n", r.id, r.name, r.severity, r.explanation, r.fix, r.runtime_error, r.source), None)?;
            Ok(0)
        }
    }
}
