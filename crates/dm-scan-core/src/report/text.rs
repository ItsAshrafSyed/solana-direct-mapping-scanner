use crate::features::{FeatureReport, GateState};
use crate::finding::{Finding, Report};
use crate::program::ProgramReport;
use crate::rules::Severity;
use std::fmt::Write;

fn paint(s: &str, code: &str, color: bool) -> String {
    if color {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

fn sev_label(s: Severity, color: bool) -> String {
    let code = match s {
        Severity::High => "1;31",
        Severity::Medium => "33",
        Severity::Low => "36",
        Severity::Info => "2",
    };
    paint(&format!("{:<6}", s.as_str().to_uppercase()), code, color)
}

pub fn finding(out: &mut String, f: &Finding, color: bool) {
    finding_opt(out, f, color, true);
}

/// Render one finding; `full` adds why/fix/err/ref (printed once per rule in reports).
pub fn finding_opt(out: &mut String, f: &Finding, color: bool, full: bool) {
    let loc = match (f.line, f.column) {
        (Some(l), Some(c)) => format!("{}:{l}:{c}", f.location),
        (Some(l), None) => format!("{}:{l}", f.location),
        _ => f.location.clone(),
    };
    let _ = writeln!(
        out,
        "{} {} [{}] {}",
        sev_label(f.severity, color),
        paint(f.rule_id, "1", color),
        f.rule_name,
        loc
    );
    let _ = writeln!(out, "       {}", f.message);
    if let Some(s) = &f.snippet {
        let _ = writeln!(out, "       | {s}");
    }
    if full {
        let _ = writeln!(out, "       why: {}", f.explanation);
        let _ = writeln!(out, "       fix: {}", f.fix);
        let _ = writeln!(out, "       err: {}", f.runtime_error);
        let _ = writeln!(out, "       ref: {}", f.source);
    } else {
        let _ = writeln!(
            out,
            "       (see first {} finding above for why/fix, or `dm-scan explain {}`)",
            f.rule_id, f.rule_id
        );
    }
    out.push('\n');
}

pub fn render(r: &Report, color: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "dm-scan {} - Solana Account Data Direct Mapping (SIMD-0460) source scan",
        r.version
    );
    let _ = writeln!(
        out,
        "files scanned: {}  findings: {}  (high {}, medium {}, low {}, info {})\n",
        r.files_scanned,
        r.findings.len(),
        r.count(Severity::High),
        r.count(Severity::Medium),
        r.count(Severity::Low),
        r.count(Severity::Info)
    );
    for n in &r.notes {
        let _ = writeln!(out, "note: {n}");
    }
    if !r.regex_fallback_files.is_empty() {
        let _ = writeln!(
            out,
            "note: {} file(s) could not be parsed by syn and used the regex fallback:",
            r.regex_fallback_files.len()
        );
        for f in &r.regex_fallback_files {
            let _ = writeln!(out, "      {f}");
        }
    }
    if !r.notes.is_empty() || !r.regex_fallback_files.is_empty() {
        out.push('\n');
    }
    let mut seen = std::collections::HashSet::new();
    for f in &r.findings {
        let full = seen.insert(f.rule_id);
        finding_opt(&mut out, f, color, full);
    }
    if r.findings.iter().all(|f| f.severity == Severity::Info) {
        let _ = writeln!(out, "No risky patterns found beyond informational notes. The guide still recommends testing every instruction on devnet/solana-test-validator.");
    } else {
        let _ = writeln!(out, "Next: test every instruction (incl. close, resize and CPI paths) on solana-test-validator and devnet. Guide: https://solana.com/upgrades/direct-mapping");
    }
    out
}

pub fn render_program(p: &ProgramReport, color: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "dm-scan program analysis: {}", p.target);
    if let Some(c) = &p.cluster {
        let _ = writeln!(out, "  cluster:            {c}");
    }
    if let Some(l) = &p.loader {
        let _ = writeln!(
            out,
            "  loader:             {l} ({})",
            p.loader_name.unwrap_or("unknown")
        );
    }
    if let Some(a) = &p.programdata_address {
        let _ = writeln!(out, "  programdata:        {a}");
    }
    if let Some(u) = p.upgradeable {
        let _ = writeln!(out, "  upgradeable:        {u}");
        let _ = writeln!(
            out,
            "  upgrade authority:  {}",
            p.upgrade_authority.as_deref().unwrap_or("none (immutable)")
        );
    }
    if let Some(s) = p.last_deployed_slot {
        let _ = writeln!(out, "  last deployed slot: {s}");
    }
    if let Some(s) = p.loader_v4_status {
        let _ = writeln!(out, "  loader-v4 status:   {s}");
    }
    if let Some(e) = &p.elf {
        let _ = writeln!(out, "  ELF size:           {} bytes", e.size_bytes);
        let _ = writeln!(
            out,
            "  machine:            {} ({})",
            e.machine_name, e.machine
        );
        let _ = writeln!(
            out,
            "  sBPF version:       {} (e_flags={})",
            e.sbpf_version, e.e_flags
        );
        let _ = writeln!(
            out,
            "  stack frame gaps:   {}",
            if e.has_stack_frame_gaps {
                "yes (sBPFv0 layout) - removed under virtual_address_space_adjustments"
            } else {
                "no"
            }
        );
        if !e.imported_symbols.is_empty() {
            let _ = writeln!(
                out,
                "  imported symbols:   {}",
                e.imported_symbols.join(", ")
            );
        }
    }
    out.push('\n');
    for n in &p.notes {
        let _ = writeln!(out, "note: {n}");
    }
    if !p.notes.is_empty() {
        out.push('\n');
    }
    for f in &p.findings {
        finding(&mut out, f, color);
    }
    if p.findings.is_empty() {
        let _ = writeln!(out, "No deployment-level risks detected. Binary analysis cannot prove safety: scan the source and test on devnet.");
    }
    out
}

pub fn render_features(r: &FeatureReport, color: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Direct-mapping feature gates on {}", r.cluster);
    if let (Some(s), Some(e)) = (r.current_slot, r.current_epoch) {
        let _ = writeln!(out, "  current slot {s}, epoch {e}\n");
    }
    for g in &r.gates {
        let st = match &g.status {
            GateState::Active { slot, epoch } => paint(
                &format!(
                    "ACTIVE since slot {slot}{}",
                    epoch.map(|e| format!(" (epoch {e})")).unwrap_or_default()
                ),
                "32",
                color,
            ),
            GateState::Pending => paint(
                "PENDING (feature account exists, activates at next epoch boundary)",
                "33",
                color,
            ),
            GateState::NotQueued => paint(
                "NOT QUEUED (no feature account on this cluster)",
                "2",
                color,
            ),
            GateState::Unknown { reason } => paint(&format!("UNKNOWN ({reason})"), "31", color),
        };
        let _ = writeln!(
            out,
            "  {}\n    {}  [{}]\n    {}\n    -> {st}\n",
            g.gate.name, g.gate.id, g.gate.simd, g.gate.note
        );
    }
    let _ = writeln!(
        out,
        "{}",
        if r.breaking_rules_active {
            "virtual_address_space_adjustments is ACTIVE here: programs that break the new rules fail on this cluster."
        } else {
            "virtual_address_space_adjustments is not active here: test on devnet/testnet or solana-test-validator (both gates on by default)."
        }
    );
    out
}
