//! Rule catalog. Every rule cites the section of the Solana Foundation guide
//! (or SIMD / upstream PR) it is derived from.

use serde::Serialize;
use std::fmt;

/// Guide URL used as the primary source for every rule.
pub const GUIDE_URL: &str = "https://solana.com/upgrades/direct-mapping";
/// SIMD-0460 text.
pub const SIMD_0460_URL: &str =
    "https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0460-virtual-address-space-adjustments.md";
/// Anchor fix for exit-after-reassign.
pub const ANCHOR_5011_URL: &str = "https://github.com/solana-foundation/anchor/pull/5011";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }
    /// SARIF `level` for this severity.
    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low | Severity::Info => "note",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "info" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" | "med" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            _ => None,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Static description of a rule.
#[derive(Debug, Clone, Serialize)]
pub struct Rule {
    pub id: &'static str,
    pub name: &'static str,
    /// Default severity (individual findings may be raised or lowered with context).
    pub severity: Severity,
    /// What breaks under `virtual_address_space_adjustments` / direct mapping.
    pub explanation: &'static str,
    /// How to fix it.
    pub fix: &'static str,
    /// Runtime error you will see if this pattern misbehaves.
    pub runtime_error: &'static str,
    /// Source section(s).
    pub source: &'static str,
}

pub const RULES: &[Rule] = &[
    Rule {
        id: "DM001",
        name: "realloc-without-zero-init",
        severity: Severity::High,
        explanation: "AccountInfo::realloc(_, false) grows the length without writing the new bytes, so the first read of them is a read past the real end of the account and fails under virtual_address_space_adjustments.",
        fix: "Replace with AccountInfo::resize(new_len), which always zero-fills, and stay within the growth limits (10 KiB per instruction, 10 MiB per account, transaction growth cap).",
        runtime_error: "InstructionError::InvalidRealloc (\"Failed to reallocate account data\")",
        source: "https://solana.com/upgrades/direct-mapping § \"Breaking Change: Every Account Data Access Is Checked\"",
    },
    Rule {
        id: "DM002",
        name: "deprecated-realloc",
        severity: Severity::Medium,
        explanation: "AccountInfo::realloc was deprecated in solana-account-info 2.3.0 and removed in 3.0.0. The guide's checklist says to replace realloc with resize. Growth beyond the limits faults.",
        fix: "Use AccountInfo::resize(new_len) (always zero-fills). Keep growth within 10 KiB per instruction and 10 MiB per account.",
        runtime_error: "InstructionError::InvalidRealloc",
        source: "https://solana.com/upgrades/direct-mapping § \"Migration Checklist\"",
    },
    Rule {
        id: "DM003",
        name: "anchor-realloc-without-zero",
        severity: Severity::High,
        explanation: "Anchor `realloc` constraint used with Anchor < 0.32 and without `realloc::zero = true`. The guide lists this as needing a fix: grown bytes that are never written are past the account's real end, and reading them now fails.",
        fix: "Upgrade to Anchor v0.32 or later, or set `realloc::zero = true` on the constraint.",
        runtime_error: "InstructionError::InvalidRealloc",
        source: "https://solana.com/upgrades/direct-mapping § \"Migration Checklist\"",
    },
    Rule {
        id: "DM004",
        name: "cross-region-pointer-arithmetic",
        severity: Severity::High,
        explanation: "Pointer arithmetic that walks backwards from an account data pointer (e.g. data.as_ptr().sub(8) to reach the 8-byte length field) starts in the account's metadata region and ends in its data region. Accesses that span memory regions are access violations under SIMD-0460.",
        fix: "Do one access per region: read the length with data.len()/data_len() and the body via a bounds-checked slice (data.get(..n)).",
        runtime_error: "Access violation (ProgramFailedToComplete)",
        source: "https://solana.com/upgrades/direct-mapping § \"Breaking Change: Accesses Cannot Span Memory Regions\"",
    },
    Rule {
        id: "DM005",
        name: "raw-memory-copy",
        severity: Severity::Medium,
        explanation: "Raw copies (ptr::copy_nonoverlapping, ptr::copy, write_bytes, sol_memcpy_/sol_memmove_/sol_memset_/sol_memcmp_) must not cross a region boundary (account metadata, account data, instruction data, stack, heap). A single load/store/syscall that crosses regions faults.",
        fix: "Ensure each raw copy stays inside one region, or split it into one access per region. Prefer safe slice copies (copy_from_slice) on SDK-provided slices, which stay inside one region.",
        runtime_error: "Access violation (ProgramFailedToComplete)",
        source: "https://solana.com/upgrades/direct-mapping § \"Breaking Change: Accesses Cannot Span Memory Regions\"",
    },
    Rule {
        id: "DM006",
        name: "unchecked-struct-cast",
        severity: Severity::High,
        explanation: "Casting account bytes to a fixed-size struct (raw pointer cast, transmute, ptr::read/read_unaligned, slice::from_raw_parts) without checking the length first. If the account is shorter than the struct, the read goes past the end of the account data and now fails.",
        fix: "Check data_len()/data.len() >= size_of::<T>() before the cast, or use a checked API (bytemuck::try_from_bytes, data.get(..N)).",
        runtime_error: "InstructionError::AccountDataTooSmall / InvalidRealloc",
        source: "https://solana.com/upgrades/direct-mapping § \"Breaking Change: Every Account Data Access Is Checked\"",
    },
    Rule {
        id: "DM007",
        name: "unchecked-index",
        severity: Severity::Medium,
        explanation: "get_unchecked / get_unchecked_mut skip bounds checks. On account data, an index at or past data_len() is a read past the end (or an implicit resize on write), which is now checked by the runtime.",
        fix: "Use checked indexing (data.get(i)) or assert the length before the unchecked access.",
        runtime_error: "InstructionError::AccountDataTooSmall / InvalidRealloc",
        source: "https://solana.com/upgrades/direct-mapping § \"Breaking Change: Every Account Data Access Is Checked\"",
    },
    Rule {
        id: "DM008",
        name: "mutable-borrow-without-writable-or-owner-check",
        severity: Severity::Low,
        explanation: "Function borrows account data mutably but never checks is_writable or the owner. Under the new rules every write is checked against the writable flag and owner, even if the write restores the old value.",
        fix: "Only write to accounts that are writable and owned by your program. Remove writes that restore the old value; the runtime checks the write, not the final value.",
        runtime_error: "InstructionError::ReadonlyDataModified / ExternalAccountDataModified",
        source: "https://solana.com/upgrades/direct-mapping § \"Breaking Change: Every Account Data Access Is Checked\"",
    },
    Rule {
        id: "DM009",
        name: "anchor-exit-after-cpi-reassign",
        severity: Severity::High,
        explanation: "Anchor before v1.2.2 writes every mutable typed account (Account, InterfaceAccount, AccountLoader, LazyAccount, Migration, incl. Box/Option) back after the handler returns, even if a CPI reassigned it to another program. That write now fails.",
        fix: "Upgrade to Anchor v1.2.2 (fix: anchor PR #5011) and rebuild. Until then, declare accounts you reassign via CPI as UncheckedAccount/AccountInfo and check owner and type yourself.",
        runtime_error: "InstructionError::ExternalAccountDataModified",
        source: "https://solana.com/upgrades/direct-mapping § \"Migration Checklist\" ; https://github.com/solana-foundation/anchor/pull/5011",
    },
    Rule {
        id: "DM010",
        name: "anchor-version-before-fix",
        severity: Severity::Low,
        explanation: "anchor-lang dependency is older than v1.2.2, the release with the exit-after-reassign fix (and older than 0.32 if realloc constraints are affected).",
        fix: "Upgrade anchor-lang to v1.2.2 or later and rebuild.",
        runtime_error: "InstructionError::ExternalAccountDataModified (only on CPI-reassign paths)",
        source: "https://solana.com/upgrades/direct-mapping § \"Migration Checklist\"",
    },
    Rule {
        id: "DM011",
        name: "pinocchio-realloc-before-0.9",
        severity: Severity::Medium,
        explanation: "Pinocchio before v0.9 is used together with realloc. The guide says to upgrade to v0.9 or later, where realloc calls resize (which always zero-fills).",
        fix: "Upgrade pinocchio to v0.9+ (or call resize directly).",
        runtime_error: "InstructionError::InvalidRealloc",
        source: "https://solana.com/upgrades/direct-mapping § \"Migration Checklist\"",
    },
    Rule {
        id: "DM012",
        name: "stack-layout-dependence",
        severity: Severity::High,
        explanation: "SIMD-0460 removes stack frame gaps for every program (sBPFv0 included); sBPFv0 call/callx now bumps the stack pointer 4 KiB instead of 8 KiB. Absolute stack addresses, address math across frames, inline asm or overruns that used to hit a gap now read/write the neighbouring frame. This can change behavior WITHOUT an error.",
        fix: "Remove absolute stack addresses, pointer-to-integer math on stack locals, and out-of-bounds stack accesses. Test stack-heavy unsafe code on devnet and watch for unexplained compute-unit changes.",
        runtime_error: "None (silent) or Access violation",
        source: "https://solana.com/upgrades/direct-mapping § \"Breaking Change: Stack Frame Gaps Are Removed\" ; SIMD-0460",
    },
    Rule {
        id: "DM013",
        name: "serialized-input-layout-assumption",
        severity: Severity::Medium,
        explanation: "Hard-coded VM input addresses (0x400000000 / MM_INPUT_START) or use of MAX_PERMITTED_DATA_INCREASE in pointer math indicate a hand-written input deserializer. Reads into the realloc padding beyond data_len, or single accesses spanning the length field, metadata, data or instruction data regions, now fault.",
        fix: "Use the SDK/pinocchio entrypoint deserializer, or make every access stay within one region and within the account's current length.",
        runtime_error: "AccountDataTooSmall / InvalidRealloc / Access violation",
        source: "https://solana.com/upgrades/direct-mapping § \"Breaking Change: Accesses Cannot Span Memory Regions\"",
    },
    Rule {
        id: "DM014",
        name: "unsafe-code",
        severity: Severity::Info,
        explanation: "The guide's checklist: search your code for `unsafe`, raw pointer casts and realloc. Unsafe code is where account-data and region violations come from.",
        fix: "Review each unsafe block for reads past data_len, writes to read-only/foreign accounts, cross-region accesses and stack-layout assumptions. Cover it with devnet tests.",
        runtime_error: "varies",
        source: "https://solana.com/upgrades/direct-mapping § \"Migration Checklist\"",
    },
    // ---- deployed program / ELF rules ----
    Rule {
        id: "DMP001",
        name: "sbpf-v0-stack-gaps",
        severity: Severity::Medium,
        explanation: "Program is sBPFv0, the only version that still has stack frame gaps. SIMD-0460 removes them globally and lowers the call/callx frame bump from 8 KiB to 4 KiB, which can silently change stack-dependent code.",
        fix: "Audit stack-heavy unsafe code, test every instruction on devnet (both gates live there) and compare compute units.",
        runtime_error: "None (silent) or Access violation",
        source: "https://solana.com/upgrades/direct-mapping § \"Breaking Change: Stack Frame Gaps Are Removed\"",
    },
    Rule {
        id: "DMP002",
        name: "immutable-program",
        severity: Severity::Medium,
        explanation: "Program has no upgrade authority (or uses a non-upgradeable loader). If it breaks under the new rules it cannot be fixed; it needs a new program and a user migration.",
        fix: "Test every instruction on devnet now. If anything fails, plan a new deployment and user migration (check activation with `dm-scan features`).",
        runtime_error: "n/a",
        source: "https://solana.com/upgrades/direct-mapping § \"Migration Checklist\"",
    },
];

pub fn rule(id: &str) -> Option<&'static Rule> {
    RULES.iter().find(|r| r.id.eq_ignore_ascii_case(id))
}

/// Direct-mapping related feature gates listed in the guide.
#[derive(Debug, Clone, Serialize)]
pub struct FeatureGate {
    pub name: &'static str,
    pub id: &'static str,
    pub simd: &'static str,
    pub note: &'static str,
}

pub const FEATURE_GATES: &[FeatureGate] = &[
    FeatureGate {
        name: "virtual_address_space_adjustments",
        id: "7VgiehxNxu53KdxgLspGQY8myE6f7UokaWa4jsGcaSz",
        simd: "SIMD-0460",
        note: "Adds the access checks + removes stack frame gaps. This is the gate that can break programs.",
    },
    FeatureGate {
        name: "account_data_direct_mapping",
        id: "CR3dVN2Yoo95Y96kLSTaziWDAQT2MNEpiWh5cqVq2pNE",
        simd: "none",
        note: "Removes the copies. Changes how data reaches the program, not which accesses are allowed.",
    },
    FeatureGate {
        name: "syscall_parameter_address_restrictions",
        id: "EDGMC5kxFxGk4ixsNkGt8bW7QL5hDMXnbwaZvYMwNfzF",
        simd: "SIMD-0459",
        note: "CPI pointer rules (InvalidPointer). Per the guide, live on mainnet since epoch 995 (June 30, 2026); not part of this upgrade.",
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rule_ids_unique_and_lookup() {
        let mut ids: Vec<_> = RULES.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), RULES.len());
        assert!(rule("dm004").is_some());
    }
    #[test]
    fn feature_ids_are_valid_base58_pubkeys() {
        for g in FEATURE_GATES {
            let b = bs58::decode(g.id).into_vec().unwrap();
            assert_eq!(b.len(), 32, "{}", g.name);
        }
    }
}
