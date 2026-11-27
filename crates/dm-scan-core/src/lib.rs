//! # dm-scan-core
//!
//! Static and on-chain checks for Solana's Account Data Direct Mapping upgrade
//! (`virtual_address_space_adjustments`, SIMD-0460, and `account_data_direct_mapping`).
//!
//! Source: <https://solana.com/upgrades/direct-mapping>
//!
//! ```no_run
//! use dm_scan_core::source::{scan_paths, ScanOptions};
//! let report = scan_paths(&["programs/my-program".into()], &ScanOptions::default()).unwrap();
//! for f in &report.findings { println!("{} {} {}:{:?}", f.rule_id, f.severity, f.location, f.line); }
//! ```

pub mod elf;
pub mod features;
pub mod finding;
pub mod program;
pub mod report;
pub mod rpc;
pub mod rules;
pub mod source;

pub use finding::{Finding, Report};
pub use rules::{Rule, Severity, FEATURE_GATES, RULES};
