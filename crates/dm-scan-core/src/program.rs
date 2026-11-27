//! Deployed-program and local ELF analysis.

use crate::elf::{self, ElfInfo};
use crate::finding::Finding;
use crate::rpc::{encode_pubkey, RpcClient};
use anyhow::{anyhow, bail, Context, Result};
use serde::Serialize;

pub const BPF_LOADER_UPGRADEABLE: &str = "BPFLoaderUpgradeab1e11111111111111111111111";
pub const BPF_LOADER_2: &str = "BPFLoader2111111111111111111111111111111111";
pub const BPF_LOADER_1: &str = "BPFLoader1111111111111111111111111111111111";
pub const LOADER_V4: &str = "LoaderV411111111111111111111111111111111111";

/// `UpgradeableLoaderState::size_of_programdata_metadata()`.
pub const PROGRAMDATA_METADATA_LEN: usize = 45;
/// `LoaderV4State::program_data_offset()` (0x30).
pub const LOADER_V4_HEADER_LEN: usize = 48;

#[derive(Debug, Clone, Serialize)]
pub struct ProgramReport {
    /// Program address or local file path.
    pub target: String,
    pub cluster: Option<String>,
    pub loader: Option<String>,
    pub loader_name: Option<&'static str>,
    pub programdata_address: Option<String>,
    pub upgrade_authority: Option<String>,
    pub upgradeable: Option<bool>,
    pub last_deployed_slot: Option<u64>,
    pub loader_v4_status: Option<&'static str>,
    pub elf: Option<ElfInfo>,
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
}

fn loader_name(owner: &str) -> Option<&'static str> {
    Some(match owner {
        BPF_LOADER_UPGRADEABLE => "bpf_loader_upgradeable (loader-v3)",
        BPF_LOADER_2 => "bpf_loader (loader-v2, non-upgradeable)",
        BPF_LOADER_1 => "bpf_loader_deprecated (loader-v1, non-upgradeable)",
        LOADER_V4 => "loader-v4",
        _ => return None,
    })
}

fn elf_findings(target: &str, e: &ElfInfo, r: &mut Vec<Finding>, notes: &mut Vec<String>) {
    if e.has_stack_frame_gaps {
        r.push(Finding::new("DMP001", None, target, "ELF e_flags=0 (sBPFv0): this binary was built for a stack with frame gaps; virtual_address_space_adjustments removes them", "elf"));
    } else {
        notes.push(format!("sBPF {}: no stack frame gaps today (removed by SIMD-0166 for v1+), so the stack change does not alter layout for this binary", e.sbpf_version));
    }
    let mem: Vec<_> = e
        .imported_symbols
        .iter()
        .filter(|s| s.starts_with("sol_mem"))
        .cloned()
        .collect();
    if !mem.is_empty() {
        notes.push(format!("imports memory syscalls {mem:?} (normal for most programs; compiler/SDK memcpy goes through them). Raw/unsafe calls must stay inside one memory region"));
    }
}

/// Analyze a local `.so`.
pub fn analyze_elf_file(path: &str) -> Result<ProgramReport> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {path}"))?;
    let e = elf::parse(&bytes)?;
    let mut findings = Vec::new();
    let mut notes = vec!["local ELF: upgrade authority / loader unknown (pass a program address with --url to check on-chain)".to_string()];
    elf_findings(path, &e, &mut findings, &mut notes);
    Ok(ProgramReport {
        target: path.into(),
        cluster: None,
        loader: None,
        loader_name: None,
        programdata_address: None,
        upgrade_authority: None,
        upgradeable: None,
        last_deployed_slot: None,
        loader_v4_status: None,
        elf: Some(e),
        findings,
        notes,
    })
}

/// Fetch a program from a cluster and analyze it.
pub fn analyze_onchain(rpc: &RpcClient, address: &str) -> Result<ProgramReport> {
    let acc = rpc
        .get_account(address)?
        .ok_or_else(|| anyhow!("account {address} not found on {}", rpc.url))?;
    let mut rep = ProgramReport {
        target: address.into(),
        cluster: Some(rpc.url.clone()),
        loader: Some(acc.owner.clone()),
        loader_name: loader_name(&acc.owner),
        programdata_address: None,
        upgrade_authority: None,
        upgradeable: None,
        last_deployed_slot: None,
        loader_v4_status: None,
        elf: None,
        findings: Vec::new(),
        notes: Vec::new(),
    };
    let elf_bytes: Vec<u8> = match acc.owner.as_str() {
        BPF_LOADER_UPGRADEABLE => {
            let tag = u32::from_le_bytes(
                acc.data
                    .get(0..4)
                    .ok_or_else(|| anyhow!("short account"))?
                    .try_into()?,
            );
            if tag == 3 {
                bail!("{address} is a ProgramData account; pass the program address instead");
            }
            if tag != 2 || acc.data.len() < 36 {
                bail!("{address} is not an upgradeable Program account (state tag {tag})");
            }
            let pda = encode_pubkey(&acc.data[4..36]);
            let pd = rpc
                .get_account(&pda)?
                .ok_or_else(|| anyhow!("programdata {pda} not found"))?;
            if pd.data.len() < PROGRAMDATA_METADATA_LEN {
                bail!("programdata {pda} too short");
            }
            rep.last_deployed_slot = Some(u64::from_le_bytes(pd.data[4..12].try_into()?));
            rep.upgrade_authority = (pd.data[12] == 1).then(|| encode_pubkey(&pd.data[13..45]));
            rep.upgradeable = Some(rep.upgrade_authority.is_some());
            rep.programdata_address = Some(pda);
            pd.data[PROGRAMDATA_METADATA_LEN..].to_vec()
        }
        LOADER_V4 => {
            if acc.data.len() < LOADER_V4_HEADER_LEN {
                bail!("loader-v4 account too short");
            }
            rep.last_deployed_slot = Some(u64::from_le_bytes(acc.data[0..8].try_into()?));
            let status = u64::from_le_bytes(acc.data[40..48].try_into()?);
            rep.loader_v4_status = Some(match status {
                0 => "retracted",
                1 => "deployed",
                2 => "finalized",
                _ => "unknown",
            });
            let finalized = status == 2;
            rep.upgradeable = Some(!finalized);
            if !finalized {
                rep.upgrade_authority = Some(encode_pubkey(&acc.data[8..40]));
            } else {
                rep.notes.push(format!(
                    "finalized; next version: {}",
                    encode_pubkey(&acc.data[8..40])
                ));
            }
            acc.data[LOADER_V4_HEADER_LEN..].to_vec()
        }
        BPF_LOADER_2 | BPF_LOADER_1 => {
            rep.upgradeable = Some(false);
            acc.data.clone()
        }
        other => bail!(
            "{address} is owned by {other}, which is not a known BPF loader (is it a program?)"
        ),
    };
    if !acc.executable {
        rep.notes.push("account is not marked executable".into());
    }
    if rep.upgradeable == Some(false) {
        rep.findings.push(Finding::new("DMP002", None, address, "program cannot be upgraded: a violation can only be fixed by a new deployment + user migration", "rpc"));
    }
    if let Ok(fr) = crate::features::check(rpc) {
        let g = &fr.gates[0];
        rep.notes.push(match &g.status {
            crate::features::GateState::Active { slot, epoch } => format!(
                "virtual_address_space_adjustments is ACTIVE on this cluster (slot {slot}{}): violations fail now",
                epoch.map(|e| format!(", epoch {e}")).unwrap_or_default()
            ),
            other => format!("virtual_address_space_adjustments on this cluster: {other:?}"),
        });
    }
    match elf::parse(&elf_bytes) {
        Ok(e) => {
            let mut notes = Vec::new();
            elf_findings(address, &e, &mut rep.findings, &mut notes);
            rep.notes.extend(notes);
            rep.elf = Some(e);
        }
        Err(e) => rep.notes.push(format!("could not parse ELF: {e}")),
    }
    Ok(rep)
}
