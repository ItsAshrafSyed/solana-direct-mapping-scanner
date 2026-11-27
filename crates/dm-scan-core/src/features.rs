//! Feature-gate activation status for the direct-mapping gates.

use crate::rpc::{Account, RpcClient};
use crate::rules::{FeatureGate, FEATURE_GATES};
use anyhow::Result;
use serde::Serialize;

pub const FEATURE_PROGRAM_ID: &str = "Feature111111111111111111111111111111111111";

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum GateState {
    /// Feature account exists and `activated_at` is set.
    Active { slot: u64, epoch: Option<u64> },
    /// Feature account exists but `activated_at` is None: queued for activation at the next epoch boundary.
    Pending,
    /// No feature account on this cluster: not queued.
    NotQueued,
    /// Account exists but is not owned by the Feature program / undecodable.
    Unknown { reason: String },
}

#[derive(Debug, Clone, Serialize)]
pub struct GateStatus {
    pub gate: FeatureGate,
    pub status: GateState,
}

#[derive(Debug, Clone, Serialize)]
pub struct FeatureReport {
    pub cluster: String,
    pub current_slot: Option<u64>,
    pub current_epoch: Option<u64>,
    pub gates: Vec<GateStatus>,
    /// True if `virtual_address_space_adjustments` (the breaking gate) is active.
    pub breaking_rules_active: bool,
}

/// Decode a bincode `Feature { activated_at: Option<u64> }`.
pub fn decode_feature(acc: &Account) -> GateState {
    if acc.owner != FEATURE_PROGRAM_ID {
        return GateState::Unknown {
            reason: format!("owner is {}, expected {FEATURE_PROGRAM_ID}", acc.owner),
        };
    }
    match acc.data.first() {
        Some(0) => GateState::Pending,
        Some(1) if acc.data.len() >= 9 => GateState::Active {
            slot: u64::from_le_bytes(acc.data[1..9].try_into().unwrap()),
            epoch: None,
        },
        _ => GateState::Unknown {
            reason: "undecodable feature account data".into(),
        },
    }
}

fn epoch_of(slot: u64, sched: &serde_json::Value) -> Option<u64> {
    let spe = sched["slotsPerEpoch"].as_u64()?;
    let first_normal_slot = sched["firstNormalSlot"].as_u64()?;
    let first_normal_epoch = sched["firstNormalEpoch"].as_u64()?;
    if slot < first_normal_slot || spe == 0 {
        return None;
    }
    Some(first_normal_epoch + (slot - first_normal_slot) / spe)
}

pub fn check(rpc: &RpcClient) -> Result<FeatureReport> {
    let ids: Vec<&str> = FEATURE_GATES.iter().map(|g| g.id).collect();
    let accounts = rpc.get_multiple_accounts(&ids)?;
    let info = rpc.get_epoch_info().ok();
    let sched = rpc.get_epoch_schedule().ok();
    let mut gates = Vec::new();
    for (g, acc) in FEATURE_GATES.iter().zip(accounts) {
        let mut status = match acc {
            None => GateState::NotQueued,
            Some(a) => decode_feature(&a),
        };
        if let (GateState::Active { slot, epoch }, Some(s)) = (&mut status, &sched) {
            *epoch = epoch_of(*slot, s);
        }
        gates.push(GateStatus {
            gate: g.clone(),
            status,
        });
    }
    let breaking_rules_active = matches!(gates[0].status, GateState::Active { .. });
    Ok(FeatureReport {
        cluster: rpc.url.clone(),
        current_slot: info.as_ref().and_then(|i| i["absoluteSlot"].as_u64()),
        current_epoch: info.as_ref().and_then(|i| i["epoch"].as_u64()),
        gates,
        breaking_rules_active,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn acc(data: Vec<u8>, owner: &str) -> Account {
        Account {
            lamports: 1,
            owner: owner.into(),
            executable: false,
            data,
        }
    }
    #[test]
    fn decode() {
        let mut d = vec![1u8];
        d.extend_from_slice(&123u64.to_le_bytes());
        assert_eq!(
            decode_feature(&acc(d, FEATURE_PROGRAM_ID)),
            GateState::Active {
                slot: 123,
                epoch: None
            }
        );
        assert_eq!(
            decode_feature(&acc(vec![0; 9], FEATURE_PROGRAM_ID)),
            GateState::Pending
        );
        assert!(matches!(
            decode_feature(&acc(vec![0; 9], "11111111111111111111111111111111")),
            GateState::Unknown { .. }
        ));
    }
    #[test]
    fn epoch_math() {
        let s = serde_json::json!({"slotsPerEpoch": 432000, "firstNormalSlot": 0, "firstNormalEpoch": 0});
        assert_eq!(epoch_of(432000 * 5 + 7, &s), Some(5));
    }
}
