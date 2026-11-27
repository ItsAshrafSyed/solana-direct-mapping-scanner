//! The same functionality as `vulnerable-native`, written the way the guide recommends.
use bytemuck::{Pod, Zeroable};
use solana_program::{
    account_info::AccountInfo, entrypoint::ProgramResult, program_error::ProgramError, pubkey::Pubkey,
};

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
pub struct Vault {
    pub authority: [u8; 32],
    pub amount: u64,
}

/// Check the length first (bytemuck::try_from_bytes does it for us).
pub fn read_vault(account: &AccountInfo) -> Result<u64, ProgramError> {
    let data = account.try_borrow_data()?;
    let bytes = data.get(..core::mem::size_of::<Vault>()).ok_or(ProgramError::AccountDataTooSmall)?;
    let vault: &Vault = bytemuck::try_from_bytes(bytes).map_err(|_| ProgramError::InvalidAccountData)?;
    Ok(vault.amount)
}

/// Guide "After" example: one access per region.
pub fn read_header(account: &AccountInfo) -> Result<[u8; 40], ProgramError> {
    let data = account.try_borrow_data()?;
    let body = data.get(..32).ok_or(ProgramError::AccountDataTooSmall)?;
    let mut header = [0u8; 40];
    header[..8].copy_from_slice(&(data.len() as u64).to_le_bytes());
    header[8..].copy_from_slice(body);
    Ok(header)
}

/// resize always zero-fills.
pub fn grow(account: &AccountInfo, program_id: &Pubkey, new_len: usize) -> ProgramResult {
    if !account.is_writable || account.owner != program_id {
        return Err(ProgramError::InvalidAccountData);
    }
    account.resize(new_len)?;
    Ok(())
}

/// Only write when needed, to writable accounts we own.
pub fn set_flag(account: &AccountInfo, program_id: &Pubkey, flag: u8) -> ProgramResult {
    if !account.is_writable || account.owner != program_id {
        return Err(ProgramError::InvalidAccountData);
    }
    let mut data = account.try_borrow_mut_data()?;
    let slot = data.get_mut(0).ok_or(ProgramError::AccountDataTooSmall)?;
    if *slot != flag {
        *slot = flag;
    }
    Ok(())
}

pub fn peek(account: &AccountInfo, i: usize) -> Option<u8> {
    account.try_borrow_data().ok()?.get(i).copied()
}
