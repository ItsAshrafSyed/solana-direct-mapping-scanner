//! Deliberately broken under virtual_address_space_adjustments (SIMD-0460).
//! Each function mirrors a case from https://solana.com/upgrades/direct-mapping
use solana_program::{
    account_info::AccountInfo, entrypoint::ProgramResult, entrypoint::MAX_PERMITTED_DATA_INCREASE,
    program_error::ProgramError, pubkey::Pubkey,
};

#[repr(C)]
pub struct Vault {
    pub authority: [u8; 32],
    pub amount: u64,
    pub bump: u8,
}

/// Guide: "a program casts account bytes to a fixed-size struct and the account is
/// shorter than the struct" -> AccountDataTooSmall.
pub fn read_vault(account: &AccountInfo) -> Result<u64, ProgramError> {
    let data = account.try_borrow_data()?;
    let vault = unsafe { &*(data.as_ptr() as *const Vault) };
    Ok(vault.amount)
}

/// Guide "Accesses Cannot Span Memory Regions" example, verbatim pattern:
/// one copy that starts in the account's metadata (length field) and ends in its data.
pub fn read_header(account: &AccountInfo) -> Result<[u8; 40], ProgramError> {
    let data = account.try_borrow_data()?;
    let mut header = [0u8; 40];
    unsafe {
        core::ptr::copy_nonoverlapping(data.as_ptr().sub(8), header.as_mut_ptr(), 40);
    }
    Ok(header)
}

/// realloc(_, false): grows the length without writing the new bytes -> InvalidRealloc on first read.
pub fn grow(account: &AccountInfo, new_len: usize) -> ProgramResult {
    account.realloc(new_len, false)?;
    let data = account.try_borrow_data()?;
    let _last = data[new_len - 1];
    Ok(())
}

/// Deprecated realloc (removed in solana-account-info 3.0.0).
pub fn grow_zeroed(account: &AccountInfo, new_len: usize) -> ProgramResult {
    account.realloc(new_len, true)
}

/// "Restoring the old bytes after a write fails because the runtime checks the write,
/// not the final value." No writable / owner check either.
pub fn touch_and_restore(account: &AccountInfo) -> ProgramResult {
    let mut data = account.try_borrow_mut_data()?;
    let old = data[0];
    data[0] = old.wrapping_add(1);
    data[0] = old;
    Ok(())
}

/// Unchecked index past data_len.
pub fn peek(account: &AccountInfo, i: usize) -> u8 {
    let data = account.data.borrow();
    unsafe { *data.get_unchecked(i) }
}

/// Hand-written input parsing that peeks into realloc padding.
pub unsafe fn peek_padding(data_ptr: *const u8, data_len: usize) -> u8 {
    *data_ptr.add(data_len + MAX_PERMITTED_DATA_INCREASE - 1)
}

/// Absolute stack / input addresses: silently wrong once stack gaps are removed.
pub fn stack_math() -> u64 {
    let local = [0u8; 64];
    let addr = &local as *const [u8; 64] as usize;
    let input_start: u64 = 0x400000000;
    (addr as u64).wrapping_sub(0x200000000) ^ input_start
}

/// Raw memory syscall that may cross from account data into the next region.
pub fn raw_copy(dst: *mut u8, src: *const u8, n: u64) {
    extern "C" {
        fn sol_memcpy_(dst: *mut u8, src: *const u8, n: u64);
    }
    unsafe { sol_memcpy_(dst, src, n) }
}

pub fn process(_program_id: &Pubkey, accounts: &[AccountInfo], _ix: &[u8]) -> ProgramResult {
    read_vault(&accounts[0])?;
    Ok(())
}
