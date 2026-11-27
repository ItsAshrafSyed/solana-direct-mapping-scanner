use pinocchio::{account_info::AccountInfo, program_error::ProgramError, ProgramResult};

/// The guide: "With Pinocchio, upgrade to v0.9 or later, where realloc calls resize."
pub fn grow(account: &AccountInfo, new_len: usize) -> ProgramResult {
    if !account.is_writable() {
        return Err(ProgramError::InvalidAccountData);
    }
    account.realloc(new_len, true)?;
    Ok(())
}
