//! anchor-lang 1.2.2: contains the fix for the exit-after-CPI-reassign issue fixed in Anchor v1.2.2
//! (https://github.com/solana-foundation/anchor/pull/5011).
use anchor_lang::prelude::*;
use anchor_lang::system_program::{self, Assign};

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod clean_anchor {
    use super::*;

    /// Reassigns `pda` to another program through a CPI. Anchor < 1.2.2 still serializes
    /// `pda` back on exit -> ExternalAccountDataModified under the new rules.
    pub fn delegate(ctx: Context<Delegate>, new_owner: Pubkey) -> Result<()> {
        let cpi = CpiContext::new(
            ctx.accounts.system_program.to_account_info(),
            Assign { account_to_assign: ctx.accounts.pda.to_account_info() },
        );
        system_program::assign(cpi, &new_owner)?;
        Ok(())
    }

    pub fn grow(_ctx: Context<Grow>) -> Result<()> {
        Ok(())
    }
}

#[account]
pub struct State {
    pub value: u64,
}

#[derive(Accounts)]
pub struct Delegate<'info> {
    #[account(mut, seeds = [b"pda"], bump)]
    pub pda: Account<'info, State>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct Grow<'info> {
    #[account(mut, realloc = 8 + 64, realloc::payer = payer, realloc::zero = true)]
    pub state: Account<'info, State>,
    #[account(mut)]
    pub payer: Signer<'info>,
    pub system_program: Program<'info, System>,
}
