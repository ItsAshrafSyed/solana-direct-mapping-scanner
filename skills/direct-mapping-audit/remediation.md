# Remediation playbook

Source: https://solana.com/upgrades/direct-mapping unless noted.

| Rule | Fix recipe |
| --- | --- |
| DM001 / DM002 `realloc` | `account.resize(new_len)?;` (always zero-fills). Keep growth ≤ 10 KiB per instruction, ≤ 10 MiB per account. |
| DM003 Anchor `realloc` constraint | Upgrade `anchor-lang` to ≥ 0.32, or add `realloc::zero = true`. |
| DM004 backwards pointer | Read the length with `data.len()` and the body with `data.get(..n)`, one access per region (see below). |
| DM005 raw copy | Make sure `src..src+n` and `dst..dst+n` each stay inside one region. Split metadata, data and ix-data copies. Prefer `copy_from_slice` on SDK slices. |
| DM006 struct cast | `let bytes = data.get(..size_of::<T>()).ok_or(ProgramError::AccountDataTooSmall)?;` then `bytemuck::try_from_bytes`. |
| DM007 unchecked index | `data.get(i).ok_or(ProgramError::AccountDataTooSmall)?`. |
| DM008 write without checks | Check `is_writable` and `owner == program_id` before writing. Delete write-then-restore code: "the runtime checks the write, not the final value". |
| DM009 / DM010 Anchor exit write | Upgrade to Anchor v1.2.2 (anchor#5011). Until then, declare the reassigned account as `UncheckedAccount<'info>` / `AccountInfo<'info>` and check owner and discriminator by hand. |
| DM011 pinocchio | Upgrade to pinocchio ≥ 0.9 (realloc calls resize), or call `resize`. |
| DM012 stack layout | Remove absolute stack addresses, pointer↔integer math on locals, cross-frame address math, out-of-bounds stack accesses and `asm!` that assumes frame size. Test on devnet and compare CUs. |
| DM013 input layout | Use the SDK or pinocchio entrypoint. Never read the realloc padding past `data_len`. Never read the length field and the data in one access. |
| DMP001 sBPFv0 | Audit stack-heavy unsafe code. Rebuilding with a newer toolchain or sBPF version doesn't replace testing. |
| DMP002 immutable | If tests fail, you need a new program and a user migration. |

## The guide's cross-region example

```rust
// Before: access violation once the gate is active.
let data = account.try_borrow_data()?;
let mut header = [0u8; 40];
unsafe { core::ptr::copy_nonoverlapping(data.as_ptr().sub(8), header.as_mut_ptr(), 40); }

// After: one access per region.
let data = account.try_borrow_data()?;
let body = data.get(..32).ok_or(ProgramError::AccountDataTooSmall)?;
let mut header = [0u8; 40];
header[..8].copy_from_slice(&(data.len() as u64).to_le_bytes());
header[8..].copy_from_slice(body);
```

## Fixes that do NOT work (guide)
- Catching the error in a calling program: the error aborts the transaction.
- Restoring the old bytes after a write: the write itself is checked.

## Test harness snippets (guide)

```bash
solana-test-validator                       # both gates ON (default)
solana-test-validator --reset --deactivate-feature 7VgiehxNxu53KdxgLspGQY8myE6f7UokaWa4jsGcaSz CR3dVN2Yoo95Y96kLSTaziWDAQT2MNEpiWh5cqVq2pNE   # both OFF
surfpool start --feature 7VgiehxNxu53KdxgLspGQY8myE6f7UokaWa4jsGcaSz --feature CR3dVN2Yoo95Y96kLSTaziWDAQT2MNEpiWh5cqVq2pNE
```

```rust
// LiteSVM: set the feature set before adding builtins.
use agave_feature_set::{account_data_direct_mapping, virtual_address_space_adjustments};
let mut features = litesvm::LiteSVM::mainnet_feature_set();
features.activate(&virtual_address_space_adjustments::id(), 0);
features.activate(&account_data_direct_mapping::id(), 0);
let svm = litesvm::LiteSVM::default().with_feature_set(features).with_builtins().with_sysvars()
    .with_feature_accounts().with_default_programs();

// Mollusk: rebuild the program cache after changing gates.
let mut mollusk = mollusk_svm::Mollusk::default();
mollusk.feature_set.virtual_address_space_adjustments = false; // to emulate the old rules
mollusk.feature_set.account_data_direct_mapping = false;
mollusk.program_cache = mollusk_svm::program::ProgramCache::new(&mollusk.feature_set, &mollusk.compute_budget, false);
```
