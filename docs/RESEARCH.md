# Research notes: verified facts and sources

Everything the rules rely on, with where it was verified. Retrieved 2026-11-27 (IST).

## Primary: Solana Foundation guide

<https://solana.com/upgrades/direct-mapping>, "Account Data Direct Mapping", October 2026, Solana Foundation.

Verified statements:

1. **Two gates.** `virtual_address_space_adjustments` (`7VgiehxNxu53KdxgLspGQY8myE6f7UokaWa4jsGcaSz`)
   "adds the checks. This is the gate that can break programs." `account_data_direct_mapping`
   (`CR3dVN2Yoo95Y96kLSTaziWDAQT2MNEpiWh5cqVq2pNE`) "removes the copies. It changes how data reaches
   the program, not which accesses are allowed." Proposal: SIMD-0460, split from SIMD-0219.
   `account_data_direct_mapping` has no SIMD of its own.
2. **Third gate, already live:** `syscall_parameter_address_restrictions`
   (`EDGMC5kxFxGk4ixsNkGt8bW7QL5hDMXnbwaZvYMwNfzF`, SIMD-0459), CPI pointer rules (`InvalidPointer`),
   "live on mainnet since June 30, 2026" (epoch 995) and not part of this upgrade.
3. **Guide's activation status:** mainnet "to be determined". Live on devnet (epochs 1073/1074, May
   2026) and testnet (epochs 957/958).
4. **Breaking changes (all from `virtual_address_space_adjustments`):** reads past the end of
   account data; writes to read-only or foreign-owned accounts "even if it restores the old value";
   resizing past the limits or with `realloc`; accesses across a region boundary; stack-layout
   dependence and stack frame overruns, which "can fail silently".
5. **Error table.** Read past end of a read-only or foreign account gives `AccountDataTooSmall`.
   Read past end of an owned, writable account gives `InvalidRealloc`. Write to a non-writable
   account gives `ReadonlyDataModified`. Write to a non-owned account gives
   `ExternalAccountDataModified`. A write past max size or growth limits gives `InvalidRealloc`.
   Outside any account, you get an access violation (`ProgramFailedToComplete`).
6. **Growth limits:** a write past the end of an owned, writable account is treated as a resize
   (zero-extended) within "10 KiB per instruction, 10 MiB per account, and the transaction's total
   growth cap".
7. **"A common cause: a program casts account bytes to a fixed-size struct and the account is
   shorter than the struct."** This is the basis for DM006.
8. **Restoring old bytes doesn't help:** "the runtime checks the write, not the final value". This
   is the basis for DM008.
9. **`AccountInfo::realloc`** was deprecated in solana-account-info 2.3.0 and removed in 3.0.0. With
   `zero_init = false`, the first read of the new bytes fails with `InvalidRealloc`. Use `resize`,
   which always zero-fills. This is the basis for DM001 and DM002.
10. **Anchor `realloc` constraint:** upgrade to v0.32+ or set `realloc::zero = true`. **Pinocchio:**
    upgrade to v0.9+, where `realloc` calls `resize`. This is the basis for DM003 and DM011.
11. **Regions:** read-only data, stack, heap, and in the input area each account's metadata, each
    account's data and the instruction data. "The serialized input places each account's 8-byte
    length field directly before its data." The guide's example
    `copy_nonoverlapping(data.as_ptr().sub(8), …, 40)` is an access violation. "Slices from the SDK
    stay inside one region." This is the basis for DM004, DM005 and DM013.
12. **Stack:** gaps are removed for every program, including sBPFv0. The stack becomes one
    contiguous range at lower addresses. On sBPFv0, `call`/`callx` moves the stack pointer 4 KiB
    instead of 8 KiB, the same as sBPFv3. Total stack size doesn't change. Absolute stack addresses,
    address math across frames, and out-of-bounds accesses can silently read or write the
    neighboring frame. Anza's replay found one program that used fewer CUs with the gate on, which
    suggests an OOB stack access. This is the basis for DM012 and DMP001.
13. **Anchor:** before v1.2.2, Anchor writes every mutable typed account (`Account`,
    `InterfaceAccount`, `AccountLoader`, `LazyAccount`, `Migration`, including inside `Box`/`Option`)
    back after the handler, even if a CPI reassigned it. That write gives
    `ExternalAccountDataModified`. The fix (#5011) ships in v1.2.2. The workaround is
    `UncheckedAccount`/`AccountInfo` plus manual owner and type checks. This is the basis for DM009
    and DM010.
14. **Checklist:** "Search your code for `unsafe`, raw pointer casts, and `realloc`." "Immutable
    programs cannot be fixed, so they need a new program and a user migration." This is the basis
    for DM014 and DMP002.
15. **Testing:** `solana-test-validator` enables every gate by default. To compare with the old
    behavior, use `--reset --deactivate-feature <both ids>`. The guide also gives LiteSVM, Mollusk
    and Surfpool snippets, and covers replaying a transaction in SVM Scope
    (`https://svmscope.vercel.app/tx/<sig>`).
16. **SIMD-0166** (dynamic stack frames) removed stack gaps for sBPFv1+, so only v0 still has them.

## SIMD-0460: Virtual Address Space Adjustments

<https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0460-virtual-address-space-adjustments.md>
(status: Review, feature: TBD, supersedes 0219).

* Accesses spanning memory-mapping regions are access violations, for both programs and syscalls.
  Multi-region accesses (for example `memcpy` syscalls) must be split by the user.
* Owned and writable account accesses must stay within the max account length and the transaction's
  growth budget (otherwise `InvalidRealloc`). Inside those limits, the account is zero-extended.
* Reads must stay within the current length (otherwise `AccountDataTooSmall`). Writes require the
  account to be writable (otherwise `ReadonlyDataModified`) and owned (otherwise
  `ExternalAccountDataModified`).
* Stack frame gaps are deactivated globally. The SBPFv0 `call`/`callx` frame bump drops from 8 KiB
  to 4 KiB.

## Anchor PR #5011

<https://github.com/solana-foundation/anchor/pull/5011>, "lang: skip exit re-serialization when the
account is no longer owned by the program", merged 2026-09-16. Before the fix, the generated `exit`
gates on the compile-time owner, not the current owner. After a CPI reassign, the account region is
read-only and the store fails with `ExternalAccountDataModified`. The PR notes that programs that
delegate a PDA to another program in the same instruction hit this in production replay. That's why
DM009 also matches `delegate`/`delegate_account` calls.

## On-chain layouts used by `dm-scan program` / `features`

* **sBPF version:** ELF header `e_flags` (offset 48): 0 = V0, 1 = V1, 2 = V2, 3 = V3, 4 = V4, any
  other value is Reserved. `stack_frame_gaps()` is true only for V0. Source:
  `anza-xyz/sbpf` `src/elf.rs::get_sbpf_version` and `src/program.rs`.
* **Loader-v3:** a `Program` account is a u32 tag (2) plus the programdata pubkey (36 bytes total).
  `ProgramData` metadata is 45 bytes (u32 tag 3, u64 slot, `Option<Pubkey>` authority). Source:
  `anza-xyz/solana-sdk` `loader-v3-interface/src/state.rs`
  (`size_of_programdata_metadata() == 45`).
* **Loader-v4:** `LoaderV4State { slot: u64, authority_address_or_next_version: Pubkey, status: u64 }`.
  Program data offset is 0x30. Status values are Retracted, Deployed and Finalized. Source:
  `solana-loader-v4-interface` 3.1.0 `src/state.rs`.
* **Feature account:** bincode `Feature { activated_at: Option<u64> }`, owned by
  `Feature111111111111111111111111111111111111`. Source: `solana-sdk`
  `feature-gate-interface/src/state.rs`.

## Live observation (not from the guide)

`dm-scan features` on 2026-11-27 ~19:58 IST:

| Cluster | virtual_address_space_adjustments | account_data_direct_mapping | syscall_parameter_address_restrictions |
| --- | --- | --- | --- |
| mainnet-beta | **active**, slot 473472000, epoch 1096 (block time 2026-11-25 01:35 IST) | **active**, slot 473904000, epoch 1097 (2026-11-26 03:23 IST) | active, epoch 995 |
| devnet | active, epoch 1073 | active, epoch 1074 | active, epoch 1070 |

The devnet epochs (1073/1074) match the guide exactly, which confirms the decoder. The mainnet result
is newer than the guide's "to be determined".
