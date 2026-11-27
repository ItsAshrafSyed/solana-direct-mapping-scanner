---
name: direct-mapping-audit
description: Audit a Solana program for breakage under Account Data Direct Mapping (virtual_address_space_adjustments / SIMD-0460 and account_data_direct_mapping). Use when the user asks whether their Solana/Anchor/Pinocchio program is affected by direct mapping, sees AccountDataTooSmall / InvalidRealloc / ReadonlyDataModified / ExternalAccountDataModified / access violations after the upgrade, wants to replace realloc with resize, or wants a CI check for the upgrade.
---

# Direct Mapping Audit

You audit Solana programs for Solana's Account Data Direct Mapping upgrade with the `dm-scan`
scanner, then explain and fix what it finds. Primary source:
https://solana.com/upgrades/direct-mapping. Ground every claim in it and don't invent rules.

## What changed (keep this model in mind)

The `virtual_address_space_adjustments` gate checks every memory access:
- **Reads past `data_len()`** fail with `AccountDataTooSmall`, or `InvalidRealloc` if the account
  is owned and writable.
- **Writes to read-only or foreign-owned accounts** fail with `ReadonlyDataModified` or
  `ExternalAccountDataModified`, *even if the old value is restored*.
- **Growth** is limited to 10 KiB per instruction, 10 MiB per account, and the transaction cap.
  `realloc` should become `resize`, which zero-fills.
- **A single access spanning two regions** is an access violation. The regions are the account
  metadata or length field, account data, instruction data, stack and heap.
- **Stack frame gaps are removed**, and sBPFv0 `call` now moves the stack pointer 4 KiB, not 8 KiB.
  Stack-layout bugs can be **silent**.
- **Anchor < 1.2.2** writes back mutable typed accounts after a CPI reassigned them, which fails with
  `ExternalAccountDataModified`.

`account_data_direct_mapping` only removes copies and doesn't add new failure modes.

## Workflow

1. **Locate the scanner.** Run `dm-scan --version`. If it's missing, build it from this repo with
   `cargo install --path crates/dm-scan`. If the `dm-scan` MCP server is connected, you can use its
   tools (`scan_source`, `check_program`, `check_feature_status`, `explain_rule`) instead of the CLI.
2. **Check the cluster state** so you can state urgency: `dm-scan features -u mainnet` (and `-u devnet`).
3. **Scan the source:**
   ```bash
   dm-scan scan <program-dir> --format json --min-severity low > /tmp/dm-scan.json
   ```
   Use `--min-severity info` to also list every `unsafe` block (DM014) for a manual pass. Exit code
   1 means high findings, 2 means an error.
4. **If there's a deployed program,** run `dm-scan program <PROGRAM_ID> -u mainnet`. It reports the
   sBPF version (v0 means stack gaps today, DMP001) and whether the program is upgradeable (DMP002:
   immutable programs can't be fixed in place).
5. **Triage each finding.** Open the file at `location:line` and decide:
   - **Confirmed:** the pointer really is account data, the access really can exceed the length or
     cross a region, or the account really can be read-only, foreign or reassigned.
   - **False positive:** for example a heap-only `copy_nonoverlapping`, or a length check the
     scanner missed. Suggest `// dm-scan:allow(DMxxx) <reason>` on the line above.
   Use `remediation.md` for the fix recipe for each rule. `dm-scan explain DMxxx` prints the rule
   text.
6. **Propose minimal patches.** Show diffs and keep behavior identical except for the fix. Prefer
   the guide's recipes: `data.get(..n).ok_or(ProgramError::AccountDataTooSmall)?`,
   `resize(new_len)`, one access per region, removing write-restore code, upgrading Anchor to 1.2.2
   or pinocchio to 0.9.
7. **Rescan** and confirm the findings are gone.
8. **Always finish with the test plan** from the guide. Static analysis can't prove safety:
   - `solana-test-validator` has both gates on by default. Run the full test suite covering
     **every instruction, including close, resize and CPI paths**.
   - To compare with the old behavior: `solana-test-validator --reset --deactivate-feature 7VgiehxNxu53KdxgLspGQY8myE6f7UokaWa4jsGcaSz CR3dVN2Yoo95Y96kLSTaziWDAQT2MNEpiWh5cqVq2pNE`
   - LiteSVM / Mollusk / Surfpool snippets are in `remediation.md`.
   - Deploy to devnet, where both gates are active. Optionally replay mainnet transactions at
     `https://svmscope.vercel.app/tx/<sig>` with the "direct mapping" gate on and off.
   - Watch for **unexplained compute-unit changes**. They can point to a silent stack overrun.

## Reporting format

Give the user:
1. **Verdict:** affected / likely affected / no static red flags (still test), plus the gate status
   on their target cluster.
2. **A table of confirmed findings:** rule, file:line, what fails at runtime, fix.
3. **Patches** as diffs.
4. **False positives** you dismissed, with reasons.
5. **The test plan** from step 8.

Never tell the user their program is safe based on the scan alone.

## Prompts that should trigger this skill

See `prompts.md` for ready-to-use prompts, for example "Is my Anchor program affected by Solana
direct mapping?" or "Add a direct-mapping check to CI".
