# solana-direct-mapping-scanner (`dm-scan`)

A Rust scanner, MCP server and Claude skill that flag code that may break under Solana's
**Account Data Direct Mapping** upgrade. That upgrade is the `virtual_address_space_adjustments`
gate (SIMD-0460) plus the `account_data_direct_mapping` gate.

**Experimental v0.1.0.** Findings need manual review. A clean report does not prove compatibility
or security. Test every instruction, including close, resize and CPI paths, on a local validator
and devnet. See [limitations](#limitations-read-these).

Primary source: the Solana Foundation guide <https://solana.com/upgrades/direct-mapping>
(October 2026). Every rule below cites the section of the guide it comes from. See
[`docs/RESEARCH.md`](docs/RESEARCH.md) for the verified facts and links.

> **Status check (observed 2026-11-27 IST with `dm-scan features`):** both gates are **active on
> mainnet-beta**. `virtual_address_space_adjustments` went live at slot 473472000 (epoch 1096,
> about 2026-11-25 01:35 IST) and `account_data_direct_mapping` at slot 473904000 (epoch 1097, about
> 2026-11-26 03:23 IST). The guide still says the mainnet date is "to be determined", so run
> `dm-scan features -u mainnet` yourself to see the current state.

## What direct mapping changes (short version)

Before a program runs, the validator copies every account's data into the VM, then copies it back
afterwards, and CPIs repeat this. Direct mapping removes those copies, so the program works on
account data in place. To make that safe, **every memory access is now checked**:

| If your program… | It now fails with | Guide fix |
| --- | --- | --- |
| reads past the end of an account's data | `AccountDataTooSmall` (or `InvalidRealloc` for an owned, writable account) | check `data_len()` first |
| writes to a read-only or foreign-owned account, *even if it puts the old value back* | `ReadonlyDataModified` / `ExternalAccountDataModified` | remove the write |
| resizes past the limits or uses `realloc` | `InvalidRealloc` | use `resize`; limits are 10 KiB per instruction, 10 MiB per account, plus the tx growth cap |
| makes one load, store or syscall that spans two memory regions | access violation | one access per region |
| depends on stack layout or overruns a stack frame | **often no error** (silent behavior change) | remove absolute stack addresses and out-of-bounds accesses |
| on Anchor < v1.2.2, reassigns a typed account through a CPI | `ExternalAccountDataModified` | upgrade to Anchor 1.2.2, or use `UncheckedAccount` |

## What's in the repo

```
crates/
  dm-scan-core/   library: rules, syn AST engine + regex fallback, manifest reader,
                  sBPF ELF parser, JSON-RPC client, feature-gate checker, text/JSON/SARIF output
  dm-scan/        CLI (clap): scan | program | features | rules | explain
  dm-scan-mcp/    stdio MCP server: scan_source, check_program, check_feature_status, list_rules, explain_rule
skills/direct-mapping-audit/   Claude skill (SKILL.md + prompts + remediation playbook)
fixtures/       vulnerable and clean example programs (scan targets, not compiled)
examples/       sample outputs, MCP config snippets, GitHub Action workflow
docs/RESEARCH.md   verified facts with source links
```

## Install

You need Rust 1.85 or newer. There is no `solana-sdk` dependency: RPC uses `ureq` and `serde_json`.

From the root of the extracted or cloned repository:

```bash
cargo install --locked --path crates/dm-scan        # installs `dm-scan`
cargo install --locked --path crates/dm-scan-mcp    # installs `dm-scan-mcp` (optional)
# Or build both binaries in target/release/:
cargo build --release --locked
```

The initial build needs access to crates.io unless dependencies are already cached. Source
scanning then runs offline. Deployed-program and cluster checks contact the selected RPC endpoint.

## Usage

### 1. Scan source (offline, CI-friendly)

```bash
dm-scan scan programs/my-program                     # human output, fails (exit 1) on HIGH
dm-scan scan . --fail-on medium                      # stricter gate
dm-scan scan . --format json -o dm-scan.json
dm-scan scan . --format sarif -o dm-scan.sarif       # GitHub code scanning
dm-scan scan . --min-severity info                   # include every `unsafe` block (DM014)
dm-scan scan . --anchor-version 1.2.2                # override detected dependency version
dm-scan scan . --engine regex                        # force the line-based engine
dm-scan scan . --exclude generated/ --include-tests
```

Dependency versions (`anchor-lang`, `pinocchio`, `solana-program`) come from `Cargo.lock`, which
gives exact versions. The scanner also looks in up to 4 parent directories for one. If there is no
lock file, it uses the lower bound of the `Cargo.toml` requirement.

To suppress a reviewed finding, put a comment on the same line or the line above:

```rust
// dm-scan:allow(DM005) copy stays inside the heap buffer
unsafe { core::ptr::copy_nonoverlapping(src, dst, n) }
```

### 2. Analyze a deployed program or a local `.so`

```bash
dm-scan program JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4 -u mainnet
dm-scan program <PROGRAM_ID> -u devnet --format json
dm-scan program --elf target/deploy/my_program.so --fail-on medium
```

This reports the loader (v1/v2/v3-upgradeable/v4), the programdata address, the upgrade authority,
the last deploy slot, ELF size, machine type, sBPF version (from ELF `e_flags`, the same way
`solana_sbpf::elf::get_sbpf_version` reads it), imported syscalls, and whether the breaking gate is
active on that cluster. It raises **DMP001** for sBPFv0 binaries, which are the only ones that
still have stack frame gaps. It raises **DMP002** for immutable programs, which can't be fixed in
place.

### 3. Feature-gate status on a cluster

```bash
dm-scan features -u mainnet      # or devnet / testnet / localhost / any RPC URL
dm-scan features -u devnet --format json
```

This decodes each gate's `Feature` account: active (with slot and epoch), pending, or not queued.

### 4. Rules

```bash
dm-scan rules              # table
dm-scan rules --format json
dm-scan explain DM004
```

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | no findings at or above `--fail-on` (default `high` for `scan`, `none` for `program`) |
| 1 | at least one finding at or above `--fail-on` |
| 2 | usage, I/O or RPC error |

## Rule table

All rules come from <https://solana.com/upgrades/direct-mapping>, abbreviated **G** below
(section names in quotes). Other sources: SIMD-0460 and anchor#5011.

| ID | Sev | Detects | Breaks with | Source |
| --- | --- | --- | --- | --- |
| DM001 | high | `realloc(n, false)` | `InvalidRealloc` on first read of the grown bytes | G "Every Account Data Access Is Checked" |
| DM002 | med | any `AccountInfo::realloc` (deprecated in solana-account-info 2.3.0, removed in 3.0.0) | `InvalidRealloc` | G "Migration Checklist" |
| DM003 | high/med | Anchor `realloc` constraint without `realloc::zero = true` on Anchor < 0.32 (med if version unknown) | `InvalidRealloc` | G "Migration Checklist" |
| DM004 | high | pointer walks backwards from a data pointer (`as_ptr().sub(8)`, `offset(-n)`), the guide's exact cross-region example | access violation | G "Accesses Cannot Span Memory Regions", SIMD-0460 |
| DM005 | med | `ptr::copy_nonoverlapping`/`copy`/`write_bytes`, ptr `.copy_*`, raw `sol_memcpy_`/`sol_memmove_`/`sol_memset_`/`sol_memcmp_` | access violation if it spans regions | G "Accesses Cannot Span Memory Regions" |
| DM006 | high/med | casting account bytes to a struct (`as *const T`, `transmute`, `read_unaligned`, `from_raw_parts`); high when the function has no length check | `AccountDataTooSmall` | G "Every Account Data Access Is Checked" ("A common cause…") |
| DM007 | med | `get_unchecked(_mut)` | `AccountDataTooSmall` / `InvalidRealloc` | G "Every Account Data Access Is Checked" |
| DM008 | low | mutable data borrow in a function that never checks `is_writable` or the owner | `ReadonlyDataModified` / `ExternalAccountDataModified` | G "Every Account Data Access Is Checked" |
| DM009 | high/med | Anchor < 1.2.2: mutable `Account`/`InterfaceAccount`/`AccountLoader`/`LazyAccount`/`Migration` field in the `Context<X>` of a handler that calls `assign`/`delegate`* | `ExternalAccountDataModified` | G "If you use Anchor", anchor#5011 |
| DM010 | low | `anchor-lang` older than 1.2.2 | (on CPI-reassign paths) | G "Migration Checklist" |
| DM011 | med | pinocchio < 0.9 together with `realloc` | `InvalidRealloc` | G "Migration Checklist" |
| DM012 | high | stack layout dependence: `&local as *const _ as usize`, `addr_of!(x) as usize`, `asm!`, `0x200000000`, `MM_STACK_START` | **silent** or access violation | G "Stack Frame Gaps Are Removed", SIMD-0460 |
| DM013 | med | hand-written input parsing: `0x400000000`, `MM_INPUT_START`, `MAX_PERMITTED_DATA_INCREASE` in unsafe code | `AccountDataTooSmall` / access violation | G "Accesses Cannot Span Memory Regions" + growth limits |
| DM014 | info | every `unsafe` block or fn ("Search your code for `unsafe`…") | n/a | G "Migration Checklist" |
| DMP001 | med | deployed/local ELF is sBPFv0 (stack gaps removed, call frame bump goes from 8 KiB to 4 KiB) | silent | G "Stack Frame Gaps Are Removed", SIMD-0460 |
| DMP002 | med | program is immutable (no upgrade authority, or loader v1/v2, or loader-v4 finalized) | can't be fixed in place | G "Migration Checklist" |

\* If the `assign`/`delegate` call sits in a helper outside any `Context<X>` handler, DM009 drops
to medium (or low if the Anchor version is unknown) and asks you to verify which account gets
reassigned.

## CI: GitHub Action

Copy [`examples/github-action.yml`](examples/github-action.yml) to `.github/workflows/dm-scan.yml`:

```yaml
name: direct-mapping-scan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  dm-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - name: Install dm-scan
        run: cargo install --git https://github.com/ItsAshrafSyed/solana-direct-mapping-scanner.git dm-scan --locked
      - name: Scan (SARIF)
        run: dm-scan scan programs --format sarif -o dm-scan.sarif --fail-on none
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: dm-scan.sarif
          category: dm-scan
      - name: Gate on high findings
        run: dm-scan scan programs --fail-on high
```

## Claude skill and MCP server

* **Skill:** copy `skills/direct-mapping-audit/` to `~/.claude/skills/` (Claude Code) or
  `.claude/skills/` in your project. Claude will run `dm-scan`, triage the findings with the
  remediation playbook, and propose patches. See [`skills/direct-mapping-audit/SKILL.md`](skills/direct-mapping-audit/SKILL.md).
* **MCP:** `dm-scan-mcp` is a stdio MCP server built on the scanner's core library (JSON-RPC 2.0,
  protocol `2025-06-18`). Reports can include local source snippets, which are returned to the
  connected AI assistant.

Claude Code:

```bash
claude mcp add dm-scan -- /absolute/path/to/target/release/dm-scan-mcp
```

Claude Desktop (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "dm-scan": { "command": "/absolute/path/to/target/release/dm-scan-mcp", "args": [] }
  }
}
```

Tools: `scan_source {path | code, anchor_version?, pinocchio_version?, min_severity?, format?}`,
`check_program {address | elf_path, cluster?}`, `check_feature_status {cluster?}`, `list_rules`,
`explain_rule {rule_id}`.

## Sample output

```
$ dm-scan scan fixtures/vulnerable-native
files scanned: 1  findings: 12  (high 5, medium 6, low 1, info 0)

HIGH   DM004 [cross-region-pointer-arithmetic] fixtures/vulnerable-native/src/lib.rs:29:54
       pointer `.sub(..)` walks backwards from a data pointer (e.g. into the 8-byte length field / account metadata)
       | core::ptr::copy_nonoverlapping(data.as_ptr().sub(8), header.as_mut_ptr(), 40);
       fix: Do one access per region: read the length with data.len()/data_len() and the body via a bounds-checked slice (data.get(..n)).
```

Full captures are in [`examples/sample-output/`](examples/sample-output/).

## Limitations (read these)

* **Static analysis is heuristic.** `dm-scan` flags patterns. It doesn't run your program, so it
  can't prove whether a pointer actually points at account data or whether an access really crosses
  a region. Expect some false positives (for example DM005 on a heap-only copy) and false negatives
  (for example an overrun computed at runtime). The guide's advice stands: **test every instruction
  on `solana-test-validator` and devnet**, including close, resize and CPI paths, and replay mainnet
  transactions in SVM Scope.
* Stack-layout bugs (DM012/DMP001) can be silent. A passing transaction doesn't prove a
  stack-dependent path is safe.
* Some source-level issues can't be seen statically: writing to a read-only account whose
  writability depends on the transaction, or `Box`/`Option` field detection for DM009 when type
  aliases hide the type.
* Macro bodies (`macro_rules!` and proc-macro input) are opaque to syn. Files that fail to parse are
  scanned with the less precise regex engine and listed in `regex_fallback_files`.
* ELF analysis covers metadata only (sBPF version, syscall imports). It doesn't disassemble.
* The fixtures are scan targets and are not compiled against the Solana SDK.

## License

Dual-licensed under MIT or Apache-2.0, at your option.
