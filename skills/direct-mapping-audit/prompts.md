# Prompts

Copy and paste these into Claude (Code or Desktop, with the skill or MCP server installed).

## Audit
- "Audit `programs/vault` for Solana direct mapping (SIMD-0460) breakage. Run dm-scan, triage
  every finding, and give me patches plus a devnet test plan."
- "Is my Anchor program affected by the direct mapping upgrade? We reassign a PDA to the delegation
  program inside one instruction."
- "We get `Program failed: account data too small for instruction` since the upgrade. Find the
  cause in this repo."
- "Replace every `realloc` in this codebase with `resize` and check that we stay within the 10 KiB
  per-instruction growth limit."

## Deployed programs
- "Check program `<PROGRAM_ID>` on mainnet: loader, upgrade authority, sBPF version, and whether
  the direct mapping gates are active there."
- "Which of these program IDs are immutable and sBPFv0? `<id1> <id2> …`"

## CI
- "Add a GitHub Action that runs dm-scan, uploads SARIF to code scanning, and fails the PR on high
  findings."

## Explain
- "Explain DM004 with the guide's example and show the safe version."
- "Why does restoring the old bytes after a write still fail under direct mapping?"

## MCP tool-call sketches
- `scan_source {"path": "/abs/path/programs/vault", "min_severity": "low"}`
- `scan_source {"code": "<paste a function>", "anchor_version": "0.30.1"}`
- `check_program {"address": "<PROGRAM_ID>", "cluster": "mainnet"}`
- `check_feature_status {"cluster": "devnet"}`
