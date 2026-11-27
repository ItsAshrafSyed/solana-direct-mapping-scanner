# Contributing (lite)

## Layout

* `crates/dm-scan-core/src/rules.rs`: the rule catalog (ID, name, severity, explanation, fix,
  runtime error, source). **Every rule must cite a source**: the guide section, a SIMD, or an
  upstream PR.
* `crates/dm-scan-core/src/source/ast.rs`: syn visitor (the main engine).
* `crates/dm-scan-core/src/source/regex_fallback.rs`: line-based patterns for unparseable files.
* `crates/dm-scan-core/src/source/mod.rs`: file walking, suppressions, and cross-file rules that need
  dependency versions (`finish()`).
* `crates/dm-scan-core/src/{elf,program,features,rpc}.rs`: deployed-program checks.

## Adding a rule

1. Add a `Rule { id: "DM0NN", … }` entry to `RULES`, with a source link.
2. Detect it:
   * single-expression patterns go in the matching `visit_*` method in `ast.rs` and call
     `self.push("DM0NN", severity_override, span, message)`;
   * patterns that need dependency versions or other files: collect facts in `FileFacts` and emit
     the finding in `finish()`.
3. Add a regex pattern to `regex_fallback.rs` if the pattern can be spotted on a single line.
4. Tests:
   * a unit test in `source/tests.rs` (positive **and** negative);
   * if it's user-visible, add the pattern to `fixtures/vulnerable-*` and assert it in
     `crates/dm-scan/tests/cli.rs`. `clean-*` fixtures must stay finding-free at `--fail-on low`.
5. Update the rule table in `README.md` and the remediation table in
   `skills/direct-mapping-audit/remediation.md`.
6. Run `cargo fmt`, `cargo test` and `cargo build --release`.

## Severity guidance

* **high**: the guide says this fails (or silently misbehaves), and the pattern is specific.
* **medium**: fails only under some inputs or layouts (region crossing, unchecked index).
* **low**: hygiene that correlates with the failure (missing writable/owner check, old Anchor).
* **info**: review pointers (every `unsafe`).

## Releasing

Run the checks used by CI from the repository root:

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
./target/release/dm-scan scan fixtures/clean-native fixtures/clean-anchor --fail-on low
status=0
./target/release/dm-scan scan fixtures/vulnerable-native --fail-on high || status=$?
test "$status" -eq 1
```

The clean fixtures must exit 0. The vulnerable fixture must exit 1; exit 2 indicates an error,
not a detected vulnerability. Dependency-download failures leave the checks unverified.

Publish to <https://github.com/ItsAshrafSyed/solana-direct-mapping-scanner>. Keep the experimental
status and analysis limitations visible. Test findings against real program source before
claiming accuracy beyond the bundled fixtures.

Bump `workspace.package.version`, then tag `vX.Y.Z`. Users install with
`cargo install --git … dm-scan --tag vX.Y.Z`.
