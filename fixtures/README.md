# Fixtures

Example programs used by the integration tests. They are **scan targets only**:
they are excluded from the workspace and are not meant to be compiled.

| Fixture | Expectation |
| --- | --- |
| `vulnerable-native` | Native `solana-program` code with every pattern from the guide's "Breaking Changes in Detail" section |
| `vulnerable-anchor` | anchor-lang 0.30.1, typed `mut` account + `assign` CPI (DM009), `realloc` constraint without zero (DM003), DM010 |
| `vulnerable-pinocchio` | pinocchio 0.8 + `realloc` (DM011) |
| `clean-native` | Same functionality written the way the guide recommends; must produce no low+ findings |
| `clean-anchor` | anchor-lang 1.2.2; must produce no low+ findings |
| `regex-fallback` | A file syn cannot parse; exercised by the regex engine |
