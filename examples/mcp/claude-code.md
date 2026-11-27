# Claude Code setup

```bash
cargo build --release
claude mcp add dm-scan -- "$PWD/target/release/dm-scan-mcp"     # MCP server
mkdir -p ~/.claude/skills && cp -r skills/direct-mapping-audit ~/.claude/skills/   # skill
```

Project-scoped alternative: commit `.mcp.json` at your repo root:

```json
{ "mcpServers": { "dm-scan": { "command": "dm-scan-mcp", "args": [] } } }
```

(Requires `cargo install --path crates/dm-scan-mcp` so `dm-scan-mcp` is on PATH.)

Smoke test without Claude:

```bash
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"check_feature_status","arguments":{"cluster":"devnet"}}}' \
  | target/release/dm-scan-mcp
```
