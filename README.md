# Cicada v0.4.0

[![Cicada MCP server](https://glama.ai/mcp/servers/feamine709-byte/cicada/badges/score.svg)](https://glama.ai/mcp/servers/feamine709-byte/cicada)

**Zero-dependency, memory-safe Rust runtime guard and MCP proxy for autonomous AI agents.**

Cicada (`living_automaton_kernel`) is a self-contained local execution firewall, universal Model Context Protocol (MCP) proxy, and cryptographic flight recorder for coding agents (Claude Code, Cursor, Windsurf, Antigravity, Cline, and custom MCP clients). It runs 100% offline with zero external crates, `#![forbid(unsafe_code)]`, zero telemetry, and sub-millisecond inspection overhead.

---

## Architecture & Hard Guarantees

| Guarantee | Mechanism | Implementation |
| :--- | :--- | :--- |
| **Zero Supply-Chain Surface** | `0` external crates | Empty `[dependencies]` in `Cargo.toml`; built purely on Rust `std` |
| **Memory Safety** | `#![forbid(unsafe_code)]` | Enforced at compile time in `src/lib.rs` and `src/main.rs` |
| **Deterministic Layer 1 Guard** | Immutable boundary rules | Blocks `rm -rf`, `del /f`, `format`, `shutdown`, interactive shells, shell chaining (`&&`, `||`, `|`, `;`, `>`, `<`), NUL bytes, `..` traversal, and symlink/junction escapes outside `--workspace` |
| **Adaptive Layer 2 Policy** | Operator rules in `kernel.snap` | Live `approve <pattern>` and `reject <pattern>` persisted atomically with `CRC32` + `FNV-1a` digests |
| **Loop & Token Budget Protection** | 3-strike `INHIBITOR_CIRCUIT_BREAKER` | Trips after 3 consecutive identical failures (`3/3`) without workspace edits; `--prune-tools [K]` trims bloated `tools/list` payloads |
| **Process Isolation & DLP** | `.env_clear()` + `[REDACTED]` | Strips host env vars down to OS baseline and masks `sk-`, `sk_live_`, `ghp_`, `github_pat_`, `AKIA`, `AIza`, and `LAK_API_KEY` across reads, `stdout`/`stderr`, MCP responses, and logs |
| **Tamper-Evident Audit Trail** | FIPS 180-4 SHA-256 hash chain | Append-only `audit.log` verified via `kernel_audit_verify` or `GET /audit` |
| **Sub-Millisecond Overhead** | Native single binary | Compiled with `opt-level = 3`, `lto = true`, `codegen-units = 1` |

---

## Quickstart

### 1. Pre-Built Binaries

Download the archive for your platform from the [GitHub Releases](https://github.com/feamine709-byte/cicada/releases/tag/v0.4.0) page:
- `Cicada-v0.4.0-linux-x64.zip` (`./living_automaton_kernel`)
- `Cicada-v0.4.0-macos-arm64.zip` (`./living_automaton_kernel`)
- `Cicada-v0.4.0-macos-x64.zip` (`./living_automaton_kernel`)
- `Cicada-v0.4.0-windows-x64.zip` (`.\living_automaton_kernel.exe`)

On Linux/macOS, mark the binary executable after extracting:

```bash
chmod +x ./living_automaton_kernel
```

### 2. Build from Source

```bash
cargo build --release
cargo test --release
```

The release binary is output to `target/release/living_automaton_kernel` (or `target\release\living_automaton_kernel.exe` on Windows).

### 3. One-Click IDE Setup (`--setup`)

Discover installed IDE MCP configs (Cursor, Claude Desktop, Claude Code, Antigravity), create `.bak` backups, and register Cicada idempotently:

```bash
# Register Cicada as a standalone Agent-Guard MCP server
./living_automaton_kernel --setup --workspace /path/to/project --data-dir .lak-data

# Wrap all existing third-party MCP servers through the Cicada firewall proxy
./living_automaton_kernel --setup --wrap-existing --workspace /path/to/project --data-dir .lak-data
```

### 4. Direct MCP Server (`--mcp-stdio`)

Run Cicada directly as an MCP `stdio` server (see `presets/cicada.mcp.json`):

```bash
./living_automaton_kernel --profile agent-guard --workspace /path/to/project --data-dir .lak-data --cmd-timeout 30 --mcp-stdio
```

### 5. Universal MCP Firewall Proxy (`--mcp-proxy --prune-tools`)

Wrap any downstream MCP server to enforce inbound validation, 3-strike circuit breaking, outbound DLP redaction, silent `401`/`403` auth-drop normalization (`isError: true` with `hard_stop: true`), and dynamic tool pruning:

```bash
./living_automaton_kernel \
  --profile agent-guard \
  --workspace /path/to/project \
  --data-dir .lak-data \
  --mcp-proxy --prune-tools 6 -- npx -y @modelcontextprotocol/server-filesystem /path/to/project
```

### 6. Claude Code Hook (`presets/cicada-hook.py`)

Use `presets/cicada-hook.py` for dual-stage `PreToolUse` (exits with code `2` on Layer 1/2 or circuit-breaker blocks) and `PostToolUse` (emits `{"continue": false, "stopReason": "Cicada Hard-Stop ..."}` on auth drops or Layer 1 violations).

### 7. Live Flight Recorder (`--monitor`)

```bash
# Continuous live terminal dashboard
./living_automaton_kernel --monitor --data-dir .lak-data

# Single-frame snapshot for CI or status scripts
./living_automaton_kernel --monitor --once --data-dir .lak-data
```

### 8. Local HTTP/1.1 & JSON-RPC Control Server (`--serve`)

```bash
export LAK_API_KEY="replace_with_strong_local_secret"
./living_automaton_kernel --profile agent-guard --workspace /path/to/project --data-dir .lak-data --serve 127.0.0.1:8088
```

Authenticate requests with `X-API-Key: <token>` or `Authorization: Bearer <token>`:
- `GET /status` - Runtime health, active shards, block counters, checksums, and `audit_head`
- `POST /pulse` - `{"channel":"proc","payload":"bin=git args=status"}`
- `POST /approve` / `POST /reject` - `{"pattern":"..."}` to update Layer 2 policy rules
- `GET /audit` - Verify the full FIPS 180-4 SHA-256 `audit.log` hash chain
- `POST /exit` - Persist a verified `kernel.snap` checkpoint and shut down cleanly

---

## CLI Flags & MCP Tools Reference

### CLI Flags

| Flag | Description |
| :--- | :--- |
| `--setup [--wrap-existing]` | Auto-configure discovered IDE MCP configs (`.bak` backup + optional proxy wrapping) |
| `--monitor [--once]` | Launch the live terminal telemetry dashboard (or print a single frame) |
| `--profile <agent-guard\|standard>` | Apply execution profile (`agent-guard` locks allowlist, timeout, and shell rules) |
| `--data-dir <dir>` | Directory for `kernel.snap` and `audit.log` |
| `--workspace <project_dir>` | Root directory for strict workspace confinement |
| `--teams <N>` | Number of 7-cell shards to initialize (bounded by compiled scale preset) |
| `--allow-bin <csv_binaries>` | Extend allowlisted binaries (default `agent-guard`: `cargo,rustc,python,git,node,npm,pytest`) |
| `--allow-unsafe-shell` | Explicitly permit interactive shell binaries |
| `--cmd-timeout <secs>` | Command execution timeout in seconds (default `30`) |
| `--api-key <token>` | API key for `--serve` (or set `LAK_API_KEY`) |
| `--mcp-stdio` | Run as a JSON-RPC 2.0 MCP server over `stdio` |
| `--mcp-proxy [--prune-tools [K]]` | Proxy a downstream MCP server (`--target <bin> -- <cmd> <args...>`) |
| `--serve <ip:port>` | Start the local HTTP/1.1 control server |
| `--cli` | Run in interactive CLI mode |
| `--cmd <inline_command>` | Execute a single inline kernel command and exit |
| `--help`, `-h` | Print CLI usage information |

### Built-In MCP Tools (`--mcp-stdio`)

| Tool Name | Required Args | Optional Args | Behavior |
| :--- | :--- | :--- | :--- |
| `workspace_read_file` | `path` | None | Reads a UTF-8 file inside `--workspace` with `[REDACTED]` DLP scrubbing |
| `workspace_write_file` | `path`, `content` | None | Writes UTF-8 content inside `--workspace` and resets the strike counter |
| `workspace_run_command` | `binary` | `args` (`string[]`) | Runs an allowlisted binary with `.env_clear()`, `--cmd-timeout`, DLP, and 3-strike circuit breaker |
| `workspace_adaptive_route` | `task`, `options` | None | Ranks candidate strategies, executes top route with automatic fallback, and reinforces winner |
| `workspace_recommend_strategy` | `task`, `options` | None | Scores candidate strategies against persisted telemetry without executing |
| `workspace_inject_skills` | `task` | `skills_dir`, `max_skills` | Injects highest-scoring workspace skill files for `task` with DLP redaction |
| `workspace_build_repair_loop` | `steps` | `max_iterations` | Runs a bounded `write -> build/test -> outcome feedback` repair loop |
| `kernel_status` | None | None | Returns live shard counts, Layer 1/2 block totals, checksums, and `audit_head` |
| `kernel_audit_verify` | None | None | Verifies every entry in the append-only SHA-256 `audit.log` chain |

*(In `--mcp-proxy --prune-tools` mode, `proxy_discover_tools` is also injected to search pruned downstream tools by `intent`.)*

---

## Security & Release Verification

Every tagged release includes `SHA256SUMS.txt` generated from the CI release artifacts. Verify downloaded archives before running:

```bash
# Linux
sha256sum -c SHA256SUMS.txt --ignore-missing

# macOS
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
```

```powershell
# Windows (PowerShell)
Get-FileHash .\Cicada-v0.4.0-windows-x64.zip -Algorithm SHA256
```

To report a security vulnerability privately, see [SECURITY.md](SECURITY.md).

---

## License

Licensed under the [MIT License](LICENSE). Copyright (c) 2026 Amine.
