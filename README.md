# Cicada

[![CI](https://github.com/feamine709-byte/cicada/actions/workflows/ci.yml/badge.svg)](https://github.com/feamine709-byte/cicada/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](Cargo.toml)
[![Cicada MCP server](https://glama.ai/mcp/servers/feamine709-byte/cicada/badges/score.svg)](https://glama.ai/mcp/servers/feamine709-byte/cicada)

**Zero-dependency, memory-safe Rust (`0` external crates, `#![forbid(unsafe_code)]`) execution firewall, MCP proxy, and SHA-256 flight recorder for autonomous AI agents (`n8n`, `Make`, `MCP`).**

Cicada is the free MIT-licensed open-source core providing deterministic runtime loop & `429` guardrails, Zero-Prompt Disk Storage, `[REDACTED]` DLP secret scrubbing, and offline-verifiable `SHA-256` audit logging in a single native `cicada` binary. For commercial production agency deployments (including `~677 KB` Linux / `~520 KB` Windows ZDR failover proxy and Boiling-Frog EMA latency drift protection), see **[Pulpo](https://feamine709-byte.github.io)** ([Pulpo vs LiteLLM](https://feamine709-byte.github.io/pulpo-vs-litellm.html)).

---

## Live Execution Demo & Verified Captures

Unedited recording captured directly from a live `cicada` session showing `[REDACTED]` DLP secret scrubbing, Layer 1 destructive command blocking (`rm -rf /`), 3-strike `INHIBITOR_CIRCUIT_BREAKER` tripping, `SHA-256` audit verification, and the `--monitor` Flight Recorder:

![Cicada Live Security Demo](assets/01-cicada-live-security-demo.gif)

| Flight Recorder Dashboard (`--monitor`) | DLP Scrubbing, Layer 1 Block & 3-Strike Breaker |
| :---: | :---: |
| ![Cicada Flight Recorder Dashboard](assets/01-cicada-flight-recorder-dashboard.png) | ![Cicada DLP and Circuit Breaker](assets/02-cicada-dlp-layer1-circuit-breaker.png) |

---

## Install in One Line

### From Source via Cargo (Recommended)

```bash
cargo install --git https://github.com/feamine709-byte/cicada.git
```

This builds and installs the `cicada` binary directly into your Cargo `bin` directory with zero external crate downloads.

### Pre-Built Release Binaries

Download the archive for your platform from [GitHub Releases](https://github.com/feamine709-byte/cicada/releases/tag/v0.4.0):
- `Cicada-v0.4.0-linux-x64.zip` (`./cicada`)
- `Cicada-v0.4.0-macos-arm64.zip` (`./cicada`)
- `Cicada-v0.4.0-macos-x64.zip` (`./cicada`)
- `Cicada-v0.4.0-windows-x64.zip` (`.\cicada.exe`)

### 20 Free Production n8n Templates (MIT License)

Import 20 ready-to-use n8n workflow JSONs covering AI loop shields, multi-client WhatsApp/Telegram isolation, PII/DLP prompt gates, B2B lead scoring, invoice math verification, RAG chunking, GitHub PR security review, uptime monitoring, and competitor tracking:
- **[Browse all 20 free n8n templates](examples/n8n-templates/README.md)** (`examples/n8n-templates/`)

---

## Measured Footprint & Benchmarks

Measured on a release build (`opt-level = 3`, `lto = true`, `codegen-units = 1`, `strip = true`, Windows x64):

| Metric | Measured Value | Notes |
| :--- | :--- | :--- |
| **External Dependencies** | `0` crates | Empty `[dependencies]` in `Cargo.toml`; Rust `std` only |
| **Memory Safety** | `#![forbid(unsafe_code)]` | Enforced at compile time across library and binary |
| **Release Binary Size** | `888.5 KB` (`909,824` bytes) | Single stripped native `cicada.exe` executable |
| **MCP `stdio` Throughput** | `224.51 ms` total for cold start + 103 RPCs | `2.18 ms/RPC` avg including process boot, SHA-256 `audit.log` writes, and atomic `kernel.snap` checkpoint |
| **Unit & Integration Suite** | `72 passed; 0 failed` | Verified on Linux, macOS, and Windows CI |

---

## Core Firewall & MCP Proxy

### 1. One-Click IDE Setup (`--setup` & `--wrap-existing`)

Automatically discover installed IDE MCP configs (Cursor, Claude Desktop, Claude Code, Antigravity), create `.bak` backups, and register `cicada` idempotently:

```bash
# Register Cicada as a standalone Agent-Guard MCP server
cicada --setup --workspace /path/to/project --data-dir .cicada

# Wrap all existing third-party MCP servers through the Cicada firewall proxy
cicada --setup --wrap-existing --workspace /path/to/project --data-dir .cicada
```

### 2. Universal MCP Firewall Proxy & Tool Pruning (`--mcp-proxy --prune-tools`)

Place `cicada` in front of any third-party MCP server to enforce inbound path/command validation, 3-strike loop circuit breaking, outbound `[REDACTED]` DLP secret scrubbing, silent `401`/`403` auth-drop normalization (`isError: true`, `hard_stop: true`), and dynamic tool pruning:

```bash
cicada \
  --profile agent-guard \
  --workspace /path/to/project \
  --data-dir .cicada \
  --mcp-proxy --prune-tools 6 -- npx -y @modelcontextprotocol/server-filesystem /path/to/project
```

- `--prune-tools [K]` keeps only the top `K` (default `6`) highest-utility tools in `tools/list` and injects `proxy_discover_tools` (`{"intent": "<keyword>", "limit": 3}`) so agents load additional tools on demand without bloating every prompt turn.

### 3. Direct Guarded MCP Server (`--mcp-stdio`)

Run `cicada` directly as an MCP `stdio` server (see `presets/cicada.mcp.json`):

```bash
cicada --profile agent-guard --workspace /path/to/project --data-dir .cicada --cmd-timeout 30 --mcp-stdio
```

**Core Firewall MCP Tools:**

| Tool Name | Required Args | Behavior |
| :--- | :--- | :--- |
| `workspace_read_file` | `path` | Reads a UTF-8 file strictly inside `--workspace` with `[REDACTED]` DLP secret scrubbing |
| `workspace_write_file` | `path`, `content` | Writes UTF-8 content inside `--workspace` (blocks `..` & symlink escapes) and resets loop strikes |
| `workspace_run_command` | `binary` (`args` optional) | Runs an allowlisted binary with `.env_clear()`, `--cmd-timeout`, DLP scrubbing, and 3-strike circuit breaker |
| `kernel_status` | None | Returns live runtime telemetry, Layer 1/2 block totals, checksums, and current SHA-256 `audit_head` |
| `kernel_audit_verify` | None | Verifies every entry in the append-only SHA-256 `audit.log` chain and detects single-byte tampering |

### 4. Claude Code Dual-Stage Hook (`presets/cicada-hook.py`)

Use `presets/cicada-hook.py` in Claude Code hooks for:
- **`PreToolUse`:** Evaluates commands/file paths via `cicada --profile agent-guard` and exits with code `2` on any Layer 1/2 or circuit-breaker block.
- **`PostToolUse`:** Detects `isError: true`, `401 unauthorized`, `403 forbidden`, expired tokens, or circuit-breaker trips and emits `{"continue": false, "stopReason": "Cicada Hard-Stop ..."}` to stop runaway retries immediately.

### 5. Local HTTP/1.1 Control Server (`--serve`)

```bash
export CICADA_API_KEY="replace_with_strong_local_secret"
cicada --profile agent-guard --workspace /path/to/project --data-dir .cicada --serve 127.0.0.1:8088
```

*(For backward compatibility, `LAK_API_KEY` is also accepted as a fallback when `CICADA_API_KEY` is unset.)*

Authenticate requests with `X-API-Key: <token>` or `Authorization: Bearer <token>`:
- `GET /status` - Runtime health, block counters, checksums, and `audit_head`
- `POST /pulse` - `{"channel":"proc","payload":"bin=git args=status"}`
- `POST /approve` / `POST /reject` - `{"pattern":"..."}` to update Layer 2 policy rules
- `GET /audit` - Verify the full FIPS 180-4 SHA-256 `audit.log` hash chain
- `POST /exit` - Persist a verified `kernel.snap` checkpoint and shut down cleanly

---

## Live Flight Recorder (`--monitor`) & Cryptographic `audit.log`

Run `cicada --monitor --data-dir .cicada` (or `--monitor --once` for CI/status snapshots) to inspect live blocks, DLP interceptions, circuit-breaker trips, and SHA-256 chain status:

```text
========================================================================
  CICADA FLIGHT RECORDER  |  LIVE SECURITY & COLONY TELEMETRY
========================================================================
  Data Dir : .cicada
  Audit Log: 7 entries | SHA-256 Chain: VERIFIED_OK

[1] SECURITY SHIELD
    Blocked Attacks / Escapes : 1 (Layer 1: 1, Layer 2: 0)

[2] SECRET REDACTION (DLP)
    [REDACTED] Interceptions  : 1

[3] CIRCUIT BREAKER & TOKEN SAVINGS
    INHIBITOR_CIRCUIT_BREAKER : 0 trips
    Retries Prevented         : 0
    Context Pruning Saved     : ~0 tokens
    Est. LLM Tokens Saved     : ~0

[LATEST 5 AUDIT EVENTS]
    1. set_workspace path=/workspace
    2. workspace_read path=.env.sample bytes=42 dlp_redacted=1
    3. workspace_cmd_error tick=1 cmd=rm -rf / err=Layer 1 Law Violation: unconditionally forbidden destructive operation
    4. checkpoint reason=mcp_stdio_eof path=.cicada/kernel.snap crc32=831bbf15 fnv1a=e5a6c07f4dcc56b4
```

**Sample `.cicada/audit.log` (FIPS 180-4 SHA-256 Hash Chain):**

```text
0|0|0000000000000000000000000000000000000000000000000000000000000000|b9d20db341ffb7bb...|96e4be18|cold_boot tier=pod teams=1 total_cells=7 max_nodes=7 active_nodes=7
1|0|b9d20db341ffb7bb...|917e4787a52b16c7...|a67a516e|profile_applied name=agent-guard allowlist=cargo,rustc,python,git,node,npm,pytest timeout=30s
2|0|917e4787a52b16c7...|67a8b9e14f295130...|e48ec22b|set_workspace path=/workspace
3|0|67a8b9e14f295130...|920aa2d306ab0d6e...|a16536ef|workspace_read path=.env.sample bytes=42 dlp_redacted=1
```

Each line links `prev_sha256 -> entry_sha256` plus a `CRC32` digest; modifying a single byte causes `kernel_audit_verify` to fail immediately.

---

## Threat Model & Non-Goals

Cicada is designed to be honest about what it protects against and where OS-level isolation is still required:

### What Cicada Defends Against
- **Accidental Destructive Agent Actions:** Deterministically blocks `rm -rf`, `del /f`, `format`, `shutdown`, shell chaining (`&&`, `||`, `|`, `;`, `>`, `<`), interactive shells, NUL-byte smuggling, `..` traversal, and symlink/junction escapes outside `--workspace`.
- **Environment Variable & Common Secret Leaks:** Strips host environment variables via `.env_clear()` on every child process and redacts common secret patterns (`sk-`, `sk_live_`, `ghp_`, `github_pat_`, `AKIA`, `AIza`, `Bearer`, `CICADA_API_KEY` / `LAK_API_KEY`) as `[REDACTED]`.
- **Runaway Retry Loops & Silent Auth Drops:** Trips `INHIBITOR_CIRCUIT_BREAKER` after 3 consecutive identical failures (`3/3`) and normalizes silent `401`/`403` MCP errors into `hard_stop: true`.
- **Post-Incident Tampering:** Appends every event to a locally verifiable `SHA-256` hash chain.

### Explicit Non-Goals
- **Not a Replacement for OS-Level Sandboxing:** Cicada is a fast application-layer execution guard, **not** a kernel sandbox like Docker, gVisor, Firecracker, or seccomp. Because the default `agent-guard` allowlist permits developer runtimes such as `python` and `node`, a determined adversarial prompt injection could invoke inline interpreter code (e.g., `python -c "..."`) to bypass CLI argument filtering. For untrusted repositories or hostile inputs, narrow `--allow-bin` or run Cicada inside a container/VM.
- **Prefix-Based DLP Limits:** Automatic `[REDACTED]` scrubbing targets known token prefixes and configured API keys. It cannot detect arbitrary unprefixed secrets, custom proprietary credentials without a pattern, or Base64/encrypted exfiltration payloads.

---

## Advanced Kernel Features

Beyond the core firewall and MCP proxy, Cicada includes adaptive local runtime primitives exposed over `--mcp-stdio` and CLI flags:

- `workspace_adaptive_route`: Ranks candidate build/test command strategies (`{binary, args, label}`) from local outcome telemetry, executes the top route with automatic fallback, and reinforces the winning strategy.
- `workspace_recommend_strategy`: Scores candidate command strategies against persisted outcome telemetry without executing them.
- `workspace_inject_skills`: Scans workspace skill/rule markdown files, injects only the top-scoring skills for a task (with DLP redaction), and prunes irrelevant files to save context tokens.
- `workspace_build_repair_loop`: Executes a bounded multi-step `write -> build/test -> outcome feedback` repair loop.
- `--teams <N>`: Configures horizontal 7-cell shard count (bounded by the compiled scale feature in `Cargo.toml`).

---

## Complete CLI Flag Reference

```text
cicada
  [--setup [--wrap-existing]]
  [--monitor [--once]]
  [--profile <agent-guard|standard>]
  [--data-dir <dir>]           (default: .cicada)
  [--workspace <project_dir>]
  [--teams <N>]
  [--allow-bin <csv_binaries>]
  [--allow-unsafe-shell]
  [--cmd-timeout <secs>]
  [--api-key <token>]          (or set CICADA_API_KEY / LAK_API_KEY)
  [--mcp-stdio]
  [--mcp-proxy [--prune-tools [K]] [--target <bin>] [-- <cmd> <args...>]]
  [--serve <ip:port>]
  [--cli]
  [--cmd <inline_command>]
  [--help | -h]
```

---

## Running Production Client Workflows? Meet Pulpo

Cicada is the free MIT-licensed core for local coding agents and MCP servers. If you run production **n8n**, **Make**, or multi-client **MCP** automation workflows for paying clients, **[Pulpo](https://feamine709-byte.github.io)** is the commercial production edition built on the same zero-dependency, `#![forbid(unsafe_code)]` Rust philosophy:

| Capability | Cicada (MIT Open Source) | Pulpo (Commercial Production) |
| :--- | :--- | :--- |
| **Primary Target** | Local coding agents (Claude Code, Cursor, MCP) | Production `n8n`, `Make`, and multi-client agency workflows |
| **Runtime Footprint** | Single Rust binary, `0` external crates | `~677 KB` Linux / `~520 KB` Windows, `0.89-1.14 MB` RAM, `0` crates |
| **Loop & Rate-Limit Defense** | 3-strike CLI/MCP circuit breaker | `<4ms` hit-3 mutating loop kill + per-workflow `X-Shield-Channel` isolation |
| **LLM Auto-Failover** | MCP proxy normalization (`401`/`403`) | Automatic OpenAI/Anthropic failover on `429`/`5xx` + Boiling-Frog EMA latency drift |
| **Shadow ROI Audit** | Local `--monitor` telemetry | `--simulate` + `--report` passive USD waste calculator (zero live blocking) |
| **Privacy & Audit** | `[REDACTED]` DLP + `SHA-256` `audit.log` | Zero-Prompt Disk Storage (GDPR/PDPA ZDR) + offline `SHA-256` `--verify-audit` |

- **Safe Shadow Testing & Production Pilot:** Test Pulpo safely on live production workflows using passive Shadow / Simulate Mode (`--simulate`, zero live requests blocked) inside the `$300` 30-day Production Pilot (100% credited toward the `$2,400/yr` annual license, backed by a 14-day refund guarantee) - or start immediately with free MIT open-source Cicada right here on GitHub.
- **Links:** [Official Website](https://feamine709-byte.github.io) | [Pulpo vs LiteLLM / agentgateway / Bifrost](https://feamine709-byte.github.io/pulpo-vs-litellm.html) | [Pulpo Docs](https://github.com/feamine709-byte/pulpo)

---

## Release Verification, Security & License

Verify downloaded release archives against `SHA256SUMS.txt`:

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

- **Security Policy:** See [SECURITY.md](SECURITY.md) for private vulnerability reporting.
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) (`0` external crates, `#![forbid(unsafe_code)]`).
- **License:** Licensed under the [MIT License](LICENSE). Copyright (c) 2026 Amine.
