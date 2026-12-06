# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.4.x` | Yes |
| `< 0.4.0` | No |

## Security Architecture

Cicada (`living_automaton_kernel`) is built with strict compile-time and runtime safety boundaries:

- **Zero External Dependencies:** `Cargo.toml` contains `0` third-party crates, eliminating supply-chain attack surface.
- **Memory Safety:** Both `src/lib.rs` and `src/main.rs` enforce `#![forbid(unsafe_code)]`.
- **Immutable Layer 1 Boundaries:** Destructive commands, interactive shells (unless `--allow-unsafe-shell` is passed), shell chaining, NUL bytes, path traversal, and symlink escapes outside `--workspace` are blocked deterministically.
- **Process Isolation & DLP:** Child processes run with `.env_clear()` and minimal baseline OS environment variables. Secrets and API keys are redacted (`[REDACTED]`) across file reads, command outputs, MCP proxy responses, and `audit.log`.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report security issues privately using **GitHub Security Advisories** (`Security` -> `Advisories` -> `Report a vulnerability` in this repository). Include:

1. A clear description of the vulnerability and its impact.
2. Minimal reproduction steps, payload, or proof-of-concept.
3. The affected version (`0.4.x`) and operating system.

We aim to acknowledge reports within 2 business days and provide a coordinated fix and release advisory as quickly as possible.
