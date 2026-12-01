# Contributing to Cicada

Thank you for your interest in contributing to Cicada. Because Cicada is a security-critical execution firewall and flight recorder, all contributions must preserve its core invariants.

## Hard Requirements

1. **Zero External Dependencies:** `Cargo.toml` must remain at `0` external crates (`[dependencies]` empty). Do not add third-party crates.
2. **No `unsafe` Code:** `#![forbid(unsafe_code)]` is enforced in `src/lib.rs` and `src/main.rs` and must never be weakened or removed.
3. **Immutable Layer 1 Boundaries:** Learned weights, runtime approvals, or adaptive routing must never override Layer 1 security checks.
4. **Pure ASCII Docs:** Keep documentation and presets free of em-dashes and non-ASCII/emoji characters.

## Pre-PR Verification Checklist

Before opening a pull request, run all four checks locally and ensure they pass with zero warnings:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --release
cargo build --release
```

## Pull Request Process

1. Fork the repository and create a focused branch from `main`.
2. Add or update unit tests covering any new behavior or bug fix.
3. Verify the four Cargo checks above pass on your changes.
4. Open a pull request with a concise description of the problem, solution, and test coverage.
