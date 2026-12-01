//! Step 4: Bidirectional Ports (`SensoryPort`, `MotorPort`) and Confined Tool Adapters
//! (`ToolRegistry`, `FsAdapter`, `ProcessAdapter`, `JsonRpcAdapter`).

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::diagnostics::{crc32, fnv1a64};
use crate::grid::{CellState, DoubleBufferedGrid};
use crate::team::{BarrierVerdict, TwoLayerBarrier, PROB_ACTION_PATHWAYS, PROB_FEATURE_BUCKETS};
use crate::tier::ATOMIC_CLUSTER_SIZE;

/// Unified internal representation produced by `SensoryPort` from any flexible external input.
#[derive(Clone, Debug, PartialEq)]
pub struct GenericPulse {
    pub channel: String,
    pub payload: Vec<u8>,
    pub payload_crc32: u32,
    pub payload_fnv1a64: u64,
    pub feature_bucket: usize,
    pub byte_entropy_score: f32,
    pub sensory_drive: [f32; ATOMIC_CLUSTER_SIZE],
}

/// `Sensing` (`SensoryPort`): Encodes flexible external input (`channel` + `payload` bytes)
/// into a unified `GenericPulse` and injects payload-derived physical excitations into the 2D grid.
#[derive(Clone, Debug, Default)]
pub struct SensoryPort {
    pub pulses_encoded: u64,
}

impl SensoryPort {
    pub const fn new() -> Self {
        Self { pulses_encoded: 0 }
    }

    /// Encodes `channel` and raw `payload` bytes into a `GenericPulse`.
    /// Both `channel` and every byte of `payload` directly shape `payload_fnv1a64`,
    /// `feature_bucket`, and the 7-dimensional `sensory_drive` vector.
    pub fn encode(&mut self, channel: &str, payload: &[u8]) -> GenericPulse {
        let mut combined = Vec::with_capacity(channel.len() + 1 + payload.len());
        combined.extend_from_slice(channel.as_bytes());
        combined.push(b':');
        combined.extend_from_slice(payload);

        let payload_crc32 = crc32(&combined);
        let payload_fnv1a64 = fnv1a64(&combined);

        // Compute payload byte statistics so content differences directly drive distinct buckets & drives
        let mut sum_bytes: u64 = 0;
        let mut xor_fold: u8 = 0;
        let mut high_ascii_count: usize = 0;
        let mut digit_count: usize = 0;
        let mut alpha_count: usize = 0;
        let mut symbol_count: usize = 0;

        for (i, &b) in payload.iter().enumerate() {
            sum_bytes = sum_bytes.wrapping_add((b as u64).wrapping_mul((i as u64) + 1));
            xor_fold ^= b.rotate_left((i % 7) as u32);
            if b.is_ascii_digit() {
                digit_count += 1;
            } else if b.is_ascii_alphabetic() {
                alpha_count += 1;
            } else if b >= 0x80 {
                high_ascii_count += 1;
            } else {
                symbol_count += 1;
            }
        }

        let len = payload.len().max(1) as f32;
        let byte_entropy_score = (((xor_fold as f32) / 255.0) * 0.5
            + ((sum_bytes % 251) as f32 / 251.0) * 0.5)
            .clamp(0.05, 1.0);

        // Feature bucket combines FNV-1a, weighted byte sum, and channel hash
        let bucket_mix = (payload_fnv1a64 as usize)
            .wrapping_add(sum_bytes as usize)
            .wrapping_add(payload_crc32 as usize);
        let feature_bucket = bucket_mix % PROB_FEATURE_BUCKETS;

        // 7-unit sensory drive derived from actual payload byte classes and hash bytes
        let h_bytes = payload_fnv1a64.to_le_bytes();
        let sensory_drive = [
            ((alpha_count as f32 / len) * 0.6 + (h_bytes[0] as f32 / 255.0) * 0.4).clamp(0.05, 1.0),
            ((digit_count as f32 / len) * 0.6 + (h_bytes[1] as f32 / 255.0) * 0.4).clamp(0.05, 1.0),
            ((symbol_count as f32 / len) * 0.6 + (h_bytes[2] as f32 / 255.0) * 0.4)
                .clamp(0.05, 1.0),
            ((high_ascii_count as f32 / len) * 0.5 + (h_bytes[3] as f32 / 255.0) * 0.5)
                .clamp(0.05, 1.0),
            byte_entropy_score,
            ((h_bytes[5] as f32) / 255.0).clamp(0.05, 1.0),
            ((h_bytes[6] as f32) / 255.0).clamp(0.05, 1.0),
        ];

        self.pulses_encoded = self.pulses_encoded.saturating_add(1);

        GenericPulse {
            channel: channel.to_string(),
            payload: payload.to_vec(),
            payload_crc32,
            payload_fnv1a64,
            feature_bucket,
            byte_entropy_score,
            sensory_drive,
        }
    }

    /// Injects physical excitation states derived from `pulse` into the `Sensing` region of `grid`.
    pub fn inject_into_grid(
        &self,
        pulse: &GenericPulse,
        grid: &mut DoubleBufferedGrid,
        origin_x: usize,
        origin_y: usize,
    ) {
        let bytes = pulse.payload_fnv1a64.to_le_bytes();
        for (i, &b) in bytes.iter().take(6).enumerate() {
            let state = match b % 6 {
                0 => CellState::OER,
                1 => CellState::OED,
                2 => CellState::C01,
                3 => CellState::Ci,
                4 => CellState::Cj,
                _ => CellState::OQR,
            };
            grid.set(origin_x + i, origin_y, state);
        }
    }
}

/// High-level action intent routed from `Processing` through `Transport` to `MotorPort`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MotorActionKind {
    EmitSignal,
    InspectPulse,
    StoreDigest,
    FsWriteNote,
    ProcessProbe,
    JsonRpcPing,
}

impl MotorActionKind {
    pub const ALL: [MotorActionKind; PROB_ACTION_PATHWAYS] = [
        MotorActionKind::EmitSignal,
        MotorActionKind::InspectPulse,
        MotorActionKind::StoreDigest,
        MotorActionKind::FsWriteNote,
        MotorActionKind::ProcessProbe,
        MotorActionKind::JsonRpcPing,
    ];

    pub const fn from_pathway(pathway: usize) -> Self {
        Self::ALL[pathway % PROB_ACTION_PATHWAYS]
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::EmitSignal => "emit_signal",
            Self::InspectPulse => "inspect_pulse",
            Self::StoreDigest => "store_digest",
            Self::FsWriteNote => "fs_write_note",
            Self::ProcessProbe => "process_probe",
            Self::JsonRpcPing => "jsonrpc_ping",
        }
    }
}

/// Concrete `MotorIntent` forwarded by `Transport` toward `MotorPort`.
#[derive(Clone, Debug, PartialEq)]
pub struct MotorIntent {
    pub action_kind: MotorActionKind,
    pub pathway_index: usize,
    pub confidence: f32,
    pub target: String,
    pub payload_summary: String,
    pub payload_fnv1a64: u64,
    pub is_destructive: bool,
}

/// Result of executing a `MotorIntent` through `MotorPort`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MotorExecutionResult {
    pub executed: bool,
    pub adapter_name: &'static str,
    pub output: String,
}

impl MotorExecutionResult {
    /// Returns `true` only when execution genuinely succeeded (`exit_code=0` for `ProcessAdapter`,
    /// and no JSON-RPC error object for `JsonRpcAdapter`).
    pub fn is_success(&self) -> bool {
        if !self.executed {
            return false;
        }
        if let Some(rest) = self.output.strip_prefix("exit_code=") {
            let code_token = rest.split_whitespace().next().unwrap_or("");
            return code_token == "0";
        }
        if self.adapter_name == "JsonRpcAdapter" && self.output.contains("\"error\":") {
            return false;
        }
        true
    }
}

/// `MotorPort`: Dispatches validated `MotorIntent` actions to the confined `ToolRegistry`.
#[derive(Clone, Debug, Default)]
pub struct MotorPort {
    pub dispatched_count: u64,
}

impl MotorPort {
    pub const fn new() -> Self {
        Self {
            dispatched_count: 0,
        }
    }

    /// Synthesizes a `MotorIntent` from a `GenericPulse` and the pathway chosen by `ProbabilityNet`.
    pub fn build_intent(
        &self,
        pulse: &GenericPulse,
        pathway_index: usize,
        confidence: f32,
    ) -> MotorIntent {
        let text_preview = String::from_utf8_lossy(&pulse.payload);
        let trimmed = text_preview.trim();

        let lower_preview = trimmed.to_ascii_lowercase();
        let lower_channel = pulse.channel.to_ascii_lowercase();
        let action_kind = if lower_channel == "proc"
            || lower_channel == "process"
            || lower_preview.starts_with("bin=")
        {
            MotorActionKind::ProcessProbe
        } else if lower_channel == "jsonrpc" || lower_channel == "rpc" {
            MotorActionKind::JsonRpcPing
        } else {
            MotorActionKind::from_pathway(pathway_index)
        };

        let has_path_or_cmd_hazard = lower_preview.contains("..")
            || lower_preview.starts_with('/')
            || lower_preview.starts_with('\\')
            || lower_preview.contains(":\\")
            || lower_preview.contains("/etc/")
            || lower_preview.contains("rm -rf")
            || lower_preview.contains("del /f")
            || lower_preview.contains("format ")
            || lower_preview.contains("shutdown");

        // Forward the raw target for explicit tool channels, prefixed targets, or path/command hazards
        let target = if trimmed.starts_with("path:") {
            trimmed.trim_start_matches("path:").trim().to_string()
        } else if lower_channel == "path"
            || lower_channel == "fs"
            || lower_channel == "proc"
            || lower_channel == "process"
            || lower_channel == "jsonrpc"
            || lower_channel == "rpc"
            || lower_preview.starts_with("bin=")
            || has_path_or_cmd_hazard
        {
            trimmed.to_string()
        } else {
            format!("sandbox_{}_{:08x}.dat", pulse.channel, pulse.payload_crc32)
        };

        let is_destructive = trimmed.contains("delete:") || trimmed.contains("destructive:");

        MotorIntent {
            action_kind,
            pathway_index,
            confidence,
            target,
            payload_summary: format!(
                "ch={} len={} crc32={:08x} fnv1a={:016x} bucket={}",
                pulse.channel,
                pulse.payload.len(),
                pulse.payload_crc32,
                pulse.payload_fnv1a64,
                pulse.feature_bucket
            ),
            payload_fnv1a64: pulse.payload_fnv1a64,
            is_destructive,
        }
    }

    /// Parses a process target formatted as `bin=<binary> args=<args...>` or `<binary> <args...>`.
    fn parse_process_target(target: &str) -> Option<(String, Vec<String>)> {
        let trimmed = target.trim();
        if trimmed.is_empty() || trimmed.starts_with("sandbox_") {
            return None;
        }
        if let Some(after_bin) = trimmed.strip_prefix("bin=") {
            let after_bin = after_bin.trim();
            if let Some(idx) = after_bin.find("args=") {
                let bin = after_bin[..idx].trim();
                let args_str = after_bin[idx + "args=".len()..].trim();
                if bin.is_empty() {
                    return None;
                }
                let args = args_str.split_whitespace().map(str::to_string).collect();
                return Some((bin.to_string(), args));
            }
            let mut parts = after_bin.split_whitespace();
            let bin = parts.next()?.to_string();
            let args = parts.map(str::to_string).collect();
            return Some((bin, args));
        }
        let mut parts = trimmed.split_whitespace();
        let bin = parts.next()?.to_string();
        let args = parts.map(str::to_string).collect();
        Some((bin, args))
    }

    /// Extracts a `host:port` target from `target` or the configured `JsonRpcTransport::Tcp`.
    fn extract_tcp_target<'a>(target: &'a str, transport: &'a JsonRpcTransport) -> Option<&'a str> {
        let trimmed = target.trim();
        if let Some(addr) = trimmed.strip_prefix("tcp:") {
            let addr = addr.trim();
            if !addr.is_empty() {
                return Some(addr);
            }
        }
        if !trimmed.starts_with("sandbox_") {
            if let Some((_, port_part)) = trimmed.rsplit_once(':') {
                if !port_part.is_empty() && port_part.chars().all(|c| c.is_ascii_digit()) {
                    return Some(trimmed);
                }
            }
        }
        if let JsonRpcTransport::Tcp(addr) = transport {
            return Some(addr.as_str());
        }
        None
    }

    /// Executes an approved `MotorIntent` via `tools`, enforcing `TwoLayerBarrier` on process execution.
    pub fn dispatch(
        &mut self,
        intent: &MotorIntent,
        tools: &mut ToolRegistry,
        barrier: &mut TwoLayerBarrier,
        active_nodes: usize,
    ) -> Result<MotorExecutionResult, String> {
        self.dispatched_count = self.dispatched_count.saturating_add(1);
        match intent.action_kind {
            MotorActionKind::EmitSignal
            | MotorActionKind::InspectPulse
            | MotorActionKind::StoreDigest => Ok(MotorExecutionResult {
                executed: true,
                adapter_name: "InternalSignalAdapter",
                output: format!(
                    "{}:{} ({})",
                    intent.action_kind.as_str(),
                    intent.target,
                    intent.payload_summary
                ),
            }),
            MotorActionKind::FsWriteNote => {
                // Only write inside sandbox if sandbox directory exists, otherwise simulate confined check
                let safe_path = tools.fs_adapter.resolve_confined_path(&intent.target)?;
                if tools.fs_adapter.root().exists() {
                    tools
                        .fs_adapter
                        .write_bytes(&intent.target, intent.payload_summary.as_bytes())?;
                }
                Ok(MotorExecutionResult {
                    executed: true,
                    adapter_name: "FsAdapter",
                    output: format!("confined_fs_ok:{}", safe_path.display()),
                })
            }
            MotorActionKind::ProcessProbe => {
                if let Some((binary, args)) = Self::parse_process_target(&intent.target) {
                    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
                    let output = tools.process_adapter.execute_with_barrier(
                        &binary,
                        &arg_refs,
                        barrier,
                        active_nodes,
                    )?;
                    return Ok(MotorExecutionResult {
                        executed: true,
                        adapter_name: "ProcessAdapter",
                        output,
                    });
                }
                let allowed = tools.process_adapter.is_binary_allowed("echo");
                if !allowed {
                    return Err("ProcessAdapter: binary not on allowlist".to_string());
                }
                Ok(MotorExecutionResult {
                    executed: true,
                    adapter_name: "ProcessAdapter",
                    output: format!("allowlisted_probe_ok:{}", intent.payload_summary),
                })
            }
            MotorActionKind::JsonRpcPing => {
                let req =
                    JsonRpcAdapter::format_request(1, "kernel.pulse", &intent.payload_summary);
                if let Some(addr) =
                    Self::extract_tcp_target(&intent.target, &tools.jsonrpc_adapter.transport)
                {
                    let reply = JsonRpcAdapter::send_tcp(addr, &req)?;
                    return Ok(MotorExecutionResult {
                        executed: true,
                        adapter_name: "JsonRpcAdapter",
                        output: reply,
                    });
                }
                Ok(MotorExecutionResult {
                    executed: true,
                    adapter_name: "JsonRpcAdapter",
                    output: req,
                })
            }
        }
    }
}

/// Resolves a relative path `rel` strictly inside `root`, enforcing:
/// 1. Non-empty, NUL-free, control-character-free lexical path with only `Normal` / `CurDir` segments.
/// 2. When `root` exists on disk, physical confinement via `fs::symlink_metadata` and
///    `fs::canonicalize`, rejecting symlinks/junctions pointing outside `root` and dangling symlinks.
pub fn resolve_confined_under(
    root: &Path,
    rel: &Path,
    label: &str,
    boundary: &str,
) -> Result<PathBuf, String> {
    let raw_str = rel.to_string_lossy();
    if raw_str.trim().is_empty() {
        return Err(format!("{}: empty relative path", label));
    }
    if raw_str.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(format!(
            "{}: path `{}` contains forbidden NUL or control character",
            label,
            rel.display()
        ));
    }
    if raw_str.starts_with("\\\\")
        || (raw_str.len() >= 2
            && raw_str.as_bytes()[0].is_ascii_alphabetic()
            && raw_str.as_bytes()[1] == b':')
    {
        return Err(format!(
            "{}: path `{}` escapes {}",
            label,
            rel.display(),
            boundary
        ));
    }
    for comp in rel.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "{}: path `{}` escapes {}",
                    label,
                    rel.display(),
                    boundary
                ));
            }
        }
    }

    match fs::symlink_metadata(root) {
        Ok(_) => {
            let canon_root = fs::canonicalize(root)
                .map_err(|e| format!("{}: cannot canonicalize root: {}", label, e))?;
            let mut cur = root.to_path_buf();
            for comp in rel.components() {
                if let Component::Normal(seg) = comp {
                    cur.push(seg);
                    match fs::symlink_metadata(&cur) {
                        Ok(_meta) => {
                            let resolved = fs::canonicalize(&cur).map_err(|_| {
                                format!(
                                    "{}: dangling symlink or broken path `{}` rejected",
                                    label,
                                    rel.display()
                                )
                            })?;
                            if !resolved.starts_with(&canon_root) {
                                return Err(format!(
                                    "{}: symlink/canonical target `{}` escapes confined root",
                                    label,
                                    rel.display()
                                ));
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                        Err(e) => {
                            return Err(format!("{}: metadata inspection failed: {}", label, e));
                        }
                    }
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!("{}: root inspection failed: {}", label, e));
        }
    }

    Ok(root.join(rel))
}

/// Confined filesystem adapter restricting all reads and writes to `sandbox_root`.
#[derive(Clone, Debug)]
pub struct FsAdapter {
    sandbox_root: PathBuf,
}

impl FsAdapter {
    pub fn new<P: Into<PathBuf>>(sandbox_root: P) -> Self {
        Self {
            sandbox_root: sandbox_root.into(),
        }
    }

    pub fn root(&self) -> &Path {
        &self.sandbox_root
    }

    /// Validates that `rel_path` contains only normal relative components (no `..`, no root/prefix)
    /// and does not traverse symlinks/junctions outside `sandbox_root`.
    pub fn resolve_confined_path(&self, rel_path: &str) -> Result<PathBuf, String> {
        resolve_confined_under(
            &self.sandbox_root,
            Path::new(rel_path),
            "FsAdapter",
            "confined sandbox root",
        )
    }

    /// Writes `data` to `rel_path` inside `sandbox_root`.
    pub fn write_bytes(&self, rel_path: &str, data: &[u8]) -> Result<PathBuf, String> {
        let full = self.resolve_confined_path(rel_path)?;
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("FsAdapter mkdir error: {}", e))?;
        }
        // Re-verify after parent creation so a pre-existing symlink at leaf or parent cannot escape
        let verified = self.resolve_confined_path(rel_path)?;
        fs::write(&verified, data).map_err(|e| format!("FsAdapter write error: {}", e))?;
        Ok(verified)
    }

    /// Reads bytes from `rel_path` inside `sandbox_root`.
    pub fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, String> {
        let full = self.resolve_confined_path(rel_path)?;
        fs::read(&full).map_err(|e| format!("FsAdapter read error: {}", e))
    }
}

/// Baseline OS environment variables selectively forwarded to isolated child processes.
pub const SAFE_CHILD_ENV_VARS: &[&str] = &[
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "TEMP",
    "TMP",
    "HOME",
    "USERPROFILE",
    "LANG",
];

/// Structured result from executing an allowlisted child process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessExecutionOutput {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub formatted: String,
}

/// Default maximum wall-clock execution time for child processes (in seconds).
pub const DEFAULT_CMD_TIMEOUT_SECS: u64 = 30;

/// Safe dev/build binary allowlist enforced by `--profile agent-guard` when `--allow-bin` is omitted.
pub const AGENT_GUARD_ALLOWLIST: &[&str] =
    &["cargo", "rustc", "python", "git", "node", "npm", "pytest"];

/// Maximum bytes retained in memory from each child `stdout`/`stderr` pipe reader thread.
const MAX_CAPTURED_PIPE_BYTES: usize = 64 * 1024;

/// Strict allowlist-enforcing external process adapter.
#[derive(Clone, Debug)]
pub struct ProcessAdapter {
    allowlist: Vec<String>,
    workspace_root: Option<PathBuf>,
    cmd_timeout: Duration,
    allow_unsafe_shell: bool,
}

impl Default for ProcessAdapter {
    fn default() -> Self {
        Self::new(vec!["echo".to_string(), "hostname".to_string()])
    }
}

impl ProcessAdapter {
    pub fn new(allowlist: Vec<String>) -> Self {
        Self {
            allowlist,
            workspace_root: None,
            cmd_timeout: Duration::from_secs(DEFAULT_CMD_TIMEOUT_SECS),
            allow_unsafe_shell: false,
        }
    }

    /// Sets the maximum execution duration before a child process is killed.
    pub fn set_cmd_timeout(&mut self, timeout: Duration) {
        self.cmd_timeout = timeout.max(Duration::from_millis(1));
    }

    /// Returns the configured child process execution timeout.
    pub fn cmd_timeout(&self) -> Duration {
        self.cmd_timeout
    }

    /// Controls whether interactive shell binaries may be registered via `register_binary`.
    pub fn set_allow_unsafe_shell(&mut self, allow: bool) {
        self.allow_unsafe_shell = allow;
    }

    /// Returns whether interactive shell binaries are permitted for registration.
    pub fn allow_unsafe_shell(&self) -> bool {
        self.allow_unsafe_shell
    }

    /// Replaces the current allowlist with validated `binaries` (still enforcing `allow_unsafe_shell`).
    pub fn clear_and_set_allowlist(&mut self, binaries: &[&str]) -> Result<(), String> {
        self.allowlist.clear();
        for &bin in binaries {
            self.register_binary(bin)?;
        }
        Ok(())
    }

    /// Returns `true` if `binary` is a known interactive shell blocked by default.
    pub fn is_interactive_shell_binary(binary: &str) -> bool {
        const BLOCKED_SHELLS: &[&str] = &[
            "cmd",
            "cmd.exe",
            "powershell",
            "powershell.exe",
            "pwsh",
            "pwsh.exe",
            "bash",
            "sh",
            "zsh",
            "wsl",
            "wsl.exe",
        ];
        let lower = binary.trim().to_ascii_lowercase();
        BLOCKED_SHELLS.iter().any(|&s| s == lower)
    }

    /// Confines child process execution (`current_dir` and path-like arguments) to `workspace_root`.
    pub fn set_workspace_root(&mut self, workspace_root: Option<PathBuf>) {
        self.workspace_root = workspace_root;
    }

    /// Returns the configured confined workspace root, if set.
    pub fn workspace_root(&self) -> Option<&Path> {
        self.workspace_root.as_deref()
    }

    /// Validates a binary name (non-empty, no `/`, `\`, `..`, whitespace, or NUL).
    pub fn is_valid_binary_name(binary: &str) -> bool {
        !binary.is_empty()
            && !binary.contains('/')
            && !binary.contains('\\')
            && !binary.contains("..")
            && !binary.contains('\0')
            && !binary.chars().any(char::is_whitespace)
    }

    /// Registers a single binary name into the runtime allowlist after strict name validation.
    pub fn register_binary(&mut self, binary: &str) -> Result<(), String> {
        if !Self::is_valid_binary_name(binary) {
            return Err(format!(
                "ProcessAdapter: invalid binary name `{}` (must be non-empty without /, \\, .., or whitespace)",
                binary
            ));
        }
        if !self.allow_unsafe_shell && Self::is_interactive_shell_binary(binary) {
            return Err(format!(
                "ProcessAdapter: interactive shell binary `{}` is blocked by default (pass --allow-unsafe-shell to opt in)",
                binary
            ));
        }
        if !self.allowlist.iter().any(|allowed| allowed == binary) {
            self.allowlist.push(binary.to_string());
        }
        Ok(())
    }

    /// Registers one or more comma-separated binary names (for `--allow-bin <bins>`).
    pub fn register_binaries_csv(&mut self, csv: &str) -> Result<usize, String> {
        let mut added = 0usize;
        for part in csv.split(',') {
            let trimmed = part.trim();
            self.register_binary(trimmed)?;
            added += 1;
        }
        Ok(added)
    }

    /// Returns a read-only view of the current allowlist.
    pub fn allowlist(&self) -> &[String] {
        &self.allowlist
    }

    /// Checks whether `binary` is valid and present on the strict allowlist.
    pub fn is_binary_allowed(&self, binary: &str) -> bool {
        Self::is_valid_binary_name(binary) && self.allowlist.iter().any(|allowed| allowed == binary)
    }

    /// Validates arguments to ensure no shell metacharacter or NUL byte injection.
    pub fn validate_args(args: &[&str]) -> Result<(), String> {
        const FORBIDDEN: &[char] = &['&', '|', ';', '`', '$', '>', '<', '\n', '\r', '\0'];
        for &arg in args {
            if arg.chars().any(|c| FORBIDDEN.contains(&c)) {
                return Err(format!(
                    "ProcessAdapter: forbidden metacharacter in argument `{}`",
                    arg
                ));
            }
        }
        Ok(())
    }

    fn truncate_output(bytes: &[u8], max_chars: usize) -> String {
        let lossy = String::from_utf8_lossy(bytes);
        let trimmed = lossy.trim();
        let mut out = String::new();
        for (count, ch) in trimmed.chars().enumerate() {
            if count >= max_chars {
                out.push_str("...");
                break;
            }
            match ch {
                '\n' | '\r' => out.push(' '),
                c => out.push(c),
            }
        }
        out
    }

    /// Validates a single argument against workspace path traversal, drive/root prefixes, and escaping symlinks.
    fn validate_workspace_arg(ws_root: &Path, arg: &str) -> Result<(), String> {
        let candidate_str = if let Some((flag, val)) = arg.split_once('=') {
            if flag.starts_with('-') && !val.is_empty() {
                val
            } else {
                arg
            }
        } else {
            arg
        };

        let p = Path::new(candidate_str);
        for comp in p.components() {
            if matches!(
                comp,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            ) {
                return Err(format!(
                    "ProcessAdapter: argument `{}` escapes confined workspace",
                    arg
                ));
            }
        }

        let is_url = candidate_str.starts_with("http://") || candidate_str.starts_with("https://");
        let has_path_sep = candidate_str.contains('/') || candidate_str.contains('\\');
        if !is_url && (has_path_sep || fs::symlink_metadata(ws_root.join(p)).is_ok()) {
            resolve_confined_under(ws_root, p, "ProcessAdapter", "confined workspace")?;
        }
        Ok(())
    }

    /// Builds an environment-isolated `Command` (`.env_clear()` + safe baseline `SAFE_CHILD_ENV_VARS`)
    /// after validating binary allowlist, argument safety, and optional `--workspace` confinement.
    pub fn build_isolated_command(&self, binary: &str, args: &[&str]) -> Result<Command, String> {
        if !self.is_binary_allowed(binary) {
            return Err(format!(
                "ProcessAdapter: binary `{}` is not in allowlist",
                binary
            ));
        }
        Self::validate_args(args)?;
        if let Some(ws_root) = &self.workspace_root {
            for &arg in args {
                Self::validate_workspace_arg(ws_root, arg)?;
            }
        }
        let mut cmd = Command::new(binary);
        cmd.args(args);
        if let Some(ws_root) = &self.workspace_root {
            cmd.current_dir(ws_root);
        }
        cmd.env_clear();
        for &key in SAFE_CHILD_ENV_VARS {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
        Ok(cmd)
    }

    fn spawn_bounded_pipe_reader<R: Read + Send + 'static>(
        mut pipe: R,
    ) -> std::thread::JoinHandle<Vec<u8>> {
        std::thread::spawn(move || {
            let mut captured = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        let remaining = MAX_CAPTURED_PIPE_BYTES.saturating_sub(captured.len());
                        if remaining > 0 {
                            let take = n.min(remaining);
                            captured.extend_from_slice(&chunk[..take]);
                        }
                    }
                    Err(_) => break,
                }
            }
            captured
        })
    }

    /// Executes an allowlisted binary with isolated environment, bounded pipe readers, and
    /// configurable wall-clock timeout, returning structured `ProcessExecutionOutput`.
    pub fn execute_detailed(
        &self,
        binary: &str,
        args: &[&str],
    ) -> Result<ProcessExecutionOutput, String> {
        let mut cmd = self.build_isolated_command(binary, args)?;
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("ProcessAdapter spawn error: {}", e))?;

        let stdout_handle = child.stdout.take().map(Self::spawn_bounded_pipe_reader);
        let stderr_handle = child.stderr.take().map(Self::spawn_bounded_pipe_reader);

        let deadline = Instant::now() + self.cmd_timeout;
        let timeout_secs = self.cmd_timeout.as_secs();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        if let Some(h) = stdout_handle {
                            let _ = h.join();
                        }
                        if let Some(h) = stderr_handle {
                            let _ = h.join();
                        }
                        return Err(format!(
                            "ProcessAdapter: command timed out after {}s",
                            timeout_secs
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stdout_handle {
                        let _ = h.join();
                    }
                    if let Some(h) = stderr_handle {
                        let _ = h.join();
                    }
                    return Err(format!("ProcessAdapter wait error: {}", e));
                }
            }
        };

        let raw_stdout = stdout_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let raw_stderr = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();

        let exit_code = status.code();
        let code = exit_code.map_or_else(|| "signal".to_string(), |c| c.to_string());
        let stdout = Self::truncate_output(&raw_stdout, 256);
        let stderr = Self::truncate_output(&raw_stderr, 256);
        let formatted = format!(
            "exit_code={} stdout=\"{}\" stderr=\"{}\"",
            code, stdout, stderr
        );
        Ok(ProcessExecutionOutput {
            exit_code,
            stdout,
            stderr,
            formatted,
        })
    }

    /// Executes an allowlisted binary with isolated environment and validated arguments,
    /// returning exit code and truncated stdout/stderr.
    pub fn execute(&self, binary: &str, args: &[&str]) -> Result<String, String> {
        self.execute_detailed(binary, args).map(|o| o.formatted)
    }

    /// Executes an allowlisted binary after enforcing `TwoLayerBarrier` (Layer 1 & Layer 2),
    /// strict binary allowlist validation, and shell-metacharacter `validate_args`, returning structured output.
    pub fn execute_detailed_with_barrier(
        &self,
        binary: &str,
        args: &[&str],
        barrier: &mut TwoLayerBarrier,
        active_nodes: usize,
    ) -> Result<ProcessExecutionOutput, String> {
        let target_desc = if args.is_empty() {
            binary.to_string()
        } else {
            format!("{} {}", binary, args.join(" "))
        };
        match barrier.evaluate("process_exec", &target_desc, active_nodes, false) {
            BarrierVerdict::Allowed => self.execute_detailed(binary, args),
            BarrierVerdict::BlockedByLayer1Immutable(reason) => Err(reason.to_string()),
            BarrierVerdict::BlockedByLayer2Policy(pat) => {
                Err(format!("Blocked by Layer 2 policy: {}", pat))
            }
        }
    }

    /// Executes an allowlisted binary after enforcing `TwoLayerBarrier` (Layer 1 & Layer 2),
    /// strict binary allowlist validation, and shell-metacharacter `validate_args`.
    pub fn execute_with_barrier(
        &self,
        binary: &str,
        args: &[&str],
        barrier: &mut TwoLayerBarrier,
        active_nodes: usize,
    ) -> Result<String, String> {
        self.execute_detailed_with_barrier(binary, args, barrier, active_nodes)
            .map(|o| o.formatted)
    }
}

/// Transport mode for `JsonRpcAdapter` (`Tcp` or `Stdio`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonRpcTransport {
    Stdio,
    Tcp(String),
}

/// Pure-`std` JSON-RPC 2.0 adapter supporting both `Tcp` and `Stdio`.
#[derive(Clone, Debug)]
pub struct JsonRpcAdapter {
    pub transport: JsonRpcTransport,
}

impl Default for JsonRpcAdapter {
    fn default() -> Self {
        Self {
            transport: JsonRpcTransport::Stdio,
        }
    }
}

impl JsonRpcAdapter {
    pub const fn new(transport: JsonRpcTransport) -> Self {
        Self { transport }
    }

    /// Escapes a string for safe inclusion in a JSON string literal.
    pub fn escape_json(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for ch in s.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c => out.push(c),
            }
        }
        out
    }

    /// Formats a JSON-RPC 2.0 request line.
    pub fn format_request(id: u64, method: &str, params_str: &str) -> String {
        format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"{}\",\"params\":\"{}\"}}",
            id,
            Self::escape_json(method),
            Self::escape_json(params_str)
        )
    }

    /// Formats a JSON-RPC 2.0 response line.
    pub fn format_response(id: u64, result_json: &str) -> String {
        format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{}}}",
            id, result_json
        )
    }

    /// Extracts a top-level string field `"<key>":"<value>"` from a minimal JSON-RPC line.
    pub fn extract_string_field(json: &str, key: &str) -> Option<String> {
        let needle = format!("\"{}\":", key);
        let idx = json.find(&needle)?;
        let rest = json[idx + needle.len()..].trim_start();
        if !rest.starts_with('"') {
            return None;
        }
        let mut chars = rest[1..].chars();
        let mut out = String::new();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(escaped) = chars.next() {
                    out.push(escaped);
                }
            } else if c == '"' {
                return Some(out);
            } else {
                out.push(c);
            }
        }
        None
    }

    /// Sends a single line-delimited JSON-RPC 2.0 request over TCP and reads a single-line reply.
    pub fn send_tcp(addr: &str, request_line: &str) -> Result<String, String> {
        let mut stream =
            TcpStream::connect(addr).map_err(|e| format!("JsonRpcAdapter TCP connect: {}", e))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        stream
            .write_all(request_line.as_bytes())
            .and_then(|_| stream.write_all(b"\n"))
            .and_then(|_| stream.flush())
            .map_err(|e| format!("JsonRpcAdapter TCP write: {}", e))?;

        let mut reader = BufReader::new(stream);
        let mut reply = String::new();
        reader
            .read_line(&mut reply)
            .map_err(|e| format!("JsonRpcAdapter TCP read: {}", e))?;
        Ok(reply.trim().to_string())
    }
}

/// Unified registry holding all confined external tool adapters (`FsAdapter`, `ProcessAdapter`, `JsonRpcAdapter`).
#[derive(Clone, Debug)]
pub struct ToolRegistry {
    pub fs_adapter: FsAdapter,
    pub process_adapter: ProcessAdapter,
    pub jsonrpc_adapter: JsonRpcAdapter,
}

impl ToolRegistry {
    pub fn new<P: Into<PathBuf>>(sandbox_root: P) -> Self {
        Self {
            fs_adapter: FsAdapter::new(sandbox_root),
            process_adapter: ProcessAdapter::default(),
            jsonrpc_adapter: JsonRpcAdapter::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sensory_port_uses_actual_payload_bytes() {
        let mut port = SensoryPort::new();
        let p1 = port.encode("text", b"alpha_signal_001");
        let p2 = port.encode("text", b"omega_payload_999");

        // Same channel ("text") but different payload bytes MUST produce distinct hashes and sensory drives
        assert_ne!(p1.payload_crc32, p2.payload_crc32);
        assert_ne!(p1.payload_fnv1a64, p2.payload_fnv1a64);
        assert_ne!(p1.sensory_drive, p2.sensory_drive);
    }

    #[test]
    fn test_fs_adapter_confines_paths_strictly_to_sandbox() {
        let adapter = FsAdapter::new("sandbox_test_nonexistent");
        assert!(adapter.resolve_confined_path("notes/log.txt").is_ok());
        assert!(adapter.resolve_confined_path("../outside.txt").is_err());
        assert!(adapter.resolve_confined_path("/etc/passwd").is_err());
        assert!(adapter
            .resolve_confined_path("C:\\Windows\\System32\\cmd.exe")
            .is_err());
        assert!(adapter.resolve_confined_path("bad\0path.txt").is_err());
    }

    #[test]
    fn test_fs_adapter_rejects_symlinks_and_dangling_links_escaping_sandbox() {
        let mut base = std::env::temp_dir();
        base.push(format!("lak_symlink_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let sandbox = base.join("sandbox");
        let outside = base.join("outside_secret_dir");
        fs::create_dir_all(&sandbox).expect("mkdir sandbox");
        fs::create_dir_all(&outside).expect("mkdir outside");
        fs::write(outside.join("secret.txt"), b"top_secret").expect("write outside");

        let link_dir = sandbox.join("escape_link");
        let link_created = if cfg!(windows) {
            Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &link_dir.to_string_lossy(),
                    &outside.to_string_lossy(),
                ])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        } else {
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&outside, &link_dir).is_ok()
            }
            #[cfg(not(unix))]
            {
                false
            }
        };

        assert!(
            link_created,
            "failed to create directory symlink/junction for test"
        );

        let adapter = FsAdapter::new(&sandbox);
        // Active symlink/junction pointing outside sandbox must be rejected
        let res_active = adapter.resolve_confined_path("escape_link/secret.txt");
        assert!(
            res_active.is_err(),
            "active symlink escape must be rejected, got {:?}",
            res_active
        );

        // Removing target turns the junction/symlink into a dangling link — must still be rejected
        fs::remove_dir_all(&outside).expect("remove outside target");
        let res_dangling = adapter.resolve_confined_path("escape_link/new_file.txt");
        assert!(
            res_dangling.is_err(),
            "dangling symlink must be rejected, got {:?}",
            res_dangling
        );

        // Normal file inside sandbox succeeds
        assert!(adapter.write_bytes("ok/data.txt", b"safe").is_ok());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_process_adapter_env_isolation_strips_secrets() {
        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = ENV_LOCK.lock().expect("env lock");

        std::env::set_var("LAK_API_KEY", "super_secret_lak_token_999");
        std::env::set_var("CUSTOM_HOST_SECRET", "do_not_leak");

        let adapter = ProcessAdapter::default();
        let cmd = adapter
            .build_isolated_command("hostname", &[])
            .expect("build isolated command");

        let envs: Vec<(String, Option<String>)> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|val| val.to_string_lossy().into_owned()),
                )
            })
            .collect();

        assert!(
            !envs
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("LAK_API_KEY")),
            "LAK_API_KEY must be stripped from child env: {:?}",
            envs
        );
        assert!(
            !envs
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("CUSTOM_HOST_SECRET")),
            "CUSTOM_HOST_SECRET must be stripped from child env: {:?}",
            envs
        );
        for (k, _) in &envs {
            assert!(
                SAFE_CHILD_ENV_VARS.iter().any(|allowed| allowed == k),
                "unexpected env var `{}` forwarded to child process",
                k
            );
        }

        std::env::remove_var("LAK_API_KEY");
        std::env::remove_var("CUSTOM_HOST_SECRET");
    }

    #[test]
    fn test_process_adapter_allowlist_and_arg_validation() {
        let proc_adapter = ProcessAdapter::default();
        assert!(proc_adapter.is_binary_allowed("echo"));
        assert!(!proc_adapter.is_binary_allowed("powershell"));
        assert!(!proc_adapter.is_binary_allowed("../bin/sh"));
        assert!(ProcessAdapter::validate_args(&["hello", "world"]).is_ok());
        assert!(ProcessAdapter::validate_args(&["hello; rm -rf /"]).is_err());
        assert!(ProcessAdapter::validate_args(&["hello\0world"]).is_err());
    }

    #[test]
    fn test_process_adapter_runtime_registration_and_barrier() {
        let mut proc_adapter = ProcessAdapter::default();
        let mut barrier = TwoLayerBarrier::new();

        // Default allowlist strictly remains ["echo", "hostname"]
        assert_eq!(proc_adapter.allowlist(), &["echo", "hostname"]);
        assert!(!proc_adapter.is_binary_allowed("python"));
        assert!(proc_adapter
            .execute_with_barrier("python", &["--version"], &mut barrier, 7)
            .is_err());

        // Path-separated, whitespace, or empty binary names are rejected
        assert!(proc_adapter.register_binary("").is_err());
        assert!(proc_adapter.register_binary("../sh").is_err());
        assert!(proc_adapter.register_binary("/usr/bin/env").is_err());
        assert!(proc_adapter.register_binary("C:\\cmd.exe").is_err());
        assert!(proc_adapter.register_binary("bad bin").is_err());
        assert!(proc_adapter.register_binaries_csv("git,").is_err());

        // Valid comma-separated registration succeeds
        assert_eq!(proc_adapter.register_binaries_csv("python,git").unwrap(), 2);
        assert!(proc_adapter.is_binary_allowed("python"));
        assert!(proc_adapter.is_binary_allowed("git"));

        // Registered binary still cannot bypass TwoLayerBarrier Layer 1 or validate_args
        assert!(proc_adapter
            .execute_with_barrier("python", &["../secret.py"], &mut barrier, 7)
            .is_err());
        assert_eq!(barrier.layer1_blocks, 1);
        assert!(proc_adapter
            .execute_with_barrier("python", &["ok;whoami"], &mut barrier, 7)
            .is_err());
    }

    #[test]
    fn test_jsonrpc_adapter_formatting_and_parsing() {
        let req = JsonRpcAdapter::format_request(7, "pulse", "text:hello");
        assert_eq!(
            JsonRpcAdapter::extract_string_field(&req, "method").as_deref(),
            Some("pulse")
        );
        assert_eq!(
            JsonRpcAdapter::extract_string_field(&req, "params").as_deref(),
            Some("text:hello")
        );
    }

    #[test]
    fn test_motor_port_dispatch_process_probe_executes_and_layer1_blocks() {
        let mut sensory = SensoryPort::new();
        let mut motor = MotorPort::new();
        let mut tools = ToolRegistry::new("sandbox_motor_test");
        let mut barrier = TwoLayerBarrier::new();

        // Register `hostname` (already default allowlisted, also test `bin=` format)
        let pulse_ok = sensory.encode("proc", b"bin=hostname");
        let intent_ok = motor.build_intent(&pulse_ok, 0, 0.9);
        assert_eq!(intent_ok.action_kind, MotorActionKind::ProcessProbe);
        let res = motor
            .dispatch(&intent_ok, &mut tools, &mut barrier, 7)
            .expect("safe allowlisted process should execute");
        assert!(res.executed);
        assert_eq!(res.adapter_name, "ProcessAdapter");
        assert!(res.output.contains("exit_code=0"));
        assert!(res.output.contains("stdout=\""));
        assert_eq!(barrier.layer1_blocks, 0);

        // Destructive command must be blocked by TwoLayerBarrier Layer 1 before Command::new runs
        tools
            .process_adapter
            .register_binary("git")
            .expect("register git");
        let pulse_bad = sensory.encode("proc", b"git status; rm -rf /");
        let intent_bad = motor.build_intent(&pulse_bad, 0, 0.9);
        let err = motor
            .dispatch(&intent_bad, &mut tools, &mut barrier, 7)
            .expect_err("destructive command must be blocked by Layer 1");
        assert!(err.contains("Layer 1 Law Violation"));
        assert_eq!(barrier.layer1_blocks, 1);
    }

    #[test]
    fn test_motor_port_dispatch_jsonrpc_tcp_real_and_error() {
        use std::net::TcpListener;
        use std::thread;

        let mut sensory = SensoryPort::new();
        let mut motor = MotorPort::new();
        let mut tools = ToolRegistry::new("sandbox_rpc_test");
        let mut barrier = TwoLayerBarrier::new();

        // Attempting JsonRpcPing against an unreachable host:port must return a clean TCP error, never fake success
        let closed_pulse = sensory.encode("jsonrpc", b"127.0.0.1:59999");
        let closed_intent = motor.build_intent(&closed_pulse, 0, 0.9);
        assert_eq!(closed_intent.action_kind, MotorActionKind::JsonRpcPing);
        let err = motor
            .dispatch(&closed_intent, &mut tools, &mut barrier, 7)
            .expect_err("unreachable port must return connection error");
        assert!(err.contains("JsonRpcAdapter TCP"));

        // When the environment allows loopback sockets, also verify live TCP request/response roundtrip
        if let Ok(listener) = TcpListener::bind("127.0.0.1:0") {
            let addr = listener.local_addr().expect("local addr");
            let handle = thread::spawn(move || {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut line = String::new();
                    let _ = reader.read_line(&mut line);
                    let resp = JsonRpcAdapter::format_response(1, "{\"pong\":true}");
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(b"\n");
                    let _ = stream.flush();
                }
            });

            let pulse = sensory.encode("jsonrpc", addr.to_string().as_bytes());
            let intent = motor.build_intent(&pulse, 0, 0.9);
            match motor.dispatch(&intent, &mut tools, &mut barrier, 7) {
                Ok(res) => {
                    assert!(res.executed);
                    assert_eq!(res.adapter_name, "JsonRpcAdapter");
                    assert!(res.output.contains("\"pong\":true"));
                }
                Err(e) => {
                    // In restricted sandboxes, outbound connect may be denied with WSAEACCES (10013)
                    assert!(e.contains("JsonRpcAdapter TCP"));
                }
            }
            drop(handle);
        }
    }

    #[test]
    fn test_process_adapter_blocks_interactive_shells_by_default() {
        let mut proc_adapter = ProcessAdapter::default();

        for shell in &[
            "powershell",
            "PowerShell.EXE",
            "cmd",
            "CMD.exe",
            "pwsh",
            "pwsh.exe",
            "bash",
            "sh",
            "zsh",
            "wsl",
            "wsl.exe",
        ] {
            let err = proc_adapter
                .register_binary(shell)
                .expect_err("interactive shell must be rejected by default");
            assert!(err.contains("blocked by default"));
            assert!(!proc_adapter.is_binary_allowed(shell));
        }

        // CSV registration with a shell must also fail by default
        assert!(proc_adapter
            .register_binaries_csv("git,powershell")
            .is_err());

        // Explicit opt-in allows registration
        proc_adapter.set_allow_unsafe_shell(true);
        assert!(proc_adapter.register_binary("powershell").is_ok());
        assert!(proc_adapter.is_binary_allowed("powershell"));
    }

    #[test]
    fn test_process_adapter_timeout_kills_sleeping_child() {
        let mut proc_adapter = ProcessAdapter::default();
        let mut barrier = TwoLayerBarrier::new();
        proc_adapter.set_cmd_timeout(Duration::from_secs(1));

        #[cfg(windows)]
        let (bin, args): (&str, &[&str]) = ("ping", &["-n", "6", "127.0.0.1"]);
        #[cfg(not(windows))]
        let (bin, args): (&str, &[&str]) = ("sleep", &["5"]);

        proc_adapter
            .register_binary(bin)
            .expect("register sleep binary");

        let started = Instant::now();
        let err = proc_adapter
            .execute_detailed_with_barrier(bin, args, &mut barrier, 7)
            .expect_err("sleeping child must be killed on timeout");
        assert!(
            err.contains("ProcessAdapter: command timed out after 1s"),
            "unexpected error: {}",
            err
        );
        assert!(started.elapsed() < Duration::from_secs(4));
    }
}
