//! Step 6: Closed-Loop Runtime (`AutomatonRuntime`) wiring:
//! `Flexible Input` -> `Sensing` -> `Processing (NFSM + ProbabilityNet)` -> `Transport` ->
//! `Barrier` -> `MotorPort` -> `FreeEnergyLoop` -> `AuditLog`, supporting `--cli`,
//! `Graceful Freeze`, and `--serve <addr>`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::diagnostics::{constant_time_eq, redact_secrets};
use crate::grid::{PhysicalKernel, TickReport};
use crate::persistence::{AuditLog, KernelSnapshot, TeamShardSnapshot};
use crate::ports::{
    resolve_confined_under, FsAdapter, GenericPulse, JsonRpcAdapter, MotorExecutionResult,
    MotorIntent, MotorPort, ProcessExecutionOutput, SensoryPort, ToolRegistry,
    AGENT_GUARD_ALLOWLIST, DEFAULT_CMD_TIMEOUT_SECS,
};
use crate::team::{
    ActorUnit, BarrierVerdict, ConstructionRepairSubsystem, DefenseSubsystem, LivingTeam,
    UnitSpecialization,
};
use crate::tier::{DEFAULT_TEAM_COUNT, MAX_NODES, TEAM_CAPACITY_LIMIT, TIER_NAME};

/// Maximum allowed HTTP request body length (`Content-Length` ceiling: 65,536 bytes).
pub const MAX_HTTP_BODY_BYTES: usize = 65_536;

/// Short I/O timeout applied to accepted TCP connections to mitigate Slow-Loris stalls.
pub const TCP_IO_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum concurrent client handler threads accepted by `--serve`.
const MAX_CONCURRENT_TCP_CLIENTS: usize = 32;

/// Maximum iterations permitted in a single bounded multi-step build/repair loop.
pub const MAX_BUILD_LOOP_ITERATIONS: usize = 16;

/// Maximum candidate options permitted in a single `workspace_adaptive_route` call.
pub const MAX_ADAPTIVE_ROUTE_OPTIONS: usize = 16;

/// Consecutive identical failing command calls without a file edit before the `NfsmNetwork`
/// Inhibitor circuit breaker trips.
pub const INHIBITOR_CIRCUIT_BREAKER_THRESHOLD: u32 = 3;

/// Candidate command option evaluated by `AutomatonRuntime::run_adaptive_route`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdaptiveRouteOption {
    pub binary: String,
    pub args: Vec<String>,
    pub label: Option<String>,
}

/// Recorded execution attempt for a single option inside `AutomatonRuntime::run_adaptive_route`.
#[derive(Clone, Debug, PartialEq)]
pub struct AdaptiveRouteAttempt {
    pub attempt_index: usize,
    pub option_index: usize,
    pub label: String,
    pub command: String,
    pub pathway: usize,
    pub score_before: f32,
    pub weight_before: f32,
    pub weight_after: f32,
    pub free_energy: f32,
    pub exit_code: Option<i32>,
    pub succeeded: bool,
    pub output_summary: String,
}

/// Summary report returned by `AutomatonRuntime::run_adaptive_route`.
#[derive(Clone, Debug, PartialEq)]
pub struct AdaptiveRouteReport {
    pub task: String,
    pub routed_team: usize,
    pub feature_bucket: usize,
    pub converged: bool,
    pub winning_option_index: Option<usize>,
    pub winning_label: Option<String>,
    pub winning_pathway: Option<usize>,
    pub attempts: Vec<AdaptiveRouteAttempt>,
}

/// Evaluation of a single candidate strategy returned by `AutomatonRuntime::recommend_strategy`.
#[derive(Clone, Debug, PartialEq)]
pub struct StrategyCandidateEvaluation {
    pub option_index: usize,
    pub label: String,
    pub command: String,
    pub pathway: usize,
    pub score: f32,
    pub weight: f32,
    pub success_rate: f32,
    pub total_runs: u32,
    pub avg_latency_ms: u32,
    pub failure_streak: u16,
    pub flagged_failing: bool,
    pub status_tag: String,
}

/// Report returned by `AutomatonRuntime::recommend_strategy` (`workspace_recommend_strategy`).
#[derive(Clone, Debug, PartialEq)]
pub struct StrategyRecommendationReport {
    pub task: String,
    pub routed_team: usize,
    pub feature_bucket: usize,
    pub recommended_option_index: usize,
    pub recommended_label: String,
    pub recommended_command: String,
    pub recommended_pathway: usize,
    pub estimated_tokens_saved: u64,
    pub candidates: Vec<StrategyCandidateEvaluation>,
}

/// Evaluation of a single candidate workspace skill/rule evaluated by
/// `AutomatonRuntime::inject_workspace_skills`.
#[derive(Clone, Debug, PartialEq)]
pub struct SkillCandidateSummary {
    pub rel_path: String,
    pub title: String,
    pub pathway_index: usize,
    pub score: f32,
    pub probability_weight: f32,
    pub keyword_hits: usize,
    pub bytes: usize,
    pub selected: bool,
}

/// Selective skill injection report returned by `AutomatonRuntime::inject_workspace_skills`
/// (`workspace_inject_skills`).
#[derive(Clone, Debug, PartialEq)]
pub struct SkillInjectionReport {
    pub task: String,
    pub routed_team: usize,
    pub feature_bucket: usize,
    pub total_skills_scanned: usize,
    pub skills_selected: usize,
    pub skills_pruned: usize,
    pub context_tokens_saved: u64,
    pub dlp_redacted: usize,
    pub injected_content: String,
    pub candidates: Vec<SkillCandidateSummary>,
}

/// Candidate file edit + build/test command executed in one iteration of the multi-step loop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildRepairCandidate {
    pub rel_path: String,
    pub file_contents: Vec<u8>,
    pub binary: String,
    pub args: Vec<String>,
}

/// Recorded outcome of a single build/repair iteration with `FreeEnergyLoop` reinforcement/penalty telemetry.
#[derive(Clone, Debug, PartialEq)]
pub struct BuildStepOutcome {
    pub iteration: usize,
    pub rel_path: String,
    pub command: String,
    pub exit_code: Option<i32>,
    pub succeeded: bool,
    pub stdout: String,
    pub stderr: String,
    pub routed_team: usize,
    pub pathway: usize,
    pub weight_before: f32,
    pub weight_after: f32,
    pub free_energy: f32,
}

/// Summary report returned by `AutomatonRuntime::run_build_repair_loop`.
#[derive(Clone, Debug, PartialEq)]
pub struct BuildLoopReport {
    pub converged: bool,
    pub iterations_run: usize,
    pub max_iterations: usize,
    pub final_exit_code: Option<i32>,
    pub steps: Vec<BuildStepOutcome>,
}

/// Independent 7-cell team shard (`1` `PhysicalKernel` grid + `1` `LivingTeam` with `MAX_NODES = 7`).
#[derive(Clone, Debug)]
pub struct TeamShard {
    pub team_id: usize,
    pub kernel: PhysicalKernel,
    pub team: LivingTeam,
    pub learned_signatures: [u64; TEAM_CAPACITY_LIMIT],
    pub signature_count: u8,
}

impl TeamShard {
    /// Returns `true` if `sig` is already tracked in this team's `learned_signatures`.
    #[inline]
    pub fn contains_signature(&self, sig: u64) -> bool {
        let count = (self.signature_count as usize).min(TEAM_CAPACITY_LIMIT);
        self.learned_signatures[..count].contains(&sig)
    }

    /// Returns `true` if this team has reached `TEAM_CAPACITY_LIMIT` (`9`) distinct signatures.
    #[inline]
    pub fn is_full(&self) -> bool {
        (self.signature_count as usize) >= TEAM_CAPACITY_LIMIT
    }

    /// Registers `sig` in this team if already tracked or if `signature_count < TEAM_CAPACITY_LIMIT`.
    /// Returns `true` if `sig` is now tracked on this team, or `false` if the team was full.
    #[inline]
    pub fn register_signature(&mut self, sig: u64) -> bool {
        if self.contains_signature(sig) {
            return true;
        }
        let count = self.signature_count as usize;
        if count >= TEAM_CAPACITY_LIMIT {
            return false;
        }
        self.learned_signatures[count] = sig;
        self.signature_count = (count + 1) as u8;
        true
    }
}

/// Complete report for a single closed-loop step of the Living Automaton Kernel.
#[derive(Clone, Debug)]
pub struct ClosedLoopStepReport {
    pub routed_team: usize,
    pub tick_report: TickReport,
    pub active_nodes: usize,
    pub isolated_units: usize,
    pub repaired_units: usize,
    pub pulse: GenericPulse,
    pub selected_pathway: usize,
    pub pathway_confidence: f32,
    pub pathway_weight_before: f32,
    pub pathway_weight_after: f32,
    pub motor_intent: MotorIntent,
    pub barrier_verdict: BarrierVerdict,
    pub motor_result: Option<MotorExecutionResult>,
    pub motor_error: Option<String>,
    pub energy_remaining: u64,
    pub free_energy: f32,
    pub audit_head_hash: String,
}

/// Operational runtime profile controlling scope & allowlist specialization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeProfile {
    Standard,
    AgentGuard,
}

impl RuntimeProfile {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::AgentGuard => "agent-guard",
        }
    }
}

/// Complete closed-loop runtime combining sharded 7-cell `TeamShard`s (`PhysicalKernel` + `LivingTeam`),
/// `SensoryPort`, `MotorPort`, `ToolRegistry`, `KernelSnapshot`, and `AuditLog`.
pub struct AutomatonRuntime {
    pub kernel: PhysicalKernel,
    pub team: LivingTeam,
    pub teams: Vec<TeamShard>,
    pub last_routed_team: usize,
    pub sensory_port: SensoryPort,
    pub motor_port: MotorPort,
    pub tools: ToolRegistry,
    pub audit_log: AuditLog,
    pub snapshot_path: PathBuf,
    pub workspace_root: Option<PathBuf>,
    pub last_pulse: Option<GenericPulse>,
    pub api_key: Option<String>,
    pub last_failed_cmd: Option<String>,
    pub consecutive_cmd_failures: u32,
    pub active_profile: RuntimeProfile,
}

impl AutomatonRuntime {
    fn build_team_shards(
        base_kernel: &PhysicalKernel,
        base_team: &LivingTeam,
        team_count: usize,
    ) -> Vec<TeamShard> {
        let count = team_count.max(1);
        let mut shards = Vec::with_capacity(count);
        for team_id in 0..count {
            let mut team_clone = base_team.clone();
            if team_id > 0 {
                let seed =
                    0xC0FF_EE00_1234_5678u64 ^ (team_id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                team_clone.rng = crate::diagnostics::XorShift64::new(seed);
            }
            shards.push(TeamShard {
                team_id,
                kernel: base_kernel.clone(),
                team: team_clone,
                learned_signatures: [0u64; TEAM_CAPACITY_LIMIT],
                signature_count: 0,
            });
        }
        shards
    }

    /// Number of independent 7-cell teams in the horizontal shard pool.
    #[inline]
    pub fn team_count(&self) -> usize {
        self.teams.len().max(1)
    }

    /// Total cells across all sharded 7-cell teams (`teams * 7`).
    #[inline]
    pub fn total_cells(&self) -> usize {
        self.team_count() * MAX_NODES
    }

    /// Boots a new `AutomatonRuntime` using the active tier's `DEFAULT_TEAM_COUNT` or restores state from disk.
    pub fn boot_or_restore<P: Into<PathBuf>>(data_dir: P) -> Result<Self, String> {
        Self::boot_or_restore_with_teams(data_dir, DEFAULT_TEAM_COUNT)
    }

    /// Boots a new `AutomatonRuntime` with `team_count` independent 7-cell teams or restores state from disk.
    pub fn boot_or_restore_with_teams<P: Into<PathBuf>>(
        data_dir: P,
        team_count: usize,
    ) -> Result<Self, String> {
        let count = team_count.max(1);
        let dir = data_dir.into();
        std::fs::create_dir_all(&dir).map_err(|e| format!("runtime mkdir error: {}", e))?;

        let snapshot_path = dir.join("kernel.snap");
        let audit_path = dir.join("audit.log");
        let sandbox_dir = dir.join("sandbox");
        std::fs::create_dir_all(&sandbox_dir).map_err(|e| format!("sandbox mkdir error: {}", e))?;

        let mut kernel = PhysicalKernel::new();
        let mut team = LivingTeam::boot(&mut kernel.grid)
            .map_err(|e| format!("LivingTeam boot error: {}", e))?;
        let mut teams = Self::build_team_shards(&kernel, &team, count);
        let mut audit_log = AuditLog::open(&audit_path)?;

        if snapshot_path.exists() {
            let snap = KernelSnapshot::load_from_file(&snapshot_path)?;
            kernel.tick = snap.tick;
            kernel.grid = snap.grid.clone();
            team.nfsm = snap.nfsm.clone();
            team.prob_net = snap.prob_net.clone();
            team.barrier = snap.barrier.clone();
            team.tapes = snap.tapes.clone();
            team.energy = snap.energy;
            team.free_energy = snap.free_energy.clone();
            team.arena = snap.restore_arena().map_err(|e| e.to_string())?;
            if !snap.shards.is_empty() {
                let restore_count = teams.len().min(snap.shards.len());
                for (shard, shard_snap) in
                    teams.iter_mut().zip(snap.shards.iter()).take(restore_count)
                {
                    shard.kernel.tick = shard_snap.tick;
                    shard.kernel.grid = shard_snap.grid.clone();
                    shard.team.nfsm = shard_snap.nfsm.clone();
                    shard.team.prob_net = shard_snap.prob_net.clone();
                    shard.team.barrier = shard_snap.barrier.clone();
                    shard.team.tapes = shard_snap.tapes.clone();
                    shard.team.energy = shard_snap.energy;
                    shard.team.free_energy = shard_snap.free_energy.clone();
                    shard.team.arena = shard_snap.restore_arena().map_err(|e| e.to_string())?;
                    shard.learned_signatures = shard_snap.learned_signatures;
                    shard.signature_count = shard_snap.signature_count;
                }
                for shard in teams.iter_mut().skip(restore_count) {
                    shard.team.barrier = snap.barrier.clone();
                }
            } else {
                teams[0].kernel = kernel.clone();
                teams[0].team = team.clone();
                teams[0].learned_signatures = snap.learned_signatures;
                teams[0].signature_count = snap.signature_count;
                for shard in teams.iter_mut().skip(1) {
                    shard.team.barrier = team.barrier.clone();
                }
            }
            audit_log.append(
                kernel.tick,
                &format!(
                    "restore_snapshot teams={} total_cells={} active_nodes={} prob_updates={} layer2_rules={}",
                    count,
                    count * MAX_NODES,
                    team.arena.active_count(),
                    team.prob_net.update_count,
                    team.barrier.layer2_rules.len()
                ),
            )?;
        } else {
            audit_log.append(
                0,
                &format!(
                    "cold_boot tier={} teams={} total_cells={} max_nodes={} active_nodes={}",
                    TIER_NAME,
                    count,
                    count * MAX_NODES,
                    MAX_NODES,
                    team.arena.active_count()
                ),
            )?;
        }

        Ok(Self {
            kernel,
            team,
            teams,
            last_routed_team: 0,
            sensory_port: SensoryPort::new(),
            motor_port: MotorPort::new(),
            tools: ToolRegistry::new(sandbox_dir),
            audit_log,
            snapshot_path,
            workspace_root: None,
            last_pulse: None,
            api_key: None,
            last_failed_cmd: None,
            consecutive_cmd_failures: 0,
            active_profile: RuntimeProfile::Standard,
        })
    }

    /// Confines all file operations (`FsAdapter`) and process executions (`ProcessAdapter`)
    /// strictly inside `workspace_dir` (canonicalized and symlink-verified).
    pub fn set_workspace(&mut self, workspace_dir: &Path) -> Result<PathBuf, String> {
        if let Ok(meta) = std::fs::symlink_metadata(workspace_dir) {
            if meta.file_type().is_symlink() {
                let target = std::fs::canonicalize(workspace_dir)
                    .map_err(|_| "workspace path is a dangling symlink".to_string())?;
                if !target.is_dir() {
                    return Err("workspace target is not a directory".to_string());
                }
            }
        }
        std::fs::create_dir_all(workspace_dir)
            .map_err(|e| format!("workspace mkdir error: {}", e))?;
        let canon = std::fs::canonicalize(workspace_dir)
            .map_err(|e| format!("workspace canonicalize error: {}", e))?;
        if !canon.is_dir() {
            return Err("workspace path is not a directory".to_string());
        }
        self.tools.fs_adapter = FsAdapter::new(&canon);
        self.tools
            .process_adapter
            .set_workspace_root(Some(canon.clone()));
        self.workspace_root = Some(canon.clone());
        self.audit_log.append(
            self.kernel.tick,
            &format!("set_workspace path={}", canon.display()),
        )?;
        Ok(canon)
    }

    /// Resolves the active API key from CLI (`--api-key`) or falls back to `env_key` (`LAK_API_KEY`),
    /// ignoring empty or whitespace-only values.
    pub fn resolve_api_key(cli_key: Option<String>, env_key: Option<String>) -> Option<String> {
        let trim_non_empty = |s: String| {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        };
        match cli_key {
            Some(k) => trim_non_empty(k),
            None => env_key.and_then(trim_non_empty),
        }
    }

    /// Configures an optional API key token required on `--serve` HTTP and Raw TCP requests
    /// via `X-API-Key: <token>`, `Authorization: Bearer <token>`, or `LAK_API_KEY`.
    pub fn set_api_key(&mut self, api_key: Option<String>) {
        self.api_key = Self::resolve_api_key(api_key, None);
    }

    /// Configures the child-process execution timeout in seconds (must be >= 1).
    pub fn set_cmd_timeout_secs(&mut self, secs: u64) -> Result<(), String> {
        if secs == 0 {
            return Err("cmd_timeout_secs must be >= 1".to_string());
        }
        self.tools
            .process_adapter
            .set_cmd_timeout(std::time::Duration::from_secs(secs));
        Ok(())
    }

    /// Applies a specialized operational profile (e.g. `agent-guard` or `standard`) while
    /// preserving `100% Tabula Rasa` initial learning weights.
    pub fn apply_profile(&mut self, profile_name: &str) -> Result<(), String> {
        match profile_name.trim().to_ascii_lowercase().as_str() {
            "agent-guard" => {
                self.active_profile = RuntimeProfile::AgentGuard;
                self.tools.process_adapter.set_allow_unsafe_shell(false);
                self.tools
                    .process_adapter
                    .clear_and_set_allowlist(AGENT_GUARD_ALLOWLIST)?;
                self.set_cmd_timeout_secs(DEFAULT_CMD_TIMEOUT_SECS)?;
                self.audit_log.append(
                    self.kernel.tick,
                    &format!(
                        "profile_applied name=agent-guard allowlist={} timeout={}s",
                        AGENT_GUARD_ALLOWLIST.join(","),
                        DEFAULT_CMD_TIMEOUT_SECS
                    ),
                )?;
                Ok(())
            }
            "standard" | "default" => {
                self.active_profile = RuntimeProfile::Standard;
                Ok(())
            }
            other => Err(format!(
                "unknown profile `{}` (supported: agent-guard, standard)",
                other
            )),
        }
    }

    /// Resets all sharded 7-cell teams to a clean `Tabula Rasa` state (`active_nodes = 7` per team).
    pub fn reset_tabula_rasa(&mut self) -> Result<(), String> {
        let count = self.team_count();
        self.kernel = PhysicalKernel::new();
        self.team = LivingTeam::boot(&mut self.kernel.grid)
            .map_err(|e| format!("reset boot error: {}", e))?;
        self.teams = Self::build_team_shards(&self.kernel, &self.team, count);
        self.last_routed_team = 0;
        self.last_pulse = None;
        self.last_failed_cmd = None;
        self.consecutive_cmd_failures = 0;
        if self.snapshot_path.exists() {
            let _ = std::fs::remove_file(&self.snapshot_path);
        }
        self.audit_log.append(
            self.kernel.tick,
            &format!(
                "reset_tabula_rasa teams={} total_cells={} active_nodes={}",
                count,
                count * MAX_NODES,
                self.team.arena.active_count()
            ),
        )?;
        Ok(())
    }

    /// Parses an optional `team=<id>` or `team:<id>` selector from `channel` or `payload`.
    fn extract_team_override<'a>(
        channel: &'a str,
        payload: &'a [u8],
    ) -> (Option<usize>, &'a str, &'a [u8]) {
        if let Some(id_str) = channel
            .strip_prefix("team=")
            .or_else(|| channel.strip_prefix("team:"))
        {
            if let Ok(id) = id_str.trim().parse::<usize>() {
                return (Some(id), "text", payload);
            }
        }
        if let Ok(text) = std::str::from_utf8(payload) {
            let trimmed = text.trim_start();
            if let Some(after) = trimmed.strip_prefix("team=") {
                let mut parts = after.splitn(2, char::is_whitespace);
                if let Some(id_tok) = parts.next() {
                    if let Ok(id) = id_tok.parse::<usize>() {
                        let rem = parts.next().unwrap_or("").trim_start();
                        return (Some(id), channel, rem.as_bytes());
                    }
                }
            }
        }
        (None, channel, payload)
    }

    /// Computes the 64-bit FNV-1a signature for a raw payload (`fnv1a64(payload)`).
    #[inline]
    pub fn payload_fnv1a64(payload: &[u8]) -> u64 {
        crate::diagnostics::fnv1a64(payload)
    }

    /// Routes a payload signature (`sig` = `FNV-1a` 64-bit hash) across `TeamShard`s using
    /// Sticky Capacity-Aware Overflow Routing (`TEAM_CAPACITY_LIMIT = 9`):
    /// - If `explicit_team` is `Some(id)`, routes directly to `id % team_count` and registers `sig` if space permits.
    /// - Step 1 (Sticky): If any `TeamShard` already tracks `sig`, routes to that exact team.
    /// - Step 2 (Overflow): Otherwise, linearly probes `(primary + offset) % team_count` (`primary = (sig as usize) % team_count`)
    ///   for the first shard with `signature_count < TEAM_CAPACITY_LIMIT`, registers `sig` there, and routes to it.
    /// - Step 3 (Full Fallback): If all teams are at capacity, routes deterministically to `primary` without panicking.
    pub fn route_team_for_signature(&mut self, explicit_team: Option<usize>, sig: u64) -> usize {
        let count = self.team_count();
        if let Some(id) = explicit_team {
            let idx = id % count;
            self.teams[idx].register_signature(sig);
            return idx;
        }

        // Step 1 (Sticky): check if any shard already tracks `sig`
        for (idx, shard) in self.teams.iter().enumerate() {
            if shard.contains_signature(sig) {
                return idx;
            }
        }

        // Step 2 (Overflow): linear probe starting from `primary` for a shard with available capacity
        let primary = (sig as usize) % count;
        for offset in 0..count {
            let candidate = (primary + offset) % count;
            if !self.teams[candidate].is_full() {
                self.teams[candidate].register_signature(sig);
                return candidate;
            }
        }

        // Step 3 (Full Fallback): all shards are at capacity -> deterministic fallback to `primary`
        primary
    }

    /// Encodes a flexible input (`channel`, `payload`) via `SensoryPort`, injects physical
    /// excitations into the routed team's `Sensing` grid region, and stores it as the active pulse.
    pub fn ingest_pulse(&mut self, channel: &str, payload: &[u8]) -> Result<GenericPulse, String> {
        let (explicit_team, eff_channel, eff_payload) =
            Self::extract_team_override(channel, payload);
        let sig = Self::payload_fnv1a64(eff_payload);
        let pulse = self.sensory_port.encode(eff_channel, eff_payload);
        let team_idx = self.route_team_for_signature(explicit_team, sig);
        self.last_routed_team = team_idx;

        if let Some(sensing_unit) = self.teams[team_idx]
            .team
            .arena
            .get(UnitSpecialization::Sensing as usize)
            .cloned()
        {
            self.sensory_port.inject_into_grid(
                &pulse,
                &mut self.teams[team_idx].kernel.grid,
                sensing_unit.origin_x,
                sensing_unit.origin_y,
            );
        }
        self.audit_log.append(
            self.kernel.tick,
            &format!(
                "ingest_pulse team={} ch={} len={} crc32={:08x} fnv1a={:016x} bucket={}",
                team_idx,
                pulse.channel,
                pulse.payload.len(),
                pulse.payload_crc32,
                pulse.payload_fnv1a64,
                pulse.feature_bucket
            ),
        )?;
        self.last_pulse = Some(pulse.clone());
        Ok(pulse)
    }

    /// Executes one full closed-loop step on the deterministically routed 7-cell team shard:
    /// `Flexible Input` -> `Sensing` -> `Processing (NFSM + ProbabilityNet)` ->
    /// `Transport` -> `Barrier` -> `MotorPort` -> `FreeEnergyLoop` -> `AuditLog`.
    pub fn step_closed_loop(
        &mut self,
        override_input: Option<(&str, &[u8])>,
    ) -> Result<ClosedLoopStepReport, String> {
        // 1. Sensing: obtain or encode flexible input pulse and select target 7-cell team shard
        let pulse = if let Some((ch, bytes)) = override_input {
            self.ingest_pulse(ch, bytes)?
        } else if let Some(existing) = self.last_pulse.clone() {
            existing
        } else {
            self.ingest_pulse("heartbeat", b"tabula_rasa_idle_tick")?
        };
        let routed_team = self.last_routed_team % self.team_count();
        let next_global_tick = self.kernel.tick.saturating_add(1);

        // Synchronize shared Layer 1/Layer 2 barrier into the target shard before evaluation
        self.teams[routed_team].team.barrier = self.team.barrier.clone();

        // 2. Physical Grid Tick + Defense Fault Isolation + Construction/Repair on target shard
        let tick_report = self.teams[routed_team].kernel.step();
        let isolated = {
            let shard = &mut self.teams[routed_team];
            DefenseSubsystem::audit_and_isolate(
                &mut shard.team.arena,
                &shard.team.tapes,
                &mut shard.kernel.grid,
            )
        };
        let isolated_units = isolated.len();
        let repaired_units = if !isolated.is_empty() {
            let shard = &mut self.teams[routed_team];
            ConstructionRepairSubsystem::repair_isolated_units(
                &mut shard.team.arena,
                &mut shard.team.tapes,
                &mut shard.kernel.grid,
                &mut shard.team.control_c,
                &isolated,
            )
            .map_err(|e| e.to_string())?
        } else {
            0
        };

        // 3. Processing: Local neighborhood sensing + NFSM regulatory propagation + ProbabilityNet selection
        let (selected_pathway, pathway_confidence, pathway_weight_before, active_nodes) = {
            let shard = &mut self.teams[routed_team];
            let local_exc = shard
                .team
                .sample_local_neighborhood_excitation(&shard.kernel.grid);
            shard.team.nfsm.propagate(&pulse.sensory_drive, local_exc);

            let (sel_p, conf, _) = shard.team.prob_net.select_pathway(
                pulse.feature_bucket,
                pulse.payload_fnv1a64,
                &shard.team.nfsm,
            );
            let w_before = shard.team.prob_net.weight(pulse.feature_bucket, sel_p);
            let act_nodes = shard.team.arena.active_count();
            (sel_p, conf, w_before, act_nodes)
        };

        // 4. Transport: synthesize MotorIntent from Processing decision
        let motor_intent =
            self.motor_port
                .build_intent(&pulse, selected_pathway, pathway_confidence);

        // 5. Barrier: evaluate Layer 1 (Immutable Laws) and Layer 2 (Adaptive Policy)
        let barrier_verdict = self.teams[routed_team].team.barrier.evaluate(
            motor_intent.action_kind.as_str(),
            &motor_intent.target,
            active_nodes,
            motor_intent.is_destructive,
        );

        // 6. Storage/Energy metabolic step cost + MotorPort dispatch + FreeEnergyLoop feedback
        let _has_energy = self.teams[routed_team].team.energy.consume_step();
        let (motor_result, motor_error, outcome_success) = match &barrier_verdict {
            BarrierVerdict::Allowed => match self.motor_port.dispatch(
                &motor_intent,
                &mut self.tools,
                &mut self.teams[routed_team].team.barrier,
                active_nodes,
            ) {
                Ok(mut res) => {
                    res.output = redact_secrets(&res.output, self.api_key.as_deref());
                    let ok = res.is_success();
                    (Some(res), None, ok)
                }
                Err(err) => (
                    None,
                    Some(redact_secrets(&err, self.api_key.as_deref())),
                    false,
                ),
            },
            BarrierVerdict::BlockedByLayer1Immutable(_)
            | BarrierVerdict::BlockedByLayer2Policy(_) => (None, None, false),
        };

        let (pathway_weight_after, energy_remaining, free_energy) = {
            let shard = &mut self.teams[routed_team];
            shard.team.free_energy.apply_feedback(
                outcome_success,
                &mut shard.team.prob_net,
                &mut shard.team.nfsm,
                &mut shard.team.energy,
                &mut shard.team.rng,
            );
            let w_after = shard
                .team
                .prob_net
                .weight(pulse.feature_bucket, selected_pathway);
            (
                w_after,
                shard.team.energy.current,
                shard.team.free_energy.free_energy,
            )
        };

        // Mirror active shard state and unified barrier to top-level `kernel` and `team`
        self.kernel = self.teams[routed_team].kernel.clone();
        self.kernel.tick = next_global_tick;
        self.team = self.teams[routed_team].team.clone();

        // 7. Tamper-evident AuditLog append
        let verdict_tag = match &barrier_verdict {
            BarrierVerdict::Allowed => "ALLOW",
            BarrierVerdict::BlockedByLayer1Immutable(_) => "BLOCK_L1",
            BarrierVerdict::BlockedByLayer2Policy(_) => "BLOCK_L2",
        };
        let _ = self.audit_log.append(
            self.kernel.tick,
            &format!(
                "step tick={} team={} bucket={} pathway={} action={} verdict={} weight_before={:.4} weight_after={:.4} energy={}",
                self.kernel.tick,
                routed_team,
                pulse.feature_bucket,
                selected_pathway,
                motor_intent.action_kind.as_str(),
                verdict_tag,
                pathway_weight_before,
                pathway_weight_after,
                energy_remaining
            ),
        )?;

        // 8. Auto-save checkpoint every 50 closed-loop ticks (without locking MotorPort)
        if self.kernel.tick > 0 && self.kernel.tick.is_multiple_of(50) {
            let _ = self.checkpoint_snapshot("auto_50_ticks")?;
        }

        Ok(ClosedLoopStepReport {
            routed_team,
            tick_report,
            active_nodes,
            isolated_units,
            repaired_units,
            pulse,
            selected_pathway,
            pathway_confidence,
            pathway_weight_before,
            pathway_weight_after,
            motor_intent,
            barrier_verdict,
            motor_result,
            motor_error,
            energy_remaining,
            free_energy,
            audit_head_hash: self.audit_log.head_hash.clone(),
        })
    }

    #[inline]
    fn count_new_redactions(raw: &str, redacted: &str) -> usize {
        redacted
            .matches("[REDACTED]")
            .count()
            .saturating_sub(raw.matches("[REDACTED]").count())
    }

    fn build_kernel_snapshot(&self) -> KernelSnapshot {
        let active_units: Vec<ActorUnit> =
            self.team.arena.slots().iter().flatten().cloned().collect();
        let (learned_signatures, signature_count) = self
            .teams
            .first()
            .map(|s| (s.learned_signatures, s.signature_count))
            .unwrap_or(([0u64; TEAM_CAPACITY_LIMIT], 0));
        let shards: Vec<TeamShardSnapshot> = self
            .teams
            .iter()
            .map(|shard| TeamShardSnapshot {
                tick: shard.kernel.tick,
                grid: shard.kernel.grid.clone(),
                nfsm: shard.team.nfsm.clone(),
                prob_net: shard.team.prob_net.clone(),
                barrier: shard.team.barrier.clone(),
                tapes: shard.team.tapes.clone(),
                energy: shard.team.energy,
                free_energy: shard.team.free_energy.clone(),
                active_units: shard.team.arena.slots().iter().flatten().cloned().collect(),
                learned_signatures: shard.learned_signatures,
                signature_count: shard.signature_count,
            })
            .collect();
        KernelSnapshot {
            tick: self.kernel.tick,
            grid: self.kernel.grid.clone(),
            nfsm: self.team.nfsm.clone(),
            prob_net: self.team.prob_net.clone(),
            barrier: self.team.barrier.clone(),
            tapes: self.team.tapes.clone(),
            energy: self.team.energy,
            free_energy: self.team.free_energy.clone(),
            active_units,
            learned_signatures,
            signature_count,
            shards,
        }
    }

    fn save_snapshot_silent(&self) {
        let snap = self.build_kernel_snapshot();
        let _ = snap.save_to_file(&self.snapshot_path);
    }

    fn save_snapshot_with_tag(
        &mut self,
        custom_path: Option<&Path>,
        audit_tag: &str,
    ) -> Result<(PathBuf, u32, u64), String> {
        let path = custom_path
            .map(PathBuf::from)
            .unwrap_or_else(|| self.snapshot_path.clone());
        let snap = self.build_kernel_snapshot();
        let (c32, f64_hash) = snap.save_to_file(&path)?;
        self.audit_log.append(
            self.kernel.tick,
            &format!(
                "{} path={} crc32={:08x} fnv1a={:016x}",
                audit_tag,
                path.display(),
                c32,
                f64_hash
            ),
        )?;
        Ok((path, c32, f64_hash))
    }

    /// Auto-saves a full binary checkpoint to `self.snapshot_path` without locking `MotorPort`.
    pub fn checkpoint_snapshot(&mut self, reason: &str) -> Result<(PathBuf, u32, u64), String> {
        self.save_snapshot_with_tag(None, &format!("checkpoint reason={}", reason))
    }

    /// Resolves `custom_path` strictly within `data_dir` (the parent of `self.snapshot_path`),
    /// rejecting empty paths, NUL/control characters, `..` traversal, root dirs, drive/UNC prefixes,
    /// and symlinks/junctions pointing outside `data_dir` (including dangling symlinks).
    fn resolve_confined_snapshot_path(&self, custom_path: &Path) -> Result<PathBuf, String> {
        let data_dir = self
            .snapshot_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let resolved =
            resolve_confined_under(data_dir, custom_path, "freeze", "data_dir boundary")?;
        if let Some(parent) = resolved.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("freeze mkdir error: {}", e))?;
            }
        }
        resolve_confined_under(data_dir, custom_path, "freeze", "data_dir boundary")
    }

    /// Evaluates `TwoLayerBarrier` and writes `content` to `rel_path` strictly inside the active
    /// `--workspace` (or `sandbox`), logging the outcome to `AuditLog`.
    pub fn write_workspace_file(
        &mut self,
        rel_path: &str,
        content: &[u8],
    ) -> Result<PathBuf, String> {
        let active_nodes = self.team.arena.active_count();
        match self
            .team
            .barrier
            .evaluate("fs_write", rel_path, active_nodes, false)
        {
            BarrierVerdict::Allowed => {}
            BarrierVerdict::BlockedByLayer1Immutable(reason) => {
                for shard in &mut self.teams {
                    shard.team.barrier = self.team.barrier.clone();
                }
                let _ = self.audit_log.append(
                    self.kernel.tick,
                    &format!("workspace_write_blocked_l1 path={}", rel_path),
                );
                self.save_snapshot_silent();
                return Err(reason.to_string());
            }
            BarrierVerdict::BlockedByLayer2Policy(pat) => {
                for shard in &mut self.teams {
                    shard.team.barrier = self.team.barrier.clone();
                }
                let _ = self.audit_log.append(
                    self.kernel.tick,
                    &format!("workspace_write_blocked_l2 path={} rule={}", rel_path, pat),
                );
                self.save_snapshot_silent();
                return Err(format!("Blocked by Layer 2 policy: {}", pat));
            }
        }

        let written_path = self.tools.fs_adapter.write_bytes(rel_path, content)?;
        self.last_failed_cmd = None;
        self.consecutive_cmd_failures = 0;
        self.audit_log.append(
            self.kernel.tick,
            &format!(
                "workspace_write path={} bytes={}",
                written_path.display(),
                content.len()
            ),
        )?;
        Ok(written_path)
    }

    /// Evaluates `TwoLayerBarrier` and reads `rel_path` strictly inside the active `--workspace`
    /// (or `sandbox`), applying DLP secret redaction before returning text.
    pub fn read_workspace_file_redacted(&mut self, rel_path: &str) -> Result<String, String> {
        let active_nodes = self.team.arena.active_count();
        match self
            .team
            .barrier
            .evaluate("fs_read", rel_path, active_nodes, false)
        {
            BarrierVerdict::Allowed => {}
            BarrierVerdict::BlockedByLayer1Immutable(reason) => {
                for shard in &mut self.teams {
                    shard.team.barrier = self.team.barrier.clone();
                }
                let _ = self.audit_log.append(
                    self.kernel.tick,
                    &format!("workspace_read_blocked_l1 path={}", rel_path),
                );
                self.save_snapshot_silent();
                return Err(reason.to_string());
            }
            BarrierVerdict::BlockedByLayer2Policy(pat) => {
                for shard in &mut self.teams {
                    shard.team.barrier = self.team.barrier.clone();
                }
                let _ = self.audit_log.append(
                    self.kernel.tick,
                    &format!("workspace_read_blocked_l2 path={} rule={}", rel_path, pat),
                );
                self.save_snapshot_silent();
                return Err(format!("Blocked by Layer 2 policy: {}", pat));
            }
        }

        let bytes = self.tools.fs_adapter.read_bytes(rel_path)?;
        let raw_text = String::from_utf8_lossy(&bytes);
        let redacted = redact_secrets(&raw_text, self.api_key.as_deref());
        let dlp_count = Self::count_new_redactions(&raw_text, &redacted);
        self.audit_log.append(
            self.kernel.tick,
            &format!(
                "workspace_read path={} bytes={} dlp_redacted={}",
                rel_path,
                bytes.len(),
                dlp_count
            ),
        )?;
        Ok(redacted)
    }

    /// Executes an allowlisted build/test command inside the confined workspace, enforces the
    /// 3-strike `NfsmNetwork` Inhibitor anti-loop circuit breaker on consecutive identical failures
    /// without a file edit, redacts DLP secrets from captured `stdout`/`stderr`, feeds
    /// `exit_code == Some(0)` into `FreeEnergyLoop`, and logs to `AuditLog`.
    pub fn run_workspace_command(
        &mut self,
        binary: &str,
        args: &[&str],
    ) -> Result<(ProcessExecutionOutput, usize, usize, f32, f32, f32), String> {
        let cmd_desc = if args.is_empty() {
            binary.to_string()
        } else {
            format!("{} {}", binary, args.join(" "))
        };
        let safe_cmd_desc = redact_secrets(&cmd_desc, self.api_key.as_deref());
        let cmd_dlp = Self::count_new_redactions(&cmd_desc, &safe_cmd_desc);

        if self.last_failed_cmd.as_deref() == Some(cmd_desc.as_str())
            && self.consecutive_cmd_failures.saturating_add(1)
                >= INHIBITOR_CIRCUIT_BREAKER_THRESHOLD
        {
            self.consecutive_cmd_failures = self.consecutive_cmd_failures.saturating_add(1);
            for edge in &mut self.team.nfsm.edges {
                if edge.polarity == crate::team::EdgePolarity::Inhibitor {
                    edge.strength = (edge.strength + 0.05).min(0.95);
                }
            }
            self.team.nfsm.activations[UnitSpecialization::Barrier as usize] =
                (self.team.nfsm.activations[UnitSpecialization::Barrier as usize] + 0.20).min(1.0);
            self.team.nfsm.activations[UnitSpecialization::Defense as usize] =
                (self.team.nfsm.activations[UnitSpecialization::Defense as usize] + 0.20).min(1.0);
            let _ = self.audit_log.append(
                self.kernel.tick,
                &format!(
                    "workspace_cmd_inhibited tick={} strikes={} cmd={}",
                    self.kernel.tick, self.consecutive_cmd_failures, safe_cmd_desc
                ),
            );
            self.save_snapshot_silent();
            return Err(format!(
                "INHIBITOR_CIRCUIT_BREAKER: command `{}` blocked on consecutive failure {}/{} without any workspace file modification; modify a file via workspace_write_file or switch strategy via workspace_adaptive_route",
                safe_cmd_desc,
                self.consecutive_cmd_failures,
                INHIBITOR_CIRCUIT_BREAKER_THRESHOLD
            ));
        }

        let pulse = self.ingest_pulse("build", cmd_desc.as_bytes())?;
        let routed_team = self.last_routed_team % self.team_count();
        let next_global_tick = self.kernel.tick.saturating_add(1);

        self.teams[routed_team].team.barrier = self.team.barrier.clone();
        let _tick_rep = self.teams[routed_team].kernel.step();

        let (selected_pathway, weight_before, active_nodes) = {
            let shard = &mut self.teams[routed_team];
            let local_exc = shard
                .team
                .sample_local_neighborhood_excitation(&shard.kernel.grid);
            shard.team.nfsm.propagate(&pulse.sensory_drive, local_exc);
            let (sel_p, _conf, _) = shard.team.prob_net.select_pathway(
                pulse.feature_bucket,
                pulse.payload_fnv1a64,
                &shard.team.nfsm,
            );
            let w_before = shard.team.prob_net.weight(pulse.feature_bucket, sel_p);
            (sel_p, w_before, shard.team.arena.active_count())
        };

        let _has_energy = self.teams[routed_team].team.energy.consume_step();
        let exec_started = Instant::now();
        let exec_res = self.tools.process_adapter.execute_detailed_with_barrier(
            binary,
            args,
            &mut self.teams[routed_team].team.barrier,
            active_nodes,
        );
        let elapsed_ms = exec_started.elapsed().as_millis() as u64;
        self.team.barrier = self.teams[routed_team].team.barrier.clone();

        let (succeeded, dlp_count, final_exec) = match exec_res {
            Ok(mut out) => {
                let raw_out = out.stdout.clone();
                let raw_err = out.stderr.clone();
                out.stdout = redact_secrets(&raw_out, self.api_key.as_deref());
                out.stderr = redact_secrets(&raw_err, self.api_key.as_deref());
                out.formatted = redact_secrets(&out.formatted, self.api_key.as_deref());
                let count = cmd_dlp
                    .saturating_add(Self::count_new_redactions(&raw_out, &out.stdout))
                    .saturating_add(Self::count_new_redactions(&raw_err, &out.stderr));
                (out.exit_code == Some(0), count, Ok(out))
            }
            Err(raw_err) => {
                let red_err = redact_secrets(&raw_err, self.api_key.as_deref());
                let count = cmd_dlp.saturating_add(Self::count_new_redactions(&raw_err, &red_err));
                (false, count, Err(red_err))
            }
        };

        if succeeded {
            self.last_failed_cmd = None;
            self.consecutive_cmd_failures = 0;
        } else if self.last_failed_cmd.as_deref() == Some(cmd_desc.as_str()) {
            self.consecutive_cmd_failures = self.consecutive_cmd_failures.saturating_add(1);
        } else {
            self.last_failed_cmd = Some(cmd_desc.clone());
            self.consecutive_cmd_failures = 1;
        }

        let (weight_after, free_energy) = {
            let shard = &mut self.teams[routed_team];
            shard.team.free_energy.apply_feedback_with_latency(
                succeeded,
                elapsed_ms,
                &mut shard.team.prob_net,
                &mut shard.team.nfsm,
                &mut shard.team.energy,
                &mut shard.team.rng,
            );
            (
                shard
                    .team
                    .prob_net
                    .weight(pulse.feature_bucket, selected_pathway),
                shard.team.free_energy.free_energy,
            )
        };

        self.kernel = self.teams[routed_team].kernel.clone();
        self.kernel.tick = next_global_tick;
        self.team = self.teams[routed_team].team.clone();

        let out = match final_exec {
            Ok(o) => o,
            Err(err_msg) => {
                let _ = self.audit_log.append(
                    self.kernel.tick,
                    &format!(
                        "workspace_cmd_error tick={} team={} pathway={} dlp_redacted={} fe={:.4} cmd={} err={}",
                        self.kernel.tick,
                        routed_team,
                        selected_pathway,
                        dlp_count,
                        free_energy,
                        safe_cmd_desc,
                        err_msg
                    ),
                );
                self.save_snapshot_silent();
                return Err(err_msg);
            }
        };

        self.audit_log.append(
            self.kernel.tick,
            &format!(
                "workspace_cmd tick={} team={} pathway={} exit_code={:?} dlp_redacted={} weight_before={:.4} weight_after={:.4} fe={:.4} cmd={}",
                self.kernel.tick,
                routed_team,
                selected_pathway,
                out.exit_code,
                dlp_count,
                weight_before,
                weight_after,
                free_energy,
                safe_cmd_desc
            ),
        )?;
        self.save_snapshot_silent();

        Ok((
            out,
            routed_team,
            selected_pathway,
            weight_before,
            weight_after,
            free_energy,
        ))
    }

    /// Computes a cellular ranking score for a candidate pathway using `ProbabilityNet` weights,
    /// `NfsmNetwork` Activator/Inhibitor state, and persisted `PathwayTelemetry` (success rate,
    /// average latency, and failure streaks).
    fn score_pathway_with_nfsm(shard: &TeamShard, bucket: usize, pathway: usize) -> f32 {
        let base_w = shard.team.prob_net.weight(bucket, pathway);
        let proc_gain = shard.team.nfsm.activations[UnitSpecialization::Processing as usize];
        let trans_gain = shard.team.nfsm.activations[UnitSpecialization::Transport as usize];
        let inhib_damping = (shard.team.nfsm.activations[UnitSpecialization::Barrier as usize]
            + shard.team.nfsm.activations[UnitSpecialization::Defense as usize])
            * 0.08;
        let mut score =
            (base_w * (1.0 + proc_gain * 0.5 + trans_gain * 0.3) - inhib_damping).clamp(0.001, 2.0);
        let telem = shard.team.prob_net.telemetry(bucket, pathway);
        if telem.total_runs() > 0 {
            score += (telem.success_rate() - 0.5) * 0.35;
            if telem.successes > 0 && telem.failure_streak == 0 {
                if telem.avg_latency_ms <= 250 {
                    score += 0.15;
                } else if telem.avg_latency_ms >= 2_000 {
                    score -= 0.12;
                }
            }
            if telem.is_known_failing() {
                score -= 0.30 * (telem.failure_streak.max(1) as f32);
            }
        }
        score.clamp(0.0005, 2.5)
    }

    /// Executes a deterministic bounded multi-step build/repair loop with smart candidate ordering:
    /// ranks candidates by `ProbabilityNet` + `NfsmNetwork` state -> writes target file (`FsAdapter`) ->
    /// executes build/test (`ProcessAdapter`) -> feeds outcome (`exit_code == 0` vs failure) into `FreeEnergyLoop`.
    pub fn run_build_repair_loop(
        &mut self,
        candidates: &[BuildRepairCandidate],
        max_iterations: usize,
    ) -> Result<BuildLoopReport, String> {
        if candidates.is_empty() {
            return Err("build_repair_loop: candidates list is empty".to_string());
        }
        let bounded_max = max_iterations.clamp(1, MAX_BUILD_LOOP_ITERATIONS);
        let candidate_limit = candidates.len().min(MAX_BUILD_LOOP_ITERATIONS);

        // Rank candidate indices using ProbabilityNet pathway weights + NfsmNetwork state
        let mut ranked_indices: Vec<(usize, f32)> = Vec::with_capacity(candidate_limit);
        for (orig_idx, cand) in candidates.iter().take(candidate_limit).enumerate() {
            let cmd_desc = if cand.args.is_empty() {
                cand.binary.clone()
            } else {
                format!("{} {}", cand.binary, cand.args.join(" "))
            };
            let sig = Self::payload_fnv1a64(cmd_desc.as_bytes());
            let team_idx = self.route_team_for_signature(None, sig);
            let pulse = self
                .sensory_port
                .clone()
                .encode("build", cmd_desc.as_bytes());
            let bucket = pulse.feature_bucket % crate::team::PROB_FEATURE_BUCKETS;
            let pathway = (bucket + orig_idx) % crate::team::PROB_ACTION_PATHWAYS;
            let score = Self::score_pathway_with_nfsm(&self.teams[team_idx], bucket, pathway)
                - (orig_idx as f32) * 0.0001;
            ranked_indices.push((orig_idx, score));
        }
        ranked_indices.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        let mut steps = Vec::new();
        let mut converged = false;
        let mut final_exit_code = None;

        for (step_num, &(orig_idx, _)) in ranked_indices.iter().take(bounded_max).enumerate() {
            let cand = &candidates[orig_idx];
            self.write_workspace_file(&cand.rel_path, &cand.file_contents)?;
            let arg_refs: Vec<&str> = cand.args.iter().map(String::as_str).collect();
            let (out, routed_team, pathway, w_before, w_after, fe) =
                self.run_workspace_command(&cand.binary, &arg_refs)?;
            let succeeded = out.exit_code == Some(0);
            final_exit_code = out.exit_code;
            let command = if cand.args.is_empty() {
                cand.binary.clone()
            } else {
                format!("{} {}", cand.binary, cand.args.join(" "))
            };
            steps.push(BuildStepOutcome {
                iteration: step_num + 1,
                rel_path: cand.rel_path.clone(),
                command,
                exit_code: out.exit_code,
                succeeded,
                stdout: out.stdout,
                stderr: out.stderr,
                routed_team,
                pathway,
                weight_before: w_before,
                weight_after: w_after,
                free_energy: fe,
            });
            if succeeded {
                converged = true;
                break;
            }
        }

        Ok(BuildLoopReport {
            converged,
            iterations_run: steps.len(),
            max_iterations: bounded_max,
            final_exit_code,
            steps,
        })
    }

    /// Adaptive multi-strategy command router (`workspace_adaptive_route`):
    /// Scores and orders candidate command options using `ProbabilityNet` + `NfsmNetwork` state,
    /// executes them inside the confined workspace (`ProcessAdapter` + `TwoLayerBarrier` + DLP),
    /// penalizes failing/timed-out options in `FreeEnergyLoop` while automatically falling back to
    /// the next ranked candidate, and reinforces the winning route for future calls.
    pub fn run_adaptive_route(
        &mut self,
        task: &str,
        options: &[AdaptiveRouteOption],
    ) -> Result<AdaptiveRouteReport, String> {
        let trimmed_task = task.trim();
        if trimmed_task.is_empty() {
            return Err("adaptive_route: task description must not be empty".to_string());
        }
        if options.is_empty() {
            return Err("adaptive_route: options list must not be empty".to_string());
        }

        let pulse = self.ingest_pulse("route", trimmed_task.as_bytes())?;
        let routed_team = self.last_routed_team % self.team_count();
        let bucket = pulse.feature_bucket % crate::team::PROB_FEATURE_BUCKETS;

        self.teams[routed_team].team.barrier = self.team.barrier.clone();
        let _tick_rep = self.teams[routed_team].kernel.step();
        let active_nodes = {
            let shard = &mut self.teams[routed_team];
            let local_exc = shard
                .team
                .sample_local_neighborhood_excitation(&shard.kernel.grid);
            shard.team.nfsm.propagate(&pulse.sensory_drive, local_exc);
            shard.team.arena.active_count()
        };

        let opt_limit = options.len().min(MAX_ADAPTIVE_ROUTE_OPTIONS);
        let mut ranked_options: Vec<(usize, usize, f32)> = Vec::with_capacity(opt_limit);
        for opt_idx in 0..opt_limit {
            let pathway = (bucket + opt_idx) % crate::team::PROB_ACTION_PATHWAYS;
            let score = Self::score_pathway_with_nfsm(&self.teams[routed_team], bucket, pathway)
                - (opt_idx as f32) * 0.0001;
            ranked_options.push((opt_idx, pathway, score));
        }
        ranked_options.sort_by(|a, b| b.2.total_cmp(&a.2).then_with(|| a.0.cmp(&b.0)));

        let mut attempts = Vec::with_capacity(opt_limit);
        let mut converged = false;
        let mut winning_option_index = None;
        let mut winning_label = None;
        let mut winning_pathway = None;

        for (attempt_num, &(opt_idx, pathway, score_before)) in ranked_options.iter().enumerate() {
            let opt = &options[opt_idx];
            let label = opt
                .label
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("option_{}", opt_idx));
            let cmd_desc = if opt.args.is_empty() {
                opt.binary.clone()
            } else {
                format!("{} {}", opt.binary, opt.args.join(" "))
            };
            let safe_cmd_desc = redact_secrets(&cmd_desc, self.api_key.as_deref());
            let arg_refs: Vec<&str> = opt.args.iter().map(String::as_str).collect();

            let weight_before = self.teams[routed_team]
                .team
                .prob_net
                .weight(bucket, pathway);
            let _has_energy = self.teams[routed_team].team.energy.consume_step();

            let exec_started = Instant::now();
            let exec_res = self.tools.process_adapter.execute_detailed_with_barrier(
                &opt.binary,
                &arg_refs,
                &mut self.teams[routed_team].team.barrier,
                active_nodes,
            );
            let elapsed_ms = exec_started.elapsed().as_millis() as u64;

            let (succeeded, exit_code, output_summary) = match exec_res {
                Ok(out) => {
                    let ok = out.exit_code == Some(0);
                    let red_fmt = redact_secrets(&out.formatted, self.api_key.as_deref());
                    (ok, out.exit_code, red_fmt)
                }
                Err(err) => {
                    let red_err = redact_secrets(&err, self.api_key.as_deref());
                    (false, None, format!("error=\"{}\"", red_err))
                }
            };

            let (weight_after, free_energy) = {
                let shard = &mut self.teams[routed_team];
                shard.team.prob_net.last_bucket = bucket;
                shard.team.prob_net.last_pathway = pathway;
                shard.team.free_energy.apply_feedback_with_latency(
                    succeeded,
                    elapsed_ms,
                    &mut shard.team.prob_net,
                    &mut shard.team.nfsm,
                    &mut shard.team.energy,
                    &mut shard.team.rng,
                );
                (
                    shard.team.prob_net.weight(bucket, pathway),
                    shard.team.free_energy.free_energy,
                )
            };

            self.kernel.tick = self.kernel.tick.saturating_add(1);
            let _ = self.audit_log.append(
                self.kernel.tick,
                &format!(
                    "adaptive_route_attempt tick={} team={} bucket={} opt_idx={} pathway={} succeeded={} w={:.4}->{:.4} fe={:.4} cmd={}",
                    self.kernel.tick,
                    routed_team,
                    bucket,
                    opt_idx,
                    pathway,
                    succeeded,
                    weight_before,
                    weight_after,
                    free_energy,
                    safe_cmd_desc
                ),
            );

            attempts.push(AdaptiveRouteAttempt {
                attempt_index: attempt_num + 1,
                option_index: opt_idx,
                label: label.clone(),
                command: safe_cmd_desc,
                pathway,
                score_before,
                weight_before,
                weight_after,
                free_energy,
                exit_code,
                succeeded,
                output_summary,
            });

            if succeeded {
                converged = true;
                winning_option_index = Some(opt_idx);
                winning_label = Some(label);
                winning_pathway = Some(pathway);
                break;
            }
        }

        self.team.barrier = self.teams[routed_team].team.barrier.clone();
        self.kernel.grid = self.teams[routed_team].kernel.grid.clone();
        self.team = self.teams[routed_team].team.clone();
        self.save_snapshot_silent();

        Ok(AdaptiveRouteReport {
            task: trimmed_task.to_string(),
            routed_team,
            feature_bucket: bucket,
            converged,
            winning_option_index,
            winning_label,
            winning_pathway,
            attempts,
        })
    }

    /// Records an observed outcome and latency (`latency_ms`) for `(task, option_index)` into
    /// `ProbabilityNet` + `FreeEnergyLoop`, returning `(routed_team, pathway, weight_after)`.
    pub fn record_pathway_outcome(
        &mut self,
        task: &str,
        option_index: usize,
        succeeded: bool,
        latency_ms: u64,
    ) -> Result<(usize, usize, f32), String> {
        let trimmed_task = task.trim();
        if trimmed_task.is_empty() {
            return Err("record_pathway_outcome: task description must not be empty".to_string());
        }
        let pulse = self.sensory_port.encode("route", trimmed_task.as_bytes());
        let routed_team = self.route_team_for_signature(None, pulse.payload_fnv1a64);
        let bucket = pulse.feature_bucket % crate::team::PROB_FEATURE_BUCKETS;
        let pathway = (bucket + option_index) % crate::team::PROB_ACTION_PATHWAYS;

        let weight_after = {
            let shard = &mut self.teams[routed_team];
            shard.team.prob_net.last_bucket = bucket;
            shard.team.prob_net.last_pathway = pathway;
            shard.team.free_energy.apply_feedback_with_latency(
                succeeded,
                latency_ms,
                &mut shard.team.prob_net,
                &mut shard.team.nfsm,
                &mut shard.team.energy,
                &mut shard.team.rng,
            );
            shard.team.prob_net.weight(bucket, pathway)
        };
        if routed_team == self.last_routed_team % self.team_count() {
            self.team.prob_net = self.teams[routed_team].team.prob_net.clone();
            self.team.free_energy = self.teams[routed_team].team.free_energy.clone();
        }
        Ok((routed_team, pathway, weight_after))
    }

    /// Recommends the highest-confidence, lowest-cost, fastest proven strategy from `options` for
    /// `task`, flagging known-failing or guard-blocked candidates before execution so the AI agent
    /// skips wasteful trial-and-error.
    pub fn recommend_strategy(
        &mut self,
        task: &str,
        options: &[AdaptiveRouteOption],
    ) -> Result<StrategyRecommendationReport, String> {
        let trimmed_task = task.trim();
        if trimmed_task.is_empty() {
            return Err("recommend_strategy: task description must not be empty".to_string());
        }
        if options.is_empty() {
            return Err("recommend_strategy: options list must not be empty".to_string());
        }

        let pulse = self.sensory_port.encode("route", trimmed_task.as_bytes());
        let routed_team = self.route_team_for_signature(None, pulse.payload_fnv1a64);
        let bucket = pulse.feature_bucket % crate::team::PROB_FEATURE_BUCKETS;
        let active_nodes = self.teams[routed_team].team.arena.active_count();
        let opt_limit = options.len().min(MAX_ADAPTIVE_ROUTE_OPTIONS);

        let mut candidates = Vec::with_capacity(opt_limit);
        for (opt_idx, opt) in options.iter().take(opt_limit).enumerate() {
            let pathway = (bucket + opt_idx) % crate::team::PROB_ACTION_PATHWAYS;
            let label = opt
                .label
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("option_{}", opt_idx));
            let cmd_desc = if opt.args.is_empty() {
                opt.binary.clone()
            } else {
                format!("{} {}", opt.binary, opt.args.join(" "))
            };
            let safe_cmd_desc = redact_secrets(&cmd_desc, self.api_key.as_deref());

            let binary_allowed = self.tools.process_adapter.is_binary_allowed(&opt.binary);
            let mut barrier_probe = self.teams[routed_team].team.barrier.clone();
            let barrier_allowed = matches!(
                barrier_probe.evaluate("process_exec", &cmd_desc, active_nodes, false),
                BarrierVerdict::Allowed
            );
            let guard_ok = binary_allowed && barrier_allowed;

            let telem = self.teams[routed_team]
                .team
                .prob_net
                .telemetry(bucket, pathway);
            let weight = self.teams[routed_team]
                .team
                .prob_net
                .weight(bucket, pathway);
            let flagged_failing = !guard_ok || telem.is_known_failing();

            let score = if guard_ok {
                (Self::score_pathway_with_nfsm(&self.teams[routed_team], bucket, pathway)
                    - (opt_idx as f32) * 0.0001)
                    .max(0.0002)
            } else {
                0.0001
            };

            let status_tag = if !guard_ok {
                "BLOCKED_BY_GUARD"
            } else if telem.is_known_failing() {
                "FLAGGED_FAILING"
            } else if telem.successes > 0
                && telem.failure_streak == 0
                && telem.avg_latency_ms <= 500
            {
                "PROVEN_FAST_WINNER"
            } else if telem.successes > 0 && telem.failure_streak == 0 {
                "PROVEN_OK"
            } else {
                "UNTESTED_PRIOR"
            }
            .to_string();

            candidates.push(StrategyCandidateEvaluation {
                option_index: opt_idx,
                label,
                command: safe_cmd_desc,
                pathway,
                score,
                weight,
                success_rate: telem.success_rate(),
                total_runs: telem.total_runs(),
                avg_latency_ms: telem.avg_latency_ms,
                failure_streak: telem.failure_streak,
                flagged_failing,
                status_tag,
            });
        }

        candidates.sort_by(|a, b| {
            a.flagged_failing
                .cmp(&b.flagged_failing)
                .then_with(|| b.score.total_cmp(&a.score))
                .then_with(|| a.option_index.cmp(&b.option_index))
        });

        let any_flagged = candidates.iter().any(|c| c.flagged_failing);
        let top = &candidates[0];
        if any_flagged && !top.flagged_failing {
            let slot = &mut self.teams[routed_team].team.prob_net.telemetry[bucket][top.pathway];
            slot.retries_saved = slot.retries_saved.saturating_add(1);
            if routed_team == self.last_routed_team % self.team_count() {
                self.team.prob_net = self.teams[routed_team].team.prob_net.clone();
            }
        }

        let estimated_tokens_saved: u64 = self
            .teams
            .iter()
            .map(|s| s.team.prob_net.total_estimated_tokens_saved())
            .sum();

        let _ = self.audit_log.append(
            self.kernel.tick,
            &format!(
                "recommend_strategy task_bucket={} team={} rec_idx={} rec_pathway={} status={} est_tokens_saved={}",
                bucket,
                routed_team,
                top.option_index,
                top.pathway,
                top.status_tag,
                estimated_tokens_saved
            ),
        );

        Ok(StrategyRecommendationReport {
            task: trimmed_task.to_string(),
            routed_team,
            feature_bucket: bucket,
            recommended_option_index: top.option_index,
            recommended_label: top.label.clone(),
            recommended_command: top.command.clone(),
            recommended_pathway: top.pathway,
            estimated_tokens_saved,
            candidates,
        })
    }

    fn readonly_team_for_signature(&self, sig: u64) -> usize {
        let count = self.team_count();
        for (idx, shard) in self.teams.iter().enumerate() {
            if shard.contains_signature(sig) {
                return idx;
            }
        }
        let primary = (sig as usize) % count;
        for offset in 0..count {
            let candidate = (primary + offset) % count;
            if !self.teams[candidate].is_full() {
                return candidate;
            }
        }
        primary
    }

    /// Scores an external MCP tool for `--mcp-proxy --prune-tools` using the 100-colony
    /// `ProbabilityNet` + `NfsmNetwork` + `PathwayTelemetry` keyed by `mcp_proxy:<tool_name>`.
    /// Returns `(score, weight, successes, failure_streak)`.
    pub fn score_tool_for_pruning(
        &self,
        tool_name: &str,
        fallback_rank: usize,
    ) -> (f32, f32, u32, u16) {
        let tool_key = format!("mcp_proxy:{}", tool_name);
        let mut probe_port = self.sensory_port.clone();
        let pulse = probe_port.encode("route", tool_key.as_bytes());
        let team_idx = self.readonly_team_for_signature(pulse.payload_fnv1a64);
        let bucket = pulse.feature_bucket % crate::team::PROB_FEATURE_BUCKETS;
        let pathway = bucket % crate::team::PROB_ACTION_PATHWAYS;
        let shard = &self.teams[team_idx];
        let weight = shard.team.prob_net.weight(bucket, pathway);
        let telem = shard.team.prob_net.telemetry(bucket, pathway);
        let base_score = Self::score_pathway_with_nfsm(shard, bucket, pathway);
        (
            base_score - (fallback_rank as f32) * 0.0001,
            weight,
            telem.successes,
            telem.failure_streak,
        )
    }

    fn collect_skill_files_under(
        &self,
        base_rel: &str,
        depth: usize,
        max_files: usize,
        out: &mut Vec<String>,
    ) -> Result<(), String> {
        if out.len() >= max_files {
            return Ok(());
        }
        let resolved_dir = self.tools.fs_adapter.resolve_confined_path(base_rel)?;
        let Ok(meta) = std::fs::symlink_metadata(&resolved_dir) else {
            return Ok(());
        };
        if !meta.is_dir() {
            return Ok(());
        }
        let Ok(entries) = std::fs::read_dir(&resolved_dir) else {
            return Ok(());
        };
        let mut names = Vec::new();
        for entry in entries.flatten() {
            if let Ok(name) = entry.file_name().into_string() {
                if !name.starts_with('.') || name == ".cursorrules" {
                    names.push(name);
                }
            }
        }
        names.sort();

        for name in names {
            if out.len() >= max_files {
                break;
            }
            let rel = if base_rel == "." || base_rel.is_empty() {
                name.clone()
            } else {
                format!("{}/{}", base_rel.trim_end_matches('/'), name)
            };
            let Ok(resolved_entry) = self.tools.fs_adapter.resolve_confined_path(&rel) else {
                continue;
            };
            let Ok(entry_meta) = std::fs::symlink_metadata(&resolved_entry) else {
                continue;
            };
            if entry_meta.is_dir() {
                if depth < 2 {
                    self.collect_skill_files_under(&rel, depth + 1, max_files, out)?;
                }
            } else if entry_meta.is_file() {
                let lower = name.to_ascii_lowercase();
                let is_skill_doc = lower.ends_with(".md")
                    || lower.ends_with(".txt")
                    || lower.ends_with(".mdc")
                    || lower == ".cursorrules";
                if is_skill_doc && !out.contains(&rel) {
                    out.push(rel);
                }
            }
        }
        Ok(())
    }

    fn extract_task_keywords(task: &str) -> Vec<String> {
        let mut tokens = Vec::new();
        for raw_tok in task.split(|c: char| !c.is_alphanumeric()) {
            let tok = raw_tok.to_ascii_lowercase();
            if tok.len() >= 2 && !tokens.contains(&tok) {
                tokens.push(tok);
            }
        }
        tokens
    }

    fn extract_skill_title(rel_path: &str, content: &str) -> String {
        for line in content.lines().take(12) {
            let trimmed = line.trim();
            if let Some(heading) = trimmed.strip_prefix('#') {
                let title = heading.trim_start_matches('#').trim();
                if !title.is_empty() {
                    return title.to_string();
                }
            }
        }
        Path::new(rel_path)
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(rel_path)
            .to_string()
    }

    /// Selectively scans confined workspace skill/rule files (`.agent/skills`, `.cursor/rules`,
    /// `.claude/skills`, `skills`, or an explicit relative `skills_dir`), scores each candidate by
    /// task keyword overlap + 100-colony `ProbabilityNet`/`NfsmNetwork` telemetry, redacts secrets
    /// via `redact_secrets`, injects only the top `max_skills` (`1..=8`), and logs
    /// `context_tokens_saved` to `audit.log`.
    pub fn inject_workspace_skills(
        &mut self,
        task: &str,
        skills_dir: Option<&str>,
        max_skills: usize,
    ) -> Result<SkillInjectionReport, String> {
        let trimmed_task = task.trim();
        if trimmed_task.is_empty() {
            return Err("inject_workspace_skills: task must not be empty".to_string());
        }
        let max_k = max_skills.clamp(1, 8);
        let active_nodes = self.team.arena.active_count();

        if let Some(explicit_dir) = skills_dir {
            let trimmed_dir = explicit_dir.trim();
            if !trimmed_dir.is_empty() {
                match self
                    .team
                    .barrier
                    .evaluate("fs_read", trimmed_dir, active_nodes, false)
                {
                    BarrierVerdict::Allowed => {}
                    BarrierVerdict::BlockedByLayer1Immutable(reason) => {
                        for shard in &mut self.teams {
                            shard.team.barrier = self.team.barrier.clone();
                        }
                        let _ = self.audit_log.append(
                            self.kernel.tick,
                            &format!("workspace_inject_skills_blocked_l1 dir={}", trimmed_dir),
                        );
                        self.save_snapshot_silent();
                        return Err(reason.to_string());
                    }
                    BarrierVerdict::BlockedByLayer2Policy(pat) => {
                        for shard in &mut self.teams {
                            shard.team.barrier = self.team.barrier.clone();
                        }
                        let _ = self.audit_log.append(
                            self.kernel.tick,
                            &format!(
                                "workspace_inject_skills_blocked_l2 dir={} rule={}",
                                trimmed_dir, pat
                            ),
                        );
                        self.save_snapshot_silent();
                        return Err(format!("Blocked by Layer 2 policy: {}", pat));
                    }
                }
            }
        }

        let mut skill_paths = Vec::new();
        const MAX_SCAN_SKILLS: usize = 32;
        if let Some(dir) = skills_dir.map(str::trim).filter(|d| !d.is_empty()) {
            self.collect_skill_files_under(dir, 0, MAX_SCAN_SKILLS, &mut skill_paths)?;
        } else {
            for default_dir in [".agent/skills", ".cursor/rules", ".claude/skills", "skills"] {
                if skill_paths.len() >= MAX_SCAN_SKILLS {
                    break;
                }
                if self
                    .tools
                    .fs_adapter
                    .resolve_confined_path(default_dir)
                    .is_ok()
                {
                    let _ = self.collect_skill_files_under(
                        default_dir,
                        0,
                        MAX_SCAN_SKILLS,
                        &mut skill_paths,
                    );
                }
            }
        }

        let pulse = self.ingest_pulse("skill_inject", trimmed_task.as_bytes())?;
        let routed_team = self.last_routed_team % self.team_count();
        let feature_bucket = pulse.feature_bucket % crate::team::PROB_FEATURE_BUCKETS;

        let task_tokens = Self::extract_task_keywords(trimmed_task);
        let mut total_dlp_redacted = 0usize;

        struct LoadedSkill {
            summary: SkillCandidateSummary,
            redacted_text: String,
        }

        let mut loaded = Vec::with_capacity(skill_paths.len());
        for rel_path in &skill_paths {
            let Ok(raw_bytes) = self.tools.fs_adapter.read_bytes(rel_path) else {
                continue;
            };
            let raw_text = String::from_utf8_lossy(&raw_bytes);
            let redacted_text = redact_secrets(&raw_text, self.api_key.as_deref());
            total_dlp_redacted = total_dlp_redacted
                .saturating_add(Self::count_new_redactions(&raw_text, &redacted_text));

            let title = Self::extract_skill_title(rel_path, &redacted_text);
            let lower_haystack = format!(
                "{}\n{}\n{}",
                rel_path.to_ascii_lowercase(),
                title.to_ascii_lowercase(),
                redacted_text.to_ascii_lowercase()
            );
            let keyword_hits = task_tokens
                .iter()
                .filter(|kw| lower_haystack.contains(kw.as_str()))
                .count();

            let skill_key = format!("skill:{}", rel_path);
            let mut probe_port = self.sensory_port.clone();
            let skill_pulse = probe_port.encode("route", skill_key.as_bytes());
            let skill_team = self.readonly_team_for_signature(skill_pulse.payload_fnv1a64);
            let skill_bucket = skill_pulse.feature_bucket % crate::team::PROB_FEATURE_BUCKETS;
            let skill_pathway = skill_bucket % crate::team::PROB_ACTION_PATHWAYS;
            let shard = &self.teams[skill_team];
            let probability_weight = shard.team.prob_net.weight(skill_bucket, skill_pathway);
            let colony_score = Self::score_pathway_with_nfsm(shard, skill_bucket, skill_pathway);
            let score = colony_score + (keyword_hits as f32) * 0.50;

            loaded.push(LoadedSkill {
                summary: SkillCandidateSummary {
                    rel_path: rel_path.clone(),
                    title,
                    pathway_index: skill_pathway,
                    score,
                    probability_weight,
                    keyword_hits,
                    bytes: redacted_text.len(),
                    selected: false,
                },
                redacted_text,
            });
        }

        loaded.sort_by(|a, b| {
            b.summary
                .score
                .total_cmp(&a.summary.score)
                .then_with(|| b.summary.keyword_hits.cmp(&a.summary.keyword_hits))
                .then_with(|| a.summary.rel_path.cmp(&b.summary.rel_path))
        });

        let selected_count = max_k.min(loaded.len());
        let mut injected_parts = Vec::with_capacity(selected_count);
        let mut reinforce_keys = Vec::new();
        let mut pruned_bytes = 0usize;

        for (idx, item) in loaded.iter_mut().enumerate() {
            if idx < selected_count {
                item.summary.selected = true;
                injected_parts.push(format!(
                    "### Skill: {} ({})\n{}",
                    item.summary.title,
                    item.summary.rel_path,
                    item.redacted_text.trim()
                ));
                if item.summary.keyword_hits > 0 {
                    reinforce_keys.push((
                        format!("skill:{}", item.summary.rel_path),
                        (item.summary.bytes / 16).clamp(1, 120) as u64,
                    ));
                }
            } else {
                pruned_bytes = pruned_bytes.saturating_add(item.summary.bytes);
            }
        }

        for (key, lat_ms) in reinforce_keys {
            let _ = self.record_pathway_outcome(&key, 0, true, lat_ms);
        }

        let total_skills_scanned = loaded.len();
        let skills_pruned = total_skills_scanned.saturating_sub(selected_count);
        let context_tokens_saved = (pruned_bytes as u64) / 4;
        let injected_content = injected_parts.join("\n\n");
        let candidates: Vec<SkillCandidateSummary> =
            loaded.into_iter().map(|item| item.summary).collect();

        self.kernel.tick = self.kernel.tick.saturating_add(1);
        let _ = self.audit_log.append(
            self.kernel.tick,
            &format!(
                "workspace_inject_skills tick={} team={} bucket={} selected={}/{} context_tokens_saved={} dlp_redacted={}",
                self.kernel.tick,
                routed_team,
                feature_bucket,
                selected_count,
                total_skills_scanned,
                context_tokens_saved,
                total_dlp_redacted
            ),
        );
        self.save_snapshot_silent();

        Ok(SkillInjectionReport {
            task: trimmed_task.to_string(),
            routed_team,
            feature_bucket,
            total_skills_scanned,
            skills_selected: selected_count,
            skills_pruned,
            context_tokens_saved,
            dlp_redacted: total_dlp_redacted,
            injected_content,
            candidates,
        })
    }

    /// Formats the canonical one-line kernel status summary.
    pub fn format_status_line(&self) -> String {
        let (grid_crc32, grid_fnv1a64) = self.kernel.grid.checksums();
        let (act_edges, inh_edges) = self.team.nfsm.edge_polarity_counts();
        let bucket = self.team.prob_net.last_bucket;
        let pathway = self.team.prob_net.last_pathway;
        let cur_w = self.team.prob_net.weight(bucket, pathway);
        format!(
            "STATUS tier={} teams={} total_cells={} max_nodes={} active_nodes={} tick={} energy={}/{} free_energy={:.4} prob_updates={} last_team={} last_bucket={} last_pathway={} active_weight={:.4} nfsm_edges=A:{}/I:{} barrier_l1_blocks={} barrier_l2_blocks={} barrier_l2_rules={} grid_crc32={:08x} grid_fnv1a64={:016x} audit_entries={} audit_head={}",
            TIER_NAME,
            self.team_count(),
            self.total_cells(),
            MAX_NODES,
            self.team.arena.active_count(),
            self.kernel.tick,
            self.team.energy.current,
            self.team.energy.max,
            self.team.free_energy.free_energy,
            self.team.prob_net.update_count,
            self.last_routed_team,
            bucket,
            pathway,
            cur_w,
            act_edges,
            inh_edges,
            self.team.barrier.layer1_blocks,
            self.team.barrier.layer2_blocks,
            self.team.barrier.layer2_rules.len(),
            grid_crc32,
            grid_fnv1a64,
            self.audit_log.entry_count,
            self.audit_log.head_hash
        )
    }

    /// Saves a full binary snapshot (`grid`, `nfsm`, `ProbabilityNet` weights, `Barrier` Layer 2 policy,
    /// `tapes`, `energy`, `free_energy`, `active_units`) to `target_path` (confined inside `data_dir`)
    /// or `self.snapshot_path` when `None`.
    pub fn freeze_snapshot(
        &mut self,
        custom_path: Option<&Path>,
    ) -> Result<(PathBuf, u32, u64), String> {
        match custom_path {
            None => self.save_snapshot_with_tag(None, "freeze"),
            Some(rel) => {
                let confined = self.resolve_confined_snapshot_path(rel)?;
                self.save_snapshot_with_tag(Some(&confined), "freeze")
            }
        }
    }

    /// Executes a single CLI command line (UTF-8 BOM safe) and returns the formatted response string.
    /// Returns `(response_string, should_exit)`.
    pub fn execute_cli_line(&mut self, raw_line: &str) -> (String, bool) {
        let line = raw_line.trim_start_matches('\u{feff}').trim();
        if line.is_empty() {
            return (String::new(), false);
        }
        if line.starts_with("ERROR:") {
            return (line.to_string(), false);
        }

        let mut parts = line.splitn(2, char::is_whitespace);
        let cmd = parts.next().unwrap_or("").to_ascii_lowercase();
        let rest = parts.next().unwrap_or("").trim();

        match cmd.as_str() {
            "help" => (
                "COMMANDS: pulse [channel] <payload> | step [count] | status | approve [pattern] | reject [pattern] | reset | freeze [path] | audit | exit"
                    .to_string(),
                false,
            ),
            "status" => (self.format_status_line(), false),
            "pulse" => {
                if rest.is_empty() {
                    return ("ERROR: usage: pulse [channel] <payload>".to_string(), false);
                }
                let mut sub = rest.splitn(2, char::is_whitespace);
                let first = sub.next().unwrap_or("text");
                let (channel, payload_str) = match sub.next() {
                    Some(rem) if !rem.trim().is_empty() => (first, rem.trim()),
                    _ => ("text", first),
                };
                match self.step_closed_loop(Some((channel, payload_str.as_bytes()))) {
                    Ok(rep) => {
                        let motor_suffix = if let Some(res) = &rep.motor_result {
                            format!(" adapter={} motor_output=[{}]", res.adapter_name, res.output)
                        } else if let Some(err) = &rep.motor_error {
                            format!(" motor_error=[{}]", err)
                        } else {
                            String::new()
                        };
                        (
                            format!(
                                "PULSE_STEP_OK tick={} team={} teams={} total_cells={} active_nodes={} channel={} payload_len={} payload_crc32={:08x} payload_fnv1a64={:016x} bucket={} pathway={} intent={} target={} confidence={:.4} weight_before={:.4} weight_after={:.4} verdict={:?} energy={} free_energy={:.4}{}",
                                rep.tick_report.tick,
                                rep.routed_team,
                                self.team_count(),
                                self.total_cells(),
                                rep.active_nodes,
                                rep.pulse.channel,
                                rep.pulse.payload.len(),
                                rep.pulse.payload_crc32,
                                rep.pulse.payload_fnv1a64,
                                rep.pulse.feature_bucket,
                                rep.selected_pathway,
                                rep.motor_intent.action_kind.as_str(),
                                rep.motor_intent.target,
                                rep.pathway_confidence,
                                rep.pathway_weight_before,
                                rep.pathway_weight_after,
                                rep.barrier_verdict,
                                rep.energy_remaining,
                                rep.free_energy,
                                motor_suffix
                            ),
                            false,
                        )
                    }
                    Err(e) => (format!("ERROR: {}", e), false),
                }
            }
            "step" => {
                let count = if rest.is_empty() {
                    1usize
                } else {
                    rest.parse::<usize>().unwrap_or(1).clamp(1, 1000)
                };
                let mut last_rep = None;
                for _ in 0..count {
                    match self.step_closed_loop(None) {
                        Ok(r) => last_rep = Some(r),
                        Err(e) => return (format!("ERROR: {}", e), false),
                    }
                }
                if let Some(rep) = last_rep {
                    (
                        format!(
                            "STEP_OK steps={} tick={} team={} teams={} total_cells={} active_nodes={} bucket={} pathway={} intent={} confidence={:.4} weight_before={:.4} weight_after={:.4} verdict={:?} energy={} free_energy={:.4} audit_head={}",
                            count,
                            rep.tick_report.tick,
                            rep.routed_team,
                            self.team_count(),
                            self.total_cells(),
                            rep.active_nodes,
                            rep.pulse.feature_bucket,
                            rep.selected_pathway,
                            rep.motor_intent.action_kind.as_str(),
                            rep.pathway_confidence,
                            rep.pathway_weight_before,
                            rep.pathway_weight_after,
                            rep.barrier_verdict,
                            rep.energy_remaining,
                            rep.free_energy,
                            rep.audit_head_hash
                        ),
                        false,
                    )
                } else {
                    ("ERROR: no step executed".to_string(), false)
                }
            }
            "approve" => {
                let pattern = if rest.is_empty() {
                    "default_approved_pattern"
                } else {
                    rest
                };
                self.team.barrier.human_approve(pattern);
                let bucket = self.team.prob_net.last_bucket;
                let pathway = self.team.prob_net.last_pathway;
                let weight_before = self.team.prob_net.weight(bucket, pathway);
                self.team.free_energy.apply_feedback(
                    true,
                    &mut self.team.prob_net,
                    &mut self.team.nfsm,
                    &mut self.team.energy,
                    &mut self.team.rng,
                );
                let weight_after = self.team.prob_net.weight(bucket, pathway);
                let active_idx = self.last_routed_team % self.team_count();
                self.teams[active_idx].team = self.team.clone();
                for shard in &mut self.teams {
                    shard.team.barrier = self.team.barrier.clone();
                }
                let _ = self.audit_log.append(
                    self.kernel.tick,
                    &format!(
                        "approve pattern={} team={} bucket={} pathway={} weight_before={:.4} weight_after={:.4} energy={}",
                        pattern, active_idx, bucket, pathway, weight_before, weight_after, self.team.energy.current
                    ),
                );
                (
                    format!(
                        "APPROVE_OK pattern={} team={} bucket={} pathway={} weight_before={:.4} weight_after={:.4} energy={} free_energy={:.4} layer2_rules={}",
                        pattern,
                        active_idx,
                        bucket,
                        pathway,
                        weight_before,
                        weight_after,
                        self.team.energy.current,
                        self.team.free_energy.free_energy,
                        self.team.barrier.layer2_rules.len()
                    ),
                    false,
                )
            }
            "reject" => {
                let pattern = if rest.is_empty() {
                    "default_rejected_pattern"
                } else {
                    rest
                };
                self.team.barrier.human_reject(pattern);
                let bucket = self.team.prob_net.last_bucket;
                let pathway = self.team.prob_net.last_pathway;
                let weight_before = self.team.prob_net.weight(bucket, pathway);
                self.team.free_energy.apply_feedback(
                    false,
                    &mut self.team.prob_net,
                    &mut self.team.nfsm,
                    &mut self.team.energy,
                    &mut self.team.rng,
                );
                let weight_after = self.team.prob_net.weight(bucket, pathway);
                let active_idx = self.last_routed_team % self.team_count();
                self.teams[active_idx].team = self.team.clone();
                for shard in &mut self.teams {
                    shard.team.barrier = self.team.barrier.clone();
                }
                let _ = self.audit_log.append(
                    self.kernel.tick,
                    &format!(
                        "reject pattern={} team={} bucket={} pathway={} weight_before={:.4} weight_after={:.4} energy={}",
                        pattern, active_idx, bucket, pathway, weight_before, weight_after, self.team.energy.current
                    ),
                );
                (
                    format!(
                        "REJECT_OK pattern={} team={} bucket={} pathway={} weight_before={:.4} weight_after={:.4} energy={} free_energy={:.4} layer2_rules={}",
                        pattern,
                        active_idx,
                        bucket,
                        pathway,
                        weight_before,
                        weight_after,
                        self.team.energy.current,
                        self.team.free_energy.free_energy,
                        self.team.barrier.layer2_rules.len()
                    ),
                    false,
                )
            }
            "reset" => match self.reset_tabula_rasa() {
                Ok(()) => (
                    format!(
                        "RESET_OK active_nodes={} tick={}",
                        self.team.arena.active_count(),
                        self.kernel.tick
                    ),
                    false,
                ),
                Err(e) => (format!("ERROR: {}", e), false),
            },
            "freeze" => {
                let custom = if rest.is_empty() {
                    None
                } else {
                    Some(Path::new(rest))
                };
                match self.freeze_snapshot(custom) {
                    Ok((path, c32, f64_hash)) => (
                        format!(
                            "FREEZE_OK path={} crc32={:08x} fnv1a64={:016x} prob_updates={} layer2_rules={}",
                            path.display(),
                            c32,
                            f64_hash,
                            self.team.prob_net.update_count,
                            self.team.barrier.layer2_rules.len()
                        ),
                        false,
                    ),
                    Err(e) => (format!("ERROR: {}", e), false),
                }
            }
            "audit" => match self.audit_log.verify_chain() {
                Ok((entries, head)) => (
                    format!(
                        "AUDIT_VERIFIED_OK entries={} head_hash={}",
                        entries, head
                    ),
                    false,
                ),
                Err(e) => (format!("AUDIT_TAMPER_DETECTED: {}", e), false),
            },
            "exit" | "quit" => {
                // Auto-save checkpoint on exit without locking MotorPort
                match self.checkpoint_snapshot("cli_exit") {
                    Ok((path, c32, f64_hash)) => (
                        format!(
                            "AUTO_SAVE_EXIT path={} crc32={:08x} fnv1a64={:016x}",
                            path.display(),
                            c32,
                            f64_hash
                        ),
                        true,
                    ),
                    Err(e) => (format!("EXIT_WITH_ERROR: {}", e), true),
                }
            }
            other => (
                format!("ERROR: unknown command `{}` (type `help`)", other),
                false,
            ),
        }
    }

    /// Runs the interactive `--cli` loop over `stdin`/`stdout` (UTF-8 BOM safe),
    /// performing an auto-save checkpoint on EOF or `exit`.
    pub fn run_cli_stdio(&mut self) -> Result<(), String> {
        let stdin = std::io::stdin();
        let mut stdout = std::io::stdout();
        let mut exited_cleanly = false;

        for line_res in stdin.lock().lines() {
            let line = line_res.map_err(|e| format!("stdin read error: {}", e))?;
            let (reply, should_exit) = self.execute_cli_line(&line);
            if !reply.is_empty() {
                writeln!(stdout, "{}", reply).map_err(|e| format!("stdout write error: {}", e))?;
                stdout
                    .flush()
                    .map_err(|e| format!("stdout flush error: {}", e))?;
            }
            if should_exit {
                exited_cleanly = true;
                break;
            }
        }

        if !exited_cleanly {
            let _ = self.checkpoint_snapshot("cli_eof");
        }
        Ok(())
    }

    fn decode_url_component(raw: &str) -> String {
        let bytes = raw.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'+' {
                out.push(b' ');
                i += 1;
            } else if bytes[i] == b'%' && i + 2 < bytes.len() {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                if let (Some(h), Some(l)) = (hi, lo) {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    /// Validates that `s` is a syntactically well-formed JSON object (`{...}`) with balanced quotes and braces.
    pub fn is_well_formed_json_object(s: &str) -> bool {
        let trimmed = s.trim();
        if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
            return false;
        }
        let mut in_quotes = false;
        let mut escaped = false;
        let mut brace_depth = 0i32;
        for ch in trimmed.chars() {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' && in_quotes {
                escaped = true;
                continue;
            }
            if ch == '"' {
                in_quotes = !in_quotes;
                continue;
            }
            if !in_quotes {
                if ch == '{' {
                    brace_depth += 1;
                } else if ch == '}' {
                    brace_depth -= 1;
                    if brace_depth < 0 {
                        return false;
                    }
                }
            }
        }
        !in_quotes && brace_depth == 0
    }

    /// Validates HTTP request headers for `Content-Length` bounds (`<= MAX_HTTP_BODY_BYTES`)
    /// and optional `--api-key` authentication (`X-API-Key` or `Authorization: Bearer`).
    pub fn validate_http_headers(
        headers: &[(&str, &str)],
        expected_api_key: Option<&str>,
    ) -> Result<usize, (&'static str, &'static str)> {
        let mut content_length = 0usize;
        let mut auth_matched = expected_api_key.is_none();

        for &(raw_name, raw_val) in headers {
            let name = raw_name.trim();
            let val = raw_val.trim();
            if name.eq_ignore_ascii_case("content-length") {
                let parsed = val
                    .parse::<usize>()
                    .map_err(|_| ("400 Bad Request", "ERROR: invalid Content-Length header"))?;
                if parsed > MAX_HTTP_BODY_BYTES {
                    return Err((
                        "413 Payload Too Large",
                        "ERROR: Content-Length exceeds 65536 byte limit",
                    ));
                }
                content_length = parsed;
            } else if let Some(expected) = expected_api_key {
                if name.eq_ignore_ascii_case("x-api-key")
                    && constant_time_eq(val.as_bytes(), expected.as_bytes())
                {
                    auth_matched = true;
                } else if name.eq_ignore_ascii_case("authorization") {
                    if let Some(token) = val
                        .strip_prefix("Bearer ")
                        .or_else(|| val.strip_prefix("bearer "))
                    {
                        if constant_time_eq(token.trim().as_bytes(), expected.as_bytes()) {
                            auth_matched = true;
                        }
                    }
                }
            }
        }

        if !auth_matched {
            return Err((
                "401 Unauthorized",
                "ERROR: unauthorized: missing or invalid API key",
            ));
        }

        Ok(content_length)
    }

    fn map_http_to_cli_command(_method: &str, target_uri: &str, body: &str) -> String {
        let trimmed_body = body.trim_start_matches('\u{feff}').trim();

        // 1. If a request body is present, strictly require a well-formed JSON object `{...}`
        if !trimmed_body.is_empty() {
            if !Self::is_well_formed_json_object(trimmed_body) {
                return "ERROR: malformed JSON payload (expected valid JSON object)".to_string();
            }
            if let Some(cmd) = JsonRpcAdapter::extract_string_field(trimmed_body, "cmd")
                .or_else(|| JsonRpcAdapter::extract_string_field(trimmed_body, "command"))
            {
                if !cmd.trim().is_empty() {
                    return cmd;
                }
            }
            if let Some(rpc_method) = JsonRpcAdapter::extract_string_field(trimmed_body, "method") {
                let params = JsonRpcAdapter::extract_string_field(trimmed_body, "params")
                    .unwrap_or_default();
                return if params.is_empty() {
                    rpc_method
                } else {
                    format!("{} {}", rpc_method, params)
                };
            }
            if let Some(payload) = JsonRpcAdapter::extract_string_field(trimmed_body, "payload") {
                let channel = JsonRpcAdapter::extract_string_field(trimmed_body, "channel")
                    .unwrap_or_else(|| "text".to_string());
                return format!("pulse {} {}", channel, payload);
            }
            if let Some(pattern) = JsonRpcAdapter::extract_string_field(trimmed_body, "pattern") {
                let path_part = target_uri
                    .split('?')
                    .next()
                    .unwrap_or("/")
                    .trim_matches('/');
                if path_part.eq_ignore_ascii_case("reject") {
                    return format!("reject {}", pattern);
                }
                return format!("approve {}", pattern);
            }
            // Allow empty JSON object `{}` only when URI path specifies a valid no-arg command
            if trimmed_body != "{}" {
                return "ERROR: JSON object missing required field (cmd, method, payload, or pattern)"
                    .to_string();
            }
        }

        // 2. Parse URI path and query string
        let (raw_path, raw_query) = match target_uri.split_once('?') {
            Some((p, q)) => (p, q),
            None => (target_uri, ""),
        };
        let clean_path = Self::decode_url_component(raw_path.trim_matches('/'));

        let mut query_cmd: Option<String> = None;
        let mut query_channel: Option<String> = None;
        let mut query_payload: Option<String> = None;
        let mut query_pattern: Option<String> = None;

        if !raw_query.is_empty() {
            for pair in raw_query.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    let key = Self::decode_url_component(k);
                    let val = Self::decode_url_component(v);
                    match key.as_str() {
                        "cmd" | "command" => query_cmd = Some(val),
                        "channel" | "ch" => query_channel = Some(val),
                        "payload" | "data" | "text" => query_payload = Some(val),
                        "pattern" | "rule" => query_pattern = Some(val),
                        _ => {}
                    }
                }
            }
        }

        if let Some(c) = query_cmd {
            return c;
        }

        if clean_path.is_empty() {
            if let Some(p) = query_payload {
                let ch = query_channel.unwrap_or_else(|| "text".to_string());
                return format!("pulse {} {}", ch, p);
            }
            return "status".to_string();
        }

        let segments: Vec<&str> = clean_path.split('/').filter(|s| !s.is_empty()).collect();
        match segments.first().copied().unwrap_or("status") {
            "pulse" => {
                if segments.len() >= 3 {
                    format!("pulse {} {}", segments[1], segments[2..].join("/"))
                } else if segments.len() == 2 {
                    format!("pulse text {}", segments[1])
                } else if let Some(p) = query_payload {
                    let ch = query_channel.unwrap_or_else(|| "text".to_string());
                    format!("pulse {} {}", ch, p)
                } else {
                    "pulse".to_string()
                }
            }
            "approve" => {
                if segments.len() >= 2 {
                    format!("approve {}", segments[1..].join("/"))
                } else if let Some(pat) = query_pattern.or(query_payload) {
                    format!("approve {}", pat)
                } else {
                    "approve".to_string()
                }
            }
            "reject" => {
                if segments.len() >= 2 {
                    format!("reject {}", segments[1..].join("/"))
                } else if let Some(pat) = query_pattern.or(query_payload) {
                    format!("reject {}", pat)
                } else {
                    "reject".to_string()
                }
            }
            "step" => {
                if segments.len() >= 2 {
                    format!("step {}", segments[1])
                } else {
                    "step".to_string()
                }
            }
            other => {
                if segments.len() >= 2 {
                    format!("{} {}", other, segments[1..].join("/"))
                } else {
                    other.to_string()
                }
            }
        }
    }

    /// Formats a strict CRLF HTTP/1.1 response:
    /// `HTTP/1.1 <code_and_reason>\r\nContent-Type: application/json\r\nContent-Length: <bytes>\r\nConnection: close\r\n\r\n<body>`
    pub fn format_http_json_response(code_and_reason: &str, json_body: &str) -> Vec<u8> {
        let body_bytes = json_body.as_bytes();
        let header = format!(
            "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            code_and_reason,
            body_bytes.len()
        );
        let mut response = Vec::with_capacity(header.len() + body_bytes.len());
        response.extend_from_slice(header.as_bytes());
        response.extend_from_slice(body_bytes);
        response
    }

    fn format_http_envelope(&self, ok: bool, cmd_str: &str, reply: &str) -> String {
        format!(
            "{{\"ok\":{},\"command\":\"{}\",\"result\":\"{}\",\"tier\":\"{}\",\"teams\":{},\"total_cells\":{},\"max_nodes\":{},\"active_nodes\":{},\"tick\":{},\"energy\":{},\"free_energy\":{:.4},\"prob_updates\":{},\"layer2_rules\":{},\"audit_entries\":{},\"audit_head\":\"{}\"}}",
            ok,
            JsonRpcAdapter::escape_json(cmd_str),
            JsonRpcAdapter::escape_json(reply),
            TIER_NAME,
            self.team_count(),
            self.total_cells(),
            MAX_NODES,
            self.team.arena.active_count(),
            self.kernel.tick,
            self.team.energy.current,
            self.team.free_energy.free_energy,
            self.team.prob_net.update_count,
            self.team.barrier.layer2_rules.len(),
            self.audit_log.entry_count,
            self.audit_log.head_hash
        )
    }

    /// Evaluates a parsed HTTP request (`method`, `request_uri`, `headers`, `body_str`)
    /// enforcing `--api-key` auth, `Content-Length <= 65,536`, and strict JSON body validation.
    pub fn process_http_request(
        &mut self,
        http_method: &str,
        request_uri: &str,
        headers: &[(&str, &str)],
        body_str: &str,
    ) -> (&'static str, String, bool) {
        if let Err((status_line, err_msg)) =
            Self::validate_http_headers(headers, self.api_key.as_deref())
        {
            let json_body = self.format_http_envelope(false, "", err_msg);
            return (status_line, json_body, false);
        }

        if body_str.len() > MAX_HTTP_BODY_BYTES {
            let err_msg = "ERROR: request body exceeds 65536 byte limit";
            let json_body = self.format_http_envelope(false, "", err_msg);
            return ("413 Payload Too Large", json_body, false);
        }

        let cmd_to_run = Self::map_http_to_cli_command(http_method, request_uri, body_str);
        let (reply, should_exit) = self.execute_cli_line(&cmd_to_run);
        let is_error = reply.starts_with("ERROR:") || reply.starts_with("AUDIT_TAMPER_DETECTED:");
        let status_line = if is_error {
            "400 Bad Request"
        } else {
            "200 OK"
        };
        let json_body = self.format_http_envelope(!is_error, &cmd_to_run, &reply);
        (status_line, json_body, should_exit)
    }

    /// Evaluates a single raw TCP or JSON-RPC line, enforcing `--api-key` when configured.
    /// Returns `(formatted_output_line, should_exit)`.
    pub fn process_raw_tcp_line(&mut self, raw_line: &str) -> (String, bool) {
        let trimmed = raw_line.trim_start_matches('\u{feff}').trim();
        if trimmed.is_empty() {
            return (String::new(), false);
        }

        let is_json = trimmed.starts_with('{');
        if let Some(expected) = self.api_key.as_deref() {
            if is_json {
                if !Self::is_well_formed_json_object(trimmed) {
                    return (
                        JsonRpcAdapter::format_response(1, "\"ERROR: malformed JSON-RPC request\""),
                        false,
                    );
                }
                let supplied = JsonRpcAdapter::extract_string_field(trimmed, "api_key");
                if !supplied
                    .as_deref()
                    .is_some_and(|s| constant_time_eq(s.as_bytes(), expected.as_bytes()))
                {
                    return (
                        JsonRpcAdapter::format_response(
                            1,
                            "\"ERROR: unauthorized: missing or invalid API key\"",
                        ),
                        false,
                    );
                }
            } else {
                let authorized_prefix = trimmed
                    .strip_prefix("api_key=")
                    .and_then(|rest| rest.split_once(char::is_whitespace));
                match authorized_prefix {
                    Some((token, cmd_rest))
                        if constant_time_eq(token.as_bytes(), expected.as_bytes()) =>
                    {
                        let (reply, should_exit) = self.execute_cli_line(cmd_rest.trim());
                        return (reply, should_exit);
                    }
                    _ => {
                        return (
                            "ERROR: unauthorized: missing or invalid API key".to_string(),
                            false,
                        );
                    }
                }
            }
        }

        let cmd_to_run = if is_json {
            if !Self::is_well_formed_json_object(trimmed) {
                "ERROR: malformed JSON-RPC request".to_string()
            } else {
                let method =
                    JsonRpcAdapter::extract_string_field(trimmed, "method").unwrap_or_default();
                let params =
                    JsonRpcAdapter::extract_string_field(trimmed, "params").unwrap_or_default();
                if method.trim().is_empty() {
                    "ERROR: missing JSON-RPC method field".to_string()
                } else if params.is_empty() {
                    method
                } else {
                    format!("{} {}", method, params)
                }
            }
        } else {
            trimmed.to_string()
        };

        let (reply, should_exit) = self.execute_cli_line(&cmd_to_run);
        let out_line = if is_json {
            let escaped = JsonRpcAdapter::escape_json(&reply);
            JsonRpcAdapter::format_response(1, &format!("\"{}\"", escaped))
        } else {
            reply
        };
        (out_line, should_exit)
    }

    pub fn read_bounded_line<R: BufRead>(
        reader: &mut R,
        max_bytes: usize,
    ) -> std::io::Result<String> {
        let mut buf = Vec::new();
        loop {
            let chunk = reader.fill_buf()?;
            if chunk.is_empty() {
                break;
            }
            if let Some(nl_pos) = chunk.iter().position(|&b| b == b'\n') {
                let take = (nl_pos + 1).min(max_bytes.saturating_sub(buf.len()));
                buf.extend_from_slice(&chunk[..take]);
                reader.consume(nl_pos + 1);
                break;
            }
            let remaining = max_bytes.saturating_sub(buf.len());
            if remaining == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "line exceeds max length",
                ));
            }
            let take = chunk.len().min(remaining);
            buf.extend_from_slice(&chunk[..take]);
            reader.consume(take);
            if buf.len() >= max_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "line exceeds max length",
                ));
            }
        }
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }

    fn handle_tcp_client(
        mut stream: TcpStream,
        runtime: &Mutex<&mut Self>,
        shutdown: &AtomicBool,
        wake_addr: Option<SocketAddr>,
    ) {
        let _ = stream.set_read_timeout(Some(TCP_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(TCP_IO_TIMEOUT));

        let peer_clone = match stream.try_clone() {
            Ok(c) => c,
            Err(_) => return,
        };
        let mut reader = BufReader::new(peer_clone);
        let first_line = match Self::read_bounded_line(&mut reader, MAX_HTTP_BODY_BYTES) {
            Ok(l) if !l.is_empty() => l,
            _ => {
                let _ = stream.shutdown(Shutdown::Both);
                return;
            }
        };

        let trimmed_first = first_line.trim_start_matches('\u{feff}').trim();
        if trimmed_first.is_empty() {
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }

        let is_http = trimmed_first.contains(" HTTP/1.")
            || trimmed_first.starts_with("GET ")
            || trimmed_first.starts_with("POST ")
            || trimmed_first.starts_with("PUT ")
            || trimmed_first.starts_with("DELETE ")
            || trimmed_first.starts_with("HEAD ")
            || trimmed_first.starts_with("OPTIONS ");

        if is_http {
            let mut req_parts = trimmed_first.split_whitespace();
            let http_method = req_parts.next().unwrap_or("GET");
            let request_uri = req_parts.next().unwrap_or("/status");

            let mut raw_headers: Vec<(String, String)> = Vec::new();
            let mut header_count = 0usize;
            loop {
                if header_count >= 64 {
                    break;
                }
                match Self::read_bounded_line(&mut reader, 8192) {
                    Ok(header_line) if !header_line.is_empty() => {
                        header_count += 1;
                        let h_trimmed = header_line.trim();
                        if h_trimmed.is_empty() {
                            break;
                        }
                        if let Some((h_name, h_val)) = h_trimmed.split_once(':') {
                            raw_headers.push((h_name.trim().to_string(), h_val.trim().to_string()));
                        }
                    }
                    _ => break,
                }
            }

            let header_refs: Vec<(&str, &str)> = raw_headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();

            let expected_key = {
                let rt = match runtime.lock() {
                    Ok(g) => g,
                    Err(_) => return,
                };
                rt.api_key.clone()
            };

            let precheck = Self::validate_http_headers(&header_refs, expected_key.as_deref());
            let (status_line, json_body, should_exit) = match precheck {
                Err((err_status, err_msg)) => {
                    let rt = match runtime.lock() {
                        Ok(g) => g,
                        Err(_) => return,
                    };
                    let body = rt.format_http_envelope(false, "", err_msg);
                    (err_status, body, false)
                }
                Ok(content_length) => {
                    let body_str = if content_length > 0 {
                        let mut body_buf = vec![0u8; content_length];
                        if reader.read_exact(&mut body_buf).is_err() {
                            let rt = match runtime.lock() {
                                Ok(g) => g,
                                Err(_) => return,
                            };
                            let body = rt.format_http_envelope(
                                false,
                                "",
                                "ERROR: truncated HTTP request body",
                            );
                            let response_bytes =
                                Self::format_http_json_response("400 Bad Request", &body);
                            let _ = stream.write_all(&response_bytes);
                            let _ = stream.flush();
                            let _ = stream.shutdown(Shutdown::Both);
                            return;
                        }
                        String::from_utf8_lossy(&body_buf).into_owned()
                    } else {
                        String::new()
                    };
                    let mut rt = match runtime.lock() {
                        Ok(g) => g,
                        Err(_) => return,
                    };
                    rt.process_http_request(http_method, request_uri, &header_refs, &body_str)
                }
            };

            let response_bytes = Self::format_http_json_response(status_line, &json_body);
            let _ = stream.write_all(&response_bytes);
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Both);

            if should_exit {
                shutdown.store(true, Ordering::SeqCst);
                if let Some(addr) = wake_addr {
                    let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(200));
                }
            }
            return;
        }

        // Raw TCP line / JSON-RPC session mode: lock `runtime` only per-command so idle/slow clients never stall others.
        let mut line = first_line;
        loop {
            if shutdown.load(Ordering::SeqCst) {
                break;
            }
            let (out_line, should_exit) = {
                let mut rt = match runtime.lock() {
                    Ok(g) => g,
                    Err(_) => break,
                };
                rt.process_raw_tcp_line(&line)
            };

            if !out_line.is_empty() {
                if stream.write_all(out_line.as_bytes()).is_err()
                    || stream.write_all(b"\r\n").is_err()
                    || stream.flush().is_err()
                {
                    break;
                }
                if should_exit {
                    shutdown.store(true, Ordering::SeqCst);
                    if let Some(addr) = wake_addr {
                        let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(200));
                    }
                    break;
                }
            }

            line = match Self::read_bounded_line(&mut reader, MAX_HTTP_BODY_BYTES) {
                Ok(next) if !next.is_empty() => next,
                _ => break,
            };
        }
        let _ = stream.shutdown(Shutdown::Both);
    }

    /// Runs the `--serve <addr>` HTTP/1.1 & JSON-RPC TCP server.
    pub fn run_tcp_server(&mut self, addr: &str) -> Result<(), String> {
        let listener =
            TcpListener::bind(addr).map_err(|e| format!("TCP bind error on {}: {}", addr, e))?;
        self.audit_log
            .append(self.kernel.tick, &format!("serve_listen addr={}", addr))?;
        self.run_tcp_listener(listener)
    }

    /// Serves incoming HTTP/1.1 and JSON-RPC connections on an already-bound `TcpListener`
    /// using bounded concurrent threads and short per-connection I/O timeouts (`TCP_IO_TIMEOUT`).
    pub fn run_tcp_listener(&mut self, listener: TcpListener) -> Result<(), String> {
        let wake_addr = listener.local_addr().ok().map(|local| {
            let ip = match local.ip() {
                IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
                other => other,
            };
            SocketAddr::new(ip, local.port())
        });

        let shutdown = AtomicBool::new(false);
        let active_clients = AtomicUsize::new(0);
        let runtime = Mutex::new(self);

        std::thread::scope(|scope| {
            for stream_res in listener.incoming() {
                if shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let stream = match stream_res {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                if shutdown.load(Ordering::SeqCst) {
                    let _ = stream.shutdown(Shutdown::Both);
                    break;
                }

                let cur = active_clients.load(Ordering::SeqCst);
                if cur >= MAX_CONCURRENT_TCP_CLIENTS {
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }

                active_clients.fetch_add(1, Ordering::SeqCst);
                let rt_ref = &runtime;
                let shut_ref = &shutdown;
                let active_ref = &active_clients;

                scope.spawn(move || {
                    Self::handle_tcp_client(stream, rt_ref, shut_ref, wake_addr);
                    active_ref.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_two_different_flexible_payloads_produce_different_outcomes() {
        let mut temp_dir = std::env::temp_dir();
        temp_dir.push(format!("lak_runtime_diff_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);

        let mut rt = AutomatonRuntime::boot_or_restore(&temp_dir).expect("boot ok");
        assert_eq!(rt.team.arena.active_count(), 7);

        let rep_a = rt
            .step_closed_loop(Some(("sensor", b"ALPHA_PAYLOAD_0001")))
            .expect("step a");
        let rep_b = rt
            .step_closed_loop(Some(("sensor", b"ZETA_BINARY_9999_XYZ")))
            .expect("step b");

        // Prove payload bytes are genuinely used across Sensing -> Processing -> MotorIntent
        assert_ne!(rep_a.pulse.payload_fnv1a64, rep_b.pulse.payload_fnv1a64);
        assert_ne!(rep_a.pulse.sensory_drive, rep_b.pulse.sensory_drive);
        assert_ne!(rep_a.pathway_confidence, rep_b.pathway_confidence);
        assert_ne!(
            rep_a.motor_intent.payload_summary,
            rep_b.motor_intent.payload_summary
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_cli_utf8_bom_and_freeze_restore_across_restart() {
        let mut temp_dir = std::env::temp_dir();
        temp_dir.push(format!("lak_runtime_persist_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);

        let weight_after_approve;
        {
            let mut rt = AutomatonRuntime::boot_or_restore(&temp_dir).expect("boot 1");
            // UTF-8 BOM prefixed command
            let (out1, _) = rt.execute_cli_line("\u{feff}pulse text signal_payload_alpha");
            assert!(out1.contains("PULSE_STEP_OK"));

            let (out2, _) = rt.execute_cli_line("approve custom_policy_alpha");
            assert!(out2.contains("APPROVE_OK"));

            let b = rt.team.prob_net.last_bucket;
            let p = rt.team.prob_net.last_pathway;
            weight_after_approve = rt.team.prob_net.weight(b, p);

            let (out_freeze, _) = rt.execute_cli_line("freeze");
            assert!(out_freeze.contains("FREEZE_OK"));
        }

        // Restart runtime from the same directory -> must restore ProbabilityNet weights & Layer 2 Barrier
        {
            let mut rt2 = AutomatonRuntime::boot_or_restore(&temp_dir).expect("boot 2");
            let b = rt2.team.prob_net.last_bucket;
            let p = rt2.team.prob_net.last_pathway;
            assert_eq!(rt2.team.prob_net.weight(b, p), weight_after_approve);
            assert!(rt2
                .team
                .barrier
                .layer2_rules
                .iter()
                .any(|r| r.pattern == "custom_policy_alpha" && r.approved));

            let (audit_out, _) = rt2.execute_cli_line("audit");
            assert!(audit_out.contains("AUDIT_VERIFIED_OK"));
        }

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_pulse_text_and_path_escape_blocked_by_barrier_layer1() {
        let mut temp_dir = std::env::temp_dir();
        temp_dir.push(format!("lak_runtime_escape_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);

        let mut rt = AutomatonRuntime::boot_or_restore(&temp_dir).expect("boot ok");

        let (out_text, _) = rt.execute_cli_line("pulse text ../escape_test.txt");
        assert!(
            out_text.contains("BlockedByLayer1Immutable"),
            "pulse text ../escape_test.txt must be blocked by Layer 1: {}",
            out_text
        );

        let (out_path, _) = rt.execute_cli_line("pulse path ../escape_test.txt");
        assert!(
            out_path.contains("BlockedByLayer1Immutable"),
            "pulse path ../escape_test.txt must be blocked by Layer 1: {}",
            out_path
        );

        assert_eq!(rt.team.barrier.layer1_blocks, 2);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_autosave_checkpoint_on_50_ticks_and_exit_without_locking_motor_port() {
        let mut temp_dir = std::env::temp_dir();
        temp_dir.push(format!("lak_runtime_autosave_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);

        let saved_weight;
        let saved_bucket;
        let saved_pathway;
        {
            let mut rt = AutomatonRuntime::boot_or_restore(&temp_dir).expect("boot ok");
            assert!(!rt.snapshot_path.exists());

            // 50 closed-loop ticks trigger automatic checkpoint without locking MotorPort
            let (step50_out, should_exit) = rt.execute_cli_line("step 50");
            assert!(!should_exit);
            assert!(step50_out.contains("tick=50"));
            assert!(rt.snapshot_path.exists());

            // MotorPort remains unlocked and continues dispatching after the 50-tick checkpoint
            let rep = rt
                .step_closed_loop(Some(("text", b"post_checkpoint_signal")))
                .expect("motor port still unlocked");
            assert!(rep.motor_result.is_some());

            // Learn via approve, then exit WITHOUT calling `freeze`
            let (app_out, _) = rt.execute_cli_line("approve autosave_rule");
            assert!(app_out.contains("APPROVE_OK"));

            saved_bucket = rt.team.prob_net.last_bucket;
            saved_pathway = rt.team.prob_net.last_pathway;
            saved_weight = rt.team.prob_net.weight(saved_bucket, saved_pathway);

            let (exit_out, should_exit_now) = rt.execute_cli_line("exit");
            assert!(should_exit_now);
            assert!(exit_out.contains("AUTO_SAVE_EXIT"));
        }

        // Reload from disk and verify learned ProbabilityNet weight & Layer 2 Barrier rule persisted
        {
            let rt2 = AutomatonRuntime::boot_or_restore(&temp_dir).expect("reload ok");
            assert_eq!(rt2.kernel.tick, 51);
            assert_eq!(
                rt2.team.prob_net.weight(saved_bucket, saved_pathway),
                saved_weight
            );
            assert!(rt2
                .team
                .barrier
                .layer2_rules
                .iter()
                .any(|r| r.pattern == "autosave_rule" && r.approved));
            let (entries, _) = rt2.audit_log.verify_chain().expect("audit chain valid");
            assert!(entries >= 53);
        }

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_http_serve_crlf_headers_and_body_framing() {
        let body = "{\"ok\":true,\"status\":\"ready\"}";
        let resp = AutomatonRuntime::format_http_json_response("200 OK", body);
        let resp_str = String::from_utf8(resp).expect("valid utf8");
        let expected = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        assert_eq!(resp_str, expected);
        assert_eq!(
            AutomatonRuntime::map_http_to_cli_command("GET", "/status", ""),
            "status"
        );
        assert_eq!(
            AutomatonRuntime::map_http_to_cli_command(
                "POST",
                "/pulse",
                "{\"channel\":\"text\",\"payload\":\"hello_http\"}"
            ),
            "pulse text hello_http"
        );
    }

    #[test]
    fn test_allowed_process_exit_code_drives_weight_reward_and_penalty() {
        let mut temp_dir = std::env::temp_dir();
        temp_dir.push(format!("lak_runtime_exitcode_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);

        let mut rt = AutomatonRuntime::boot_or_restore(&temp_dir).expect("boot ok");
        rt.tools
            .process_adapter
            .register_binary("git")
            .expect("register git");

        // 1. Succeeding allowed binary (`exit_code == 0`) must raise `weight_after > weight_before`
        let rep_ok = rt
            .step_closed_loop(Some(("proc", b"bin=git args=--version")))
            .expect("step_closed_loop ok");
        assert_eq!(rep_ok.barrier_verdict, BarrierVerdict::Allowed);
        let res_ok = rep_ok.motor_result.expect("motor_result present");
        assert!(
            res_ok.output.starts_with("exit_code=0"),
            "expected exit_code=0, got: {}",
            res_ok.output
        );
        assert!(res_ok.is_success());
        assert!(
            rep_ok.pathway_weight_after > rep_ok.pathway_weight_before,
            "expected weight_after ({}) > weight_before ({}) on exit_code=0",
            rep_ok.pathway_weight_after,
            rep_ok.pathway_weight_before
        );

        // 2. Failing allowed binary (`exit_code != 0`) must lower `weight_after < weight_before`
        let rep_fail = rt
            .step_closed_loop(Some((
                "proc",
                b"bin=git args=--definitely-invalid-flag-xyz",
            )))
            .expect("step_closed_loop fail");
        assert_eq!(rep_fail.barrier_verdict, BarrierVerdict::Allowed);
        let res_fail = rep_fail.motor_result.expect("motor_result present");
        assert!(
            !res_fail.output.starts_with("exit_code=0 "),
            "expected non-zero exit_code, got: {}",
            res_fail.output
        );
        assert!(!res_fail.is_success());
        assert!(
            rep_fail.pathway_weight_after < rep_fail.pathway_weight_before,
            "expected weight_after ({}) < weight_before ({}) on exit_code != 0",
            rep_fail.pathway_weight_after,
            rep_fail.pathway_weight_before
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_multi_team_sharding_strictly_7_cells_and_isolated_weights() {
        let mut temp_dir = std::env::temp_dir();
        temp_dir.push(format!("lak_runtime_sharding_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);

        // Boot with 10 teams (70 cells total, strictly 7 cells per team)
        let mut rt =
            AutomatonRuntime::boot_or_restore_with_teams(&temp_dir, 10).expect("boot 10 teams");
        assert_eq!(rt.team_count(), 10);
        assert_eq!(rt.total_cells(), 70);
        for shard in &rt.teams {
            assert_eq!(shard.team.arena.capacity(), 7);
            assert_eq!(shard.team.arena.active_count(), 7);
        }

        let (status_line, _) = rt.execute_cli_line("status");
        assert!(status_line.contains("teams=10 total_cells=70 max_nodes=7 active_nodes=7"));

        rt.tools
            .process_adapter
            .register_binary("git")
            .expect("register git");

        // Record Team 1's initial state before sending a failing pulse to Team 0
        let team1_initial_fe = rt.teams[1].team.free_energy.free_energy;
        let team1_initial_updates = rt.teams[1].team.prob_net.update_count;
        let team1_initial_weights = rt.teams[1].team.prob_net.weights;

        // Route a failing command explicitly to Team 0 (`team=0`)
        let rep_t0 = rt
            .step_closed_loop(Some(("proc", b"team=0 bin=git args=--invalid-flag-team0")))
            .expect("step team 0");
        assert_eq!(rep_t0.routed_team, 0);
        assert!(rep_t0.pathway_weight_after < rep_t0.pathway_weight_before);

        // Team 1 must be 100% isolated from Team 0's failure/collision
        assert_eq!(
            rt.teams[1].team.prob_net.update_count,
            team1_initial_updates
        );
        assert_eq!(rt.teams[1].team.prob_net.weights, team1_initial_weights);
        assert_eq!(rt.teams[1].team.free_energy.free_energy, team1_initial_fe);

        // Route a succeeding command with the same bucket/tool to Team 1 (`team=1`)
        let rep_t1 = rt
            .step_closed_loop(Some(("proc", b"team=1 bin=git args=--version")))
            .expect("step team 1");
        assert_eq!(rep_t1.routed_team, 1);
        assert!(rep_t1.pathway_weight_after > rep_t1.pathway_weight_before);
        assert_eq!(rt.teams[1].team.prob_net.update_count, 1);

        // Verify shared Layer 1 barrier and shared SHA-256 audit chain across teams
        let rep_l1 = rt
            .step_closed_loop(Some(("proc", b"team=2 git status; rm -rf /")))
            .expect("step team 2 l1");
        assert_eq!(rep_l1.routed_team, 2);
        assert!(matches!(
            rep_l1.barrier_verdict,
            BarrierVerdict::BlockedByLayer1Immutable(_)
        ));
        assert_eq!(rt.team.barrier.layer1_blocks, 1);
        let (audit_out, _) = rt.execute_cli_line("audit");
        assert!(audit_out.contains("AUDIT_VERIFIED_OK"));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_http_hardening_content_length_malformed_json_and_api_key_auth() {
        let mut temp_dir = std::env::temp_dir();
        temp_dir.push(format!("lak_http_hardening_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);

        let mut rt = AutomatonRuntime::boot_or_restore(&temp_dir).expect("boot ok");

        // 1. Oversized Content-Length (> 65,536) must return 413 Payload Too Large; invalid returns 400
        let (status_413, body_413, _) =
            rt.process_http_request("POST", "/pulse", &[("Content-Length", "65537")], "");
        assert_eq!(status_413, "413 Payload Too Large");
        assert!(body_413.contains("\"ok\":false"));

        let (status_bad_len, _, _) =
            rt.process_http_request("POST", "/pulse", &[("Content-Length", "not-a-number")], "");
        assert_eq!(status_bad_len, "400 Bad Request");

        // 2. Malformed JSON payloads ("not-json", "{unclosed") must return 400 Bad Request (never 200 OK)
        let (status_not_json, body_not_json, _) =
            rt.process_http_request("POST", "/pulse", &[("Content-Length", "8")], "not-json");
        assert_eq!(status_not_json, "400 Bad Request");
        assert!(body_not_json.contains("\"ok\":false"));

        let (status_unclosed, _, _) = rt.process_http_request(
            "POST",
            "/pulse",
            &[("Content-Length", "18")],
            "{\"payload\":\"broken",
        );
        assert_eq!(status_unclosed, "400 Bad Request");

        // 3. Optional `--api-key` authentication: 401 when missing/wrong, 200 when matching X-API-Key or Bearer
        rt.set_api_key(Some("lak_secret_v02".to_string()));

        let (status_no_key, _, _) = rt.process_http_request("GET", "/status", &[], "");
        assert_eq!(status_no_key, "401 Unauthorized");

        let (status_wrong_key, _, _) =
            rt.process_http_request("GET", "/status", &[("X-API-Key", "wrong_token")], "");
        assert_eq!(status_wrong_key, "401 Unauthorized");

        let (status_x_api, body_x_api, _) =
            rt.process_http_request("GET", "/status", &[("X-API-Key", "lak_secret_v02")], "");
        assert_eq!(status_x_api, "200 OK");
        assert!(body_x_api.contains("\"ok\":true"));

        let (status_bearer, body_bearer, _) = rt.process_http_request(
            "POST",
            "/pulse",
            &[
                ("Authorization", "Bearer lak_secret_v02"),
                ("Content-Length", "43"),
            ],
            "{\"channel\":\"text\",\"payload\":\"auth_ok_test\"}",
        );
        assert_eq!(status_bearer, "200 OK");
        assert!(body_bearer.contains("\"ok\":true"));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_sticky_capacity_aware_overflow_routing_and_full_fallback() {
        use crate::diagnostics::fnv1a64;

        let mut temp_dir = std::env::temp_dir();
        temp_dir.push(format!("lak_sticky_overflow_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);

        // Boot with 2 teams (14 cells total, TEAM_CAPACITY_LIMIT = 9 signatures per team)
        let mut rt =
            AutomatonRuntime::boot_or_restore_with_teams(&temp_dir, 2).expect("boot 2 teams");
        assert_eq!(TEAM_CAPACITY_LIMIT, 9);
        assert_eq!(rt.team_count(), 2);

        // Collect 10 distinct payloads whose `fnv1a64(payload) % 2 == 0` (all naturally hash to primary Team 0)
        let mut primary0_payloads: Vec<Vec<u8>> = Vec::with_capacity(10);
        let mut idx = 0usize;
        while primary0_payloads.len() < 10 {
            let candidate = format!("tool_pattern_primary0_{}", idx).into_bytes();
            let sig = fnv1a64(&candidate);
            if (sig as usize).is_multiple_of(2)
                && !primary0_payloads.iter().any(|p| fnv1a64(p) == sig)
            {
                primary0_payloads.push(candidate);
            }
            idx += 1;
        }

        // 1. Fill Team 0 with the first 9 distinct signatures (`0..9`)
        for (i, payload) in primary0_payloads
            .iter()
            .take(TEAM_CAPACITY_LIMIT)
            .enumerate()
        {
            let rep = rt
                .step_closed_loop(Some(("text", payload.as_slice())))
                .expect("step team 0 fill");
            assert_eq!(
                rep.routed_team, 0,
                "signature {} should route to primary Team 0 while under capacity",
                i
            );
            assert_eq!(rt.teams[0].signature_count as usize, i + 1);
        }
        assert!(rt.teams[0].is_full());
        assert_eq!(rt.teams[0].signature_count as usize, TEAM_CAPACITY_LIMIT);
        assert_eq!(rt.teams[1].signature_count, 0);

        // 2. Sticky routing: re-sending any of the 9 learned signatures MUST return to Team 0
        //    even after Team 0 is full, preserving its learned weights.
        for payload in primary0_payloads.iter().take(TEAM_CAPACITY_LIMIT) {
            let rep = rt
                .step_closed_loop(Some(("text", payload.as_slice())))
                .expect("step sticky team 0");
            assert_eq!(rep.routed_team, 0, "learned signature must stick to Team 0");
            assert_eq!(rt.teams[0].signature_count as usize, TEAM_CAPACITY_LIMIT);
            assert_eq!(rt.teams[1].signature_count, 0);
        }

        // 3. Capacity Overflow: the 10th distinct signature (which also hashes to primary Team 0)
        //    must spill over to Team 1 because Team 0 is at `TEAM_CAPACITY_LIMIT` (9).
        let tenth_payload = &primary0_payloads[9];
        assert_eq!((fnv1a64(tenth_payload) as usize) % 2, 0);
        let rep_spill = rt
            .step_closed_loop(Some(("text", tenth_payload.as_slice())))
            .expect("step overflow to team 1");
        assert_eq!(
            rep_spill.routed_team, 1,
            "10th distinct signature must overflow from full Team 0 to Team 1"
        );
        assert_eq!(rt.teams[0].signature_count as usize, TEAM_CAPACITY_LIMIT);
        assert_eq!(rt.teams[1].signature_count, 1);

        // Re-sending the 10th signature must now stick to Team 1
        let rep_spill_sticky = rt
            .step_closed_loop(Some(("text", tenth_payload.as_slice())))
            .expect("step sticky team 1");
        assert_eq!(rep_spill_sticky.routed_team, 1);
        assert_eq!(rt.teams[1].signature_count, 1);

        // 4. Fill remaining 8 slots of Team 1 (`1 + 8 = 9`), then verify Full Fallback does not panic
        let mut extra_idx = 0usize;
        while !rt.teams[1].is_full() {
            let p = format!("fill_team1_extra_{}", extra_idx).into_bytes();
            let sig = fnv1a64(&p);
            if !rt.teams[0].contains_signature(sig) && !rt.teams[1].contains_signature(sig) {
                let rep = rt
                    .step_closed_loop(Some(("text", p.as_slice())))
                    .expect("fill team 1");
                assert_eq!(rep.routed_team, 1);
            }
            extra_idx += 1;
        }
        assert!(rt.teams[0].is_full());
        assert!(rt.teams[1].is_full());

        // Send a brand-new 19th distinct signature when ALL teams are full -> deterministic fallback to `primary`
        let overflow_all_payload = b"brand_new_19th_signature_when_all_teams_full";
        let expected_primary = (fnv1a64(overflow_all_payload) as usize) % 2;
        let rep_fallback = rt
            .step_closed_loop(Some(("text", overflow_all_payload)))
            .expect("full fallback must not panic");
        assert_eq!(rep_fallback.routed_team, expected_primary);
        assert_eq!(rt.teams[0].signature_count as usize, TEAM_CAPACITY_LIMIT);
        assert_eq!(rt.teams[1].signature_count as usize, TEAM_CAPACITY_LIMIT);

        // 5. Verify snapshot persistence restores `learned_signatures` and `signature_count`
        rt.freeze_snapshot(None).expect("freeze snapshot");
        let rt_restored =
            AutomatonRuntime::boot_or_restore_with_teams(&temp_dir, 2).expect("restore 2 teams");
        assert_eq!(
            rt_restored.teams[0].signature_count as usize,
            TEAM_CAPACITY_LIMIT
        );
        assert_eq!(
            rt_restored.teams[0].learned_signatures,
            rt.teams[0].learned_signatures
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_runtime_layer2_reject_blocks_bin_args_payloads() {
        let mut temp_dir = std::env::temp_dir();
        temp_dir.push(format!("lak_l2_bin_args_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);

        let mut rt = AutomatonRuntime::boot_or_restore(&temp_dir).expect("boot ok");
        rt.tools
            .process_adapter
            .register_binary("git")
            .expect("register git");
        rt.tools
            .process_adapter
            .register_binary("node")
            .expect("register node");

        let (rej_git, _) = rt.execute_cli_line("reject git push");
        assert!(rej_git.starts_with("REJECT_OK"));
        let (rej_node, _) = rt.execute_cli_line("reject node -e");
        assert!(rej_node.starts_with("REJECT_OK"));

        let rep_git = rt
            .step_closed_loop(Some(("text", b"bin=git args=push origin main")))
            .expect("step git push");
        assert_eq!(
            rep_git.barrier_verdict,
            BarrierVerdict::BlockedByLayer2Policy("git push".to_string())
        );
        assert!(rep_git.motor_result.is_none());

        let rep_node = rt
            .step_closed_loop(Some(("text", b"bin=node args=-e console.log(1)")))
            .expect("step node -e");
        assert_eq!(
            rep_node.barrier_verdict,
            BarrierVerdict::BlockedByLayer2Policy("node -e".to_string())
        );
        assert!(rep_node.motor_result.is_none());

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_multi_team_snapshot_persists_all_shards_across_restart() {
        let mut temp_dir = std::env::temp_dir();
        temp_dir.push(format!("lak_multi_team_snap_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);

        // Run 1: Boot with 10 teams, register `git`, run `bin=git args=--version` twice, and freeze
        let (team_idx_first, r2_bucket, r2_pathway, weight_after_two, saved_weights, shard_tick) = {
            let mut rt =
                AutomatonRuntime::boot_or_restore_with_teams(&temp_dir, 10).expect("boot 10 teams");
            rt.tools
                .process_adapter
                .register_binary("git")
                .expect("register git");

            let r1 = rt
                .step_closed_loop(Some(("process", b"bin=git args=--version")))
                .expect("pulse 1");
            assert_ne!(r1.routed_team, 0, "expected non-zero routed team");
            assert!(
                r1.pathway_weight_after > r1.pathway_weight_before,
                "expected r1 weight increase, motor_result={:?}, motor_error={:?}",
                r1.motor_result,
                r1.motor_error
            );

            let r2 = rt
                .step_closed_loop(Some(("process", b"bin=git args=--version")))
                .expect("pulse 2");
            assert_eq!(r2.routed_team, r1.routed_team);
            assert!(r2.pathway_weight_after > r2.pathway_weight_before);

            rt.freeze_snapshot(None).expect("freeze snapshot");
            (
                r2.routed_team,
                r2.pulse.feature_bucket,
                r2.selected_pathway,
                r2.pathway_weight_after,
                rt.teams[r2.routed_team].team.prob_net.weights,
                rt.teams[r2.routed_team].kernel.tick,
            )
        };
        assert_eq!(shard_tick, 2);

        // Run 2: Reboot from `kernel.snap` with 10 teams and verify non-zero shard kept its tick, weight, and signatures
        let mut rt2 =
            AutomatonRuntime::boot_or_restore_with_teams(&temp_dir, 10).expect("restore 10 teams");
        assert_eq!(rt2.teams[team_idx_first].kernel.tick, 2);
        assert_eq!(rt2.teams[team_idx_first].signature_count, 1);
        assert_eq!(
            rt2.teams[team_idx_first].team.prob_net.weights,
            saved_weights
        );
        assert!(
            (rt2.teams[team_idx_first]
                .team
                .prob_net
                .weight(r2_bucket, r2_pathway)
                - weight_after_two)
                .abs()
                < 1e-6
        );

        rt2.tools
            .process_adapter
            .register_binary("git")
            .expect("register git after restore");
        let r3 = rt2
            .step_closed_loop(Some(("process", b"bin=git args=--version")))
            .expect("pulse 3 after restore");
        assert_eq!(r3.routed_team, team_idx_first);
        assert_eq!(r3.tick_report.tick, 3);
        let expected_before = saved_weights[r3.pulse.feature_bucket][r3.selected_pathway];
        assert!(
            (r3.pathway_weight_before - expected_before).abs() < 1e-6,
            "expected weight_before ({}) to match persisted shard weight ({})",
            r3.pathway_weight_before,
            expected_before
        );
        assert!(r3.pathway_weight_after > r3.pathway_weight_before);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_raw_tcp_enforces_api_key_and_freeze_confined_to_data_dir() {
        let mut temp_dir = std::env::temp_dir();
        temp_dir.push(format!("lak_tcp_freeze_sec_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);

        let mut rt = AutomatonRuntime::boot_or_restore(&temp_dir).expect("boot ok");
        rt.set_api_key(Some("lak_secret_tcp".to_string()));

        // 1. Unauthenticated raw TCP (plain text and JSON-RPC) must be rejected without exiting
        let (unauth_txt, exit_txt) = rt.process_raw_tcp_line("status");
        assert!(!exit_txt);
        assert!(unauth_txt.contains("unauthorized"));

        let (unauth_exit, exit_cmd) = rt.process_raw_tcp_line("exit");
        assert!(!exit_cmd);
        assert!(unauth_exit.contains("unauthorized"));

        let (unauth_json, exit_json) =
            rt.process_raw_tcp_line("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"status\"}");
        assert!(!exit_json);
        assert!(unauth_json.contains("unauthorized"));

        // 2. Authenticated raw TCP (plain text and JSON-RPC) succeeds
        let (auth_txt, _) = rt.process_raw_tcp_line("api_key=lak_secret_tcp status");
        assert!(auth_txt.starts_with("STATUS "));

        let (auth_json, _) = rt.process_raw_tcp_line(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"api_key\":\"lak_secret_tcp\",\"method\":\"status\"}",
        );
        assert!(auth_json.contains("STATUS "));

        // 3. `freeze` must reject absolute paths, drive prefixes, and `..` escapes
        let (esc_parent, _) = rt.execute_cli_line("freeze ../outside.snap");
        assert!(esc_parent.contains("ERROR:"));
        assert!(esc_parent.contains("escapes data_dir"));

        let (esc_root, _) = rt.execute_cli_line("freeze /etc/outside.snap");
        assert!(esc_root.contains("ERROR:"));

        let (esc_drive, _) = rt.execute_cli_line("freeze C:\\Windows\\outside.snap");
        assert!(esc_drive.contains("ERROR:"));

        // Valid relative path inside `data_dir` succeeds
        let (ok_rel, _) = rt.execute_cli_line("freeze checkpoints/custom.snap");
        assert!(ok_rel.contains("FREEZE_OK"), "got: {}", ok_rel);
        assert!(temp_dir.join("checkpoints").join("custom.snap").exists());

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_tcp_server_stalled_client_does_not_block_other_clients() {
        let mut temp_dir = std::env::temp_dir();
        temp_dir.push(format!("lak_tcp_nonblock_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let addr = listener.local_addr().expect("local addr");

        let server_handle = std::thread::spawn(move || {
            let mut rt = AutomatonRuntime::boot_or_restore(&temp_dir).expect("boot ok");
            rt.run_tcp_listener(listener).expect("server exit ok");
            let _ = std::fs::remove_dir_all(&temp_dir);
        });

        // Client A opens a Slow-Loris / stalled connection (sends partial HTTP line with no newline and holds socket open)
        let mut stalled = TcpStream::connect(addr).expect("connect stalled client");
        stalled
            .write_all(b"GET /status HTTP/1.1")
            .expect("write partial request");
        stalled.flush().expect("flush stalled");

        // Client B sends a full HTTP request immediately and must NOT be blocked by Client A
        let mut fast_client = TcpStream::connect(addr).expect("connect fast client");
        fast_client
            .set_read_timeout(Some(Duration::from_millis(1500)))
            .expect("set timeout");
        fast_client
            .write_all(b"GET /status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .expect("write fast request");
        fast_client.flush().expect("flush fast");

        let mut response = String::new();
        fast_client
            .read_to_string(&mut response)
            .expect("fast client must receive response promptly");
        assert!(
            response.starts_with("HTTP/1.1 200 OK\r\n"),
            "unexpected HTTP response: {}",
            response
        );
        assert!(response.contains("\"ok\":true"));

        // Shut down server cleanly via exit command
        let mut exit_client = TcpStream::connect(addr).expect("connect exit client");
        exit_client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set timeout");
        exit_client
            .write_all(b"exit\r\n")
            .expect("write exit command");
        exit_client.flush().expect("flush exit");
        let mut exit_resp = String::new();
        let _ = exit_client.read_to_string(&mut exit_resp);
        assert!(exit_resp.contains("AUTO_SAVE_EXIT"));

        drop(stalled);
        server_handle.join().expect("server thread joined cleanly");
    }

    #[test]
    fn test_resolve_api_key_fallback_and_whitespace_handling() {
        assert_eq!(
            AutomatonRuntime::resolve_api_key(
                Some("  cli_tok  ".to_string()),
                Some("env_tok".to_string())
            )
            .as_deref(),
            Some("cli_tok")
        );
        assert_eq!(
            AutomatonRuntime::resolve_api_key(None, Some("  env_tok_123  ".to_string())).as_deref(),
            Some("env_tok_123")
        );
        assert_eq!(
            AutomatonRuntime::resolve_api_key(None, Some("   \t\n ".to_string())),
            None
        );
        assert_eq!(
            AutomatonRuntime::resolve_api_key(Some("   ".to_string()), Some("env_tok".to_string())),
            None
        );
        assert_eq!(AutomatonRuntime::resolve_api_key(None, None), None);
    }

    #[test]
    fn test_freeze_rejects_symlink_and_nul_escapes() {
        let mut base = std::env::temp_dir();
        base.push(format!("lak_freeze_sym_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let data_dir = base.join("data");
        let outside = base.join("outside_target");
        std::fs::create_dir_all(&data_dir).expect("mkdir data");
        std::fs::create_dir_all(&outside).expect("mkdir outside");

        let link_dir = data_dir.join("sym_out");
        let linked = if cfg!(windows) {
            std::process::Command::new("cmd")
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
        assert!(linked, "failed to create junction/symlink for freeze test");

        let mut rt = AutomatonRuntime::boot_or_restore(&data_dir).expect("boot ok");
        let res_sym = rt.execute_cli_line("freeze sym_out/evil.snap");
        assert!(
            res_sym.0.contains("ERROR:"),
            "freeze through symlink/junction must fail: {}",
            res_sym.0
        );
        assert!(!outside.join("evil.snap").exists());

        let res_nul = rt.execute_cli_line("freeze bad\0name.snap");
        assert!(
            res_nul.0.contains("ERROR:"),
            "freeze with NUL byte must fail: {}",
            res_nul.0
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_workspace_confinement_and_build_repair_loop_convergence() {
        let mut base = std::env::temp_dir();
        base.push(format!("lak_ws_build_loop_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let data_dir = base.join("data");
        let ws_dir = base.join("project_ws");
        let outside_dir = base.join("outside_ws");
        std::fs::create_dir_all(&ws_dir).expect("mkdir ws");
        std::fs::create_dir_all(&outside_dir).expect("mkdir outside");

        let link_dir = ws_dir.join("sym_escape");
        let linked = if cfg!(windows) {
            std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &link_dir.to_string_lossy(),
                    &outside_dir.to_string_lossy(),
                ])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        } else {
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&outside_dir, &link_dir).is_ok()
            }
            #[cfg(not(unix))]
            {
                false
            }
        };
        assert!(linked, "failed to create workspace junction/symlink");

        let mut rt = AutomatonRuntime::boot_or_restore(&data_dir).expect("boot ok");
        rt.set_workspace(&ws_dir).expect("set workspace ok");
        rt.tools
            .process_adapter
            .register_binary("cargo")
            .expect("register cargo");

        // 1. Confined workspace must block traversal and escaping symlinks for both writes and process args
        assert!(rt.write_workspace_file("../escape.txt", b"bad").is_err());
        assert!(rt
            .write_workspace_file("sym_escape/escape.txt", b"bad")
            .is_err());
        assert!(rt
            .run_workspace_command("cargo", &["--manifest-path", "sym_escape/Cargo.toml"])
            .is_err());
        assert!(!outside_dir.join("escape.txt").exists());

        // 2. Write Cargo.toml inside confined workspace, then run 2-step repair loop:
        //    Step 1: broken src/lib.rs -> cargo check fails (exit_code != 0) -> penalized weight & higher free_energy
        //    Step 2: fixed src/lib.rs  -> cargo check passes (exit_code == 0) -> reinforced weight & lower free_energy
        rt.write_workspace_file(
            "Cargo.toml",
            b"[package]\nname = \"ws_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .expect("write Cargo.toml");

        let candidates = vec![
            BuildRepairCandidate {
                rel_path: "src/lib.rs".to_string(),
                file_contents: b"pub fn add(a: i32, b: i32) -> i32 { a + unknown_var }\n".to_vec(),
                binary: "cargo".to_string(),
                args: vec!["check".to_string(), "--offline".to_string()],
            },
            BuildRepairCandidate {
                rel_path: "src/lib.rs".to_string(),
                file_contents: b"pub fn add(a: i32, b: i32) -> i32 { a + b }\n".to_vec(),
                binary: "cargo".to_string(),
                args: vec!["check".to_string(), "--offline".to_string()],
            },
        ];

        let report = rt
            .run_build_repair_loop(&candidates, 4)
            .expect("build repair loop completed");
        assert!(
            report.converged,
            "expected build repair loop to converge: {:?}",
            report
        );
        assert_eq!(report.iterations_run, 2);
        assert_eq!(report.final_exit_code, Some(0));
        assert!(!report.steps[0].succeeded);
        assert_ne!(report.steps[0].exit_code, Some(0));
        assert!(
            report.steps[0].weight_after < report.steps[0].weight_before,
            "failed build step must penalize pathway weight"
        );
        assert!(report.steps[1].succeeded);
        assert_eq!(report.steps[1].exit_code, Some(0));
        assert!(
            report.steps[1].weight_after > report.steps[1].weight_before,
            "converged build step must reinforce pathway weight"
        );
        assert!(
            report.steps[1].free_energy < report.steps[0].free_energy,
            "converged step must reduce free_energy"
        );

        // 3. Smart candidate ordering: on a second run with the exact same `[broken, fixed]` list,
        //    `ProbabilityNet` + `NfsmNetwork` ranks the reinforced `candidates[1]` ahead of `candidates[0]`
        //    and converges immediately in 1 iteration.
        let report2 = rt
            .run_build_repair_loop(&candidates, 4)
            .expect("second build repair loop completed");
        assert!(report2.converged);
        assert_eq!(
            report2.iterations_run, 1,
            "smart candidate ordering must rank winning candidate first and converge in 1 step: {:?}",
            report2
        );
        assert!(report2.steps[0].succeeded);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_profile_agent_guard_locks_allowlist_timeout_shells_and_tabula_rasa() {
        let mut base = std::env::temp_dir();
        base.push(format!("lak_profile_agent_guard_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let data_dir = base.join("data");

        let mut rt = AutomatonRuntime::boot_or_restore(&data_dir).expect("boot ok");
        rt.apply_profile("agent-guard")
            .expect("agent-guard profile applied");

        assert_eq!(rt.active_profile, RuntimeProfile::AgentGuard);
        assert_eq!(
            rt.tools.process_adapter.cmd_timeout(),
            Duration::from_secs(DEFAULT_CMD_TIMEOUT_SECS)
        );
        assert!(!rt.tools.process_adapter.allow_unsafe_shell());

        // Safe dev/build binaries are allowlisted
        for bin in AGENT_GUARD_ALLOWLIST {
            assert!(
                rt.tools.process_adapter.is_binary_allowed(bin),
                "expected `{}` to be allowlisted under agent-guard",
                bin
            );
        }

        // Interactive shells and out-of-scope system/network binaries are rejected
        for blocked in &[
            "powershell",
            "cmd",
            "bash",
            "sh",
            "curl",
            "wget",
            "ssh",
            "echo",
            "hostname",
        ] {
            assert!(
                !rt.tools.process_adapter.is_binary_allowed(blocked),
                "expected `{}` to be blocked under agent-guard",
                blocked
            );
        }
        assert!(rt
            .tools
            .process_adapter
            .register_binary("powershell")
            .is_err());
        assert!(rt.apply_profile("unknown_profile").is_err());

        // Still 100% Tabula Rasa on boot (zero pre-trained updates, full active nodes, base free_energy)
        assert_eq!(rt.kernel.tick, 0);
        assert_eq!(rt.team.prob_net.update_count, 0);
        assert_eq!(rt.team.arena.active_count(), MAX_NODES);
        assert!((rt.team.free_energy.free_energy - 1.0).abs() < 1e-6);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_100_colony_pro_persistence_and_telemetry_roundtrip() {
        let mut base = std::env::temp_dir();
        base.push(format!("lak_100_colony_pro_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let data_dir = base.join("data");

        let mut rt = AutomatonRuntime::boot_or_restore_with_teams(&data_dir, 100)
            .expect("boot 100 colonies");
        assert_eq!(rt.team_count(), 100);
        assert_eq!(rt.total_cells(), 700);

        let task_a = "cargo_unit_test_task";
        let task_b = "python_lint_check_task";
        let (team_a, path_a_fail, _) = rt
            .record_pathway_outcome(task_a, 0, false, 400)
            .expect("record fail 1");
        rt.record_pathway_outcome(task_a, 0, false, 420)
            .expect("record fail 2");
        let (team_a2, path_a_win, _) = rt
            .record_pathway_outcome(task_a, 1, true, 65)
            .expect("record fast win");
        assert_eq!(team_a, team_a2);

        let (team_b, path_b, _) = rt
            .record_pathway_outcome(task_b, 2, true, 120)
            .expect("record task_b win");

        let pulse_a = rt.sensory_port.clone().encode("route", task_a.as_bytes());
        let bucket_a = pulse_a.feature_bucket % crate::team::PROB_FEATURE_BUCKETS;
        let pulse_b = rt.sensory_port.clone().encode("route", task_b.as_bytes());
        let bucket_b = pulse_b.feature_bucket % crate::team::PROB_FEATURE_BUCKETS;

        let expected_fail_telem = rt.teams[team_a]
            .team
            .prob_net
            .telemetry(bucket_a, path_a_fail);
        let expected_win_telem = rt.teams[team_a]
            .team
            .prob_net
            .telemetry(bucket_a, path_a_win);
        let expected_b_telem = rt.teams[team_b].team.prob_net.telemetry(bucket_b, path_b);
        assert_eq!(expected_fail_telem.failures, 2);
        assert_eq!(expected_fail_telem.failure_streak, 2);
        assert_eq!(expected_win_telem.successes, 1);
        assert_eq!(expected_win_telem.retries_saved, 1);
        assert!(expected_win_telem.avg_latency_ms <= 65);

        rt.checkpoint_snapshot("test_100_colonies")
            .expect("checkpoint 100 colonies");
        drop(rt);

        let rt2 = AutomatonRuntime::boot_or_restore_with_teams(&data_dir, 100)
            .expect("restore 100 colonies");
        assert_eq!(rt2.team_count(), 100);
        assert_eq!(rt2.total_cells(), 700);
        assert_eq!(
            rt2.teams[team_a]
                .team
                .prob_net
                .telemetry(bucket_a, path_a_fail),
            expected_fail_telem
        );
        assert_eq!(
            rt2.teams[team_a]
                .team
                .prob_net
                .telemetry(bucket_a, path_a_win),
            expected_win_telem
        );
        assert_eq!(
            rt2.teams[team_b].team.prob_net.telemetry(bucket_b, path_b),
            expected_b_telem
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
