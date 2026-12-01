//! Step 5: Full State Binary Snapshot Persistence (`grid`, `nfsm`, `ProbabilityNet` weights,
//! `Barrier` Layer 2 policy, `DescriptionTape`s, `EnergyBudget`, `FreeEnergyLoop`, `ActorArena`)
//! verified by `CRC32` + `FNV-1a`, plus Tamper-Evident Append-Only `audit.log` (`sha256_chain`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static SNAPSHOT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

use crate::constructor::DescriptionTape;
use crate::diagnostics::{crc32, fnv1a64, sha256_chain};
use crate::grid::DoubleBufferedGrid;
use crate::team::{
    ActorArena, ActorUnit, EnergyBudget, FreeEnergyLoop, NfsmNetwork, ProbabilityNet,
    TwoLayerBarrier, UnitSpecialization,
};
use crate::tier::TEAM_CAPACITY_LIMIT;

const SNAPSHOT_MAGIC: &[u8; 8] = b"LAKSNAP1";
const SNAPSHOT_VERSION: u32 = 1;

/// Per-shard state captured in a multi-team `KernelSnapshot`.
#[derive(Clone, Debug)]
pub struct TeamShardSnapshot {
    pub tick: u64,
    pub grid: DoubleBufferedGrid,
    pub nfsm: NfsmNetwork,
    pub prob_net: ProbabilityNet,
    pub barrier: TwoLayerBarrier,
    pub tapes: Vec<DescriptionTape>,
    pub energy: EnergyBudget,
    pub free_energy: FreeEnergyLoop,
    pub active_units: Vec<ActorUnit>,
    pub learned_signatures: [u64; TEAM_CAPACITY_LIMIT],
    pub signature_count: u8,
}

impl TeamShardSnapshot {
    /// Restores an `ActorArena` from `self.active_units`.
    pub fn restore_arena(&self) -> Result<ActorArena, &'static str> {
        restore_arena_from_units(&self.active_units)
    }

    fn write_sections(&self, body: &mut Vec<u8>) {
        // 1. Grid bytes
        let grid_bytes = self.grid.to_bytes();
        body.extend_from_slice(&(grid_bytes.len() as u32).to_le_bytes());
        body.extend_from_slice(&grid_bytes);

        // 2. NFSM network (states, activations, Activator & Inhibitor edges)
        let nfsm_bytes = self.nfsm.to_bytes();
        body.extend_from_slice(&(nfsm_bytes.len() as u32).to_le_bytes());
        body.extend_from_slice(&nfsm_bytes);

        // 3. ProbabilityNet adaptive weights
        let prob_bytes = self.prob_net.to_bytes();
        body.extend_from_slice(&(prob_bytes.len() as u32).to_le_bytes());
        body.extend_from_slice(&prob_bytes);

        // 4. Barrier Layer 2 adaptive policy rules & counters
        let barrier_bytes = self.barrier.to_bytes();
        body.extend_from_slice(&(barrier_bytes.len() as u32).to_le_bytes());
        body.extend_from_slice(&barrier_bytes);

        // 5. DescriptionTapes (φ)
        body.extend_from_slice(&(self.tapes.len() as u32).to_le_bytes());
        for tape in &self.tapes {
            let t_bytes = tape.to_bytes();
            body.extend_from_slice(&(t_bytes.len() as u32).to_le_bytes());
            body.extend_from_slice(&t_bytes);
        }

        // 6. EnergyBudget & FreeEnergyLoop state
        body.extend_from_slice(&self.energy.current.to_le_bytes());
        body.extend_from_slice(&self.energy.max.to_le_bytes());
        body.extend_from_slice(&self.energy.step_cost.to_le_bytes());
        body.extend_from_slice(&self.energy.reward_recharge.to_le_bytes());
        body.extend_from_slice(&self.energy.total_consumed.to_le_bytes());
        body.extend_from_slice(&self.energy.total_recharged.to_le_bytes());

        body.extend_from_slice(&self.free_energy.free_energy.to_le_bytes());
        body.extend_from_slice(&self.free_energy.learning_rate.to_le_bytes());
        body.extend_from_slice(&self.free_energy.perturbation_scale.to_le_bytes());
        body.extend_from_slice(&self.free_energy.total_rewards.to_le_bytes());
        body.extend_from_slice(&self.free_energy.total_adaptations.to_le_bytes());

        // 7. Active ActorUnit slots
        body.extend_from_slice(&(self.active_units.len() as u32).to_le_bytes());
        for unit in &self.active_units {
            body.extend_from_slice(&(unit.slot_index as u32).to_le_bytes());
            body.extend_from_slice(&unit.generation.to_le_bytes());
            body.push(unit.specialization as u8);
            body.extend_from_slice(&(unit.origin_x as u16).to_le_bytes());
            body.extend_from_slice(&(unit.origin_y as u16).to_le_bytes());
            body.extend_from_slice(&(unit.width as u16).to_le_bytes());
            body.extend_from_slice(&(unit.height as u16).to_le_bytes());
            body.extend_from_slice(&unit.tape_id.to_le_bytes());
            body.push(u8::from(unit.active));
            body.push(u8::from(unit.corrupted));
            body.extend_from_slice(&unit.expected_crc32.to_le_bytes());
            body.extend_from_slice(&unit.expected_fnv1a64.to_le_bytes());
        }

        // 8. Learned payload/tool signatures for Sticky Capacity-Aware Overflow Routing
        let count = (self.signature_count as usize).min(TEAM_CAPACITY_LIMIT);
        body.push(count as u8);
        for sig in &self.learned_signatures[..count] {
            body.extend_from_slice(&sig.to_le_bytes());
        }
    }

    fn read_sections(payload: &[u8], pos: &mut usize, tick: u64) -> Result<Self, &'static str> {
        let read_u32 = |slice: &[u8], offset: usize| -> u32 {
            u32::from_le_bytes([
                slice[offset],
                slice[offset + 1],
                slice[offset + 2],
                slice[offset + 3],
            ])
        };
        let read_u64 = |slice: &[u8], offset: usize| -> u64 {
            u64::from_le_bytes([
                slice[offset],
                slice[offset + 1],
                slice[offset + 2],
                slice[offset + 3],
                slice[offset + 4],
                slice[offset + 5],
                slice[offset + 6],
                slice[offset + 7],
            ])
        };
        let read_f32 = |slice: &[u8], offset: usize| -> f32 {
            f32::from_le_bytes([
                slice[offset],
                slice[offset + 1],
                slice[offset + 2],
                slice[offset + 3],
            ])
        };

        // 1. Grid
        if *pos + 4 > payload.len() {
            return Err("truncated grid length");
        }
        let grid_len = read_u32(payload, *pos) as usize;
        *pos += 4;
        if *pos + grid_len > payload.len() {
            return Err("truncated grid payload");
        }
        let grid = DoubleBufferedGrid::from_bytes(&payload[*pos..*pos + grid_len])?;
        *pos += grid_len;

        // 2. NFSM
        if *pos + 4 > payload.len() {
            return Err("truncated nfsm length");
        }
        let nfsm_len = read_u32(payload, *pos) as usize;
        *pos += 4;
        if *pos + nfsm_len > payload.len() {
            return Err("truncated nfsm payload");
        }
        let (nfsm, _) = NfsmNetwork::from_bytes(&payload[*pos..*pos + nfsm_len])?;
        *pos += nfsm_len;

        // 3. ProbabilityNet
        if *pos + 4 > payload.len() {
            return Err("truncated prob_net length");
        }
        let prob_len = read_u32(payload, *pos) as usize;
        *pos += 4;
        if *pos + prob_len > payload.len() {
            return Err("truncated prob_net payload");
        }
        let (prob_net, _) = ProbabilityNet::from_bytes(&payload[*pos..*pos + prob_len])?;
        *pos += prob_len;

        // 4. Barrier Layer 2
        if *pos + 4 > payload.len() {
            return Err("truncated barrier length");
        }
        let barrier_len = read_u32(payload, *pos) as usize;
        *pos += 4;
        if *pos + barrier_len > payload.len() {
            return Err("truncated barrier payload");
        }
        let (barrier, _) = TwoLayerBarrier::from_bytes(&payload[*pos..*pos + barrier_len])?;
        *pos += barrier_len;

        // 5. DescriptionTapes
        if *pos + 4 > payload.len() {
            return Err("truncated tapes count");
        }
        let tape_count = read_u32(payload, *pos) as usize;
        *pos += 4;
        if tape_count.saturating_mul(27) > payload.len().saturating_sub(*pos) {
            return Err("snapshot tape count exceeds payload");
        }
        let mut tapes = Vec::with_capacity(tape_count);
        for _ in 0..tape_count {
            if *pos + 4 > payload.len() {
                return Err("truncated tape entry length");
            }
            let t_len = read_u32(payload, *pos) as usize;
            *pos += 4;
            if *pos + t_len > payload.len() {
                return Err("truncated tape entry bytes");
            }
            let (tape, _) = DescriptionTape::from_bytes(&payload[*pos..*pos + t_len])?;
            *pos += t_len;
            tapes.push(tape);
        }

        // 6. EnergyBudget (48 bytes) + FreeEnergyLoop (28 bytes)
        if *pos + 76 > payload.len() {
            return Err("truncated energy/free_energy section");
        }
        let energy = EnergyBudget {
            current: read_u64(payload, *pos),
            max: read_u64(payload, *pos + 8),
            step_cost: read_u64(payload, *pos + 16),
            reward_recharge: read_u64(payload, *pos + 24),
            total_consumed: read_u64(payload, *pos + 32),
            total_recharged: read_u64(payload, *pos + 40),
        };
        *pos += 48;

        let free_energy = FreeEnergyLoop {
            free_energy: read_f32(payload, *pos),
            learning_rate: read_f32(payload, *pos + 4),
            perturbation_scale: read_f32(payload, *pos + 8),
            total_rewards: read_u64(payload, *pos + 12),
            total_adaptations: read_u64(payload, *pos + 20),
        };
        *pos += 28;

        // 7. Active ActorUnit slots
        if *pos + 4 > payload.len() {
            return Err("truncated unit count");
        }
        let unit_count = read_u32(payload, *pos) as usize;
        *pos += 4;
        if unit_count.saturating_mul(35) > payload.len().saturating_sub(*pos) {
            return Err("snapshot unit count exceeds payload");
        }

        let mut active_units = Vec::with_capacity(unit_count);
        for _ in 0..unit_count {
            if *pos + 35 > payload.len() {
                return Err("truncated unit record");
            }
            let slot_index = read_u32(payload, *pos) as usize;
            let generation = read_u32(payload, *pos + 4);
            let specialization =
                UnitSpecialization::from_u8(payload[*pos + 8]).ok_or("invalid unit role")?;
            let origin_x = u16::from_le_bytes([payload[*pos + 9], payload[*pos + 10]]) as usize;
            let origin_y = u16::from_le_bytes([payload[*pos + 11], payload[*pos + 12]]) as usize;
            let width = u16::from_le_bytes([payload[*pos + 13], payload[*pos + 14]]) as usize;
            let height = u16::from_le_bytes([payload[*pos + 15], payload[*pos + 16]]) as usize;
            let tape_id = read_u32(payload, *pos + 17);
            let active = payload[*pos + 21] != 0;
            let corrupted = payload[*pos + 22] != 0;
            let expected_crc32 = read_u32(payload, *pos + 23);
            let expected_fnv1a64 = read_u64(payload, *pos + 27);
            *pos += 35;

            active_units.push(ActorUnit {
                slot_index,
                generation,
                specialization,
                origin_x,
                origin_y,
                width,
                height,
                tape_id,
                active,
                corrupted,
                expected_crc32,
                expected_fnv1a64,
            });
        }

        // 8. Optional trailing learned payload/tool signatures (backward-safe for v1 snapshots)
        let mut learned_signatures = [0u64; TEAM_CAPACITY_LIMIT];
        let mut signature_count = 0u8;
        if *pos < payload.len() {
            let raw_count = payload[*pos] as usize;
            *pos += 1;
            if raw_count > TEAM_CAPACITY_LIMIT || *pos + raw_count * 8 > payload.len() {
                return Err("snapshot learned_signatures section truncated or invalid");
            }
            for slot in learned_signatures.iter_mut().take(raw_count) {
                *slot = read_u64(payload, *pos);
                *pos += 8;
            }
            signature_count = raw_count as u8;
        }

        Ok(Self {
            tick,
            grid,
            nfsm,
            prob_net,
            barrier,
            tapes,
            energy,
            free_energy,
            active_units,
            learned_signatures,
            signature_count,
        })
    }
}

fn restore_arena_from_units(units: &[ActorUnit]) -> Result<ActorArena, &'static str> {
    let mut arena = ActorArena::new();
    for u in units {
        if u.slot_index >= arena.capacity() {
            return Err("snapshot unit slot exceeds current tier MAX_NODES");
        }
        arena.slots_mut()[u.slot_index] = Some(u.clone());
    }
    Ok(arena)
}

/// Full kernel & team state captured in a verified binary snapshot.
#[derive(Clone, Debug)]
pub struct KernelSnapshot {
    pub tick: u64,
    pub grid: DoubleBufferedGrid,
    pub nfsm: NfsmNetwork,
    pub prob_net: ProbabilityNet,
    pub barrier: TwoLayerBarrier,
    pub tapes: Vec<DescriptionTape>,
    pub energy: EnergyBudget,
    pub free_energy: FreeEnergyLoop,
    pub active_units: Vec<ActorUnit>,
    pub learned_signatures: [u64; TEAM_CAPACITY_LIMIT],
    pub signature_count: u8,
    pub shards: Vec<TeamShardSnapshot>,
}

impl KernelSnapshot {
    /// Serializes the complete state (`grid`, `nfsm`, `prob_net`, `barrier`, `tapes`, `energy`,
    /// `free_energy`, `active_units`, `learned_signatures`, and all `TeamShardSnapshot`s) into a
    /// binary buffer with `CRC32` + `FNV-1a` integrity trailer.
    pub fn to_verified_bytes(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(8192 * self.shards.len().max(1));
        body.extend_from_slice(SNAPSHOT_MAGIC);
        body.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
        body.extend_from_slice(&self.tick.to_le_bytes());

        let primary = TeamShardSnapshot {
            tick: self.tick,
            grid: self.grid.clone(),
            nfsm: self.nfsm.clone(),
            prob_net: self.prob_net.clone(),
            barrier: self.barrier.clone(),
            tapes: self.tapes.clone(),
            energy: self.energy,
            free_energy: self.free_energy.clone(),
            active_units: self.active_units.clone(),
            learned_signatures: self.learned_signatures,
            signature_count: self.signature_count,
        };
        primary.write_sections(&mut body);

        // 9. Multi-team shard snapshots (all teams 0..team_count)
        body.extend_from_slice(&(self.shards.len() as u32).to_le_bytes());
        for shard in &self.shards {
            body.extend_from_slice(&shard.tick.to_le_bytes());
            shard.write_sections(&mut body);
        }

        // Integrity trailer: CRC32 + FNV-1a 64
        let c32 = crc32(&body);
        let f64_hash = fnv1a64(&body);
        body.extend_from_slice(&c32.to_le_bytes());
        body.extend_from_slice(&f64_hash.to_le_bytes());
        body
    }

    /// Deserializes and verifies (`CRC32` + `FNV-1a`) a `KernelSnapshot` from bytes.
    pub fn from_verified_bytes(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() < 32 {
            return Err("snapshot buffer too short");
        }
        let payload_len = data.len() - 12;
        let payload = &data[..payload_len];
        let trailer = &data[payload_len..];

        let expected_crc32 = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
        let expected_fnv1a64 = u64::from_le_bytes([
            trailer[4],
            trailer[5],
            trailer[6],
            trailer[7],
            trailer[8],
            trailer[9],
            trailer[10],
            trailer[11],
        ]);

        if crc32(payload) != expected_crc32 || fnv1a64(payload) != expected_fnv1a64 {
            return Err("snapshot CRC32/FNV-1a integrity verification failed");
        }

        if &payload[0..8] != SNAPSHOT_MAGIC {
            return Err("snapshot magic mismatch");
        }
        let version = u32::from_le_bytes([payload[8], payload[9], payload[10], payload[11]]);
        if version != SNAPSHOT_VERSION {
            return Err("unsupported snapshot version");
        }
        let tick = u64::from_le_bytes([
            payload[12],
            payload[13],
            payload[14],
            payload[15],
            payload[16],
            payload[17],
            payload[18],
            payload[19],
        ]);
        let mut pos = 20usize;

        let primary = TeamShardSnapshot::read_sections(payload, &mut pos, tick)?;

        // 9. Optional trailing multi-team shards (backward-safe for single-team v1 snapshots)
        let mut shards = Vec::new();
        if pos < payload.len() {
            if pos + 4 > payload.len() {
                return Err("truncated shard count");
            }
            let shard_count = u32::from_le_bytes([
                payload[pos],
                payload[pos + 1],
                payload[pos + 2],
                payload[pos + 3],
            ]) as usize;
            pos += 4;
            if shard_count.saturating_mul(8) > payload.len().saturating_sub(pos) {
                return Err("snapshot shard count exceeds payload");
            }
            shards.reserve(shard_count);
            for _ in 0..shard_count {
                if pos + 8 > payload.len() {
                    return Err("truncated shard tick");
                }
                let shard_tick = u64::from_le_bytes([
                    payload[pos],
                    payload[pos + 1],
                    payload[pos + 2],
                    payload[pos + 3],
                    payload[pos + 4],
                    payload[pos + 5],
                    payload[pos + 6],
                    payload[pos + 7],
                ]);
                pos += 8;
                shards.push(TeamShardSnapshot::read_sections(
                    payload, &mut pos, shard_tick,
                )?);
            }
        }

        Ok(Self {
            tick: primary.tick,
            grid: primary.grid,
            nfsm: primary.nfsm,
            prob_net: primary.prob_net,
            barrier: primary.barrier,
            tapes: primary.tapes,
            energy: primary.energy,
            free_energy: primary.free_energy,
            active_units: primary.active_units,
            learned_signatures: primary.learned_signatures,
            signature_count: primary.signature_count,
            shards,
        })
    }

    /// Saves the verified binary snapshot atomically to `path` (`write` -> `flush` -> `sync_all` -> `rename`).
    pub fn save_to_file<P: AsRef<Path>>(&self, path: P) -> Result<(u32, u64), String> {
        let target = path.as_ref();
        let bytes = self.to_verified_bytes();
        let c32 = crc32(&bytes);
        let f64_hash = fnv1a64(&bytes);
        if let Some(parent) = target.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| format!("snapshot mkdir error: {}", e))?;
            }
        }

        let seq = SNAPSHOT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let file_name = target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("kernel.snap");
        let tmp_name = format!("{}.tmp.{}.{}", file_name, std::process::id(), seq);
        let tmp_path = match target.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
            _ => PathBuf::from(tmp_name),
        };

        let write_result = (|| -> Result<(), String> {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)
                .map_err(|e| format!("snapshot temp open error: {}", e))?;
            file.write_all(&bytes)
                .and_then(|_| file.flush())
                .and_then(|_| file.sync_all())
                .map_err(|e| format!("snapshot write/sync error: {}", e))?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        if let Err(e) = fs::rename(&tmp_path, target) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("snapshot atomic rename error: {}", e));
        }
        Ok((c32, f64_hash))
    }

    /// Loads and verifies a `KernelSnapshot` from `path`.
    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let bytes = fs::read(path.as_ref()).map_err(|e| format!("snapshot read error: {}", e))?;
        Self::from_verified_bytes(&bytes).map_err(|e| e.to_string())
    }

    /// Restores an `ActorArena` from `self.active_units`.
    pub fn restore_arena(&self) -> Result<ActorArena, &'static str> {
        restore_arena_from_units(&self.active_units)
    }
}

/// Append-only tamper-evident `audit.log` backed by cryptographic `sha256_chain` and `CRC32`.
#[derive(Clone, Debug)]
pub struct AuditLog {
    path: PathBuf,
    pub entry_count: u64,
    pub head_hash: String,
}

impl AuditLog {
    /// 64-character zero hex string used as the genesis `prev_hash` of a SHA-256 `audit.log` chain.
    pub const GENESIS_HASH: &'static str =
        "0000000000000000000000000000000000000000000000000000000000000000";

    /// Opens or initializes an `AuditLog` at `path`. If the file already exists and is non-empty,
    /// verifies its cryptographic SHA-256 hash chain and resumes from the last entry's hash.
    pub fn open<P: Into<PathBuf>>(path: P) -> Result<Self, String> {
        let path_buf = path.into();
        if path_buf.exists() {
            let (count, last_hash) = Self::verify_file(&path_buf)?;
            Ok(Self {
                path: path_buf,
                entry_count: count,
                head_hash: last_hash,
            })
        } else {
            Ok(Self {
                path: path_buf,
                entry_count: 0,
                head_hash: Self::GENESIS_HASH.to_string(),
            })
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends a single tamper-evident record to `audit.log`, updating `head_hash` via `sha256_chain`.
    pub fn append(&mut self, tick: u64, event: &str) -> Result<String, String> {
        let clean_event: String = event
            .chars()
            .map(|c| if c.is_control() || c == '|' { '_' } else { c })
            .collect();
        let idx = self.entry_count;
        let prev_hash = &self.head_hash;

        let canonical_payload = format!("{}|{}|{}|{}", idx, tick, prev_hash, clean_event);
        let curr_hash = sha256_chain(prev_hash, canonical_payload.as_bytes());
        let entry_crc32 = crc32(canonical_payload.as_bytes());

        let line = format!(
            "{}|{}|{}|{}|{:08x}|{}\n",
            idx, tick, prev_hash, curr_hash, entry_crc32, clean_event
        );

        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| format!("audit mkdir error: {}", e))?;
            }
        }

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| format!("audit open error: {}", e))?;
        file.write_all(line.as_bytes())
            .and_then(|_| file.flush())
            .map_err(|e| format!("audit write error: {}", e))?;

        self.entry_count = self.entry_count.saturating_add(1);
        self.head_hash = curr_hash.clone();
        Ok(curr_hash)
    }

    /// Verifies the entire `audit.log` SHA-256 hash chain from genesis (`GENESIS_HASH`).
    /// Returns `Ok((entry_count, final_head_hash))` if valid, or `Err` on any 1-byte tampering.
    pub fn verify_chain(&self) -> Result<(u64, String), String> {
        if !self.path.exists() {
            return Ok((0, Self::GENESIS_HASH.to_string()));
        }
        Self::verify_file(&self.path)
    }

    fn is_valid_sha256_hex(s: &str) -> bool {
        s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
    }

    /// Static helper to verify an `audit.log` file at `path`.
    pub fn verify_file(path: &Path) -> Result<(u64, String), String> {
        let content = fs::read_to_string(path).map_err(|e| format!("audit read error: {}", e))?;
        let mut expected_idx = 0u64;
        let mut prev_hash = Self::GENESIS_HASH.to_string();

        for (line_no, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim_start_matches('\u{feff}').trim();
            if line.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.splitn(6, '|').collect();
            if parts.len() != 6 {
                return Err(format!(
                    "audit.log tamper/format error at line {}: expected 6 fields",
                    line_no + 1
                ));
            }
            let idx = parts[0]
                .parse::<u64>()
                .map_err(|_| format!("audit.log tamper at line {}: invalid index", line_no + 1))?;
            let tick = parts[1]
                .parse::<u64>()
                .map_err(|_| format!("audit.log tamper at line {}: invalid tick", line_no + 1))?;
            let logged_prev = parts[2];
            if !Self::is_valid_sha256_hex(logged_prev) {
                return Err(format!(
                    "audit.log tamper at line {}: invalid SHA-256 prev_hash",
                    line_no + 1
                ));
            }
            let logged_curr = parts[3];
            if !Self::is_valid_sha256_hex(logged_curr) {
                return Err(format!(
                    "audit.log tamper at line {}: invalid SHA-256 curr_hash",
                    line_no + 1
                ));
            }
            let logged_crc32 = u32::from_str_radix(parts[4], 16)
                .map_err(|_| format!("audit.log tamper at line {}: invalid crc32", line_no + 1))?;
            let event = parts[5];

            if idx != expected_idx || !logged_prev.eq_ignore_ascii_case(&prev_hash) {
                return Err(format!(
                    "audit.log chain broken at line {}: idx={} expected={}, prev={} expected={}",
                    line_no + 1,
                    idx,
                    expected_idx,
                    logged_prev,
                    prev_hash
                ));
            }

            let canonical_payload = format!("{}|{}|{}|{}", idx, tick, prev_hash, event);
            let recomputed_curr = sha256_chain(&prev_hash, canonical_payload.as_bytes());
            let recomputed_crc32 = crc32(canonical_payload.as_bytes());

            if !recomputed_curr.eq_ignore_ascii_case(logged_curr)
                || recomputed_crc32 != logged_crc32
            {
                return Err(format!(
                    "audit.log SHA-256/CRC32 mismatch (tampering detected) at line {}",
                    line_no + 1
                ));
            }

            prev_hash = recomputed_curr;
            expected_idx += 1;
        }

        Ok((expected_idx, prev_hash))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::team::LivingTeam;

    #[test]
    fn test_snapshot_roundtrip_persists_grid_nfsm_probnet_barrier_and_tapes() {
        let mut grid = DoubleBufferedGrid::new();
        let mut team = LivingTeam::boot(&mut grid).expect("boot ok");

        // Modify ProbabilityNet weights and Layer 2 Barrier policy
        team.prob_net.weights[2][4] = 0.777;
        team.prob_net.update_count = 15;
        team.barrier.human_approve("custom_safe_op");
        team.barrier.human_reject("blocked_op");

        let active_units: Vec<ActorUnit> = team.arena.slots().iter().flatten().cloned().collect();

        let snap = KernelSnapshot {
            tick: 42,
            grid: grid.clone(),
            nfsm: team.nfsm.clone(),
            prob_net: team.prob_net.clone(),
            barrier: team.barrier.clone(),
            tapes: team.tapes.clone(),
            energy: team.energy,
            free_energy: team.free_energy.clone(),
            active_units,
            learned_signatures: [0x1111, 0x2222, 0, 0, 0, 0, 0, 0, 0],
            signature_count: 2,
            shards: Vec::new(),
        };

        let mut bytes = snap.to_verified_bytes();
        let restored =
            KernelSnapshot::from_verified_bytes(&bytes).expect("snapshot verification should pass");

        assert_eq!(restored.tick, 42);
        assert_eq!(restored.grid, grid);
        assert_eq!(restored.nfsm, team.nfsm);
        assert_eq!(restored.prob_net.weights[2][4], 0.777);
        assert_eq!(restored.prob_net.update_count, 15);
        assert_eq!(restored.barrier.layer2_rules.len(), 2);
        assert_eq!(restored.tapes, team.tapes);
        assert_eq!(restored.signature_count, 2);
        assert_eq!(restored.learned_signatures[0], 0x1111);
        assert_eq!(restored.learned_signatures[1], 0x2222);

        // Corrupt 1 byte inside the serialized snapshot -> must fail verification
        bytes[25] ^= 0x01;
        assert!(KernelSnapshot::from_verified_bytes(&bytes).is_err());
    }

    #[test]
    fn test_audit_log_detects_single_byte_tampering() {
        let mut temp_path = std::env::temp_dir();
        temp_path.push(format!("lak_audit_test_{}.log", std::process::id()));
        let _ = fs::remove_file(&temp_path);

        let mut log = AuditLog::open(&temp_path).expect("open audit log");
        log.append(1, "boot active_nodes=7").expect("append 1");
        log.append(2, "pulse channel=text bucket=4")
            .expect("append 2");
        log.append(3, "freeze snapshot_saved").expect("append 3");

        let (count, _) = log.verify_chain().expect("untampered chain valid");
        assert_eq!(count, 3);

        // Tamper with a single byte in the middle of the file
        let mut raw = fs::read(&temp_path).expect("read audit log");
        let mid = raw.len() / 2;
        raw[mid] = if raw[mid] == b'a' { b'b' } else { b'a' };
        fs::write(&temp_path, &raw).expect("write tampered audit log");

        assert!(
            log.verify_chain().is_err(),
            "1-byte tampering must be detected by verify_chain()"
        );
        let _ = fs::remove_file(&temp_path);
    }

    #[test]
    fn test_snapshot_atomic_save_leaves_no_temp_files_and_survives_overwrite() {
        let mut temp_dir = std::env::temp_dir();
        temp_dir.push(format!("lak_atomic_snap_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).expect("mkdir");

        let mut grid = DoubleBufferedGrid::new();
        let mut team = LivingTeam::boot(&mut grid).expect("boot ok");
        let snap_path = temp_dir.join("kernel.snap");

        let build_snap = |tick: u64, team: &LivingTeam, grid: &DoubleBufferedGrid| KernelSnapshot {
            tick,
            grid: grid.clone(),
            nfsm: team.nfsm.clone(),
            prob_net: team.prob_net.clone(),
            barrier: team.barrier.clone(),
            tapes: team.tapes.clone(),
            energy: team.energy,
            free_energy: team.free_energy.clone(),
            active_units: team.arena.slots().iter().flatten().cloned().collect(),
            learned_signatures: [0u64; TEAM_CAPACITY_LIMIT],
            signature_count: 0,
            shards: Vec::new(),
        };

        // First write
        build_snap(10, &team, &grid)
            .save_to_file(&snap_path)
            .expect("initial atomic save ok");

        // Second overwrite with updated state
        team.prob_net.update_count = 99;
        build_snap(25, &team, &grid)
            .save_to_file(&snap_path)
            .expect("atomic overwrite ok");

        let restored = KernelSnapshot::load_from_file(&snap_path).expect("load ok");
        assert_eq!(restored.tick, 25);
        assert_eq!(restored.prob_net.update_count, 99);

        // No leftover `.tmp.` files should remain in directory
        let tmp_count = fs::read_dir(&temp_dir)
            .expect("read_dir")
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .count();
        assert_eq!(tmp_count, 0);

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
