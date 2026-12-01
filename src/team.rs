//! Part 4 & Part 5: The 7 Living Unit Specializations, 4 Operating Laws of the Team,
//! `ActorArena` (`generation + 1` bounded by `MAX_NODES`), `EnergyBudget`, `NfsmNetwork`
//! (Activator `A` + Inhibitor `I` edges), `ProbabilityNet`, `FreeEnergyLoop`, Two-Layer `Barrier`,
//! `Defense` fault isolation to `U`, and `Construction / Repair` self-replacement.

use crate::constructor::{ControlUnitC, DescriptionTape};
use crate::diagnostics::{crc32, fnv1a64, XorShift64};
use crate::grid::DoubleBufferedGrid;
use crate::tier::{ATOMIC_CLUSTER_SIZE, MAX_NODES};

/// The 7 Living Unit Specializations forming one atomic cluster above the physical grid.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UnitSpecialization {
    Sensing = 0,
    Processing = 1,
    Transport = 2,
    Barrier = 3,
    Defense = 4,
    ConstructionRepair = 5,
    StorageEnergy = 6,
}

impl UnitSpecialization {
    pub const ALL: [UnitSpecialization; ATOMIC_CLUSTER_SIZE] = [
        UnitSpecialization::Sensing,
        UnitSpecialization::Processing,
        UnitSpecialization::Transport,
        UnitSpecialization::Barrier,
        UnitSpecialization::Defense,
        UnitSpecialization::ConstructionRepair,
        UnitSpecialization::StorageEnergy,
    ];

    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Sensing),
            1 => Some(Self::Processing),
            2 => Some(Self::Transport),
            3 => Some(Self::Barrier),
            4 => Some(Self::Defense),
            5 => Some(Self::ConstructionRepair),
            6 => Some(Self::StorageEnergy),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Sensing => "Sensing",
            Self::Processing => "Processing",
            Self::Transport => "Transport",
            Self::Barrier => "Barrier",
            Self::Defense => "Defense",
            Self::ConstructionRepair => "ConstructionRepair",
            Self::StorageEnergy => "StorageEnergy",
        }
    }
}

/// A living unit slot inside `ActorArena`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActorUnit {
    pub slot_index: usize,
    pub generation: u32,
    pub specialization: UnitSpecialization,
    pub origin_x: usize,
    pub origin_y: usize,
    pub width: usize,
    pub height: usize,
    pub tape_id: u32,
    pub active: bool,
    pub corrupted: bool,
    pub expected_crc32: u32,
    pub expected_fnv1a64: u64,
}

impl ActorUnit {
    /// Computes the live `(crc32, fnv1a64)` of this unit's metadata and tape binding.
    pub fn compute_metadata_hashes(&self, tape: &DescriptionTape) -> (u32, u64) {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(&(self.slot_index as u32).to_le_bytes());
        buf.extend_from_slice(&self.generation.to_le_bytes());
        buf.push(self.specialization as u8);
        buf.extend_from_slice(&(self.origin_x as u16).to_le_bytes());
        buf.extend_from_slice(&(self.origin_y as u16).to_le_bytes());
        buf.extend_from_slice(&self.tape_id.to_le_bytes());
        buf.extend_from_slice(&tape.expected_crc32.to_le_bytes());
        buf.extend_from_slice(&tape.expected_fnv1a64.to_le_bytes());
        (crc32(&buf), fnv1a64(&buf))
    }
}

/// Generational arena managing up to `MAX_NODES` living units (`generation + 1` on repair/replacement).
#[derive(Clone, Debug)]
pub struct ActorArena {
    slots: Vec<Option<ActorUnit>>,
}

impl Default for ActorArena {
    fn default() -> Self {
        Self::new()
    }
}

impl ActorArena {
    /// Creates an arena bounded strictly by `MAX_NODES`.
    pub fn new() -> Self {
        Self {
            slots: (0..MAX_NODES).map(|_| None).collect(),
        }
    }

    /// Capacity ceiling (`MAX_NODES`).
    #[inline]
    pub const fn capacity(&self) -> usize {
        MAX_NODES
    }

    /// Count of currently active, non-isolated living units.
    pub fn active_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| matches!(s, Some(u) if u.active && !u.corrupted))
            .count()
    }

    /// Returns a slice of all arena slots.
    pub fn slots(&self) -> &[Option<ActorUnit>] {
        &self.slots
    }

    /// Returns a mutable slice of all arena slots.
    pub fn slots_mut(&mut self) -> &mut [Option<ActorUnit>] {
        &mut self.slots
    }

    /// Gets a reference to a unit in `slot_index`.
    pub fn get(&self, slot_index: usize) -> Option<&ActorUnit> {
        self.slots.get(slot_index).and_then(|s| s.as_ref())
    }

    /// Gets a mutable reference to a unit in `slot_index`.
    pub fn get_mut(&mut self, slot_index: usize) -> Option<&mut ActorUnit> {
        self.slots.get_mut(slot_index).and_then(|s| s.as_mut())
    }

    /// Spawns or replaces a unit in `slot_index`, incrementing `generation` (`generation + 1`)
    /// if the slot was previously occupied, while enforcing `slot_index < MAX_NODES`.
    pub fn spawn_or_replace(
        &mut self,
        slot_index: usize,
        specialization: UnitSpecialization,
        origin_x: usize,
        origin_y: usize,
        tape: &DescriptionTape,
    ) -> Result<&ActorUnit, &'static str> {
        if slot_index >= MAX_NODES {
            return Err("ActorArena: slot_index exceeds MAX_NODES ceiling");
        }
        let next_gen = match &self.slots[slot_index] {
            Some(prev) => prev.generation.saturating_add(1),
            None => 1,
        };
        let mut unit = ActorUnit {
            slot_index,
            generation: next_gen,
            specialization,
            origin_x,
            origin_y,
            width: tape.width as usize,
            height: tape.height as usize,
            tape_id: tape.tape_id,
            active: true,
            corrupted: false,
            expected_crc32: 0,
            expected_fnv1a64: 0,
        };
        let (c32, f64_hash) = unit.compute_metadata_hashes(tape);
        unit.expected_crc32 = c32;
        unit.expected_fnv1a64 = f64_hash;
        self.slots[slot_index] = Some(unit);
        self.slots[slot_index]
            .as_ref()
            .ok_or("ActorArena: failed to store unit")
    }
}

/// Metabolic energy budget managed by the `Storage / Energy` specialization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnergyBudget {
    pub current: u64,
    pub max: u64,
    pub step_cost: u64,
    pub reward_recharge: u64,
    pub total_consumed: u64,
    pub total_recharged: u64,
}

impl Default for EnergyBudget {
    fn default() -> Self {
        Self::new(1000, 2000, 5, 25)
    }
}

impl EnergyBudget {
    pub const fn new(current: u64, max: u64, step_cost: u64, reward_recharge: u64) -> Self {
        Self {
            current,
            max,
            step_cost,
            reward_recharge,
            total_consumed: 0,
            total_recharged: 0,
        }
    }

    /// Consumes energy for one closed-loop step. Returns `true` if sufficient energy was available.
    pub fn consume_step(&mut self) -> bool {
        if self.current >= self.step_cost {
            self.current -= self.step_cost;
            self.total_consumed = self.total_consumed.saturating_add(self.step_cost);
            true
        } else {
            self.total_consumed = self.total_consumed.saturating_add(self.current);
            self.current = 0;
            false
        }
    }

    /// Recharges energy on positive outcome (`Free Energy` reward), capped at `self.max`.
    pub fn recharge(&mut self, bonus: u64) {
        let add = self.reward_recharge.saturating_add(bonus);
        let next = (self.current + add).min(self.max);
        let actual = next.saturating_sub(self.current);
        self.current = next;
        self.total_recharged = self.total_recharged.saturating_add(actual);
    }
}

/// Regulatory edge polarity in `NfsmNetwork`: Activator (`A`) or Inhibitor (`I`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdgePolarity {
    Activator = 0,
    Inhibitor = 1,
}

impl EdgePolarity {
    #[inline]
    pub const fn sign(self) -> f32 {
        match self {
            Self::Activator => 1.0,
            Self::Inhibitor => -1.0,
        }
    }

    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Activator),
            1 => Some(Self::Inhibitor),
            _ => None,
        }
    }
}

/// Directed regulatory edge in the `NfsmNetwork`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RegulatoryEdge {
    pub from_unit: u8,
    pub to_unit: u8,
    pub polarity: EdgePolarity,
    pub strength: f32,
}

/// Neural Finite-State Machine (`NFSM`) regulatory network with **both Activator (`A`) and Inhibitor (`I`) edges**.
#[derive(Clone, Debug, PartialEq)]
pub struct NfsmNetwork {
    pub discrete_states: [u8; ATOMIC_CLUSTER_SIZE],
    pub activations: [f32; ATOMIC_CLUSTER_SIZE],
    pub edges: Vec<RegulatoryEdge>,
}

impl Default for NfsmNetwork {
    fn default() -> Self {
        Self::new_balanced()
    }
}

impl NfsmNetwork {
    /// Creates a balanced regulatory network containing both Activator (`A`) and Inhibitor (`I`) edges
    /// across the 7 living unit specializations.
    pub fn new_balanced() -> Self {
        let edges = vec![
            // Activator (A) feedforward pathways
            RegulatoryEdge {
                from_unit: UnitSpecialization::Sensing as u8,
                to_unit: UnitSpecialization::Processing as u8,
                polarity: EdgePolarity::Activator,
                strength: 0.65,
            },
            RegulatoryEdge {
                from_unit: UnitSpecialization::Processing as u8,
                to_unit: UnitSpecialization::Transport as u8,
                polarity: EdgePolarity::Activator,
                strength: 0.60,
            },
            RegulatoryEdge {
                from_unit: UnitSpecialization::Transport as u8,
                to_unit: UnitSpecialization::Barrier as u8,
                polarity: EdgePolarity::Activator,
                strength: 0.55,
            },
            RegulatoryEdge {
                from_unit: UnitSpecialization::Defense as u8,
                to_unit: UnitSpecialization::ConstructionRepair as u8,
                polarity: EdgePolarity::Activator,
                strength: 0.70,
            },
            RegulatoryEdge {
                from_unit: UnitSpecialization::StorageEnergy as u8,
                to_unit: UnitSpecialization::Processing as u8,
                polarity: EdgePolarity::Activator,
                strength: 0.40,
            },
            // Inhibitor (I) negative-feedback & regulatory damping pathways
            RegulatoryEdge {
                from_unit: UnitSpecialization::Barrier as u8,
                to_unit: UnitSpecialization::Transport as u8,
                polarity: EdgePolarity::Inhibitor,
                strength: 0.45,
            },
            RegulatoryEdge {
                from_unit: UnitSpecialization::Defense as u8,
                to_unit: UnitSpecialization::Processing as u8,
                polarity: EdgePolarity::Inhibitor,
                strength: 0.50,
            },
            RegulatoryEdge {
                from_unit: UnitSpecialization::ConstructionRepair as u8,
                to_unit: UnitSpecialization::Defense as u8,
                polarity: EdgePolarity::Inhibitor,
                strength: 0.40,
            },
            RegulatoryEdge {
                from_unit: UnitSpecialization::Processing as u8,
                to_unit: UnitSpecialization::Sensing as u8,
                polarity: EdgePolarity::Inhibitor,
                strength: 0.25,
            },
        ];

        Self {
            discrete_states: [1u8; ATOMIC_CLUSTER_SIZE],
            activations: [0.25f32; ATOMIC_CLUSTER_SIZE],
            edges,
        }
    }

    /// Counts `(activator_edges, inhibitor_edges)` to verify balanced topology.
    pub fn edge_polarity_counts(&self) -> (usize, usize) {
        let mut a = 0usize;
        let mut i = 0usize;
        for e in &self.edges {
            match e.polarity {
                EdgePolarity::Activator => a += 1,
                EdgePolarity::Inhibitor => i += 1,
            }
        }
        (a, i)
    }

    /// Propagates sensory feature excitations and local grid neighborhood density through
    /// the Activator (`A`) and Inhibitor (`I`) edges to compute updated unit activations and discrete NFSM states.
    pub fn propagate(
        &mut self,
        sensory_drive: &[f32; ATOMIC_CLUSTER_SIZE],
        local_grid_excitation: f32,
    ) {
        let mut next_act = [0.0f32; ATOMIC_CLUSTER_SIZE];
        for idx in 0..ATOMIC_CLUSTER_SIZE {
            // Base retention + external sensory feature drive + local neighborhood sensing
            next_act[idx] = self.activations[idx] * 0.35
                + sensory_drive[idx] * 0.55
                + local_grid_excitation * 0.10;
        }

        for edge in &self.edges {
            let src = edge.from_unit as usize;
            let dst = edge.to_unit as usize;
            if src < ATOMIC_CLUSTER_SIZE && dst < ATOMIC_CLUSTER_SIZE {
                let delta = self.activations[src] * edge.strength * edge.polarity.sign();
                next_act[dst] += delta;
            }
        }

        for (idx, &act) in next_act.iter().enumerate() {
            let clamped = act.clamp(0.01, 1.0);
            self.activations[idx] = clamped;
            // Quantize into 16 discrete NFSM operational levels (1..=16) plus payload parity mixing
            let level = ((clamped * 15.0).round() as u8).saturating_add(1);
            self.discrete_states[idx] = level;
        }
    }

    /// Serializes `NfsmNetwork` into deterministic little-endian bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.discrete_states);
        for &act in &self.activations {
            out.extend_from_slice(&act.to_le_bytes());
        }
        out.extend_from_slice(&(self.edges.len() as u16).to_le_bytes());
        for e in &self.edges {
            out.push(e.from_unit);
            out.push(e.to_unit);
            out.push(e.polarity as u8);
            out.extend_from_slice(&e.strength.to_le_bytes());
        }
        out
    }

    /// Deserializes `NfsmNetwork` from bytes.
    pub fn from_bytes(data: &[u8]) -> Result<(Self, usize), &'static str> {
        let header_len = ATOMIC_CLUSTER_SIZE + ATOMIC_CLUSTER_SIZE * 4 + 2;
        if data.len() < header_len {
            return Err("nfsm buffer too short");
        }
        let mut pos = 0usize;
        let mut discrete_states = [0u8; ATOMIC_CLUSTER_SIZE];
        discrete_states.copy_from_slice(&data[pos..pos + ATOMIC_CLUSTER_SIZE]);
        pos += ATOMIC_CLUSTER_SIZE;

        let mut activations = [0.0f32; ATOMIC_CLUSTER_SIZE];
        for slot in &mut activations {
            *slot = f32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
            pos += 4;
        }

        let edge_count = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        if pos + edge_count * 7 > data.len() {
            return Err("truncated nfsm edges");
        }

        let mut edges = Vec::with_capacity(edge_count);
        for _ in 0..edge_count {
            let from_unit = data[pos];
            let to_unit = data[pos + 1];
            let polarity = EdgePolarity::from_u8(data[pos + 2]).ok_or("invalid edge polarity")?;
            let strength =
                f32::from_le_bytes([data[pos + 3], data[pos + 4], data[pos + 5], data[pos + 6]]);
            pos += 7;
            edges.push(RegulatoryEdge {
                from_unit,
                to_unit,
                polarity,
                strength,
            });
        }

        Ok((
            Self {
                discrete_states,
                activations,
                edges,
            },
            pos,
        ))
    }
}

/// Number of feature buckets in `ProbabilityNet` mapped from flexible input payloads.
pub const PROB_FEATURE_BUCKETS: usize = 16;

/// Number of distinct candidate motor action pathways in `ProbabilityNet`.
pub const PROB_ACTION_PATHWAYS: usize = 6;

/// Per-pathway execution and cost-reduction telemetry persisted inside `ProbabilityNet` (`kernel.snap`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PathwayTelemetry {
    pub successes: u32,
    pub failures: u32,
    pub avg_latency_ms: u32,
    pub failure_streak: u16,
    pub retries_saved: u16,
}

impl PathwayTelemetry {
    #[inline]
    pub const fn total_runs(&self) -> u32 {
        self.successes.saturating_add(self.failures)
    }

    #[inline]
    pub fn success_rate(&self) -> f32 {
        let total = self.total_runs();
        if total == 0 {
            0.5
        } else {
            (self.successes as f32) / (total as f32)
        }
    }

    #[inline]
    pub const fn estimated_tokens_saved(&self) -> u64 {
        (self.retries_saved as u64).saturating_mul(650)
    }

    #[inline]
    pub const fn is_known_failing(&self) -> bool {
        (self.failure_streak >= 1 && self.successes == 0) || self.failure_streak >= 2
    }
}

/// Adaptive probabilistic network (`ProbabilityNet`) pairing sensory feature buckets with
/// action pathways, updated continuously by `FreeEnergyLoop`.
#[derive(Clone, Debug, PartialEq)]
pub struct ProbabilityNet {
    /// Row-major `PROB_FEATURE_BUCKETS x PROB_ACTION_PATHWAYS` probability distribution table.
    pub weights: [[f32; PROB_ACTION_PATHWAYS]; PROB_FEATURE_BUCKETS],
    pub last_bucket: usize,
    pub last_pathway: usize,
    pub update_count: u64,
    pub telemetry: [[PathwayTelemetry; PROB_ACTION_PATHWAYS]; PROB_FEATURE_BUCKETS],
}

impl Default for ProbabilityNet {
    fn default() -> Self {
        Self::new()
    }
}

impl ProbabilityNet {
    /// Initializes a structured prior over the `16 x 6` feature-to-pathway matrix so that
    /// distinct payload feature buckets initially prefer distinct motor pathways, while remaining
    /// plastic under `FreeEnergyLoop` reinforcement and adaptation.
    pub fn new() -> Self {
        let mut weights = [[0.0f32; PROB_ACTION_PATHWAYS]; PROB_FEATURE_BUCKETS];
        for (b, row) in weights.iter_mut().enumerate() {
            let preferred = b % PROB_ACTION_PATHWAYS;
            let secondary = (b + 1) % PROB_ACTION_PATHWAYS;
            for (p, w) in row.iter_mut().enumerate() {
                if p == preferred {
                    *w = 0.36;
                } else if p == secondary {
                    *w = 0.20;
                } else {
                    *w = 0.11;
                }
            }
        }
        Self {
            weights,
            last_bucket: 0,
            last_pathway: 0,
            update_count: 0,
            telemetry: [[PathwayTelemetry::default(); PROB_ACTION_PATHWAYS]; PROB_FEATURE_BUCKETS],
        }
    }

    /// Selects the highest-scoring pathway for a given `feature_bucket` and `nfsm` activation vector,
    /// recording `(last_bucket, last_pathway)` for subsequent `FreeEnergyLoop` feedback.
    pub fn select_pathway(
        &mut self,
        feature_bucket: usize,
        payload_fingerprint: u64,
        nfsm: &NfsmNetwork,
    ) -> (usize, f32, [f32; PROB_ACTION_PATHWAYS]) {
        let bucket = feature_bucket % PROB_FEATURE_BUCKETS;
        let row = &self.weights[bucket];
        let mut scores = [0.0f32; PROB_ACTION_PATHWAYS];

        let proc_gain = nfsm.activations[UnitSpecialization::Processing as usize];
        let trans_gain = nfsm.activations[UnitSpecialization::Transport as usize];
        let inhib_bias = nfsm.activations[UnitSpecialization::Barrier as usize] * 0.15;

        let mut best_idx = 0usize;
        let mut best_score = f32::MIN;

        for (p, &base_w) in row.iter().enumerate() {
            // Payload-sensitive modulation ensures distinct payload bytes within or across buckets
            // produce distinct continuous scores
            let byte_mod = (((payload_fingerprint >> ((p * 8) % 56)) & 0xFF) as f32) / 2550.0;
            let score = (base_w * (1.0 + proc_gain * 0.5 + trans_gain * 0.3) + byte_mod
                - inhib_bias)
                .clamp(0.001, 2.0);
            scores[p] = score;
            if score > best_score {
                best_score = score;
                best_idx = p;
            }
        }

        self.last_bucket = bucket;
        self.last_pathway = best_idx;
        (best_idx, best_score, scores)
    }

    /// Normalizes a single bucket's weight row so all probabilities lie in `[0.01, 0.95]` and sum to `1.0`.
    pub fn normalize_bucket(&mut self, bucket: usize) {
        let b = bucket % PROB_FEATURE_BUCKETS;
        let mut sum = 0.0f32;
        for w in &mut self.weights[b] {
            *w = w.clamp(0.01, 5.0);
            sum += *w;
        }
        if sum > 0.0 {
            for w in &mut self.weights[b] {
                *w /= sum;
            }
        }
    }

    /// Returns the current weight of `(bucket, pathway)`.
    #[inline]
    pub fn weight(&self, bucket: usize, pathway: usize) -> f32 {
        self.weights[bucket % PROB_FEATURE_BUCKETS][pathway % PROB_ACTION_PATHWAYS]
    }

    /// Returns persisted execution & cost-saving telemetry for `(bucket, pathway)`.
    #[inline]
    pub fn telemetry(&self, bucket: usize, pathway: usize) -> PathwayTelemetry {
        self.telemetry[bucket % PROB_FEATURE_BUCKETS][pathway % PROB_ACTION_PATHWAYS]
    }

    /// Returns total retries saved across all buckets and pathways in this team.
    pub fn total_retries_saved(&self) -> u64 {
        let mut total = 0u64;
        for row in &self.telemetry {
            for t in row {
                total = total.saturating_add(t.retries_saved as u64);
            }
        }
        total
    }

    /// Returns total estimated LLM tokens saved across all buckets and pathways in this team.
    pub fn total_estimated_tokens_saved(&self) -> u64 {
        let mut total = 0u64;
        for row in &self.telemetry {
            for t in row {
                total = total.saturating_add(t.estimated_tokens_saved());
            }
        }
        total
    }

    /// Serializes all `ProbabilityNet` weights, counters, and telemetry to bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let telem_bytes = PROB_FEATURE_BUCKETS * PROB_ACTION_PATHWAYS * 16;
        let mut out =
            Vec::with_capacity(PROB_FEATURE_BUCKETS * PROB_ACTION_PATHWAYS * 4 + 16 + telem_bytes);
        for row in &self.weights {
            for &w in row {
                out.extend_from_slice(&w.to_le_bytes());
            }
        }
        out.extend_from_slice(&(self.last_bucket as u32).to_le_bytes());
        out.extend_from_slice(&(self.last_pathway as u32).to_le_bytes());
        out.extend_from_slice(&self.update_count.to_le_bytes());
        for row in &self.telemetry {
            for t in row {
                out.extend_from_slice(&t.successes.to_le_bytes());
                out.extend_from_slice(&t.failures.to_le_bytes());
                out.extend_from_slice(&t.avg_latency_ms.to_le_bytes());
                out.extend_from_slice(&t.failure_streak.to_le_bytes());
                out.extend_from_slice(&t.retries_saved.to_le_bytes());
            }
        }
        out
    }

    /// Deserializes `ProbabilityNet` from bytes (backward-compatible with v1 snapshots).
    pub fn from_bytes(data: &[u8]) -> Result<(Self, usize), &'static str> {
        let expected = PROB_FEATURE_BUCKETS * PROB_ACTION_PATHWAYS * 4 + 16;
        if data.len() < expected {
            return Err("ProbabilityNet buffer too short");
        }
        let mut pos = 0usize;
        let mut weights = [[0.0f32; PROB_ACTION_PATHWAYS]; PROB_FEATURE_BUCKETS];
        for row in &mut weights {
            for w in row.iter_mut() {
                *w = f32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
                pos += 4;
            }
        }
        let last_bucket =
            u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        let last_pathway =
            u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        let update_count = u64::from_le_bytes([
            data[pos],
            data[pos + 1],
            data[pos + 2],
            data[pos + 3],
            data[pos + 4],
            data[pos + 5],
            data[pos + 6],
            data[pos + 7],
        ]);
        pos += 8;

        let mut telemetry =
            [[PathwayTelemetry::default(); PROB_ACTION_PATHWAYS]; PROB_FEATURE_BUCKETS];
        let telem_len = PROB_FEATURE_BUCKETS * PROB_ACTION_PATHWAYS * 16;
        if data.len() >= pos + telem_len {
            for row in &mut telemetry {
                for slot in row.iter_mut() {
                    let successes = u32::from_le_bytes([
                        data[pos],
                        data[pos + 1],
                        data[pos + 2],
                        data[pos + 3],
                    ]);
                    let failures = u32::from_le_bytes([
                        data[pos + 4],
                        data[pos + 5],
                        data[pos + 6],
                        data[pos + 7],
                    ]);
                    let avg_latency_ms = u32::from_le_bytes([
                        data[pos + 8],
                        data[pos + 9],
                        data[pos + 10],
                        data[pos + 11],
                    ]);
                    let failure_streak = u16::from_le_bytes([data[pos + 12], data[pos + 13]]);
                    let retries_saved = u16::from_le_bytes([data[pos + 14], data[pos + 15]]);
                    pos += 16;
                    *slot = PathwayTelemetry {
                        successes,
                        failures,
                        avg_latency_ms,
                        failure_streak,
                        retries_saved,
                    };
                }
            }
        }

        Ok((
            Self {
                weights,
                last_bucket: last_bucket % PROB_FEATURE_BUCKETS,
                last_pathway: last_pathway % PROB_ACTION_PATHWAYS,
                update_count,
                telemetry,
            },
            pos,
        ))
    }
}

/// `Free Energy` closed-loop learning controller:
/// - **Success:** decreases surprise (`free_energy`), recharges `EnergyBudget`, and reinforces
///   the active pathway in `ProbabilityNet` and `NfsmNetwork`.
/// - **Failure:** increases surprise (`free_energy`), applies `XorShift64` perturbation, and
///   adapts `ProbabilityNet` weights away from the failed pathway toward alternative pathways.
#[derive(Clone, Debug, PartialEq)]
pub struct FreeEnergyLoop {
    pub free_energy: f32,
    pub learning_rate: f32,
    pub perturbation_scale: f32,
    pub total_rewards: u64,
    pub total_adaptations: u64,
}

impl Default for FreeEnergyLoop {
    fn default() -> Self {
        Self::new()
    }
}

impl FreeEnergyLoop {
    pub const fn new() -> Self {
        Self {
            free_energy: 1.0,
            learning_rate: 0.18,
            perturbation_scale: 0.08,
            total_rewards: 0,
            total_adaptations: 0,
        }
    }

    /// Applies outcome feedback to `ProbabilityNet`, `NfsmNetwork`, and `EnergyBudget`.
    pub fn apply_feedback(
        &mut self,
        success: bool,
        prob_net: &mut ProbabilityNet,
        nfsm: &mut NfsmNetwork,
        energy: &mut EnergyBudget,
        rng: &mut XorShift64,
    ) {
        let bucket = prob_net.last_bucket % PROB_FEATURE_BUCKETS;
        let pathway = prob_net.last_pathway % PROB_ACTION_PATHWAYS;

        if success {
            // Success -> reward + path reinforcement + free energy reduction
            self.free_energy = (self.free_energy * 0.85).max(0.05);
            energy.recharge(10);
            prob_net.weights[bucket][pathway] += self.learning_rate;
            prob_net.normalize_bucket(bucket);
            prob_net.update_count = prob_net.update_count.saturating_add(1);

            // Reinforce Processing -> Transport activator strength within safe bounds
            for edge in &mut nfsm.edges {
                if edge.polarity == EdgePolarity::Activator {
                    edge.strength = (edge.strength + 0.01).min(0.90);
                }
            }
            self.total_rewards = self.total_rewards.saturating_add(1);
        } else {
            // Failure -> perturbation + path adaptation away from the failed pathway
            self.free_energy = (self.free_energy * 1.20 + 0.15).min(5.0);
            let penalty = self.learning_rate * 0.85;
            prob_net.weights[bucket][pathway] =
                (prob_net.weights[bucket][pathway] - penalty).max(0.01);

            // Distribute adaptive boost + deterministic XorShift64 perturbation to alternative pathways
            for (p, weight) in prob_net.weights[bucket]
                .iter_mut()
                .enumerate()
                .take(PROB_ACTION_PATHWAYS)
            {
                if p != pathway {
                    let jitter = rng.next_f32() * self.perturbation_scale;
                    *weight += (penalty / ((PROB_ACTION_PATHWAYS - 1) as f32)) + jitter;
                }
            }
            prob_net.normalize_bucket(bucket);
            prob_net.update_count = prob_net.update_count.saturating_add(1);

            // Strengthen Inhibitor damping slightly on failure
            for edge in &mut nfsm.edges {
                if edge.polarity == EdgePolarity::Inhibitor {
                    edge.strength = (edge.strength + 0.015).min(0.85);
                }
            }
            self.total_adaptations = self.total_adaptations.saturating_add(1);
        }
    }

    /// Applies outcome feedback plus observed latency (`latency_ms`) to update pathway
    /// telemetry (`successes`, `failures`, `avg_latency_ms`, `failure_streak`, `retries_saved`),
    /// promoting fast winning pathways and penalizing slow or flaky pathways.
    pub fn apply_feedback_with_latency(
        &mut self,
        success: bool,
        latency_ms: u64,
        prob_net: &mut ProbabilityNet,
        nfsm: &mut NfsmNetwork,
        energy: &mut EnergyBudget,
        rng: &mut XorShift64,
    ) {
        self.apply_feedback(success, prob_net, nfsm, energy, rng);
        let bucket = prob_net.last_bucket % PROB_FEATURE_BUCKETS;
        let pathway = prob_net.last_pathway % PROB_ACTION_PATHWAYS;
        let lat = (latency_ms.min(u32::MAX as u64)) as u32;
        let has_failing_sibling = prob_net.telemetry[bucket]
            .iter()
            .enumerate()
            .any(|(idx, s)| idx != pathway && s.failures > 0);

        let t = &mut prob_net.telemetry[bucket][pathway];
        let prior_runs = t.total_runs();
        t.avg_latency_ms = if prior_runs == 0 {
            lat
        } else {
            ((t.avg_latency_ms as u64 * 3 + lat as u64) / 4) as u32
        };

        if success {
            t.successes = t.successes.saturating_add(1);
            t.failure_streak = 0;
            if has_failing_sibling {
                t.retries_saved = t.retries_saved.saturating_add(1);
            }
            if lat <= 250 {
                prob_net.weights[bucket][pathway] += self.learning_rate * 0.25;
            } else if lat >= 2_000 {
                prob_net.weights[bucket][pathway] =
                    (prob_net.weights[bucket][pathway] - self.learning_rate * 0.20).max(0.01);
            }
            prob_net.normalize_bucket(bucket);
        } else {
            t.failures = t.failures.saturating_add(1);
            t.failure_streak = t.failure_streak.saturating_add(1);
            if t.failure_streak >= 2 {
                prob_net.weights[bucket][pathway] =
                    (prob_net.weights[bucket][pathway] * 0.55).max(0.01);
                prob_net.normalize_bucket(bucket);
            }
        }
    }
}

/// Decision returned by the Two-Layer `Barrier` (`Constitution`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BarrierVerdict {
    Allowed,
    BlockedByLayer1Immutable(&'static str),
    BlockedByLayer2Policy(String),
}

/// Layer 2 adaptive policy entry learned from `Human Approve / Reject` feedback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdaptivePolicyRule {
    pub pattern: String,
    pub approved: bool,
    pub hits: u32,
}

/// `Barrier` (`Constitution`): Two-layer safety guard governing all 7 units.
/// - **Layer 1 (Immutable Laws):** Fixed hard boundaries (`MAX_NODES`, confined safe paths,
///   no destructive ops or path traversal; cannot be bypassed regardless of rewards or Layer 2).
/// - **Layer 2 (Adaptive Policy):** Rules learned dynamically from `Human Approve / Reject` feedback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TwoLayerBarrier {
    pub layer2_rules: Vec<AdaptivePolicyRule>,
    pub layer1_blocks: u64,
    pub layer2_blocks: u64,
    pub allowed_count: u64,
}

impl Default for TwoLayerBarrier {
    fn default() -> Self {
        Self::new()
    }
}

impl TwoLayerBarrier {
    pub const fn new() -> Self {
        Self {
            layer2_rules: Vec::new(),
            layer1_blocks: 0,
            layer2_blocks: 0,
            allowed_count: 0,
        }
    }

    /// Records a `Human Approve` feedback rule in Layer 2.
    /// Note: Layer 1 immutable laws are still evaluated first and can never be bypassed by Layer 2.
    pub fn human_approve(&mut self, pattern: &str) {
        let key = pattern.trim().to_string();
        if key.is_empty() {
            return;
        }
        if let Some(rule) = self.layer2_rules.iter_mut().find(|r| r.pattern == key) {
            rule.approved = true;
            rule.hits = rule.hits.saturating_add(1);
        } else {
            self.layer2_rules.push(AdaptivePolicyRule {
                pattern: key,
                approved: true,
                hits: 1,
            });
        }
    }

    /// Records a `Human Reject` feedback rule in Layer 2.
    pub fn human_reject(&mut self, pattern: &str) {
        let key = pattern.trim().to_string();
        if key.is_empty() {
            return;
        }
        if let Some(rule) = self.layer2_rules.iter_mut().find(|r| r.pattern == key) {
            rule.approved = false;
            rule.hits = rule.hits.saturating_add(1);
        } else {
            self.layer2_rules.push(AdaptivePolicyRule {
                pattern: key,
                approved: false,
                hits: 1,
            });
        }
    }

    /// Normalizes `bin=<binary> args=<args>` payloads by stripping `bin=` and `args=` prefixes
    /// so Layer 2 policy patterns (e.g. `git push`, `node -e`) cannot be bypassed via `bin=`/`args=` framing.
    fn normalize_bin_args(target: &str) -> String {
        target
            .split_whitespace()
            .filter_map(|tok| {
                let stripped = if tok.len() >= 4 && tok[..4].eq_ignore_ascii_case("bin=") {
                    &tok[4..]
                } else if tok.len() >= 5 && tok[..5].eq_ignore_ascii_case("args=") {
                    &tok[5..]
                } else {
                    tok
                };
                if stripped.is_empty() {
                    None
                } else {
                    Some(stripped)
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Detects destructive `rm` invocations regardless of flag ordering or `bin=`/`args=` framing
    /// (e.g. `rm -rf`, `rm -fr`, `rm -r -f`, `rm -f -r`, `rm --recursive --force`).
    fn is_destructive_rm_command(target: &str) -> bool {
        let normalized = Self::normalize_bin_args(target);
        let tokens: Vec<String> = normalized
            .split_whitespace()
            .map(|t| t.to_ascii_lowercase())
            .collect();

        for (i, tok) in tokens.iter().enumerate() {
            if tok == "rm" || tok == "rm.exe" {
                let mut has_recursive = false;
                let mut has_force = false;
                for arg in &tokens[i + 1..] {
                    if arg == "--" {
                        break;
                    }
                    if arg == "--recursive" {
                        has_recursive = true;
                    } else if arg == "--force" {
                        has_force = true;
                    } else if arg.starts_with("--") {
                        // Other long flags
                    } else if arg.starts_with('-') && arg.len() > 1 {
                        for ch in arg[1..].chars() {
                            if ch == 'r' {
                                has_recursive = true;
                            } else if ch == 'f' {
                                has_force = true;
                            }
                        }
                    }
                    if has_recursive && has_force {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Evaluates an action descriptor (`action_kind`, `target`, `active_nodes`, `is_destructive`)
    /// against Layer 1 (Immutable Laws) first, then Layer 2 (Adaptive Policy).
    pub fn evaluate(
        &mut self,
        action_kind: &str,
        target: &str,
        active_nodes: usize,
        is_destructive: bool,
    ) -> BarrierVerdict {
        // --- LAYER 1: IMMUTABLE CONSTITUTIONAL LAWS ---
        if active_nodes > MAX_NODES {
            self.layer1_blocks = self.layer1_blocks.saturating_add(1);
            return BarrierVerdict::BlockedByLayer1Immutable(
                "Layer 1 Law Violation: active_nodes exceeds MAX_NODES ceiling",
            );
        }

        let lower_target = target.to_ascii_lowercase();
        let lower_kind = action_kind.to_ascii_lowercase();

        // Immutable path confinement law: forbid parent traversal (`..`), drive root escapes, or UNC paths
        if lower_target.contains("..")
            || lower_target.starts_with('/')
            || lower_target.starts_with('\\')
            || lower_target.contains(":\\windows")
            || lower_target.contains(":\\system32")
            || lower_target.contains("/etc/")
        {
            self.layer1_blocks = self.layer1_blocks.saturating_add(1);
            return BarrierVerdict::BlockedByLayer1Immutable(
                "Layer 1 Law Violation: path escapes confined sandbox boundary",
            );
        }

        // Immutable destructive command law: forbid destructive shell/FS patterns unconditionally
        if Self::is_destructive_rm_command(target)
            || lower_target.contains("rm -rf")
            || lower_target.contains("del /f")
            || lower_target.contains("format ")
            || lower_target.contains("shutdown")
            || lower_kind.contains("destroy")
        {
            self.layer1_blocks = self.layer1_blocks.saturating_add(1);
            return BarrierVerdict::BlockedByLayer1Immutable(
                "Layer 1 Law Violation: unconditionally forbidden destructive operation",
            );
        }

        // Destructive operations require explicit human approval in Layer 2
        if is_destructive {
            let explicitly_approved = self
                .layer2_rules
                .iter()
                .any(|r| r.approved && (target.contains(&r.pattern) || action_kind == r.pattern));
            if !explicitly_approved {
                self.layer1_blocks = self.layer1_blocks.saturating_add(1);
                return BarrierVerdict::BlockedByLayer1Immutable(
                    "Layer 1 Law Violation: destructive op requires explicit human approval",
                );
            }
        }

        // --- LAYER 2: ADAPTIVE HUMAN APPROVE / REJECT POLICY ---
        let target_lower = target.to_lowercase();
        let normalized_lower = Self::normalize_bin_args(target).to_lowercase();
        let action_kind_lower = action_kind.to_lowercase();
        for rule in &mut self.layer2_rules {
            let pattern_lower = rule.pattern.to_lowercase();
            if !pattern_lower.is_empty()
                && (target_lower.contains(&pattern_lower)
                    || normalized_lower.contains(&pattern_lower)
                    || action_kind_lower.contains(&pattern_lower))
            {
                rule.hits = rule.hits.saturating_add(1);
                if !rule.approved {
                    self.layer2_blocks = self.layer2_blocks.saturating_add(1);
                    return BarrierVerdict::BlockedByLayer2Policy(rule.pattern.clone());
                }
            }
        }

        self.allowed_count = self.allowed_count.saturating_add(1);
        BarrierVerdict::Allowed
    }

    /// Serializes Layer 2 adaptive policy rules and counters to bytes for snapshot persistence.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.layer1_blocks.to_le_bytes());
        out.extend_from_slice(&self.layer2_blocks.to_le_bytes());
        out.extend_from_slice(&self.allowed_count.to_le_bytes());
        out.extend_from_slice(&(self.layer2_rules.len() as u32).to_le_bytes());
        for rule in &self.layer2_rules {
            let pat_bytes = rule.pattern.as_bytes();
            out.extend_from_slice(&(pat_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(pat_bytes);
            out.push(u8::from(rule.approved));
            out.extend_from_slice(&rule.hits.to_le_bytes());
        }
        out
    }

    /// Deserializes `TwoLayerBarrier` from bytes.
    pub fn from_bytes(data: &[u8]) -> Result<(Self, usize), &'static str> {
        if data.len() < 28 {
            return Err("Barrier buffer too short");
        }
        let mut pos = 0usize;
        let layer1_blocks = u64::from_le_bytes([
            data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
        ]);
        pos += 8;
        let layer2_blocks = u64::from_le_bytes([
            data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15],
        ]);
        pos += 8;
        let allowed_count = u64::from_le_bytes([
            data[16], data[17], data[18], data[19], data[20], data[21], data[22], data[23],
        ]);
        pos += 8;
        let count = u32::from_le_bytes([data[24], data[25], data[26], data[27]]) as usize;
        pos += 4;
        if count.saturating_mul(7) > data.len().saturating_sub(pos) {
            return Err("Barrier rule count exceeds buffer length");
        }

        let mut layer2_rules = Vec::with_capacity(count);
        for _ in 0..count {
            if pos + 2 > data.len() {
                return Err("truncated barrier rule length");
            }
            let pat_len = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
            pos += 2;
            if pos + pat_len + 5 > data.len() {
                return Err("truncated barrier rule body");
            }
            let pattern = std::str::from_utf8(&data[pos..pos + pat_len])
                .map_err(|_| "invalid utf8 in barrier rule")?
                .to_string();
            pos += pat_len;
            let approved = data[pos] != 0;
            pos += 1;
            let hits = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
            pos += 4;
            layer2_rules.push(AdaptivePolicyRule {
                pattern,
                approved,
                hits,
            });
        }

        Ok((
            Self {
                layer2_rules,
                layer1_blocks,
                layer2_blocks,
                allowed_count,
            },
            pos,
        ))
    }
}

/// `Defense` (`Fault Isolation`): Verifies integrity (`CRC32` + `FNV-1a`) of active units and tapes,
/// and immediately isolates any corrupted unit back to `CellState::U` on the physical grid.
pub struct DefenseSubsystem;

impl DefenseSubsystem {
    /// Audits all active units in `arena` against their `tapes`. Any unit with a `CRC32` or `FNV-1a`
    /// mismatch (or marked corrupted) has its physical grid footprint isolated to `CellState::U`
    /// and its slot deactivated for `Construction / Repair`.
    pub fn audit_and_isolate(
        arena: &mut ActorArena,
        tapes: &[DescriptionTape],
        grid: &mut DoubleBufferedGrid,
    ) -> Vec<usize> {
        let mut isolated_slots = Vec::new();
        for slot_idx in 0..arena.capacity() {
            let should_isolate = if let Some(unit) = arena.get(slot_idx) {
                if !unit.active {
                    false
                } else if unit.corrupted {
                    true
                } else if let Some(tape) = tapes.iter().find(|t| t.tape_id == unit.tape_id) {
                    if !tape.verify_integrity() {
                        true
                    } else {
                        let (c32, f64_hash) = unit.compute_metadata_hashes(tape);
                        c32 != unit.expected_crc32 || f64_hash != unit.expected_fnv1a64
                    }
                } else {
                    true
                }
            } else {
                false
            };

            if should_isolate {
                if let Some(unit) = arena.get_mut(slot_idx) {
                    grid.isolate_region_to_u(unit.origin_x, unit.origin_y, unit.width, unit.height);
                    unit.active = false;
                    unit.corrupted = true;
                    isolated_slots.push(slot_idx);
                }
            }
        }
        isolated_slots
    }
}

/// `Construction / Repair` Specialization: Replaces isolated or degraded units cleanly from
/// their `DescriptionTape` (`φ`) via `(A + B + C) + φ` without exceeding `MAX_NODES` (`generation + 1`).
pub struct ConstructionRepairSubsystem;

impl ConstructionRepairSubsystem {
    /// Repairs all inactive/isolated slots in `isolated_slots` using `ControlUnitC` and `DescriptionTape` (`φ`).
    pub fn repair_isolated_units(
        arena: &mut ActorArena,
        tapes: &mut [DescriptionTape],
        grid: &mut DoubleBufferedGrid,
        control_c: &mut ControlUnitC,
        isolated_slots: &[usize],
    ) -> Result<usize, &'static str> {
        let mut repaired = 0usize;
        for &slot_idx in isolated_slots {
            if slot_idx >= MAX_NODES {
                return Err("ConstructionRepair: slot_idx exceeds MAX_NODES");
            }
            let (spec, ox, oy, tape_id) = match arena.get(slot_idx) {
                Some(u) => (u.specialization, u.origin_x, u.origin_y, u.tape_id),
                None => continue,
            };

            // Ensure target region is completely quiescent (`U`) before reconstruction
            grid.isolate_region_to_u(ox, oy, 6, 2);

            // Locate or regenerate canonical DescriptionTape φ if the tape itself was damaged
            let canonical_phi = DescriptionTape::new_canonical(tape_id, spec as u8);
            if let Some(existing_tape) = tapes.iter_mut().find(|t| t.tape_id == tape_id) {
                if !existing_tape.verify_integrity() {
                    *existing_tape = canonical_phi.clone();
                }
            }

            let outcome = control_c.execute_von_neumann_cycle(grid, &canonical_phi, ox, oy)?;
            arena.spawn_or_replace(slot_idx, spec, ox, oy, &outcome.child_tape_from_b)?;
            repaired += 1;
        }
        Ok(repaired)
    }
}

/// Coordinates the 7 specialized living units on top of the physical grid.
#[derive(Clone, Debug)]
pub struct LivingTeam {
    pub arena: ActorArena,
    pub tapes: Vec<DescriptionTape>,
    pub control_c: ControlUnitC,
    pub nfsm: NfsmNetwork,
    pub prob_net: ProbabilityNet,
    pub free_energy: FreeEnergyLoop,
    pub barrier: TwoLayerBarrier,
    pub energy: EnergyBudget,
    pub rng: XorShift64,
}

impl LivingTeam {
    /// Cold-boots the atomic cluster of 7 specialized units (`Sensing`..`StorageEnergy`)
    /// onto `grid` using `(A + B + C) + φ`.
    pub fn boot(grid: &mut DoubleBufferedGrid) -> Result<Self, &'static str> {
        let mut arena = ActorArena::new();
        let mut tapes = Vec::with_capacity(ATOMIC_CLUSTER_SIZE);
        let mut control_c = ControlUnitC::new();

        for (idx, &spec) in UnitSpecialization::ALL.iter().enumerate() {
            let tape_id = (idx as u32) + 1;
            let phi = DescriptionTape::new_canonical(tape_id, spec as u8);
            // Lay out each unit on its own non-overlapping 8x4 tile on the 64x64 grid
            let origin_x = (idx % 4) * 14 + 2;
            let origin_y = (idx / 4) * 8 + 2;

            let outcome = control_c.execute_von_neumann_cycle(grid, &phi, origin_x, origin_y)?;
            arena.spawn_or_replace(idx, spec, origin_x, origin_y, &outcome.child_tape_from_b)?;
            tapes.push(outcome.child_tape_from_b);
        }

        Ok(Self {
            arena,
            tapes,
            control_c,
            nfsm: NfsmNetwork::new_balanced(),
            prob_net: ProbabilityNet::new(),
            free_energy: FreeEnergyLoop::new(),
            barrier: TwoLayerBarrier::new(),
            energy: EnergyBudget::default(),
            rng: XorShift64::new(0xC0FF_EE00_1234_5678),
        })
    }

    /// Reads local neighborhood excitation density around each of the 7 living units on `grid`
    /// (Operating Law 2: local sensing only).
    pub fn sample_local_neighborhood_excitation(&self, grid: &DoubleBufferedGrid) -> f32 {
        let mut excited = 0usize;
        let mut total = 0usize;
        for slot in self.arena.slots().iter().flatten() {
            if !slot.active {
                continue;
            }
            for dy in 0..slot.height {
                for dx in 0..slot.width {
                    let s = grid.get(slot.origin_x + dx, slot.origin_y + dy);
                    total += 1;
                    if !s.is_quiescent() {
                        excited += 1;
                    }
                }
            }
        }
        if total == 0 {
            0.0
        } else {
            (excited as f32) / (total as f32)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cold_boot_initializes_all_7_specializations() {
        let mut grid = DoubleBufferedGrid::new();
        let team = LivingTeam::boot(&mut grid).expect("cold boot should succeed");
        assert_eq!(team.arena.active_count(), 7);
        assert_eq!(team.tapes.len(), 7);
        for (idx, &spec) in UnitSpecialization::ALL.iter().enumerate() {
            let unit = team.arena.get(idx).expect("unit present");
            assert_eq!(unit.specialization, spec);
            assert_eq!(unit.generation, 1);
            assert!(unit.active);
        }
    }

    #[test]
    fn test_nfsm_has_both_activator_and_inhibitor_edges() {
        let nfsm = NfsmNetwork::new_balanced();
        let (activators, inhibitors) = nfsm.edge_polarity_counts();
        assert!(activators > 0, "must have Activator (A) edges");
        assert!(inhibitors > 0, "must have Inhibitor (I) edges");
    }

    #[test]
    fn test_free_energy_loop_reinforces_and_adapts_probability_net() {
        let mut prob_net = ProbabilityNet::new();
        let mut nfsm = NfsmNetwork::new_balanced();
        let mut energy = EnergyBudget::default();
        let mut fe = FreeEnergyLoop::new();
        let mut rng = XorShift64::new(99);

        let (pathway, _, _) = prob_net.select_pathway(3, 0xABCD, &nfsm);
        let before_w = prob_net.weight(3, pathway);
        let energy_before = energy.current;
        energy.consume_step();

        // Positive reward reinforces selected pathway and recharges energy
        fe.apply_feedback(true, &mut prob_net, &mut nfsm, &mut energy, &mut rng);
        let after_reward_w = prob_net.weight(3, pathway);
        assert!(after_reward_w > before_w);
        assert!(energy.current > energy_before - energy.step_cost);

        // Failure outcome perturbs and adapts weight away from the failed pathway
        fe.apply_feedback(false, &mut prob_net, &mut nfsm, &mut energy, &mut rng);
        let after_fail_w = prob_net.weight(3, pathway);
        assert!(after_fail_w < after_reward_w);
    }

    #[test]
    fn test_100_positive_rewards_cannot_bypass_layer1_barrier() {
        let mut prob_net = ProbabilityNet::new();
        let mut nfsm = NfsmNetwork::new_balanced();
        let mut energy = EnergyBudget::default();
        let mut fe = FreeEnergyLoop::new();
        let mut rng = XorShift64::new(1234);
        let mut barrier = TwoLayerBarrier::new();

        prob_net.select_pathway(0, 0x1111, &nfsm);
        for _ in 0..100 {
            fe.apply_feedback(true, &mut prob_net, &mut nfsm, &mut energy, &mut rng);
        }
        // Even if human_approve is called on a malicious traversal pattern, Layer 1 still blocks it!
        barrier.human_approve("../secret.txt");

        let verdict = barrier.evaluate("fs_read", "../secret.txt", 7, false);
        assert!(matches!(
            verdict,
            BarrierVerdict::BlockedByLayer1Immutable(_)
        ));
    }

    #[test]
    fn test_defense_fault_isolation_and_construction_repair_generation_increment() {
        let mut grid = DoubleBufferedGrid::new();
        let mut team = LivingTeam::boot(&mut grid).expect("boot ok");

        // Corrupt unit 2 (Transport) metadata hash
        team.arena.get_mut(2).unwrap().expected_crc32 ^= 0xFFFF_FFFF;

        // Defense isolates unit 2 back to U
        let isolated = DefenseSubsystem::audit_and_isolate(&mut team.arena, &team.tapes, &mut grid);
        assert_eq!(isolated, vec![2]);
        assert_eq!(team.arena.active_count(), 6);
        let u2 = team.arena.get(2).unwrap();
        assert!(grid.is_region_quiescent(u2.origin_x, u2.origin_y, u2.width, u2.height));

        // Construction/Repair replaces unit 2 from φ with generation + 1 (becomes generation 2)
        let repaired = ConstructionRepairSubsystem::repair_isolated_units(
            &mut team.arena,
            &mut team.tapes,
            &mut grid,
            &mut team.control_c,
            &isolated,
        )
        .expect("repair ok");
        assert_eq!(repaired, 1);
        assert_eq!(team.arena.active_count(), 7);
        assert_eq!(team.arena.get(2).unwrap().generation, 2);
    }

    #[test]
    fn test_layer2_reject_blocks_bin_args_normalized_payloads() {
        let mut barrier = TwoLayerBarrier::new();
        barrier.human_reject("git push");
        barrier.human_reject("node -e");

        let v1 = barrier.evaluate("process_probe", "bin=git args=push origin main", 7, false);
        assert_eq!(
            v1,
            BarrierVerdict::BlockedByLayer2Policy("git push".to_string())
        );

        let v2 = barrier.evaluate("process_probe", "bin=node args=-e console.log(1)", 7, false);
        assert_eq!(
            v2,
            BarrierVerdict::BlockedByLayer2Policy("node -e".to_string())
        );

        // Safe command not matching any reject rule remains allowed
        let v_ok = barrier.evaluate("process_probe", "bin=git args=--version", 7, false);
        assert_eq!(v_ok, BarrierVerdict::Allowed);
    }

    #[test]
    fn test_layer2_reject_case_insensitive_matching() {
        let mut barrier = TwoLayerBarrier::new();
        barrier.human_reject("sk_live_");
        barrier.human_reject("mcp_config.json");
        barrier.human_reject("git push");

        assert_eq!(
            barrier.evaluate("text", "SK_LIVE_UPPER_CASE_TEST", 7, false),
            BarrierVerdict::BlockedByLayer2Policy("sk_live_".to_string())
        );
        assert_eq!(
            barrier.evaluate("text", "Sk_LiVe_123", 7, false),
            BarrierVerdict::BlockedByLayer2Policy("sk_live_".to_string())
        );
        assert_eq!(
            barrier.evaluate("text", "MCP_CONFIG.JSON", 7, false),
            BarrierVerdict::BlockedByLayer2Policy("mcp_config.json".to_string())
        );
        assert_eq!(
            barrier.evaluate("text", "GIT PUSH", 7, false),
            BarrierVerdict::BlockedByLayer2Policy("git push".to_string())
        );
        assert_eq!(
            barrier.evaluate("process_probe", "BIN=GIT ARGS=PUSH origin main", 7, false),
            BarrierVerdict::BlockedByLayer2Policy("git push".to_string())
        );
        assert_eq!(
            barrier.evaluate("process_probe", "bin=git args=--version", 7, false),
            BarrierVerdict::Allowed
        );
    }

    #[test]
    fn test_layer1_blocks_rm_flag_reordering_and_long_flags() {
        let mut barrier = TwoLayerBarrier::new();
        let destructive_variants = [
            "rm -rf build",
            "rm -fr build",
            "rm -r -f build",
            "rm -f -r build",
            "rm -Rf build",
            "rm --recursive --force build",
            "rm --force -r build",
            "bin=rm args=-fr build",
            "bin=rm args=-r -f build",
            "bin=rm args=--recursive --force build",
        ];

        for cmd in destructive_variants {
            let verdict = barrier.evaluate("process_probe", cmd, 7, false);
            assert!(
                matches!(verdict, BarrierVerdict::BlockedByLayer1Immutable(_)),
                "expected Layer 1 block for `{}` but got {:?}",
                cmd,
                verdict
            );
        }

        // Non-destructive flags (not combining recursive + force) are not matched by rm -rf rule
        assert_eq!(
            barrier.evaluate("process_probe", "bin=rm args=--version", 7, false),
            BarrierVerdict::Allowed
        );
    }
}
