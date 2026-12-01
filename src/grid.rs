//! Physical Layer: 29 Von Neumann states + 3 Nobili–Pesavento crossing states (32 states total),
//! precomputed `O(1)` transition LUT, `DoubleBufferedGrid` with 1-cell `U` halo, and `Kernel`
//! transition quota enforcement.

use crate::diagnostics::{crc32, fnv1a64, CycleDetector};
use crate::tier::{GRID_INNER_HEIGHT, GRID_INNER_WIDTH, MAX_TRANSITIONS_PER_TICK};

/// Total number of physical cellular automaton states (`29 + 3 = 32`).
pub const NUM_PHYSICAL_STATES: usize = 32;

/// Orthogonal direction on the 2D grid.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Direction {
    Up = 0,
    Down = 1,
    Left = 2,
    Right = 3,
}

/// The 32 physical states of the Living Automaton Kernel (`29` Von Neumann + `3` Nobili–Pesavento).
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CellState {
    // 1. Ground / Quiescent State (1 state)
    #[default]
    U = 0,

    // 2. Sensitized Construction States (8 states — binary tree during construction from U)
    S = 1,
    S0 = 2,
    S1 = 3,
    S00 = 4,
    S01 = 5,
    S10 = 6,
    S11 = 7,
    S000 = 8,

    // 3. Ordinary Transmission Wires (8 states — O + Q/E + R/L/U/D)
    OQR = 9,
    OQL = 10,
    OQU = 11,
    OQD = 12,
    OER = 13,
    OEL = 14,
    OEU = 15,
    OED = 16,

    // 4. Special Transmission Wires (8 states — S + Q/E + R/L/U/D)
    SQR = 17,
    SQL = 18,
    SQU = 19,
    SQD = 20,
    SER = 21,
    SEL = 22,
    SEU = 23,
    SED = 24,

    // 5. Confluent Logic & Delay States (4 states — AND gate + 1 tick delay)
    C00 = 25,
    C10 = 26,
    C01 = 27,
    C11 = 28,

    // 6. Nobili–Pesavento Crossing Extension (+3 states = 32 total)
    Ci = 29,
    Cj = 30,
    Ck = 31,
}

impl CellState {
    /// All 32 physical states in canonical discriminant order.
    pub const ALL: [CellState; NUM_PHYSICAL_STATES] = [
        CellState::U,
        CellState::S,
        CellState::S0,
        CellState::S1,
        CellState::S00,
        CellState::S01,
        CellState::S10,
        CellState::S11,
        CellState::S000,
        CellState::OQR,
        CellState::OQL,
        CellState::OQU,
        CellState::OQD,
        CellState::OER,
        CellState::OEL,
        CellState::OEU,
        CellState::OED,
        CellState::SQR,
        CellState::SQL,
        CellState::SQU,
        CellState::SQD,
        CellState::SER,
        CellState::SEL,
        CellState::SEU,
        CellState::SED,
        CellState::C00,
        CellState::C10,
        CellState::C01,
        CellState::C11,
        CellState::Ci,
        CellState::Cj,
        CellState::Ck,
    ];

    /// Converts a raw byte (`0..32`) into a `CellState`.
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        if (v as usize) < NUM_PHYSICAL_STATES {
            Some(Self::ALL[v as usize])
        } else {
            None
        }
    }

    /// Returns true if this state is quiescent (carrying no active signal and not mid-construction).
    #[inline]
    pub const fn is_quiescent(self) -> bool {
        matches!(
            self,
            CellState::U
                | CellState::OQR
                | CellState::OQL
                | CellState::OQU
                | CellState::OQD
                | CellState::SQR
                | CellState::SQL
                | CellState::SQU
                | CellState::SQD
                | CellState::C00
        )
    }

    /// Returns true if this state is one of the 8 sensitized construction tree states.
    #[inline]
    pub const fn is_sensitized(self) -> bool {
        matches!(
            self,
            CellState::S
                | CellState::S0
                | CellState::S1
                | CellState::S00
                | CellState::S01
                | CellState::S10
                | CellState::S11
                | CellState::S000
        )
    }

    /// Returns true if this state is an Ordinary Transmission Wire (`OQ*` or `OE*`).
    #[inline]
    pub const fn is_ordinary_wire(self) -> bool {
        matches!(
            self,
            CellState::OQR
                | CellState::OQL
                | CellState::OQU
                | CellState::OQD
                | CellState::OER
                | CellState::OEL
                | CellState::OEU
                | CellState::OED
        )
    }

    /// Returns true if this state is a Special Transmission Wire (`SQ*` or `SE*`).
    #[inline]
    pub const fn is_special_wire(self) -> bool {
        matches!(
            self,
            CellState::SQR
                | CellState::SQL
                | CellState::SQU
                | CellState::SQD
                | CellState::SER
                | CellState::SEL
                | CellState::SEU
                | CellState::SED
        )
    }

    /// Returns true if this state is a Confluent Logic & Delay state (`C00..C11`).
    #[inline]
    pub const fn is_confluent(self) -> bool {
        matches!(
            self,
            CellState::C00 | CellState::C10 | CellState::C01 | CellState::C11
        )
    }

    /// Returns true if this state is a Nobili–Pesavento crossing state (`Ci`, `Cj`, `Ck`).
    #[inline]
    pub const fn is_crossing(self) -> bool {
        matches!(self, CellState::Ci | CellState::Cj | CellState::Ck)
    }
}

// Per-neighbor 2-bit input encoding relative to the center cell:
// 0 = No signal / unrelated state
// 1 = Quiescent Ordinary wire pointing into center
// 2 = Excited Ordinary signal (OE*, C10/C11, or active crossing Ci/Cj/Ck) pointing into center
// 3 = Excited Special wire (SE*) pointing into center
const IN_NONE: u8 = 0;
const IN_ORD_QUIESCENT: u8 = 1;
const IN_ORD_EXCITED: u8 = 2;
const IN_SPEC_EXCITED: u8 = 3;

/// Computes the 2-bit directed signal code that a neighbor at `neighbor_dir` relative to the
/// center cell sends INTO the center cell.
///
/// - `neighbor_dir = 0 (Up)`: neighbor is above center, so it points into center if its output goes `Down`.
/// - `neighbor_dir = 1 (Down)`: neighbor is below center, so it points into center if its output goes `Up`.
/// - `neighbor_dir = 2 (Left)`: neighbor is left of center, so it points into center if its output goes `Right`.
/// - `neighbor_dir = 3 (Right)`: neighbor is right of center, so it points into center if its output goes `Left`.
const fn compute_neighbor_signal(neighbor_dir: usize, state: CellState) -> u8 {
    match neighbor_dir {
        // Neighbor is UP (points Down into center)
        0 => match state {
            CellState::OQD => IN_ORD_QUIESCENT,
            CellState::OED | CellState::C10 | CellState::C11 | CellState::Cj | CellState::Ck => {
                IN_ORD_EXCITED
            }
            CellState::SED => IN_SPEC_EXCITED,
            _ => IN_NONE,
        },
        // Neighbor is DOWN (points Up into center)
        1 => match state {
            CellState::OQU => IN_ORD_QUIESCENT,
            CellState::OEU | CellState::C10 | CellState::C11 | CellState::Cj | CellState::Ck => {
                IN_ORD_EXCITED
            }
            CellState::SEU => IN_SPEC_EXCITED,
            _ => IN_NONE,
        },
        // Neighbor is LEFT (points Right into center)
        2 => match state {
            CellState::OQR => IN_ORD_QUIESCENT,
            CellState::OER | CellState::C10 | CellState::C11 | CellState::Ci | CellState::Ck => {
                IN_ORD_EXCITED
            }
            CellState::SER => IN_SPEC_EXCITED,
            _ => IN_NONE,
        },
        // Neighbor is RIGHT (points Left into center)
        _ => match state {
            CellState::OQL => IN_ORD_QUIESCENT,
            CellState::OEL | CellState::C10 | CellState::C11 | CellState::Ci | CellState::Ck => {
                IN_ORD_EXCITED
            }
            CellState::SEL => IN_SPEC_EXCITED,
            _ => IN_NONE,
        },
    }
}

const fn build_neighbor_signal_lut() -> [[u8; NUM_PHYSICAL_STATES]; 4] {
    let mut table = [[0u8; NUM_PHYSICAL_STATES]; 4];
    let mut dir = 0;
    while dir < 4 {
        let mut s = 0;
        while s < NUM_PHYSICAL_STATES {
            let state = CellState::ALL[s];
            // Pre-shift by (dir * 2) so the 4 lookups can be bitwise-ORed directly into a u8 mask!
            table[dir][s] = compute_neighbor_signal(dir, state) << (dir * 2);
            s += 1;
        }
        dir += 1;
    }
    table
}

/// Pre-shifted neighbor excitation lookup table: `NEIGHBOR_SIGNAL_LUT[dir][state as usize]`.
pub static NEIGHBOR_SIGNAL_LUT: [[u8; NUM_PHYSICAL_STATES]; 4] = build_neighbor_signal_lut();

const fn compute_next_state(center: CellState, mask: u8) -> CellState {
    let up = mask & 0b11;
    let down = (mask >> 2) & 0b11;
    let left = (mask >> 4) & 0b11;
    let right = (mask >> 6) & 0b11;

    let any_spec_exc = up == IN_SPEC_EXCITED
        || down == IN_SPEC_EXCITED
        || left == IN_SPEC_EXCITED
        || right == IN_SPEC_EXCITED;
    let any_ord_exc = up == IN_ORD_EXCITED
        || down == IN_ORD_EXCITED
        || left == IN_ORD_EXCITED
        || right == IN_ORD_EXCITED;
    let any_exc = any_ord_exc || any_spec_exc;

    match center {
        // 1. Ground state U: sensitizes to S when hit by an incoming construction/excitation pulse
        CellState::U => {
            if any_exc {
                CellState::S
            } else {
                CellState::U
            }
        }

        // 2. Sensitized binary tree construction states (8 states)
        CellState::S => {
            if any_exc {
                CellState::S1
            } else {
                CellState::S0
            }
        }
        CellState::S0 => {
            if any_exc {
                CellState::S01
            } else {
                CellState::S00
            }
        }
        CellState::S1 => {
            if any_exc {
                CellState::S11
            } else {
                CellState::S10
            }
        }
        CellState::S00 => {
            if any_exc {
                CellState::OQR
            } else {
                CellState::S000
            }
        }
        CellState::S000 => {
            if any_exc {
                CellState::OQL
            } else {
                CellState::OQU
            }
        }
        CellState::S01 => {
            if any_exc {
                CellState::C00
            } else {
                CellState::OQD
            }
        }
        CellState::S10 => {
            if any_exc {
                CellState::SQL
            } else {
                CellState::SQR
            }
        }
        CellState::S11 => {
            if any_exc {
                CellState::SQD
            } else {
                CellState::SQU
            }
        }

        // 3. Ordinary Transmission Wires (reset to U if hit by Special wire)
        CellState::OQR | CellState::OER => {
            if any_spec_exc {
                CellState::U
            } else if up == IN_ORD_EXCITED || down == IN_ORD_EXCITED || left == IN_ORD_EXCITED {
                CellState::OER
            } else {
                CellState::OQR
            }
        }
        CellState::OQL | CellState::OEL => {
            if any_spec_exc {
                CellState::U
            } else if up == IN_ORD_EXCITED || down == IN_ORD_EXCITED || right == IN_ORD_EXCITED {
                CellState::OEL
            } else {
                CellState::OQL
            }
        }
        CellState::OQU | CellState::OEU => {
            if any_spec_exc {
                CellState::U
            } else if down == IN_ORD_EXCITED || left == IN_ORD_EXCITED || right == IN_ORD_EXCITED {
                CellState::OEU
            } else {
                CellState::OQU
            }
        }
        CellState::OQD | CellState::OED => {
            if any_spec_exc {
                CellState::U
            } else if up == IN_ORD_EXCITED || left == IN_ORD_EXCITED || right == IN_ORD_EXCITED {
                CellState::OED
            } else {
                CellState::OQD
            }
        }

        // 4. Special Transmission Wires (mutual destruction: reset to U if hit by Ordinary wire)
        CellState::SQR | CellState::SER => {
            if any_ord_exc {
                CellState::U
            } else if up == IN_SPEC_EXCITED || down == IN_SPEC_EXCITED || left == IN_SPEC_EXCITED {
                CellState::SER
            } else {
                CellState::SQR
            }
        }
        CellState::SQL | CellState::SEL => {
            if any_ord_exc {
                CellState::U
            } else if up == IN_SPEC_EXCITED || down == IN_SPEC_EXCITED || right == IN_SPEC_EXCITED {
                CellState::SEL
            } else {
                CellState::SQL
            }
        }
        CellState::SQU | CellState::SEU => {
            if any_ord_exc {
                CellState::U
            } else if down == IN_SPEC_EXCITED || left == IN_SPEC_EXCITED || right == IN_SPEC_EXCITED
            {
                CellState::SEU
            } else {
                CellState::SQU
            }
        }
        CellState::SQD | CellState::SED => {
            if any_ord_exc {
                CellState::U
            } else if up == IN_SPEC_EXCITED || left == IN_SPEC_EXCITED || right == IN_SPEC_EXCITED {
                CellState::SED
            } else {
                CellState::SQD
            }
        }

        // 5. Confluent Logic & Delay States (AND gate + 1-tick delay; reset to U if hit by Special wire)
        CellState::C00 | CellState::C10 | CellState::C01 | CellState::C11 => {
            if any_spec_exc {
                CellState::U
            } else {
                let any_ord_quiescent = up == IN_ORD_QUIESCENT
                    || down == IN_ORD_QUIESCENT
                    || left == IN_ORD_QUIESCENT
                    || right == IN_ORD_QUIESCENT;
                // AND gate satisfied when at least one ordinary input is excited and no connected ordinary input is quiescent
                let and_excited = any_ord_exc && !any_ord_quiescent;
                let next_becomes_now = matches!(center, CellState::C01 | CellState::C11);
                match (next_becomes_now, and_excited) {
                    (false, false) => CellState::C00,
                    (true, false) => CellState::C10,
                    (false, true) => CellState::C01,
                    (true, true) => CellState::C11,
                }
            }
        }

        // 6. Nobili–Pesavento Crossing Extension (Ci, Cj, Ck)
        CellState::Ci | CellState::Cj | CellState::Ck => {
            if any_spec_exc {
                CellState::U
            } else {
                let h_exc = left == IN_ORD_EXCITED || right == IN_ORD_EXCITED;
                let v_exc = up == IN_ORD_EXCITED || down == IN_ORD_EXCITED;
                match (h_exc, v_exc) {
                    (true, true) => CellState::Ck,
                    (true, false) => CellState::Ci,
                    (false, true) => CellState::Cj,
                    (false, false) => match center {
                        // 1-bit memory support: Ck steps down to Ci after simultaneous crossing
                        CellState::Ck => CellState::Ci,
                        other => other,
                    },
                }
            }
        }
    }
}

const fn build_transition_lut() -> [[CellState; 256]; NUM_PHYSICAL_STATES] {
    let mut lut = [[CellState::U; 256]; NUM_PHYSICAL_STATES];
    let mut s = 0;
    while s < NUM_PHYSICAL_STATES {
        let center = CellState::ALL[s];
        let mut mask = 0usize;
        while mask < 256 {
            lut[s][mask] = compute_next_state(center, mask as u8);
            mask += 1;
        }
        s += 1;
    }
    lut
}

/// Precomputed `32 x 256` physical state transition Lookup Table (`8 KB`).
pub static TRANSITION_LUT: [[CellState; 256]; NUM_PHYSICAL_STATES] = build_transition_lut();

/// Evaluates a single cell transition in `O(1)` using the precomputed `TRANSITION_LUT`.
#[inline]
pub fn evaluate_transition(
    center: CellState,
    up: CellState,
    down: CellState,
    left: CellState,
    right: CellState,
) -> CellState {
    let mask = NEIGHBOR_SIGNAL_LUT[0][up as usize]
        | NEIGHBOR_SIGNAL_LUT[1][down as usize]
        | NEIGHBOR_SIGNAL_LUT[2][left as usize]
        | NEIGHBOR_SIGNAL_LUT[3][right as usize];
    TRANSITION_LUT[center as usize][mask as usize]
}

/// Physical grid dimensions including the 1-cell `U` halo on all 4 sides.
pub const GRID_STRIDE: usize = GRID_INNER_WIDTH + 2;
pub const GRID_TOTAL_ROWS: usize = GRID_INNER_HEIGHT + 2;
pub const GRID_BUFFER_LEN: usize = GRID_STRIDE * GRID_TOTAL_ROWS;

/// Double-buffered 2D cellular automaton grid with a permanent 1-cell quiescent `U` halo,
/// `O(1)` front/back swap, and fast row-slice operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoubleBufferedGrid {
    front: Vec<CellState>,
    back: Vec<CellState>,
}

impl Default for DoubleBufferedGrid {
    fn default() -> Self {
        Self::new()
    }
}

impl DoubleBufferedGrid {
    /// Creates a new `DoubleBufferedGrid` initialized entirely to `CellState::U`.
    pub fn new() -> Self {
        Self {
            front: vec![CellState::U; GRID_BUFFER_LEN],
            back: vec![CellState::U; GRID_BUFFER_LEN],
        }
    }

    /// Interior width (excluding halo).
    #[inline]
    pub const fn width(&self) -> usize {
        GRID_INNER_WIDTH
    }

    /// Interior height (excluding halo).
    #[inline]
    pub const fn height(&self) -> usize {
        GRID_INNER_HEIGHT
    }

    #[inline]
    const fn index_of(x: usize, y: usize) -> usize {
        (y + 1) * GRID_STRIDE + (x + 1)
    }

    /// Reads the state at interior coordinate `(x, y)`. Out-of-bounds reads return `CellState::U`.
    #[inline]
    pub fn get(&self, x: usize, y: usize) -> CellState {
        if x < GRID_INNER_WIDTH && y < GRID_INNER_HEIGHT {
            self.front[Self::index_of(x, y)]
        } else {
            CellState::U
        }
    }

    /// Writes `state` at interior coordinate `(x, y)` in the active front buffer.
    #[inline]
    pub fn set(&mut self, x: usize, y: usize, state: CellState) -> bool {
        if x < GRID_INNER_WIDTH && y < GRID_INNER_HEIGHT {
            self.front[Self::index_of(x, y)] = state;
            true
        } else {
            false
        }
    }

    /// Copies an interior row slice from `y` (`len = GRID_INNER_WIDTH`).
    #[inline]
    pub fn row_slice(&self, y: usize) -> &[CellState] {
        assert!(y < GRID_INNER_HEIGHT, "row index out of bounds");
        let start = Self::index_of(0, y);
        &self.front[start..start + GRID_INNER_WIDTH]
    }

    /// Overwrites an interior row `y` using fast slice copy (`copy_from_slice`).
    #[inline]
    pub fn copy_row_from_slice(&mut self, y: usize, src: &[CellState]) {
        assert!(y < GRID_INNER_HEIGHT, "row index out of bounds");
        assert_eq!(src.len(), GRID_INNER_WIDTH, "row slice length mismatch");
        let start = Self::index_of(0, y);
        self.front[start..start + GRID_INNER_WIDTH].copy_from_slice(src);
    }

    /// Synchronizes the back buffer from the front buffer row-by-row using `copy_from_slice`.
    pub fn sync_back_from_front(&mut self) {
        for y in 0..GRID_TOTAL_ROWS {
            let row_start = y * GRID_STRIDE;
            let row_end = row_start + GRID_STRIDE;
            self.back[row_start..row_end].copy_from_slice(&self.front[row_start..row_end]);
        }
    }

    /// Resets a rectangular interior region `[x0..x0+w, y0..y0+h)` back to `CellState::U`.
    pub fn isolate_region_to_u(&mut self, x0: usize, y0: usize, w: usize, h: usize) -> usize {
        let mut cleared = 0usize;
        let x_end = (x0 + w).min(GRID_INNER_WIDTH);
        let y_end = (y0 + h).min(GRID_INNER_HEIGHT);
        for y in y0.min(GRID_INNER_HEIGHT)..y_end {
            for x in x0.min(GRID_INNER_WIDTH)..x_end {
                let idx = Self::index_of(x, y);
                if self.front[idx] != CellState::U {
                    self.front[idx] = CellState::U;
                    cleared += 1;
                }
            }
        }
        cleared
    }

    /// Returns true if all cells in `[x0..x0+w, y0..y0+h)` are quiescent (`CellState::U`).
    pub fn is_region_quiescent(&self, x0: usize, y0: usize, w: usize, h: usize) -> bool {
        if x0 + w > GRID_INNER_WIDTH || y0 + h > GRID_INNER_HEIGHT {
            return false;
        }
        for y in y0..(y0 + h) {
            for x in x0..(x0 + w) {
                if !self.get(x, y).is_quiescent() {
                    return false;
                }
            }
        }
        true
    }

    /// Counts all non-`U` cells currently on the interior grid.
    pub fn active_cell_count(&self) -> usize {
        let mut count = 0usize;
        for y in 0..GRID_INNER_HEIGHT {
            for &cell in self.row_slice(y) {
                if cell != CellState::U {
                    count += 1;
                }
            }
        }
        count
    }

    /// Computes a deterministic 64-bit FNV-1a fingerprint and 32-bit CRC32 of the interior grid.
    pub fn checksums(&self) -> (u32, u64) {
        let mut raw = Vec::with_capacity(GRID_INNER_WIDTH * GRID_INNER_HEIGHT);
        for y in 0..GRID_INNER_HEIGHT {
            for &cell in self.row_slice(y) {
                raw.push(cell as u8);
            }
        }
        (crc32(&raw), fnv1a64(&raw))
    }

    /// Exports the interior grid as a flat byte vector (`GRID_INNER_WIDTH * GRID_INNER_HEIGHT`).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(GRID_INNER_WIDTH * GRID_INNER_HEIGHT);
        for y in 0..GRID_INNER_HEIGHT {
            for &cell in self.row_slice(y) {
                out.push(cell as u8);
            }
        }
        out
    }

    /// Restores the interior grid from a flat byte slice, validating that every byte is a valid `CellState`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != GRID_INNER_WIDTH * GRID_INNER_HEIGHT {
            return Err("invalid grid byte length");
        }
        let mut grid = Self::new();
        for y in 0..GRID_INNER_HEIGHT {
            let row_offset = y * GRID_INNER_WIDTH;
            for x in 0..GRID_INNER_WIDTH {
                let state =
                    CellState::from_u8(bytes[row_offset + x]).ok_or("invalid cell state byte")?;
                grid.set(x, y, state);
            }
        }
        Ok(grid)
    }

    /// Advances the physical grid by 1 tick using `TRANSITION_LUT`, enforcing `quota`
    /// maximum state changes, and swaps `front` and `back` in `O(1)`.
    pub fn step_with_quota(&mut self, quota: usize) -> (usize, bool) {
        let mut transitions = 0usize;
        let mut quota_exceeded = false;

        for y in 1..=GRID_INNER_HEIGHT {
            let row_base = y * GRID_STRIDE;
            // Start by copying current row slice into back buffer in case quota is reached mid-row
            self.back[row_base + 1..row_base + 1 + GRID_INNER_WIDTH]
                .copy_from_slice(&self.front[row_base + 1..row_base + 1 + GRID_INNER_WIDTH]);

            if quota_exceeded {
                continue;
            }

            for x in 1..=GRID_INNER_WIDTH {
                let idx = row_base + x;
                let center = self.front[idx];
                let up = self.front[idx - GRID_STRIDE];
                let down = self.front[idx + GRID_STRIDE];
                let left = self.front[idx - 1];
                let right = self.front[idx + 1];

                let next = evaluate_transition(center, up, down, left, right);
                if next != center {
                    if transitions >= quota {
                        quota_exceeded = true;
                        break;
                    }
                    self.back[idx] = next;
                    transitions += 1;
                } else {
                    self.back[idx] = center;
                }
            }
        }

        // O(1) swap of front and back buffers; 1-cell halo remains CellState::U in both buffers.
        std::mem::swap(&mut self.front, &mut self.back);
        (transitions, quota_exceeded)
    }
}

/// Result of a single physical kernel tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TickReport {
    pub tick: u64,
    pub transitions: usize,
    pub quota_exceeded: bool,
    pub cycle_period: Option<usize>,
    pub grid_crc32: u32,
    pub grid_fnv1a64: u64,
}

/// Physical Cellular Automaton Kernel wrapping `DoubleBufferedGrid`, transition quota,
/// and 64-entry `CycleDetector`.
#[derive(Clone, Debug)]
pub struct PhysicalKernel {
    pub grid: DoubleBufferedGrid,
    pub cycle_detector: CycleDetector,
    pub tick: u64,
    pub transition_quota: usize,
    pub total_transitions: u64,
}

impl Default for PhysicalKernel {
    fn default() -> Self {
        Self::new()
    }
}

impl PhysicalKernel {
    /// Creates a new `PhysicalKernel` with default `MAX_TRANSITIONS_PER_TICK` quota.
    pub fn new() -> Self {
        Self {
            grid: DoubleBufferedGrid::new(),
            cycle_detector: CycleDetector::new(),
            tick: 0,
            transition_quota: MAX_TRANSITIONS_PER_TICK,
            total_transitions: 0,
        }
    }

    /// Executes one synchronous cellular automaton tick, enforcing transition quota and cycle detection.
    pub fn step(&mut self) -> TickReport {
        let (transitions, quota_exceeded) = self.grid.step_with_quota(self.transition_quota);
        self.tick = self.tick.saturating_add(1);
        self.total_transitions = self.total_transitions.saturating_add(transitions as u64);
        let (grid_crc32, grid_fnv1a64) = self.grid.checksums();
        let cycle_period = self.cycle_detector.observe(grid_fnv1a64);
        TickReport {
            tick: self.tick,
            transitions,
            quota_exceeded,
            cycle_period,
            grid_crc32,
            grid_fnv1a64,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_32_states_roundtrip() {
        assert_eq!(CellState::ALL.len(), 32);
        for (i, &state) in CellState::ALL.iter().enumerate() {
            assert_eq!(state as usize, i);
            assert_eq!(CellState::from_u8(i as u8), Some(state));
        }
        assert_eq!(CellState::from_u8(32), None);
    }

    #[test]
    fn test_sensitized_construction_binary_tree_from_u() {
        // Verify that every sensitized target leaf is reachable from U via 0/1 pulse sequences:
        // U --(1)--> S
        let s = evaluate_transition(
            CellState::U,
            CellState::U,
            CellState::U,
            CellState::OER,
            CellState::U,
        );
        assert_eq!(s, CellState::S);

        // S --(0)--> S0 --(0)--> S00 --(0)--> S000 --(0)--> OQU
        let s0 = evaluate_transition(s, CellState::U, CellState::U, CellState::OQR, CellState::U);
        assert_eq!(s0, CellState::S0);
        let s00 = evaluate_transition(s0, CellState::U, CellState::U, CellState::OQR, CellState::U);
        assert_eq!(s00, CellState::S00);
        let s000 = evaluate_transition(
            s00,
            CellState::U,
            CellState::U,
            CellState::OQR,
            CellState::U,
        );
        assert_eq!(s000, CellState::S000);
        let oqu = evaluate_transition(
            s000,
            CellState::U,
            CellState::U,
            CellState::OQR,
            CellState::U,
        );
        assert_eq!(oqu, CellState::OQU);

        // S11 --(1)--> SQD
        let s1 = evaluate_transition(
            CellState::S,
            CellState::U,
            CellState::U,
            CellState::OER,
            CellState::U,
        );
        let s11 = evaluate_transition(s1, CellState::U, CellState::U, CellState::OER, CellState::U);
        let sqd = evaluate_transition(
            s11,
            CellState::U,
            CellState::U,
            CellState::OER,
            CellState::U,
        );
        assert_eq!(sqd, CellState::SQD);
    }

    #[test]
    fn test_ordinary_and_special_mutual_destruction() {
        // Ordinary wire hit by excited Special wire resets to U
        let next_o = evaluate_transition(
            CellState::OQR,
            CellState::SED,
            CellState::U,
            CellState::U,
            CellState::U,
        );
        assert_eq!(next_o, CellState::U);

        // Special wire hit by excited Ordinary wire resets to U
        let next_s = evaluate_transition(
            CellState::SQR,
            CellState::OED,
            CellState::U,
            CellState::U,
            CellState::U,
        );
        assert_eq!(next_s, CellState::U);

        // Confluent state hit by excited Special wire resets to U
        let next_c = evaluate_transition(
            CellState::C11,
            CellState::SED,
            CellState::U,
            CellState::U,
            CellState::U,
        );
        assert_eq!(next_c, CellState::U);
    }

    #[test]
    fn test_confluent_and_gate_and_delay() {
        // Two ordinary wires pointing into C00: Left (OER = excited) and Up (OQD = quiescent)
        // Because one input is quiescent, AND gate must NOT fire -> stays C00
        let c_blocked = evaluate_transition(
            CellState::C00,
            CellState::OQD,
            CellState::U,
            CellState::OER,
            CellState::U,
        );
        assert_eq!(c_blocked, CellState::C00);

        // Now BOTH Left (OER) and Up (OED) are excited -> transitions to C01 (excited next tick)
        let c_armed = evaluate_transition(
            CellState::C00,
            CellState::OED,
            CellState::U,
            CellState::OER,
            CellState::U,
        );
        assert_eq!(c_armed, CellState::C01);

        // Next tick with quiescent inputs: C01 becomes C10 (excited now, quiescent next tick)
        let c_firing = evaluate_transition(
            c_armed,
            CellState::OQD,
            CellState::U,
            CellState::OQR,
            CellState::U,
        );
        assert_eq!(c_firing, CellState::C10);
    }

    #[test]
    fn test_nobili_pesavento_orthogonal_crossing() {
        let mut kernel = PhysicalKernel::new();
        // Place crossing organ at (5, 5), driven from Left (4, 5)=OER and Up (5, 4)=OED,
        // with outputs Right (6, 5)=OQR and Down (5, 6)=OQD.
        kernel.grid.set(4, 5, CellState::OER);
        kernel.grid.set(5, 4, CellState::OED);
        kernel.grid.set(5, 5, CellState::Ci);
        kernel.grid.set(6, 5, CellState::OQR);
        kernel.grid.set(5, 6, CellState::OQD);

        // Tick 1: (5, 5) sees both horizontal and vertical excitation -> becomes Ck!
        kernel.step();
        assert_eq!(kernel.grid.get(5, 5), CellState::Ck);

        // Tick 2: Ck excites both Right (6, 5)->OER and Down (5, 6)->OED simultaneously without collision,
        // and Ck steps down to Ci (1-bit memory support).
        kernel.step();
        assert_eq!(kernel.grid.get(6, 5), CellState::OER);
        assert_eq!(kernel.grid.get(5, 6), CellState::OED);
        assert_eq!(kernel.grid.get(5, 5), CellState::Ci);
    }

    #[test]
    fn test_double_buffered_grid_quota_and_halo() {
        let mut kernel = PhysicalKernel::new();
        kernel.transition_quota = 2;
        for i in 0..5 {
            kernel.grid.set(i * 2, 0, CellState::OER);
        }
        let report = kernel.step();
        assert_eq!(report.transitions, 2);
        assert!(report.quota_exceeded);
    }
}
