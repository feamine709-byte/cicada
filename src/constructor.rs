//! Part 1: Von Neumann Foundational Equation `(A + B + C) + φ`
//! - `A` (Universal Constructor): Builds any structure inside the 2D grid from instructions.
//! - `B` (Copier): Copies the description tape `φ` verbatim without interpreting it.
//! - `C` (Control Unit): Coordinates `A` builds -> `B` copies `φ` -> separates and activates child.
//! - `φ` (Description Tape): A single 5-unit tape read twice (once interpreted by `A`, once copied by `B`).

use crate::diagnostics::{crc32, fnv1a64};
use crate::grid::{CellState, DoubleBufferedGrid};

/// Number of structural sub-units encoded in a standard `DescriptionTape` (`φ`).
pub const TAPE_UNIT_COUNT: usize = 5;

/// A single cell placement instruction within a `DescriptionTape` unit segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TapeCellOp {
    pub dx: u8,
    pub dy: u8,
    pub state: CellState,
}

/// One of the 5 structural unit segments inside a `DescriptionTape` (`φ`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TapeUnitSegment {
    pub unit_index: u8,
    pub ops: Vec<TapeCellOp>,
}

/// `φ` (Description Tape): A 5-unit genetic description tape read twice:
/// 1. By `A` (`UniversalConstructor`) as build instructions on the 2D grid.
/// 2. By `B` (`TapeCopier`) as raw uninterpreted data copied to the offspring/repaired unit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DescriptionTape {
    pub tape_id: u32,
    pub role_tag: u8,
    pub width: u8,
    pub height: u8,
    pub segments: [TapeUnitSegment; TAPE_UNIT_COUNT],
    pub expected_crc32: u32,
    pub expected_fnv1a64: u64,
}

impl DescriptionTape {
    /// Creates a standard 5-unit `DescriptionTape` (`φ`) for a given `tape_id` and `role_tag` (`0..7`),
    /// laying out a 5-part physical circuit (`A` constructor head, `B` copier wire, `C` confluent control,
    /// `Crossing` bridge, and `Boundary` special wire guard) within an `8 x 4` footprint.
    pub fn new_canonical(tape_id: u32, role_tag: u8) -> Self {
        let seg0 = TapeUnitSegment {
            unit_index: 0,
            ops: vec![
                TapeCellOp {
                    dx: 0,
                    dy: 0,
                    state: CellState::OQR,
                },
                TapeCellOp {
                    dx: 1,
                    dy: 0,
                    state: CellState::OQR,
                },
            ],
        };
        let seg1 = TapeUnitSegment {
            unit_index: 1,
            ops: vec![
                TapeCellOp {
                    dx: 2,
                    dy: 0,
                    state: CellState::C00,
                },
                TapeCellOp {
                    dx: 3,
                    dy: 0,
                    state: CellState::OQD,
                },
            ],
        };
        let seg2 = TapeUnitSegment {
            unit_index: 2,
            ops: vec![
                TapeCellOp {
                    dx: 3,
                    dy: 1,
                    state: CellState::Ci,
                },
                TapeCellOp {
                    dx: 4,
                    dy: 1,
                    state: CellState::OQR,
                },
            ],
        };
        let seg3 = TapeUnitSegment {
            unit_index: 3,
            ops: vec![
                TapeCellOp {
                    dx: 2,
                    dy: 1,
                    state: CellState::OQL,
                },
                TapeCellOp {
                    dx: 1,
                    dy: 1,
                    state: CellState::OQU,
                },
            ],
        };
        // Role-modulated 5th unit segment (quiescent special wire orientation depends on role_tag)
        let role_special = match role_tag % 4 {
            0 => CellState::SQR,
            1 => CellState::SQL,
            2 => CellState::SQU,
            _ => CellState::SQD,
        };
        let seg4 = TapeUnitSegment {
            unit_index: 4,
            ops: vec![
                TapeCellOp {
                    dx: 5,
                    dy: 0,
                    state: role_special,
                },
                TapeCellOp {
                    dx: 5,
                    dy: 1,
                    state: CellState::C00,
                },
            ],
        };

        let mut tape = Self {
            tape_id,
            role_tag,
            width: 6,
            height: 2,
            segments: [seg0, seg1, seg2, seg3, seg4],
            expected_crc32: 0,
            expected_fnv1a64: 0,
        };
        tape.recompute_checksums();
        tape
    }

    /// Serializes the raw payload of `φ` (excluding the stored checksum fields) for `B` (`TapeCopier`)
    /// and integrity hashing.
    pub fn raw_payload_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&self.tape_id.to_le_bytes());
        buf.push(self.role_tag);
        buf.push(self.width);
        buf.push(self.height);
        buf.push(TAPE_UNIT_COUNT as u8);
        for seg in &self.segments {
            buf.push(seg.unit_index);
            buf.extend_from_slice(&(seg.ops.len() as u16).to_le_bytes());
            for op in &seg.ops {
                buf.push(op.dx);
                buf.push(op.dy);
                buf.push(op.state as u8);
            }
        }
        buf
    }

    /// Recomputes and stores `expected_crc32` and `expected_fnv1a64`.
    pub fn recompute_checksums(&mut self) {
        let raw = self.raw_payload_bytes();
        self.expected_crc32 = crc32(&raw);
        self.expected_fnv1a64 = fnv1a64(&raw);
    }

    /// Verifies both `CRC32` and `FNV-1a` integrity of the `DescriptionTape` (`φ`)
    /// and ensures all 5 unit segments are structurally valid and quiescent.
    pub fn verify_integrity(&self) -> bool {
        let raw = self.raw_payload_bytes();
        if crc32(&raw) != self.expected_crc32 || fnv1a64(&raw) != self.expected_fnv1a64 {
            return false;
        }
        for (idx, seg) in self.segments.iter().enumerate() {
            if seg.unit_index as usize != idx || seg.ops.is_empty() {
                return false;
            }
            for op in &seg.ops {
                if op.dx >= self.width || op.dy >= self.height {
                    return false;
                }
                // Constructed resting states must be quiescent or valid crossing junction
                if !(op.state.is_quiescent() || op.state.is_crossing()) {
                    return false;
                }
            }
        }
        true
    }

    /// Serializes the full `DescriptionTape` (including `expected_crc32` and `expected_fnv1a64`) into bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.raw_payload_bytes();
        out.extend_from_slice(&self.expected_crc32.to_le_bytes());
        out.extend_from_slice(&self.expected_fnv1a64.to_le_bytes());
        out
    }

    /// Deserializes a `DescriptionTape` from bytes and verifies its `CRC32` + `FNV-1a`.
    pub fn from_bytes(data: &[u8]) -> Result<(Self, usize), &'static str> {
        if data.len() < 8 {
            return Err("tape buffer too short");
        }
        let mut pos = 0usize;
        let tape_id = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let role_tag = data[4];
        let width = data[5];
        let height = data[6];
        let seg_count = data[7] as usize;
        pos += 8;

        if seg_count != TAPE_UNIT_COUNT {
            return Err("invalid 5-unit tape segment count");
        }

        let mut segments_vec = Vec::with_capacity(TAPE_UNIT_COUNT);
        for _ in 0..TAPE_UNIT_COUNT {
            if pos + 3 > data.len() {
                return Err("truncated tape segment header");
            }
            let unit_index = data[pos];
            let ops_len = u16::from_le_bytes([data[pos + 1], data[pos + 2]]) as usize;
            pos += 3;
            if pos + ops_len * 3 > data.len() {
                return Err("truncated tape segment ops");
            }
            let mut ops = Vec::with_capacity(ops_len);
            for _ in 0..ops_len {
                let dx = data[pos];
                let dy = data[pos + 1];
                let state = CellState::from_u8(data[pos + 2]).ok_or("invalid tape cell state")?;
                pos += 3;
                ops.push(TapeCellOp { dx, dy, state });
            }
            segments_vec.push(TapeUnitSegment { unit_index, ops });
        }

        if pos + 12 > data.len() {
            return Err("truncated tape checksum trailer");
        }
        let expected_crc32 =
            u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        pos += 4;
        let expected_fnv1a64 = u64::from_le_bytes([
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

        let segments: [TapeUnitSegment; TAPE_UNIT_COUNT] = segments_vec
            .try_into()
            .map_err(|_| "failed to assemble 5-unit tape")?;

        let tape = Self {
            tape_id,
            role_tag,
            width,
            height,
            segments,
            expected_crc32,
            expected_fnv1a64,
        };
        if !tape.verify_integrity() {
            return Err("tape checksum or quiescent integrity check failed");
        }
        Ok((tape, pos))
    }
}

/// `A` (Universal Constructor): Interprets `φ` as build instructions to construct the target
/// structure inside `DoubleBufferedGrid` after verifying `CRC32` and regional quiescence.
pub struct UniversalConstructorA;

impl UniversalConstructorA {
    /// Pass 1 over `φ`: Interprets the 5 segments of `tape` and constructs the cell structure
    /// at `(origin_x, origin_y)` inside `grid`.
    pub fn build_structure(
        grid: &mut DoubleBufferedGrid,
        tape: &DescriptionTape,
        origin_x: usize,
        origin_y: usize,
    ) -> Result<usize, &'static str> {
        if !tape.verify_integrity() {
            return Err(
                "UniversalConstructorA rejected corrupted DescriptionTape (CRC32/FNV-1a mismatch)",
            );
        }
        let w = tape.width as usize;
        let h = tape.height as usize;
        if !grid.is_region_quiescent(origin_x, origin_y, w, h) {
            return Err(
                "UniversalConstructorA requires quiescent target region before construction",
            );
        }

        let mut cells_written = 0usize;
        for seg in &tape.segments {
            for op in &seg.ops {
                let x = origin_x + (op.dx as usize);
                let y = origin_y + (op.dy as usize);
                if !grid.set(x, y, op.state) {
                    return Err("UniversalConstructorA target coordinate out of bounds");
                }
                cells_written += 1;
            }
        }
        Ok(cells_written)
    }
}

/// `B` (Copier): Copies the description tape `φ` verbatim as uninterpreted raw data.
pub struct TapeCopierB;

impl TapeCopierB {
    /// Pass 2 over `φ`: Copies `tape` verbatim via its raw byte representation without
    /// interpreting the internal build instructions, then verifies the copy's `CRC32`.
    pub fn copy_verbatim(tape: &DescriptionTape) -> Result<DescriptionTape, &'static str> {
        let raw_bytes = tape.to_bytes();
        let (copied, consumed) = DescriptionTape::from_bytes(&raw_bytes)?;
        if consumed != raw_bytes.len() {
            return Err("TapeCopierB byte length mismatch");
        }
        Ok(copied)
    }
}

/// Phase of `C` (`ControlUnit`) coordinating `(A + B + C) + φ`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlPhase {
    Idle,
    BuildingWithA,
    CopyingWithB,
    SeparatingAndActivating,
    Completed,
}

/// Output of a completed `(A + B + C) + φ` reproduction/repair cycle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReproductionOutcome {
    pub cells_constructed_by_a: usize,
    pub child_tape_from_b: DescriptionTape,
    pub final_phase_c: ControlPhase,
    pub child_activated: bool,
}

/// `C` (Control Unit): Coordinates the sequence:
/// `A` builds -> `B` copies `φ` -> separates and activates the child.
#[derive(Clone, Debug)]
pub struct ControlUnitC {
    pub phase: ControlPhase,
    pub completed_cycles: u64,
}

impl Default for ControlUnitC {
    fn default() -> Self {
        Self::new()
    }
}

impl ControlUnitC {
    pub const fn new() -> Self {
        Self {
            phase: ControlPhase::Idle,
            completed_cycles: 0,
        }
    }

    /// Executes the full Von Neumann `(A + B + C) + φ` sequence at `(origin_x, origin_y)`.
    pub fn execute_von_neumann_cycle(
        &mut self,
        grid: &mut DoubleBufferedGrid,
        phi: &DescriptionTape,
        origin_x: usize,
        origin_y: usize,
    ) -> Result<ReproductionOutcome, &'static str> {
        // Step 1: C triggers A (Universal Constructor) to read φ as build instructions
        self.phase = ControlPhase::BuildingWithA;
        let cells_constructed_by_a =
            UniversalConstructorA::build_structure(grid, phi, origin_x, origin_y)?;

        // Step 2: C triggers B (Copier) to read φ a second time as uninterpreted raw data
        self.phase = ControlPhase::CopyingWithB;
        let child_tape_from_b = TapeCopierB::copy_verbatim(phi)?;

        // Step 3: C separates and activates the child structure (injects initial excitation OER at origin)
        self.phase = ControlPhase::SeparatingAndActivating;
        let activated = grid.set(origin_x, origin_y, CellState::OER);
        if !activated {
            return Err("ControlUnitC failed to activate child at origin");
        }

        self.phase = ControlPhase::Completed;
        self.completed_cycles = self.completed_cycles.saturating_add(1);

        Ok(ReproductionOutcome {
            cells_constructed_by_a,
            child_tape_from_b,
            final_phase_c: self.phase,
            child_activated: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_5_unit_description_tape_integrity_and_tamper_detection() {
        let mut tape = DescriptionTape::new_canonical(1, 0);
        assert_eq!(tape.segments.len(), 5);
        assert!(tape.verify_integrity());

        let bytes = tape.to_bytes();
        let (decoded, used) = DescriptionTape::from_bytes(&bytes).expect("valid tape decode");
        assert_eq!(used, bytes.len());
        assert_eq!(decoded, tape);

        // Corrupt a single state inside segment 2 without updating CRC32
        tape.segments[2].ops[0].state = CellState::OER;
        assert!(!tape.verify_integrity());
    }

    #[test]
    fn test_von_neumann_equation_a_b_c_plus_phi() {
        let mut grid = DoubleBufferedGrid::new();
        let phi = DescriptionTape::new_canonical(7, 2);
        let mut control_c = ControlUnitC::new();

        let outcome = control_c
            .execute_von_neumann_cycle(&mut grid, &phi, 4, 4)
            .expect("Von Neumann cycle should succeed on quiescent region");

        assert_eq!(outcome.cells_constructed_by_a, 10);
        assert_eq!(outcome.child_tape_from_b, phi);
        assert_eq!(outcome.final_phase_c, ControlPhase::Completed);
        assert!(outcome.child_activated);
        assert_eq!(grid.get(4, 4), CellState::OER);
    }

    #[test]
    fn test_constructor_rejects_non_quiescent_region() {
        let mut grid = DoubleBufferedGrid::new();
        grid.set(5, 4, CellState::OER); // Excited (non-quiescent) cell inside target footprint
        let phi = DescriptionTape::new_canonical(1, 0);
        let mut control_c = ControlUnitC::new();

        let res = control_c.execute_von_neumann_cycle(&mut grid, &phi, 4, 4);
        assert!(res.is_err());
    }
}
