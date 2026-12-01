//! Compile-time tier configuration: atomic 7-cell teams (`MAX_NODES = 7`) and horizontal multi-team sharding (`DEFAULT_TEAM_COUNT`).

#[cfg(all(feature = "pod", feature = "solo"))]
compile_error!("Features `pod` and `solo` are mutually exclusive. Use `--no-default-features --features solo`.");

#[cfg(all(feature = "pod", feature = "indie"))]
compile_error!("Features `pod` and `indie` are mutually exclusive. Use `--no-default-features --features indie`.");

#[cfg(all(feature = "pod", feature = "enterprise"))]
compile_error!("Features `pod` and `enterprise` are mutually exclusive. Use `--no-default-features --features enterprise`.");

#[cfg(all(feature = "pod", feature = "pro"))]
compile_error!(
    "Features `pod` and `pro` are mutually exclusive. Use `--no-default-features --features pro`."
);

#[cfg(all(feature = "solo", feature = "indie"))]
compile_error!("Features `solo` and `indie` are mutually exclusive.");

#[cfg(all(feature = "solo", feature = "pro"))]
compile_error!("Features `solo` and `pro` are mutually exclusive.");

#[cfg(all(feature = "solo", feature = "enterprise"))]
compile_error!("Features `solo` and `enterprise` are mutually exclusive.");

#[cfg(all(feature = "indie", feature = "pro"))]
compile_error!("Features `indie` and `pro` are mutually exclusive.");

#[cfg(all(feature = "indie", feature = "enterprise"))]
compile_error!("Features `indie` and `enterprise` are mutually exclusive.");

#[cfg(all(feature = "pro", feature = "enterprise"))]
compile_error!("Features `pro` and `enterprise` are mutually exclusive.");

#[cfg(not(any(
    feature = "pod",
    feature = "solo",
    feature = "indie",
    feature = "pro",
    feature = "enterprise"
)))]
compile_error!(
    "One scale feature (`pod`, `solo`, `indie`, `pro`, or `enterprise`) must be enabled."
);

/// Number of specialized living units in one atomic cluster.
pub const ATOMIC_CLUSTER_SIZE: usize = 7;

/// Every individual `LivingTeam` is strictly locked to 7 cells (`ATOMIC_CLUSTER_SIZE`).
pub const MAX_NODES: usize = ATOMIC_CLUSTER_SIZE;

/// Maximum distinct learned payload/tool signatures (`u64` FNV-1a) tracked per 7-cell `TeamShard`
/// before Sticky Capacity-Aware Overflow Routing spills new patterns to the next available team
/// (human working memory 7±2 upper bound, keeping the 16-bucket `ProbabilityNet` under 57% load).
pub const TEAM_CAPACITY_LIMIT: usize = 9;

#[cfg(feature = "pod")]
pub const DEFAULT_TEAM_COUNT: usize = 1;

#[cfg(feature = "solo")]
pub const DEFAULT_TEAM_COUNT: usize = 10;

#[cfg(feature = "indie")]
pub const DEFAULT_TEAM_COUNT: usize = 71;

#[cfg(feature = "pro")]
pub const DEFAULT_TEAM_COUNT: usize = 100;

#[cfg(feature = "enterprise")]
pub const DEFAULT_TEAM_COUNT: usize = 714;

/// Total cells across all sharded 7-cell teams in the active scale preset.
pub const DEFAULT_TOTAL_CELLS: usize = DEFAULT_TEAM_COUNT * MAX_NODES;

#[cfg(feature = "pod")]
pub const TIER_NAME: &str = "pod";

#[cfg(feature = "solo")]
pub const TIER_NAME: &str = "solo";

#[cfg(feature = "indie")]
pub const TIER_NAME: &str = "indie";

#[cfg(feature = "pro")]
pub const TIER_NAME: &str = "pro";

#[cfg(feature = "enterprise")]
pub const TIER_NAME: &str = "enterprise";

/// Physical grid interior width (excluding 1-cell halo on left and right).
pub const GRID_INNER_WIDTH: usize = 64;

/// Physical grid interior height (excluding 1-cell halo on top and bottom).
pub const GRID_INNER_HEIGHT: usize = 64;

/// Maximum state transitions allowed per tick in a single 7-cell team's physical grid.
pub const MAX_TRANSITIONS_PER_TICK: usize = MAX_NODES * 512;

/// Clamps `requested` team count into `1..=DEFAULT_TEAM_COUNT` for the compiled tier feature.
#[inline]
pub const fn clamp_team_count(requested: usize) -> usize {
    if requested < 1 {
        1
    } else if requested > DEFAULT_TEAM_COUNT {
        DEFAULT_TEAM_COUNT
    } else {
        requested
    }
}

/// Validates a requested `--teams <N>` count against the compiled tier's `DEFAULT_TEAM_COUNT` ceiling.
pub fn validate_team_count(requested: usize) -> Result<usize, String> {
    if requested < 1 {
        return Err(format!(
            "--teams must be >= 1 (got {}, tier `{}` allows 1..={})",
            requested, TIER_NAME, DEFAULT_TEAM_COUNT
        ));
    }
    if requested > DEFAULT_TEAM_COUNT {
        return Err(format!(
            "--teams {} exceeds compiled `{}` ceiling (max {})",
            requested, TIER_NAME, DEFAULT_TEAM_COUNT
        ));
    }
    Ok(requested)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tier_constants() {
        let max_nodes = std::hint::black_box(MAX_NODES);
        let cluster_size = std::hint::black_box(ATOMIC_CLUSTER_SIZE);
        let team_count = std::hint::black_box(DEFAULT_TEAM_COUNT);
        let total_cells = std::hint::black_box(DEFAULT_TOTAL_CELLS);
        let tier_name = std::hint::black_box(TIER_NAME);
        assert_eq!(max_nodes, 7);
        assert_eq!(cluster_size, 7);
        assert_eq!(std::hint::black_box(TEAM_CAPACITY_LIMIT), 9);
        assert!(
            team_count == 1
                || team_count == 10
                || team_count == 71
                || team_count == 100
                || team_count == 714
        );
        assert_eq!(total_cells, team_count * 7);
        assert!(!tier_name.is_empty());
        assert_eq!(MAX_TRANSITIONS_PER_TICK, 7 * 512);
    }

    #[test]
    fn test_tier_team_ceiling_enforcement() {
        assert_eq!(clamp_team_count(0), 1);
        assert_eq!(clamp_team_count(1), 1);
        assert_eq!(clamp_team_count(714), DEFAULT_TEAM_COUNT);
        assert_eq!(clamp_team_count(usize::MAX), DEFAULT_TEAM_COUNT);

        assert!(validate_team_count(0).is_err());
        assert_eq!(validate_team_count(1), Ok(1));
        assert_eq!(
            validate_team_count(DEFAULT_TEAM_COUNT),
            Ok(DEFAULT_TEAM_COUNT)
        );
        assert!(validate_team_count(DEFAULT_TEAM_COUNT + 1).is_err());
        assert!(validate_team_count(10_000).is_err());
    }
}
