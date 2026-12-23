//! The guest's wall clock, which only the host can correct after a memory restore (ADR 0185).
use std::time::Duration;

/// The times a host may give a guest, 2025 to 2100: a host whose own clock is lost gives none.
pub fn wall_clock_supported(since_epoch: Duration) -> bool {
    (1_735_689_600..=4_102_444_800).contains(&since_epoch.as_secs())
}
