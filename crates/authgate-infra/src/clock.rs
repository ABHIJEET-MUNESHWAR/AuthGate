//! The production wall clock.

use chrono::{DateTime, Utc};

use authgate_core::ports::WallClock;

/// A [`WallClock`] backed by the system clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemWallClock;

impl WallClock for SystemWallClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn now_is_monotonicish() {
        let a = SystemWallClock.now();
        let b = SystemWallClock.now();
        assert!(b >= a);
    }
}
