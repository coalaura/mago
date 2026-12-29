//! Keep XNU on the instruction counter through USB enumeration. Once the
//! restore mux is serving the supervisor, converge on elapsed host time.
//! Do not step the counter or rebase any outstanding guest deadlines.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Clock {
    Virtual,
    AwaitMux,
    Host,
    Slew { host: u64, guest: u64 },
}

impl Clock {
    pub fn new(install: bool, wall: bool) -> Self {
        match (install, wall) {
            (_, true) => Self::Host,
            (true, false) => Self::AwaitMux,
            _ => Self::Virtual,
        }
    }

    pub fn virtual_time(self) -> bool {
        matches!(self, Self::Virtual | Self::AwaitMux)
    }

    // At most one extra or withheld tick per eight host ticks. Both
    // directions advance monotonically and meet the host without overshoot.
    pub fn ticks(self, now: u64) -> u64 {
        let Self::Slew { host, guest } = self else {
            return now;
        };
        let correction = now.saturating_sub(host) / 8;
        let remaining = guest.abs_diff(host).saturating_sub(correction);
        if guest > host {
            now.saturating_add(remaining)
        } else {
            now.saturating_sub(remaining)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_only_and_explicit_override() {
        assert_eq!(Clock::new(false, false), Clock::Virtual);
        assert_eq!(Clock::new(true, false), Clock::AwaitMux);
        for install in [false, true] {
            assert_eq!(Clock::new(install, true), Clock::Host);
        }
    }

    #[test]
    fn transition_is_continuous_in_both_directions() {
        for guest in [0, 40, 100, 161] {
            let clock = Clock::Slew { host: 100, guest };
            let mut last = clock.ticks(100);
            assert_eq!(last, guest);
            for now in 101..=1100 {
                let t = clock.ticks(now);
                assert!((last..=last + 2).contains(&t));
                assert_eq!(
                    t.abs_diff(now),
                    guest.abs_diff(100).saturating_sub((now - 100) / 8)
                );
                last = t;
            }
            assert_eq!(last, 1100);
        }
    }

    #[test]
    fn tss40b_lead_at_mux_would_be_gone_before_provisioning() {
        let ms = 24_000;
        let clock = Clock::Slew {
            host: 35_011 * ms,
            guest: 90_527 * ms,
        };
        assert_eq!(clock.ticks(2_665_299 * ms), 2_665_299 * ms);
    }
}
