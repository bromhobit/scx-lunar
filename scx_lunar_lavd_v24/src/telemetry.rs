#[cfg(test)]
pub const WAIT_LIMITS_NS: [u64; 8] = [
    50_000, 100_000, 250_000, 500_000, 1_000_000, 2_000_000, 4_000_000, 16_000_000,
];

#[cfg(test)]
pub fn wait_bucket(wait_ns: u64) -> usize {
    WAIT_LIMITS_NS
        .iter()
        .position(|limit| wait_ns < *limit)
        .unwrap_or(8)
}

pub fn aggregate_per_cpu(values: &[u64]) -> u64 {
    values.iter().copied().fold(0, u64::saturating_add)
}

pub fn percpu_stride(value_size: usize) -> usize {
    value_size.saturating_add(7) & !7
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
#[cfg(test)]
pub enum RouteTag {
    Exact = 0,
    Cluster = 1,
    Global = 2,
    FastDirect = 3,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg(test)]
pub struct PendingWait {
    pub timestamp_ns: Option<u64>,
    pub route: Option<RouteTag>,
}

#[cfg(test)]
impl PendingWait {
    pub fn begin(&mut self, timestamp_ns: u64, route: RouteTag) {
        self.timestamp_ns = Some(timestamp_ns);
        self.route = Some(route);
    }

    pub fn cancel(&mut self) {
        *self = Self::default();
    }

    /// sched_ext ops.dequeue() also runs on regular custom-DSQ dispatch; that
    /// transition is not cancellation and must retain the timestamp.
    pub fn dispatched_to_local(&mut self) {}

    /// Consume exactly one valid enqueue/select-to-running sample.
    pub fn running(&mut self, now_ns: u64) -> Option<(RouteTag, u64)> {
        let pending = *self;
        self.cancel();
        Some((pending.route?, now_ns.checked_sub(pending.timestamp_ns?)?))
    }
}

pub fn histogram_delta(current: &[u64; 9], previous: &[u64; 9]) -> [u64; 9] {
    std::array::from_fn(|i| counter_delta(current[i], previous[i]))
}

/// Counter reset and u64 wrap are indistinguishable from two snapshots; retain
/// the new cumulative value as the post-reset interval contribution.
pub fn counter_delta(current: u64, previous: u64) -> u64 {
    if current >= previous {
        current - previous
    } else {
        current
    }
}

pub fn array_counter_delta<const N: usize>(current: &[u64; N], previous: &[u64; N]) -> [u64; N] {
    std::array::from_fn(|i| counter_delta(current[i], previous[i]))
}

pub fn quantile_upper_us(hist: &[u64; 9], percentile: u32) -> Option<u64> {
    let total = hist.iter().copied().fold(0u64, u64::saturating_add);
    if total == 0 || percentile == 0 || percentile > 100 {
        return None;
    }
    let rank = (total.saturating_mul(percentile as u64).saturating_add(99)) / 100;
    let bounds = [50, 100, 250, 500, 1_000, 2_000, 4_000, 16_000, u64::MAX];
    let mut seen = 0u64;
    for (i, count) in hist.iter().enumerate() {
        seen = seen.saturating_add(*count);
        if seen >= rank {
            return Some(bounds[i]);
        }
    }
    Some(u64::MAX)
}

pub fn transitions_per_1000_starts(transitions: u64, starts: u64) -> f64 {
    if starts == 0 {
        0.0
    } else {
        transitions as f64 * 1_000.0 / starts as f64
    }
}

/// Approximate outstanding routed work from monotonic lifecycle counters.
/// The result is intentionally clamped: concurrent map updates and scheduler
/// resets make this a diagnostic estimate, not a queue-depth replacement.
pub fn route_pending_estimate(
    enqueued: &[u64; 4],
    started: &[u64; 4],
    canceled: &[u64; 4],
) -> [u64; 4] {
    std::array::from_fn(|i| enqueued[i].saturating_sub(started[i].saturating_add(canceled[i])))
}

#[cfg(test)]
pub fn is_game_qos(qos_class: u32) -> bool {
    qos_class == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_histogram_boundary_uses_the_same_upper_inclusive_bucket() {
        let expected = [0, 1, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(wait_bucket(0), 0);
        for (i, limit) in WAIT_LIMITS_NS.iter().enumerate() {
            assert_eq!(wait_bucket(limit - 1), i);
            assert_eq!(wait_bucket(*limit), expected[i + 1]);
        }
        assert_eq!(wait_bucket(16_000_000), 8);
    }

    #[test]
    fn per_cpu_aggregation_and_histogram_quantiles_are_bounded() {
        assert_eq!(aggregate_per_cpu(&[2, 3, 5]), 10);
        assert_eq!(percpu_stride(1), 8);
        assert_eq!(percpu_stride(8), 8);
        assert_eq!(percpu_stride(9), 16);
        let hist = [1, 1, 2, 0, 0, 0, 0, 0, 0];
        assert_eq!(quantile_upper_us(&hist, 50), Some(100));
        assert_eq!(quantile_upper_us(&hist, 95), Some(250));
        assert_eq!(
            histogram_delta(&[3, 7, 8, 0, 0, 0, 0, 0, 0], &[1, 2, 2, 0, 0, 0, 0, 0, 0]),
            [2, 5, 6, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn histogram_delta_recovers_post_reset_or_rollover_counts() {
        assert_eq!(
            histogram_delta(
                &[1, 0, 2, 0, 0, 0, 0, 0, 0],
                &[u64::MAX, 4, 1, 0, 0, 0, 0, 0, 0]
            ),
            [1, 0, 1, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn route_sample_is_consumed_once_and_cancel_or_invalid_time_clears_tag() {
        let mut pending = PendingWait::default();
        pending.begin(100, RouteTag::FastDirect);
        assert_eq!(pending.running(150), Some((RouteTag::FastDirect, 50)));
        assert_eq!(pending, PendingWait::default());
        assert_eq!(pending.running(160), None);
        pending.begin(170, RouteTag::Cluster);
        pending.dispatched_to_local();
        assert_eq!(pending.running(200), Some((RouteTag::Cluster, 30)));
        pending.begin(200, RouteTag::Global);
        pending.cancel();
        assert_eq!(pending.running(250), None);
        pending.begin(300, RouteTag::Exact);
        assert_eq!(pending.running(299), None);
        assert_eq!(pending, PendingWait::default());
    }

    #[test]
    fn cpu_transition_rate_uses_actual_running_starts() {
        assert_eq!(transitions_per_1000_starts(25, 100), 250.0);
        assert_eq!(transitions_per_1000_starts(25, 0), 0.0);
    }

    #[test]
    fn route_progress_exposes_never_started_backlog_and_retires_cancellations() {
        assert_eq!(
            route_pending_estimate(&[10, 8, 3, 4], &[7, 5, 1, 3], &[2, 1, 1, 0]),
            [1, 2, 1, 1]
        );
        assert_eq!(route_pending_estimate(&[1; 4], &[2; 4], &[0; 4]), [0; 4]);
        assert_eq!(
            array_counter_delta(&[4, 1, 8, 3], &[2, 9, 4, 3]),
            [2, 1, 4, 0]
        );
    }

    #[test]
    fn game_qos_is_independent_from_critical_scheduling_class() {
        assert!(is_game_qos(1));
        assert!(!is_game_qos(5)); // LUNAR_CRITICAL is a queue, not a QoS class.
    }
}
