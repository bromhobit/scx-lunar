pub const WAIT_LIMITS_NS: [u64; 8] = [
    50_000, 100_000, 250_000, 500_000, 1_000_000, 2_000_000, 4_000_000, 16_000_000,
];

pub const WAIT_HIST_BINS: usize = WAIT_LIMITS_NS.len() + 1;

#[allow(dead_code)]
pub fn wait_bucket(wait_ns: u64) -> usize {
    for (idx, limit) in WAIT_LIMITS_NS.iter().enumerate() {
        if wait_ns < *limit {
            return idx;
        }
    }
    WAIT_LIMITS_NS.len()
}

pub fn percpu_stride(elem_size: usize) -> usize {
    elem_size.max(1).div_ceil(8) * 8
}

#[cfg(test)]
pub fn aggregate_per_cpu<const BINS: usize>(per_cpu: &[Vec<u64>]) -> [u64; BINS] {
    let mut out = [0u64; BINS];
    for row in per_cpu {
        for (idx, val) in row.iter().take(BINS).enumerate() {
            out[idx] = out[idx].saturating_add(*val);
        }
    }
    out
}

pub fn histogram_delta<const BINS: usize>(prev: &[u64; BINS], curr: &[u64; BINS]) -> [u64; BINS] {
    let mut out = [0u64; BINS];
    for i in 0..BINS {
        out[i] = counter_delta(prev[i], curr[i]);
    }
    out
}

pub fn counter_delta(prev: u64, curr: u64) -> u64 {
    curr.saturating_sub(prev)
}

pub fn quantile_upper_us<const BINS: usize>(
    hist: &[u64; BINS],
    limits_ns: &[u64],
    pct: u64,
) -> u64 {
    let total: u64 = hist.iter().sum();
    if total == 0 {
        return 0;
    }
    let clamped_pct = pct.clamp(1, 100);
    let target = (total.saturating_mul(clamped_pct)).div_ceil(100).max(1);
    let mut acc = 0u64;
    for (idx, count) in hist.iter().enumerate() {
        acc = acc.saturating_add(*count);
        if acc >= target {
            if let Some(limit) = limits_ns.get(idx) {
                return (*limit).div_ceil(1_000);
            }
            return limits_ns
                .last()
                .copied()
                .unwrap_or(0)
                .saturating_mul(2)
                .div_ceil(1_000);
        }
    }
    limits_ns
        .last()
        .copied()
        .unwrap_or(0)
        .saturating_mul(2)
        .div_ceil(1_000)
}

pub fn transitions_per_1000_starts(starts: u64, transitions: u64) -> f64 {
    if starts == 0 {
        return 0.0;
    }
    (transitions as f64) * 1000.0 / (starts as f64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wait_bucket_matches_bpf_thresholds() {
        assert_eq!(wait_bucket(0), 0);
        assert_eq!(wait_bucket(49_999), 0);
        assert_eq!(wait_bucket(50_000), 1);
        assert_eq!(wait_bucket(999_999), 4);
        assert_eq!(wait_bucket(1_000_000), 5);
        assert_eq!(wait_bucket(15_999_999), 7);
        assert_eq!(wait_bucket(16_000_000), 8);
    }

    #[test]
    fn aggregate_and_delta_handle_percpu_and_wrap_safely() {
        let rows = vec![vec![1, 2, 3], vec![4, 5, 6]];
        let sum: [u64; 3] = aggregate_per_cpu(&rows);
        assert_eq!(sum, [5, 7, 9]);

        let prev = [10, 20, 30];
        let curr = [15, 19, 30];
        assert_eq!(histogram_delta(&prev, &curr), [5, 0, 0]);
        assert_eq!(percpu_stride(1), 8);
        assert_eq!(percpu_stride(160), 160);
        assert_eq!(percpu_stride(13), 16);
    }

    #[test]
    fn quantile_and_transition_rate_work() {
        let mut hist = [0u64; WAIT_HIST_BINS];
        assert_eq!(quantile_upper_us(&hist, &WAIT_LIMITS_NS, 99), 0);

        hist[0] = 50; // < 50us
        hist[2] = 45; // < 250us
        hist[4] = 4; // < 1000us
        hist[8] = 1; // >= 16ms overflow -> 32000us upper marker
        assert_eq!(quantile_upper_us(&hist, &WAIT_LIMITS_NS, 50), 50);
        assert_eq!(quantile_upper_us(&hist, &WAIT_LIMITS_NS, 95), 250);
        assert_eq!(quantile_upper_us(&hist, &WAIT_LIMITS_NS, 99), 1_000);
        assert_eq!(quantile_upper_us(&hist, &WAIT_LIMITS_NS, 100), 32_000);

        assert_eq!(transitions_per_1000_starts(0, 12), 0.0);
        assert!((transitions_per_1000_starts(2000, 5) - 2.5).abs() < 1e-9);
    }
}
