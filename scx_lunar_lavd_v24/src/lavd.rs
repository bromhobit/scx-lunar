//! Wake sampling and the active v2.1 LAVD hybrid policy models.
//! WakeModel retains the original diagnostic score for regression coverage;
//! HybridSample models the new BPF score used for deadlines and slices.
pub const WAKE_MIN_NS: u64 = 8_000_000;
pub const WAKE_MAX_NS: u64 = 20_000_000;
pub const IDLE_DECAY_NS: u64 = 50_000_000;
pub const MAX_RUN_NS: u64 = 3_000_000;
pub const MIN_SAMPLES: u32 = 4;
pub const CRITICAL_SCORE: u32 = 650;

fn ewma_7_1(old: u64, sample: u64) -> u64 {
    (old / 8) * 7 + ((old % 8) * 7 + sample) / 8
}

/// Portable arithmetic model of the BPF weighted service calculation. Kernel
/// sched weight is u32; saturation covers the u64 task runtime domain.
pub fn weighted_runtime(elapsed: u64, mut weight: u32) -> u64 {
    if weight == 0 {
        weight = 100;
    }
    let weight = u64::from(weight);
    let quotient = elapsed / weight;
    let remainder = elapsed % weight;
    let Some(whole) = quotient.checked_mul(100) else {
        return u64::MAX;
    };
    whole.saturating_add((remainder * 100) / weight)
}

/// Models four bounded cmpxchg attempts. Each observation is the actual value
/// returned by that attempt; a mismatch updates expected and retries. Exhausting
/// attempts preserves the last observed counter value without wrapping.
fn bounded_decrement_model(initial: u32, observations: [u32; 4]) -> u32 {
    let mut expected = initial;
    let mut actual = initial;
    for observed in observations {
        actual = observed;
        if expected == 0 {
            return actual;
        }
        if observed == expected {
            return observed - 1;
        }
        expected = observed;
    }
    actual
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WakeModel {
    pub last_runnable: Option<u64>,
    pub wake_ewma: u64,
    pub wake_dev_ewma: u64,
    pub run_ewma: u64,
    pub samples: u32,
    pub score: u32,
}

impl WakeModel {
    pub fn runnable(&mut self, now_ns: u64) {
        if let Some(last) = self.last_runnable.filter(|last| now_ns >= *last) {
            let gap = now_ns - last;
            if gap > IDLE_DECAY_NS {
                self.samples = 0;
                self.score = 0;
                self.wake_dev_ewma = 0;
            } else if (WAKE_MIN_NS..=WAKE_MAX_NS).contains(&gap) {
                if self.wake_ewma == 0 {
                    self.wake_ewma = gap;
                }
                let delta = self.wake_ewma.abs_diff(gap);
                self.wake_dev_ewma = if self.wake_dev_ewma == 0 {
                    delta
                } else {
                    ewma_7_1(self.wake_dev_ewma, delta)
                };
                self.wake_ewma = ewma_7_1(self.wake_ewma, gap);
                self.samples = self.samples.saturating_add(1).min(255);
            } else {
                self.samples = 0;
                self.score = 0;
            }
        }
        self.last_runnable = Some(now_ns);
        self.score = self.critical_score();
    }

    pub fn stopped(&mut self, run_ns: u64) {
        self.run_ewma = if self.run_ewma == 0 {
            run_ns
        } else {
            ewma_7_1(self.run_ewma, run_ns)
        };
        self.score = self.critical_score();
    }

    pub fn critical_score(&self) -> u32 {
        if self.samples < MIN_SAMPLES
            || !(WAKE_MIN_NS..=WAKE_MAX_NS).contains(&self.wake_ewma)
            || self.run_ewma > MAX_RUN_NS
        {
            return 0;
        }
        if self.wake_dev_ewma > self.wake_ewma / 5 {
            return 0;
        }
        let confidence = u64::from(self.samples.min(8)) * 125;
        let run_factor = if self.run_ewma >= MAX_RUN_NS {
            0
        } else {
            (MAX_RUN_NS - self.run_ewma) * 1000 / MAX_RUN_NS
        };
        let stability = 1000 - (self.wake_dev_ewma * 5000 / self.wake_ewma).min(1000);
        (confidence * run_factor * stability / 1_000_000) as u32
    }

    pub fn is_critical(&self) -> bool {
        self.score >= CRITICAL_SCORE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_frame_like_period_produces_only_a_diagnostic_candidate_score() {
        let mut m = WakeModel::default();
        for i in 0..8 {
            m.runnable(i * 16_000_000);
            m.stopped(500_000);
        }
        assert!(m.samples >= MIN_SAMPLES);
        assert!(m.is_critical(), "score={} samples={}", m.score, m.samples);
    }

    #[test]
    fn jitter_long_runs_and_non_periodic_gaps_do_not_get_critical_score() {
        let mut jitter = WakeModel::default();
        let mut now = 0;
        jitter.runnable(now);
        jitter.stopped(300_000);
        for gap in [
            10_000_000, 20_000_000, 10_000_000, 20_000_000, 10_000_000, 20_000_000,
        ] {
            now += gap;
            jitter.runnable(now);
            jitter.stopped(300_000);
        }
        assert!(!jitter.is_critical());
        let mut cpu_heavy = WakeModel::default();
        for i in 0..8 {
            cpu_heavy.runnable(i * 16_000_000);
            cpu_heavy.stopped(5_000_000);
        }
        assert!(!cpu_heavy.is_critical());
    }

    #[test]
    fn long_idle_decays_classification_and_samples() {
        let mut m = WakeModel::default();
        for i in 0..8 {
            m.runnable(i * 16_000_000);
            m.stopped(400_000);
        }
        assert!(m.is_critical());
        m.runnable(7 * 16_000_000 + IDLE_DECAY_NS + 1);
        assert_eq!(m.samples, 0);
        assert_eq!(m.score, 0);
    }

    #[test]
    fn weighted_runtime_avoids_intermediate_overflow_and_saturates() {
        for weight in [1, 50, 100, 1024, u32::MAX] {
            for elapsed in [0, 1, u64::MAX / 100, u64::MAX / 100 + 1, u64::MAX] {
                let expected = ((u128::from(elapsed) * 100)
                    / u128::from(if weight == 0 { 100 } else { weight }))
                .min(u128::from(u64::MAX)) as u64;
                assert_eq!(
                    weighted_runtime(elapsed, weight),
                    expected,
                    "elapsed={elapsed} weight={weight}"
                );
            }
        }
    }

    #[test]
    fn bounded_decrement_model_never_wraps_and_preserves_contended_state() {
        assert_eq!(bounded_decrement_model(0, [0; 4]), 0);
        assert_eq!(bounded_decrement_model(1, [1, 0, 0, 0]), 0);
        assert_eq!(bounded_decrement_model(1, [2, 3, 4, 5]), 5);
        assert_eq!(bounded_decrement_model(9, [8, 8, 0, 0]), 7);
    }
}

/// Mirrors lavd_task_policy; all times are nanoseconds, group inputs are
/// individually capped before arithmetic, just as concurrent BPF observations.
#[derive(Clone, Copy, Debug, Default)]
pub struct HybridSample {
    pub wake: WakeModel,
    pub wait: u64,
    pub wait_samples: u32,
    pub run_samples: u32,
    pub blocked: u64,
    pub pending: u64,
    pub group_run: u64,
    pub group_samples: [u32; 3],
}
impl HybridSample {
    pub fn score(self, now: u64) -> u32 {
        let w = self.wake;
        let last = w.last_runnable.unwrap_or(0);
        if w.samples < 4
            || self.wait_samples < 4
            || self.run_samples < 4
            || last == 0
            || now < last
            || now - last > IDLE_DECAY_NS
            || !(WAKE_MIN_NS..=WAKE_MAX_NS).contains(&w.wake_ewma)
            || w.run_ewma == 0
            || w.run_ewma > 1_000_000
            || w.wake_dev_ewma > w.wake_ewma / 5
            || self.group_samples.iter().any(|n| *n < 4)
        {
            return 0;
        }
        let blocked = self.blocked.min(1_000_000_000);
        let pending = self.pending.min(1_000_000_000);
        let run = self.group_run.min(1_000_000_000);
        if blocked <= pending + run {
            return 0;
        }
        let shortness = (2_000_000 - w.run_ewma) * 512 / 2_000_000;
        let stability = 256 - w.wake_dev_ewma * 1280 / w.wake_ewma;
        let pressure = self.wait.min(2_000_000) * 128 / 2_000_000;
        let sleeping = blocked * 128 / (blocked + pending + run).max(1);
        ((shortness + stability + pressure + sleeping) * u64::from(w.samples.min(8)) / 8) as u32
    }
    pub fn slice(self, queue: u32, now: u64) -> u64 {
        if matches!(queue, 1 | 2 | 5) && self.score(now) >= CRITICAL_SCORE {
            return (self.wake.run_ewma * 2).clamp(500_000, 1_000_000);
        }
        match queue {
            5 => 1_000_000,
            0 | 3 | 4 => 3_000_000 + self.wake.run_ewma.min(2_000_000),
            _ => 2_000_000,
        }
    }
    pub fn deadline(self, queue: u32, now: u64, vtime: u64, explicit: bool) -> u64 {
        let score = self.score(now);
        let adaptive = if matches!(queue, 1 | 2 | 5) && score >= CRITICAL_SCORE {
            u64::from(score.min(1024)) * 500_000 / 1024
        } else {
            0
        };
        vtime.saturating_sub(adaptive.max(if explicit { 500_000 } else { 0 }))
    }
    pub fn running(&mut self, pending: u64) {
        let pending = pending.min(1_000_000_000);
        self.wait = if self.wait_samples == 0 {
            pending
        } else {
            ewma_7_1(self.wait, pending)
        };
        self.wait_samples = (self.wait_samples + 1).min(255);
    }
    pub fn stopping(&mut self, elapsed: u64, runnable: bool) {
        let run = elapsed.min(1_000_000_000);
        self.wake.run_ewma = if self.run_samples == 0 {
            run
        } else {
            ewma_7_1(self.wake.run_ewma, run)
        };
        self.run_samples = (self.run_samples + 1).min(255);
        if runnable {
            self.wake.samples = 0;
            self.wake.score = 0;
        }
    }
}

#[cfg(test)]
mod hybrid_tests {
    use super::*;
    fn stable() -> (HybridSample, u64) {
        let mut m = HybridSample {
            blocked: 15_000_000,
            pending: 500_000,
            group_run: 500_000,
            group_samples: [16; 3],
            ..Default::default()
        };
        let mut now = 1;
        for _ in 0..16 {
            m.wake.runnable(now);
            m.running(500_000);
            m.stopping(500_000, false);
            now += 16_666_667;
        }
        (m, now - 16_666_667)
    }
    #[test]
    fn stable_60fps_short_wake_changes_real_deadline_and_slice() {
        let (m, now) = stable();
        assert_eq!(m.score(now), 792); // 384 + 256 + 32 + 120
        assert_eq!(m.slice(1, now), 1_000_000);
        assert_eq!(m.deadline(1, now, 10_000_000, false), 9_613_282);
        let mut shorter = m;
        shorter.wake.run_ewma = 100_000;
        assert_eq!(shorter.slice(1, now), 500_000);
    }
    #[test]
    fn zero_missing_and_stale_samples_fail_closed() {
        assert_eq!(HybridSample::default().score(0), 0);
        let (m, now) = stable();
        for i in 0..3 {
            let mut missing = m;
            missing.group_samples[i] = 3;
            assert_eq!(missing.score(now), 0);
        }
        let mut missing = m;
        missing.wait_samples = 3;
        assert_eq!(missing.score(now), 0);
        missing = m;
        missing.run_samples = 3;
        assert_eq!(missing.score(now), 0);
        assert_eq!(m.score(now + IDLE_DECAY_NS + 1), 0);
        assert_eq!(m.score(now - 1), 0);
    }
    #[test]
    fn cpu_hog_cannot_train_itself_with_short_slices() {
        let (mut m, now) = stable();
        m.stopping(500_000, true);
        assert_eq!(m.score(now), 0);
        assert_eq!(m.slice(1, now), 2_000_000);
        for _ in 0..20 {
            m.running(2_000_000);
            m.stopping(500_000, true);
        }
        assert_eq!(m.score(now), 0);
        let (mut heavy, now) = stable();
        heavy.wake.run_ewma = 5_000_000;
        assert_eq!(heavy.score(now), 0);
    }
    #[test]
    fn noisy_wakes_and_compute_dominated_groups_are_not_boosted() {
        let (mut m, now) = stable();
        m.wake.wake_dev_ewma = m.wake.wake_ewma / 4;
        assert_eq!(m.score(now), 0);
        let (mut m, now) = stable();
        m.blocked = m.pending + m.group_run;
        assert_eq!(m.score(now), 0);
        let (mut m, now) = stable();
        m.wake.runnable(now + 30_000_000);
        assert_eq!(m.score(now + 30_000_000), 0);
    }
    #[test]
    fn score_and_slice_bounds_include_extreme_inputs() {
        let (m, now) = stable();
        for run in [0, 1, 250_000, 500_000, 1_000_000, 2_000_000, u64::MAX] {
            for wait in [0, 2_000_000, u64::MAX] {
                let mut m = m;
                m.wake.run_ewma = run;
                m.wait = wait;
                m.blocked = u64::MAX;
                m.pending = 0;
                m.group_run = 0;
                assert!(m.score(now) <= 1024);
                for q in 0..6 {
                    assert!((500_000..=5_000_000).contains(&m.slice(q, now)));
                }
            }
        }
    }
    #[test]
    fn low_qos_never_promoted_and_game_stays_p() {
        use crate::clutch_model::Class;
        use crate::clutch_model::{edge_default_cluster, edge_migration_allowed};
        let (m, now) = stable();
        for q in [0, 3, 4] {
            assert_eq!(m.deadline(q, now, 10_000_000, false), 10_000_000);
            assert_eq!(m.slice(q, now), 3_500_000);
        }
        assert_eq!(edge_default_cluster(Class::Game), 0);
        assert!(!edge_migration_allowed(0, 1, Class::Game, true, true));
        let mut ordinary = m;
        ordinary.wake.samples = 0;
        assert_eq!(ordinary.slice(1, now), 2_000_000);
    }
    #[test]
    fn boost_is_nonaccumulating_bounded_and_does_not_erase_group_debt() {
        let (m, now) = stable();
        for vtime in [0, 1, 500_000, 20_000_000, u64::MAX] {
            let dl = m.deadline(1, now, vtime, false);
            assert!(dl <= vtime && vtime - dl <= 500_000);
            assert_eq!(dl, m.deadline(1, now, vtime, false));
            assert_eq!(
                m.deadline(5, now, vtime, true),
                vtime.saturating_sub(500_000)
            );
        }
        // After >500us of charged service, even the maximum advantage cannot
        // keep this task ahead of an unboosted peer. Root starvation stays v2.0.
        assert!(m.deadline(1, now, 10_500_001, false) > 10_000_000);
    }
}
