use std::fs;
use std::path::{Path, PathBuf};

use crate::profile::MAX_CPUS;

const MAX_CPUS_USIZE: usize = MAX_CPUS as usize;

pub const CFG_FLAG_COMPACT_IDLE: u32 = 1 << 2;
pub const CFG_FLAG_GPU_POWER_SHIFT: u32 = 1 << 3;

pub const COMPACT_P_MASK: u64 = 0x03;
pub const GPU_SHIFT_P_MASK: u64 = 0x07;

pub const COMPACT_CPU_MAX_PCT: f64 = 20.0;
pub const COMPACT_P_CLUSTER_MAX_PCT: f64 = 25.0;
pub const COMPACT_GPU_MAX_PCT: f64 = 25.0;
pub const GPU_SHIFT_GPU_MIN_PCT: f64 = 90.0;
pub const GPU_SHIFT_P_CLUSTER_MAX_PCT: f64 = 55.0;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuTimes {
    pub non_idle: u64,
    pub total: u64,
}

#[derive(Clone, Debug, Default)]
pub struct ProcStatSnapshot {
    pub per_cpu: [Option<CpuTimes>; MAX_CPUS_USIZE],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowerShiftDecision {
    pub active_p_mask: u64,
    pub flags: u32,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PowerMetrics {
    pub total_cpu_pct: Option<f64>,
    pub p_cluster_pct: Option<f64>,
    pub gpu_busy_pct: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum GpuSource {
    IdleResidencyMs(PathBuf),
    BusyPercent(PathBuf),
}

#[derive(Clone, Debug)]
pub struct GpuSampler {
    source: Option<GpuSource>,
    prev_idle_ms: Option<(u64, u64)>,
}

impl GpuSampler {
    pub fn discover(drm_root: &Path) -> Self {
        Self {
            source: discover_gpu_source(drm_root),
            prev_idle_ms: None,
        }
    }

    pub fn is_available(&self) -> bool {
        self.source.is_some()
    }

    pub fn sample_busy_pct(&mut self, now_ms: u64) -> Option<f64> {
        let source = self.source.as_ref()?;
        match source {
            GpuSource::IdleResidencyMs(path) => {
                let raw = fs::read_to_string(path).ok()?;
                let idle_ms = raw.trim().parse::<u64>().ok()?;
                let freqs = path.parent().and_then(|p| p.parent()).and_then(|gt_dir| {
                    let act = fs::read_to_string(gt_dir.join("freq0/act_freq"))
                        .ok()?
                        .trim()
                        .parse::<f64>()
                        .ok()?;
                    let rp0 = fs::read_to_string(gt_dir.join("freq0/rp0_freq"))
                        .ok()?
                        .trim()
                        .parse::<f64>()
                        .ok()?;
                    if act.is_finite() && rp0.is_finite() && rp0 > 0.0 {
                        Some((act, rp0))
                    } else {
                        None
                    }
                });
                let busy = self.update_residency(idle_ms, now_ms)?;
                let freq_scale = freqs.map(|(act, rp0)| {
                    let raw_scale = if act <= 0.0 {
                        0.15
                    } else {
                        (act / rp0).clamp(0.0, 1.0)
                    };
                    if busy < 45.0 {
                        raw_scale.min(0.35)
                    } else {
                        raw_scale
                    }
                });
                Some(match freq_scale {
                    Some(scale) => (busy * scale).clamp(0.0, 100.0),
                    None => busy,
                })
            }
            GpuSource::BusyPercent(path) => {
                let raw = fs::read_to_string(path).ok()?;
                let pct = raw.trim().parse::<f64>().ok()?;
                if pct.is_finite() {
                    Some(pct.clamp(0.0, 100.0))
                } else {
                    None
                }
            }
        }
    }

    pub fn update_residency(&mut self, idle_ms: u64, now_ms: u64) -> Option<f64> {
        let prev = self.prev_idle_ms;
        self.prev_idle_ms = Some((idle_ms, now_ms));
        let (prev_idle_ms, prev_now_ms) = prev?;
        if now_ms <= prev_now_ms || idle_ms < prev_idle_ms {
            return None;
        }
        let elapsed_ms = now_ms - prev_now_ms;
        let delta_idle_ms = idle_ms - prev_idle_ms;
        let busy_ratio = 1.0 - (delta_idle_ms as f64) / (elapsed_ms as f64);
        Some((busy_ratio * 100.0).clamp(0.0, 100.0))
    }
}

pub fn parse_proc_stat(content: &str) -> ProcStatSnapshot {
    let mut snap = ProcStatSnapshot::default();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(label) = parts.next() else {
            continue;
        };
        if !label.starts_with("cpu") || label == "cpu" {
            continue;
        }
        let Ok(cpu_idx) = label[3..].parse::<usize>() else {
            continue;
        };
        if cpu_idx >= MAX_CPUS_USIZE {
            continue;
        }
        let mut vals = [0u64; 8];
        let mut count = 0usize;
        for item in parts.take(8) {
            if let Ok(v) = item.parse::<u64>() {
                vals[count] = v;
                count += 1;
            } else {
                count = 0;
                break;
            }
        }
        if count < 4 {
            continue;
        }
        let user = vals[0];
        let nice = vals[1];
        let system = vals[2];
        let idle = vals[3];
        let iowait = vals[4];
        let irq = vals[5];
        let softirq = vals[6];
        let steal = vals[7];
        let non_idle = user
            .saturating_add(nice)
            .saturating_add(system)
            .saturating_add(irq)
            .saturating_add(softirq)
            .saturating_add(steal);
        let idle_all = idle.saturating_add(iowait);
        let total = non_idle.saturating_add(idle_all);
        snap.per_cpu[cpu_idx] = Some(CpuTimes { non_idle, total });
    }
    snap
}

pub fn busy_pct_for_mask(
    prev: &ProcStatSnapshot,
    curr: &ProcStatSnapshot,
    mask: u64,
) -> Option<f64> {
    let mut sum_busy = 0u64;
    let mut sum_total = 0u64;
    for cpu in 0..MAX_CPUS_USIZE {
        if (mask & (1u64 << cpu)) == 0 {
            continue;
        }
        let (Some(p), Some(c)) = (prev.per_cpu[cpu], curr.per_cpu[cpu]) else {
            continue;
        };
        if c.total < p.total || c.non_idle < p.non_idle {
            continue;
        }
        let dt = c.total - p.total;
        let db = (c.non_idle - p.non_idle).min(dt);
        sum_busy = sum_busy.saturating_add(db);
        sum_total = sum_total.saturating_add(dt);
    }
    if sum_total == 0 {
        return None;
    }
    Some(((sum_busy as f64) * 100.0 / (sum_total as f64)).clamp(0.0, 100.0))
}

fn discover_gpu_source(drm_root: &Path) -> Option<GpuSource> {
    let mut cards: Vec<PathBuf> = fs::read_dir(drm_root)
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.starts_with("card") && !n.contains('-'))
                .unwrap_or(false)
        })
        .collect();
    cards.sort();

    // 1. Prefer Intel xe render GT idle residency (tile0/gt0 or first gt*/gtidle/idle_residency_ms)
    for card in &cards {
        let dev = card.join("device");
        let mut tiles: Vec<PathBuf> = fs::read_dir(&dev)
            .ok()
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with("tile"))
                    .unwrap_or(false)
            })
            .collect();
        tiles.sort();
        for tile in tiles {
            let mut gts: Vec<PathBuf> = fs::read_dir(&tile)
                .ok()
                .into_iter()
                .flatten()
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| n.starts_with("gt"))
                        .unwrap_or(false)
                })
                .collect();
            gts.sort();
            for gt in gts {
                let candidate = gt.join("gtidle").join("idle_residency_ms");
                if candidate.is_file() {
                    return Some(GpuSource::IdleResidencyMs(candidate));
                }
            }
        }
    }

    // 2. Fallback: Intel i915 RC6 residency
    for card in &cards {
        let gt0 = card.join("gt/gt0/rc6_residency_ms");
        if gt0.is_file() {
            return Some(GpuSource::IdleResidencyMs(gt0));
        }
        let legacy = card.join("device/power/rc6_residency_ms");
        if legacy.is_file() {
            return Some(GpuSource::IdleResidencyMs(legacy));
        }
    }

    // 3. Fallback: direct busy percent sysfs attribute
    for card in &cards {
        let busy = card.join("device/gpu_busy_percent");
        if busy.is_file() {
            return Some(GpuSource::BusyPercent(busy));
        }
    }

    None
}

pub fn masked_p_subset(p_effective: u64, limit_mask: u64) -> u64 {
    let masked = p_effective & limit_mask;
    if masked != 0 {
        masked
    } else {
        p_effective
    }
}

pub fn evaluate_power_shift(
    compact_idle: bool,
    gpu_power_shift: bool,
    game_active: bool,
    p_effective: u64,
    metrics: PowerMetrics,
) -> PowerShiftDecision {
    if compact_idle && !game_active {
        let p_ok = metrics
            .p_cluster_pct
            .map(|p| p <= COMPACT_P_CLUSTER_MAX_PCT)
            .unwrap_or(true);
        let gpu_ok = metrics
            .gpu_busy_pct
            .map(|g| g < COMPACT_GPU_MAX_PCT)
            .unwrap_or(true);
        if p_ok && gpu_ok {
            if let Some(total_cpu) = metrics.total_cpu_pct {
                if total_cpu <= COMPACT_CPU_MAX_PCT {
                    let active_p_mask = masked_p_subset(p_effective, COMPACT_P_MASK);
                    return PowerShiftDecision {
                        active_p_mask,
                        flags: CFG_FLAG_COMPACT_IDLE,
                    };
                }
            }
        }
    }

    if gpu_power_shift && game_active {
        if let (Some(gpu_busy), Some(p_busy)) = (metrics.gpu_busy_pct, metrics.p_cluster_pct) {
            if gpu_busy >= GPU_SHIFT_GPU_MIN_PCT && p_busy < GPU_SHIFT_P_CLUSTER_MAX_PCT {
                let active_p_mask = masked_p_subset(p_effective, GPU_SHIFT_P_MASK);
                return PowerShiftDecision {
                    active_p_mask,
                    flags: CFG_FLAG_GPU_POWER_SHIFT,
                };
            }
        }
    }

    PowerShiftDecision {
        active_p_mask: p_effective,
        flags: 0,
    }
}

pub struct PowerShiftController {
    compact_idle: bool,
    gpu_power_shift: bool,
    prev_proc_stat: Option<ProcStatSnapshot>,
    gpu_sampler: GpuSampler,
    gpu_busy_ewma: Option<f64>,
}

impl PowerShiftController {
    pub fn new(compact_idle: bool, gpu_power_shift: bool) -> Self {
        Self::with_drm_root(compact_idle, gpu_power_shift, Path::new("/sys/class/drm"))
    }

    pub fn with_drm_root(compact_idle: bool, gpu_power_shift: bool, drm_root: &Path) -> Self {
        Self {
            compact_idle,
            gpu_power_shift,
            prev_proc_stat: None,
            gpu_sampler: if compact_idle || gpu_power_shift {
                GpuSampler::discover(drm_root)
            } else {
                GpuSampler {
                    source: None,
                    prev_idle_ms: None,
                }
            },
            gpu_busy_ewma: None,
        }
    }

    pub fn gpu_available(&self) -> bool {
        self.gpu_sampler.is_available()
    }

    pub fn sample_and_evaluate(
        &mut self,
        game_active: bool,
        p_effective: u64,
        online_mask: u64,
        now_ms: u64,
    ) -> (PowerShiftDecision, PowerMetrics) {
        let mut metrics = PowerMetrics {
            total_cpu_pct: None,
            p_cluster_pct: None,
            gpu_busy_pct: None,
        };

        if self.compact_idle || self.gpu_power_shift {
            if let Ok(content) = fs::read_to_string("/proc/stat") {
                let curr = parse_proc_stat(&content);
                if let Some(prev) = self.prev_proc_stat.as_ref() {
                    metrics.total_cpu_pct = busy_pct_for_mask(prev, &curr, online_mask);
                    metrics.p_cluster_pct = busy_pct_for_mask(prev, &curr, p_effective);
                }
                self.prev_proc_stat = Some(curr);
            }
        }

        if self.compact_idle || self.gpu_power_shift {
            if let Some(sample) = self.gpu_sampler.sample_busy_pct(now_ms) {
                let smoothed = match self.gpu_busy_ewma {
                    Some(prev) => (prev * 0.65 + sample * 0.35).clamp(0.0, 100.0),
                    None => sample,
                };
                self.gpu_busy_ewma = Some(smoothed);
                metrics.gpu_busy_pct = Some(smoothed);
            }
        }

        let decision = evaluate_power_shift(
            self.compact_idle,
            self.gpu_power_shift,
            game_active,
            p_effective,
            metrics,
        );
        (decision, metrics)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let unique = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!("scx_lunar_v3_{prefix}_{unique}"));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn proc_stat_computes_total_and_p_cluster_busy_percentages() {
        let s1 = parse_proc_stat(
            "cpu 100 0 100 800 0 0 0 0 0 0\n\
             cpu0 20 0 0 80 0 0 0 0\n\
             cpu1 30 0 0 70 0 0 0 0\n\
             cpu2 10 0 0 90 0 0 0 0\n\
             cpu3 40 0 0 60 0 0 0 0\n\
             cpu4 5 0 0 95 0 0 0 0\n",
        );
        let s2 = parse_proc_stat(
            "cpu 200 0 100 1000 0 0 0 0 0 0\n\
             cpu0 70 0 0 130 0 0 0 0\n\
             cpu1 80 0 0 120 0 0 0 0\n\
             cpu2 10 0 0 190 0 0 0 0\n\
             cpu3 90 0 0 110 0 0 0 0\n\
             cpu4 15 0 0 185 0 0 0 0\n",
        );

        let p_pct = busy_pct_for_mask(&s1, &s2, 0x0f).unwrap();
        // Deltas on P-cores (cpu0..3): busy = 50 + 50 + 0 + 50 = 150, total = 400 -> 37.5%
        assert!((p_pct - 37.5).abs() < 1e-6);

        let all_pct = busy_pct_for_mask(&s1, &s2, 0x1f).unwrap();
        // Deltas on cpu0..4: busy = 150 + 10 = 160, total = 500 -> 32.0%
        assert!((all_pct - 32.0).abs() < 1e-6);
    }

    #[test]
    fn proc_stat_handles_counter_wrap_safely() {
        let s1 = parse_proc_stat("cpu0 100 0 0 100 0 0 0 0\n");
        let s2 = parse_proc_stat("cpu0 50 0 0 50 0 0 0 0\n");
        assert_eq!(busy_pct_for_mask(&s1, &s2, 0x01), None);
    }

    #[test]
    fn compact_idle_respects_boundaries_and_partial_p_effective() {
        let m_low = PowerMetrics {
            total_cpu_pct: Some(20.0),
            p_cluster_pct: Some(15.0),
            gpu_busy_pct: Some(10.0),
        };
        assert_eq!(
            evaluate_power_shift(true, false, false, 0x0f, m_low),
            PowerShiftDecision {
                active_p_mask: 0x03,
                flags: CFG_FLAG_COMPACT_IDLE,
            }
        );

        // Above 20% -> disabled
        let m_high = PowerMetrics {
            total_cpu_pct: Some(20.1),
            ..m_low
        };
        assert_eq!(
            evaluate_power_shift(true, false, false, 0x0f, m_high),
            PowerShiftDecision {
                active_p_mask: 0x0f,
                flags: 0,
            }
        );

        // Busy P-cluster (> 25%) disables compaction even when total CPU <= 20%
        let m_busy_p = PowerMetrics {
            total_cpu_pct: Some(15.0),
            p_cluster_pct: Some(25.1),
            gpu_busy_pct: Some(10.0),
        };
        assert_eq!(
            evaluate_power_shift(true, false, false, 0x0f, m_busy_p),
            PowerShiftDecision {
                active_p_mask: 0x0f,
                flags: 0,
            }
        );

        // Active GPU (>= 25%, e.g. non-Steam game) disables compaction
        let m_busy_gpu = PowerMetrics {
            total_cpu_pct: Some(11.4),
            p_cluster_pct: Some(20.2),
            gpu_busy_pct: Some(25.0),
        };
        assert_eq!(
            evaluate_power_shift(true, false, false, 0x0f, m_busy_gpu),
            PowerShiftDecision {
                active_p_mask: 0x0f,
                flags: 0,
            }
        );

        // Never compact while a game is active
        assert_eq!(
            evaluate_power_shift(true, false, true, 0x0f, m_low),
            PowerShiftDecision {
                active_p_mask: 0x0f,
                flags: 0,
            }
        );

        // Partial p_effective = 0b1010 -> intersects 0x03 as 0b0010
        assert_eq!(
            evaluate_power_shift(true, false, false, 0x0a, m_low),
            PowerShiftDecision {
                active_p_mask: 0x02,
                flags: CFG_FLAG_COMPACT_IDLE,
            }
        );

        // Partial p_effective with disjoint bits (0b1100) must not collapse to 0
        assert_eq!(
            evaluate_power_shift(true, false, false, 0x0c, m_low),
            PowerShiftDecision {
                active_p_mask: 0x0c,
                flags: CFG_FLAG_COMPACT_IDLE,
            }
        );
    }

    #[test]
    fn gpu_power_shift_respects_boundaries_and_partial_p_effective() {
        let shift_metrics = PowerMetrics {
            total_cpu_pct: Some(40.0),
            p_cluster_pct: Some(54.9),
            gpu_busy_pct: Some(90.0),
        };
        assert_eq!(
            evaluate_power_shift(false, true, true, 0x0f, shift_metrics),
            PowerShiftDecision {
                active_p_mask: 0x07,
                flags: CFG_FLAG_GPU_POWER_SHIFT,
            }
        );

        // P-cluster at >= 55% disables GPU power-shift
        let p_too_busy = PowerMetrics {
            p_cluster_pct: Some(55.0),
            ..shift_metrics
        };
        assert_eq!(
            evaluate_power_shift(false, true, true, 0x0f, p_too_busy),
            PowerShiftDecision {
                active_p_mask: 0x0f,
                flags: 0,
            }
        );

        // GPU below 90% disables GPU power-shift
        let gpu_not_bound = PowerMetrics {
            gpu_busy_pct: Some(89.9),
            ..shift_metrics
        };
        assert_eq!(
            evaluate_power_shift(false, true, true, 0x0f, gpu_not_bound),
            PowerShiftDecision {
                active_p_mask: 0x0f,
                flags: 0,
            }
        );

        // Missing GPU sysfs metric falls back safely to full p_effective
        let missing_gpu = PowerMetrics {
            gpu_busy_pct: None,
            ..shift_metrics
        };
        assert_eq!(
            evaluate_power_shift(false, true, true, 0x0f, missing_gpu),
            PowerShiftDecision {
                active_p_mask: 0x0f,
                flags: 0,
            }
        );

        // Partial p_effective = 0x0d (CPUs 0,2,3) keeps 0x05 (CPUs 0,2)
        assert_eq!(
            evaluate_power_shift(false, true, true, 0x0d, shift_metrics),
            PowerShiftDecision {
                active_p_mask: 0x05,
                flags: CFG_FLAG_GPU_POWER_SHIFT,
            }
        );
    }

    #[test]
    fn gpu_sampler_handles_xe_residency_counter_wrap_and_missing_sysfs() {
        let missing = TempDir::new("gpu_missing");
        let mut missing_sampler = GpuSampler::discover(&missing.path);
        assert!(!missing_sampler.is_available());
        assert_eq!(missing_sampler.sample_busy_pct(1000), None);

        let xe_root = TempDir::new("gpu_xe");
        let gt_dir = xe_root.path.join("card1/device/tile0/gt0/gtidle");
        fs::create_dir_all(&gt_dir).unwrap();
        let residency_file = gt_dir.join("idle_residency_ms");
        fs::write(&residency_file, "1000\n").unwrap();

        let mut sampler = GpuSampler::discover(&xe_root.path);
        assert!(sampler.is_available());
        // First reading establishes baseline only
        assert_eq!(sampler.sample_busy_pct(5000), None);

        // 1000ms elapsed, only 50ms idle -> 95% busy
        fs::write(&residency_file, "1050\n").unwrap();
        let busy = sampler.sample_busy_pct(6000).unwrap();
        assert!((busy - 95.0).abs() < 1e-6);

        // Counter wrap -> returns None and resets baseline
        fs::write(&residency_file, "100\n").unwrap();
        assert_eq!(sampler.sample_busy_pct(7000), None);

        // Next monotonic delta works again: 1000ms elapsed, 900ms idle -> 10% busy
        fs::write(&residency_file, "1000\n").unwrap();
        let recovered = sampler.sample_busy_pct(8000).unwrap();
        assert!((recovered - 10.0).abs() < 1e-6);

        // With freq0/act_freq & freq0/rp0_freq present, scale residency busy% by act/rp0
        let freq_dir = xe_root.path.join("card1/device/tile0/gt0/freq0");
        fs::create_dir_all(&freq_dir).unwrap();
        fs::write(freq_dir.join("act_freq"), "390\n").unwrap();
        fs::write(freq_dir.join("rp0_freq"), "1950\n").unwrap();
        // 1000ms elapsed, 0ms idle -> 100% raw * (390/1950 = 0.2) -> 20% busy
        fs::write(&residency_file, "1000\n").unwrap();
        let freq_scaled = sampler.sample_busy_pct(9000).unwrap();
        assert!((freq_scaled - 20.0).abs() < 1e-6);
    }
}
