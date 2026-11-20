//! Conservative EPP-only idle optimization. No CPU hotplug, Turbo, or PL writes.
use std::{
    fs, io,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const QUIET_WINDOW: Duration = Duration::from_secs(15);
const SAMPLE_WINDOW: Duration = Duration::from_secs(1);
const EXTERNAL_BACKOFF: Duration = Duration::from_secs(60);
const TARGET_EPP: &str = "balance_power";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CpuTicks {
    total: u64,
    idle: u64,
}

fn ticks(line: &str) -> Option<CpuTicks> {
    let mut parts = line.split_whitespace();
    let _name = parts.next()?;
    let v = (0..8)
        .map(|_| parts.next()?.parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    let total = v.iter().copied().sum();
    Some(CpuTicks {
        total,
        idle: v[3].saturating_add(v[4]),
    })
}
fn busy_pct(old: CpuTicks, new: CpuTicks) -> Option<u64> {
    let all = new.total.checked_sub(old.total)?;
    let idle = new.idle.checked_sub(old.idle)?;
    if all == 0 || idle > all {
        return None;
    }
    Some(100 * (all - idle) / all)
}
#[derive(Clone, Debug)]
struct CpuSnapshot {
    all: CpuTicks,
    p: [CpuTicks; 4],
}
impl CpuSnapshot {
    fn parse(content: &str) -> Option<Self> {
        let mut all = None;
        let mut p = [None; 4];
        for line in content.lines() {
            let label = line.split_whitespace().next()?;
            if label == "cpu" {
                all = ticks(line);
            } else if let Some(i) = label
                .strip_prefix("cpu")
                .and_then(|n| n.parse::<usize>().ok())
            {
                if i < 4 {
                    p[i] = ticks(line);
                }
            }
        }
        Some(Self {
            all: all?,
            p: [p[0]?, p[1]?, p[2]?, p[3]?],
        })
    }
    fn quiet(&self, previous: &Self) -> Option<bool> {
        let total = busy_pct(previous.all, self.all)?;
        let p = self
            .p
            .iter()
            .zip(previous.p.iter())
            .map(|(n, o)| busy_pct(*o, *n))
            .collect::<Option<Vec<_>>>()?;
        Some(total <= 20 && p.iter().all(|n| *n <= 35))
    }
}

#[derive(Clone, Debug)]
struct SavedEpp {
    path: PathBuf,
    original: String,
}

#[derive(Default)]
pub struct IdleEfficiency {
    previous: Option<CpuSnapshot>,
    last_sample: Option<Instant>,
    quiet_since: Option<Instant>,
    saved: Vec<SavedEpp>,
    blocked_until: Option<Instant>,
}

impl IdleEfficiency {
    pub fn new() -> Self {
        Self::default()
    }
    fn epp_paths() -> Vec<PathBuf> {
        (0..8)
            .map(|cpu| {
                PathBuf::from(format!(
                    "/sys/devices/system/cpu/cpu{cpu}/cpufreq/energy_performance_preference"
                ))
            })
            .collect()
    }
    fn read_trimmed(path: &Path) -> io::Result<String> {
        fs::read_to_string(path).map(|s| s.trim().to_string())
    }
    fn restore(&mut self) {
        if self.saved.is_empty() {
            return;
        }
        let mut restored = 0usize;
        for x in self.saved.drain(..) {
            // Do not overwrite a value changed by a different power controller.
            match Self::read_trimmed(&x.path) {
                Ok(current) if current == TARGET_EPP => {
                    if let Err(err) = fs::write(&x.path, &x.original) {
                        eprintln!("scx_lunar idle: restore {} failed: {err}", x.path.display());
                    } else {
                        restored += 1;
                    }
                }
                _ => (),
            }
        }
        eprintln!("scx_lunar idle: normal EPP restored on {restored} CPUs");
    }
    fn externally_changed(&self) -> bool {
        self.saved
            .iter()
            .any(|x| Self::read_trimmed(&x.path).ok().as_deref() != Some(TARGET_EPP))
    }
    fn enter(&mut self) -> io::Result<()> {
        // Fail closed if any CPU is offline or a required attribute cannot be read.
        let paths = Self::epp_paths();
        let originals = paths
            .iter()
            .map(|path| Self::read_trimmed(path))
            .collect::<io::Result<Vec<_>>>()?;
        if originals.iter().any(|x| {
            !matches!(
                x.as_str(),
                "performance" | "balance_performance" | "balance_power" | "power" | "default"
            )
        }) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unknown EPP value; idle optimization disabled",
            ));
        }
        for (path, original) in paths.into_iter().zip(originals) {
            self.saved.push(SavedEpp {
                path: path.clone(),
                original: original.clone(),
            });
            if original != TARGET_EPP {
                if let Err(err) = fs::write(&path, TARGET_EPP) {
                    self.restore();
                    return Err(err);
                }
            }
            match Self::read_trimmed(&path) {
                Ok(value) if value == TARGET_EPP => (),
                other => {
                    self.restore();
                    return Err(io::Error::new(
                        io::ErrorKind::Other,
                        format!("EPP verification failed: {other:?}"),
                    ));
                }
            }
        }
        eprintln!("scx_lunar idle: enabled balance_power on 8 CPUs after 15s low load; Turbo and CPU topology unchanged");
        Ok(())
    }
    pub fn tick(&mut self, game: Option<bool>) {
        let now = Instant::now();
        if game != Some(false) {
            self.quiet_since = None;
            self.previous = None;
            self.last_sample = None;
            self.restore();
            return;
        }
        if !self.saved.is_empty() && self.externally_changed() {
            eprintln!("scx_lunar idle: external EPP change detected, yielding to other power controller for 60s");
            self.restore();
            self.quiet_since = None;
            self.blocked_until = Some(now + EXTERNAL_BACKOFF);
        }
        if self
            .last_sample
            .is_some_and(|last| now.duration_since(last) < SAMPLE_WINDOW)
        {
            return;
        }
        self.last_sample = Some(now);
        let next = match fs::read_to_string("/proc/stat")
            .ok()
            .and_then(|s| CpuSnapshot::parse(&s))
        {
            Some(s) => s,
            None => {
                self.quiet_since = None;
                self.restore();
                self.previous = None;
                return;
            }
        };
        let quiet = self
            .previous
            .as_ref()
            .and_then(|before| next.quiet(before))
            .unwrap_or(false);
        self.previous = Some(next);
        if !quiet {
            self.quiet_since = None;
            self.restore();
            return;
        }
        if self.blocked_until.is_some_and(|until| now < until) {
            return;
        }
        if self.quiet_since.is_none() {
            self.quiet_since = Some(now);
        }
        if self.saved.is_empty()
            && self
                .quiet_since
                .is_some_and(|start| now.duration_since(start) >= QUIET_WINDOW)
        {
            if let Err(err) = self.enter() {
                eprintln!("scx_lunar idle: EPP update unavailable: {err}; retry after 60s");
                self.blocked_until = Some(now + EXTERNAL_BACKOFF);
                self.quiet_since = None;
            }
        }
    }
}
impl Drop for IdleEfficiency {
    fn drop(&mut self) {
        self.restore();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cpu_stat_idle() {
        let old=CpuSnapshot::parse("cpu  100 0 40 500 0 0 0 0 0 0\ncpu0 10 0 10 100 0 0 0 0\ncpu1 10 0 10 100 0 0 0 0\ncpu2 10 0 10 100 0 0 0 0\ncpu3 10 0 10 100 0 0 0 0").unwrap();
        let new=CpuSnapshot::parse("cpu  108 0 48 620 0 0 0 0 0 0\ncpu0 12 0 12 140 0 0 0 0\ncpu1 12 0 12 140 0 0 0 0\ncpu2 12 0 12 140 0 0 0 0\ncpu3 12 0 12 140 0 0 0 0").unwrap();
        assert_eq!(new.quiet(&old), Some(true));
    }
    #[test]
    fn busy_interrupts_idle() {
        let old=CpuSnapshot::parse("cpu 10 0 10 200 0 0 0 0\ncpu0 1 0 1 100 0 0 0 0\ncpu1 1 0 1 100 0 0 0 0\ncpu2 1 0 1 100 0 0 0 0\ncpu3 1 0 1 100 0 0 0 0").unwrap();
        let new=CpuSnapshot::parse("cpu 90 0 30 280 0 0 0 0\ncpu0 50 0 5 105 0 0 0 0\ncpu1 2 0 2 200 0 0 0 0\ncpu2 2 0 2 200 0 0 0 0\ncpu3 2 0 2 200 0 0 0 0").unwrap();
        assert_eq!(new.quiet(&old), Some(false));
        assert!(busy_pct(old.all, new.all).unwrap() > 20);
    }
    #[test]
    fn invalid_counters_rejected() {
        assert!(CpuSnapshot::parse("cpu 1 2 3").is_none());
        assert_eq!(
            busy_pct(
                CpuTicks { total: 9, idle: 4 },
                CpuTicks { total: 4, idle: 5 }
            ),
            None
        );
    }
}
