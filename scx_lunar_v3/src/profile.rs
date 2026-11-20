use std::collections::BTreeSet;

pub const MAX_CPUS: u32 = 8;
pub const P_CPUS: u64 = 0x0f;
pub const E_CPUS: u64 = 0xf0;
pub const SUPPORTED_DMI: &str = "Claw 8 AI+ A2VM";
pub const INTEL_P_CORE_TYPE: u32 = 0x40;
pub const INTEL_E_CORE_TYPE: u32 = 0x20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TopologyEvidence {
    SysfsCoreType,
    SysfsCpuCapacityFallback,
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    pub dmi: String,
    pub online: u64,
    pub allowed: u64,
    pub p_effective: u64,
    pub e_effective: u64,
    pub topology_valid: bool,
    pub topology_evidence: TopologyEvidence,
    pub sched_ext_state: Option<String>,
    pub cgroup2: bool,
    pub compatible: bool,
    pub reasons: Vec<String>,
}

pub fn parse_cpu_list(s: &str) -> Result<u64, String> {
    let mut cpus = BTreeSet::new();
    for item in s.trim().split(',').filter(|part| !part.is_empty()) {
        let (lo, hi) = match item.split_once('-') {
            Some((a, b)) => (parse_cpu(a)?, parse_cpu(b)?),
            None => {
                let n = parse_cpu(item)?;
                (n, n)
            }
        };
        if hi < lo || hi >= MAX_CPUS {
            return Err(format!(
                "CPU range {item:?} is outside supported 0..{}",
                MAX_CPUS - 1
            ));
        }
        for cpu in lo..=hi {
            if !cpus.insert(cpu) {
                return Err(format!("duplicate CPU {cpu}"));
            }
        }
    }
    if cpus.is_empty() {
        return Err("CPU list is empty".into());
    }
    Ok(cpus
        .into_iter()
        .fold(0u64, |mask, cpu| mask | (1u64 << cpu)))
}

fn parse_cpu(s: &str) -> Result<u32, String> {
    s.parse::<u32>()
        .map_err(|_| format!("invalid CPU number {s:?}"))
}

pub fn classify(
    dmi: String,
    online: u64,
    allowed: u64,
    core_types: [Option<u32>; 8],
    core_type_files_present: [bool; 8],
    cpu_capacities: [Option<u32>; 8],
    sched_ext_state: Option<String>,
    cgroup2: bool,
) -> Profile {
    let mut reasons = Vec::new();
    if dmi != SUPPORTED_DMI {
        reasons.push(format!("unsupported DMI product {dmi:?}"));
    }
    let expected = P_CPUS | E_CPUS;
    if online & !expected != 0 {
        reasons.push("online CPU set contains an index outside the validated 0-7 profile".into());
    }
    if online == 0 {
        reasons.push("no supported CPUs are online".into());
    }
    let core_type_valid = (0..8).all(|cpu| {
        core_types[cpu as usize]
            == Some(if cpu < 4 {
                INTEL_P_CORE_TYPE
            } else {
                INTEL_E_CORE_TYPE
            })
    });
    let all_core_type_files_absent = core_type_files_present.iter().all(|present| !present);
    let capacity_fallback_valid = dmi == SUPPORTED_DMI
        && all_core_type_files_absent
        && cpu_capacities
            .iter()
            .all(|capacity| capacity.is_some_and(|v| v > 0))
        && {
            let min_p = cpu_capacities[..4].iter().flatten().copied().min();
            let max_e = cpu_capacities[4..].iter().flatten().copied().max();
            matches!((min_p, max_e), (Some(p), Some(e)) if u64::from(p) * 100 >= u64::from(e) * 120)
        };
    let topology_evidence = if core_type_valid {
        TopologyEvidence::SysfsCoreType
    } else if capacity_fallback_valid {
        TopologyEvidence::SysfsCpuCapacityFallback
    } else {
        TopologyEvidence::Unavailable
    };
    let topology_valid = topology_evidence != TopologyEvidence::Unavailable;
    if !topology_valid {
        reasons.push(if !all_core_type_files_absent {
            "CPU topology does not confirm sysfs core_type 0x40 for CPUs 0-3 and 0x20 for CPUs 4-7; capacity fallback requires all core_type files to be absent".into()
        } else if dmi != SUPPORTED_DMI {
            "CPU core_type files are absent and capacity fallback is limited to the supported DMI product".into()
        } else {
            "CPU core_type files are absent and sysfs cpu_capacity values are missing, invalid, or do not separate CPUs 0-3 from 4-7 by at least 20%".into()
        });
    }
    let p_effective = online & allowed & P_CPUS;
    let e_effective = online & allowed & E_CPUS;
    if p_effective == 0 {
        reasons.push("no P CPU is both online and scheduler-allowed".into());
    }
    if (p_effective | e_effective) == 0 {
        reasons.push("no supported CPU is available".into());
    }
    if !cgroup2 {
        reasons.push("cgroup v2 is not mounted".into());
    }
    Profile {
        dmi,
        online,
        allowed,
        p_effective,
        e_effective,
        topology_valid,
        topology_evidence,
        sched_ext_state,
        cgroup2,
        compatible: reasons.is_empty(),
        reasons,
    }
}

pub fn parse_core_type(value: &str) -> Option<u32> {
    let value = value.trim();
    if let Some(hex) = value.strip_prefix("0x") {
        u32::from_str_radix(hex, 16).ok()
    } else {
        value.parse().ok()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(test)]
pub enum TaskClass {
    Game,
    Interactive,
    Utility,
    Background,
    General,
}

/// Synthetic counterpart of the BPF CPU selection rules.
#[cfg(test)]
pub fn select_cpu(
    class: TaskClass,
    previous: Option<u32>,
    online: u64,
    scheduler_allowed: u64,
    task_allowed: u64,
    idle: u64,
) -> Option<u32> {
    let eligible = online & scheduler_allowed & task_allowed & 0xff;
    let p = eligible & P_CPUS;
    let e = eligible & E_CPUS;
    let preferred = match class {
        TaskClass::Game | TaskClass::Interactive | TaskClass::General => p,
        TaskClass::Utility | TaskClass::Background => e,
    };
    if let Some(cpu) = first(preferred & idle) {
        return Some(cpu);
    }
    if class == TaskClass::Game {
        if let Some(cpu) = previous.filter(|cpu| p & (1u64 << cpu) != 0) {
            return Some(cpu);
        }
        return first(if p != 0 { p } else { eligible });
    }
    if let Some(cpu) = previous.filter(|cpu| eligible & (1u64 << cpu) != 0) {
        return Some(cpu);
    }
    first(eligible)
}

/// Strict GAME counterpart: a local CPU return bypasses the BPF enqueue
/// callback, so only an eligible P CPU may be returned. `None` forces the
/// caller through enqueue(), where an impossible affinity requests exit.
#[cfg(test)]
pub fn select_cpu_strict_game(
    previous: Option<u32>,
    online: u64,
    scheduler_allowed: u64,
    task_allowed: u64,
    idle: u64,
) -> Option<u32> {
    let eligible_p = online & scheduler_allowed & task_allowed & P_CPUS;
    if let Some(cpu) = first(eligible_p & idle) {
        return Some(cpu);
    }
    previous
        .filter(|cpu| *cpu < 8 && eligible_p & (1u64 << cpu) != 0)
        .or_else(|| first(eligible_p))
}

#[cfg(test)]
fn first(mask: u64) -> Option<u32> {
    (mask != 0).then(|| mask.trailing_zeros())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn target_topology() -> [Option<u32>; 8] {
        [
            Some(0x40),
            Some(0x40),
            Some(0x40),
            Some(0x40),
            Some(0x20),
            Some(0x20),
            Some(0x20),
            Some(0x20),
        ]
    }

    #[test]
    fn strict_game_select_cpu_never_returns_e_and_declines_e_only_affinity() {
        let all = 0xff;
        assert_eq!(select_cpu_strict_game(None, all, all, 0xf0, 0xf0), None);
        assert_eq!(select_cpu_strict_game(None, all, all, 0x02, 0x02), Some(1));
        assert_eq!(select_cpu_strict_game(None, all, all, 0xf2, 0xf0), Some(1));
        assert_eq!(select_cpu_strict_game(Some(3), all, all, 0x0f, 0), Some(3));
    }

    #[test]
    fn parses_cpu_lists_and_rejects_bad_ranges() {
        assert_eq!(parse_cpu_list("0-3,6,7\n").unwrap(), 0xcf);
        assert!(parse_cpu_list("0-8").is_err());
        assert!(parse_cpu_list("2-1").is_err());
        assert!(parse_cpu_list("0,0").is_err());
        assert!(parse_cpu_list("").is_err());
    }
    #[test]
    fn intersects_online_and_allowed_masks() {
        let p = classify(
            SUPPORTED_DMI.into(),
            0xff,
            0x55,
            target_topology(),
            [true; 8],
            [None; 8],
            Some("enabled".into()),
            true,
        );
        assert_eq!(p.p_effective, 0x05);
        assert_eq!(p.e_effective, 0x50);
        assert!(p.compatible);
    }
    #[test]
    fn missing_p_cpus_and_wrong_hardware_fail_closed() {
        let no_p = classify(
            SUPPORTED_DMI.into(),
            0xf0,
            0xff,
            target_topology(),
            [true; 8],
            [None; 8],
            None,
            true,
        );
        assert!(!no_p.compatible);
        assert_eq!(no_p.p_effective, 0);
        let wrong = classify(
            "other".into(),
            0xff,
            0xff,
            target_topology(),
            [true; 8],
            [None; 8],
            None,
            true,
        );
        assert!(!wrong.compatible);
    }
    #[test]
    fn unknown_or_misordered_topology_fails_closed() {
        let mut topology = target_topology();
        topology[1] = None;
        assert!(
            !classify(
                SUPPORTED_DMI.into(),
                0xff,
                0xff,
                topology,
                [true; 8],
                [None; 8],
                None,
                true
            )
            .compatible
        );
        assert_eq!(parse_core_type("0x40"), Some(0x40));
    }

    fn target_capacities() -> [Option<u32>; 8] {
        [
            Some(1024),
            Some(1024),
            Some(1005),
            Some(1005),
            Some(676),
            Some(676),
            Some(676),
            Some(676),
        ]
    }

    #[test]
    fn capacity_fallback_accepts_only_complete_separated_target_data() {
        let p = classify(
            SUPPORTED_DMI.into(),
            0xff,
            0xff,
            [None; 8],
            [false; 8],
            target_capacities(),
            None,
            true,
        );
        assert!(p.compatible);
        assert_eq!(
            p.topology_evidence,
            TopologyEvidence::SysfsCpuCapacityFallback
        );
        assert!(p.reasons.is_empty());
    }

    #[test]
    fn capacity_fallback_rejects_missing_partial_inverted_and_weak_data() {
        let classify_capacity = |dmi: &str, present: [bool; 8], capacities: [Option<u32>; 8]| {
            classify(
                dmi.into(),
                0xff,
                0xff,
                [None; 8],
                present,
                capacities,
                None,
                true,
            )
        };
        let mut missing = target_capacities();
        missing[7] = None;
        assert!(!classify_capacity(SUPPORTED_DMI, [false; 8], missing).compatible);
        assert!(
            !classify_capacity(
                SUPPORTED_DMI,
                [true, false, false, false, false, false, false, false],
                target_capacities()
            )
            .compatible
        );
        let mut inverted = target_capacities();
        inverted.swap(0, 4);
        assert!(!classify_capacity(SUPPORTED_DMI, [false; 8], inverted).compatible);
        let weak = [
            Some(100),
            Some(100),
            Some(100),
            Some(100),
            Some(84),
            Some(84),
            Some(84),
            Some(84),
        ];
        assert!(!classify_capacity(SUPPORTED_DMI, [false; 8], weak).compatible);
        assert!(!classify_capacity("other", [false; 8], target_capacities()).compatible);
    }
    #[test]
    fn routing_respects_affinity_hotplug_and_cluster_preference() {
        assert_eq!(
            select_cpu(TaskClass::Utility, None, 0xff, 0xff, 1 << 5, 1 << 4),
            Some(5)
        );
        assert_eq!(
            select_cpu(TaskClass::Background, None, 0xff, 0xff, 1 << 6, 1 << 6),
            Some(6)
        );
        assert_eq!(
            select_cpu(TaskClass::Interactive, Some(0), 0xfe, 0x0c, 0xff, 0),
            Some(2)
        );
        assert_eq!(
            select_cpu(TaskClass::General, Some(6), 0xff, 0xff, 0xff, 0),
            Some(6)
        );
        assert_eq!(
            select_cpu(TaskClass::Game, Some(4), 0xff, 0xff, 0xf0, 0xf0),
            Some(4)
        );
    }
}
