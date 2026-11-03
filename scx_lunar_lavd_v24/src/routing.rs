//! Small executable model of the BPF cluster routing and hysteresis rules.
//! It tests policy decisions only; kernel affinity and DSQ behavior need target validation.

use crate::profile::{E_CPUS, P_CPUS};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Gaming,
    Balanced,
    Battery,
    GamingStrict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    General,
    Game,
    Interactive,
    Utility,
    Background,
    Critical,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cluster {
    P,
    E,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AffinityRoute {
    ExactCpu(u32),
    Cluster(Cluster),
    Global,
}

pub const P_CROSS_ROUTE: u32 = 10;
pub const E_CROSS_ROUTE: u32 = 11;
pub const ROUTE_COUNT: u32 = 12;
pub const CLASS_COUNT: u32 = 6;
pub fn dsq_index(class: u32, route: u32) -> Option<u32> {
    (class < CLASS_COUNT && route < ROUTE_COUNT).then_some(route * CLASS_COUNT + class)
}

/// Returns the foreign destination cluster only when a cross-queue task
/// actually starts on the other cluster; dispatch attempts never count.
pub const fn foreign_start_destination(native: Cluster, actual: Cluster) -> Option<Cluster> {
    if matches!(
        (native, actual),
        (Cluster::P, Cluster::E) | (Cluster::E, Cluster::P)
    ) {
        Some(actual)
    } else {
        None
    }
}

/// Natural reclaim means a later enqueue selects the task's remembered native
/// cluster. sched_ext has no asynchronous IPI-style reclaim here.
pub const fn reclaimed_on_enqueue(native: Cluster, selected: Cluster) -> bool {
    matches!(
        (native, selected),
        (Cluster::P, Cluster::P) | (Cluster::E, Cluster::E)
    )
}

/// Cross DSQs accept only complete validated P+E affinity and low-QoS work.
pub fn edge_cross_route(
    eligible: u64,
    available_p: u64,
    available_e: u64,
    class: Class,
    native: Cluster,
) -> Option<u32> {
    let dual = available_p | available_e;
    let class_allowed = matches!(class, Class::General | Class::Utility | Class::Background);
    (class_allowed
        && available_p != 0
        && available_e != 0
        && eligible & available_p == available_p
        && eligible & available_e == available_e
        && eligible & dual == dual)
        .then_some(match native {
            Cluster::P => P_CROSS_ROUTE,
            Cluster::E => E_CROSS_ROUTE,
        })
}

/// Model for the directional, bounded dispatch-time Edge stealing gates.
#[allow(clippy::too_many_arguments)]
pub const fn edge_steal_allowed(
    target: Cluster,
    class: Class,
    native_empty: bool,
    full_dual_affinity: bool,
    game_backlog: bool,
    critical_backlog: bool,
    p_donor_saturated: bool,
    p_backlog: u32,
    e_donor_has_extra: bool,
    hysteresis_elapsed: bool,
) -> bool {
    if !native_empty || !full_dual_affinity || !hysteresis_elapsed {
        return false;
    }
    match target {
        Cluster::P => {
            matches!(class, Class::General | Class::Utility | Class::Background)
                && !game_backlog
                && !critical_backlog
                && e_donor_has_extra
        }
        Cluster::E => matches!(class, Class::General) && p_donor_saturated && p_backlog >= 4,
    }
}

/// Mirrors the bounded class rotation used by the BPF dispatch callback.
pub fn next_class(start: usize, queued_mask: u8, p_cpu: bool) -> Option<(usize, usize)> {
    for offset in 0..6 {
        let candidate = (start + offset) % 6;
        if candidate == 5 && !p_cpu {
            continue;
        }
        if queued_mask & (1 << candidate) != 0 {
            return Some((candidate, (candidate + 1) % 6));
        }
    }
    None
}

/// None means strict policy cannot be satisfied and must request scheduler exit.
pub fn strict_game_affinity_route(
    eligible: u64,
    available_p: u64,
    selected: u32,
) -> Option<AffinityRoute> {
    let p = eligible & available_p;
    if p == 0 {
        return None;
    }
    if p == available_p {
        return Some(AffinityRoute::Cluster(Cluster::P));
    }
    let cpu = if selected < 8 && p & (1 << selected) != 0 {
        selected
    } else {
        p.trailing_zeros()
    };
    Some(AffinityRoute::ExactCpu(cpu))
}

/// Select a drainable DSQ route. `available_*` is the online, scheduler-allowed
/// profile mask; `eligible` is its intersection with the task's cpus_ptr.
pub fn affinity_route(
    eligible: u64,
    available_p: u64,
    available_e: u64,
    preferred: Cluster,
) -> Option<AffinityRoute> {
    if eligible == 0 {
        return None;
    }
    if eligible & (eligible - 1) == 0 {
        return Some(AffinityRoute::ExactCpu(eligible.trailing_zeros()));
    }
    let (selected_available, selected_eligible, other_available, other_eligible, other) =
        match preferred {
            Cluster::P => (
                available_p,
                eligible & available_p,
                available_e,
                eligible & available_e,
                Cluster::E,
            ),
            Cluster::E => (
                available_e,
                eligible & available_e,
                available_p,
                eligible & available_p,
                Cluster::P,
            ),
        };
    if selected_available != 0 && selected_eligible == selected_available {
        Some(AffinityRoute::Cluster(preferred))
    } else if other_available != 0 && other_eligible == other_available {
        Some(AffinityRoute::Cluster(other))
    } else {
        Some(AffinityRoute::Global)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placement {
    pub cluster: Cluster,
    pub cpu: u32,
}

fn cpu_score(cpu: u32, running: u64, hints: &[u8; 8]) -> u32 {
    u32::from(running & (1 << cpu) != 0) * 4 + u32::from(hints[cpu as usize].min(7))
}

fn retain_pressure(cpu: u32, running: u64, hints: &[u8; 8]) -> u32 {
    u32::from(running & (1 << cpu) != 0) * 2 + u32::from(hints[cpu as usize].min(3))
}

#[derive(Clone, Copy, Debug, Default)]
pub struct TaskLoad {
    pub run_samples: u32,
    pub samples: u32,
    pub run_ewma: u64,
    pub wake_ewma: u64,
    pub wait_ewma: u64,
}

pub fn prefer_performance_cluster(class: Class, game_active: bool, s: TaskLoad) -> bool {
    match class {
        Class::Critical | Class::Game => true,
        Class::General | Class::Utility | Class::Background => false,
        Class::Interactive => {
            game_active
                || s.run_samples < 4
                || s.samples < 4
                || s.run_ewma == 0
                || s.run_ewma > u64::MAX / 4
                || s.wake_ewma < 2_000_000
                || s.run_ewma * 4 >= s.wake_ewma
                || s.wait_ewma >= 750_000
        }
    }
}

/// Dynamic interactive placement keeps a partial chosen cluster on an exact
/// eligible CPU instead of admitting it to a shared full-cluster DSQ.
pub fn dynamic_affinity_route(
    eligible: u64,
    available_p: u64,
    available_e: u64,
    placement: Placement,
) -> Option<AffinityRoute> {
    let selected = match placement.cluster {
        Cluster::P => available_p,
        Cluster::E => available_e,
    };
    if eligible & selected != selected && eligible & selected != 0 {
        return Some(AffinityRoute::ExactCpu(placement.cpu));
    }
    affinity_route(eligible, available_p, available_e, placement.cluster)
}

/// Effective task affinity is already intersected with online and scheduler-allowed masks.
pub fn route(
    class: Class,
    critical: bool,
    mode: Mode,
    allowed: u64,
    running: u64,
    hints: [u8; 8],
    p_depth: u64,
    e_depth: u64,
    previous: Option<u32>,
) -> Option<Placement> {
    route_dynamic(
        class,
        critical,
        mode,
        allowed,
        running,
        hints,
        p_depth,
        e_depth,
        previous,
        false,
        TaskLoad::default(),
    )
}

pub fn route_dynamic(
    class: Class,
    critical: bool,
    mode: Mode,
    allowed: u64,
    running: u64,
    hints: [u8; 8],
    p_depth: u64,
    e_depth: u64,
    previous: Option<u32>,
    game_active: bool,
    load: TaskLoad,
) -> Option<Placement> {
    let p = allowed & P_CPUS;
    let e = allowed & E_CPUS;
    if mode == Mode::GamingStrict && class == Class::Game && p == 0 {
        return None;
    }
    let prefer_p = critical
        || (prefer_performance_cluster(class, game_active, load)
            && !(class == Class::Game && mode == Mode::Battery));
    let dynamic_e = class == Class::Interactive && !prefer_p;
    let (primary, secondary, primary_depth) = if prefer_p {
        (p, e, p_depth)
    } else {
        (e, p, e_depth)
    };
    let preferred_cluster = if primary != 0 {
        if prefer_p {
            Cluster::P
        } else {
            Cluster::E
        }
    } else if secondary != 0 {
        if prefer_p {
            Cluster::E
        } else {
            Cluster::P
        }
    } else {
        return None;
    };
    let p_count = p.count_ones() as u64;
    let e_count = e.count_ones() as u64;
    let all_primary_running = if prefer_p {
        p != 0 && running & p == p
    } else {
        e != 0 && running & e == e
    };
    let saturation =
        all_primary_running && primary_depth >= if prefer_p { p_count } else { e_count };
    let overflow_allowed = !critical
        && (dynamic_e
            || match mode {
                Mode::Gaming => matches!(class, Class::Game | Class::General),
                Mode::Balanced => !matches!(class, Class::Utility | Class::Background),
                Mode::Battery => class == Class::Game,
                Mode::GamingStrict => false,
            });
    let chosen = if primary == 0 {
        preferred_cluster
    } else if overflow_allowed && saturation && secondary != 0 {
        if prefer_p {
            Cluster::E
        } else {
            Cluster::P
        }
    } else if prefer_p {
        Cluster::P
    } else {
        Cluster::E
    };
    let candidates = if dynamic_e && saturation && p != 0 && e != 0 {
        p | e // Both eligible under the same bounded gate as select_cpu.
    } else {
        match chosen {
            Cluster::P => p,
            Cluster::E => e,
        }
    };
    let prev_ok = previous.filter(|cpu| *cpu < 8 && candidates & (1 << cpu) != 0);
    if let Some(cpu) = prev_ok {
        if retain_pressure(cpu, running, &hints) <= 2 {
            return Some(Placement {
                cluster: if cpu < 4 { Cluster::P } else { Cluster::E },
                cpu,
            });
        }
    }
    (0..8)
        .filter(|cpu| candidates & (1 << cpu) != 0)
        .min_by_key(|cpu| (cpu_score(*cpu, running, &hints), *cpu))
        .map(|cpu| Placement {
            cluster: if cpu < 4 { Cluster::P } else { Cluster::E },
            cpu,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn light() -> TaskLoad {
        TaskLoad {
            run_samples: 4,
            samples: 4,
            run_ewma: 100_000,
            wake_ewma: 10_000_000,
            wait_ewma: 100_000,
        }
    }

    #[test]
    fn dynamic_preference_thresholds_and_classes() {
        assert!(!prefer_performance_cluster(
            Class::Interactive,
            false,
            light()
        ));
        for class in [Class::Game, Class::Critical, Class::Interactive] {
            assert!(prefer_performance_cluster(class, true, light()));
        }
        for load in [
            TaskLoad::default(),
            TaskLoad {
                run_samples: 3,
                ..light()
            },
            TaskLoad {
                samples: 3,
                ..light()
            },
            TaskLoad {
                run_ewma: 0,
                ..light()
            },
            TaskLoad {
                run_ewma: 2_500_000,
                ..light()
            },
            TaskLoad {
                wake_ewma: 1_999_999,
                ..light()
            },
            TaskLoad {
                wait_ewma: 750_000,
                ..light()
            },
            TaskLoad {
                run_ewma: u64::MAX,
                wake_ewma: u64::MAX,
                ..light()
            },
        ] {
            assert!(prefer_performance_cluster(Class::Interactive, false, load));
        }
        assert!(!prefer_performance_cluster(
            Class::Interactive,
            false,
            TaskLoad {
                wake_ewma: 2_000_000,
                wait_ewma: 749_999,
                ..light()
            }
        ));
        for class in [Class::General, Class::Utility, Class::Background] {
            assert!(!prefer_performance_cluster(class, true, light()));
        }
    }

    #[test]
    fn dynamic_routing_bounded_overflow_and_restricted_affinity() {
        for mode in [
            Mode::Gaming,
            Mode::Balanced,
            Mode::Battery,
            Mode::GamingStrict,
        ] {
            let place = |mask, running, depth, active| {
                route_dynamic(
                    Class::Interactive,
                    false,
                    mode,
                    mask,
                    running,
                    [0; 8],
                    0,
                    depth,
                    None,
                    active,
                    light(),
                )
                .unwrap()
            };
            assert_eq!(place(0xff, 0, 0, false).cluster, Cluster::E);
            assert_eq!(place(0xff, 0, 0, true).cluster, Cluster::P);
            assert_eq!(place(0xff, 0xf0, 3, false).cluster, Cluster::E);
            assert_eq!(place(0xff, 0xf0, 4, false).cluster, Cluster::P);
            assert_eq!(place(0x0f, 0, 0, false).cluster, Cluster::P);
            assert_eq!(place(0x90, 0, 0, false).cluster, Cluster::E);
            for mask in 1..=255 {
                let p = place(mask, 0, 0, false);
                assert_ne!(mask & (1 << p.cpu), 0);
                if mask & 0xf0 != 0 {
                    assert_eq!(p.cluster, Cluster::E);
                }
                if mask & 0xf0 != 0 && mask & 0xf0 != 0xf0 {
                    assert_eq!(
                        dynamic_affinity_route(mask, 0x0f, 0xf0, p),
                        Some(AffinityRoute::ExactCpu(p.cpu))
                    );
                }
            }
        }
    }

    #[test]
    fn general_uses_e_while_interactive_and_game_retain_p_priority() {
        let h = [0u8; 8];
        for mode in [Mode::Gaming, Mode::Balanced] {
            let normal = route(Class::General, false, mode, 0xff, 0, h, 0, 0, None).unwrap();
            assert_eq!(normal.cluster, Cluster::E);
            assert!((4..8).contains(&normal.cpu));
            for class in [Class::Game, Class::Interactive, Class::Critical] {
                let foreground = route(class, false, mode, 0xff, 0, h, 0, 0, None).unwrap();
                assert_eq!(foreground.cluster, Cluster::P);
            }
            assert_eq!(
                route(Class::General, false, mode, 0x0f, 0, h, 0, 0, None)
                    .unwrap()
                    .cluster,
                Cluster::P
            );
            assert_eq!(
                route(Class::General, false, mode, 0xf0, 0, h, 0, 0, None)
                    .unwrap()
                    .cluster,
                Cluster::E
            );
        }
        // Noncritical GENERAL may spill to an idle P when all E CPUs run
        // and the E backlog is at least four tasks, preserving throughput.
        assert_eq!(
            route(
                Class::General,
                false,
                Mode::Gaming,
                0xff,
                0xf0,
                h,
                0,
                4,
                None
            )
            .unwrap()
            .cluster,
            Cluster::P
        );
        assert_eq!(
            route(
                Class::General,
                false,
                Mode::Gaming,
                0xff,
                0xf0,
                h,
                0,
                3,
                None
            )
            .unwrap()
            .cluster,
            Cluster::E
        );
    }

    #[test]
    fn edge_cross_routes_require_full_dual_affinity_and_low_qos() {
        for class in [Class::General, Class::Utility, Class::Background] {
            assert_eq!(
                edge_cross_route(0xff, 0x0f, 0xf0, class, Cluster::P),
                Some(10)
            );
            assert_eq!(
                edge_cross_route(0xff, 0x0f, 0xf0, class, Cluster::E),
                Some(11)
            );
        }
        for class in [Class::Game, Class::Interactive, Class::Critical] {
            assert_eq!(edge_cross_route(0xff, 0x0f, 0xf0, class, Cluster::P), None);
        }
        for mask in [0x01, 0x0f, 0xf0, 0x1f, 0xf1, 0x7f] {
            assert_eq!(
                edge_cross_route(mask, 0x0f, 0xf0, Class::General, Cluster::P),
                None
            );
        }
        assert_eq!(ROUTE_COUNT, 12);
        assert!(P_CROSS_ROUTE < ROUTE_COUNT && E_CROSS_ROUTE < ROUTE_COUNT);
        for route in 0..ROUTE_COUNT {
            for class in 0..CLASS_COUNT {
                assert_eq!(dsq_index(class, route), Some(route * CLASS_COUNT + class));
            }
        }
        assert_eq!(dsq_index(6, 0), None);
        assert_eq!(dsq_index(0, ROUTE_COUNT), None);
    }

    #[test]
    fn edge_steal_preserves_game_exact_affinity_and_directional_thresholds() {
        let p = |class, game, critical| {
            edge_steal_allowed(
                Cluster::P,
                class,
                true,
                true,
                game,
                critical,
                false,
                0,
                true,
                true,
            )
        };
        assert!(p(Class::Background, false, false));
        assert!(!p(Class::Background, true, false));
        assert!(!p(Class::Background, false, true));
        assert!(!p(Class::Game, false, false));
        assert!(!edge_steal_allowed(
            Cluster::E,
            Class::General,
            true,
            true,
            false,
            false,
            false,
            8,
            true,
            true
        ));
        assert!(!edge_steal_allowed(
            Cluster::E,
            Class::General,
            true,
            true,
            false,
            false,
            true,
            3,
            true,
            true
        ));
        assert!(edge_steal_allowed(
            Cluster::E,
            Class::General,
            true,
            true,
            false,
            false,
            true,
            4,
            true,
            true
        ));
        assert!(!edge_steal_allowed(
            Cluster::E,
            Class::Interactive,
            true,
            true,
            false,
            false,
            true,
            8,
            true,
            true
        ));
        assert!(!edge_steal_allowed(
            Cluster::P,
            Class::General,
            false,
            true,
            false,
            false,
            false,
            0,
            true,
            true
        )); // native route not empty
        assert!(!edge_steal_allowed(
            Cluster::P,
            Class::General,
            true,
            false,
            false,
            false,
            false,
            0,
            true,
            true
        )); // exact/pinned tasks never share
        assert!(!edge_steal_allowed(
            Cluster::P,
            Class::General,
            true,
            true,
            false,
            false,
            false,
            0,
            true,
            false
        )); // hysteresis
    }

    #[test]
    fn cross_lifecycle_metrics_require_real_foreign_start_then_native_reenqueue() {
        assert_eq!(foreign_start_destination(Cluster::P, Cluster::P), None);
        assert_eq!(
            foreign_start_destination(Cluster::P, Cluster::E),
            Some(Cluster::E)
        );
        assert_eq!(
            foreign_start_destination(Cluster::E, Cluster::P),
            Some(Cluster::P)
        );
        assert!(reclaimed_on_enqueue(Cluster::P, Cluster::P));
        assert!(!reclaimed_on_enqueue(Cluster::P, Cluster::E));
    }
    const ALL: u64 = P_CPUS | E_CPUS;

    #[test]
    fn mixed_class_rotation_keeps_service_progress_and_skips_critical_on_e() {
        let mut start = 0;
        let mut served = [0; 6];
        for _ in 0..30 {
            let (class, next) = next_class(start, 0b01_1111, false).unwrap();
            served[class] += 1;
            start = next;
        }
        assert!(served[..5].iter().all(|count| *count == 6));
        assert_eq!(served[5], 0);

        let mut start = 0;
        let mut served = [0; 6];
        for _ in 0..36 {
            let (class, next) = next_class(start, 0b11_1111, true).unwrap();
            served[class] += 1;
            start = next;
        }
        assert!(served.iter().all(|count| *count == 6));
    }
    const NONE: [u8; 8] = [0; 8];

    #[test]
    fn affinity_routes_preserve_work_conservation_and_cluster_coverage() {
        use AffinityRoute::{Cluster as ClassQueue, ExactCpu, Global};
        assert_eq!(
            affinity_route(0x0f, 0x0f, 0xf0, Cluster::P),
            Some(ClassQueue(Cluster::P))
        );
        assert_eq!(
            affinity_route(0xf0, 0x0f, 0xf0, Cluster::E),
            Some(ClassQueue(Cluster::E))
        );
        assert_eq!(
            affinity_route(1 << 2, 0x0f, 0xf0, Cluster::P),
            Some(ExactCpu(2))
        );
        assert_eq!(
            affinity_route(1 << 6, 0x0f, 0xf0, Cluster::E),
            Some(ExactCpu(6))
        );
        assert_eq!(affinity_route(0b0011, 0x0f, 0xf0, Cluster::P), Some(Global));
        assert_eq!(
            affinity_route(0b0011_0000, 0x0f, 0xf0, Cluster::E),
            Some(Global)
        );
        assert_eq!(
            affinity_route((1 << 0) | (1 << 4), 0x0f, 0xf0, Cluster::P),
            Some(Global)
        );
        assert_eq!(
            affinity_route(0x1f, 0x0f, 0xf0, Cluster::P),
            Some(ClassQueue(Cluster::P))
        );
        assert_eq!(
            affinity_route(0xf1, 0x0f, 0xf0, Cluster::P),
            Some(ClassQueue(Cluster::E))
        );
        assert_eq!(affinity_route(0, 0x0f, 0xf0, Cluster::P), None);
        // With CPUs 2-3 offline, the complete available P set is CPUs 0-1.
        assert_eq!(
            affinity_route(0b0011, 0b0011, 0xf0, Cluster::P),
            Some(ClassQueue(Cluster::P))
        );
    }

    #[test]
    fn every_nonempty_subset_of_eight_cpus_gets_a_route_with_no_out_of_mask_cpu() {
        for eligible in 1u64..=0xff {
            for preferred in [Cluster::P, Cluster::E] {
                let route_decision = affinity_route(eligible, 0x0f, 0xf0, preferred).unwrap();
                match route_decision {
                    AffinityRoute::ExactCpu(cpu) => assert_ne!(eligible & (1 << cpu), 0),
                    AffinityRoute::Cluster(cluster) => {
                        let cluster_mask = match cluster {
                            Cluster::P => 0x0f,
                            Cluster::E => 0xf0,
                        };
                        assert_ne!(eligible & cluster_mask, 0);
                        assert_eq!(eligible & cluster_mask, cluster_mask);
                    }
                    AffinityRoute::Global => assert_ne!(eligible, 0),
                }
                // Every class/mode placement result is a member of the task mask.
                for class in [
                    Class::General,
                    Class::Game,
                    Class::Interactive,
                    Class::Utility,
                    Class::Background,
                ] {
                    for mode in [
                        Mode::Gaming,
                        Mode::Balanced,
                        Mode::Battery,
                        Mode::GamingStrict,
                    ] {
                        let decision = route(class, false, mode, eligible, 0, [0; 8], 0, 0, None);
                        if mode == Mode::GamingStrict
                            && class == Class::Game
                            && eligible & P_CPUS == 0
                        {
                            assert_eq!(decision, None);
                            continue;
                        }
                        let placement = decision.unwrap();
                        assert_ne!(
                            eligible & (1 << placement.cpu),
                            0,
                            "mask={eligible:#04x}, class={class:?}, mode={mode:?}, cpu={}",
                            placement.cpu
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn gaming_prefers_p_and_spills_only_after_p_backlog_saturates_p_set() {
        let p = route(Class::Game, false, Mode::Gaming, ALL, 0, NONE, 4, 0, None).unwrap();
        assert_eq!(p.cluster, Cluster::P);
        let overflow = route(
            Class::Game,
            false,
            Mode::Gaming,
            ALL,
            P_CPUS,
            NONE,
            4,
            0,
            None,
        )
        .unwrap();
        assert_eq!(overflow.cluster, Cluster::E);
    }

    #[test]
    fn gaming_strict_never_spills_game_work_from_available_p_to_e() {
        let placement = route(
            Class::Game,
            false,
            Mode::GamingStrict,
            ALL,
            P_CPUS,
            NONE,
            64,
            0,
            None,
        )
        .unwrap();
        assert_eq!(placement.cluster, Cluster::P);
        assert!(P_CPUS & (1 << placement.cpu) != 0);

        // An impossible strict request must exit rather than silently spill.
        let affinity_fallback = route(
            Class::Game,
            false,
            Mode::GamingStrict,
            E_CPUS,
            0,
            NONE,
            0,
            0,
            None,
        );
        assert_eq!(affinity_fallback, None);
    }

    #[test]
    fn strict_affinity_routes_never_escape_eligible_p_for_all_masks_and_hints() {
        for mask in 0u64..=255 {
            for selected in 0..=8 {
                match strict_game_affinity_route(mask, P_CPUS, selected) {
                    None => assert_eq!(mask & P_CPUS, 0),
                    Some(AffinityRoute::Cluster(cluster)) => {
                        assert_eq!(cluster, Cluster::P);
                        assert_eq!(mask & P_CPUS, P_CPUS);
                    }
                    Some(AffinityRoute::ExactCpu(cpu)) => {
                        assert_ne!(mask & P_CPUS & (1 << cpu), 0);
                    }
                    Some(AffinityRoute::Global) => {
                        panic!("strict must not use global in a valid run")
                    }
                }
            }
        }
        assert_eq!(
            strict_game_affinity_route(0xf3, P_CPUS, 6),
            Some(AffinityRoute::ExactCpu(0))
        );
    }

    #[test]
    fn affinity_forces_e_or_p_and_critical_uses_e_only_fallback() {
        assert_eq!(
            route(Class::Game, false, Mode::Gaming, 0xf0, 0, NONE, 0, 0, None)
                .unwrap()
                .cluster,
            Cluster::E
        );
        assert_eq!(
            route(
                Class::Utility,
                false,
                Mode::Balanced,
                0x0f,
                0,
                NONE,
                0,
                0,
                None
            )
            .unwrap()
            .cluster,
            Cluster::P
        );
        assert_eq!(
            route(Class::Game, true, Mode::Gaming, 0xf0, 0, NONE, 0, 0, None)
                .unwrap()
                .cluster,
            Cluster::E
        );
    }

    #[test]
    fn critical_and_utility_do_not_overflow_and_battery_game_prefers_e() {
        assert_eq!(
            route(
                Class::Game,
                true,
                Mode::Gaming,
                ALL,
                P_CPUS,
                NONE,
                8,
                0,
                None
            )
            .unwrap()
            .cluster,
            Cluster::P
        );
        assert_eq!(
            route(
                Class::Utility,
                false,
                Mode::Balanced,
                ALL,
                E_CPUS,
                NONE,
                0,
                8,
                None
            )
            .unwrap()
            .cluster,
            Cluster::E
        );
        assert_eq!(
            route(Class::Game, false, Mode::Battery, ALL, 0, NONE, 0, 0, None)
                .unwrap()
                .cluster,
            Cluster::E
        );
        assert_eq!(
            route(
                Class::Interactive,
                false,
                Mode::Balanced,
                ALL,
                0,
                NONE,
                0,
                0,
                None
            )
            .unwrap()
            .cluster,
            Cluster::P
        );
        assert_eq!(
            route(
                Class::Background,
                false,
                Mode::Balanced,
                ALL,
                0,
                NONE,
                0,
                0,
                None
            )
            .unwrap()
            .cluster,
            Cluster::E
        );
        assert_eq!(
            route(
                Class::Interactive,
                false,
                Mode::Gaming,
                ALL,
                P_CPUS,
                NONE,
                8,
                0,
                None
            )
            .unwrap()
            .cluster,
            Cluster::P
        );
    }

    #[test]
    fn hysteresis_retains_quiet_previous_cpu_but_load_pressure_can_move_it() {
        assert_eq!(
            route(
                Class::Game,
                false,
                Mode::Gaming,
                ALL,
                0,
                NONE,
                0,
                0,
                Some(2)
            )
            .unwrap()
            .cpu,
            2
        );
        let mut hints = NONE;
        hints[2] = 7;
        assert_ne!(
            route(
                Class::Game,
                false,
                Mode::Gaming,
                ALL,
                0,
                hints,
                0,
                0,
                Some(2)
            )
            .unwrap()
            .cpu,
            2
        );
    }

    #[test]
    fn empty_affinity_has_no_model_placement() {
        assert_eq!(
            route(
                Class::General,
                false,
                Mode::Balanced,
                0,
                0,
                NONE,
                0,
                0,
                None
            ),
            None
        );
    }

    #[test]
    fn queue_depth_only_controls_overflow_not_per_cpu_score() {
        let hints = [0, 2, 4, 1, 7, 0, 3, 1];
        let running = 0b0101_0010;
        assert_eq!(
            route(
                Class::Game,
                false,
                Mode::Gaming,
                ALL,
                running,
                hints,
                4,
                0,
                None
            )
            .unwrap()
            .cpu,
            route(
                Class::Game,
                false,
                Mode::Gaming,
                ALL,
                running,
                hints,
                40,
                0,
                None
            )
            .unwrap()
            .cpu,
        );
        assert_eq!(
            route(
                Class::Game,
                false,
                Mode::Gaming,
                ALL,
                P_CPUS,
                hints,
                3,
                0,
                None
            )
            .unwrap()
            .cluster,
            Cluster::P,
        );
        assert_eq!(
            route(
                Class::Game,
                false,
                Mode::Gaming,
                ALL,
                P_CPUS,
                hints,
                40,
                0,
                None
            )
            .unwrap()
            .cluster,
            Cluster::E,
        );
    }
}
