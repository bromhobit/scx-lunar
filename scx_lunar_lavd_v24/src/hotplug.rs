pub const EXPECTED_MASK: u64 = 0xff;

/// Two matching full-topology snapshots are required before attaching. Callers
/// take the snapshots 500 ms apart; non-full snapshots reset the gate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StableTopology {
    consecutive_full: u8,
}

impl StableTopology {
    pub fn observe(&mut self, online: u64, allowed: u64, inspected_online: u64) -> bool {
        if online == EXPECTED_MASK && allowed == EXPECTED_MASK && inspected_online == EXPECTED_MASK
        {
            self.consecutive_full = self.consecutive_full.saturating_add(1).min(2);
        } else {
            self.consecutive_full = 0;
        }
        self.consecutive_full >= 2
    }
}

pub fn recovery_is_justified(
    _saw_non_full_while_running: bool,
    online_after_exit: Option<u64>,
) -> bool {
    // A recent partial topology sample can precede an unrelated BPF failure.
    // Fail closed unless a CPU is offline when the scheduler actually exits.
    // This can miss extremely short hotplug transitions, intentionally.
    online_after_exit.is_some_and(|mask| mask != EXPECTED_MASK)
}

pub fn retry_backoff(failed_attempts: u32) -> std::time::Duration {
    // 1, 2, 4, 8 seconds, then capped. The first delay exceeds 750 ms.
    let shift = failed_attempts.saturating_sub(1).min(3);
    std::time::Duration::from_millis(1000u64 << shift)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateDecision {
    Stop,
    Wait,
    Attach,
}

pub fn gate_decision(stop_requested: bool, stable_full_topology: bool) -> GateDecision {
    if stop_requested {
        GateDecision::Stop
    } else if stable_full_topology {
        GateDecision::Attach
    } else {
        GateDecision::Wait
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Callback {
    CpuOnline(u32),
    CpuOffline(u32),
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    ExitSchedExtToKernelFallback,
}

/// Model the policy used by both struct_ops callbacks. This does not emulate
/// kernel callbacks or prove that the target verifier accepts the BPF object.
#[cfg(test)]
fn on_topology_change(initial_online_mask: u64, callback: Callback) -> Option<Action> {
    let (cpu, online) = match callback {
        Callback::CpuOnline(cpu) => (cpu, true),
        Callback::CpuOffline(cpu) => (cpu, false),
    };
    let was_online = cpu < 64 && initial_online_mask & (1u64 << cpu) != 0;
    if was_online == online {
        None
    } else {
        Some(Action::ExitSchedExtToKernelFallback)
    }
}

#[test]
fn only_changes_from_the_initial_topology_fail_closed() {
    let initial = 0xff;
    assert_eq!(on_topology_change(initial, Callback::CpuOnline(0)), None);
    assert_eq!(on_topology_change(initial, Callback::CpuOffline(8)), None);
    for event in [Callback::CpuOnline(8), Callback::CpuOffline(0)] {
        assert_eq!(
            on_topology_change(initial, event),
            Some(Action::ExitSchedExtToKernelFallback)
        );
    }
}

#[test]
fn fail_closed_path_preserves_task_progress_through_kernel_fallback() {
    // A route is not rewritten to another custom DSQ: exiting sched_ext hands
    // sched_ext-owned runnable tasks back to the kernel scheduler's fallback.
    // Exact callback/DSQ lifecycle behavior still requires a target runtime test.
    let queued_exact = Callback::CpuOffline(0);
    assert_eq!(
        on_topology_change(0xff, queued_exact),
        Some(Action::ExitSchedExtToKernelFallback)
    );
}

#[test]
fn full_topology_requires_two_stable_samples() {
    let mut gate = StableTopology::default();
    assert!(!gate.observe(0xff, 0xff, 0xff));
    assert!(gate.observe(0xff, 0xff, 0xff));
}

#[test]
fn partial_topology_waits_and_resets_stability() {
    let mut gate = StableTopology::default();
    assert!(!gate.observe(0xff, 0xff, 0xff));
    assert!(!gate.observe(0x0f, 0xff, 0x0f));
    assert!(!gate.observe(0xff, 0xff, 0xff));
    assert!(gate.observe(0xff, 0xff, 0xff));
}

#[test]
fn kernel_exit_without_hotplug_evidence_is_fatal() {
    assert!(!recovery_is_justified(false, Some(0xff)));
    assert!(!recovery_is_justified(false, None));
    assert!(!recovery_is_justified(true, Some(0xff)));
    assert!(recovery_is_justified(false, Some(0x0f)));
    assert!(recovery_is_justified(true, Some(0x0f)));
}

#[test]
fn retries_back_off_and_are_bounded_by_the_supervisor_budget() {
    assert_eq!(retry_backoff(1), std::time::Duration::from_millis(1000));
    assert!(retry_backoff(1) >= std::time::Duration::from_millis(750));
    assert_eq!(retry_backoff(2), std::time::Duration::from_millis(2000));
    assert_eq!(retry_backoff(99), std::time::Duration::from_millis(8000));
}

#[test]
fn sigterm_stop_state_is_observed_while_waiting() {
    assert_eq!(gate_decision(false, false), GateDecision::Wait);
    assert_eq!(gate_decision(true, false), GateDecision::Stop);
    assert_eq!(gate_decision(true, true), GateDecision::Stop);
}
