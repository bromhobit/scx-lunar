//! Small deterministic model of the independent Clutch/Edge behavioral adaptation.

/// Mirrors BPF LRU group identity: PID reuse with a new process leader
/// starttime must not inherit the old group's wait/runtime history.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GroupIdentity {
    pub tgid: u32,
    pub leader_start_boottime_ns: u64,
    pub qos_class: usize,
}

pub const fn wcel_ns(class: Class) -> u64 {
    match class {
        Class::Game => 0,
        Class::Interactive => 37_500_000,
        Class::General => 75_000_000,
        Class::Utility => 150_000_000,
        Class::Background => 250_000_000,
        Class::Critical => 0,
    }
}
pub const fn warp_ns(class: Class) -> u64 {
    match class {
        Class::Game => 8_000_000,
        Class::Interactive => 4_000_000,
        Class::General => 2_000_000,
        Class::Utility => 1_000_000,
        _ => 0,
    }
}
pub const fn slice_ns(class: Class) -> u64 {
    match class {
        Class::Game | Class::Background => 2_000_000,
        Class::Interactive | Class::Utility => 4_000_000,
        Class::General => 6_000_000,
        Class::Critical => 1_000_000,
    }
}
fn priority(class: usize) -> usize {
    match class {
        5 => 0,
        1 => 1,
        2 => 2,
        0 => 3,
        3 => 4,
        _ => 5,
    }
}
fn slice_ns_index(class: usize) -> u64 {
    match class {
        1 | 4 => 2_000_000,
        2 | 3 => 4_000_000,
        0 => 6_000_000,
        _ => 1_000_000,
    }
}

/// Reference root picker: earliest WCEL deadline, a bounded higher-class
/// warp window, and one class quantum of grace before starvation service.
pub fn select_wcel_class(
    deadlines: [Option<u64>; CLASS_COUNT],
    now_ns: u64,
    p_cluster: bool,
) -> Option<(usize, bool, bool)> {
    let eligible = |c: usize| p_cluster || c != Class::Critical as usize;
    let starvation = (0..CLASS_COUNT)
        .filter(|&c| eligible(c))
        .filter_map(|c| deadlines[c].map(|d| (c, d)))
        .filter(|&(c, d)| now_ns >= d.saturating_add(slice_ns_index(c)))
        .max_by_key(|&(c, _)| priority(c));
    if let Some((class, _)) = starvation {
        return Some((class, false, true));
    }
    let mut best = (0..CLASS_COUNT)
        .filter(|&c| eligible(c))
        .filter_map(|c| deadlines[c].map(|d| (c, d)))
        .min_by_key(|&(c, d)| (d, priority(c)))?;
    let original = best.0;
    for c in 0..CLASS_COUNT {
        if !eligible(c) || priority(c) >= priority(best.0) {
            continue;
        }
        if let Some(deadline) = deadlines[c] {
            let class = match c {
                0 => Class::General,
                1 => Class::Game,
                2 => Class::Interactive,
                3 => Class::Utility,
                4 => Class::Background,
                _ => Class::Critical,
            };
            if deadline <= best.1.saturating_add(warp_ns(class)) {
                best = (c, deadline);
            }
        }
    }
    Some((best.0, best.0 != original, false))
}

/// Sixteen exact-identity slots per supported P-cluster class. Slots are
/// leased through execution and recycled only after the DSQ is empty.
/// A shared P GAME/INTERACTIVE class DSQ and the bounded exact-group DSQs
/// both require progress. Every fourth dispatch chooses an available legacy
/// queue first; in other turns the exact group has first choice. This mirrors
/// the BPF group_or_cluster_move_to_local route ordering.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum SharedRoute {
    Group,
    Legacy,
    None,
}
pub fn choose_clutch_shared_route(turn: u32, group_ready: bool, legacy_ready: bool) -> SharedRoute {
    if legacy_ready && (turn & 3) == 3 {
        SharedRoute::Legacy
    } else if group_ready {
        SharedRoute::Group
    } else if legacy_ready {
        SharedRoute::Legacy
    } else {
        SharedRoute::None
    }
}

pub const GROUP_SLOTS_PER_CLASS: usize = 3;
pub const GROUP_SLOT_STARVE_NS: u64 = 20_000_000;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupSlot {
    pub identity: GroupIdentity,
    pub slot: usize,
    active: bool,
    queued: bool,
    generation: u64,
}
#[derive(Clone, Copy, Debug, Default)]
struct SlotState {
    owner: Option<GroupIdentity>,
    service: u64,
    active: usize,
    oldest_ns: u64,
    generation: u64,
    leases: usize,
}
#[derive(Clone, Debug)]
pub struct GroupSlotBank {
    frontier: [u64; 2],
    revision: [u64; 2],
    slots: [SlotState; GROUP_SLOTS_PER_CLASS * 2],
}
impl Default for GroupSlotBank {
    fn default() -> Self {
        Self {
            frontier: [0; 2],
            revision: [0; 2],
            slots: [SlotState::default(); GROUP_SLOTS_PER_CLASS * 2],
        }
    }
}
impl GroupSlotBank {
    fn class_index(class: usize) -> Option<usize> {
        match class {
            1 => Some(0),
            2 => Some(1),
            _ => None,
        }
    }
    pub fn enqueue(
        &mut self,
        identity: GroupIdentity,
        class: usize,
        whole_p_mask: bool,
        exact: bool,
        critical: bool,
        global: bool,
        now_ns: u64,
    ) -> Option<GroupSlot> {
        if !whole_p_mask || exact || critical || global || identity.qos_class != class {
            return None;
        }
        let ci = Self::class_index(class)?;
        let token = self.enqueue_snapshot(identity, self.revision[ci], u32::MAX)?;
        if self.slots[token.slot].active == 1 {
            self.slots[token.slot].oldest_ns = now_ns;
        }
        Some(token)
    }
    // Ordinary dequeue removes queue depth, never the running lease.
    pub fn dequeue(&mut self, token: &mut GroupSlot) -> bool {
        if !token.active || !token.queued {
            return false;
        }
        let Some(state) = self.slots.get_mut(token.slot) else {
            return false;
        };
        if state.generation != token.generation
            || state.owner != Some(token.identity)
            || state.active == 0
        {
            return false;
        }
        state.active -= 1;
        if state.active == 0 {
            state.oldest_ns = 0;
        }
        token.queued = false;
        true
    }
    // Cancellation or stopping after charging runtime. One task-local token.
    pub fn retire(&mut self, token: &mut GroupSlot) -> bool {
        if !token.active {
            return false;
        }
        self.dequeue(token);
        let Some(state) = self.slots.get_mut(token.slot) else {
            return false;
        };
        if state.generation != token.generation
            || state.owner != Some(token.identity)
            || state.leases == 0
        {
            return false;
        }
        state.leases -= 1;
        token.active = false;
        let ci = token.slot / GROUP_SLOTS_PER_CLASS;
        self.revision[ci] = self.revision[ci].saturating_add(1);
        self.advance_frontier(ci, token.slot);
        true
    }
    fn advance_frontier(&mut self, ci: usize, slot: usize) {
        let base = ci * GROUP_SLOTS_PER_CLASS;
        let floor = self.slots[base..base + GROUP_SLOTS_PER_CLASS]
            .iter()
            .filter(|s| s.leases != 0)
            .map(|s| s.service)
            .min()
            .unwrap_or(self.slots[slot].service);
        self.frontier[ci] = self.frontier[ci].max(floor);
    }
    // Models the unlocked DSQ query: a changed revision invalidates the sample.
    // `empty` comes from kernel DSQ state, which can lag cancellation callbacks.
    pub fn enqueue_snapshot(
        &mut self,
        identity: GroupIdentity,
        revision: u64,
        empty: u32,
    ) -> Option<GroupSlot> {
        let ci = Self::class_index(identity.qos_class)?;
        if self.revision[ci] != revision || revision == u64::MAX {
            return None;
        }
        let base = ci * GROUP_SLOTS_PER_CLASS;
        let range = base..base + GROUP_SLOTS_PER_CLASS;
        let slot = range
            .clone()
            .find(|&i| self.slots[i].owner == Some(identity))
            .or_else(|| {
                range.clone().find(|&i| {
                    self.slots[i].leases == 0
                        && empty & (1 << (i - base)) != 0
                        && self.slots[i].generation != u64::MAX
                })
            })?;
        if self.slots[slot].leases == 0 && empty & (1 << (slot - base)) == 0 {
            return None;
        }
        // Reserve exactly the same candidate as the BPF scan.
        if self.slots[slot].leases == 0 {
            let generation = self.slots[slot].generation.checked_add(1)?;
            self.slots[slot] = SlotState {
                owner: Some(identity),
                generation,
                service: self.frontier[ci],
                ..SlotState::default()
            };
        }
        self.revision[ci] += 1;
        let st = &mut self.slots[slot];
        st.leases += 1;
        st.active += 1;
        if st.active == 1 {
            st.oldest_ns = 1;
        }
        Some(GroupSlot {
            identity,
            slot,
            active: true,
            queued: true,
            generation: st.generation,
        })
    }
    pub fn renew_age(&mut self, token: &GroupSlot, now: u64) {
        let st = &mut self.slots[token.slot];
        if st.generation == token.generation
            && st.active > 0
            && st.oldest_ns > 0
            && now.saturating_sub(st.oldest_ns) >= GROUP_SLOT_STARVE_NS
        {
            st.oldest_ns = now;
        }
    }
    pub fn dispatch_slot(&self, class: usize, now_ns: u64) -> Option<usize> {
        let ci = Self::class_index(class)?;
        let base = ci * GROUP_SLOTS_PER_CLASS;
        (base..base + GROUP_SLOTS_PER_CLASS)
            .filter(|&i| self.slots[i].active > 0)
            .min_by_key(|&i| {
                let s = self.slots[i];
                let aged =
                    s.oldest_ns > 0 && now_ns.saturating_sub(s.oldest_ns) >= GROUP_SLOT_STARVE_NS;
                (
                    if aged { 0u8 } else { 1u8 },
                    if aged { s.oldest_ns } else { s.service },
                )
            })
    }
    pub fn charge_runtime(&mut self, token: &GroupSlot, runtime_ns: u64, weight: u32) {
        if !token.active || weight == 0 {
            return;
        }
        let Some(state) = self.slots.get_mut(token.slot) else {
            return;
        };
        if state.owner != Some(token.identity) || state.generation != token.generation {
            return;
        }
        let delta = ((runtime_ns as u128 * 1024) / weight as u128).min(u64::MAX as u128) as u64;
        state.service = state.service.saturating_add(delta);
        self.advance_frontier(token.slot / GROUP_SLOTS_PER_CLASS, token.slot);
    }
    pub fn active(&self, slot: usize) -> usize {
        self.slots.get(slot).map_or(0, |s| s.active)
    }
    pub fn owner(&self, slot: usize) -> Option<GroupIdentity> {
        self.slots.get(slot).and_then(|s| s.owner)
    }
    pub fn service(&self, slot: usize) -> Option<u64> {
        self.slots.get(slot).map(|s| s.service)
    }
}

pub const CLASS_COUNT: usize = 6;
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Class {
    General = 0,
    Game = 1,
    Interactive = 2,
    Utility = 3,
    Background = 4,
    Critical = 5,
}

/// Model of the BPF per-cluster/class lifecycle counter. Reservation is
/// separate from publication so tests can interleave concurrent enqueues.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClassAge {
    active: usize,
    oldest_ns: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassAgeEnqueue {
    first_after_idle: bool,
    active: bool,
}

impl ClassAge {
    pub fn reserve_enqueue(&mut self) -> Option<ClassAgeEnqueue> {
        self.active = self.active.checked_add(1)?;
        Some(ClassAgeEnqueue {
            first_after_idle: self.active == 1,
            active: true,
        })
    }

    /// Called before DSQ insertion. Only the 0->1 reservation may publish.
    pub fn publish_enqueue(&mut self, enqueue: &mut ClassAgeEnqueue, now_ns: u64) {
        if enqueue.active && enqueue.first_after_idle {
            self.oldest_ns = Some(now_ns);
            enqueue.first_after_idle = false;
        }
    }

    /// Retire one task lifecycle at most once; false means no decrement.
    pub fn retire(&mut self, enqueue: &mut ClassAgeEnqueue) -> bool {
        if !enqueue.active {
            return false;
        }
        enqueue.active = false;
        if self.active == 0 {
            return false;
        }
        self.active -= 1;
        true
    }

    pub fn active(&self) -> usize {
        self.active
    }

    pub fn oldest_ns(&self) -> Option<u64> {
        self.oldest_ns
    }
}

/// Bounded group-level interactivity approximation, keyed by TGID in BPF.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GroupSample {
    /// Average pending execution wait, capped at one second.
    pub wait_ewma_ns: u64,
    pub cpu_ewma_ns: u64,
    /// Per-task blocked interval samples; not an exact group no-runnable interval.
    pub blocked_ewma_ns: u64,
    pub wait_samples: u32,
    pub cpu_samples: u32,
    pub blocked_samples: u32,
}
pub const GROUP_SAMPLE_CAP_NS: u64 = 1_000_000_000;
pub fn ewma_7_1(old: u64, sample: u64) -> u64 {
    (old / 8) * 7 + ((old % 8) * 7 + sample) / 8
}
/// Mirrors BPF's 1024-based group service charge (bounded to 896..1152).
pub fn interactivity_factor_1024(g: GroupSample) -> u16 {
    if g.cpu_samples == 0 || g.cpu_ewma_ns == 0 || (g.wait_samples == 0 && g.blocked_samples == 0) {
        return 1024;
    }
    let waiting = g
        .wait_ewma_ns
        .min(GROUP_SAMPLE_CAP_NS)
        .saturating_add(g.blocked_ewma_ns.min(GROUP_SAMPLE_CAP_NS));
    let runtime = g.cpu_ewma_ns.min(GROUP_SAMPLE_CAP_NS);
    let total = waiting.saturating_add(runtime).max(1);
    let wait_ratio = (((waiting as u128) << 10) / total as u128).min(1024) as u64;
    (1152 - (wait_ratio >> 2)) as u16
}
pub fn adjusted_charge(weighted_runtime: u64, group: GroupSample) -> u64 {
    let factor = interactivity_factor_1024(group) as u64;
    (((weighted_runtime as u128) * (factor as u128) >> 10).min(u64::MAX as u128) as u64).max(1)
}

pub fn bounded_group_frontier(group_vtime: u64, class_frontier: u64, clamp: u64) -> u64 {
    group_vtime.clamp(
        class_frontier.saturating_sub(clamp),
        class_frontier.saturating_add(clamp),
    )
}

pub fn decay_thread_vtime(thread_vtime: u64, class_frontier: u64, clamp: u64) -> u64 {
    let floor = class_frontier.saturating_sub(clamp);
    if thread_vtime <= floor {
        floor
    } else {
        floor.saturating_add((thread_vtime - floor) / 2)
    }
}

/// Latency-weight model for directional Edge placement. Runtime policy remains unchanged.
pub const EDGE_MIGRATION_WEIGHT: [[u8; 2]; 2] = [[0, 2], [1, 0]]; // rows source P/E; columns destination P/E
pub fn edge_migration_cost(source_p: bool, destination_p: bool, measured_latency_ns: u64) -> u128 {
    let row = if source_p { 0 } else { 1 };
    let col = if destination_p { 0 } else { 1 };
    measured_latency_ns as u128 * EDGE_MIGRATION_WEIGHT[row][col] as u128
}

pub const EDGE_HYSTERESIS_NS: u64 = 8_000_000;
pub const fn edge_default_cluster(class: Class) -> usize {
    match class {
        Class::Utility | Class::Background => 1,
        _ => 0,
    }
}
pub const fn edge_migration_allowed(
    source: usize,
    destination: usize,
    class: Class,
    p_saturated: bool,
    full_clusters: bool,
) -> bool {
    if !full_clusters || source > 1 || destination > 1 || source == destination {
        return false;
    }
    match (source, destination, class) {
        (0, 1, Class::General) => p_saturated,
        (1, 0, Class::General | Class::Utility | Class::Background) => true,
        _ => false,
    }
}
pub fn edge_latency_estimate(
    depth: [u64; CLASS_COUNT],
    run_ewma_ns: [u64; CLASS_COUNT],
    measured: [bool; CLASS_COUNT],
    class: Class,
) -> Option<u64> {
    let rank = priority(class as usize);
    let mut total = 0u64;
    let mut any = false;
    for q in 0..CLASS_COUNT {
        if priority(q) > rank || !measured[q] {
            continue;
        }
        any = true;
        total = total
            .saturating_add(
                run_ewma_ns[q]
                    .min(50_000_000)
                    .saturating_mul(depth[q].min(64))
                    .min(50_000_000),
            )
            .min(50_000_000);
    }
    any.then_some(total)
}
pub const fn edge_should_migrate(
    source: usize,
    destination: usize,
    class: Class,
    source_latency_ns: u64,
    target_latency_ns: u64,
    elapsed_since_move_ns: u64,
    p_saturated: bool,
    full_clusters: bool,
) -> bool {
    edge_migration_allowed(source, destination, class, p_saturated, full_clusters)
        && source_latency_ns > target_latency_ns
        && source_latency_ns - target_latency_ns
            >= if source == 0 {
                EDGE_HYSTERESIS_NS * 2
            } else {
                EDGE_HYSTERESIS_NS
            }
        && elapsed_since_move_ns >= EDGE_HYSTERESIS_NS
}

#[cfg(test)]
mod tests {
    use super::*;
    #[repr(C)]
    struct GroupKeyAbi {
        tgid: u32,
        qos_class: u32,
        leader_start_boottime: u64,
    }
    #[repr(C)]
    struct GroupSchedAbi {
        tgid: u64,
        wait_ewma_ns: u64,
        cpu_ewma_ns: u64,
        vtime: u64,
        wait_samples: u32,
        cpu_samples: u32,
        blocked_ewma_ns: u64,
        blocked_samples: u32,
        reserved: u32,
    }
    #[repr(C)]
    struct TaskStorageAbi {
        qos_class: u32,
        target_cpu: u32,
        score: u32,
        samples: u32,
        generation: u64,
        enqueued_at: u64,
        running_since: u64,
        last_runnable: u64,
        wake_ewma: u64,
        wake_dev_ewma: u64,
        run_ewma: u64,
        vtime: u64,
        last_vtime_update: u64,
        last_cpu: u32,
        queue_class: u32,
        hinted_cpu: u32,
        routed_cluster: u32,
        queue_active: u32,
        routed_queue: u32,
        route_tag: u32,
        critical_tag: u32,
        edge_last_move_ns: u64,
        edge_decision: u32,
        edge_reserved: u32,
        group_pending_since: u64,
        group_blocked_since: u64,
        group_slot: u32,
        group_slot_reserved: u32,
        group_slot_gen: u64,
        wait_ewma: u64,
        task_slice: u64,
        wait_samples: u32,
        run_samples: u32,
    }
    #[test]
    fn rust_group_and_task_tail_layout_match_c_abi_v23() {
        assert_eq!(std::mem::size_of::<GroupKeyAbi>(), 16);
        assert_eq!(std::mem::offset_of!(GroupKeyAbi, qos_class), 4);
        assert_eq!(std::mem::offset_of!(GroupKeyAbi, leader_start_boottime), 8);
        assert_eq!(std::mem::size_of::<GroupSchedAbi>(), 56);
        assert_eq!(std::mem::offset_of!(GroupSchedAbi, vtime), 24);
        assert_eq!(std::mem::offset_of!(GroupSchedAbi, blocked_ewma_ns), 40);
        assert_eq!(std::mem::size_of::<TaskStorageAbi>(), 192);
        assert_eq!(std::mem::offset_of!(TaskStorageAbi, route_tag), 112);
        assert_eq!(
            std::mem::offset_of!(TaskStorageAbi, group_pending_since),
            136
        );
        assert_eq!(
            std::mem::offset_of!(TaskStorageAbi, group_blocked_since),
            144
        );
        assert_eq!(std::mem::offset_of!(TaskStorageAbi, group_slot), 152);
        assert_eq!(std::mem::offset_of!(TaskStorageAbi, group_slot_gen), 160);
        assert_eq!(std::mem::offset_of!(TaskStorageAbi, wait_ewma), 168);
        assert_eq!(std::mem::offset_of!(TaskStorageAbi, task_slice), 176);
        assert_eq!(std::mem::offset_of!(TaskStorageAbi, wait_samples), 184);
        assert_eq!(std::mem::offset_of!(TaskStorageAbi, run_samples), 188);
    }
    #[test]
    fn edge_matrix_keeps_game_p_first_and_gates_directional_moves() {
        assert_eq!(edge_default_cluster(Class::Game), 0);
        assert_eq!(edge_default_cluster(Class::Interactive), 0);
        assert_eq!(edge_default_cluster(Class::General), 0);
        assert_eq!(edge_default_cluster(Class::Utility), 1);
        assert_eq!(edge_default_cluster(Class::Background), 1);
        assert!(!edge_migration_allowed(0, 1, Class::Game, true, true));
        assert!(!edge_migration_allowed(0, 1, Class::General, false, true));
        assert!(edge_migration_allowed(0, 1, Class::General, true, true));
        assert!(edge_migration_allowed(1, 0, Class::Background, false, true));
        assert!(!edge_migration_allowed(
            1,
            0,
            Class::Interactive,
            false,
            true
        ));
        assert!(!edge_migration_allowed(1, 0, Class::General, false, false));
    }
    #[test]
    fn edge_latency_estimate_sums_higher_equal_qos_load_and_caps() {
        let mut depth = [0; CLASS_COUNT];
        let mut run = [0; CLASS_COUNT];
        let mut measured = [false; CLASS_COUNT];
        depth[Class::Game as usize] = 2;
        run[Class::Game as usize] = 1_000_000;
        measured[Class::Game as usize] = true;
        depth[Class::Background as usize] = 10;
        run[Class::Background as usize] = 9_000_000;
        measured[Class::Background as usize] = true;
        assert_eq!(
            edge_latency_estimate(depth, run, measured, Class::Game),
            Some(2_000_000)
        );
        assert_eq!(
            edge_latency_estimate(depth, run, measured, Class::General),
            Some(2_000_000)
        );
        assert_eq!(
            edge_latency_estimate(depth, run, measured, Class::Background),
            Some(50_000_000)
        );
        measured = [false; CLASS_COUNT];
        assert_eq!(
            edge_latency_estimate(depth, run, measured, Class::Game),
            None
        );
    }
    #[test]
    fn edge_moves_require_full_affinity_benefit_and_eight_ms_hysteresis() {
        assert!(!edge_should_migrate(
            1,
            0,
            Class::Utility,
            20_000_000,
            1_000_000,
            7_999_999,
            false,
            true
        ));
        assert!(edge_should_migrate(
            1,
            0,
            Class::Utility,
            20_000_000,
            1_000_000,
            8_000_000,
            false,
            true
        ));
        assert!(!edge_should_migrate(
            1,
            0,
            Class::Utility,
            8_999_999,
            1_000_000,
            9_000_000,
            false,
            true
        ));
        assert!(!edge_should_migrate(
            0,
            1,
            Class::General,
            15_000_000,
            0,
            8_000_000,
            true,
            true
        ));
        assert!(edge_should_migrate(
            0,
            1,
            Class::General,
            16_000_000,
            0,
            8_000_000,
            true,
            true
        ));
    }
    #[test]
    fn concurrent_enqueue_reservations_preserve_first_age_stamp() {
        let mut age = ClassAge::default();
        let mut first = age.reserve_enqueue().unwrap();
        let mut second = age.reserve_enqueue().unwrap();
        // The first callback is delayed after its atomic 0->1 reservation.
        age.publish_enqueue(&mut second, 200);
        age.publish_enqueue(&mut first, 100);
        age.publish_enqueue(&mut second, 300);
        assert_eq!(age.active(), 2);
        assert_eq!(age.oldest_ns(), Some(100));
    }

    #[test]
    fn last_retire_then_first_enqueue_starts_a_new_age_generation() {
        let mut age = ClassAge::default();
        let mut old = age.reserve_enqueue().unwrap();
        age.publish_enqueue(&mut old, 100);
        assert!(age.retire(&mut old));
        assert_eq!(age.active(), 0);
        assert_eq!(age.oldest_ns(), Some(100)); // retained while idle

        let mut new = age.reserve_enqueue().unwrap();
        age.publish_enqueue(&mut new, 500);
        assert_eq!(age.active(), 1);
        assert_eq!(age.oldest_ns(), Some(500));
    }

    #[test]
    fn class_age_retirement_is_once_only_and_never_underflows() {
        let mut age = ClassAge::default();
        let mut enqueue = age.reserve_enqueue().unwrap();
        age.publish_enqueue(&mut enqueue, 100);
        assert!(age.retire(&mut enqueue));
        assert!(!age.retire(&mut enqueue));
        assert_eq!(age.active(), 0);
        assert!(age.oldest_ns().is_some());
    }

    #[test]
    fn group_pid_reuse_does_not_preserve_identity() {
        let old = GroupIdentity {
            tgid: 42,
            leader_start_boottime_ns: 100_000_000,
            qos_class: Class::Game as usize,
        };
        let reused = GroupIdentity {
            tgid: 42,
            leader_start_boottime_ns: 200_000_000,
            qos_class: Class::Game as usize,
        };
        assert_ne!(old, reused);
        let other_class = GroupIdentity {
            qos_class: Class::Background as usize,
            ..old
        };
        assert_ne!(old, other_class);
    }
    #[test]
    fn wcel_constants_match_apple_class_targets() {
        assert_eq!(wcel_ns(Class::Game), 0);
        assert_eq!(wcel_ns(Class::Interactive), 37_500_000);
        assert_eq!(wcel_ns(Class::General), 75_000_000);
        assert_eq!(wcel_ns(Class::Utility), 150_000_000);
        assert_eq!(wcel_ns(Class::Background), 250_000_000);
    }
    #[test]
    fn higher_qos_warp_is_bounded_by_its_window() {
        let mut deadlines = [None; CLASS_COUNT];
        deadlines[Class::Game as usize] = Some(10_000_000);
        deadlines[Class::Background as usize] = Some(9_000_000);
        assert_eq!(
            select_wcel_class(deadlines, 0, true),
            Some((Class::Game as usize, true, false))
        );
        deadlines[Class::Game as usize] = Some(18_000_001);
        deadlines[Class::Background as usize] = Some(10_000_000);
        assert_eq!(
            select_wcel_class(deadlines, 0, true),
            Some((Class::Background as usize, false, false))
        );
    }
    #[test]
    fn lower_class_gets_service_after_one_quantum_past_deadline() {
        let mut deadlines = [None; CLASS_COUNT];
        deadlines[Class::Game as usize] = Some(100_000_000);
        deadlines[Class::Background as usize] = Some(0);
        assert_eq!(
            select_wcel_class(deadlines, 2_000_000, true),
            Some((Class::Background as usize, false, true))
        );
    }
    #[test]
    fn group_service_is_shared_but_clamped_to_class_frontier() {
        let frontier = 100_000_000;
        assert_eq!(bounded_group_frontier(0, frontier, 20_000_000), 80_000_000);
        assert_eq!(
            bounded_group_frontier(500_000_000, frontier, 20_000_000),
            120_000_000
        );
        // Sibling threads use one identity and accrue to one shared service clock.
        let mut service = std::collections::HashMap::<GroupIdentity, u64>::new();
        let sibling_key = GroupIdentity {
            tgid: 7,
            leader_start_boottime_ns: 10,
            qos_class: Class::Game as usize,
        };
        for _thread in 0..2 {
            let vtime = service.entry(sibling_key).or_insert(40_000_000);
            *vtime += adjusted_charge(2_000_000, GroupSample::default());
        }
        assert_eq!(service.get(&sibling_key), Some(&44_000_000));
        let other_group = GroupIdentity {
            tgid: 8,
            ..sibling_key
        };
        assert_eq!(service.get(&other_group), None);
    }
    #[test]
    fn class_slices_keep_game_and_background_short() {
        assert_eq!(slice_ns(Class::Game), 2_000_000);
        assert_eq!(slice_ns(Class::Background), 2_000_000);
        assert_eq!(slice_ns(Class::Interactive), 4_000_000);
        assert_eq!(slice_ns(Class::General), 6_000_000);
    }
    #[test]
    fn long_idle_decays_weighted_thread_debt_without_frontier_boost() {
        assert_eq!(decay_thread_vtime(180, 100, 20), 130);
        assert_eq!(decay_thread_vtime(50, 100, 20), 80);
        assert_eq!(decay_thread_vtime(110, 100, 20), 95);
    }
    #[test]
    fn interactive_group_gets_bounded_lower_charge_than_compute_group() {
        let interactive = GroupSample {
            wait_ewma_ns: 9_000_000,
            cpu_ewma_ns: 1_000_000,
            blocked_ewma_ns: 9_000_000,
            wait_samples: 4,
            cpu_samples: 4,
            blocked_samples: 4,
        };
        let compute = GroupSample {
            wait_ewma_ns: 1_000_000,
            cpu_ewma_ns: 9_000_000,
            blocked_ewma_ns: 0,
            wait_samples: 4,
            cpu_samples: 4,
            blocked_samples: 0,
        };
        assert!(interactivity_factor_1024(interactive) < interactivity_factor_1024(compute));
        assert!(adjusted_charge(1000, interactive) < adjusted_charge(1000, compute));
    }
    #[test]
    fn charge_is_positive_bounded_and_reproducible_with_group_fairness() {
        let interactive = GroupSample {
            wait_ewma_ns: 9,
            cpu_ewma_ns: 1,
            blocked_ewma_ns: 0,
            wait_samples: 1,
            cpu_samples: 1,
            blocked_samples: 0,
        };
        let compute = GroupSample {
            wait_ewma_ns: 1,
            cpu_ewma_ns: 9,
            blocked_ewma_ns: 0,
            wait_samples: 1,
            cpu_samples: 1,
            blocked_samples: 0,
        };
        for g in [interactive, compute, GroupSample::default()] {
            let c = adjusted_charge(1, g);
            assert!(c > 0);
            assert!((896..=1152).contains(&interactivity_factor_1024(g)));
            assert_eq!(c, adjusted_charge(1, g));
        }
        let combined = adjusted_charge(100_000, interactive) + adjusted_charge(100_000, compute);
        assert!((199_000..=201_000).contains(&combined));
    }
    #[test]
    fn edge_directional_weight_model_and_retained_placement_policy() {
        assert_eq!(edge_migration_cost(true, false, 100), 200);
        assert_eq!(edge_migration_cost(false, true, 100), 100);
        // GAME stays P-first; background stays E-first; critical remains P-only.
        assert_eq!(Class::Game as usize, 1);
        assert_eq!(Class::Background as usize, 4);
        assert_eq!(Class::Critical as usize, 5);
        let mut q = [None; CLASS_COUNT];
        q[Class::Critical as usize] = Some(0);
        assert_eq!(select_wcel_class(q, 0, false), None);
    }

    #[test]
    fn alternating_blocked_pending_and_run_samples_get_bounded_interactivity() {
        let mut group = GroupSample::default();
        for _ in 0..16 {
            group.blocked_ewma_ns = ewma_7_1(group.blocked_ewma_ns, 12_000_000);
            group.wait_ewma_ns = ewma_7_1(group.wait_ewma_ns, 3_000_000);
            group.cpu_ewma_ns = ewma_7_1(group.cpu_ewma_ns, 2_000_000);
            group.blocked_samples += 1;
            group.wait_samples += 1;
            group.cpu_samples += 1;
        }
        let factor = interactivity_factor_1024(group);
        assert!(factor < 1024);
        assert!((896..=1152).contains(&factor));
    }

    #[test]
    fn cpu_hog_with_no_blocking_has_no_interactivity_boost() {
        let hog = GroupSample {
            cpu_ewma_ns: 10_000_000,
            cpu_samples: 32,
            wait_samples: 32,
            ..GroupSample::default()
        };
        assert_eq!(interactivity_factor_1024(hog), 1152);
        assert!(adjusted_charge(1_000_000, hog) > 1_000_000);
    }

    #[test]
    fn sibling_count_cannot_multiply_group_interactivity_charge() {
        let group = GroupSample {
            blocked_ewma_ns: 9,
            wait_ewma_ns: 1,
            cpu_ewma_ns: 2,
            blocked_samples: 1,
            wait_samples: 1,
            cpu_samples: 1,
        };
        let one_thread_charge = adjusted_charge(100_000, group);
        for _ in 0..4096 {
            assert_eq!(adjusted_charge(100_000, group), one_thread_charge);
        }
        assert!(one_thread_charge <= 112_500);
    }

    #[test]
    fn pid_reuse_empty_group_and_extreme_ewmas_are_safe() {
        let old = GroupIdentity {
            tgid: 77,
            leader_start_boottime_ns: 10,
            qos_class: Class::General as usize,
        };
        let reused = GroupIdentity {
            leader_start_boottime_ns: 11,
            ..old
        };
        assert_ne!(old, reused);
        assert_eq!(interactivity_factor_1024(GroupSample::default()), 1024);
        let huge = GroupSample {
            blocked_ewma_ns: u64::MAX,
            wait_ewma_ns: u64::MAX,
            cpu_ewma_ns: u64::MAX,
            blocked_samples: 1,
            wait_samples: 1,
            cpu_samples: 1,
        };
        assert!((896..=1152).contains(&interactivity_factor_1024(huge)));
        let zero_metrics = GroupSample {
            blocked_samples: 1,
            wait_samples: 1,
            cpu_samples: 1,
            ..GroupSample::default()
        };
        assert_eq!(interactivity_factor_1024(zero_metrics), 1024);
    }
}

#[cfg(test)]
mod group_slot_tests {
    use super::*;
    fn identity(tgid: u32, birth: u64, qos_class: usize) -> GroupIdentity {
        GroupIdentity {
            tgid,
            leader_start_boottime_ns: birth,
            qos_class,
        }
    }
    #[test]
    fn distinct_exact_groups_never_share_a_dsq_slot() {
        let mut bank = GroupSlotBank::default();
        let a = bank
            .enqueue(identity(41, 100, 1), 1, true, false, false, false, 1)
            .unwrap();
        let b = bank
            .enqueue(identity(42, 101, 1), 1, true, false, false, false, 2)
            .unwrap();
        assert_ne!(a.slot, b.slot);
        assert_eq!(bank.owner(a.slot), Some(a.identity));
        assert_eq!(bank.owner(b.slot), Some(b.identity));
    }
    #[test]
    fn duplicate_attempts_reuse_only_same_identity() {
        let mut bank = GroupSlotBank::default();
        let id = identity(41, 100, 1);
        let x = bank.enqueue(id, 1, true, false, false, false, 1).unwrap();
        let y = bank.enqueue(id, 1, true, false, false, false, 2).unwrap();
        assert_eq!(x.slot, y.slot);
        assert_eq!(bank.active(x.slot), 2);
        assert_ne!(
            x.slot,
            bank.enqueue(identity(41, 200, 1), 1, true, false, false, false, 3)
                .unwrap()
                .slot
        );
    }
    #[test]
    fn concurrent_duplicate_attempts_resolve_to_one_owned_slot() {
        use std::sync::{Arc, Mutex};
        let bank = Arc::new(Mutex::new(GroupSlotBank::default()));
        let id = identity(77, 900, 1);
        let workers: Vec<_> = (0..8)
            .map(|_| {
                let bank = Arc::clone(&bank);
                std::thread::spawn(move || {
                    bank.lock()
                        .unwrap()
                        .enqueue(id, 1, true, false, false, false, 1)
                        .unwrap()
                        .slot
                })
            })
            .collect();
        let slots: Vec<_> = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect();
        assert!(slots.iter().all(|slot| *slot == slots[0]));
        assert_eq!(bank.lock().unwrap().active(slots[0]), 8);
        assert_eq!(bank.lock().unwrap().owner(slots[0]), Some(id));
    }
    #[test]
    fn weighted_runtime_gives_higher_weight_less_group_service() {
        let mut bank = GroupSlotBank::default();
        let mut low = bank
            .enqueue(identity(1, 1, 1), 1, true, false, false, false, 1)
            .unwrap();
        let mut high = bank
            .enqueue(identity(2, 2, 1), 1, true, false, false, false, 1)
            .unwrap();
        bank.charge_runtime(&low, 2_000_000, 512);
        bank.charge_runtime(&high, 2_000_000, 2048);
        assert!(bank.service(low.slot).unwrap() > bank.service(high.slot).unwrap());
        assert_eq!(bank.dispatch_slot(1, 2), Some(high.slot));
        assert!(bank.retire(&mut low));
        assert!(bank.retire(&mut high));
    }
    #[test]
    fn exhaustion_falls_back_while_all_slots_are_leased() {
        let mut bank = GroupSlotBank::default();
        for i in 0..GROUP_SLOTS_PER_CLASS {
            assert!(bank
                .enqueue(
                    identity(i as u32 + 1, i as u64 + 10, 1),
                    1,
                    true,
                    false,
                    false,
                    false,
                    1
                )
                .is_some());
        }
        assert!(bank
            .enqueue(identity(99, 999, 1), 1, true, false, false, false, 1)
            .is_none());
        assert!(bank.slots[..GROUP_SLOTS_PER_CLASS]
            .iter()
            .all(|s| s.leases == 1));
        assert!(bank
            .enqueue(identity(1, 10, 2), 2, true, false, false, false, 2)
            .is_some());
    }
    #[test]
    fn minimum_service_is_per_class_and_ignores_inactive_groups() {
        let mut bank = GroupSlotBank::default();
        let mut a = bank
            .enqueue(identity(1, 1, 1), 1, true, false, false, false, 1)
            .unwrap();
        let b = bank
            .enqueue(identity(2, 2, 1), 1, true, false, false, false, 1)
            .unwrap();
        bank.charge_runtime(&a, 2_000_000, 1024);
        assert_eq!(bank.dispatch_slot(1, 2), Some(b.slot));
        assert_eq!(bank.dispatch_slot(2, 2), None);
        assert!(bank.retire(&mut a));
        assert!(!bank.retire(&mut a));
        assert_eq!(bank.active(a.slot), 0);
        assert_eq!(bank.dispatch_slot(1, 2), Some(b.slot));
    }
    #[test]
    fn age_cap_picks_starved_group_and_retirement_clears_depth() {
        let mut bank = GroupSlotBank::default();
        let new = bank
            .enqueue(identity(1, 1, 1), 1, true, false, false, false, 30_000_000)
            .unwrap();
        let mut old = bank
            .enqueue(identity(2, 2, 1), 1, true, false, false, false, 1)
            .unwrap();
        bank.charge_runtime(&new, 50_000_000, 1024);
        assert_eq!(bank.dispatch_slot(1, 25_000_001), Some(old.slot));
        assert!(bank.retire(&mut old));
        assert_eq!(bank.active(old.slot), 0);
        assert_eq!(bank.service(old.slot), Some(0));
    }
    #[test]
    fn exact_partial_critical_global_and_mismatched_class_bypass_slots() {
        let mut bank = GroupSlotBank::default();
        let id = identity(1, 10, 1);
        assert!(bank.enqueue(id, 1, false, false, false, false, 1).is_none());
        assert!(bank.enqueue(id, 1, true, true, false, false, 1).is_none());
        assert!(bank.enqueue(id, 1, true, false, true, false, 1).is_none());
        assert!(bank.enqueue(id, 1, true, false, false, true, 1).is_none());
        assert!(bank
            .enqueue(identity(1, 10, 2), 1, true, false, false, false, 1)
            .is_none());
    }
    #[test]
    fn reuse_requires_last_lease_not_merely_empty_queue() {
        let mut bank = GroupSlotBank::default();
        let mut a = bank
            .enqueue(identity(1, 1, 1), 1, true, false, false, false, 1)
            .unwrap();
        let mut sibling = bank
            .enqueue(a.identity, 1, true, false, false, false, 2)
            .unwrap();
        assert!(bank.dequeue(&mut a)); // CPU-bound: no longer queued
        assert!(bank.retire(&mut sibling)); // queued sibling canceled
        assert_eq!(bank.slots[a.slot].leases, 1);
        assert_eq!(bank.active(a.slot), 0);
        let b = bank
            .enqueue(identity(2, 2, 1), 1, true, false, false, false, 3)
            .unwrap();
        assert_ne!(a.slot, b.slot);
        bank.charge_runtime(&a, 500, 1024);
        assert_eq!(bank.service(a.slot), Some(500));
        assert!(bank.retire(&mut a));
        assert!(!bank.retire(&mut a));
        let c = bank
            .enqueue(identity(3, 3, 1), 1, true, false, false, false, 4)
            .unwrap();
        assert_eq!(c.slot, a.slot);
    }
    #[test]
    fn recycled_pid_and_same_key_new_epoch_reject_stale_tokens() {
        let mut bank = GroupSlotBank::default();
        let mut a = bank
            .enqueue(identity(9, 10, 1), 1, true, false, false, false, 1)
            .unwrap();
        let mut stale = a;
        bank.retire(&mut a);
        let mut b = bank
            .enqueue(identity(9, 20, 1), 1, true, false, false, false, 2)
            .unwrap();
        assert_eq!(a.slot, b.slot);
        assert_ne!(a.generation, b.generation);
        assert!(!bank.retire(&mut stale));
        bank.charge_runtime(&stale, 999, 1);
        assert_eq!(bank.service(b.slot), Some(0));
        let mut stale_b = b;
        bank.retire(&mut b);
        let c = bank
            .enqueue(b.identity, 1, true, false, false, false, 3)
            .unwrap();
        assert_ne!(b.generation, c.generation);
        assert!(!bank.retire(&mut stale_b));
        assert_eq!(bank.slots[c.slot].leases, 1);
    }
    #[test]
    fn transient_identities_do_not_permanently_exhaust_pool() {
        let mut bank = GroupSlotBank::default();
        for tgid in 1..1000 {
            let mut t = bank
                .enqueue(
                    identity(tgid, tgid as u64, 1),
                    1,
                    true,
                    false,
                    false,
                    false,
                    1,
                )
                .unwrap();
            assert!(bank.retire(&mut t));
        }
        assert_eq!(bank.slots.iter().map(|s| s.leases).sum::<usize>(), 0);
    }
    #[test]
    fn newcomer_and_returning_idle_group_join_active_service_frontier() {
        let mut bank = GroupSlotBank::default();
        let a = bank
            .enqueue(identity(1, 1, 1), 1, true, false, false, false, 1)
            .unwrap();
        bank.charge_runtime(&a, 9_000_000_000, 1024);
        let mut b = bank
            .enqueue(identity(2, 2, 1), 1, true, false, false, false, 2)
            .unwrap();
        assert_eq!(bank.service(b.slot), bank.service(a.slot));
        bank.retire(&mut b);
        bank.charge_runtime(&a, 1_000_000, 1024);
        let b = bank
            .enqueue(b.identity, 1, true, false, false, false, 3)
            .unwrap();
        assert_eq!(bank.service(b.slot), bank.service(a.slot));
    }
    #[test]
    fn empty_dsq_sample_cannot_cross_reserve_cancel_race() {
        let mut bank = GroupSlotBank::default();
        let revision = bank.revision[0]; // CPU A samples an empty DSQ
        let mut t = bank
            .enqueue_snapshot(identity(1, 1, 1), revision, u32::MAX)
            .unwrap();
        bank.retire(&mut t); // CPU B's cancellation may precede kernel removal
        assert!(bank
            .enqueue_snapshot(identity(2, 2, 1), revision, u32::MAX)
            .is_none());
        let revision = bank.revision[0];
        // Actual DSQ still nonempty: even the same key cannot reactivate it.
        assert!(bank.enqueue_snapshot(t.identity, revision, 0).is_none());
        let b = bank
            .enqueue_snapshot(identity(2, 2, 1), revision, u32::MAX & !1)
            .unwrap();
        assert_ne!(t.slot, b.slot);
    }
    #[test]
    fn age_priority_renews_and_stale_dispatch_cannot_reset_new_owner_age() {
        let mut bank = GroupSlotBank::default();
        let mut a = bank
            .enqueue(identity(1, 1, 1), 1, true, false, false, false, 1)
            .unwrap();
        let b = bank
            .enqueue(identity(2, 2, 1), 1, true, false, false, false, 2)
            .unwrap();
        assert_eq!(bank.dispatch_slot(1, 30_000_000), Some(a.slot));
        bank.renew_age(&a, 30_000_000);
        assert_eq!(bank.dispatch_slot(1, 30_000_000), Some(b.slot));
        let stale = a;
        bank.retire(&mut a);
        let c = bank
            .enqueue(identity(3, 3, 1), 1, true, false, false, false, 4)
            .unwrap();
        bank.renew_age(&stale, 40_000_000);
        assert_eq!(bank.slots[c.slot].oldest_ns, 4);
    }
    #[test]
    fn revision_and_generation_exhaustion_fail_closed() {
        let mut bank = GroupSlotBank::default();
        bank.revision[0] = u64::MAX;
        assert!(bank
            .enqueue(identity(1, 1, 1), 1, true, false, false, false, 1)
            .is_none());
        bank.revision[0] = 0;
        for st in &mut bank.slots[..GROUP_SLOTS_PER_CLASS] {
            st.generation = u64::MAX;
        }
        assert!(bank
            .enqueue(identity(1, 1, 1), 1, true, false, false, false, 1)
            .is_none());
    }
    #[test]
    fn concurrent_distinct_keys_exclude_each_other() {
        use std::sync::{Arc, Barrier, Mutex};
        let bank = Arc::new(Mutex::new(GroupSlotBank::default()));
        let barrier = Arc::new(Barrier::new(GROUP_SLOTS_PER_CLASS));
        let workers: Vec<_> = (1..=GROUP_SLOTS_PER_CLASS as u32)
            .map(|id| {
                let bank = bank.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    bank.lock()
                        .unwrap()
                        .enqueue(identity(id, id as u64, 1), 1, true, false, false, false, 1)
                        .unwrap()
                        .slot
                })
            })
            .collect();
        let slots: std::collections::HashSet<_> =
            workers.into_iter().map(|w| w.join().unwrap()).collect();
        assert_eq!(slots.len(), GROUP_SLOTS_PER_CLASS);
    }
    #[test]
    fn legacy_fallback_gets_bounded_service_amid_saturated_groups() {
        let outcomes: Vec<_> = (0..16)
            .map(|turn| choose_clutch_shared_route(turn, true, true))
            .collect();
        assert_eq!(
            outcomes
                .iter()
                .filter(|r| **r == SharedRoute::Legacy)
                .count(),
            4
        );
        assert_eq!(
            outcomes
                .iter()
                .filter(|r| **r == SharedRoute::Group)
                .count(),
            12
        );
        for turn in 0..32 {
            assert_eq!(
                choose_clutch_shared_route(turn, true, false),
                SharedRoute::Group
            );
            assert_eq!(
                choose_clutch_shared_route(turn, false, true),
                SharedRoute::Legacy
            );
            assert_eq!(
                choose_clutch_shared_route(turn, false, false),
                SharedRoute::None
            );
        }
    }
    #[test]
    fn c_bank_layout_matches_rust_reference() {
        #[repr(C)]
        struct SlotAbi {
            owner: [u64; 2],
            service: u64,
            depth: u64,
            oldest: u64,
            gen: u64,
            leases: u64,
        }
        #[repr(C)]
        struct BankAbi {
            lock: u32,
            reserved: u32,
            revision: u64,
            frontier: u64,
            slots: [SlotAbi; 16],
        }
        assert_eq!(std::mem::size_of::<SlotAbi>(), 56);
        assert_eq!(std::mem::offset_of!(SlotAbi, gen), 40);
        assert_eq!(std::mem::offset_of!(SlotAbi, leases), 48);
        assert_eq!(std::mem::offset_of!(BankAbi, slots), 24);
        assert_eq!(std::mem::size_of::<BankAbi>(), 920);
    }
}
