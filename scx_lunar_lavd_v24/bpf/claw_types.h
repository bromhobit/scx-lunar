#ifndef CLAW_TYPES_H
#define CLAW_TYPES_H
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#define LUNAR_ABI_VERSION 25
#define LUNAR_GROUP_SLOTS_PER_CLASS 3
#define LUNAR_GROUP_SLOT_COUNT (2 * LUNAR_GROUP_SLOTS_PER_CLASS)
#define LUNAR_GROUP_DSQ_BASE 0xCB000ULL
#define LUNAR_GROUP_SLOT_STARVE_NS 20000000ULL
#define LUNAR_GROUP_MAP_MAX 1536
#define LUNAR_MAX_CPUS 8
#define LUNAR_TID_MAP_MAX 65536
#define LUNAR_QOS_TTL_NS 750000000ULL
#define LUNAR_P_MASK 0x0fULL
#define LUNAR_E_MASK 0xf0ULL
#define LUNAR_DSQ_BASE 0xCA200ULL
#define LUNAR_ROUTE_COUNT 12 /* P, E, eight exact routes, and P/E native cross-steal queues. */
#define LUNAR_DSQ_COUNT (LUNAR_CLASS_COUNT * LUNAR_ROUTE_COUNT)
#define LUNAR_SLICE_NS 2000000ULL
#define LUNAR_GROUP_VTIME_CLAMP_NS 20000000ULL
#define LUNAR_WAKE_MIN_NS 8000000ULL
#define LUNAR_WAKE_MAX_NS 20000000ULL
#define LUNAR_IDLE_DECAY_NS 50000000ULL
#define LUNAR_MAX_RUN_NS 3000000ULL
#define LUNAR_VTIME_BOOST_MAX_NS 500000ULL
#define LUNAR_VTIME_CLAMP_NS 20000000ULL
#define LUNAR_MIN_SAMPLES 4
#define LUNAR_CRITICAL_SCORE 650
#define LUNAR_LOCAL_FAST_FLAG 1U
#define LUNAR_GAME_ACTIVE_FLAG 2U
#define LUNAR_LOCAL_FAST_COOLDOWN_NS 2000000ULL
#define LUNAR_STARTTIME_TICK_NS 10000000ULL /* procfs USER_HZ is 100 */
#define LUNAR_QOS_CRITICAL_GAME 1U
#define LUNAR_WAIT_HIST_BINS 9
/* One-shot Edge cluster selection from select_cpu() to enqueue().
 * This avoids executing the full latency graph twice per wake in the BPF
 * verifier and preserves the authoritative fallback on any stale hint. */
#define LUNAR_TASK_EDGE_HINT_VALID 2U
#define LUNAR_TASK_EDGE_HINT_E 4U
#define LUNAR_EDGE_HYSTERESIS_NS 8000000ULL
#define LUNAR_EDGE_ESTIMATE_CAP_NS 50000000ULL
#define LUNAR_EDGE_STEAL_HYSTERESIS_NS 8000000ULL
#define LUNAR_GROUP_SAMPLE_CAP_NS 1000000000ULL
#define LUNAR_ROUTE_P_CROSS 10
#define LUNAR_ROUTE_E_CROSS 11
#define LUNAR_TASK_FOREIGN 1U
enum lunar_route_tag { LUNAR_ROUTE_INVALID = 0, LUNAR_ROUTE_EXACT = 1, LUNAR_ROUTE_CLUSTER = 2, LUNAR_ROUTE_GLOBAL = 3, LUNAR_ROUTE_FAST_DIRECT = 4 };

enum lunar_class { LUNAR_GENERAL = 0, LUNAR_GAME = 1, LUNAR_INTERACTIVE = 2, LUNAR_UTILITY = 3, LUNAR_BACKGROUND = 4, LUNAR_CRITICAL = 5, LUNAR_CLASS_COUNT = 6 };
enum lunar_mode { LUNAR_GAMING = 0, LUNAR_BALANCED = 1, LUNAR_BATTERY = 2, LUNAR_GAMING_STRICT = 3 };
struct claw_config { __u32 abi_version; __u32 cpu_count; __u64 online_mask; __u64 allowed_mask; __u64 p_mask; __u64 e_mask; __u64 generation; __u32 mode; __u32 reserved; };
struct claw_task {
    __u32 qos_class; __u32 target_cpu; __u32 score; __u32 samples;
    __u64 generation; __u64 enqueued_at; __u64 running_since;
    __u64 last_runnable; __u64 wake_ewma; __u64 wake_dev_ewma; __u64 run_ewma;
    __u64 vtime; __u64 last_vtime_update; __u32 last_cpu; __u32 queue_class;
    __u32 hinted_cpu; __u32 routed_cluster; __u32 queue_active; __u32 routed_queue;
    __u32 route_tag; __u32 critical_tag;
    __u64 edge_last_move_ns;
    __u32 edge_decision; __u32 edge_reserved;
    /* Per-task transition stamps: no group runnable counters can underflow or
     * be stranded by LRU eviction. These provide bounded sample averages. */
    __u64 group_pending_since; __u64 group_blocked_since;
    __u32 group_slot; __u32 group_slot_reserved;
    __u64 group_slot_gen;
    __u64 wait_ewma; __u64 task_slice;
    __u32 wait_samples; __u32 run_samples;
};
_Static_assert(__builtin_offsetof(struct claw_task, route_tag) == 112, "claw_task route tag offset");
_Static_assert(__builtin_offsetof(struct claw_task, group_pending_since) == 136, "claw_task group pending offset");
_Static_assert(__builtin_offsetof(struct claw_task, group_blocked_since) == 144, "claw_task group blocked offset");
_Static_assert(__builtin_offsetof(struct claw_task, group_slot) == 152, "claw_task group slot offset");
_Static_assert(sizeof(struct claw_task) == 192, "claw_task task-storage v23 size");
/* reserved is a flag word; starttime_ticks is /proc stat USER_HZ identity. */
struct claw_qos_entry { __u32 qos_class; __u32 reserved; __u64 expires_ns; __u64 generation; __u64 starttime_ticks; };
struct claw_cpu_cursor { __u32 next_class; __u32 reserved; };
struct claw_cpu_load { __u32 running; __u32 hints; };
/* Key includes process leader lifetime to avoid TGID reuse inheriting EWMA. */
struct claw_group_key { __u32 tgid; __u32 qos_class; __u64 leader_start_boottime; };
struct claw_group_slot_state {
    struct claw_group_key owner;
    __u64 service, depth, oldest_ns, gen, leases;
};
/* Never copy this value: its lock is owned exclusively by the map. */
struct claw_group_bank {
    struct bpf_spin_lock lock;
    __u32 reserved;
    __u64 revision, frontier;
    struct claw_group_slot_state slots[LUNAR_GROUP_SLOTS_PER_CLASS];
};
struct claw_group_sched { __u64 tgid; __u64 wait_ewma_ns; __u64 cpu_ewma_ns; __u64 vtime; __u32 wait_samples; __u32 cpu_samples; __u64 blocked_ewma_ns; __u32 blocked_samples; __u32 reserved; };
struct claw_edge_recommendation { __u32 preferred_cluster; __u32 reserved; };
struct claw_edge_latency { __u64 wait_ewma_ns; __u64 run_ewma_ns; __u32 wait_samples; __u32 run_samples; };
struct claw_stats {
    __u64 dispatches; __u64 empty_masks; __u64 game_dispatch_to_E; __u64 game_dispatch_to_P;
    __u64 game_runtime_slices_P; __u64 game_runtime_slices_E; __u64 queued; __u64 errors;
    __u64 dispatch_by_class[LUNAR_CLASS_COUNT]; __u64 runtime_p_ns[5]; __u64 runtime_e_ns[5];
    __u64 periodic_candidates; __u64 critical_p; __u64 critical_e; __u64 migrations;
    __u64 run_ns; __u64 queue_wait_ns;
    __u64 migration_p_to_e; __u64 migration_e_to_p;
    __u64 routed_to_p[LUNAR_CLASS_COUNT]; __u64 routed_to_e[LUNAR_CLASS_COUNT];
    __u64 game_e_overflow; __u64 game_e_no_eligible_p; __u64 game_e_battery; __u64 game_e_other;
    __u64 local_fast_attempted; __u64 local_fast_inserted;
    __u64 migration_p_to_p; __u64 migration_e_to_e;
    __u64 running_starts;
    __u64 affinity_route_exact;
    __u64 affinity_route_cluster;
    __u64 affinity_route_global;
    /* Route lifecycle events distinguish admission from actual service. */
    __u64 route_enqueued[4];
    __u64 route_started[4];
    __u64 route_canceled[4];
    __u64 route_max_wait_ns[4];
    __u64 critical_tagged_starts;
    __u64 critical_identity_mismatches;
    __u64 tagged_game_migration_p_to_p;
    __u64 tagged_game_migration_e_to_e;
    __u64 tagged_game_migration_p_to_e;
    __u64 tagged_game_migration_e_to_p;
    __u64 untagged_game_migration_p_to_p;
    __u64 untagged_game_migration_e_to_e;
    __u64 untagged_game_migration_p_to_e;
    __u64 untagged_game_migration_e_to_p;
    __u64 class_deadline_selected;
    __u64 aged_background_served;
    __u64 fallback_rotations;
    __u64 group_lookups;
    __u64 group_lookup_failures;
    __u64 group_adjustments;
    __u64 deadline_warps;
    __u64 starvation_selections;
    __u64 root_deadline_updates;
    __u64 group_vtime_insertions;
    __u64 group_vtime_clamps;
    __u64 slice_policy_selections;
    __u64 deadline_fallbacks;
    __u64 thread_vtime_decays;
    __u64 edge_latency_samples;
    __u64 edge_move_p_to_e;
    __u64 edge_move_e_to_p;
    __u64 edge_preferred_kept;
    __u64 edge_game_denied;
    __u64 edge_hysteresis_prevented;
    __u64 edge_decision_p_to_e;
    __u64 edge_decision_e_to_p;
    __u64 edge_cross_enqueued_p;
    __u64 edge_cross_enqueued_e;
    __u64 edge_foreign_started_p;
    __u64 edge_foreign_started_e;
    __u64 edge_reclaimed_enqueue_p;
    __u64 edge_reclaimed_enqueue_e;
    __u64 edge_steal_attempts;
    __u64 edge_steal_successes;
    __u64 edge_cross_started_p;
    __u64 edge_cross_started_e;
    __u64 edge_cross_canceled_p;
    __u64 edge_cross_canceled_e;
    __u64 group_blocked_samples;
    __u64 group_pending_samples;
    __u64 group_interactivity_charges;
    __u64 group_lane_enqueued;
    __u64 group_lane_dispatched;
    __u64 group_collisions;
    __u64 group_lane_fallbacks;
    __u64 group_lane_starvation; /* ABI v20 compatibility counters */
    __u64 group_slot_enqueued;
    __u64 group_slot_pulled;
    __u64 group_slot_allocated;
    __u64 group_slot_exhausted;
    __u64 group_slots_compared;
    __u64 group_starve_picks;
    __u64 group_legacy_fallback;
    __u64 lavd_deadline_boosted;
    __u64 lavd_slice_short;
    __u64 lavd_slice_long;
    __u64 lavd_estimator_samples;

};
_Static_assert(sizeof(struct claw_config) == 56, "claw_config ABI size");
_Static_assert(__builtin_offsetof(struct claw_config, generation) == 40, "claw_config generation offset");
_Static_assert(__builtin_offsetof(struct claw_config, mode) == 48, "claw_config mode offset");
_Static_assert(sizeof(struct claw_qos_entry) == 32, "claw_qos_entry ABI size");
_Static_assert(sizeof(struct claw_cpu_cursor) == 8, "claw_cpu_cursor ABI size");
_Static_assert(sizeof(struct claw_stats) == 1080, "claw_stats ABI v23 size");
_Static_assert(__builtin_offsetof(struct claw_stats, periodic_candidates) == 192, "claw_stats LAVD offset");
_Static_assert(__builtin_offsetof(struct claw_stats, migration_p_to_e) == 240, "claw_stats migration offset");
_Static_assert(__builtin_offsetof(struct claw_stats, local_fast_attempted) == 384, "claw_stats local fast path offset");
_Static_assert(__builtin_offsetof(struct claw_stats, running_starts) == 416, "claw_stats starts offset");
_Static_assert(__builtin_offsetof(struct claw_stats, affinity_route_exact) == 424, "claw_stats exact route offset");
_Static_assert(__builtin_offsetof(struct claw_stats, affinity_route_cluster) == 432, "claw_stats cluster route offset");
_Static_assert(__builtin_offsetof(struct claw_stats, affinity_route_global) == 440, "claw_stats global route offset");
_Static_assert(__builtin_offsetof(struct claw_stats, route_enqueued) == 448, "claw_stats route enqueue offset");
_Static_assert(__builtin_offsetof(struct claw_stats, route_started) == 480, "claw_stats route start offset");
_Static_assert(__builtin_offsetof(struct claw_stats, route_canceled) == 512, "claw_stats route cancel offset");
_Static_assert(__builtin_offsetof(struct claw_stats, route_max_wait_ns) == 544, "claw_stats route max wait offset");
_Static_assert(__builtin_offsetof(struct claw_stats, critical_tagged_starts) == 576, "claw_stats tagged starts offset");
_Static_assert(__builtin_offsetof(struct claw_stats, class_deadline_selected) == 656, "claw_stats clutch deadline offset");
_Static_assert(__builtin_offsetof(struct claw_stats, deadline_warps) == 704, "claw_stats warp offset");
_Static_assert(__builtin_offsetof(struct claw_stats, starvation_selections) == 712, "claw_stats starvation offset");
_Static_assert(__builtin_offsetof(struct claw_stats, root_deadline_updates) == 720, "claw_stats root deadline offset");
_Static_assert(__builtin_offsetof(struct claw_stats, group_vtime_insertions) == 728, "claw_stats group vtime offset");
_Static_assert(__builtin_offsetof(struct claw_stats, group_vtime_clamps) == 736, "claw_stats group clamp offset");
_Static_assert(__builtin_offsetof(struct claw_stats, slice_policy_selections) == 744, "claw_stats slice policy offset");
_Static_assert(__builtin_offsetof(struct claw_stats, deadline_fallbacks) == 752, "claw_stats deadline fallback offset");
_Static_assert(__builtin_offsetof(struct claw_stats, thread_vtime_decays) == 760, "claw_stats thread decay offset");
_Static_assert(sizeof(struct claw_group_sched) == 56, "claw_group_sched ABI size");
_Static_assert(__builtin_offsetof(struct claw_group_sched, blocked_ewma_ns) == 40, "claw_group_sched blocked offset");
_Static_assert(sizeof(struct claw_group_key) == 16, "claw_group_key ABI size");
_Static_assert(sizeof(struct claw_task) == 192, "claw_task task-storage v23 size");
_Static_assert(sizeof(struct claw_edge_latency) == 24, "claw_edge_latency ABI size");
_Static_assert(__builtin_offsetof(struct claw_stats, edge_cross_enqueued_p) == 832, "claw_stats cross enqueue offset");
_Static_assert(__builtin_offsetof(struct claw_stats, edge_cross_started_p) == 896, "claw_stats cross start offset");
_Static_assert(__builtin_offsetof(struct claw_stats, group_blocked_samples) == 928, "claw_stats group sample offset");
_Static_assert(__builtin_offsetof(struct claw_stats, group_lane_enqueued) == 952, "claw_stats legacy lane metrics offset");
_Static_assert(__builtin_offsetof(struct claw_stats, group_slot_enqueued) == 992, "claw_stats v22 group slot metrics offset");
_Static_assert(sizeof(struct claw_group_slot_state) == 56, "claw_group_slot_state ABI size");

/* Xess kernel 7.3.1 BTF explicitly exports the v2 move kfunc.
 * With many Clutch+Edge DSQ branches clang folded three weak-kfunc tests
 * into a pointer OR, which the BPF verifier rightfully rejected. Pin the
 * supported v2 ABI for this model-specific build, fail closed on older
 * kernels that lack the kfunc, instead of guessing or unsafe fallback. */
extern bool scx_bpf_dsq_move_to_local(u64 dsq_id) __ksym;
/* scx_bpf_dsq_nr_queued is declared (as s32, weak ksym) in the
 * target vmlinux.h; its exact signature must not be redeclared here. */
extern void scx_bpf_dsq_insert_vtime(struct task_struct *p, u64 dsq_id, u64 slice, u64 vtime, u64 enq_flags) __ksym;
static __always_inline bool claw_dsq_move_to_local(u64 dsq_id)
{
    return scx_bpf_dsq_move_to_local(dsq_id);
}
_Static_assert(sizeof(struct claw_group_bank) == 192, "group bank ABI v22 size");
_Static_assert(__builtin_offsetof(struct claw_group_bank, slots) == 24, "group bank slots offset");
_Static_assert(__builtin_offsetof(struct claw_task, group_slot_gen) == 160, "task lease generation offset");

_Static_assert(__builtin_offsetof(struct claw_stats, lavd_deadline_boosted) == 1048, "v23 metric offset");
_Static_assert(__builtin_offsetof(struct claw_stats, lavd_slice_short) == 1056, "v23 metric offset");
_Static_assert(__builtin_offsetof(struct claw_stats, lavd_slice_long) == 1064, "v23 metric offset");
_Static_assert(__builtin_offsetof(struct claw_stats, lavd_estimator_samples) == 1072, "v23 metric offset");

_Static_assert(__builtin_offsetof(struct claw_task, wait_ewma) == 168, "v23 wait offset");
_Static_assert(__builtin_offsetof(struct claw_task, task_slice) == 176, "v23 slice offset");
_Static_assert(__builtin_offsetof(struct claw_task, wait_samples) == 184, "v23 wait count offset");
_Static_assert(__builtin_offsetof(struct claw_task, run_samples) == 188, "v23 run count offset");
#endif
