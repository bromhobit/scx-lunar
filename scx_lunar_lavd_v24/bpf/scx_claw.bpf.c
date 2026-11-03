#include "claw_types.h"

/* Object-level ABI metadata. The loader checks this map name after load and
 * before publishing config or attaching struct_ops. Keep the ABI in the name
 * so an older object's version is observable without a BPF hot-path read. */
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u32); } lunar_abi_v25 SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct claw_config); } active_config SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, LUNAR_TID_MAP_MAX); __type(key, __u32); __type(value, struct claw_qos_entry); } tid_qos SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_TASK_STORAGE); __uint(map_flags, BPF_F_NO_PREALLOC); __type(key, int); __type(value, struct claw_task); } task_state SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct claw_stats); } stats SEC(".maps");
/* One bucket update per running event; per-CPU values avoid shared hot-path atomics. */
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, LUNAR_WAIT_HIST_BINS); __type(key, __u32); __type(value, __u64); } queue_wait_hist SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, LUNAR_WAIT_HIST_BINS); __type(key, __u32); __type(value, __u64); } game_queue_wait_hist SEC(".maps");
/* Flat bounded key: (route - 1) * 9 + latency bucket. */
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, 4 * LUNAR_WAIT_HIST_BINS); __type(key, __u32); __type(value, __u64); } route_wait_hist SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, LUNAR_MAX_CPUS); __type(key, __u32); __type(value, struct claw_cpu_cursor); } cpu_cursor SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, LUNAR_MAX_CPUS); __type(key, __u32); __type(value, struct claw_cpu_load); } cpu_load SEC(".maps");
/* Per-P-CPU rate cap for the explicitly opted-in direct local dispatch. */
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 4); __type(key, __u32); __type(value, __u64); } local_fast_last_ns SEC(".maps");
/* One bounded steal throttle per target CPU. */
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, LUNAR_MAX_CPUS); __type(key, __u32); __type(value, __u64); } edge_steal_last_ns SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, LUNAR_CLASS_COUNT); __type(key, __u32); __type(value, __u64); } class_vtime SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 12); __type(key, __u32); __type(value, __u64); } class_oldest_ns SEC(".maps");
/* Absolute per-cluster/class deadlines, renewed when a root class is served. */
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 12); __type(key, __u32); __type(value, __u64); } class_root_deadline SEC(".maps");
/* Exact live-task counts per cluster/class identify the unique 0->1 enqueue.
 * Unlike queue_depth these counts are lifecycle state, not dispatch hints. */
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 12); __type(key, __u32); __type(value, __u64); } class_active_counts SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, LUNAR_GROUP_MAP_MAX); __type(key, struct claw_group_key); __type(value, struct claw_group_sched); } group_sched SEC(".maps");
/* Stable TGID + leader birth + QoS recommendation identity; defaults are seeded
 * from class policy and can later be safely overridden through this map. */
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, LUNAR_GROUP_MAP_MAX); __type(key, struct claw_group_key); __type(value, struct claw_edge_recommendation); } edge_recommendations SEC(".maps");
/* P/E x six classes, updated from actual running/stopping transitions. */
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 2 * LUNAR_CLASS_COUNT); __type(key, __u32); __type(value, struct claw_edge_latency); } edge_latency SEC(".maps");
/* Currently executing runnable work, separate from DSQ queue_depth. */
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 2 * LUNAR_CLASS_COUNT); __type(key, __u32); __type(value, __u64); } edge_runnable_load SEC(".maps");
/* Approximate queue depths are policy signals, not dispatch/runtime metrics. */
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, LUNAR_DSQ_COUNT); __type(key, __u32); __type(value, __u64); } queue_depth SEC(".maps");
/* Per-class serialization for exact recyclable ownership and service. */
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 2); __type(key, __u32); __type(value, struct claw_group_bank); } group_banks SEC(".maps");

/* Present in the validated target BTF and used by the standard sched_ext
 * error path to exit the scheduler, returning task progress to the kernel. */
extern void scx_bpf_exit_bstr(s64 exit_code, char *fmt,
        unsigned long long *data, u32 data__sz) __ksym __weak;

static __always_inline struct claw_config *claw_get_config(void) {
    __u32 zero = 0; struct claw_config *cfg = bpf_map_lookup_elem(&active_config, &zero);
    if (!cfg || cfg->abi_version != LUNAR_ABI_VERSION || cfg->cpu_count == 0 || cfg->cpu_count > LUNAR_MAX_CPUS || cfg->mode > LUNAR_GAMING_STRICT) return 0;
    return cfg;
}
static __always_inline struct claw_stats *claw_stats_get(void) { __u32 zero = 0; return bpf_map_lookup_elem(&stats, &zero); }
static __always_inline __u32 wait_hist_bucket(__u64 wait_ns) {
    if (wait_ns < 50000ULL) return 0;
    if (wait_ns < 100000ULL) return 1;
    if (wait_ns < 250000ULL) return 2;
    if (wait_ns < 500000ULL) return 3;
    if (wait_ns < 1000000ULL) return 4;
    if (wait_ns < 2000000ULL) return 5;
    if (wait_ns < 4000000ULL) return 6;
    if (wait_ns < 16000000ULL) return 7;
    return 8;
}
static __always_inline void record_wait_hist(__u64 wait_ns, bool game) {
    __u32 bucket = wait_hist_bucket(wait_ns);
    /* The all-task histogram includes GAME samples; the second histogram
     * is the GAME QoS subset, not the complement of non-GAME tasks. */
    __u64 *all_count = bpf_map_lookup_elem(&queue_wait_hist, &bucket);
    if (all_count) (*all_count)++;
    if (game) {
        __u64 *game_count = bpf_map_lookup_elem(&game_queue_wait_hist, &bucket);
        if (game_count) (*game_count)++;
    }
}
static __always_inline void record_route_wait_hist(__u32 route_tag, __u64 wait_ns) {
    if (route_tag < LUNAR_ROUTE_EXACT || route_tag > LUNAR_ROUTE_FAST_DIRECT) return;
    __u32 bucket = wait_hist_bucket(wait_ns);
    __u32 base = 0;
    switch (route_tag) {
    case LUNAR_ROUTE_EXACT: base = 0; break;
    case LUNAR_ROUTE_CLUSTER: base = LUNAR_WAIT_HIST_BINS; break;
    case LUNAR_ROUTE_GLOBAL: base = 2 * LUNAR_WAIT_HIST_BINS; break;
    case LUNAR_ROUTE_FAST_DIRECT: base = 3 * LUNAR_WAIT_HIST_BINS; break;
    default: return;
    }
    __u32 key = base + bucket;
    __u64 *count = bpf_map_lookup_elem(&route_wait_hist, &key);
    if (count) (*count)++;
}
static __always_inline void route_event(__u64 *events, __u32 route_tag) {
    if (!events) return;
    if (route_tag < LUNAR_ROUTE_EXACT || route_tag > LUNAR_ROUTE_FAST_DIRECT) return;
    __u32 index = route_tag - LUNAR_ROUTE_EXACT;
    if (index >= 4) return;
    __sync_fetch_and_add(&events[index], 1);
}
static __always_inline void cross_cancel_event(struct claw_task *s, struct claw_stats *stats) {
    if (!s || !stats) return;
    if (s->routed_queue == LUNAR_ROUTE_P_CROSS) __sync_fetch_and_add(&stats->edge_cross_canceled_p, 1);
    else if (s->routed_queue == LUNAR_ROUTE_E_CROSS) __sync_fetch_and_add(&stats->edge_cross_canceled_e, 1);
}
static __always_inline __u32 queue_index(__u32 cls, __u32 route) { return route * LUNAR_CLASS_COUNT + cls; }
static __always_inline __u32 group_slot_class_index(__u32 cls) { return cls == LUNAR_INTERACTIVE ? 1 : 0; }
static __always_inline __u64 group_slot_dsq(__u32 slot_key) { return LUNAR_GROUP_DSQ_BASE + slot_key; }
static __always_inline __u64 dsq_for_class(__u32 cls, __u32 route) { return LUNAR_DSQ_BASE + queue_index(cls, route); }
/* Treat compositor, render/overlay and input/audio service *process groups*
 * as INTERACTIVE, so their worker threads receive latency policy even though the
 * ordinary GENERAL class now starts on E. No application or Steam GAME is
 * promoted from its explicit QoS mapping. Leader comm, not current comm:
 * task worker thread names often differ from the executable main thread. */
static __attribute__((noinline)) bool latency_system_group(struct task_struct *p) {
    char name[16] = {};
    struct task_struct *leader = BPF_CORE_READ(p, group_leader);
    if (!leader || bpf_core_read(name, sizeof(name), &leader->comm)) return false;
    return __builtin_memcmp(name, "gamescope-wl", sizeof("gamescope-wl")) == 0 ||
           __builtin_memcmp(name, "Xwayland", sizeof("Xwayland")) == 0 ||
           __builtin_memcmp(name, "mangoapp", sizeof("mangoapp")) == 0 ||
           __builtin_memcmp(name, "pipewire", sizeof("pipewire")) == 0 ||
           __builtin_memcmp(name, "wireplumber", sizeof("wireplumber")) == 0 ||
           __builtin_memcmp(name, "kwin_wayland", sizeof("kwin_wayland")) == 0 ||
           __builtin_memcmp(name, "plasmashell", sizeof("plasmashell")) == 0 ||
           __builtin_memcmp(name, "inputplumber", sizeof("inputplumber") - 1) == 0;
}
static __always_inline __u32 claw_classify(struct task_struct *p, struct claw_task *state) {
    __u32 tid = BPF_CORE_READ(p, pid); struct claw_qos_entry *entry = bpf_map_lookup_elem(&tid_qos, &tid);
    __u32 cls = LUNAR_GENERAL;
    bool critical_tag = false;
    if (entry && entry->expires_ns > bpf_ktime_get_ns() && entry->qos_class <= LUNAR_BACKGROUND) {
        /* /proc/<tid>/stat starttime uses USER_HZ=100; compare with the
         * target BTF's nanosecond start_boottime before accepting any TID tag. */
        __u64 task_start_ticks = BPF_CORE_READ(p, start_boottime) / LUNAR_STARTTIME_TICK_NS;
        if (task_start_ticks == entry->starttime_ticks) {
            cls = entry->qos_class;
            critical_tag = cls == LUNAR_GAME && (entry->reserved & LUNAR_QOS_CRITICAL_GAME);
        }
        else if (entry->reserved & LUNAR_QOS_CRITICAL_GAME) {
            struct claw_stats *stats = claw_stats_get();
            if (stats) __sync_fetch_and_add(&stats->critical_identity_mismatches, 1);
        }
    }
    /* Explicit Steam/QoS tags win; only untagged GENERAL desktop services
     * may be protected from the E-first policy. */
    if (cls == LUNAR_GENERAL && latency_system_group(p)) cls = LUNAR_INTERACTIVE;
    if (state) { state->qos_class = cls; state->critical_tag = critical_tag; } return cls;
}
static __always_inline bool is_critical_game(struct claw_task *s) {
    return s && s->qos_class == LUNAR_GAME && s->critical_tag;
}
static __always_inline bool allowed_on(struct task_struct *p, __u32 cpu, struct claw_config *cfg) {
    if (cpu >= cfg->cpu_count || cpu >= LUNAR_MAX_CPUS || !(cfg->online_mask & (1ULL << cpu)) || !(cfg->allowed_mask & (1ULL << cpu))) return false;
    const struct cpumask *allowed = p->cpus_ptr; if (!allowed) return false; return bpf_cpumask_test_cpu(cpu, allowed);
}
static __always_inline __u64 queue_count(__u32 cls, __u32 cluster) {
    __u32 key = queue_index(cls, cluster); __u64 *depth = bpf_map_lookup_elem(&queue_depth, &key);
    __u64 count = depth ? *depth : 0;
    key = queue_index(cls, cluster == 0 ? LUNAR_ROUTE_P_CROSS : LUNAR_ROUTE_E_CROSS);
    depth = bpf_map_lookup_elem(&queue_depth, &key);
    if (depth) count += *depth;
#pragma unroll
    for (__u32 cpu = 0; cpu < LUNAR_MAX_CPUS; cpu++) {
        if ((cluster == 0 && cpu >= 4) || (cluster == 1 && cpu < 4)) continue;
        key = queue_index(cls, 2 + cpu); depth = bpf_map_lookup_elem(&queue_depth, &key);
        if (depth) count += *depth;
    }
    return count;
}
/* A bounded cmpxchg loop avoids the check-then-decrement underflow race.
 * If four competing updates prevent progress, leave the approximate counter
 * untouched; a missed decrement is safer than wrapping it to UINT_MAX. */
static __always_inline void decrement_u32_if_positive(__u32 *counter) {
#pragma unroll
    for (__u32 attempt = 0; attempt < 4; attempt++) {
        __u32 old = *counter;
        if (!old) return;
        if (__sync_val_compare_and_swap(counter, old, old - 1) == old) return;
    }
}
static __always_inline void decrement_u64_if_positive(__u64 *counter) {
#pragma unroll
    for (__u32 attempt = 0; attempt < 4; attempt++) {
        __u64 old = *counter;
        if (!old) return;
        if (__sync_val_compare_and_swap(counter, old, old - 1) == old) return;
    }
}
static __always_inline void update_max_u64(__u64 *counter, __u64 sample) {
#pragma unroll
    for (__u32 attempt = 0; attempt < 4; attempt++) {
        __u64 old = *counter;
        if (old >= sample) return;
        if (__sync_val_compare_and_swap(counter, old, sample) == old) return;
    }
}
static __always_inline struct claw_group_key group_key_for_task(struct task_struct *p, __u32 qos_class);
/* Task callbacks are serialized by the scheduler's task/rq ownership. A token
 * survives ordinary dequeue through stopping; all bank access is locked. */
static __attribute__((noinline)) void group_slot_retire(struct claw_task *s, bool queued, bool release, __u64 charge) {
    __u32 slot = s->group_slot;
    if (slot >= LUNAR_GROUP_SLOT_COUNT) return;
    __u32 ci = slot / LUNAR_GROUP_SLOTS_PER_CLASS;
    __u32 i = slot % LUNAR_GROUP_SLOTS_PER_CLASS;
    struct claw_group_bank *bank = bpf_map_lookup_elem(&group_banks, &ci);
    if (!bank) return; /* fail closed: retain lease */
    bpf_spin_lock(&bank->lock);
    struct claw_group_slot_state *st = &bank->slots[i];
    if (st->gen == s->group_slot_gen && st->leases) {
        if (queued && st->depth) {
            st->depth--;
            if (!st->depth) st->oldest_ns = 0;
        }
        st->service = st->service > ~0ULL - charge ? ~0ULL : st->service + charge;
        if (release) {
            st->leases--;
            if (bank->revision != ~0ULL) bank->revision++;
        }
        /* Minimum service of all leased groups, including running tasks. */
        __u64 floor = ~0ULL;
#pragma clang loop unroll(disable)
        for (__u32 j = 0; j < LUNAR_GROUP_SLOTS_PER_CLASS; j++) {
            if (bank->slots[j].leases && bank->slots[j].service < floor)
                floor = bank->slots[j].service;
        }
        if (floor == ~0ULL) floor = st->service;
        if (floor > bank->frontier) bank->frontier = floor;
    }
    bpf_spin_unlock(&bank->lock);
    if (release) { s->group_slot = LUNAR_GROUP_SLOT_COUNT; s->group_slot_gen = 0; }
}
static __always_inline void drop_cpu_hint(struct claw_task *s) {
    if (!s || s->hinted_cpu >= LUNAR_MAX_CPUS) return;
    __u32 key = s->hinted_cpu; struct claw_cpu_load *load = bpf_map_lookup_elem(&cpu_load, &key);
    if (load) decrement_u32_if_positive(&load->hints);
    s->hinted_cpu = LUNAR_MAX_CPUS;
}
static __always_inline void retire_queue_state(struct task_struct *p, struct claw_task *s, bool keep_group_slot) {
    if (!s) return;
    if (s->queue_active) {
        __u32 key = queue_index(s->queue_class, s->routed_queue);
        __u64 *depth = bpf_map_lookup_elem(&queue_depth, &key);
        if (depth) decrement_u64_if_positive(depth);
        group_slot_retire(s, true, !keep_group_slot && !s->running_since, 0);
        /* queue_active is set once for each BPF-owned DSQ enqueue and cleared
         * here, so this lifecycle count is decremented exactly once. Global
         * DSQ routes never set queue_active. */
        __u32 age_key = s->routed_cluster * LUNAR_CLASS_COUNT + s->queue_class;
        __u64 *active = bpf_map_lookup_elem(&class_active_counts, &age_key);
        if (active) decrement_u64_if_positive(active);
        /* Keep the last stamp while idle. The next unique 0->1 enqueue replaces
         * it, avoiding a separate check-then-clear race with concurrent work. */
        struct claw_stats *stats = claw_stats_get(); if (stats) decrement_u64_if_positive(&stats->queued);
        s->queue_active = 0;
    }
    if (!keep_group_slot && !s->running_since) group_slot_retire(s, false, true, 0);
    drop_cpu_hint(s);
}
static __always_inline bool cluster_masks(struct claw_config *cfg, struct task_struct *p, __u64 *pset, __u64 *eset) {
    /* On this validated 8-CPU x86-64 target all relevant affinity bits live
     * in cpus_ptr->bits[0]. One bounded kernel read avoids a combinatorial
     * 8x bpf_cpumask_test_cpu expansion in the sched_ext verifier. */
    const struct cpumask *allowed = p->cpus_ptr;
    *pset = 0; *eset = 0;
    if (!allowed) return false;
    unsigned long word = 0;
    if (bpf_probe_read_kernel(&word, sizeof(word), &allowed->bits[0])) return false;
    __u64 valid = (__u64)word & cfg->online_mask & cfg->allowed_mask;
    *pset = valid & cfg->p_mask;
    *eset = valid & cfg->e_mask;
    return true;
}
/* Independently implemented EAS-inspired task preference. Unknown or busy
 * interactive tasks retain P priority; no affinity or CPU online state changes. */
static __attribute__((noinline)) bool prefer_performance_cluster(
        struct claw_config *cfg, struct claw_task *s, __u32 cls) {
    if (cls == LUNAR_CRITICAL || cls == LUNAR_GAME) return true;
    if (cls != LUNAR_INTERACTIVE) return false;
    if (cfg->reserved & LUNAR_GAME_ACTIVE_FLAG) return true;
    if (!s || s->run_samples < 4 || s->samples < 4) return true;
    /* Bound multiplication without truncating large wake intervals. */
    if (!s->run_ewma || s->run_ewma > (~0ULL / 4)) return true;
    return !(s->wake_ewma >= 2000000ULL &&
        s->run_ewma * 4 < s->wake_ewma && s->wait_ewma < 750000ULL);
}

static __always_inline bool cluster_saturated(__u64 mask, __u64 depth) {
    if (!mask) return true;
    bool all_running = true; __u32 count = 0;
#pragma unroll
    for (__u32 cpu = 0; cpu < LUNAR_MAX_CPUS; cpu++) {
        if (!(mask & (1ULL << cpu))) continue;
        count++; __u32 key = cpu; struct claw_cpu_load *load = bpf_map_lookup_elem(&cpu_load, &key);
        if (!load || !load->running) all_running = false;
    }
    /* Requiring a real backlog prevents speculative overflow on a merely busy P set. */
    return all_running && depth >= count;
}
/* Conservative backpressure for the opt-in direct path. Read only queue_depth
 * slots corresponding to the known P cluster and this exact P CPU. Any
 * outstanding custom-queue work on the target P CPU's schedulable queues
 * disables bypass for this wakeup. A stale positive can only skip fast path. */
static __always_inline bool local_fast_has_backlog(__u32 cpu) {
    if (cpu >= 4) return true;
#pragma unroll
    for (__u32 cls = 0; cls < LUNAR_CLASS_COUNT; cls++) {
        __u32 cluster_key = queue_index(cls, 0);
        __u32 cross_key = queue_index(cls, LUNAR_ROUTE_P_CROSS);
        __u32 exact_key = queue_index(cls, 2 + cpu);
        __u64 *cluster_depth = bpf_map_lookup_elem(&queue_depth, &cluster_key);
        __u64 *cross_depth = bpf_map_lookup_elem(&queue_depth, &cross_key);
        __u64 *exact_depth = bpf_map_lookup_elem(&queue_depth, &exact_key);
        if ((cluster_depth && *cluster_depth) || (cross_depth && *cross_depth) || (exact_depth && *exact_depth)) return true;
    }
    return false;
}
static __always_inline __u64 max_u64(__u64 a, __u64 b) { return a > b ? a : b; }
static __always_inline __u64 min_u64(__u64 a, __u64 b) { return a < b ? a : b; }
/* Exact 7/8 EWMA without an overflowing intermediate multiply/add. */
static __always_inline __u64 ewma_7_1(__u64 old, __u64 sample) { return (old / 8) * 7 + ((old % 8) * 7 + sample) / 8; }
static __always_inline void update_ewma_atomic(__u64 *value, __u64 sample) {
#pragma unroll
    for (__u32 i = 0; i < 4; i++) { __u64 old = *value; __u64 next = old ? ewma_7_1(old, sample) : sample; if (__sync_val_compare_and_swap(value, old, next) == old) return; }
}
static __always_inline void record_edge_wait(__u32 cpu, __u32 cls, __u64 sample) {
    if (cpu >= LUNAR_MAX_CPUS || cls >= LUNAR_CLASS_COUNT) return;
    __u32 key = (cpu >= 4 ? LUNAR_CLASS_COUNT : 0) + cls;
    struct claw_edge_latency *lat = bpf_map_lookup_elem(&edge_latency, &key);
    if (!lat) return;
    update_ewma_atomic(&lat->wait_ewma_ns, sample);
    if (lat->wait_samples < 65535) __sync_fetch_and_add(&lat->wait_samples, 1);
    struct claw_stats *stats = claw_stats_get();
    if (stats) __sync_fetch_and_add(&stats->edge_latency_samples, 1);
}
static __always_inline void record_edge_run(__u32 cpu, __u32 cls, __u64 sample) {
    if (cpu >= LUNAR_MAX_CPUS || cls >= LUNAR_CLASS_COUNT) return;
    __u32 key = (cpu >= 4 ? LUNAR_CLASS_COUNT : 0) + cls;
    struct claw_edge_latency *lat = bpf_map_lookup_elem(&edge_latency, &key);
    if (!lat) return;
    update_ewma_atomic(&lat->run_ewma_ns, sample);
    if (lat->run_samples < 65535) __sync_fetch_and_add(&lat->run_samples, 1);
    struct claw_stats *stats = claw_stats_get();
    if (stats) __sync_fetch_and_add(&stats->edge_latency_samples, 1);
}
static __always_inline struct claw_group_sched *group_lookup(struct task_struct *p, __u32 qos_class, bool create) {
    __u32 tgid = BPF_CORE_READ(p, tgid);
    __u64 leader_birth = BPF_CORE_READ(p, group_leader, start_boottime);
    struct claw_group_key key = { .tgid = tgid, .qos_class = qos_class, .leader_start_boottime = leader_birth };
    struct claw_group_sched *g = bpf_map_lookup_elem(&group_sched, &key);
    if (g || !create) return g;
    struct claw_group_sched initial = { .tgid = tgid };
    bpf_map_update_elem(&group_sched, &key, &initial, BPF_NOEXIST);
    return bpf_map_lookup_elem(&group_sched, &key);
}
static __always_inline struct claw_group_key group_key_for_task(struct task_struct *p, __u32 qos_class) {
    struct claw_group_key key = { .tgid = BPF_CORE_READ(p, tgid), .qos_class = qos_class,
        .leader_start_boottime = BPF_CORE_READ(p, group_leader, start_boottime) };
    return key;
}
static __always_inline bool group_key_equal(struct claw_group_key a, struct claw_group_key b) {
    return a.tgid == b.tgid && a.qos_class == b.qos_class &&
        a.leader_start_boottime == b.leader_start_boottime;
}
/* Exact recyclable group slot admission. No map helper or kfunc while
 * holding bank.lock. Existing owner reservations take one lock pass.
 * Recycled slots use an unlocked real DSQ emptiness check followed by
 * a generation+lease recheck under the same lock; this prevents ABA. */
static __attribute__((noinline)) __u32 group_slot_for_task(struct task_struct *p, struct claw_task *s) {
    __u32 cls = s->queue_class, ci = group_slot_class_index(cls);
    struct claw_group_key key = group_key_for_task(p, cls);
    struct claw_group_bank *bank = bpf_map_lookup_elem(&group_banks, &ci);
    if (!bank || s->group_slot < LUNAR_GROUP_SLOT_COUNT) return LUNAR_GROUP_SLOT_COUNT;
    __u32 matched = LUNAR_GROUP_SLOTS_PER_CLASS;
    __u32 candidate = LUNAR_GROUP_SLOTS_PER_CLASS;
    __u64 old_generation = 0, observed_revision = 0;
    bpf_spin_lock(&bank->lock);
    observed_revision = bank->revision;
#pragma clang loop unroll(disable)
    for (__u32 i = 0; i < LUNAR_GROUP_SLOTS_PER_CLASS; i++) {
        struct claw_group_slot_state *st = &bank->slots[i];
        if (st->leases && st->gen && group_key_equal(st->owner, key)) {
            matched = i;
            break;
        }
        if (!st->leases && st->gen != ~0ULL &&
            candidate == LUNAR_GROUP_SLOTS_PER_CLASS) {
            candidate = i;
            old_generation = st->gen;
        }
    }
    if (matched < LUNAR_GROUP_SLOTS_PER_CLASS) {
        struct claw_group_slot_state *st = &bank->slots[matched];
        if (st->leases < ~0ULL && bank->revision < ~0ULL) {
            st->leases++; bank->revision++;
            if (!st->depth) st->oldest_ns = s->enqueued_at;
            st->depth++;
            s->group_slot = ci * LUNAR_GROUP_SLOTS_PER_CLASS + matched;
            s->group_slot_gen = st->gen;
        }
    }
    bpf_spin_unlock(&bank->lock);
    if (s->group_slot < LUNAR_GROUP_SLOT_COUNT) return s->group_slot;
    if (candidate >= LUNAR_GROUP_SLOTS_PER_CLASS) goto fallback;
    /* The queued count is a target-kernel kfunc, deliberately outside
     * the critical section. No queued task may be assigned a new owner. */
    if (scx_bpf_dsq_nr_queued(group_slot_dsq(ci * LUNAR_GROUP_SLOTS_PER_CLASS + candidate)))
        goto fallback;
    bool allocated = false;
    bpf_spin_lock(&bank->lock);
    struct claw_group_slot_state *st = &bank->slots[candidate];
    /* A different CPU may assign this same group to another empty slot
     * between our first pass and DSQ emptiness probe; require unchanged
     * bank revision, not merely unchanged selected-slot generation. */
    if (!st->leases && st->gen == old_generation &&
        st->gen < ~0ULL && bank->revision == observed_revision &&
        bank->revision < ~0ULL) {
        st->gen++; st->owner = key; st->service = bank->frontier;
        st->depth = 1; st->oldest_ns = s->enqueued_at;
        st->leases = 1; bank->revision++;
        s->group_slot = ci * LUNAR_GROUP_SLOTS_PER_CLASS + candidate;
        s->group_slot_gen = st->gen;
        allocated = true;
    }
    bpf_spin_unlock(&bank->lock);
    if (allocated) {
        struct claw_stats *stats = claw_stats_get();
        if (stats) __sync_fetch_and_add(&stats->group_slot_allocated, 1);
        return s->group_slot;
    }
fallback:;
    struct claw_stats *stats = claw_stats_get();
    if (stats) __sync_fetch_and_add(&stats->group_slot_exhausted, 1);
    return LUNAR_GROUP_SLOT_COUNT;
}
/* Bounded exact-slot minimum-service selection. Starved active groups outrank
 * ordinary candidates; among them oldest wait wins. Otherwise minimum service
 * wins. The scan is isolated in its own verifier frame (16 entries/class). */
static __attribute__((noinline)) __u32 group_slot_pick(__u32 cls, __u64 now, __u64 *generation) {
    __u32 ci = group_slot_class_index(cls);
    __u32 base = ci * LUNAR_GROUP_SLOTS_PER_CLASS;
    struct claw_group_bank *bank = bpf_map_lookup_elem(&group_banks, &ci);
    if (!bank) return LUNAR_GROUP_SLOT_COUNT;
    __u32 best = LUNAR_GROUP_SLOT_COUNT;
    __u64 best_service = ~0ULL, best_oldest = ~0ULL;
    bool best_starved = false;
#pragma clang loop unroll(disable)
    for (__u32 i = 0; i < LUNAR_GROUP_SLOTS_PER_CLASS; i++) {
        __u32 slot = base + i;
        __u64 depth, service, oldest, gen;
        bpf_spin_lock(&bank->lock);
        depth = bank->slots[i].depth; service = bank->slots[i].service;
        oldest = bank->slots[i].oldest_ns; gen = bank->slots[i].gen;
        bpf_spin_unlock(&bank->lock);
        if (!depth) continue;
        /* Skip a slot if the kernel's actual DSQ is empty, regardless of
         * delayed software depth lifecycle under concurrent dispatch. */
        if (!scx_bpf_dsq_nr_queued(group_slot_dsq(slot))) continue;
        struct claw_stats *stats = claw_stats_get();
        if (stats) __sync_fetch_and_add(&stats->group_slots_compared, 1);
        bool aged = oldest && now >= oldest && now - oldest >= LUNAR_GROUP_SLOT_STARVE_NS;
        if (best == LUNAR_GROUP_SLOT_COUNT ||
            (aged && !best_starved) ||
            (aged == best_starved && aged && oldest < best_oldest) ||
            (aged == best_starved && !aged && service < best_service)) {
            best = slot; best_service = service; best_oldest = oldest; best_starved = aged; *generation = gen;
        }
    }
    return best;
}
static __attribute__((noinline)) bool group_slot_move_to_local(__u32 cls, __u64 now) {
    __u64 gen = 0;
    __u32 slot = group_slot_pick(cls, now, &gen);
    if (slot >= LUNAR_GROUP_SLOT_COUNT) return false;
    /* Picker already ignores stale-positive depth hints via the real DSQ
     * queued count. This final move can still lose a cross-CPU race. */
    if (!scx_bpf_dsq_move_to_local(group_slot_dsq(slot))) return false;
    bool starved = false;
    __u32 ci = slot / LUNAR_GROUP_SLOTS_PER_CLASS, i = slot % LUNAR_GROUP_SLOTS_PER_CLASS;
    struct claw_group_bank *bank = bpf_map_lookup_elem(&group_banks, &ci);
    if (bank) {
        bpf_spin_lock(&bank->lock);
        struct claw_group_slot_state *st = &bank->slots[i];
        if (st->gen == gen && st->depth && st->oldest_ns && now >= st->oldest_ns && now - st->oldest_ns >= LUNAR_GROUP_SLOT_STARVE_NS) {
            st->oldest_ns = now; starved = true;
        }
        bpf_spin_unlock(&bank->lock);
    }
    struct claw_stats *stats = claw_stats_get();
    if (stats) {
        __sync_fetch_and_add(&stats->group_slot_pulled, 1);
        if (starved) __sync_fetch_and_add(&stats->group_starve_picks, 1);
    }
    return true;
}
static __always_inline __u32 default_edge_cluster(__u32 cls) {
    return (cls == LUNAR_GENERAL || cls == LUNAR_UTILITY || cls == LUNAR_BACKGROUND) ? 1 : 0;
}
static __always_inline __u32 class_priority(__u32 cls);
static __always_inline __u32 edge_recommendation(struct task_struct *p, __u32 cls) {
    __u32 tgid = BPF_CORE_READ(p, tgid);
    __u64 leader_birth = BPF_CORE_READ(p, group_leader, start_boottime);
    struct claw_group_key key = { .tgid = tgid, .qos_class = cls,
        .leader_start_boottime = leader_birth };
    struct claw_edge_recommendation *rec = bpf_map_lookup_elem(&edge_recommendations, &key);
    if (rec) return (cls == LUNAR_GAME || cls == LUNAR_CRITICAL) ? 0 :
        (rec->preferred_cluster <= 1 ? rec->preferred_cluster : default_edge_cluster(cls));
    struct claw_edge_recommendation initial = { .preferred_cluster = default_edge_cluster(cls) };
    bpf_map_update_elem(&edge_recommendations, &key, &initial, BPF_NOEXIST);
    rec = bpf_map_lookup_elem(&edge_recommendations, &key);
    if (!rec) return default_edge_cluster(cls);
    return (cls == LUNAR_GAME || cls == LUNAR_CRITICAL) ? 0 : rec->preferred_cluster;
}
static __attribute__((noinline)) __u64 edge_latency_estimate(__u32 cluster, __u32 cls, bool *measured) {
    __u32 priority = class_priority(cls);
    __u64 estimate = 0;
    *measured = false;
#pragma unroll
    for (__u32 q = 0; q < LUNAR_CLASS_COUNT; q++) {
        if (class_priority(q) > priority) continue;
        __u32 key = cluster * LUNAR_CLASS_COUNT + q;
        struct claw_edge_latency *sample = bpf_map_lookup_elem(&edge_latency, &key);
        if (sample && sample->run_samples) {
            *measured = true;
            __u64 run = sample->run_ewma_ns;
            __u64 wait = sample->wait_samples ? sample->wait_ewma_ns : 0;
            /* O(1) aggregate class backlog. Avoid 8x CPU-specific DSQ
             * scans per QoS bucket: verifier state explosion and E2BIG.
             * class_active_counts already tracks the class's exact+shared
             * BPF-owned DSQ enqueues as part of the root lifecycle. */
            __u64 *queued = bpf_map_lookup_elem(&class_active_counts, &key);
            __u64 depth = queued ? *queued : 0;
            __u64 *running = bpf_map_lookup_elem(&edge_runnable_load, &key);
            if (running) depth = depth > ~0ULL - *running ? ~0ULL : depth + *running;
            if (depth > 64) depth = 64;
            if (depth) {
                __u64 add = run > LUNAR_EDGE_ESTIMATE_CAP_NS / depth ?
                    LUNAR_EDGE_ESTIMATE_CAP_NS : run * depth;
                estimate = estimate > LUNAR_EDGE_ESTIMATE_CAP_NS - add ?
                    LUNAR_EDGE_ESTIMATE_CAP_NS : estimate + add;
            }
            if (wait > estimate) estimate = wait;
        }
    }
    return estimate;
}
/* Edge migration matrix: E->P is limited to GENERAL/UTILITY/BACKGROUND and
 * requires measured >=8ms benefit plus per-task hysteresis. P->E remains
 * costly and is only considered for GENERAL under inherited P saturation. */
/* BPF-to-BPF subprogram: avoids exponential verifier state growth when
 * Edge migration math is expanded into both select_cpu and enqueue.
 * Re-read cfg/cls/now locally to keep within the BPF 5-argument ABI. */
static __attribute__((noinline)) __u32 edge_cluster_decision(struct task_struct *p,
        struct claw_task *s, __u64 pset, __u64 eset, __u32 legacy_cluster) {
    if (!s) return legacy_cluster;
    struct claw_config *cfg = claw_get_config();
    if (!cfg) return legacy_cluster;
    __u32 cls = s->qos_class;
    __u64 now = bpf_ktime_get_ns();
    __u64 profile = cfg->online_mask & cfg->allowed_mask;
    __u64 profile_p = profile & cfg->p_mask, profile_e = profile & cfg->e_mask;
    /* Partial cluster affinity retains the v0.9 routing fallback. */
    if (!pset || !eset || pset != profile_p || eset != profile_e || !s)
        return legacy_cluster;
    __u32 source = s->last_cpu < LUNAR_MAX_CPUS ? (s->last_cpu >= 4) : legacy_cluster;
    __u32 recommendation = edge_recommendation(p, cls);
    if (cls == LUNAR_GAME || cls == LUNAR_CRITICAL) recommendation = 0;
    __u32 target = source == 0 ? 1 : 0;
    if (source == 0 && cls == LUNAR_GAME) {
        struct claw_stats *stats = claw_stats_get();
        if (stats) __sync_fetch_and_add(&stats->edge_game_denied, 1);
        return legacy_cluster;
    }
    if (source == recommendation) {
        struct claw_stats *stats = claw_stats_get();
        if (stats) __sync_fetch_and_add(&stats->edge_preferred_kept, 1);
        if (!((source == 1 && (cls == LUNAR_BACKGROUND || cls == LUNAR_UTILITY || cls == LUNAR_GENERAL)) ||
              (source == 0 && cls == LUNAR_GENERAL))) return legacy_cluster;
    }
    bool source_measured = false, target_measured = false;
    __u64 source_latency = edge_latency_estimate(source, cls, &source_measured);
    __u64 target_latency = edge_latency_estimate(target, cls, &target_measured);
    __u64 migration_cost_ns = source == 0 ? 2 * LUNAR_EDGE_HYSTERESIS_NS : LUNAR_EDGE_HYSTERESIS_NS;
    if (!source_measured || !target_measured || source_latency <= target_latency ||
        source_latency - target_latency < migration_cost_ns) return legacy_cluster;
    if (s->edge_last_move_ns && now >= s->edge_last_move_ns &&
        now - s->edge_last_move_ns < LUNAR_EDGE_HYSTERESIS_NS) {
        struct claw_stats *stats = claw_stats_get();
        if (stats) __sync_fetch_and_add(&stats->edge_hysteresis_prevented, 1);
        return legacy_cluster;
    }
    if (source == 0 && target == 1) {
        __u64 p_depth = queue_count(cls, 0);
        if (cls != LUNAR_GENERAL || !cluster_saturated(pset, p_depth)) return legacy_cluster;
    } else if (source == 1 && target == 0) {
        if (cls != LUNAR_BACKGROUND && cls != LUNAR_UTILITY && cls != LUNAR_GENERAL)
            return legacy_cluster;
    }
    return target;
}
static __always_inline __u64 saturating_add_u64(__u64 *value, __u64 add) {
#pragma unroll
    for (__u32 i = 0; i < 4; i++) {
        __u64 old = *value; __u64 next = old > ~0ULL - add ? ~0ULL : old + add;
        if (__sync_val_compare_and_swap(value, old, next) == old) return next;
    }
    return *value;
}
static __always_inline __u64 reserve_u64(__u64 *value) {
#pragma unroll
    for (__u32 i = 0; i < 4; i++) {
        __u64 old = *value;
        if (old == ~0ULL) return old;
        if (__sync_val_compare_and_swap(value, old, old + 1) == old) return old;
    }
    return *value;
}
static __always_inline __u64 group_charge(__u64 weighted, struct claw_group_sched *g, bool *adjusted) {
    *adjusted = false;
    if (!g || !g->cpu_samples || !g->cpu_ewma_ns ||
        (!g->wait_samples && !g->blocked_samples)) return weighted ? weighted : 1;
    /* Per-event EWMAs avoid summing sibling runtime into a thread-count boost.
     * Each component is capped before addition; the bounded ratio adjusts
     * virtual group service by at most +/-12.5%. */
    __u64 blocked = min_u64(g->blocked_ewma_ns, LUNAR_GROUP_SAMPLE_CAP_NS);
    __u64 pending = min_u64(g->wait_ewma_ns, LUNAR_GROUP_SAMPLE_CAP_NS);
    __u64 runtime = min_u64(g->cpu_ewma_ns, LUNAR_GROUP_SAMPLE_CAP_NS);
    __u64 waiting = blocked + pending;
    __u64 total = waiting + runtime;
    if (!total) return weighted ? weighted : 1;
    /* 1024-based fixed point avoids LLVM's __multi3 libcall for division
     * by 1000 on the BPF target. Factor 896..1152 is +/-12.5%. */
    __u64 ratio;
    ratio = (waiting << 10) / total;
    if (ratio > 1024) ratio = 1024;
    __u64 factor = 1152 - (ratio >> 2);
    __u64 quotient = weighted >> 10, remainder = weighted & 1023ULL;
    /* Charge is normally a few ms; conservative 53-bit bound avoids the
     * target's 128-bit __multi3 overflow-check libcall entirely. */
    if (quotient >= (1ULL << 53)) { *adjusted = true; return ~0ULL; }
    __u64 charge = quotient * factor, fraction = (remainder * factor) >> 10;
    charge = charge > ~0ULL - fraction ? ~0ULL : charge + fraction;
    *adjusted = true;
    return charge ? charge : 1;
}
/* Behavioral WCEL mapping: GAME is foreground; GENERAL is default. CRITICAL
 * remains a separately tagged P-only class and does not inherit FG priority. */
static __always_inline __u64 class_wcel_ns(__u32 cls) {
    switch (cls) {
    case LUNAR_GAME: return 0;
    case LUNAR_INTERACTIVE: return 37500000ULL;
    case LUNAR_GENERAL: return 75000000ULL;
    case LUNAR_UTILITY: return 150000000ULL;
    case LUNAR_BACKGROUND: return 250000000ULL;
    default: return 0;
    }
}
static __always_inline __u64 class_warp_ns(__u32 cls) {
    switch (cls) {
    case LUNAR_GAME: return 8000000ULL;
    case LUNAR_INTERACTIVE: return 4000000ULL;
    case LUNAR_GENERAL: return 2000000ULL;
    case LUNAR_UTILITY: return 1000000ULL;
    default: return 0;
    }
}
/* Retained v2.0 root starvation grace, NOT a task insertion slice. */
static __always_inline __u64 class_slice_ns(__u32 cls) {
    switch (cls) {
    case LUNAR_GAME: return 2000000ULL;
    case LUNAR_INTERACTIVE: return 4000000ULL;
    case LUNAR_GENERAL: return 6000000ULL;
    case LUNAR_UTILITY: return 4000000ULL;
    case LUNAR_BACKGROUND: return 2000000ULL;
    case LUNAR_CRITICAL: return 1000000ULL;
    default: return LUNAR_SLICE_NS;
    }
}
static __always_inline __u32 class_priority(__u32 cls) {
    switch (cls) {
    case LUNAR_CRITICAL: return 0;
    case LUNAR_GAME: return 1;
    case LUNAR_INTERACTIVE: return 2;
    case LUNAR_GENERAL: return 3;
    case LUNAR_UTILITY: return 4;
    default: return 5;
    }
}
static __always_inline __u64 class_deadline(__u32 cls, __u32 cluster, __u32 cpu, __u64 now) {
    __u32 cluster_key = queue_index(cls, cluster); __u32 exact_key = queue_index(cls, 2 + cpu);
    __u64 *cluster_depth = bpf_map_lookup_elem(&queue_depth, &cluster_key); __u64 *exact_depth = bpf_map_lookup_elem(&queue_depth, &exact_key);
    __u32 cross_key = queue_index(cls, cluster == 0 ? LUNAR_ROUTE_P_CROSS : LUNAR_ROUTE_E_CROSS);
    __u64 *cross_depth = bpf_map_lookup_elem(&queue_depth, &cross_key);
    if ((!cluster_depth || !*cluster_depth) && (!exact_depth || !*exact_depth) &&
        (!cross_depth || !*cross_depth)) return ~0ULL;
    __u32 age_key = cluster * LUNAR_CLASS_COUNT + cls;
    __u64 *root = bpf_map_lookup_elem(&class_root_deadline, &age_key);
    if (root && *root) return *root;
    __u64 *queued_at = bpf_map_lookup_elem(&class_oldest_ns, &age_key);
    __u64 start = queued_at ? *queued_at : now;
    __u64 wcel = class_wcel_ns(cls);
    return start > ~0ULL - wcel ? ~0ULL : start + wcel;
}
static __always_inline bool native_class_has_work(__u32 cls, __u32 cluster, __u32 cpu) {
    __u32 key = queue_index(cls, cluster); __u64 *depth = bpf_map_lookup_elem(&queue_depth, &key);
    if (depth && *depth) return true;
    key = queue_index(cls, 2 + cpu); depth = bpf_map_lookup_elem(&queue_depth, &key);
    if (depth && *depth) return true;
    key = queue_index(cls, cluster == 0 ? LUNAR_ROUTE_P_CROSS : LUNAR_ROUTE_E_CROSS);
    depth = bpf_map_lookup_elem(&queue_depth, &key);
    return depth && *depth;
}
/* Stealing is a bounded dispatch-time move from a shared dual-affinity DSQ.
 * It is attempted only after the target's own class route is empty. */
static __always_inline bool edge_try_steal(__u32 cpu, bool p_cpu,
        struct claw_config *cfg, __u32 cls, __u64 now) {
    if (cpu >= LUNAR_MAX_CPUS || !cfg) return false;
    /* dispatch() is invoked for the CPU that needs work, before it enters
     * the idle state. Its presence in the idle cpumask is NOT guaranteed.
     * We have already exhausted native DSQs in the caller; testing the
     * current CPU in the idle cpumask here suppresses all stealing. */
    __u32 cluster = p_cpu ? 0 : 1;
    if (native_class_has_work(cls, cluster, cpu)) return false;
    if (p_cpu) {
        if (cls != LUNAR_BACKGROUND && cls != LUNAR_UTILITY && cls != LUNAR_GENERAL) return false;
        /* Any P GAME/CRITICAL work blocks E donations to a P CPU. */
        if (queue_count(LUNAR_GAME, 0) || queue_count(LUNAR_CRITICAL, 0)) return false;
        if (!queue_count(cls, 1)) return false;
    } else {
        /* Only DEFAULT work may flow from a saturated P donor to E. */
        if (cls != LUNAR_GENERAL) return false;
        __u64 p_depth = queue_count(LUNAR_GENERAL, 0);
        __u64 p_mask = cfg->online_mask & cfg->allowed_mask & cfg->p_mask;
        if (p_mask != cfg->p_mask || p_mask != LUNAR_P_MASK || p_depth < 4) return false;
        if (!cluster_saturated(p_mask, p_depth)) return false;
    }
    __u32 key = cpu; __u64 *last = bpf_map_lookup_elem(&edge_steal_last_ns, &key);
    if (!last || (now >= *last && now - *last < LUNAR_EDGE_STEAL_HYSTERESIS_NS)) return false;
    struct claw_stats *stats = claw_stats_get();
    if (stats) __sync_fetch_and_add(&stats->edge_steal_attempts, 1);
    __u32 donor_route = p_cpu ? LUNAR_ROUTE_E_CROSS : LUNAR_ROUTE_P_CROSS;
    bool moved = claw_dsq_move_to_local(dsq_for_class(cls, donor_route));
    if (moved) {
        *last = now;
        if (stats) __sync_fetch_and_add(&stats->edge_steal_successes, 1);
    }
    return moved;
}
static __always_inline __u64 weighted_runtime(__u64 elapsed, __u32 weight) {
    if (!weight) weight = 100;
    __u64 quotient = elapsed / weight;
    __u64 remainder = elapsed % weight;
    if (quotient > ~0ULL / 100) return ~0ULL;
    __u64 whole = quotient * 100;
    /* weight is the kernel's u32 sched weight, so remainder * 100 fits u64. */
    __u64 fraction = (remainder * 100) / weight;
    return whole > ~0ULL - fraction ? ~0ULL : whole + fraction;
}
static __always_inline __u32 effective_queue(struct claw_task *s) { return is_critical_game(s) ? LUNAR_CRITICAL : (s && s->qos_class <= LUNAR_BACKGROUND ? s->qos_class : LUNAR_GENERAL); }
/* Independent LAVD-inspired policy; see LAVD_HYBRID.md. Separate verifier
 * frame: no routing, QoS mutation, root-deadline changes or service discount. */
static __attribute__((noinline)) __u64 lavd_task_policy(struct claw_task *s,
        __u32 queue, struct claw_group_sched *g) {
    __u64 slice = 2000000ULL;
    if (queue == LUNAR_CRITICAL) slice = 1000000ULL;
    else if (queue == LUNAR_UTILITY || queue == LUNAR_BACKGROUND || queue == LUNAR_GENERAL)
        slice = 3000000ULL;
    if (!s) return slice;
    s->score = 0;
    __u64 now = bpf_ktime_get_ns();
    if (s->samples >= 4 && s->wait_samples >= 4 && s->run_samples >= 4 &&
        s->last_runnable && now >= s->last_runnable && now - s->last_runnable <= LUNAR_IDLE_DECAY_NS &&
        s->wake_ewma >= LUNAR_WAKE_MIN_NS && s->wake_ewma <= LUNAR_WAKE_MAX_NS &&
        s->run_ewma > 0 && s->run_ewma <= 1000000ULL &&
        s->wake_dev_ewma <= s->wake_ewma / 5 && g &&
        g->blocked_samples >= 4 && g->wait_samples >= 4 && g->cpu_samples >= 4) {
        /* Clamp each concurrent group observation before sum/multiply. */
        __u64 blocked = min_u64(g->blocked_ewma_ns, LUNAR_GROUP_SAMPLE_CAP_NS);
        __u64 pending = min_u64(g->wait_ewma_ns, LUNAR_GROUP_SAMPLE_CAP_NS);
        __u64 run = min_u64(g->cpu_ewma_ns, LUNAR_GROUP_SAMPLE_CAP_NS);
        if (blocked > pending + run) {
            __u64 shortness = (2000000ULL - s->run_ewma) * 512 / 2000000ULL;
            __u64 stability = 256 - s->wake_dev_ewma * 1280 / s->wake_ewma;
            __u64 pressure = min_u64(s->wait_ewma, 2000000ULL) * 128 / 2000000ULL;
            __u64 sleeping = blocked * 128 / max_u64(1, blocked + pending + run);
            s->score = (shortness + stability + pressure + sleeping) * min_u64(s->samples, 8) / 8;
        }
    }
    /* Low QoS never receives latency slices or a deadline advance. */
    bool latency_class = queue == LUNAR_GAME || queue == LUNAR_INTERACTIVE || queue == LUNAR_CRITICAL;
    if (latency_class && s->score >= LUNAR_CRITICAL_SCORE)
        slice = max_u64(500000ULL, min_u64(1000000ULL, s->run_ewma * 2));
    else if (queue == LUNAR_UTILITY || queue == LUNAR_BACKGROUND || queue == LUNAR_GENERAL)
        slice = 3000000ULL + min_u64(s->run_ewma, 2000000ULL);
    s->task_slice = slice;
    struct claw_stats *stats = claw_stats_get();
    if (stats) {
        if (slice <= 1000000ULL) __sync_fetch_and_add(&stats->lavd_slice_short, 1);
        if (slice >= 3000000ULL) __sync_fetch_and_add(&stats->lavd_slice_long, 1);
    }
    return slice;
}
static __attribute__((noinline)) __u64 queue_deadline(struct claw_task *s, __u32 queue, struct claw_group_sched *group) {
    __u64 *frontier = bpf_map_lookup_elem(&class_vtime, &queue); __u64 base = frontier ? *frontier : 0;
    __u64 floor = base > LUNAR_VTIME_CLAMP_NS ? base - LUNAR_VTIME_CLAMP_NS : 0;
    __u64 vtime = s ? max_u64(s->vtime, floor) : floor;
    if (group) {
        __u64 group_floor = base > LUNAR_GROUP_VTIME_CLAMP_NS ? base - LUNAR_GROUP_VTIME_CLAMP_NS : 0;
        __u64 group_ceiling = base > ~0ULL - LUNAR_GROUP_VTIME_CLAMP_NS ? ~0ULL : base + LUNAR_GROUP_VTIME_CLAMP_NS;
        __u64 group_vtime = min_u64(group_ceiling, max_u64(group_floor, group->vtime));
        if (group_vtime != group->vtime) {
            struct claw_stats *stats = claw_stats_get();
            if (stats) __sync_fetch_and_add(&stats->group_vtime_clamps, 1);
        }
        vtime = max_u64(vtime, group_vtime);
    }
    __u64 boost = is_critical_game(s) ? LUNAR_VTIME_BOOST_MAX_NS : 0;
    bool latency_class = queue == LUNAR_GAME || queue == LUNAR_INTERACTIVE || queue == LUNAR_CRITICAL;
    __u64 adaptive = s && latency_class && s->score >= LUNAR_CRITICAL_SCORE ?
        min_u64(s->score, 1024) * LUNAR_VTIME_BOOST_MAX_NS / 1024 : 0;
    /* Explicit CRITICAL and adaptive advances never stack. Never change stored
     * vtime: full runtime remains charged to task, group and slot service. */
    bool adaptive_applied = adaptive > boost;
    boost = max_u64(boost, adaptive);
    __u64 deadline = vtime > boost ? vtime - boost : 0;
    if (adaptive_applied && deadline < vtime) {
        struct claw_stats *stats = claw_stats_get();
        if (stats) __sync_fetch_and_add(&stats->lavd_deadline_boosted, 1);
    }
    return deadline;
}
static __always_inline bool choose_idle(__u64 candidates, __u32 prev, struct claw_task *state, __u32 *selected) {
    const struct cpumask *idle = scx_bpf_get_idle_cpumask(); if (!idle) return false;
    bool found = false; __u32 choice = 0;
    if (prev < LUNAR_MAX_CPUS && (candidates & (1ULL << prev)) && bpf_cpumask_test_cpu(prev, idle)) { choice = prev; found = true; }
    if (!found) {
#pragma unroll
        for (__u32 cpu = 0; cpu < LUNAR_MAX_CPUS; cpu++) {
            if ((candidates & (1ULL << cpu)) && bpf_cpumask_test_cpu(cpu, idle)) { choice = cpu; found = true; break; }
        }
    }
    scx_bpf_put_idle_cpumask(idle); if (found) { *selected = choice; if (state) state->target_cpu = choice; } return found;
}
static __always_inline s32 try_local_fast_cpu(struct task_struct *p, struct claw_task *s,
        struct claw_stats *stats, __u64 pset, __u64 now, __u32 cpu, __u32 skip,
        __u64 wake_flags) {
    if (cpu >= 4 || cpu == skip || !(pset & (1ULL << cpu))) return -1;
    if (local_fast_has_backlog(cpu)) return -1;
    __u64 *last = bpf_map_lookup_elem(&local_fast_last_ns, &cpu);
    if (!last || (now >= *last && now - *last < LUNAR_LOCAL_FAST_COOLDOWN_NS)) return -1;
    if (stats) __sync_fetch_and_add(&stats->local_fast_attempted, 1);
    if (!scx_bpf_test_and_clear_cpu_idle((s32)cpu)) return -1;
    *last = now;
    retire_queue_state(p, s, false);
    s->target_cpu = cpu; s->queue_class = is_critical_game(s) ? LUNAR_CRITICAL : LUNAR_GAME;
    s->routed_cluster = 0; s->enqueued_at = now; s->queue_active = 0;
    s->qos_class = LUNAR_GAME; s->route_tag = LUNAR_ROUTE_FAST_DIRECT;
    if (stats) route_event(stats->route_enqueued, LUNAR_ROUTE_FAST_DIRECT);
    /* wake_flags are SCX_WAKE_*, not SCX_ENQ_*; direct insertion uses no enqueue flags. */
    struct claw_group_sched *group = group_lookup(p, s->queue_class, false);
    __u64 slice = lavd_task_policy(s, s->queue_class, group);
    scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, slice, 0);
    if (stats) __sync_fetch_and_add(&stats->local_fast_inserted, 1);
    return (s32)cpu;
}
SEC("struct_ops/claw_select_cpu")
s32 BPF_PROG(claw_select_cpu, struct task_struct *p, s32 prev_cpu, u64 wake_flags) {
    struct claw_config *cfg = claw_get_config(); if (!cfg) return -1;
    struct claw_task *s = bpf_task_storage_get(&task_state, p, 0, 0); __u32 cls = claw_classify(p, s);
    if (s) s->edge_reserved &= ~(LUNAR_TASK_EDGE_HINT_VALID | LUNAR_TASK_EDGE_HINT_E);
    bool critical = is_critical_game(s);
    __u64 pset = 0, eset = 0;
    if (!cluster_masks(cfg, p, &pset, &eset)) return -1;
    if (critical && !pset) { if (s) drop_cpu_hint(s); return -1; }
    /* Strict GAME never gets an E CPU hint when no P CPU is eligible. A CPU
     * return is only a hint; the direct local-insert fast path below is
     * gaming-only, so enqueue() remains responsible for requesting exit. */
    if (cfg->mode == LUNAR_GAMING_STRICT && cls == LUNAR_GAME && !pset) {
        if (s) drop_cpu_hint(s);
        return -1;
    }
    /* Opt-in, bounded locality with a REAL placement effect: a validated GAME
     * task may atomically wake on its PREVIOUS idle P CPU. Unlike ordinary
     * select_cpu hints, local DSQ insertion cannot be drained by another CPU.
     * Untagged GAME is prev-only; only explicitly verified critical GAME may
     * search other idle P CPUs. Per-CPU cooldown and backlog gates preserve
     * a bounded share of bypasses; failure retains normal fair queues. */
    if ((cfg->reserved & LUNAR_LOCAL_FAST_FLAG) && cfg->mode == LUNAR_GAMING &&
        cls == LUNAR_GAME && s && pset && bpf_ksym_exists(scx_bpf_test_and_clear_cpu_idle) &&
        bpf_ksym_exists(scx_bpf_dsq_insert)) {
        struct claw_stats *fast_stats = claw_stats_get();
        __u64 now = bpf_ktime_get_ns();
        __u32 previous = prev_cpu >= 0 ? (__u32)prev_cpu : LUNAR_MAX_CPUS;
        s32 selected = try_local_fast_cpu(p, s, fast_stats, pset, now, previous, LUNAR_MAX_CPUS, wake_flags);
        if (selected >= 0) return selected;
        if (critical) {
            selected = try_local_fast_cpu(p, s, fast_stats, pset, now, 0, previous, wake_flags); if (selected >= 0) return selected;
            selected = try_local_fast_cpu(p, s, fast_stats, pset, now, 1, previous, wake_flags); if (selected >= 0) return selected;
            selected = try_local_fast_cpu(p, s, fast_stats, pset, now, 2, previous, wake_flags); if (selected >= 0) return selected;
            selected = try_local_fast_cpu(p, s, fast_stats, pset, now, 3, previous, wake_flags); if (selected >= 0) return selected;
        }
    }
    bool prefer_p = prefer_performance_cluster(cfg, s, critical ? LUNAR_CRITICAL : cls);
    if (cfg->mode == LUNAR_BATTERY && !critical && cls == LUNAR_GAME) prefer_p = false;
    if (cls == LUNAR_UTILITY || cls == LUNAR_BACKGROUND) prefer_p = false;
    bool overflow_allowed = !critical && cls != LUNAR_UTILITY && cls != LUNAR_BACKGROUND &&
        ((cls == LUNAR_INTERACTIVE && !prefer_p) || cfg->mode == LUNAR_BALANCED || (cfg->mode == LUNAR_GAMING && (cls == LUNAR_GAME || cls == LUNAR_GENERAL)) ||
         (cfg->mode == LUNAR_BATTERY && cls == LUNAR_GAME));
    bool primary_available = prefer_p ? pset != 0 : eset != 0;
    bool secondary_available = prefer_p ? eset != 0 : pset != 0;
    __u64 preferred = prefer_p ? pset : eset;
    if (!primary_available) preferred = prefer_p ? eset : pset;
    else if (overflow_allowed && secondary_available) {
        /* Only overflow policy needs a queue-depth scan. Candidate scoring below
         * deliberately uses per-CPU running/hint state, avoiding two cluster
         * scans and their depth-dependent branches in the verifier-heavy path. */
        __u32 policy_cls = critical ? LUNAR_GAME : cls;
        __u64 primary_depth = queue_count(policy_cls, prefer_p ? 0 : 1);
        if (cluster_saturated(prefer_p ? pset : eset, primary_depth))
            preferred |= prefer_p ? eset : pset;
    }

    /* Edge may recommend a whole-cluster move only for complete affinities.
     * The helper is also used by enqueue(), keeping the hint and DSQ aligned. */
    __u32 legacy_cluster = prefer_p ? 0 : 1;
    if (!primary_available) legacy_cluster ^= 1;
    if (pset && eset && !(cls == LUNAR_INTERACTIVE && !prefer_p)) {
        __u32 edge_cluster = edge_cluster_decision(p, s, pset, eset, legacy_cluster);
        if (edge_cluster != legacy_cluster) {
            preferred = edge_cluster == 0 ? pset : eset;
            if (s) {
                s->edge_reserved |= LUNAR_TASK_EDGE_HINT_VALID;
                if (edge_cluster == 1) s->edge_reserved |= LUNAR_TASK_EDGE_HINT_E;
            }
            if (s && s->target_cpu < LUNAR_MAX_CPUS &&
                ((s->target_cpu >= 4) != (edge_cluster != 0))) drop_cpu_hint(s);
        }
    }

    __u32 prev = prev_cpu >= 0 ? (__u32)prev_cpu : LUNAR_MAX_CPUS;
    /* Existing low-pressure prev_cpu preference remains for every class. */
    if (prev < LUNAR_MAX_CPUS && (preferred & (1ULL << prev))) {
        __u32 key = prev; struct claw_cpu_load *load = bpf_map_lookup_elem(&cpu_load, &key);
        __u32 pressure = load ? (load->running ? 2 : 0) + (load->hints > 3 ? 3 : load->hints) : 4;
        if (pressure <= 2) { if (s) s->target_cpu = prev; return prev; }
    }
    __u32 selected;
    if (choose_idle(preferred, prev, s, &selected)) return selected;

    /* Bounded per-CPU load score. Cluster queue depth is reserved for the
     * overflow gate; using it here would require extra scans and verifier states. */
    __u32 best = LUNAR_MAX_CPUS, best_score = ~0U;
#pragma unroll
    for (__u32 cpu = 0; cpu < LUNAR_MAX_CPUS; cpu++) {
        if (!(preferred & (1ULL << cpu))) continue;
        __u32 key = cpu; struct claw_cpu_load *load = bpf_map_lookup_elem(&cpu_load, &key);
        __u32 score = load ? (load->running ? 4 : 0) + (load->hints > 7 ? 7 : load->hints) : 8;
        if (score < best_score || (score == best_score && cpu == prev)) { best = cpu; best_score = score; }
    }
    if (best < LUNAR_MAX_CPUS) { if (s) s->target_cpu = best; return best; }
#pragma unroll
    for (__u32 cpu = 0; cpu < LUNAR_MAX_CPUS; cpu++) if ((pset | eset) & (1ULL << cpu)) { if (s) s->target_cpu = cpu; return cpu; }
    return -1;
}
SEC("struct_ops/claw_runnable")
void BPF_PROG(claw_runnable, struct task_struct *p, u64 enq_flags) {
    struct claw_task *s = bpf_task_storage_get(&task_state, p, 0, 0); if (!s) return;
    claw_classify(p, s);
    __u64 now = bpf_ktime_get_ns();
    __u32 group_class = effective_queue(s);
    if (s->group_blocked_since && now >= s->group_blocked_since) {
        __u64 blocked = min_u64(now - s->group_blocked_since, LUNAR_GROUP_SAMPLE_CAP_NS);
        struct claw_group_sched *group = group_lookup(p, group_class, true);
        if (group) {
            update_ewma_atomic(&group->blocked_ewma_ns, blocked);
            if (group->blocked_samples < 65535) __sync_fetch_and_add(&group->blocked_samples, 1);
            struct claw_stats *stats = claw_stats_get();
            if (stats) __sync_fetch_and_add(&stats->group_blocked_samples, 1);
        }
        s->group_blocked_since = 0;
    }
    if (s->last_runnable && now >= s->last_runnable) {
        __u64 gap = now - s->last_runnable;
        if (gap > LUNAR_IDLE_DECAY_NS) {
            s->samples = 0; s->score = 0; s->wake_dev_ewma = 0;
            __u32 cls = effective_queue(s); __u64 *frontier = bpf_map_lookup_elem(&class_vtime, &cls);
            __u64 floor = frontier && *frontier > LUNAR_VTIME_CLAMP_NS ? *frontier - LUNAR_VTIME_CLAMP_NS : 0;
            if (s->vtime > floor) s->vtime = floor + ((s->vtime - floor) >> 1);
            struct claw_stats *stats = claw_stats_get();
            if (stats) __sync_fetch_and_add(&stats->thread_vtime_decays, 1);
        }
        else if (gap >= LUNAR_WAKE_MIN_NS && gap <= LUNAR_WAKE_MAX_NS) {
            if (!s->wake_ewma) s->wake_ewma = gap;
            __u64 delta = gap > s->wake_ewma ? gap - s->wake_ewma : s->wake_ewma - gap;
            s->wake_dev_ewma = s->wake_dev_ewma ? ewma_7_1(s->wake_dev_ewma, delta) : delta;
            s->wake_ewma = ewma_7_1(s->wake_ewma, gap); if (s->samples < 255) s->samples++;
        } else { s->samples = 0; s->score = 0; }
    }
    /* runnable() covers both ordinary enqueue and select_cpu()'s direct local
     * DSQ insertion. The timestamp is consumed only by running(). */
    s->group_pending_since = now;
    s->last_runnable = now; s->score = 0;
}
SEC("struct_ops/claw_quiescent")
void BPF_PROG(claw_quiescent, struct task_struct *p, u64 deq_flags) {
    (void)deq_flags;
    struct claw_task *s = bpf_task_storage_get(&task_state, p, 0, 0);
    if (!s) return;
    /* No aggregate runnable counter is kept: this task-local stamp safely
     * measures an observed blocked interval without LRU lifetime coupling. */
    s->group_pending_since = 0;
    s->group_blocked_since = bpf_ktime_get_ns();
    retire_queue_state(p, s, false);
}
/* Resolve the lane BEFORE evaluating LAVD. No slice/deadline-dependent
 * verifier state enters the bounded slot allocator or its lock/retry paths. */
static __attribute__((noinline)) __u64 queue_admission_dsq(struct task_struct *p,
        struct claw_task *s) {
    __u32 queue = s->queue_class;
    __u64 legacy = dsq_for_class(queue, s->routed_queue);
    if (queue != LUNAR_GAME && queue != LUNAR_INTERACTIVE) return legacy;
    if (s->routed_cluster != 0 || s->routed_queue != 0 ||
        s->route_tag != LUNAR_ROUTE_CLUSTER || is_critical_game(s)) {
        struct claw_stats *fallback_stats = claw_stats_get();
        if (fallback_stats) __sync_fetch_and_add(&fallback_stats->group_legacy_fallback, 1);
        return legacy;
    }
    __u32 slot = group_slot_for_task(p, s);
    struct claw_stats *stats = claw_stats_get();
    if (slot >= LUNAR_GROUP_SLOT_COUNT) {
        if (stats) __sync_fetch_and_add(&stats->group_legacy_fallback, 1);
        return legacy;
    }
    if (stats) __sync_fetch_and_add(&stats->group_slot_enqueued, 1);
    return group_slot_dsq(slot);
}
/* Terminal insertion frame. All routing, slot selection and accounting that
 * can branch heavily is finished. The selected scalar DSQ is the only lane
 * input; task/group pointers remain callback-local, with no stack escapes.
 * Both group lanes and legacy queues use this SAME adaptive vtime insertion. */
static __attribute__((noinline)) void queue_insert_policy(struct task_struct *p,
        struct claw_task *s, __u64 dsq, u64 enq_flags) {
    __u32 queue = s->queue_class;
    struct claw_group_sched *group = group_lookup(p, queue, false);
    __u64 slice = lavd_task_policy(s, queue, group);
    if (dsq == SCX_DSQ_GLOBAL) {
        scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, slice, enq_flags);
        return;
    }
    __u64 deadline = queue_deadline(s, queue, group);
    struct claw_stats *stats = claw_stats_get();
    if (stats) {
        if (s->score >= LUNAR_CRITICAL_SCORE) __sync_fetch_and_add(&stats->periodic_candidates, 1);
        if (group) __sync_fetch_and_add(&stats->group_vtime_insertions, 1);
        __sync_fetch_and_add(&stats->slice_policy_selections, 1);
    }
    scx_bpf_dsq_insert_vtime(p, dsq, s->task_slice, deadline, enq_flags);
}
/* Isolate class accounting in separate verifier frames: the root enqueue
 * has many affinity and Edge branches, while this code is pure policy
 * bookkeeping with already validated map indices. */
static __attribute__((noinline)) void record_class_admission(
        struct claw_task *s, __u32 cluster, __u32 queue, __u32 route) {
    __u32 age_key = cluster * LUNAR_CLASS_COUNT + queue;
    __u64 *active = bpf_map_lookup_elem(&class_active_counts, &age_key);
    __u64 previous_active = active ? reserve_u64(active) : 1;
    if (active && previous_active == 0) {
        __u64 *oldest = bpf_map_lookup_elem(&class_oldest_ns, &age_key);
        if (oldest) *oldest = s->enqueued_at;
        __u64 *root = bpf_map_lookup_elem(&class_root_deadline, &age_key);
        if (root) {
            __u64 wcel = class_wcel_ns(queue);
            *root = s->enqueued_at > ~0ULL - wcel ? ~0ULL : s->enqueued_at + wcel;
        }
    }
    __u32 depth_key = queue_index(queue, route);
    __u64 *depth = bpf_map_lookup_elem(&queue_depth, &depth_key);
    if (depth) saturating_add_u64(depth, 1);
    s->queue_active = 1;
}
static __attribute__((noinline)) void record_route_class_stats(
        struct claw_stats *stats, __u32 cluster, __u32 queue) {
    if (!stats) return;
    if (cluster == 0) {
        switch (queue) {
        case LUNAR_GENERAL: __sync_fetch_and_add(&stats->routed_to_p[0], 1); break;
        case LUNAR_GAME: __sync_fetch_and_add(&stats->routed_to_p[1], 1); break;
        case LUNAR_INTERACTIVE: __sync_fetch_and_add(&stats->routed_to_p[2], 1); break;
        case LUNAR_UTILITY: __sync_fetch_and_add(&stats->routed_to_p[3], 1); break;
        case LUNAR_BACKGROUND: __sync_fetch_and_add(&stats->routed_to_p[4], 1); break;
        case LUNAR_CRITICAL: __sync_fetch_and_add(&stats->routed_to_p[5], 1); break;
        }
    } else {
        switch (queue) {
        case LUNAR_GENERAL: __sync_fetch_and_add(&stats->routed_to_e[0], 1); break;
        case LUNAR_GAME: __sync_fetch_and_add(&stats->routed_to_e[1], 1); break;
        case LUNAR_INTERACTIVE: __sync_fetch_and_add(&stats->routed_to_e[2], 1); break;
        case LUNAR_UTILITY: __sync_fetch_and_add(&stats->routed_to_e[3], 1); break;
        case LUNAR_BACKGROUND: __sync_fetch_and_add(&stats->routed_to_e[4], 1); break;
        case LUNAR_CRITICAL: __sync_fetch_and_add(&stats->routed_to_e[5], 1); break;
        }
    }
}
SEC("struct_ops/claw_enqueue")
void BPF_PROG(claw_enqueue, struct task_struct *p, u64 enq_flags) {
    struct claw_config *cfg = claw_get_config(); if (!cfg) { struct claw_task *stale = bpf_task_storage_get(&task_state, p, 0, 0); if (stale) { stale->enqueued_at = 0; stale->route_tag = LUNAR_ROUTE_INVALID; } scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, LUNAR_SLICE_NS, enq_flags); return; }
    struct claw_task *s = bpf_task_storage_get(&task_state, p, 0, 0); __u32 cls = claw_classify(p, s); __u32 queue = effective_queue(s);
    __u32 foreign_home = s ? s->routed_cluster : 0;
    bool was_foreign = s && (s->edge_reserved & LUNAR_TASK_FOREIGN);
    __u32 edge_hint_flags = s ? (s->edge_reserved &
        (LUNAR_TASK_EDGE_HINT_VALID | LUNAR_TASK_EDGE_HINT_E)) : 0;
    if (s) {
        s->edge_reserved &= ~(LUNAR_TASK_EDGE_HINT_VALID | LUNAR_TASK_EDGE_HINT_E);
        s->edge_decision = 0;
    }
    if (s && s->enqueued_at) {
        struct claw_stats *prior_stats = claw_stats_get();
        if (prior_stats) { route_event(prior_stats->route_canceled, s->route_tag); cross_cancel_event(s, prior_stats); }
    }
    if (s) { s->enqueued_at = 0; s->route_tag = LUNAR_ROUTE_INVALID; }
    if (s) retire_queue_state(p, s, false);
    __u64 pset = 0, eset = 0;
    if (!cluster_masks(cfg, p, &pset, &eset)) { pset = 0; eset = 0; }
    __u64 eligible = pset | eset;
    bool strict_game = cfg->mode == LUNAR_GAMING_STRICT && cls == LUNAR_GAME;
    if (is_critical_game(s) && !pset) {
        struct claw_stats *stats = claw_stats_get();
        if (stats) __sync_fetch_and_add(&stats->errors, 1);
        if (s) drop_cpu_hint(s);
        static char critical_exit_msg[] = "scx_lunar critical GAME has no eligible P CPU";
        unsigned long long critical_exit_args[1] = { 0 };
        if (bpf_ksym_exists(scx_bpf_exit_bstr))
            scx_bpf_exit_bstr(SCX_EXIT_ERROR, critical_exit_msg, critical_exit_args, sizeof(critical_exit_args));
        scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, LUNAR_SLICE_NS, enq_flags);
        return;
    }
    if (strict_game && (!pset || !s)) {
        struct claw_stats *stats = claw_stats_get();
        if (stats) __sync_fetch_and_add(&stats->errors, 1);
        if (s) drop_cpu_hint(s);
        static char strict_exit_msg[] = "scx_lunar strict GAME has no eligible P CPU or task state";
        unsigned long long strict_exit_args[1] = { 0 };
        if (bpf_ksym_exists(scx_bpf_exit_bstr))
            scx_bpf_exit_bstr(SCX_EXIT_ERROR, strict_exit_msg, strict_exit_args, sizeof(strict_exit_args));
        /* Preserve runnable progress while the kernel tears down this invalid
         * strict run. Global fallback is teardown, never a strict spill policy. */
        scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, LUNAR_SLICE_NS, enq_flags);
        return;
    }
    if (!eligible) {
        if (s) drop_cpu_hint(s);
        struct claw_stats *stats = claw_stats_get(); if (stats) { __sync_fetch_and_add(&stats->empty_masks, 1); __sync_fetch_and_add(&stats->errors, 1); }
        /* Avoid placing a transiently affinity-ineligible task in a cluster DSQ no CPU can drain. */
        scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, LUNAR_SLICE_NS, enq_flags);
        return;
    }
    if (!s) { scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, LUNAR_SLICE_NS, enq_flags); return; }
    if (queue == LUNAR_CRITICAL && !pset) queue = cls;
    bool critical = queue == LUNAR_CRITICAL;
    bool prefer_p = prefer_performance_cluster(cfg, s, critical ? LUNAR_CRITICAL : cls);
    if (cfg->mode == LUNAR_BATTERY && !critical && cls == LUNAR_GAME) prefer_p = false;
    if (cls == LUNAR_UTILITY || cls == LUNAR_BACKGROUND) prefer_p = false;
    bool overflow_allowed = !critical && cls != LUNAR_UTILITY && cls != LUNAR_BACKGROUND &&
        ((cls == LUNAR_INTERACTIVE && !prefer_p) || cfg->mode == LUNAR_BALANCED || (cfg->mode == LUNAR_GAMING && (cls == LUNAR_GAME || cls == LUNAR_GENERAL)) ||
         (cfg->mode == LUNAR_BATTERY && cls == LUNAR_GAME));
    /* Cache the only pressure queue needed here; game overflow stats reuse it. */
    __u64 pressure_depth = queue_count(cls, prefer_p ? 0 : 1);
    __u64 p_depth = prefer_p ? pressure_depth : 0;
    bool saturated = cluster_saturated(prefer_p ? pset : eset, pressure_depth);
    bool route_p = prefer_p ? (pset != 0 || eset == 0) : (!eset || (pset != 0 && overflow_allowed && saturated));
    bool route_e = prefer_p ? (!pset || (eset != 0 && overflow_allowed && saturated)) : (eset != 0 || pset == 0);
    __u32 cluster = route_p ? 0 : 1;
    __u64 enqueue_now = bpf_ktime_get_ns();
    bool edge_override = false;
    /* Consume the one-shot select_cpu Edge recommendation. If select_cpu
     * was skipped, affinity changed, or the hint no longer matches the
     * selected target CPU, retain the safe legacy cluster route. */
    __u64 policy_p = cfg->online_mask & cfg->allowed_mask & cfg->p_mask;
    __u64 policy_e = cfg->online_mask & cfg->allowed_mask & cfg->e_mask;
    if ((edge_hint_flags & LUNAR_TASK_EDGE_HINT_VALID) && pset == policy_p &&
        eset == policy_e && cls != LUNAR_GAME && !critical && cls != LUNAR_INTERACTIVE) {
        __u32 edge_cluster = (edge_hint_flags & LUNAR_TASK_EDGE_HINT_E) ? 1U : 0U;
        if (edge_cluster != cluster && s->target_cpu < LUNAR_MAX_CPUS &&
            ((s->target_cpu >= 4) == (edge_cluster != 0))) {
            s->edge_decision = 1;
            struct claw_stats *edge_stats = claw_stats_get();
            if (edge_stats) {
                if (cluster == 0) __sync_fetch_and_add(&edge_stats->edge_decision_p_to_e, 1);
                else __sync_fetch_and_add(&edge_stats->edge_decision_e_to_p, 1);
            }
            cluster = edge_cluster;
            edge_override = true;
        }
    }
    if (edge_override && (!s || s->target_cpu >= LUNAR_MAX_CPUS ||
        !allowed_on(p, s->target_cpu, cfg) ||
        ((s->target_cpu >= 4) != (cluster != 0)))) drop_cpu_hint(s);
    if (!edge_override && s && s->target_cpu < LUNAR_MAX_CPUS && allowed_on(p, s->target_cpu, cfg)) {
        __u32 hinted_cluster = s->target_cpu >= 4 ? 1 : 0;
        if ((hinted_cluster == 0 && route_p) || (hinted_cluster == 1 && route_e)) cluster = hinted_cluster;
    }
    __u32 route = cluster;
    bool use_global = false;
    bool exact_route = false;
    bool cross_route = false;
    {
        s->enqueued_at = enqueue_now; s->generation = cfg->generation; s->queue_class = queue; s->routed_cluster = cluster;
        __u32 target = s->target_cpu;
        if (target >= LUNAR_MAX_CPUS || !allowed_on(p, target, cfg) || ((target >= 4) != (cluster != 0))) {
#pragma unroll
            for (__u32 cpu = 0; cpu < LUNAR_MAX_CPUS; cpu++) if ((cluster == 0 ? pset : eset) & (1ULL << cpu)) { target = cpu; break; }
        }
        __u64 profile_mask = cfg->online_mask & cfg->allowed_mask & (cfg->p_mask | cfg->e_mask);
        __u64 profile_p = profile_mask & cfg->p_mask, profile_e = profile_mask & cfg->e_mask;
        if (strict_game && pset != profile_p) {
            /* A partially eligible P cluster must not fall through to E or
             * GLOBAL. Its selected allowed P CPU drains this exact queue. */
            cluster = 0;
            exact_route = true;
            route = 2 + target;
        } else if ((eligible & (eligible - 1)) == 0) {
            /* A singleton affinity is safe on exactly one CPU-specific DSQ. */
            exact_route = true;
#pragma unroll
            for (__u32 cpu = 0; cpu < LUNAR_MAX_CPUS; cpu++) if (eligible & (1ULL << cpu)) { target = cpu; break; }
            route = 2 + target;
        } else if (cls == LUNAR_INTERACTIVE && !prefer_p &&
                   (cluster == 0 ? pset != profile_p : eset != profile_e)) {
            /* Keep the dynamic preference on a partial cluster: the chosen
             * eligible CPU drains an exact DSQ, without changing cpus_ptr. */
            exact_route = true;
            route = 2 + target;
        } else {
            __u64 selected_profile = cluster == 0 ? profile_p : profile_e;
            __u64 selected_eligible = cluster == 0 ? pset : eset;
            __u64 other_profile = cluster == 0 ? profile_e : profile_p;
            __u64 other_eligible = cluster == 0 ? eset : pset;
            if (!selected_profile || selected_eligible != selected_profile) {
                /* If policy's chosen cluster is only partially allowed, use
                 * the other class only when it is wholly available too. */
                if (other_profile && other_eligible == other_profile) {
                    cluster = cluster == 0 ? 1 : 0;
#pragma unroll
                    for (__u32 cpu = 0; cpu < LUNAR_MAX_CPUS; cpu++) if ((cluster == 0 ? pset : eset) & (1ULL << cpu)) { target = cpu; break; }
                    route = cluster;
                } else {
                    use_global = true;
                }
            } else {
                route = cluster;
                /* Shared queues admit only tasks with the validated full P+E
                 * affinity. Classes with game/input or high-QoS semantics
                 * retain their ordinary native cluster DSQs. */
                bool cross_class = queue == LUNAR_GENERAL || queue == LUNAR_UTILITY || queue == LUNAR_BACKGROUND;
                bool task_steal_cooldown = s && s->edge_last_move_ns &&
                    (enqueue_now < s->edge_last_move_ns ||
                     enqueue_now - s->edge_last_move_ns < LUNAR_EDGE_STEAL_HYSTERESIS_NS);
                if (cross_class && !task_steal_cooldown && profile_p && profile_e &&
                    pset == profile_p && eset == profile_e) {
                    route = cluster == 0 ? LUNAR_ROUTE_P_CROSS : LUNAR_ROUTE_E_CROSS;
                    cross_route = true;
                }
            }
        }
        s->target_cpu = target;
        s->routed_cluster = cluster;
        s->routed_queue = route;
        s->route_tag = use_global ? LUNAR_ROUTE_GLOBAL : (exact_route ? LUNAR_ROUTE_EXACT : LUNAR_ROUTE_CLUSTER);
        /* The global DSQ is affinity-safe and auto-consumed by eligible CPUs;
         * it has no per-CPU hint or BPF-owned queue-depth lifecycle. */
        if (!use_global && target < LUNAR_MAX_CPUS) { __u32 key = target; struct claw_cpu_load *load = bpf_map_lookup_elem(&cpu_load, &key); if (load) { __sync_fetch_and_add(&load->hints, 1); s->hinted_cpu = target; } }
    }
    struct claw_stats *stats = claw_stats_get();
    if (stats) route_event(stats->route_enqueued, s->route_tag);
    if (was_foreign) {
        if (cluster == foreign_home) {
            if (stats) {
                if (cluster == 0) __sync_fetch_and_add(&stats->edge_reclaimed_enqueue_p, 1);
                else __sync_fetch_and_add(&stats->edge_reclaimed_enqueue_e, 1);
            }
            if (s) s->edge_reserved &= ~LUNAR_TASK_FOREIGN;
        }
    }
    if (cross_route && stats) {
        if (cluster == 0) __sync_fetch_and_add(&stats->edge_cross_enqueued_p, 1);
        else __sync_fetch_and_add(&stats->edge_cross_enqueued_e, 1);
    }
    if (use_global) {
        if (stats) __sync_fetch_and_add(&stats->affinity_route_global, 1);
        queue_insert_policy(p, s, SCX_DSQ_GLOBAL, enq_flags);
        return;
    }
    if (stats) {
        __sync_fetch_and_add(&stats->queued, 1);
        if (exact_route) __sync_fetch_and_add(&stats->affinity_route_exact, 1);
        else __sync_fetch_and_add(&stats->affinity_route_cluster, 1);
    }
    /* The lifecycle counter, unlike approximate DSQ depth, uniquely elects
     * the first concurrent enqueue after idle. Only that 0->1 winner replaces
     * the retained timestamp; later enqueues cannot overwrite an older age.
     * Publish the stamp before this task is inserted into any DSQ. */
    record_class_admission(s, cluster, queue, route);
    record_route_class_stats(stats, cluster, queue);
    if (stats) {
        if (cls == LUNAR_GAME && cluster == 1) {
            if (!pset) __sync_fetch_and_add(&stats->game_e_no_eligible_p, 1);
            else if (cfg->mode == LUNAR_BATTERY) __sync_fetch_and_add(&stats->game_e_battery, 1);
            else if (cluster_saturated(pset, p_depth)) __sync_fetch_and_add(&stats->game_e_overflow, 1);
            else __sync_fetch_and_add(&stats->game_e_other, 1);
        }
    }
    /* Keep the expensive lane allocator ahead of all adaptive-policy branches,
     * and leave no routing/pressure scan after the terminal insertion call. */
    __u64 dsq = queue_admission_dsq(p, s);
    queue_insert_policy(p, s, dsq, enq_flags);
}
/* Clutch group->legacy fairness: three live group owners may keep their
 * DSQs continuously nonempty while a fourth group uses the legacy class
 * DSQ. Reserve every fourth class dispatch opportunity for that fallback.
 * The alternate path still executes when one of the two queues is empty.
 * Per-CPU cursor->reserved is an existing unused 32-bit round counter. */
static __attribute__((noinline)) bool group_or_cluster_move_to_local(
        __u32 cls, __u32 cluster, __u32 cpu, __u64 now,
        struct claw_cpu_cursor *cursor) {
    __u64 native = dsq_for_class(cls, cluster);
    if (cpu >= 4 || (cls != LUNAR_GAME && cls != LUNAR_INTERACTIVE))
        return claw_dsq_move_to_local(native);
    bool legacy_first = cursor && ((__sync_fetch_and_add(&cursor->reserved, 1) & 3U) == 3U);
    if (legacy_first && claw_dsq_move_to_local(native)) return true;
    if (group_slot_move_to_local(cls, now)) return true;
    return claw_dsq_move_to_local(native);
}
SEC("struct_ops/claw_dispatch")
void BPF_PROG(claw_dispatch, s32 cpu, struct task_struct *prev) {
    struct claw_config *cfg = claw_get_config(); if (!cfg || cpu < 0 || cpu >= LUNAR_MAX_CPUS) return;
    __u64 bit = 1ULL << cpu; if (!(cfg->online_mask & cfg->allowed_mask & bit)) return;
    bool p_cpu = (cfg->p_mask & bit) != 0; __u32 key = cpu; struct claw_cpu_cursor *cursor = bpf_map_lookup_elem(&cpu_cursor, &key);
    __u32 start = cursor ? cursor->next_class % LUNAR_CLASS_COUNT : LUNAR_GAME; bool moved = false; __u32 moved_class = LUNAR_GENERAL;
    __u32 cluster = p_cpu ? 0 : 1; __u64 now = bpf_ktime_get_ns(); __u64 best_deadline = ~0ULL; __u32 selected = LUNAR_CLASS_COUNT;
#pragma unroll
    for (__u32 cls = 0; cls < LUNAR_CLASS_COUNT; cls++) {
        if (cls == LUNAR_CRITICAL && !p_cpu) continue;
        __u64 deadline = class_deadline(cls, cluster, cpu, now);
        if (deadline == ~0ULL) continue;
        if (selected == LUNAR_CLASS_COUNT || deadline < best_deadline ||
            (deadline == best_deadline && (cls + LUNAR_CLASS_COUNT - start) % LUNAR_CLASS_COUNT < (selected + LUNAR_CLASS_COUNT - start) % LUNAR_CLASS_COUNT)) {
            selected = cls; best_deadline = deadline;
        }
    }
    struct claw_stats *pick_stats = claw_stats_get();
    __u32 starvation_pick = LUNAR_CLASS_COUNT;
    __u64 starvation_deadline = ~0ULL;
#pragma unroll
    for (__u32 cls = 0; cls < LUNAR_CLASS_COUNT; cls++) {
        if (cls == LUNAR_CRITICAL && !p_cpu) continue;
        __u64 deadline = class_deadline(cls, cluster, cpu, now);
        if (deadline == ~0ULL) continue;
        __u64 force_at = deadline > ~0ULL - class_slice_ns(cls) ? ~0ULL : deadline + class_slice_ns(cls);
        if (now >= force_at && (starvation_pick == LUNAR_CLASS_COUNT || class_priority(cls) > class_priority(starvation_pick))) {
            starvation_pick = cls; starvation_deadline = deadline;
        }
    }
    if (starvation_pick < LUNAR_CLASS_COUNT) { selected = starvation_pick; best_deadline = starvation_deadline; }
    __u32 initial_selected = selected;
    if (selected < LUNAR_CLASS_COUNT) {
        if (starvation_pick == LUNAR_CLASS_COUNT) {
            /* A higher QoS class may use its bounded warp window to cross a
             * nearby lower-class root deadline. Windows never extend beyond
             * the per-class constants and do not apply to CRITICAL. */
#pragma unroll
            for (__u32 cls = 0; cls < LUNAR_CLASS_COUNT; cls++) {
                if (cls == LUNAR_CRITICAL && !p_cpu) continue;
                if (class_priority(cls) >= class_priority(selected)) continue;
                __u64 deadline = class_deadline(cls, cluster, cpu, now);
                __u64 warp = class_warp_ns(cls);
                if (deadline != ~0ULL && deadline <= (best_deadline > ~0ULL - warp ? ~0ULL : best_deadline + warp)) {
                    selected = cls; best_deadline = deadline;
                }
            }
        }
        __u32 own_cross = p_cpu ? LUNAR_ROUTE_P_CROSS : LUNAR_ROUTE_E_CROSS;
        /* Exact-affinity tasks cannot starve behind continuously replenished group lanes. */
        if (claw_dsq_move_to_local(dsq_for_class(selected, 2 + cpu)) ||
            group_or_cluster_move_to_local(selected, cluster, cpu, now, cursor) ||
            claw_dsq_move_to_local(dsq_for_class(selected, own_cross))) {
            moved = true; moved_class = selected; if (cursor) cursor->next_class = (selected + 1) % LUNAR_CLASS_COUNT;
            __u32 root_key = cluster * LUNAR_CLASS_COUNT + selected;
            __u64 *root = bpf_map_lookup_elem(&class_root_deadline, &root_key);
            if (root) { __u64 wcel = class_wcel_ns(selected); __u64 next = now > ~0ULL - wcel ? ~0ULL : now + wcel; update_max_u64(root, next); }
            if (pick_stats) {
                __sync_fetch_and_add(&pick_stats->class_deadline_selected, 1);
                if (starvation_pick < LUNAR_CLASS_COUNT) __sync_fetch_and_add(&pick_stats->starvation_selections, 1);
                else if (selected != initial_selected) __sync_fetch_and_add(&pick_stats->deadline_warps, 1);
                if (selected == LUNAR_BACKGROUND && now >= best_deadline) __sync_fetch_and_add(&pick_stats->aged_background_served, 1);
                __sync_fetch_and_add(&pick_stats->root_deadline_updates, 1);
            }
        }
    }
    if (!moved) {
        /* Stale depth/age summaries never pin the CPU: bounded legacy cursor fallback. */
        if (pick_stats) { __sync_fetch_and_add(&pick_stats->fallback_rotations, 1); if (selected < LUNAR_CLASS_COUNT) __sync_fetch_and_add(&pick_stats->deadline_fallbacks, 1); }
#pragma unroll
        for (__u32 offset = 0; offset < LUNAR_CLASS_COUNT; offset++) {
            __u32 candidate = (start + offset) % LUNAR_CLASS_COUNT; if (candidate == LUNAR_CRITICAL && !p_cpu) continue;
            __u32 own_cross = p_cpu ? LUNAR_ROUTE_P_CROSS : LUNAR_ROUTE_E_CROSS;
            if (claw_dsq_move_to_local(dsq_for_class(candidate, 2 + cpu)) ||
                group_or_cluster_move_to_local(candidate, cluster, cpu, now, cursor) ||
                claw_dsq_move_to_local(dsq_for_class(candidate, own_cross))) { moved = true; moved_class = candidate; if (cursor) cursor->next_class = (candidate + 1) % LUNAR_CLASS_COUNT; break; }
        }
    }
    if (!moved) {
        if (p_cpu) {
            if (edge_try_steal(cpu, true, cfg, LUNAR_BACKGROUND, now)) { moved = true; moved_class = LUNAR_BACKGROUND; }
            else if (edge_try_steal(cpu, true, cfg, LUNAR_UTILITY, now)) { moved = true; moved_class = LUNAR_UTILITY; }
            else if (edge_try_steal(cpu, true, cfg, LUNAR_GENERAL, now)) { moved = true; moved_class = LUNAR_GENERAL; }
        } else if (edge_try_steal(cpu, false, cfg, LUNAR_GENERAL, now)) {
            moved = true; moved_class = LUNAR_GENERAL;
        }
    }
    if (moved) {
        struct claw_stats *stats = claw_stats_get();
        if (stats) {
            __sync_fetch_and_add(&stats->dispatches, 1);
            /* Constant offsets for strict BPF map bounds: do not coalesce. */
            switch (moved_class) {
            case LUNAR_GENERAL: __sync_fetch_and_add(&stats->dispatch_by_class[0], 1); break;
            case LUNAR_GAME: __sync_fetch_and_add(&stats->dispatch_by_class[1], 1); break;
            case LUNAR_INTERACTIVE: __sync_fetch_and_add(&stats->dispatch_by_class[2], 1); break;
            case LUNAR_UTILITY: __sync_fetch_and_add(&stats->dispatch_by_class[3], 1); break;
            case LUNAR_BACKGROUND: __sync_fetch_and_add(&stats->dispatch_by_class[4], 1); break;
            case LUNAR_CRITICAL: __sync_fetch_and_add(&stats->dispatch_by_class[5], 1); break;
            }
            if (moved_class == LUNAR_GAME) {
                if (p_cpu) __sync_fetch_and_add(&stats->game_dispatch_to_P, 1);
                else __sync_fetch_and_add(&stats->game_dispatch_to_E, 1);
            }
        }
    }
}
SEC("struct_ops/claw_dequeue")
void BPF_PROG(claw_dequeue, struct task_struct *p, u64 deq_flags) {
    struct claw_task *s = bpf_task_storage_get(&task_state, p, 0, 0);
    retire_queue_state(p, s, !(deq_flags & (SCX_DEQ_SLEEP | SCX_DEQ_SCHED_CHANGE)));
    /* Ordinary dispatch and core-sched pick leave BPF custody on the way to
     * running(); preserve their sample. Sleep/property-change dequeue cancels
     * this wait and a subsequent enqueue starts a fresh tagged interval. */
    if (s && (deq_flags & (SCX_DEQ_SLEEP | SCX_DEQ_SCHED_CHANGE))) {
        struct claw_stats *stats = claw_stats_get();
        if (stats && s->enqueued_at) { route_event(stats->route_canceled, s->route_tag); cross_cancel_event(s, stats); }
        s->enqueued_at = 0;
        s->route_tag = LUNAR_ROUTE_INVALID;
    }
}
SEC("struct_ops/claw_running")
void BPF_PROG(claw_running, struct task_struct *p) {
    struct claw_task *s = bpf_task_storage_get(&task_state, p, 0, 0); if (!s) return;
    __u64 now = bpf_ktime_get_ns();
    bool cross_routed = s->enqueued_at && s->route_tag == LUNAR_ROUTE_CLUSTER &&
        (s->routed_queue == LUNAR_ROUTE_P_CROSS || s->routed_queue == LUNAR_ROUTE_E_CROSS);
    if (s->enqueued_at) {
        __u32 route_tag = s->route_tag;
        struct claw_stats *cross_stats = claw_stats_get();
        if (cross_stats) {
            if (s->routed_queue == LUNAR_ROUTE_P_CROSS) __sync_fetch_and_add(&cross_stats->edge_cross_started_p, 1);
            else if (s->routed_queue == LUNAR_ROUTE_E_CROSS) __sync_fetch_and_add(&cross_stats->edge_cross_started_e, 1);
        }
        if (now >= s->enqueued_at) {
            __u64 wait_ns = now - s->enqueued_at;
            record_edge_wait(bpf_get_smp_processor_id(), effective_queue(s), wait_ns);
            struct claw_group_sched *group = group_lookup(p, effective_queue(s), true);
            struct claw_stats *stats = claw_stats_get();
            if (stats) { __sync_fetch_and_add(&stats->group_lookups, 1); if (!group) __sync_fetch_and_add(&stats->group_lookup_failures, 1); }
            if (stats) {
                __sync_fetch_and_add(&stats->queue_wait_ns, wait_ns);
                switch (route_tag) {
                case LUNAR_ROUTE_EXACT: update_max_u64(&stats->route_max_wait_ns[0], wait_ns); break;
                case LUNAR_ROUTE_CLUSTER: update_max_u64(&stats->route_max_wait_ns[1], wait_ns); break;
                case LUNAR_ROUTE_GLOBAL: update_max_u64(&stats->route_max_wait_ns[2], wait_ns); break;
                case LUNAR_ROUTE_FAST_DIRECT: update_max_u64(&stats->route_max_wait_ns[3], wait_ns); break;
                }
            }
            record_wait_hist(wait_ns, s->qos_class == LUNAR_GAME);
            record_route_wait_hist(route_tag, wait_ns);
        }
        struct claw_stats *stats = claw_stats_get();
        if (stats) route_event(stats->route_started, route_tag);
        s->enqueued_at = 0;
        s->route_tag = LUNAR_ROUTE_INVALID;
    } else s->route_tag = LUNAR_ROUTE_INVALID;
    { struct claw_stats *stats = claw_stats_get(); if (stats) __sync_fetch_and_add(&stats->running_starts, 1); }
    s->running_since = now; __u32 cpu = bpf_get_smp_processor_id();
    if (s->group_pending_since && now >= s->group_pending_since) {
        __u64 pending = min_u64(now - s->group_pending_since, LUNAR_GROUP_SAMPLE_CAP_NS);
        s->wait_ewma = s->wait_samples ? ewma_7_1(s->wait_ewma, pending) : pending;
        if (s->wait_samples < 255) s->wait_samples++;
        struct claw_stats *est_stats = claw_stats_get();
        if (est_stats) __sync_fetch_and_add(&est_stats->lavd_estimator_samples, 1);
        struct claw_group_sched *group = group_lookup(p, effective_queue(s), true);
        if (group) {
            update_ewma_atomic(&group->wait_ewma_ns, pending);
            if (group->wait_samples < 65535) __sync_fetch_and_add(&group->wait_samples, 1);
            struct claw_stats *stats = claw_stats_get();
            if (stats) __sync_fetch_and_add(&stats->group_pending_samples, 1);
        }
    }
    s->group_pending_since = 0;
    /* Cross routes encode the task's native cluster. A foreign start is
     * counted from the actual running CPU, never from a dispatch attempt. */
    if (cross_routed && ((s->routed_queue == LUNAR_ROUTE_P_CROSS && cpu >= 4 && cpu < LUNAR_MAX_CPUS) ||
        (s->routed_queue == LUNAR_ROUTE_E_CROSS && cpu < 4))) {
        struct claw_stats *foreign_stats = claw_stats_get();
        if (foreign_stats) {
            if (cpu < 4) __sync_fetch_and_add(&foreign_stats->edge_foreign_started_p, 1);
            else __sync_fetch_and_add(&foreign_stats->edge_foreign_started_e, 1);
        }
        s->edge_reserved |= LUNAR_TASK_FOREIGN;
        s->edge_last_move_ns = now;
    }
    __u32 edge_q = effective_queue(s);
    if (cpu < LUNAR_MAX_CPUS && edge_q < LUNAR_CLASS_COUNT) {
        __u32 edge_key = (cpu >= 4 ? LUNAR_CLASS_COUNT : 0) + edge_q;
        __u64 *running = bpf_map_lookup_elem(&edge_runnable_load, &edge_key);
        if (running) __sync_fetch_and_add(running, 1);
    }
    /* Count REAL CPU-to-CPU moves, not a mismatch with an advisory
     * select_cpu target. Shared DSQs may legitimately override that hint. */
    drop_cpu_hint(s);
    if (s->critical_tag) { struct claw_stats *tag_stats = claw_stats_get(); if (tag_stats) __sync_fetch_and_add(&tag_stats->critical_tagged_starts, 1); }
    if (s->last_cpu < LUNAR_MAX_CPUS && s->last_cpu != cpu) {
        struct claw_stats *stats = claw_stats_get();
        if (stats) {
            __sync_fetch_and_add(&stats->migrations, 1);
            bool tagged_game = s->qos_class == LUNAR_GAME && s->critical_tag;
            bool untagged_game = s->qos_class == LUNAR_GAME && !s->critical_tag;
            if (s->last_cpu < 4 && cpu >= 4 && cpu < LUNAR_MAX_CPUS) {
                __sync_fetch_and_add(&stats->migration_p_to_e, 1);
                if (tagged_game) __sync_fetch_and_add(&stats->tagged_game_migration_p_to_e, 1);
                if (untagged_game) __sync_fetch_and_add(&stats->untagged_game_migration_p_to_e, 1);
                if (s->edge_decision && s->routed_cluster == 1) { __sync_fetch_and_add(&stats->edge_move_p_to_e, 1); s->edge_last_move_ns = now; }
            }
            if (s->last_cpu >= 4 && s->last_cpu < LUNAR_MAX_CPUS && cpu < 4) {
                __sync_fetch_and_add(&stats->migration_e_to_p, 1);
                if (tagged_game) __sync_fetch_and_add(&stats->tagged_game_migration_e_to_p, 1);
                if (untagged_game) __sync_fetch_and_add(&stats->untagged_game_migration_e_to_p, 1);
                if (s->edge_decision && s->routed_cluster == 0) { __sync_fetch_and_add(&stats->edge_move_e_to_p, 1); s->edge_last_move_ns = now; }
            }
            if (s->last_cpu < 4 && cpu < 4) {
                __sync_fetch_and_add(&stats->migration_p_to_p, 1);
                if (tagged_game) __sync_fetch_and_add(&stats->tagged_game_migration_p_to_p, 1);
                if (untagged_game) __sync_fetch_and_add(&stats->untagged_game_migration_p_to_p, 1);
            }
            if (s->last_cpu >= 4 && s->last_cpu < LUNAR_MAX_CPUS && cpu >= 4) {
                __sync_fetch_and_add(&stats->migration_e_to_e, 1);
                if (tagged_game) __sync_fetch_and_add(&stats->tagged_game_migration_e_to_e, 1);
                if (untagged_game) __sync_fetch_and_add(&stats->untagged_game_migration_e_to_e, 1);
            }
        }
    }
    s->edge_decision = 0;
    s->last_cpu = cpu;
    if (cpu < LUNAR_MAX_CPUS) { __u32 key = cpu; struct claw_cpu_load *load = bpf_map_lookup_elem(&cpu_load, &key); if (load) load->running = 1; }
    s->target_cpu = cpu;
}
SEC("struct_ops/claw_stopping")
void BPF_PROG(claw_stopping, struct task_struct *p, bool runnable) {
    struct claw_task *s = bpf_task_storage_get(&task_state, p, 0, 0); if (!s || !s->running_since) return;
    __u64 now = bpf_ktime_get_ns(); __u64 elapsed = now >= s->running_since ? now - s->running_since : 0; s->running_since = 0;
    __u32 cpu = bpf_get_smp_processor_id(); if (cpu < LUNAR_MAX_CPUS) { __u32 key = cpu; struct claw_cpu_load *load = bpf_map_lookup_elem(&cpu_load, &key); if (load) load->running = 0; }
    __u32 edge_q = s->queue_class < LUNAR_CLASS_COUNT ? s->queue_class : LUNAR_GENERAL;
    if (cpu < LUNAR_MAX_CPUS) {
        __u32 edge_key = (cpu >= 4 ? LUNAR_CLASS_COUNT : 0) + edge_q;
        __u64 *running = bpf_map_lookup_elem(&edge_runnable_load, &edge_key);
        if (running) decrement_u64_if_positive(running);
    }
    record_edge_run(cpu, s->qos_class <= LUNAR_BACKGROUND ? s->qos_class : LUNAR_GENERAL, elapsed);
    __u64 run_sample = min_u64(elapsed, LUNAR_GROUP_SAMPLE_CAP_NS);
    s->run_ewma = s->run_samples ? ewma_7_1(s->run_ewma, run_sample) : run_sample;
    if (s->run_samples < 255) s->run_samples++;
    /* A still-runnable task must establish a new sequence of sleeps before
     * qualifying again. Short slices cannot train a CPU hog into a boost. */
    if (runnable) { s->samples = 0; s->score = 0; }
    __u32 cls = s->qos_class <= LUNAR_BACKGROUND ? s->qos_class : LUNAR_GENERAL; __u32 queue = s->queue_class < LUNAR_CLASS_COUNT ? s->queue_class : LUNAR_GENERAL; __u32 vkey = queue;
    __u32 weight = p->scx.weight; __u64 weighted = weighted_runtime(elapsed, weight);
    struct claw_group_sched *group = group_lookup(p, queue, true); bool group_adjusted = false;
    __u64 charge = group_charge(weighted, group, &group_adjusted);
    struct claw_stats *stats = claw_stats_get();
    if (group) {
        __u64 cpu_sample = min_u64(elapsed, LUNAR_GROUP_SAMPLE_CAP_NS);
        update_ewma_atomic(&group->cpu_ewma_ns, cpu_sample);
        if (group->cpu_samples < 65535) __sync_fetch_and_add(&group->cpu_samples, 1);
    }
    if (runnable) s->group_pending_since = now;
    if (group_adjusted && stats) __sync_fetch_and_add(&stats->group_interactivity_charges, 1);
    __u64 *frontier = bpf_map_lookup_elem(&class_vtime, &vkey); if (frontier) saturating_add_u64(frontier, charge);
    if (group) saturating_add_u64(&group->vtime, charge);
    group_slot_retire(s, false, true, charge);
    if (s->vtime <= ~0ULL - charge) s->vtime += charge; else s->vtime = ~0ULL;
    if (!stats) return;
    __sync_fetch_and_add(&stats->group_lookups, 1); if (!group) __sync_fetch_and_add(&stats->group_lookup_failures, 1); if (group_adjusted) __sync_fetch_and_add(&stats->group_adjustments, 1);
    __sync_fetch_and_add(&stats->run_ns, elapsed);
    /* Constant indices avoid speculative out-of-bounds map pointer arithmetic. */
    if (cpu < 4) {
        switch (cls) {
        case LUNAR_GAME: __sync_fetch_and_add(&stats->runtime_p_ns[1], elapsed); break;
        case LUNAR_INTERACTIVE: __sync_fetch_and_add(&stats->runtime_p_ns[2], elapsed); break;
        case LUNAR_UTILITY: __sync_fetch_and_add(&stats->runtime_p_ns[3], elapsed); break;
        case LUNAR_BACKGROUND: __sync_fetch_and_add(&stats->runtime_p_ns[4], elapsed); break;
        default: __sync_fetch_and_add(&stats->runtime_p_ns[0], elapsed); break;
        }
    } else if (cpu < LUNAR_MAX_CPUS) {
        switch (cls) {
        case LUNAR_GAME: __sync_fetch_and_add(&stats->runtime_e_ns[1], elapsed); break;
        case LUNAR_INTERACTIVE: __sync_fetch_and_add(&stats->runtime_e_ns[2], elapsed); break;
        case LUNAR_UTILITY: __sync_fetch_and_add(&stats->runtime_e_ns[3], elapsed); break;
        case LUNAR_BACKGROUND: __sync_fetch_and_add(&stats->runtime_e_ns[4], elapsed); break;
        default: __sync_fetch_and_add(&stats->runtime_e_ns[0], elapsed); break;
        }
    }
    if (cls == LUNAR_GAME && cpu < 4) __sync_fetch_and_add(&stats->game_runtime_slices_P, 1);
    if (cls == LUNAR_GAME && cpu >= 4 && cpu < LUNAR_MAX_CPUS) { __sync_fetch_and_add(&stats->game_runtime_slices_E, 1); }
    if (s->critical_tag) { if (cpu < 4) __sync_fetch_and_add(&stats->critical_p, 1); else if (cpu < LUNAR_MAX_CPUS) __sync_fetch_and_add(&stats->critical_e, 1); }
}
SEC("struct_ops/claw_set_cpumask")
void BPF_PROG(claw_set_cpumask, struct task_struct *p, const struct cpumask *new_mask) {
    struct claw_task *s = bpf_task_storage_get(&task_state, p, 0, 0);
    /* In BPF custody, sched_ext reports affinity changes through dequeue with
     * SCX_DEQ_SCHED_CHANGE before the task is enqueued again. That retires its
     * cross-queue depth; invalidate the advisory target as a second guard. */
    if (s && s->target_cpu < LUNAR_MAX_CPUS && !bpf_cpumask_test_cpu(s->target_cpu, new_mask))
        s->target_cpu = LUNAR_MAX_CPUS;
}
SEC("struct_ops/claw_init_task")
s32 BPF_PROG(claw_init_task, struct task_struct *p, struct scx_init_task_args *args) { struct claw_task initial = { .qos_class=LUNAR_GENERAL, .target_cpu=LUNAR_MAX_CPUS, .last_cpu=LUNAR_MAX_CPUS, .queue_class=LUNAR_GENERAL, .hinted_cpu=LUNAR_MAX_CPUS, .routed_cluster=0, .route_tag=LUNAR_ROUTE_INVALID, .group_slot=LUNAR_GROUP_SLOT_COUNT }; return bpf_task_storage_get(&task_state, p, &initial, BPF_LOCAL_STORAGE_GET_F_CREATE) ? 0 : -12; }
static __always_inline void topology_change_fail_closed(s32 cpu, bool online) {
    if (online) bpf_printk("scx_lunar: CPU %d online; static topology invalid, exiting", cpu);
    else bpf_printk("scx_lunar: CPU %d offline; static topology invalid, exiting", cpu);
    if (bpf_ksym_exists(scx_bpf_exit_bstr)) {
        /* scx_bpf_exit_bstr requires a writable format buffer and a nonempty arguments array. */
        static char exit_msg[] = "scx_lunar static CPU topology changed";
        unsigned long long exit_args[1] = { 0 };
        scx_bpf_exit_bstr(SCX_EXIT_ERROR, exit_msg, exit_args, sizeof(exit_args));
    } else {
        bpf_printk("scx_lunar: sched_ext exit helper unavailable; topology callback cannot continue safely");
    }
}
SEC("struct_ops/claw_cpu_online")
void BPF_PROG(claw_cpu_online, s32 cpu) {
    struct claw_config *cfg = claw_get_config();
    if (cfg && cpu >= 0 && cpu < LUNAR_MAX_CPUS && (cfg->online_mask & (1ULL << cpu))) return;
    topology_change_fail_closed(cpu, true);
}
SEC("struct_ops/claw_cpu_offline")
void BPF_PROG(claw_cpu_offline, s32 cpu) {
    struct claw_config *cfg = claw_get_config();
    if (cfg && cpu >= 0 && cpu < LUNAR_MAX_CPUS && !(cfg->online_mask & (1ULL << cpu))) return;
    topology_change_fail_closed(cpu, false);
}
SEC("struct_ops.s/claw_init")
s32 BPF_PROG(claw_init) {
    struct claw_config *cfg = claw_get_config(); if (!cfg || !(cfg->online_mask & cfg->allowed_mask & (cfg->p_mask | cfg->e_mask))) return -22;
    if (cfg->mode == LUNAR_GAMING_STRICT &&
        (!bpf_ksym_exists(scx_bpf_exit_bstr) || !(cfg->online_mask & cfg->allowed_mask & cfg->p_mask))) return -95;
#pragma unroll
    for (__u32 route = 0; route < LUNAR_ROUTE_COUNT; route++) {
#pragma unroll
        for (__u32 queue = 0; queue < LUNAR_CLASS_COUNT; queue++) { s32 ret = scx_bpf_create_dsq(dsq_for_class(queue, route), -1); if (ret) return ret; }
    }
#pragma unroll
    for (__u32 slot_key = 0; slot_key < LUNAR_GROUP_SLOT_COUNT; slot_key++) {
        s32 ret = scx_bpf_create_dsq(LUNAR_GROUP_DSQ_BASE + slot_key, -1);
        if (ret) return ret;
    }
    return 0;
}
SEC("struct_ops/claw_exit") void BPF_PROG(claw_exit, struct scx_exit_info *ei) { }
SEC(".struct_ops.link")
struct sched_ext_ops scx_lunar_ops = {
    .select_cpu=(void *)claw_select_cpu, .runnable=(void *)claw_runnable, .enqueue=(void *)claw_enqueue, .dequeue=(void *)claw_dequeue,
    .dispatch=(void *)claw_dispatch, .running=(void *)claw_running, .stopping=(void *)claw_stopping,
    .quiescent=(void *)claw_quiescent, .set_cpumask=(void *)claw_set_cpumask,
    .init_task=(void *)claw_init_task, .init=(void *)claw_init,
    .cpu_online=(void *)claw_cpu_online, .cpu_offline=(void *)claw_cpu_offline,
    .exit=(void *)claw_exit, .timeout_ms=30000, .name="scx_lunar",
};
char LICENSE[] SEC("license") = "GPL";
