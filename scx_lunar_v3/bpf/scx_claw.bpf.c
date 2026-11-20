#include "claw_types.h"

/* ABI metadata marker checked by lunarctl before publishing config or attaching. */
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u32); } lunar_abi_v30 SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct claw_config); } active_config SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, LUNAR_TID_MAP_MAX); __type(key, __u32); __type(value, struct claw_qos_entry); } tid_qos SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_TASK_STORAGE); __uint(map_flags, BPF_F_NO_PREALLOC); __type(key, int); __type(value, struct claw_task); } task_state SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, LUNAR_MAX_CPUS); __type(key, __u32); __type(value, struct claw_cpu_state); } cpu_state SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 2); __type(key, __u32); __type(value, __u64); } cluster_vtime SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct claw_stats); } stats SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, LUNAR_WAIT_HIST_BINS); __type(key, __u32); __type(value, __u64); } queue_wait_hist SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, LUNAR_WAIT_HIST_BINS); __type(key, __u32); __type(value, __u64); } game_queue_wait_hist SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct claw_exit_report); } exit_recorder SEC(".maps");

static __always_inline __u64 min_u64(__u64 a, __u64 b) { return a < b ? a : b; }
static __always_inline __u64 max_u64(__u64 a, __u64 b) { return a > b ? a : b; }
static __always_inline __u32 min_u32(__u32 a, __u32 b) { return a < b ? a : b; }
static __always_inline __u32 max_u32(__u32 a, __u32 b) { return a > b ? a : b; }

static __always_inline __u64 ewma_7_1(__u64 old, __u64 sample)
{
    return (old / 8) * 7 + ((old % 8) * 7 + sample) / 8;
}

static __always_inline struct claw_config *claw_get_config(void)
{
    __u32 zero = 0;
    struct claw_config *cfg = bpf_map_lookup_elem(&active_config, &zero);
    if (!cfg || cfg->abi_version != LUNAR_ABI_VERSION ||
        cfg->cpu_count == 0 || cfg->cpu_count > LUNAR_MAX_CPUS ||
        cfg->mode > LUNAR_GAMING_STRICT)
        return 0;
    return cfg;
}

static __always_inline struct claw_stats *claw_stats_get(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&stats, &zero);
}

static __always_inline struct claw_cpu_state *claw_cpu_get(__u32 cpu)
{
    if (cpu >= LUNAR_MAX_CPUS)
        return 0;
    return bpf_map_lookup_elem(&cpu_state, &cpu);
}

static __always_inline void update_max_u64(__u64 *counter, __u64 sample)
{
#pragma unroll
    for (__u32 attempt = 0; attempt < 4; attempt++) {
        __u64 old = *counter;
        if (old >= sample)
            return;
        if (__sync_val_compare_and_swap(counter, old, sample) == old)
            return;
    }
}

static __always_inline __u32 wait_hist_bucket(__u64 wait_ns)
{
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

static __always_inline void record_wait_hist(__u64 wait_ns, bool game)
{
    __u32 bucket = wait_hist_bucket(wait_ns);
    __u64 *all_count = bpf_map_lookup_elem(&queue_wait_hist, &bucket);
    if (all_count)
        (*all_count)++;
    if (game) {
        __u64 *game_count = bpf_map_lookup_elem(&game_queue_wait_hist, &bucket);
        if (game_count)
            (*game_count)++;
    }
}

static __always_inline bool cluster_masks(struct claw_config *cfg, struct task_struct *p,
                                          __u64 *pset, __u64 *eset)
{
    const struct cpumask *allowed = p->cpus_ptr;
    *pset = 0;
    *eset = 0;
    if (!allowed)
        return false;
    unsigned long word = 0;
    if (bpf_probe_read_kernel(&word, sizeof(word), &allowed->bits[0]))
        return false;
    __u64 valid = (__u64)word & cfg->online_mask & cfg->allowed_mask;
    *pset = valid & cfg->p_mask;
    *eset = valid & cfg->e_mask;
    return true;
}

static __always_inline bool latency_system_group(struct task_struct *p)
{
    char name[16] = {};
    struct task_struct *leader = BPF_CORE_READ(p, group_leader);
    if (!leader || bpf_core_read(name, sizeof(name), &leader->comm))
        return false;
    return __builtin_memcmp(name, "gamescope-wl", sizeof("gamescope-wl")) == 0 ||
           __builtin_memcmp(name, "Xwayland", sizeof("Xwayland")) == 0 ||
           __builtin_memcmp(name, "mangoapp", sizeof("mangoapp")) == 0 ||
           __builtin_memcmp(name, "pipewire", sizeof("pipewire")) == 0 ||
           __builtin_memcmp(name, "wireplumber", sizeof("wireplumber")) == 0 ||
           __builtin_memcmp(name, "kwin_wayland", sizeof("kwin_wayland")) == 0 ||
           __builtin_memcmp(name, "plasmashell", sizeof("plasmashell")) == 0 ||
           __builtin_memcmp(name, "inputplumber", sizeof("inputplumber") - 1) == 0;
}

static __always_inline void claw_classify(struct task_struct *p, struct claw_task *s, __u64 now)
{
    if (!s)
        return;
    __u32 tid = BPF_CORE_READ(p, pid);
    struct claw_qos_entry *entry = bpf_map_lookup_elem(&tid_qos, &tid);
    struct claw_qos_entry *tid_entry = entry;
    bool direct_match = false;
    bool matched = false;
    if (entry && entry->expires_ns > now && entry->qos_class <= LUNAR_BACKGROUND) {
        __u64 start_ticks = BPF_CORE_READ(p, start_boottime) / LUNAR_STARTTIME_TICK_NS;
        if (start_ticks == entry->starttime_ticks) {
            matched = true;
            direct_match = true;
        }
    }
    if (!matched) {
        __u32 tgid = BPF_CORE_READ(p, tgid);
        if (tgid != tid) {
            struct claw_qos_entry *gentry = bpf_map_lookup_elem(&tid_qos, &tgid);
            if (gentry && gentry->expires_ns > now && gentry->qos_class <= LUNAR_BACKGROUND) {
                struct task_struct *leader = BPF_CORE_READ(p, group_leader);
                if (leader) {
                    __u64 leader_ticks = BPF_CORE_READ(leader, start_boottime) / LUNAR_STARTTIME_TICK_NS;
                    if (leader_ticks == gentry->starttime_ticks) {
                        entry = gentry;
                        matched = true;
                    }
                }
            }
        }
    }
    __u8 tag_flags = 0;
    if (matched && entry) {
        if (entry->qos_class == LUNAR_GAME) {
            tag_flags |= LUNAR_TASK_GAME;
            if (direct_match && (entry->reserved & LUNAR_QOS_CRITICAL_GAME))
                tag_flags |= LUNAR_TASK_CRITICAL;
        } else if (entry->qos_class == LUNAR_INTERACTIVE) {
            tag_flags |= LUNAR_TASK_INTERACTIVE;
        }
    }
    if (!(tag_flags & LUNAR_TASK_GAME) && !tid_entry && (s->flags & LUNAR_TASK_GAME)) {
        __u64 start_boottime = BPF_CORE_READ(p, start_boottime);
        if (now > start_boottime && (now - start_boottime) < 500000000ULL) {
            /* Preserve inherited game class for newborn threads during initial lifecycle */
            tag_flags |= LUNAR_TASK_GAME;
        }
    }
    if (!(tag_flags & LUNAR_TASK_GAME) && latency_system_group(p))
        tag_flags |= LUNAR_TASK_INTERACTIVE;

    __u8 old_tags = s->flags & (LUNAR_TASK_GAME | LUNAR_TASK_CRITICAL | LUNAR_TASK_INTERACTIVE);
    s->flags = (s->flags & ~(LUNAR_TASK_GAME | LUNAR_TASK_CRITICAL | LUNAR_TASK_INTERACTIVE)) | tag_flags;
    if (tag_flags & LUNAR_TASK_CRITICAL) {
        s->lat_crit = 1024U;
    } else if ((tag_flags & LUNAR_TASK_GAME) && !(old_tags & LUNAR_TASK_GAME)) {
        __u32 boosted = (__u32)s->lat_crit + 256U;
        s->lat_crit = (__u16)(boosted > 1024U ? 1024U : boosted);
    }
}

static __always_inline void compute_lat_crit(struct claw_task *s)
{
    __u32 activity = min_u32(1024U, (__u32)s->wake_freq + (__u32)s->waker_freq);
    __u32 shortness = s->run_avg_ns < 4000000U ? (4000000U - s->run_avg_ns) / 8000U : 0U;
    __u32 base_crit = min_u32(1024U, (activity * (256U + shortness)) >> 9);
    __u32 crit = max_u32(base_crit, (__u32)s->inherited_crit);
    s->inherited_crit = 0;
    if (s->flags & LUNAR_TASK_CRITICAL)
        crit = 1024U;
    else if (s->flags & LUNAR_TASK_GAME)
        crit = min_u32(1024U, crit + 256U);
    s->lat_crit = (__u16)crit;
}

static __always_inline bool cluster_all_running(__u64 mask)
{
    if (!mask)
        return true;
#pragma unroll
    for (__u32 cpu = 0; cpu < LUNAR_MAX_CPUS; cpu++) {
        if (!(mask & (1ULL << cpu)))
            continue;
        struct claw_cpu_state *cst = claw_cpu_get(cpu);
        if (!cst || !cst->running)
            return false;
    }
    return true;
}

static __always_inline bool cluster_all_busy(__u64 mask, __u64 now)
{
    if (!mask)
        return true;
#pragma unroll
    for (__u32 cpu = 0; cpu < LUNAR_MAX_CPUS; cpu++) {
        if (!(mask & (1ULL << cpu)))
            continue;
        struct claw_cpu_state *cst = claw_cpu_get(cpu);
        if (!cst || !cst->running)
            return false;
        if (cst->running_since && now > cst->running_since &&
            (now - cst->running_since) < 250000ULL)
            return false;
    }
    return true;
}

static __attribute__((noinline)) __u32 pick_cluster(
        struct claw_config *cfg, struct claw_task *s,
        __u64 pset, __u64 eset, __u64 now)
{
    if (!pset)
        return 1;
    if (!eset)
        return 0;
    if (s->flags & LUNAR_TASK_CRITICAL) {
        if (s->preferred_cluster != 0) {
            s->preferred_cluster = 0;
            s->last_cluster_move_ns = now;
        }
        return 0;
    }

    __u32 desired;
    if (s->flags & LUNAR_TASK_GAME) {
        if (cfg->mode == LUNAR_GAMING_STRICT) {
            desired = 0;
        } else if (cfg->mode == LUNAR_BATTERY) {
            desired = (s->lat_crit >= 700 || s->util_avg >= 512) ? 0 : 1;
        } else if (cfg->flags & LUNAR_CFG_GPU_POWER_SHIFT) {
            desired = (s->lat_crit < 450 && s->util_avg < 256) ? 1 : 0;
        } else {
            desired = 0;
        }
    } else if (s->flags & LUNAR_TASK_INTERACTIVE) {
        if (cfg->mode == LUNAR_BATTERY) {
            desired = (s->lat_crit >= 450 || s->util_avg >= 410) ? 0 : 1;
        } else {
            desired = 0;
        }
    } else {
        if ((cfg->flags & LUNAR_CFG_COMPACT_IDLE) && !(cfg->flags & LUNAR_CFG_GAME_ACTIVE)) {
            desired = (s->lat_crit >= 650 || s->util_avg >= 600) ? 0 : 1;
        } else if (cfg->mode == LUNAR_BATTERY) {
            desired = (s->lat_crit >= 750 || s->util_avg >= 700) ? 0 : 1;
        } else if (s->lat_crit >= LUNAR_CRIT_HIGH || s->util_avg >= LUNAR_UTIL_HIGH ||
                   s->run_avg_ns >= 3000000U) {
            desired = 0;
        } else if (s->util_avg < LUNAR_UTIL_LOW && s->lat_crit < LUNAR_CRIT_LOW &&
                   s->run_avg_ns < 1500000U) {
            desired = 1;
        } else {
            desired = s->preferred_cluster <= 1 ? s->preferred_cluster : 1;
        }
    }

    __u32 cur = s->preferred_cluster <= 1 ? s->preferred_cluster : desired;
    __u64 hyst_ns = ((s->flags & (LUNAR_TASK_GAME | LUNAR_TASK_INTERACTIVE)) && cur == 0)
                        ? 50000000ULL
                        : LUNAR_CLUSTER_HYST_NS;
    if (desired != cur &&
        !(cfg->mode == LUNAR_GAMING_STRICT && (s->flags & LUNAR_TASK_GAME)) &&
        s->lat_crit < 800 && s->last_cluster_move_ns &&
        now >= s->last_cluster_move_ns &&
        (now - s->last_cluster_move_ns) < hyst_ns) {
        desired = cur;
    }

    if (desired != s->preferred_cluster) {
        s->preferred_cluster = (__u8)desired;
        s->last_cluster_move_ns = now;
    }

    __s32 p_queued = scx_bpf_dsq_nr_queued(LUNAR_DSQ_P);
    __s32 e_queued = scx_bpf_dsq_nr_queued(LUNAR_DSQ_E);
    if (p_queued < 0) p_queued = 0;
    if (e_queued < 0) e_queued = 0;

    bool p_busy = cluster_all_busy(pset, now);
    bool e_busy = cluster_all_busy(eset, now);
    bool p_raw_busy = cluster_all_running(pset);
    bool e_raw_busy = cluster_all_running(eset);
    bool on_e = (s->last_cpu < LUNAR_MAX_CPUS) && ((eset & (1ULL << s->last_cpu)) != 0);

    if (desired == 1 &&
        ((!p_raw_busy && p_queued == 0 &&
          ((e_busy && e_queued >= 1 && cfg->mode != LUNAR_BATTERY) || e_queued >= 2)) ||
         (e_queued >= 4 && p_queued == 0))) {
        desired = 0;
    } else if (desired == 0 && !(s->flags & LUNAR_TASK_CRITICAL) &&
               !(cfg->mode == LUNAR_GAMING_STRICT && (s->flags & LUNAR_TASK_GAME))) {
        bool is_prio = (s->flags & (LUNAR_TASK_GAME | LUNAR_TASK_INTERACTIVE)) != 0;
        if (!is_prio) {
            if (on_e) {
                if ((p_raw_busy || p_queued >= 1) && e_queued <= p_queued + 1) {
                    desired = 1;
                    s->last_cluster_move_ns = now;
                } else if (s->last_cluster_move_ns && now >= s->last_cluster_move_ns &&
                           (now - s->last_cluster_move_ns) < LUNAR_CLUSTER_HYST_NS) {
                    desired = 1;
                }
            } else if ((!e_raw_busy && e_queued == 0 && p_busy && p_queued >= 1) ||
                       (p_queued >= 2 && e_queued == 0) ||
                       (p_queued >= e_queued + 3)) {
                desired = 1;
                s->last_cluster_move_ns = now;
            }
        } else if (s->lat_crit < 850 || p_queued >= 2) {
            if ((!e_raw_busy && e_queued == 0 && p_busy && p_queued >= 1) ||
                (p_queued >= 2 && e_queued == 0))
                desired = 1;
        }
    }

    return desired;
}

static __always_inline __u64 compute_slice_ns(struct claw_task *s, __u32 cluster)
{
    __u64 dsq = cluster == 0 ? LUNAR_DSQ_P : LUNAR_DSQ_E;
    __s32 nr_q = scx_bpf_dsq_nr_queued(dsq);
    if (nr_q < 0)
        nr_q = 0;
    __u64 target_lat = cluster == 0 ? LUNAR_TARGET_LAT_P_NS : LUNAR_TARGET_LAT_E_NS;
    __u64 slice = target_lat / ((__u64)nr_q + 1ULL);
    if (slice < LUNAR_SLICE_MIN_NS)
        slice = LUNAR_SLICE_MIN_NS;
    else if (slice > LUNAR_SLICE_MAX_NS)
        slice = LUNAR_SLICE_MAX_NS;
    if (s->lat_crit >= 600 && s->run_avg_ns > 0) {
        __u64 fit = max_u64(LUNAR_SLICE_MIN_NS, (__u64)s->run_avg_ns * 2ULL);
        slice = min_u64(slice, fit);
    }
    return slice;
}

static __always_inline __u64 effective_p_candidates(struct claw_config *cfg,
                                                    struct claw_task *s, __u64 pset)
{
    if ((cfg->flags & (LUNAR_CFG_COMPACT_IDLE | LUNAR_CFG_GPU_POWER_SHIFT)) &&
        !(s->flags & LUNAR_TASK_CRITICAL) &&
        (pset & cfg->active_p_mask))
        return pset & cfg->active_p_mask;
    return pset;
}

static __always_inline __u32 pick_first_candidate_from_offset(__u64 mask, __u32 start)
{
#pragma unroll
    for (__u32 i = 0; i < LUNAR_MAX_CPUS; i++) {
        __u32 cpu = (start + i) & (LUNAR_MAX_CPUS - 1);
        if (mask & (1ULL << cpu))
            return cpu;
    }
    return LUNAR_MAX_CPUS;
}

static __always_inline __u32 first_cpu_in_mask(__u64 mask)
{
    return pick_first_candidate_from_offset(mask, 0);
}

static __always_inline __u64 clamp_task_vtime(struct claw_task *s, __u32 cluster)
{
    __u32 ckey = cluster;
    __u64 *vnow_ptr = bpf_map_lookup_elem(&cluster_vtime, &ckey);
    __u64 vnow = vnow_ptr ? *vnow_ptr : 0;
    __u64 floor = vnow > LUNAR_VTIME_CLAMP_NS ? vnow - LUNAR_VTIME_CLAMP_NS : 0;
    __u64 ceil = vnow > ~0ULL - LUNAR_VTIME_CLAMP_NS ? ~0ULL : vnow + LUNAR_VTIME_CLAMP_NS;
    __u64 vtime = s->vtime;
    if (vtime < floor)
        vtime = floor;
    else if (vtime > ceil)
        vtime = ceil;
    s->vtime = vtime;
    return vtime;
}

static __attribute__((noinline)) void kick_or_preempt_cluster(
        struct claw_config *cfg, struct claw_task *s,
        __u64 cand_mask, __u64 now)
{
    struct claw_stats *st = claw_stats_get();
    __u32 idle_cpu = LUNAR_MAX_CPUS;
    const struct cpumask *idle = scx_bpf_get_idle_cpumask();
    if (idle) {
        if (s->last_cpu < LUNAR_MAX_CPUS &&
            (cand_mask & (1ULL << s->last_cpu)) &&
            bpf_cpumask_test_cpu(s->last_cpu, idle)) {
            idle_cpu = s->last_cpu;
        } else {
            __u32 start = (s->last_cpu < LUNAR_MAX_CPUS) ?
                          ((__u32)s->last_cpu + 1U) : bpf_get_smp_processor_id();
#pragma unroll
            for (__u32 i = 0; i < LUNAR_MAX_CPUS; i++) {
                __u32 cpu = (start + i) & (LUNAR_MAX_CPUS - 1);
                if ((cand_mask & (1ULL << cpu)) && bpf_cpumask_test_cpu(cpu, idle)) {
                    idle_cpu = cpu;
                    break;
                }
            }
        }
        scx_bpf_put_idle_cpumask(idle);
    }
    if (idle_cpu < LUNAR_MAX_CPUS) {
        scx_bpf_kick_cpu((s32)idle_cpu, SCX_KICK_IDLE);
        if (st)
            st->idle_kicks++;
        return;
    }

    bool is_prio = (s->flags & (LUNAR_TASK_CRITICAL | LUNAR_TASK_GAME | LUNAR_TASK_INTERACTIVE)) != 0;
    if (s->lat_crit < LUNAR_PREEMPT_CRIT_THRESH)
        return;
    if (!is_prio && (s->lat_crit < 800U || s->run_avg_ns >= 1000000U))
        return;

    __u32 victim_cpu = LUNAR_MAX_CPUS;
    __u32 min_crit = ~0U;
    __u32 vstart = (s->last_cpu < LUNAR_MAX_CPUS) ?
                   ((__u32)s->last_cpu + 1U) : bpf_get_smp_processor_id();
#pragma unroll
    for (__u32 i = 0; i < LUNAR_MAX_CPUS; i++) {
        __u32 cpu = (vstart + i) & (LUNAR_MAX_CPUS - 1);
        if (!(cand_mask & (1ULL << cpu)))
            continue;
        struct claw_cpu_state *cst = claw_cpu_get(cpu);
        if (!cst || !cst->running)
            continue;
        if (now < cst->running_since ||
            now - cst->running_since < LUNAR_PREEMPT_MIN_RUN_NS)
            continue;
        if (cst->last_preempt_ns &&
            (now < cst->last_preempt_ns ||
             now - cst->last_preempt_ns < LUNAR_PREEMPT_COOLDOWN_NS))
            continue;
        if (cst->cur_lat_crit < min_crit) {
            min_crit = cst->cur_lat_crit;
            victim_cpu = cpu;
        }
    }

    if (victim_cpu < LUNAR_MAX_CPUS &&
        (__u32)s->lat_crit >= min_crit + LUNAR_PREEMPT_CRIT_MARGIN) {
        struct claw_cpu_state *vcst = claw_cpu_get(victim_cpu);
        if (vcst)
            vcst->last_preempt_ns = now;
        scx_bpf_kick_cpu((s32)victim_cpu, SCX_KICK_PREEMPT);
        if (st)
            st->preempt_kicks++;
    }
}

static __always_inline __u32 pick_idle_cpu_from_mask(__u64 mask, s32 prev_cpu)
{
    if (!mask)
        return LUNAR_MAX_CPUS;
    if (prev_cpu >= 0 && prev_cpu < LUNAR_MAX_CPUS &&
        (mask & (1ULL << prev_cpu)) &&
        scx_bpf_test_and_clear_cpu_idle(prev_cpu)) {
        return (__u32)prev_cpu;
    }
    __u32 idle_cand = LUNAR_MAX_CPUS;
    const struct cpumask *idle = scx_bpf_get_idle_cpumask();
    if (idle) {
        __u32 start = (prev_cpu >= 0 && prev_cpu < LUNAR_MAX_CPUS) ?
                      ((__u32)prev_cpu + 1U) : bpf_get_smp_processor_id();
#pragma unroll
        for (__u32 i = 0; i < LUNAR_MAX_CPUS; i++) {
            __u32 cpu = (start + i) & (LUNAR_MAX_CPUS - 1);
            if ((mask & (1ULL << cpu)) && bpf_cpumask_test_cpu(cpu, idle)) {
                idle_cand = cpu;
                break;
            }
        }
        scx_bpf_put_idle_cpumask(idle);
    }
    if (idle_cand < LUNAR_MAX_CPUS &&
        scx_bpf_test_and_clear_cpu_idle((s32)idle_cand)) {
        return idle_cand;
    }
    return LUNAR_MAX_CPUS;
}

SEC("struct_ops/claw_select_cpu")
s32 BPF_PROG(claw_select_cpu, struct task_struct *p, s32 prev_cpu, u64 wake_flags)
{
    struct claw_config *cfg = claw_get_config();
    if (!cfg)
        return prev_cpu;
    struct claw_task *s = bpf_task_storage_get(&task_state, p, 0, 0);
    if (!s)
        return prev_cpu;

    __u64 now = bpf_ktime_get_ns();
    s->flags &= ~LUNAR_TASK_DIRECT;
    claw_classify(p, s, now);

    __u64 pset = 0, eset = 0;
    if (!cluster_masks(cfg, p, &pset, &eset))
        return prev_cpu;
    if (!(pset | eset))
        return prev_cpu;

    if ((s->flags & LUNAR_TASK_CRITICAL) && !pset)
        return prev_cpu;
    if (cfg->mode == LUNAR_GAMING_STRICT && (s->flags & LUNAR_TASK_GAME) && !pset)
        return prev_cpu;

    __u32 cluster = pick_cluster(cfg, s, pset, eset, now);
    __u64 cand_mask = cluster == 0 ? effective_p_candidates(cfg, s, pset) : eset;
    if (!cand_mask)
        cand_mask = pset | eset;

    __u32 waker_cpu = bpf_get_smp_processor_id();
    bool sync_wake = (wake_flags & SCX_WAKE_SYNC) != 0;
    bool is_prio = (s->flags & (LUNAR_TASK_GAME | LUNAR_TASK_INTERACTIVE | LUNAR_TASK_CRITICAL)) != 0 ||
                   s->inherited_crit >= 256;

    s32 pref_cpu = prev_cpu;
    if (sync_wake && is_prio && waker_cpu < LUNAR_MAX_CPUS && (cand_mask & (1ULL << waker_cpu)))
        pref_cpu = (s32)waker_cpu;

    __u32 chosen = pick_idle_cpu_from_mask(cand_mask, pref_cpu);
    if (chosen >= LUNAR_MAX_CPUS && cluster == 0 && cand_mask != pset)
        chosen = pick_idle_cpu_from_mask(pset, pref_cpu);
    if (chosen >= LUNAR_MAX_CPUS && cluster == 0 && eset &&
        !(s->flags & LUNAR_TASK_CRITICAL) &&
        !(cfg->mode == LUNAR_GAMING_STRICT && (s->flags & LUNAR_TASK_GAME))) {
        __s32 p_q = scx_bpf_dsq_nr_queued(LUNAR_DSQ_P);
        if ((!is_prio && (p_q >= 1 || cluster_all_busy(pset, now))) ||
            (is_prio && p_q >= 2 && cluster_all_busy(pset, now)))
            chosen = pick_idle_cpu_from_mask(eset, pref_cpu);
    }
    if (chosen >= LUNAR_MAX_CPUS && cluster == 1 && pset) {
        __s32 e_q = scx_bpf_dsq_nr_queued(LUNAR_DSQ_E);
        if ((e_q >= 1 && !(cfg->flags & LUNAR_CFG_GAME_ACTIVE) && cfg->mode != LUNAR_BATTERY) ||
            e_q >= 2) {
            __u64 p_cand = effective_p_candidates(cfg, s, pset);
            chosen = pick_idle_cpu_from_mask(p_cand, pref_cpu);
            if (chosen >= LUNAR_MAX_CPUS && p_cand != pset)
                chosen = pick_idle_cpu_from_mask(pset, pref_cpu);
        }
    }

    if (chosen < LUNAR_MAX_CPUS) {
        __u32 real_cluster = (cfg->p_mask & (1ULL << chosen)) ? 0 : 1;
        clamp_task_vtime(s, real_cluster);
        __u64 slice = compute_slice_ns(s, real_cluster);
        s->flags |= LUNAR_TASK_DIRECT;
        s->target_cpu = (__u8)chosen;
        scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, slice, 0);
        struct claw_stats *st = claw_stats_get();
        if (st) {
            if (real_cluster == 0)
                st->direct_local_p++;
            else
                st->direct_local_e++;
        }
        return (s32)chosen;
    }

    if (sync_wake && is_prio && waker_cpu < LUNAR_MAX_CPUS && (cand_mask & (1ULL << waker_cpu))) {
        s->target_cpu = (__u8)waker_cpu;
        return (s32)waker_cpu;
    }

    if (prev_cpu >= 0 && prev_cpu < LUNAR_MAX_CPUS && (cand_mask & (1ULL << prev_cpu))) {
        s->target_cpu = (__u8)prev_cpu;
        return prev_cpu;
    }
    __u32 fallback_start = (prev_cpu >= 0 && prev_cpu < LUNAR_MAX_CPUS) ?
                           ((__u32)prev_cpu + 1U) : waker_cpu;
    __u32 fallback = pick_first_candidate_from_offset(cand_mask, fallback_start);
    if (fallback < LUNAR_MAX_CPUS) {
        s->target_cpu = (__u8)fallback;
        return (s32)fallback;
    }
    return prev_cpu;
}

SEC("struct_ops/claw_runnable")
void BPF_PROG(claw_runnable, struct task_struct *p, u64 enq_flags)
{
    (void)enq_flags;
    struct claw_task *s = bpf_task_storage_get(&task_state, p, 0, 0);
    if (!s)
        return;

    __u64 now = bpf_ktime_get_ns();
    claw_classify(p, s, now);

    if (s->last_stopped && now > s->last_stopped) {
        __u64 dt = (now - s->last_stopped) + s->run_avg_ns;
        __u64 capped_dt = max_u64(dt, 1000000ULL);
        __u32 inst_freq = (__u32)min_u64(1024ULL, 2000000000ULL / capped_dt);
        s->wake_freq = s->wake_freq ? (__u16)ewma_7_1(s->wake_freq, inst_freq) : (__u16)inst_freq;
    }

    __u32 cpu = bpf_get_smp_processor_id();
    __u32 p_tid = BPF_CORE_READ(p, pid);
    struct claw_cpu_state *cst = claw_cpu_get(cpu);
    if ((enq_flags & SCX_ENQ_WAKEUP) && cst && cst->running && cst->cur_tid != p_tid) {
        if (cst->woke_count < 64U)
            cst->woke_count++;
        if (cst->cur_lat_crit > 64U) {
            __u16 inh = (__u16)(cst->cur_lat_crit - 64U);
            if (inh > s->inherited_crit)
                s->inherited_crit = inh;
        }
    }

    compute_lat_crit(s);
    s->runnable_at = now;
}

SEC("struct_ops/claw_enqueue")
void BPF_PROG(claw_enqueue, struct task_struct *p, u64 enq_flags)
{
    struct claw_config *cfg = claw_get_config();
    if (!cfg) {
        scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, LUNAR_SLICE_DEFAULT_NS, enq_flags);
        return;
    }
    struct claw_task *s = bpf_task_storage_get(&task_state, p, 0, 0);
    if (!s) {
        scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, LUNAR_SLICE_DEFAULT_NS, enq_flags);
        return;
    }

    __u64 now = bpf_ktime_get_ns();
    s->flags &= ~LUNAR_TASK_DIRECT;
    if (!s->runnable_at)
        s->runnable_at = now;
    claw_classify(p, s, now);

    __u64 pset = 0, eset = 0;
    if (!cluster_masks(cfg, p, &pset, &eset)) {
        pset = 0;
        eset = 0;
    }
    __u64 eligible = pset | eset;
    struct claw_stats *st = claw_stats_get();

    if ((s->flags & LUNAR_TASK_CRITICAL) && !pset) {
        if (st) st->errors++;
        static char crit_msg[] = "scx_lunar critical GAME has no eligible P CPU";
        unsigned long long args[1] = { 0 };
        if (bpf_ksym_exists(scx_bpf_exit_bstr))
            scx_bpf_exit_bstr(SCX_EXIT_ERROR, crit_msg, args, sizeof(args));
        scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, LUNAR_SLICE_DEFAULT_NS, enq_flags);
        return;
    }
    if (cfg->mode == LUNAR_GAMING_STRICT && (s->flags & LUNAR_TASK_GAME) && !pset) {
        if (st) st->errors++;
        static char strict_msg[] = "scx_lunar strict GAME has no eligible P CPU";
        unsigned long long args[1] = { 0 };
        if (bpf_ksym_exists(scx_bpf_exit_bstr))
            scx_bpf_exit_bstr(SCX_EXIT_ERROR, strict_msg, args, sizeof(args));
        scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, LUNAR_SLICE_DEFAULT_NS, enq_flags);
        return;
    }
    if (!eligible) {
        if (st) st->errors++;
        scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, LUNAR_SLICE_DEFAULT_NS, enq_flags);
        return;
    }

    __u32 cluster = pick_cluster(cfg, s, pset, eset, now);
    __u64 slice = compute_slice_ns(s, cluster);

    __u64 profile_mask = cfg->online_mask & cfg->allowed_mask;
    __u64 profile_p = profile_mask & cfg->p_mask;
    __u64 profile_e = profile_mask & cfg->e_mask;
    bool singleton = (eligible & (eligible - 1)) == 0;
    bool partial_cluster = (cluster == 0 && pset != profile_p) ||
                           (cluster == 1 && eset != profile_e);

    if (cfg->mode == LUNAR_GAMING_STRICT && (s->flags & LUNAR_TASK_GAME) && pset != profile_p) {
        __u32 target = first_cpu_in_mask(pset);
        if (target < LUNAR_MAX_CPUS) {
            __u64 dsq_id = ((s32)target == scx_bpf_task_cpu(p)) ? SCX_DSQ_LOCAL : (SCX_DSQ_LOCAL_ON | target);
            scx_bpf_dsq_insert(p, dsq_id, slice, enq_flags);
            scx_bpf_kick_cpu((s32)target, SCX_KICK_IDLE);
            if (st) st->idle_kicks++;
            return;
        }
    }

    if (singleton || partial_cluster) {
        __u64 kick_mask = cluster == 0 ? (pset ? pset : eligible) : (eset ? eset : eligible);
        __u32 target = first_cpu_in_mask(kick_mask);
        scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, slice, enq_flags);
        if (st) st->global_enqueued++;
        if (target < LUNAR_MAX_CPUS) {
            scx_bpf_kick_cpu((s32)target, SCX_KICK_IDLE);
            if (st) st->idle_kicks++;
        }
        return;
    }

    __u64 cand_mask = cluster == 0 ? effective_p_candidates(cfg, s, pset) : eset;
    if (!cand_mask)
        cand_mask = cluster == 0 ? pset : eset;

    __u64 dsq = cluster == 0 ? LUNAR_DSQ_P : LUNAR_DSQ_E;
    s32 task_cpu = scx_bpf_task_cpu(p);
    if ((enq_flags & SCX_ENQ_LAST) &&
        task_cpu >= 0 && task_cpu < LUNAR_MAX_CPUS &&
        (cand_mask & (1ULL << task_cpu)) &&
        scx_bpf_dsq_nr_queued(dsq) == 0) {
        clamp_task_vtime(s, cluster);
        s->flags |= LUNAR_TASK_DIRECT;
        s->target_cpu = (__u8)task_cpu;
        struct claw_cpu_state *tcst = claw_cpu_get((__u32)task_cpu);
        if (tcst)
            tcst->running = 1;
        scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, slice, enq_flags);
        if (st) {
            if (cluster == 0)
                st->direct_local_p++;
            else
                st->direct_local_e++;
        }
        return;
    }

    __u64 vtime = clamp_task_vtime(s, cluster);
    __u64 lat_bonus = ((__u64)s->lat_crit * LUNAR_LAT_BONUS_MAX_NS) >> 10;
    __u64 deadline = vtime > lat_bonus ? vtime - lat_bonus : 0;

    scx_bpf_dsq_insert_vtime(p, dsq, slice, deadline, enq_flags);
    if (st) {
        if (cluster == 0)
            st->dsq_enqueued_p++;
        else
            st->dsq_enqueued_e++;
    }

    kick_or_preempt_cluster(cfg, s, cand_mask, now);
}

SEC("struct_ops/claw_dequeue")
void BPF_PROG(claw_dequeue, struct task_struct *p, u64 deq_flags)
{
    if (!(deq_flags & (SCX_DEQ_SLEEP | SCX_DEQ_SCHED_CHANGE)))
        return;
    struct claw_task *s = bpf_task_storage_get(&task_state, p, 0, 0);
    if (s)
        s->runnable_at = 0;
}

SEC("struct_ops/claw_dispatch")
void BPF_PROG(claw_dispatch, s32 cpu, struct task_struct *prev)
{
    (void)prev;
    struct claw_config *cfg = claw_get_config();
    if (!cfg || cpu < 0 || cpu >= LUNAR_MAX_CPUS)
        return;
    __u64 bit = 1ULL << cpu;
    if (!(cfg->online_mask & cfg->allowed_mask & bit))
        return;

    bool is_p = (cfg->p_mask & bit) != 0;
    __u64 native_dsq = is_p ? LUNAR_DSQ_P : LUNAR_DSQ_E;
    bool moved = scx_bpf_dsq_move_to_local(native_dsq);

    if (!moved) {
        __u64 avail = cfg->online_mask & cfg->allowed_mask;
        __u64 now = bpf_ktime_get_ns();
        if (!is_p && cfg->mode != LUNAR_GAMING_STRICT) {
            __s32 p_q = scx_bpf_dsq_nr_queued(LUNAR_DSQ_P);
            if (p_q >= 4 || (p_q >= 2 && cluster_all_busy(avail & cfg->p_mask, now)))
                moved = scx_bpf_dsq_move_to_local(LUNAR_DSQ_P);
        } else if (is_p &&
                   ((cfg->active_p_mask & bit) || !(cfg->flags & LUNAR_CFG_COMPACT_IDLE))) {
            __s32 e_q = scx_bpf_dsq_nr_queued(LUNAR_DSQ_E);
            if (e_q >= 2 || (e_q >= 1 && cluster_all_running(avail & cfg->e_mask)))
                moved = scx_bpf_dsq_move_to_local(LUNAR_DSQ_E);
        }
    }

    if (moved) {
        struct claw_stats *st = claw_stats_get();
        if (st)
            st->dispatches++;
    }
}

SEC("struct_ops/claw_running")
void BPF_PROG(claw_running, struct task_struct *p)
{
    struct claw_config *cfg = claw_get_config();
    struct claw_task *s = bpf_task_storage_get(&task_state, p, 0, 0);
    if (!s)
        return;

    __u64 now = bpf_ktime_get_ns();
    __u32 cpu = bpf_get_smp_processor_id();
    __u32 cluster = (cfg && cpu < LUNAR_MAX_CPUS && (cfg->e_mask & (1ULL << cpu))) ? 1 : 0;

    __u32 ckey = cluster;
    __u64 *vnow = bpf_map_lookup_elem(&cluster_vtime, &ckey);
    if (vnow)
        update_max_u64(vnow, s->vtime);

    struct claw_stats *st = claw_stats_get();
    if (s->runnable_at && now >= s->runnable_at) {
        __u64 wait_ns = now - s->runnable_at;
        __u64 wait_sample = min_u64(wait_ns, 100000000ULL);
        s->wait_avg_ns = s->wait_avg_ns ? (__u32)ewma_7_1(s->wait_avg_ns, wait_sample)
                                        : (__u32)wait_sample;
        if (st)
            st->queue_wait_ns += wait_ns;
        record_wait_hist(wait_ns, (s->flags & LUNAR_TASK_GAME) != 0);
    }
    s->runnable_at = 0;
    s->running_since = now;

    if (cpu < LUNAR_MAX_CPUS) {
        struct claw_cpu_state *cst = claw_cpu_get(cpu);
        if (cst) {
            __u32 tid = BPF_CORE_READ(p, pid);
            if (cst->cur_tid != tid || !cst->running_since)
                cst->running_since = now;
            cst->running = 1;
            cst->cur_tid = tid;
            cst->cur_lat_crit = s->lat_crit;
            cst->woke_count = 0;
            cst->vtime_local = s->vtime;
        }
    }

    if (st) {
        st->running_starts++;
        if (s->flags & LUNAR_TASK_GAME) {
            if (cluster == 0)
                st->game_runs_p++;
            else
                st->game_runs_e++;
        }
        if (s->last_cpu < LUNAR_MAX_CPUS && s->last_cpu != cpu) {
            bool prev_e = cfg ? ((cfg->e_mask & (1ULL << s->last_cpu)) != 0) : (s->last_cpu >= 4);
            st->migrations++;
            if (!prev_e && cluster == 0)
                st->migration_p_to_p++;
            else if (prev_e && cluster == 1)
                st->migration_e_to_e++;
            else if (!prev_e && cluster == 1)
                st->migration_p_to_e++;
            else
                st->migration_e_to_p++;
        }
    }

    if (cpu < LUNAR_MAX_CPUS) {
        s->last_cpu = (__u8)cpu;
        s->target_cpu = (__u8)cpu;
    }
}

SEC("struct_ops/claw_stopping")
void BPF_PROG(claw_stopping, struct task_struct *p, bool runnable)
{
    struct claw_config *cfg = claw_get_config();
    struct claw_task *s = bpf_task_storage_get(&task_state, p, 0, 0);
    if (!s || !s->running_since)
        return;

    __u64 now = bpf_ktime_get_ns();
    __u64 elapsed = now >= s->running_since ? now - s->running_since : 0;
    s->running_since = 0;

    __u32 cpu = bpf_get_smp_processor_id();
    __u32 cluster = (cfg && cpu < LUNAR_MAX_CPUS && (cfg->e_mask & (1ULL << cpu))) ? 1 : 0;

    __u64 run_sample = min_u64(elapsed, 100000000ULL);
    s->run_avg_ns = s->run_avg_ns ? (__u32)ewma_7_1(s->run_avg_ns, run_sample)
                                  : (__u32)run_sample;

    __u64 period = (s->last_stopped && now > s->last_stopped)
                       ? (now - s->last_stopped)
                       : (runnable ? elapsed : 32000000ULL);
    __u64 denom = max_u64(period, 4000000ULL);
    __u64 inst_util = min_u64(1024ULL, (min_u64(elapsed, period) << 10) / denom);
    s->util_avg = s->util_avg ? (__u32)ewma_7_1(s->util_avg, inst_util) : (__u32)inst_util;
    s->last_stopped = now;

    struct claw_cpu_state *cst = claw_cpu_get(cpu);
    if (cst) {
        if (!runnable || s->wake_freq >= 128U ||
            (s->flags & (LUNAR_TASK_GAME | LUNAR_TASK_INTERACTIVE | LUNAR_TASK_CRITICAL))) {
            __u32 inst_waker = min_u32(1024U, cst->woke_count * 256U);
            s->waker_freq = s->waker_freq ? (__u16)ewma_7_1(s->waker_freq, inst_waker) : (__u16)inst_waker;
        } else {
            s->waker_freq = (__u16)ewma_7_1(s->waker_freq, 0);
        }
        cst->running = 0;
        if (!runnable)
            cst->running_since = 0;
        cst->woke_count = 0;
    }

    __u32 weight = BPF_CORE_READ(p, scx.weight);
    if (!weight)
        weight = 100;
    __u64 charge_elapsed = min_u64(elapsed, 1000000000ULL);
    __u64 charge = (charge_elapsed * 100ULL) / weight;
    s->vtime = s->vtime > ~0ULL - charge ? ~0ULL : s->vtime + charge;

    if (runnable) {
        s->wake_freq = (__u16)ewma_7_1(s->wake_freq, 0);
        s->runnable_at = now;
    }
    compute_lat_crit(s);

    struct claw_stats *st = claw_stats_get();
    if (st) {
        if (cluster == 0)
            st->runtime_p_ns += elapsed;
        else
            st->runtime_e_ns += elapsed;
    }
}

SEC("struct_ops/claw_quiescent")
void BPF_PROG(claw_quiescent, struct task_struct *p, u64 deq_flags)
{
    (void)deq_flags;
    struct claw_task *s = bpf_task_storage_get(&task_state, p, 0, 0);
    if (s)
        s->runnable_at = 0;
}

SEC("struct_ops/claw_set_cpumask")
void BPF_PROG(claw_set_cpumask, struct task_struct *p, const struct cpumask *new_mask)
{
    struct claw_task *s = bpf_task_storage_get(&task_state, p, 0, 0);
    if (s && s->target_cpu < LUNAR_MAX_CPUS && !bpf_cpumask_test_cpu(s->target_cpu, new_mask))
        s->target_cpu = LUNAR_MAX_CPUS;
}

SEC("struct_ops/claw_init_task")
s32 BPF_PROG(claw_init_task, struct task_struct *p, struct scx_init_task_args *args)
{
    struct claw_task initial = {
        .last_cpu = LUNAR_MAX_CPUS,
        .preferred_cluster = 2,
        .target_cpu = LUNAR_MAX_CPUS,
    };
    if (args && BPF_CORE_READ(args, fork)) {
        struct task_struct *curr = bpf_get_current_task_btf();
        if (curr) {
            struct claw_task *cs = bpf_task_storage_get(&task_state, curr, 0, 0);
            if (cs && (cs->flags & LUNAR_TASK_GAME)) {
                initial.flags |= LUNAR_TASK_GAME;
                initial.preferred_cluster = 0;
                initial.inherited_crit = 256;
                initial.lat_crit = 256;
            }
        }
    }
    return bpf_task_storage_get(&task_state, p, &initial, BPF_LOCAL_STORAGE_GET_F_CREATE) ? 0 : -12;
}

static __always_inline void topology_change_fail_closed(s32 cpu, bool online)
{
    bpf_printk("scx_lunar: CPU %d %s; static topology invalid, exiting",
               cpu, online ? "online" : "offline");
    if (bpf_ksym_exists(scx_bpf_exit_bstr)) {
        static char exit_msg[] = "scx_lunar static CPU topology changed";
        unsigned long long exit_args[1] = { 0 };
        scx_bpf_exit_bstr(SCX_EXIT_ERROR, exit_msg, exit_args, sizeof(exit_args));
    }
}

SEC("struct_ops/claw_cpu_online")
void BPF_PROG(claw_cpu_online, s32 cpu)
{
    struct claw_config *cfg = claw_get_config();
    if (cfg && cpu >= 0 && cpu < LUNAR_MAX_CPUS && (cfg->online_mask & (1ULL << cpu)))
        return;
    topology_change_fail_closed(cpu, true);
}

SEC("struct_ops/claw_cpu_offline")
void BPF_PROG(claw_cpu_offline, s32 cpu)
{
    struct claw_config *cfg = claw_get_config();
    if (cfg && cpu >= 0 && cpu < LUNAR_MAX_CPUS && !(cfg->online_mask & (1ULL << cpu)))
        return;
    topology_change_fail_closed(cpu, false);
}

SEC("struct_ops.s/claw_init")
s32 BPF_PROG(claw_init)
{
    struct claw_config *cfg = claw_get_config();
    if (!cfg || !(cfg->online_mask & cfg->allowed_mask & (cfg->p_mask | cfg->e_mask)))
        return -22;
    if (cfg->mode == LUNAR_GAMING_STRICT &&
        (!bpf_ksym_exists(scx_bpf_exit_bstr) || !(cfg->online_mask & cfg->allowed_mask & cfg->p_mask)))
        return -95;
    s32 ret = scx_bpf_create_dsq(LUNAR_DSQ_P, -1);
    if (ret)
        return ret;
    return scx_bpf_create_dsq(LUNAR_DSQ_E, -1);
}

SEC("struct_ops/claw_exit")
void BPF_PROG(claw_exit, struct scx_exit_info *ei)
{
    __u32 zero = 0;
    struct claw_exit_report *rep = bpf_map_lookup_elem(&exit_recorder, &zero);
    if (!rep || !ei)
        return;
    rep->exited = 1;
    rep->exit_kind = (__s32)BPF_CORE_READ(ei, kind);
    rep->exit_code = BPF_CORE_READ(ei, exit_code);
    const char *reason = BPF_CORE_READ(ei, reason);
    if (reason)
        bpf_probe_read_kernel_str(rep->reason, sizeof(rep->reason), reason);
    char *msg = BPF_CORE_READ(ei, msg);
    if (msg)
        bpf_probe_read_kernel_str(rep->msg, sizeof(rep->msg), msg);
}

SEC(".struct_ops.link")
struct sched_ext_ops scx_lunar_ops = {
    .select_cpu = (void *)claw_select_cpu,
    .runnable = (void *)claw_runnable,
    .enqueue = (void *)claw_enqueue,
    .dequeue = (void *)claw_dequeue,
    .dispatch = (void *)claw_dispatch,
    .running = (void *)claw_running,
    .stopping = (void *)claw_stopping,
    .quiescent = (void *)claw_quiescent,
    .set_cpumask = (void *)claw_set_cpumask,
    .init_task = (void *)claw_init_task,
    .init = (void *)claw_init,
    .cpu_online = (void *)claw_cpu_online,
    .cpu_offline = (void *)claw_cpu_offline,
    .exit = (void *)claw_exit,
    .flags = SCX_OPS_ENQ_LAST,
    .timeout_ms = 30000,
    .name = "scx_lunar",
};

char LICENSE[] SEC("license") = "GPL";
