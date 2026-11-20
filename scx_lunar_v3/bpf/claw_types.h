#ifndef CLAW_TYPES_H
#define CLAW_TYPES_H

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#define LUNAR_ABI_VERSION 30
#define LUNAR_MAX_CPUS 8
#define LUNAR_TID_MAP_MAX 65536
#define LUNAR_QOS_TTL_NS 3000000000ULL
#define LUNAR_STARTTIME_TICK_NS 10000000ULL /* procfs USER_HZ is 100 */

#define LUNAR_DSQ_P 0xCC000ULL
#define LUNAR_DSQ_E 0xCC001ULL

#define LUNAR_SLICE_MIN_NS 500000ULL
#define LUNAR_SLICE_DEFAULT_NS 2000000ULL
#define LUNAR_SLICE_MAX_NS 5000000ULL
#define LUNAR_TARGET_LAT_P_NS 4000000ULL
#define LUNAR_TARGET_LAT_E_NS 8000000ULL
#define LUNAR_VTIME_CLAMP_NS 20000000ULL
#define LUNAR_LAT_BONUS_MAX_NS 4000000ULL
#define LUNAR_CLUSTER_HYST_NS 20000000ULL
#define LUNAR_PREEMPT_COOLDOWN_NS 2000000ULL
#define LUNAR_PREEMPT_MIN_RUN_NS 1000000ULL
#define LUNAR_PREEMPT_CRIT_THRESH 600U
#define LUNAR_PREEMPT_CRIT_MARGIN 250U
#define LUNAR_UTIL_HIGH 410U
#define LUNAR_UTIL_LOW 154U
#define LUNAR_CRIT_HIGH 400U
#define LUNAR_CRIT_LOW 250U
#define LUNAR_WAIT_HIST_BINS 9

#define LUNAR_CFG_LOCAL_FAST (1U << 0)
#define LUNAR_CFG_GAME_ACTIVE (1U << 1)
#define LUNAR_CFG_COMPACT_IDLE (1U << 2)
#define LUNAR_CFG_GPU_POWER_SHIFT (1U << 3)

#define LUNAR_TASK_GAME (1U << 0)
#define LUNAR_TASK_CRITICAL (1U << 1)
#define LUNAR_TASK_DIRECT (1U << 2)
#define LUNAR_TASK_INTERACTIVE (1U << 3)

#define LUNAR_QOS_CRITICAL_GAME 1U

enum lunar_class {
    LUNAR_GENERAL = 0,
    LUNAR_GAME = 1,
    LUNAR_INTERACTIVE = 2,
    LUNAR_UTILITY = 3,
    LUNAR_BACKGROUND = 4,
    LUNAR_CRITICAL = 5,
    LUNAR_CLASS_COUNT = 6,
};

enum lunar_mode {
    LUNAR_GAMING = 0,
    LUNAR_BALANCED = 1,
    LUNAR_BATTERY = 2,
    LUNAR_GAMING_STRICT = 3,
};

struct claw_config {
    __u32 abi_version;
    __u32 cpu_count;
    __u64 online_mask;
    __u64 allowed_mask;
    __u64 p_mask;
    __u64 e_mask;
    __u64 active_p_mask;
    __u64 generation;
    __u32 mode;
    __u32 flags;
};

struct claw_task {
    __u64 vtime;
    __u64 runnable_at;
    __u64 running_since;
    __u64 last_stopped;
    __u64 last_cluster_move_ns;
    __u32 run_avg_ns;
    __u32 util_avg;
    __u16 wake_freq;
    __u16 waker_freq;
    __u16 lat_crit;
    __u16 inherited_crit;
    __u8 last_cpu;
    __u8 preferred_cluster;
    __u8 target_cpu;
    __u8 flags;
    __u32 wait_avg_ns;
};

struct claw_cpu_state {
    __u32 running;
    __u32 cur_tid;
    __u32 cur_lat_crit;
    __u32 woke_count;
    __u64 running_since;
    __u64 last_preempt_ns;
    __u64 vtime_local;
    __u64 pad[3];
} __attribute__((aligned(64)));

struct claw_qos_entry {
    __u32 qos_class;
    __u32 reserved;
    __u64 expires_ns;
    __u64 generation;
    __u64 starttime_ticks;
};

struct claw_stats {
    __u64 dispatches;
    __u64 direct_local_p;
    __u64 direct_local_e;
    __u64 dsq_enqueued_p;
    __u64 dsq_enqueued_e;
    __u64 global_enqueued;
    __u64 preempt_kicks;
    __u64 idle_kicks;
    __u64 running_starts;
    __u64 migrations;
    __u64 migration_p_to_p;
    __u64 migration_e_to_e;
    __u64 migration_p_to_e;
    __u64 migration_e_to_p;
    __u64 game_runs_p;
    __u64 game_runs_e;
    __u64 runtime_p_ns;
    __u64 runtime_e_ns;
    __u64 queue_wait_ns;
    __u64 errors;
};

struct claw_exit_report {
    __u32 exited;
    __s32 exit_kind;
    __s64 exit_code;
    char reason[64];
    char msg[64];
};

_Static_assert(sizeof(struct claw_config) == 64, "claw_config ABI v30 size");
_Static_assert(__builtin_offsetof(struct claw_config, active_p_mask) == 40, "claw_config active_p_mask offset");
_Static_assert(__builtin_offsetof(struct claw_config, generation) == 48, "claw_config generation offset");
_Static_assert(__builtin_offsetof(struct claw_config, mode) == 56, "claw_config mode offset");
_Static_assert(__builtin_offsetof(struct claw_config, flags) == 60, "claw_config flags offset");

_Static_assert(sizeof(struct claw_task) == 64, "claw_task ABI v30 size");
_Static_assert(__builtin_offsetof(struct claw_task, run_avg_ns) == 40, "claw_task run_avg_ns offset");
_Static_assert(__builtin_offsetof(struct claw_task, wait_avg_ns) == 60, "claw_task wait_avg_ns offset");

_Static_assert(sizeof(struct claw_cpu_state) == 64, "claw_cpu_state size");
_Static_assert(sizeof(struct claw_qos_entry) == 32, "claw_qos_entry size");
_Static_assert(sizeof(struct claw_stats) == 160, "claw_stats ABI v30 size");
_Static_assert(sizeof(struct claw_exit_report) == 144, "claw_exit_report size");

/* Pin critical v2 kfuncs for the validated target kernel. */
extern bool scx_bpf_dsq_move_to_local(u64 dsq_id) __ksym;
extern void scx_bpf_dsq_insert_vtime(struct task_struct *p, u64 dsq_id, u64 slice, u64 vtime, u64 enq_flags) __ksym;

#endif
