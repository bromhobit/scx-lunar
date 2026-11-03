"""Execute the actual C policy with host stubs; this is NOT BPF verification."""
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class LavdPolicyTests(unittest.TestCase):
    def test_actual_c_policy_and_deadline_vectors(self):
        header = (ROOT / 'bpf/claw_types.h').read_text()
        source = (ROOT / 'bpf/scx_claw.bpf.c').read_text()
        definitions = '\n'.join(re.findall(r'^#define LUNAR_.*$', header, re.M))
        definitions += '\n' + re.search(r'enum lunar_class .*?;', header).group()
        definitions += '\n' + re.search(r'enum lunar_route_tag .*?;', header).group()
        for name in ['claw_task', 'claw_group_sched', 'claw_stats']:
            definitions += '\n' + re.search(r'struct ' + name + r' \{.*?\};', header, re.S).group()
        start = source.index('static __attribute__((noinline)) __u64 lavd_task_policy')
        end = source.index('static __always_inline bool choose_idle', start)
        admission = source[source.index('static __attribute__((noinline)) __u64 queue_admission_dsq'):source.index('/* Isolate class accounting')]
        program = r'''
#include <stdint.h>
#include <stdbool.h>
#include <assert.h>
typedef uint64_t __u64;
typedef uint32_t __u32;
''' + definitions + r'''
static __u64 now = 250000006, frontier = 10000000;
static int class_vtime;
static struct claw_stats counters;
static __u64 min_u64(__u64 a, __u64 b) { return a < b ? a : b; }
static __u64 max_u64(__u64 a, __u64 b) { return a > b ? a : b; }
static __u64 bpf_ktime_get_ns(void) { return now; }
static struct claw_stats *claw_stats_get(void) { return &counters; }
static __u64 *bpf_map_lookup_elem(void *map, void *key) { (void)map; (void)key; return &frontier; }
static bool is_critical_game(struct claw_task *s) { return s && s->qos_class == LUNAR_GAME && s->critical_tag; }
''' + source[start:end] + r'''
#define SCX_DSQ_GLOBAL UINT64_MAX
typedef __u64 u64;
struct task_struct { int unused; };
static struct claw_group_sched *test_group;
static __u32 test_slot;
static __u64 inserted_dsq, inserted_slice, inserted_deadline, inserted_flags;
static unsigned sequence, selected_at, inserted_at;
static __u64 dsq_for_class(__u32 q, __u32 route) { return 100 + q * 32 + route; }
static __u64 group_slot_dsq(__u32 slot) { return 1000 + slot; }
static __u32 group_slot_for_task(struct task_struct *p, struct claw_task *s) {
    (void)p; (void)s; selected_at = ++sequence; return test_slot;
}
static struct claw_group_sched *group_lookup(struct task_struct *p, __u32 q, bool create) {
    (void)p; (void)q; (void)create; return test_group;
}
static void scx_bpf_dsq_insert_vtime(struct task_struct *p, __u64 dsq,
        __u64 slice, __u64 deadline, __u64 flags) {
    (void)p; inserted_at = ++sequence; inserted_dsq = dsq;
    inserted_slice = slice; inserted_deadline = deadline; inserted_flags = flags;
}
static void scx_bpf_dsq_insert(struct task_struct *p, __u64 dsq, __u64 slice, __u64 flags) {
    scx_bpf_dsq_insert_vtime(p, dsq, slice, 0, flags);
}
''' + admission + r'''
int main(void) {
    struct claw_task s = {.qos_class=LUNAR_GAME, .samples=15,
        .wait_samples=16, .run_samples=16, .last_runnable=250000006,
        .wake_ewma=16666667, .run_ewma=500000, .wait_ewma=500000,
        .vtime=10000000};
    struct claw_group_sched g = {.blocked_samples=16, .wait_samples=16,
        .cpu_samples=16, .blocked_ewma_ns=15000000, .wait_ewma_ns=500000,
        .cpu_ewma_ns=500000, .vtime=10000000};
    assert(lavd_task_policy(&s, LUNAR_GAME, &g) == 1000000);
    assert(s.score == 792 && s.task_slice == 1000000);
    assert(queue_deadline(&s, LUNAR_GAME, &g) == 9613282);
    assert(counters.lavd_deadline_boosted == 1);
    assert(counters.lavd_slice_short == 1);
    assert(s.vtime == 10000000 && g.vtime == 10000000);
    // Group debt wins before the bounded deadline advance.
    g.vtime = 12000000;
    assert(queue_deadline(&s, LUNAR_GAME, &g) == 11613282);
    // Explicit and automatic boosts do not stack.
    s.critical_tag = 1;
    assert(queue_deadline(&s, LUNAR_CRITICAL, &g) == 11500000);
    s.critical_tag = 0;
    for (__u32 q = 0; q < LUNAR_CLASS_COUNT; q++) {
        for (__u32 i = 0; i < 4; i++) {
            const __u64 runs[] = {0, 1, 1000000, UINT64_MAX};
            s.run_ewma = runs[i]; s.wait_ewma = UINT64_MAX;
            g.blocked_ewma_ns = UINT64_MAX;
            __u64 slice = lavd_task_policy(&s, q, &g);
            assert(slice >= 500000 && slice <= 5000000 && s.score <= 1024);
            if (q == 0 || q == 3 || q == 4) {
                assert(slice >= 3000000);
                assert(queue_deadline(&s, q, &g) == 12000000);
            }
        }
    }
    s.run_ewma = 500000; s.wake_dev_ewma = s.wake_ewma / 4;
    assert(lavd_task_policy(&s, LUNAR_GAME, &g) == 2000000 && !s.score);
    s.wake_dev_ewma = 0;
    assert(lavd_task_policy(&s, LUNAR_GAME, 0) == 2000000 && !s.score);
    g.blocked_samples = 3;
    assert(lavd_task_policy(&s, LUNAR_GAME, &g) == 2000000 && !s.score);
    g.blocked_samples = 16; s.samples = 0;
    assert(lavd_task_policy(&s, LUNAR_GAME, &g) == 2000000 && !s.score);
    s.samples = 15; now += LUNAR_IDLE_DECAY_NS + 1;
    assert(lavd_task_policy(&s, LUNAR_GAME, &g) == 2000000 && !s.score);
    // Execute actual admission + terminal insertion C, including slot failure,
    // exact/cluster/cross queues and affinity-safe global fallback.
    now = 250000006; s.last_runnable = now;
    s.queue_class = LUNAR_GAME; s.routed_cluster = 0; s.routed_queue = 0;
    s.route_tag = LUNAR_ROUTE_CLUSTER; s.wait_ewma = 500000;
    g.blocked_ewma_ns = 15000000; g.vtime = 10000000;
    test_group = &g; test_slot = 1;
    struct task_struct task = {0};
    __u64 dsq = queue_admission_dsq(&task, &s);
    queue_insert_policy(&task, &s, dsq, 42);
    assert(inserted_dsq == group_slot_dsq(1) && selected_at < inserted_at);
    assert(inserted_slice == 1000000 && inserted_deadline == 9613282);
    assert(inserted_flags == 42 && counters.group_slot_enqueued == 1);
    test_slot = LUNAR_GROUP_SLOT_COUNT;
    dsq = queue_admission_dsq(&task, &s);
    queue_insert_policy(&task, &s, dsq, 43);
    assert(inserted_dsq == dsq_for_class(LUNAR_GAME, 0));
    assert(inserted_slice == 1000000 && inserted_deadline == 9613282);
    for (__u32 route = 1; route <= LUNAR_ROUTE_E_CROSS; route++) {
        s.routed_queue = route;
        dsq = queue_admission_dsq(&task, &s);
        queue_insert_policy(&task, &s, dsq, 44);
        assert(inserted_dsq == dsq_for_class(LUNAR_GAME, route));
        assert(inserted_slice == 1000000 && inserted_deadline == 9613282);
    }
    queue_insert_policy(&task, &s, SCX_DSQ_GLOBAL, 45);
    assert(inserted_dsq == SCX_DSQ_GLOBAL && inserted_slice == 1000000);
    assert(inserted_flags == 45 && inserted_deadline == 0);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            c = pathlib.Path(tmp) / 'policy.c'
            exe = pathlib.Path(tmp) / 'policy'
            c.write_text(program)
            subprocess.run(['clang', '-std=gnu11', '-O2', '-Wall', '-Werror',
                            '-fsanitize=undefined', str(c), '-o', str(exe)], check=True)
            subprocess.run([str(exe)], check=True, capture_output=True, text=True)

    def test_normal_vtime_inserts_use_selected_slice(self):
        source = (ROOT / 'bpf/scx_claw.bpf.c').read_text()
        inserts = re.findall(r'scx_bpf_dsq_insert_vtime\(.*?;', source)
        self.assertEqual(len(inserts), 1)  # shared by group slot and exact/cluster/cross
        for insert in inserts:
            self.assertIn('s->task_slice, deadline, enq_flags', insert)
        self.assertIn('scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, slice, 0)', source)
        self.assertIn('scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, slice, enq_flags)', source)


if __name__ == '__main__':
    unittest.main()
