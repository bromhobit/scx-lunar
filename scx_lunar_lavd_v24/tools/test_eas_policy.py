"""Host execution of the actual C preference, plus integration invariants."""
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class EasPolicyTests(unittest.TestCase):
    def test_actual_c_preference_boundaries(self):
        header = (ROOT / 'bpf/claw_types.h').read_text()
        source = (ROOT / 'bpf/scx_claw.bpf.c').read_text()
        definitions = '\n'.join(re.findall(r'^#define LUNAR_.*$', header, re.M))
        definitions += '\n' + re.search(r'enum lunar_class .*?;', header).group()
        for name in ['claw_config', 'claw_task']:
            definitions += '\n' + re.search(r'struct ' + name + r' \{.*?\};', header, re.S).group()
        start = source.index('static __attribute__((noinline)) bool prefer_performance_cluster')
        end = source.index('static __always_inline bool cluster_saturated', start)
        program = '''
#include <stdint.h>
#include <stdbool.h>
#include <assert.h>
typedef uint64_t __u64;
typedef uint32_t __u32;
''' + definitions + source[start:end] + '''
int main(void) {
    struct claw_config cfg = {.reserved = LUNAR_LOCAL_FAST_FLAG};
    struct claw_task s = {.run_samples=4, .samples=4, .run_ewma=100000,
        .wake_ewma=2000000, .wait_ewma=749999};
    assert(!prefer_performance_cluster(&cfg, &s, LUNAR_INTERACTIVE));
    assert(prefer_performance_cluster(&cfg, 0, LUNAR_INTERACTIVE));
    for (__u32 cls = 0; cls < LUNAR_CLASS_COUNT; cls++) {
        if (cls != LUNAR_INTERACTIVE)
            assert(prefer_performance_cluster(&cfg, &s, cls) ==
                   (cls == LUNAR_CRITICAL || cls == LUNAR_GAME));
    }
    cfg.reserved |= LUNAR_GAME_ACTIVE_FLAG;
    assert(prefer_performance_cluster(&cfg, &s, LUNAR_INTERACTIVE));
    cfg.reserved &= ~LUNAR_GAME_ACTIVE_FLAG;
    s.run_samples=3; assert(prefer_performance_cluster(&cfg, &s, LUNAR_INTERACTIVE));
    s.run_samples=4; s.samples=3; assert(prefer_performance_cluster(&cfg, &s, LUNAR_INTERACTIVE));
    s.samples=4; s.wait_ewma=750000; assert(prefer_performance_cluster(&cfg, &s, LUNAR_INTERACTIVE));
    s.wait_ewma=0; s.wake_ewma=1999999; assert(prefer_performance_cluster(&cfg, &s, LUNAR_INTERACTIVE));
    s.wake_ewma=2000000; s.run_ewma=500000; assert(prefer_performance_cluster(&cfg, &s, LUNAR_INTERACTIVE));
    s.run_ewma=499999; assert(!prefer_performance_cluster(&cfg, &s, LUNAR_INTERACTIVE));
    s.run_ewma=0; assert(prefer_performance_cluster(&cfg, &s, LUNAR_INTERACTIVE));
    s.run_ewma=UINT64_MAX; s.wake_ewma=UINT64_MAX;
    assert(prefer_performance_cluster(&cfg, &s, LUNAR_INTERACTIVE));
    s.run_ewma=UINT64_MAX/4;
    assert(!prefer_performance_cluster(&cfg, &s, LUNAR_INTERACTIVE));
    s.run_ewma++;
    assert(prefer_performance_cluster(&cfg, &s, LUNAR_INTERACTIVE));
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            c = pathlib.Path(tmp) / 'eas.c'
            exe = pathlib.Path(tmp) / 'eas'
            c.write_text(program)
            subprocess.run(['clang', '-std=gnu11', '-O2', '-Wall', '-Werror',
                            '-fsanitize=undefined', str(c), '-o', str(exe)], check=True)
            subprocess.run([str(exe)], check=True)

    def test_callbacks_share_policy_and_preserve_game_rules(self):
        source = (ROOT / 'bpf/scx_claw.bpf.c').read_text()
        self.assertEqual(source.count('prefer_performance_cluster(cfg, s, critical ? LUNAR_CRITICAL : cls)'), 2)
        self.assertEqual(source.count('(cls == LUNAR_INTERACTIVE && !prefer_p) || cfg->mode'), 2)
        self.assertEqual(source.count('cfg->mode == LUNAR_BATTERY && !critical && cls == LUNAR_GAME'), 2)
        self.assertIn('if (pset && eset && !(cls == LUNAR_INTERACTIVE && !prefer_p))', source)
        self.assertIn('return all_running && depth >= count;', source)
        # No new affinity setter: placement queues alone change where tasks run.
        for path in [ROOT / 'src/main.rs', ROOT / 'src/steam.rs', ROOT / 'bpf/scx_claw.bpf.c']:
            text = path.read_text()
            self.assertNotRegex(text, r'\b(?:sched_setaffinity|set_cpus_allowed_ptr|bpf_set_task_cpu)\s*\(')
        main = (ROOT / 'src/main.rs').read_text()
        initial = main.index('if initial_scope.is_empty()')
        attach = main.index('let link = unsafe { bpf_map__attach_struct_ops(ops) }')
        self.assertLess(initial, attach)
        self.assertIn('game_activity.reconcile(', main)
        self.assertIn('LUNAR_ABI_VERSION: u32 = 25', main)
        self.assertIn('lunar_abi_v25 SEC', source)


if __name__ == '__main__':
    unittest.main()
