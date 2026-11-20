#!/usr/bin/env python3
"""Host C (UBSan) verification suite for scx_lunar v3 BPF policy helpers."""

from __future__ import annotations

import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
TYPES_H = ROOT / "bpf" / "claw_types.h"
BPF_C = ROOT / "bpf" / "scx_claw.bpf.c"


def extract_c_block(text: str, start_marker: str, end_marker: str) -> str:
    start = text.index(start_marker)
    end = text.index(end_marker, start)
    return text[start:end]


def build_c_harness_source() -> str:
    types_src = TYPES_H.read_text(encoding="utf-8")
    bpf_src = BPF_C.read_text(encoding="utf-8")

    # Extract pure C definitions/structs from claw_types.h (skip kernel/bpf includes & kfunc externs).
    types_body = extract_c_block(
        types_src,
        "#define LUNAR_ABI_VERSION",
        "struct claw_qos_entry {",
    )

    helpers_src = extract_c_block(
        bpf_src,
        "static __always_inline __u64 min_u64",
        "static __always_inline __u64 ewma_7_1",
    )
    policy_src = extract_c_block(
        bpf_src,
        "static __always_inline void compute_lat_crit",
        "static __always_inline __u64 clamp_task_vtime",
    )
    # Remove BPF noinline attribute if undesired or keep it clean for standard C11.
    policy_src = re.sub(r"__attribute__\(\(noinline\)\)\s*", "", policy_src)

    return f"""
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef int32_t __s32;
typedef uint64_t __u64;
typedef int64_t __s64;

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

{types_body}

static __s32 mock_p_queued = 0;
static __s32 mock_e_queued = 0;
static struct claw_cpu_state mock_cpu_state[LUNAR_MAX_CPUS];

static __s32 scx_bpf_dsq_nr_queued(__u64 dsq) {{
    if (dsq == LUNAR_DSQ_P)
        return mock_p_queued;
    if (dsq == LUNAR_DSQ_E)
        return mock_e_queued;
    return 0;
}}

static struct claw_cpu_state *claw_cpu_get(__u32 cpu) {{
    return cpu < LUNAR_MAX_CPUS ? &mock_cpu_state[cpu] : 0;
}}

{helpers_src}
{policy_src}

static void reset_dsq(void) {{
    mock_p_queued = 0;
    mock_e_queued = 0;
    memset(mock_cpu_state, 0, sizeof(mock_cpu_state));
}}

static void set_cluster_running(__u64 mask, __u32 running) {{
    for (__u32 cpu = 0; cpu < LUNAR_MAX_CPUS; cpu++) {{
        if (mask & (1ULL << cpu))
            mock_cpu_state[cpu].running = running;
    }}
}}

static struct claw_config default_cfg(__u32 mode, __u32 flags, __u64 active_p_mask) {{
    struct claw_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.abi_version = LUNAR_ABI_VERSION;
    cfg.cpu_count = 8;
    cfg.online_mask = 0xff;
    cfg.allowed_mask = 0xff;
    cfg.p_mask = 0x0f;
    cfg.e_mask = 0xf0;
    cfg.active_p_mask = active_p_mask;
    cfg.mode = mode;
    cfg.flags = flags;
    return cfg;
}}

static void test_compute_lat_crit(void) {{
    struct claw_task s;
    memset(&s, 0, sizeof(s));
    s.wake_freq = 200;
    s.waker_freq = 100;
    s.run_avg_ns = 4000000U;
    compute_lat_crit(&s);
    assert(s.lat_crit == 150);
    assert(s.inherited_crit == 0);

    // Wakeup inheritance lifts lat_crit once and consumes inherited_crit.
    s.inherited_crit = 600;
    compute_lat_crit(&s);
    assert(s.lat_crit == 600);
    assert(s.inherited_crit == 0);
    compute_lat_crit(&s);
    assert(s.lat_crit == 150);

    // Game tasks receive +256 clamped at 1024.
    s.flags = LUNAR_TASK_GAME;
    compute_lat_crit(&s);
    assert(s.lat_crit == 406);

    s.inherited_crit = 900;
    compute_lat_crit(&s);
    assert(s.lat_crit == 1024);

    // Critical tasks always saturate at 1024.
    memset(&s, 0, sizeof(s));
    s.flags = LUNAR_TASK_CRITICAL;
    compute_lat_crit(&s);
    assert(s.lat_crit == 1024);

    // High wake frequency + short bursts saturate cleanly without overflow.
    memset(&s, 0, sizeof(s));
    s.wake_freq = 1024;
    s.waker_freq = 1024;
    s.run_avg_ns = 100000U;
    compute_lat_crit(&s);
    assert(s.lat_crit == 1024);
}}

static void test_pick_cluster_modes_and_hysteresis(void) {{
    reset_dsq();
    struct claw_task s;
    __u64 now = 1000000000ULL;

    // Affinity restriction forces available cluster.
    struct claw_config cfg = default_cfg(LUNAR_GAMING, 0, 0x0f);
    memset(&s, 0, sizeof(s));
    s.preferred_cluster = 0;
    assert(pick_cluster(&cfg, &s, 0x00, 0xf0, now) == 1);
    assert(pick_cluster(&cfg, &s, 0x0f, 0x00, now) == 0);

    // Game tasks default to P in Gaming mode.
    memset(&s, 0, sizeof(s));
    s.flags = LUNAR_TASK_GAME;
    s.preferred_cluster = 1;
    s.lat_crit = 300;
    assert(pick_cluster(&cfg, &s, 0x0f, 0xf0, now) == 0);

    // Battery mode pushes low-util low-crit game helper threads to E.
    cfg = default_cfg(LUNAR_BATTERY, LUNAR_CFG_GAME_ACTIVE, 0x0f);
    memset(&s, 0, sizeof(s));
    s.flags = LUNAR_TASK_GAME;
    s.preferred_cluster = 1;
    s.lat_crit = 500;
    s.util_avg = 300;
    assert(pick_cluster(&cfg, &s, 0x0f, 0xf0, now) == 1);
    s.lat_crit = 700;
    assert(pick_cluster(&cfg, &s, 0x0f, 0xf0, now) == 0);

    // GPU power-shift allows background/low-crit game threads onto E.
    cfg = default_cfg(LUNAR_GAMING, LUNAR_CFG_GAME_ACTIVE | LUNAR_CFG_GPU_POWER_SHIFT, 0x07);
    memset(&s, 0, sizeof(s));
    s.flags = LUNAR_TASK_GAME;
    s.preferred_cluster = 1;
    s.lat_crit = 449;
    s.util_avg = 255;
    assert(pick_cluster(&cfg, &s, 0x0f, 0xf0, now) == 1);
    s.util_avg = 256;
    s.last_cluster_move_ns = 0;
    assert(pick_cluster(&cfg, &s, 0x0f, 0xf0, now) == 0);

    // Compact idle raises bar for P promotion when no game is active.
    cfg = default_cfg(LUNAR_BALANCED, LUNAR_CFG_COMPACT_IDLE, 0x03);
    memset(&s, 0, sizeof(s));
    s.preferred_cluster = 1;
    s.lat_crit = 649;
    s.util_avg = 599;
    assert(pick_cluster(&cfg, &s, 0x0f, 0xf0, now) == 1);
    s.lat_crit = 650;
    s.last_cluster_move_ns = 0;
    assert(pick_cluster(&cfg, &s, 0x0f, 0xf0, now) == 0);

    // 20ms cluster hysteresis holds E->P for lat_crit < 800, lifts after 20ms or high crit.
    cfg = default_cfg(LUNAR_BALANCED, 0, 0x0f);
    memset(&s, 0, sizeof(s));
    s.preferred_cluster = 1;
    s.last_cluster_move_ns = now - 5000000ULL;
    s.lat_crit = 500;
    assert(pick_cluster(&cfg, &s, 0x0f, 0xf0, now) == 1);
    assert(pick_cluster(&cfg, &s, 0x0f, 0xf0, now + LUNAR_CLUSTER_HYST_NS) == 0);

    s.preferred_cluster = 1;
    s.last_cluster_move_ns = now;
    s.lat_crit = 800;
    assert(pick_cluster(&cfg, &s, 0x0f, 0xf0, now + 1000000ULL) == 0);

    // Gaming-strict game threads bypass hysteresis and never spill to E.
    cfg = default_cfg(LUNAR_GAMING_STRICT, LUNAR_CFG_GAME_ACTIVE, 0x0f);
    memset(&s, 0, sizeof(s));
    s.flags = LUNAR_TASK_GAME;
    s.preferred_cluster = 1;
    s.last_cluster_move_ns = now;
    s.lat_crit = 300;
    mock_p_queued = 10;
    mock_e_queued = 0;
    assert(pick_cluster(&cfg, &s, 0x0f, 0xf0, now + 1000000ULL) == 0);

    // Unset GENERAL starts E-first, Schmitt-trigger holds promoted P tasks in deadband,
    // and long run_avg_ns promotes heavy compute threads from E to P.
    reset_dsq();
    cfg = default_cfg(LUNAR_BALANCED, 0, 0x0f);
    memset(&s, 0, sizeof(s));
    s.preferred_cluster = 2;
    s.lat_crit = 300;
    s.util_avg = 250;
    assert(pick_cluster(&cfg, &s, 0x0f, 0xf0, now) == 1);

    memset(&s, 0, sizeof(s));
    s.preferred_cluster = 0;
    s.lat_crit = 300;
    s.util_avg = 250;
    assert(pick_cluster(&cfg, &s, 0x0f, 0xf0, now) == 0);

    s.lat_crit = 100;
    s.util_avg = 100;
    s.run_avg_ns = 500000U;
    s.last_cluster_move_ns = 0;
    assert(pick_cluster(&cfg, &s, 0x0f, 0xf0, now) == 1);

    s.run_avg_ns = 3500000U;
    s.last_cluster_move_ns = 0;
    assert(pick_cluster(&cfg, &s, 0x0f, 0xf0, now) == 0);

    // System interactive groups stay P-preferred.
    memset(&s, 0, sizeof(s));
    s.flags = LUNAR_TASK_INTERACTIVE;
    s.preferred_cluster = 1;
    s.lat_crit = 200;
    s.util_avg = 100;
    assert(pick_cluster(&cfg, &s, 0x0f, 0xf0, now) == 0);

    // Bidirectional DSQ overflow when one DSQ is idle and the other builds backlog.
    cfg = default_cfg(LUNAR_BALANCED, 0, 0x0f);
    memset(&s, 0, sizeof(s));
    s.preferred_cluster = 1;
    s.lat_crit = 100;
    s.util_avg = 50;
    mock_e_queued = 2;
    mock_p_queued = 0;
    assert(pick_cluster(&cfg, &s, 0x0f, 0xf0, now) == 0);

    memset(&s, 0, sizeof(s));
    s.preferred_cluster = 0;
    s.lat_crit = 500;
    s.util_avg = 500;
    mock_p_queued = 4;
    mock_e_queued = 0;
    assert(pick_cluster(&cfg, &s, 0x0f, 0xf0, now) == 1);

    // P-saturation without DSQ backlog does not prematurely evict P-preferred tasks;
    // with p_queued >= 1 it spills GAME & heavy GENERAL threads onto E without
    // locking preferred_cluster away from P.
    reset_dsq();
    cfg = default_cfg(LUNAR_GAMING, LUNAR_CFG_GAME_ACTIVE, 0x0f);
    set_cluster_running(0x0f, 1);
    memset(&s, 0, sizeof(s));
    s.flags = LUNAR_TASK_GAME;
    s.lat_crit = 700;
    s.util_avg = 600;
    assert(pick_cluster(&cfg, &s, 0x0f, 0xf0, now) == 0);

    mock_p_queued = 1;
    assert(pick_cluster(&cfg, &s, 0x0f, 0xf0, now) == 1);
    assert(s.preferred_cluster == 0);

    memset(&s, 0, sizeof(s));
    s.lat_crit = 100;
    s.util_avg = 900;
    assert(pick_cluster(&cfg, &s, 0x0f, 0xf0, now) == 1);
    assert(s.preferred_cluster == 0);

    // Critical tasks remain pinned to P even when P is saturated.
    memset(&s, 0, sizeof(s));
    s.flags = LUNAR_TASK_CRITICAL;
    s.lat_crit = 1024;
    assert(pick_cluster(&cfg, &s, 0x0f, 0xf0, now) == 0);

    // E-saturation with e_queued >= 1 overflows GENERAL onto free P-cores in non-battery mode.
    reset_dsq();
    cfg = default_cfg(LUNAR_GAMING, 0, 0x0f);
    set_cluster_running(0xf0, 1);
    mock_e_queued = 1;
    memset(&s, 0, sizeof(s));
    s.lat_crit = 100;
    s.util_avg = 100;
    assert(pick_cluster(&cfg, &s, 0x0f, 0xf0, now) == 0);
    reset_dsq();
}}

static void test_compute_slice_and_effective_p(void) {{
    reset_dsq();
    struct claw_task s;
    memset(&s, 0, sizeof(s));

    // P-cluster slice scaling and [0.5ms, 5ms] clamps.
    assert(compute_slice_ns(&s, 0) == 4000000ULL);
    mock_p_queued = 3;
    assert(compute_slice_ns(&s, 0) == 1000000ULL);
    mock_p_queued = 20;
    assert(compute_slice_ns(&s, 0) == LUNAR_SLICE_MIN_NS);

    // E-cluster cap at LUNAR_SLICE_MAX_NS (5ms instead of 8ms).
    mock_e_queued = 0;
    assert(compute_slice_ns(&s, 1) == LUNAR_SLICE_MAX_NS);
    mock_e_queued = 3;
    assert(compute_slice_ns(&s, 1) == 2000000ULL);

    // Short-burst high-crit clamping at 2 * run_avg_ns.
    reset_dsq();
    s.lat_crit = 600;
    s.run_avg_ns = 400000U;
    assert(compute_slice_ns(&s, 0) == 800000ULL);
    s.run_avg_ns = 100000U;
    assert(compute_slice_ns(&s, 0) == LUNAR_SLICE_MIN_NS);
    s.lat_crit = 599;
    assert(compute_slice_ns(&s, 0) == 4000000ULL);

    // Effective P-core candidates honor compaction/power-shift safely.
    struct claw_config cfg = default_cfg(LUNAR_GAMING, LUNAR_CFG_COMPACT_IDLE, 0x03);
    memset(&s, 0, sizeof(s));
    assert(effective_p_candidates(&cfg, &s, 0x0f) == 0x03);
    assert(effective_p_candidates(&cfg, &s, 0x08) == 0x08); // no zero-mask starvation
    s.flags = LUNAR_TASK_CRITICAL;
    assert(effective_p_candidates(&cfg, &s, 0x0f) == 0x0f);
}}

static void test_offset_candidate_selection(void) {{
    // Empty mask returns LUNAR_MAX_CPUS regardless of start
    assert(pick_first_candidate_from_offset(0x00, 0) == LUNAR_MAX_CPUS);
    assert(pick_first_candidate_from_offset(0x00, 3) == LUNAR_MAX_CPUS);

    // Full P-mask 0x0f (CPUs 0,1,2,3): offset yields circular next core without bias
    assert(pick_first_candidate_from_offset(0x0f, 0) == 0);
    assert(pick_first_candidate_from_offset(0x0f, 1) == 1);
    assert(pick_first_candidate_from_offset(0x0f, 2) == 2);
    assert(pick_first_candidate_from_offset(0x0f, 3) == 3);

    // Wraparound within mask: start at 4 with mask 0x0f wraps around to 0
    assert(pick_first_candidate_from_offset(0x0f, 4) == 0);

    // With CPU 0 busy (mask 0x0e = CPUs 1,2,3): starts cleanly at next candidate
    assert(pick_first_candidate_from_offset(0x0e, 0) == 1);
    assert(pick_first_candidate_from_offset(0x0e, 2) == 2);
    assert(pick_first_candidate_from_offset(0x0e, 3) == 3);
    assert(pick_first_candidate_from_offset(0x0e, 4) == 1);

    // E-mask 0xf0 (CPUs 4,5,6,7): round-robin start
    assert(pick_first_candidate_from_offset(0xf0, 4) == 4);
    assert(pick_first_candidate_from_offset(0xf0, 5) == 5);
    assert(pick_first_candidate_from_offset(0xf0, 6) == 6);
    assert(pick_first_candidate_from_offset(0xf0, 7) == 7);
    assert(pick_first_candidate_from_offset(0xf0, 0) == 4);

    // Single core mask
    assert(pick_first_candidate_from_offset(0x04, 0) == 2);
    assert(pick_first_candidate_from_offset(0x04, 2) == 2);
    assert(pick_first_candidate_from_offset(0x04, 5) == 2);

    // first_cpu_in_mask is offset 0
    assert(first_cpu_in_mask(0x0f) == 0);
    assert(first_cpu_in_mask(0x0e) == 1);
    assert(first_cpu_in_mask(0xf0) == 4);
    assert(first_cpu_in_mask(0x00) == LUNAR_MAX_CPUS);
}}

int main(void) {{
    test_compute_lat_crit();
    test_pick_cluster_modes_and_hysteresis();
    test_compute_slice_and_effective_p();
    test_offset_candidate_selection();
    puts("lunar3_policy_c_ubsan_ok");
    return 0;
}}
"""


class Lunar3PolicyTests(unittest.TestCase):
    def test_bpf_policy_helpers_under_ubsan(self) -> None:
        src = build_c_harness_source()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = pathlib.Path(tmpdir)
            c_file = tmp / "policy_test.c"
            bin_file = tmp / "policy_test"
            c_file.write_text(src, encoding="utf-8")

            compile_cmd = [
                "clang",
                "-std=c11",
                "-Wall",
                "-Werror",
                "-fsanitize=undefined",
                "-fno-sanitize-recover=all",
                str(c_file),
                "-o",
                str(bin_file),
            ]
            comp = subprocess.run(compile_cmd, capture_output=True, text=True, check=False)
            self.assertEqual(
                comp.returncode,
                0,
                f"clang failed:\nstdout={comp.stdout}\nstderr={comp.stderr}",
            )

            run = subprocess.run([str(bin_file)], capture_output=True, text=True, check=False)
            self.assertEqual(
                run.returncode,
                0,
                f"policy binary failed:\nstdout={run.stdout}\nstderr={run.stderr}",
            )
            self.assertIn("lunar3_policy_c_ubsan_ok", run.stdout)


if __name__ == "__main__":
    unittest.main()
