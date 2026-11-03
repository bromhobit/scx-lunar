# SCX-Lunar LAVD hybrid v2.1.0 — ABI v23

This tree was already an independent copy of `scx_lunar_xnu_v20` when work
began; its working sources matched v2.0. Changes are confined to this tree.
There is one sched_ext BPF program: LAVD-inspired policy runs inside Lunar.
No second scheduler, privileged load, attach, SSH, sudo or systemd action was
performed. The active Xess scheduler was not accessed or changed.

## Attribution and scope

Design references read on 2026-11-01:

* [scx_lavd main.bpf.c](https://github.com/sched-ext/scx/blob/main/scheds/rust/scx_lavd/src/bpf/main.bpf.c)
* [scx_lavd lat_cri.bpf.c](https://github.com/sched-ext/scx/blob/main/scheds/rust/scx_lavd/src/bpf/lat_cri.bpf.c)

Credit: Valve Corporation; Changwoo Min, Igalia; sched-ext/scx contributors.
The upstream files identify GPL-2.0 licensing. These are mutable `main` links,
not a claim of a pinned upstream revision. The implementation here is original:
no upstream GPL source was copied verbatim. The concepts adopted are behavioral
latency criticality, criticality-sensitive virtual deadlines, and task-sensitive
slices with service fairness. This is a deliberately narrower hybrid, not a
complete port or a claim of upstream-equivalent behavior.

## Observations and confidence

All times below are integer nanoseconds; divisions round down. EWMA is
`floor((7*old + sample)/8)`, implemented by quotient/remainder arithmetic.
The first task run or wait observation initializes its EWMA, even if zero.
Task wait is recorded at `running()` from the pending timestamp set at
`runnable()` or a still-runnable `stopping()`. It therefore includes requeues
and the optional direct-local path. Run duration is recorded at `stopping()`.
Run and wait samples are capped at 1 second; task counters saturate at 255.
Existing group blocked/pending/run estimators and lifetime keys are retained.
Group observations are independently capped at 1 second before arithmetic;
concurrent group observations are approximate, not a transactional snapshot.
Missing/evicted groups cannot qualify until all their counters are credible.

The wake sampler admits gaps in [8, 20] ms. An out-of-range gap clears wake
confidence immediately. Idle gaps over 50 ms retain the previous v2.0 debt
decay and clear confidence/deviation. Deviation is an EWMA of absolute gap
error against the prior period EWMA. A still-runnable stop clears wake
confidence: repeated short CPU-hog slices cannot build a periodic candidate.
This conservative rule also suppresses a legitimately preempted periodic task
until it establishes another sequence of sleeps.

The policy helper clears `score` and then requires:

* At least four wake, task-wait and task-run samples.
* A nonzero last-runnable timestamp, no reversed clock, age <=50 ms.
* Wake EWMA in [8,20] ms; deviation <=20% of the period.
* Nonzero run EWMA <=1 ms.
* At least four samples in each group estimator and blocked > pending + run.

The direct-local path uses previously completed observations when select_cpu
precedes runnable; it does not speculate about an unobserved current wake.
Cold tasks have their ordinary class slice and zero adaptive deadline boost.

## Exact score, deadline and slice

Let `R` be task run EWMA, `W` task wait EWMA, `P` wake-period EWMA,
`J` wake-deviation EWMA, and `B/GW/GR` capped group blocked/pending/run EWMAs.
Once the gates above pass:

```
shortness = floor((2,000,000 - R) * 512 / 2,000,000)
stability = 256 - floor(J * 1280 / P)
pressure  = floor(min(W, 2,000,000) * 128 / 2,000,000)
sleeping  = floor(B * 128 / max(1, B + GW + GR))
score     = floor((shortness + stability + pressure + sleeping)
                  * min(wake_samples, 8) / 8)
```

The score is bounded by 0..1024 without floating point, 128-bit products,
loops or libcalls. Gates bound every multiplicand; the largest group sum is
3 seconds. A score >=650 is eligible only in GAME, INTERACTIVE, or the existing
explicit CRITICAL queue. GENERAL, UTILITY and BACKGROUND receive no deadline
advance and no latency slice regardless of score. No score changes QoS or
creates a CRITICAL tag; Steam scope and identity checks stay authoritative.

`queue_deadline()` first computes the unchanged v2.0 task/group vtime maximum
with the existing class-frontier +/-20 ms clamps. Then:

```
adaptive = eligible ? floor(min(score,1024) * 500,000 / 1024) : 0
boost    = max(existing_explicit_critical_boost, adaptive)
deadline = max(0, task_group_vtime - boost)
```

The total advance is <=0.5 ms; explicit and adaptive boosts never add. The
result is passed to `scx_bpf_dsq_insert_vtime()` for both ordinary
exact/cluster/cross routes and three-slot group DSQs. Thus this changes actual
within-class task ordering. Different group slots still arbitrate by existing
charged service and age; the deadline cannot select a different group slot.
The advance is not written back to task or group vtime. Existing weighted
runtime, group interactivity charge and slot service accounting stay intact:
LAVD introduces no further service discount or accumulating credit. A group
with service debt retains that debt, less at most 0.5 ms for this insertion.
Saturation at zero may erase some/all of the advantage during initial startup.

Task slices:

| Queue and observation | Slice |
| --- | --- |
| Eligible GAME/INTERACTIVE/explicit CRITICAL | clamp(2*R, 0.5 ms, 1 ms) |
| Ordinary GAME or INTERACTIVE | 2 ms |
| Other explicit CRITICAL | 1 ms |
| GENERAL, UTILITY, BACKGROUND | 3 ms + min(R, 2 ms) |

All ordinary insertions use the chosen 0.5..5 ms slice, including group,
exact, cluster, cross, global fallback routing and optional local-fast inserts.
Exceptional missing-config/storage or fail-closed topology/affinity paths
retain the 2 ms kernel global fallback. Built-in global/local DSQs do not
support virtual deadline ordering here; they get the adaptive slice only.
Local-fast remains opt-in, cooldown/backlog gated, idle-only and P-only.

`lavd_task_policy()` and `queue_deadline()` are separate noinline verifier
frames. No preemption kicks or new idle-claim rules are introduced. Root WCEL,
warp and starvation selection are unchanged. The old `class_slice_ns()` now
serves only the unchanged root starvation grace, including its historical
6 ms GENERAL value; it is not a task insertion slice. GAME placement stays
P-first with the existing saturation gates; gaming-strict never gains an E
route. Edge stealing, hotplug, affinity and the Clutch three-slot registry are
unchanged.

## ABI and metrics

Package version: 2.1.0. Config ABI and object map marker: 23 / `lunar_abi_v23`.
The loader rejects v22 objects. Config and QoS entry layouts are unchanged.
Stats grow from 1048 to 1080 bytes; existing offsets are preserved:

| Appended u64 counter | Offset | Meaning |
| --- | ---: | --- |
| lavd_deadline_boosted | 1048 | Insertions where adaptive advance reduces the deadline beyond the existing explicit boost; excludes zero-vtime no-ops and direct/local/global inserts |
| lavd_slice_short | 1056 | Selected insertion slices <=1 ms, including ordinary explicit CRITICAL |
| lavd_slice_long | 1064 | Selected insertion slices >=3 ms |
| lavd_estimator_samples | 1072 | Completed task pending/wait observations used by the estimator, not merely score evaluations |

Rust monitoring prints all four counters. Task storage grows from 168 to 192
bytes: wait EWMA at 168, chosen slice at 176, wait/run counts at 184/188.
C assertions and Rust layout tests cover sizes and each appended offset.
These are selection/sample counters, not FPS or measured latency improvements.
The retained `periodic_candidates` now counts credible hybrid scores at normal
vtime insertion, not the removed BPF diagnostic score.

## Omissions and limitations

No upstream cpdom management, power control, frequency/capacity-normalized
utilization or performance-criticality metrics, futex/lock tracking,
waker/wakee criticality propagation, IRQ priority boosts, preemption policy,
global oversubscription slice calculation or upstream greedy-penalty formula
is imported. Existing Lunar topology/Clutch/Edge rules own those decisions.
Periods outside 8..20 ms are intentionally not recognized. Group-heavy mixed
workloads can suppress a short periodic member. The direct-local fast path
can use a previous wake's history. These choices favor bounded integration
and reduced verifier complexity over full LAVD coverage.

## Validation

Local checks and their output are recorded in `validation/`:

```
make -B OUT=build-xess VMLINUX_H=../target-xess/vmlinux.h bpf
cargo fmt --check
cargo test --offline
python3 -m unittest discover -s tools -p 'test_*.py'
cargo build --release --offline
```

Rust: 112 tests (105 prior + 7 hybrid tests). Python: 9 tests (7 prior + 2 new).
The hybrid cases cover 60 Hz short sleepers, CPU hogs, jitter, missing/stale
samples, zero/extreme values, QoS restrictions, P placement and bounded debt.
Existing root starvation, registry, Edge, Steam and hotplug tests remain.
The new Python host test compiles and executes the actual C policy/deadline
helpers with kernel stubs under UBSan, including the same golden vector as
Rust: score 792, 1 ms slice, deadline 9,613,282 from vtime 10,000,000.
The second test checks actual vtime insertions consume the chosen slice.

BPF compilation and object inspection are not verifier acceptance. No target
privileged load/attach was attempted. Verifier state counts, runtime behavior,
latency effects and FPS remain unmeasured; acceptance requires a separate
privileged Xess check. Inherited v2.0 reports do not apply to this object.
