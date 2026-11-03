# SCX-Lunar LAVD hybrid v2.1.0 (ABI v23)

This independent v2.0-derived tree integrates active task deadline and slice
policy into the single Lunar BPF scheduler. See [LAVD_HYBRID.md](LAVD_HYBRID.md)
for the exact formulas, restrictions, attribution, validation and omissions.
No target load/attach or FPS measurement has been performed for v2.1.

The remaining README and other inherited reports below describe historical
versions; their verifier results and diagnostic-only sampler descriptions do
not establish v2.1 behavior or acceptance.

---

# SCX-Lunar Clutch/Edge v1.8.0 XNU behavioral port

This is a manually activated `sched_ext` prototype for the validated MSI Claw 8 AI+ A2VM profile. It extends v0.8 with explicit, optional critical GAME tags, safer periodic-candidate handling, and opt-in bounded local dispatch to the previous idle P CPU for ordinary GAME threads. The default has no critical tags. Wake periodicity remains diagnostic; it does not promote tasks, change their queue/vtime priority, or grant CRITICAL class priority. Nothing here changes task affinity or cpusets.

## Build and validation

```sh
make -B OUT=build-xess VMLINUX_H=../target-xess/vmlinux.h bpf
make all
cargo fmt --check
cargo test --offline
python3 -m unittest discover -s tools -p 'test_*.py'
```

`lunarctl verify build-xess/scx_lunar.bpf.o` performs verifier load validation without attaching. It requires suitable BPF privileges. Compile success is not verifier acceptance. Activation is explicit and refuses to replace an active/unknown sched_ext scheduler. No service or autostart is provided.

## Critical GAME tags

Activation defaults to tagging all members of the selected Steam scope as ordinary GAME QoS, consistent with v0.8. Critical treatment is opt-in with repeatable or comma-separated `--critical-tid TID` values:

```sh
lunarctl activate build-xess/scx_lunar.bpf.o --mode gaming-strict \
  --game-app-id 1407200 --critical-tid 12345 --local-fast-path --recover-hotplug
```

Each selected TID must be present in the configured Steam scope snapshot and have a readable, unchanged `/proc/<tid>/stat` starttime at activation. Strict mode also refuses a selected TID with no eligible P CPU. The control plane requires the same TID/starttime in two consecutive 250 ms snapshots before setting the critical flag. Scope exit, identity change, map expiry, or snapshot reconciliation removes/revokes the flag. `comm` alone is never used to identify a critical role. The existing optional process basename filter only narrows ordinary Steam GAME membership; it is not critical-role evidence.

QoS map ABI v21 stores procfs starttime ticks alongside the tag. BPF compares the entry against target BTF `task_struct.start_boottime` in 10 ms USER_HZ units before accepting either GAME QoS or its critical flag. This guards the TID reuse window without retaining task pointers. The additional two-snapshot confirmation ensures the selected identity outlives a USER_HZ tick before it can become critical. A critical tag says only that the operator selected that task; it does not prove the task drives frame presentation. Automatic true frame-critical role detection remains unproven and deferred.

An explicit critical flag enables the CRITICAL queue, the bounded vtime boost, and critical counters. Local-fast is a SEPARATE opt-in: ordinary verified GAME tasks can atomically claim only their previous idle, eligible P CPU. Explicitly critical GAME can additionally scan other eligible idle P CPUs when previous CPU cannot be claimed. All direct inserts require Gaming mode, validated hardware profile, no custom-queue backlog, and the existing 2 ms per-P-CPU cooldown. Because direct insertion from `select_cpu()` skips normal class rotation and queue ordering, this remains an experimental opt-in.

## Placement and fairness

- Periodic wake score and sample counts are diagnostic only. They do not change class, queue, vtime, or local-fast eligibility.
- Untagged GAME threads retain GAME class, queue rotation, and policy fairness. Existing strict-P semantics, gaming/balanced/battery spill gates, RT/deadline behavior, affinity checks, vtime service accounting, and hotplug fail-closed behavior are retained.
- `--recover-hotplug` is an opt-in userspace supervisor mode. It requires two 500 ms-spaced observations of online `0xff`, allowed `0xff`, and `inspect().online == 0xff` before each attach. After an observed partial topology causes sched_ext to exit, it waits indefinitely without an attached BPF scheduler until the full 4P+4E mask is stable again. An exit with no recent partial-topology evidence is fatal. Failed activation is retried with 1/2/4/8 second backoff and stops after five failures. SIGINT/SIGTERM are handled during topology waits. Without the flag, activation behavior remains one-shot.
- In default scheduling mode there is no artificial exact-CPU pinning. With `--local-fast-path`, GAME tasks have a bounded **real** locality opportunity: atomic direct placement on their previous idle P CPU; failure falls back to the regular fair shared DSQ. Critical GAME tags may also try other idle P CPUs. The maximum bypass frequency is throttled per CPU, and queued-class backlog blocks bypass. This may reduce migrations for eligible wakes but is not proven until trace-based A/B.

- Runtime CPU transitions are measured in `running()`, separately from `select_cpu()` hints. Metrics distinguish P↔P and P↔E/E↔P/E↔E transitions for tagged and untagged GAME tasks. These counts describe observed task transitions, not moves caused by Lunar or proof of frame-time cost.
- Class dispatch uses a bounded per-cluster earliest-deadline scan with capped aging and cursor fallback; see [CLUTCH_EDGE_PORT.md](CLUTCH_EDGE_PORT.md). P CPUs may consume the critical queue; E CPUs skip it.

Steam scope discovery remains a 250 ms userspace scan with expiring QoS entries. TID/starttime is the task identity source. Scope membership, app ID, and the optional exact process basename controls are applied before an explicit TID can be tagged.

## C4 exact bounded group arbitration

C4 replaces the eight hash lanes with 32 pre-created P-cluster DSQs: 16 exact ownership slots for GAME and 16 for INTERACTIVE (104 DSQs total). A non-LRU hash map keys ownership by TGID, group leader `start_boottime`, and QoS class. Per-class monotonic atomic allocators reserve each slot once; `BPF_NOEXIST` publishes the key mapping only after the reserved slot owner is initialized. Duplicate races may burn unused slots, but never map distinct keys to the same DSQ. Slots are not recycled before detach.

Only whole eligible P-cluster cluster routes for noncritical GAME and INTERACTIVE use slots. Exact per-CPU queues are tried before group queues in dispatch; exact and partial affinity, critical tasks, E routes, cross-Edge routes, global routes, allocator exhaustion, and allocation failures remain on legacy DSQs. Existing P-first GAME placement and no-eager-E-spill behavior are retained. Per-task vtime ordering remains in each DSQ. Root class deadline/warp/starvation remains outer arbitration; within a selected root class, a bounded 16-entry noninline scan chooses minimum active group weighted service, with groups waiting at least 20 ms selected by oldest age. Successful age-forced service resets the group's age window. Runtime service is charged from actual stopping runtime only when the retained task slot still matches both directions of exact ownership.

Task queue lifecycle still retires group depth once on dequeue. Ordinary dispatch dequeue preserves the slot stamp until `stopping()` can account service; sleep/scheduler-change dequeue clears it. The allocator never recycles slot identity, so task storage cannot point at a reassigned group. If a pool is full, new groups use the legacy class DSQ and increment `group_slot_exhausted`/`group_legacy_fallback`. New counters report slot enqueue, pull, allocation, exhaustion, scan comparisons, age-forced picks, and legacy fallback. Old lane counters remain in the ABI for compatibility and are no longer updated.

## ABI and measurements

The C/Rust ABI and object marker are version 21. Task storage is 160 bytes, the QoS map value is 32 bytes, config is 56 bytes, group state is 56 bytes, exact slot state is 40 bytes, Edge latency state is 24 bytes, and stats is 1,048 bytes. Existing queue wait histograms remain scheduler enqueue-to-running waits, not frame times. `periodic_candidates` is a diagnostic counter only. C4 exact-slot behavior and limits are in [PHASE_C4.md](PHASE_C4.md).

Phase A results are recorded in [CODEX_XNU_FULL_PHASE_A_RESULT.md](CODEX_XNU_FULL_PHASE_A_RESULT.md); B1 history is in [PHASE_B1.md](PHASE_B1.md), and B2 implementation and validation are in [PHASE_B2.md](PHASE_B2.md). There is no game benchmark, and no FPS, input-lag, frame-time, or performance gain is claimed. Existing v0.9 and service state were not changed.

Phase C2 implementation and build/test results are in [HOTPLUG_C2_RESULTS.md](HOTPLUG_C2_RESULTS.md). Recovery mode does not change CPU online state, coordinate with `scx_loader`, or override systemd restart limits. The process must be the configured scheduler owner; competing fallback services remain an external configuration issue.

## Deferred

- Automatic identification of render/simulation/frame-critical roles.
- Game workload, fairness under contention, and overhead evaluation on Xess.
- Demonstrated reduction in migrations, queue-tail regression testing under target load, and controlled frame-time A/B evidence.
- Any claim of improved FPS, latency, power, or frame pacing.
