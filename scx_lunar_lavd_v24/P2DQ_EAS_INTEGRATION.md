# v23: dynamic P/E placement inspired by EAS

Implemented in the existing clean v22 clone `scx_lunar_lavd_v23/` for MSI Claw
8 AI+, P CPUs 0–3 and E CPUs 4–7. Cargo version 2.3.0; C/Rust ABI 25 and
object marker `lunar_abi_v25`. Config layout remains 56 bytes; C and Rust
`ClawStats` definitions remain byte-for-byte identical to v22 (1080 bytes).

## Reference and scope

Reviewed `../reference/p2dq-current/src_bpf_main.bpf.c`, especially
`prefer_little_core`, `prefer_big_core`, and their selection call sites.
The reference's EAS preference compares task `util_avg` with small/large
thresholds. Its efficiency mode and userspace power controls include little-core
preference and EPP/turbo adjustments; these are distinct from CPU hotplug.

This implementation independently uses Lunar's existing runtime/wakeup/wait
EWMAs. It does not copy p2dq code, introduce PELT, change HWP/EPP/turbo, offline
CPUs, or change task affinity. The goal is fewer light desktop wakeups on P CPUs,
giving them an opportunity to enter idle C-states. Actual residency and power
savings require target measurement.

## Placement

Both `select_cpu` and `enqueue` call the same small noinline
`prefer_performance_cluster(cfg, s, cls)` helper:

- CRITICAL and GAME prefer P. The existing noncritical Battery GAME E preference
  is applied afterward, unchanged.
- GENERAL, UTILITY and BACKGROUND prefer E, as before.
- INTERACTIVE prefers P while `reserved & LUNAR_GAME_ACTIVE_FLAG` is set.
- Otherwise INTERACTIVE prefers E only with at least four runtime and wake
  samples, positive runtime EWMA, wake EWMA at least 2 ms, runtime EWMA strictly
  below one quarter of wake EWMA, and wait EWMA strictly below 750 us.
- Missing/unstable samples, heavy runtime, or excessive wait retain P preference.
  Runtime above `UINT64_MAX / 4` fails closed to P before multiplication.

This includes the existing latency-system process groups (gamescope-wl,
Xwayland, mangoapp, PipeWire, etc.); their INTERACTIVE classification and latency
service policy remain intact. Preference changes placement, not QoS class.

E-first INTERACTIVE may also use eligible P CPUs when all its eligible E CPUs
are running and E INTERACTIVE queue depth is at least the number of eligible E
CPUs. This gate is shared by selection and enqueue in every mode. Queue depth
includes cluster, cross, and exact queues; it is an approximate cluster-wide
pressure signal. The gate allows overflow, not an unconditional move: select_cpu
still applies existing previous-CPU retention and bounded CPU scoring, and
enqueue accepts that hint only if its freshly evaluated route permits it.
Without select_cpu, enqueue chooses P when the overflow gate is open. No new
GAME P-to-E overflow path was added; existing mode-specific GAME rules remain.

If no E CPU is eligible, placement falls back to eligible P CPUs. All candidate
masks intersect online, scheduler-allowed and task affinity masks. Dynamic
INTERACTIVE placement on a partial cluster uses an exact eligible-CPU DSQ;
it does not escape to the other full cluster simply because the preferred
cluster is partially allowed. Singleton handling remains unchanged. No task
receives a retroactive hard CPU-affinity update.

Edge is skipped for INTERACTIVE when the helper chooses E, preventing its
legacy P recommendation from overriding the dynamic decision. Enqueue continues
to reject INTERACTIVE Edge hints. Ordinary target hints remain affinity-checked
and must satisfy the current pressure gate.

## Controller publication

`reserved` bit 0 remains LOCAL_FAST; bit 1 is GAME_ACTIVE (2). The initial config
sets GAME_ACTIVE from the already collected initial Steam scope snapshot before
struct_ops attach. Activity follows the configured Steam snapshot filters and
means a nonempty snapshot, not foreground-window detection.

Each successful 250 ms snapshot feeds the cached `GameActivity` controller:

1. On entry, publish true before reconciling TID tags.
2. Reconcile tags.
3. On exit, publish false only after successful reconciliation.

Only transitions write the live `active_config` array through its existing FD.
Updates preserve generation, mode, masks, ABI and unrelated reserved bits.
Each successful transition emits one diagnostic line. Scan errors leave the
published state untouched. Reconciliation errors preserve true on exit; on
entry, a successfully published true remains conservative even if tagging fails.
Map-update failures restore the local flags and leave the cache unchanged, so
the next successful snapshot retries. No failed true publication admits game
tag reconciliation. Initial tagging still follows v22's scan-loop timing.

## Local validation (2026-11-01)

All commands below ran inside v23:

```sh
make -B OUT=build-xess VMLINUX_H=../target-xess/vmlinux.h bpf
cargo fmt --all
cargo check --offline
cargo test --offline
python3 -m unittest discover -s tools -p 'test_*.py'
cargo build --release --offline
```

Results: BPF compilation passed with `-Wall -Werror`; Rust check passed;
118 Rust tests passed; 11 Python tests passed; optimized release build passed.
Tests include threshold boundaries, overflow-safe arithmetic, active game
priority, bounded E-to-P overflow, all 255 nonempty affinity masks, controller
transition order/retries/error caching, actual C helper execution with UBSan,
ABI markers, and absence of affinity-setter calls. Existing LAVD and Steam
identity/reconciliation tests also pass.

The emitted noinline helper is 240 bytes (30 BPF instruction slots).
`claw_select_cpu` grows by 27 static slots and `claw_enqueue` by 48 relative to
the supplied v22 object. Static size is not the verifier's processed-instruction
count: acceptance under the 1M limit is still unverified on the target kernel.
No BPF load/attach, scheduler activation, SSH, sudo, installation, or target
runtime test was performed; the running Xess scheduler was not touched.

Artifacts:

- `build-xess/scx_lunar.bpf.o`
  SHA-256 `ceaa2ae38d8e26865db7b16c83fd7df0b70d6466f0ac93ae864179b54e892247`
- `target/release/lunarctl`
  SHA-256 `a47999638d9cc638d59e13d9d57d6b8fd7194597f12128095195f09189e3054e`

Target verifier validation, idle P residency/power, desktop latency, and game
start/exit behavior remain to be measured during a separately authorized trial.

## Target verifier and installation (2026-11-01)

- Verified exact final v23 object on Xess: `lunarctl verify` returned 0 (`BPF object loaded successfully`).
- Installed v2.3.0 as the single main `scx_lunar` sched_ext service, path `/usr/local/libexec/scx-lunar/lavd-v23/`, drop-in `80-lavd-v23-eas.conf`; stable v22 executable and artifacts were retained for manual recovery only. Automatic rollback stays disabled as requested. No game was running during restart.
- Post-install after 17 sec: active, NRestarts=0, errors=0. GENERAL P=199 E=66063; INTERACTIVE P=77154 E=2969. Later GENERAL P=971 E=218156; INTERACTIVE P=338059 E=12097. These are cumulative routing events, not CPU utilization or FPS.
- `GAME_ACTIVE` transition (Steam game launching and closing) NOT yet tested; no game was running at the post-install checks. Latency/performance/power gains remain unproven.
