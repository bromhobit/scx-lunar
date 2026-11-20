# scx_lunar v3.0 (`scx-lunar` / `lunarctl`)

Experimental `sched_ext` BPF scheduler and Rust control plane (`lunarctl`, ABI v30) targeting Intel Lunar Lake (4P + 4LPE, `Claw 8 AI+ A2VM` profile: CPUs `0-3` P-cores `0x0f`, CPUs `4-7` E-cores `0xf0`).

> **Note:** Development source only, not a signed kernel component. Building the BPF object requires a target-compatible `vmlinux.h`, and `verify`/`activate` require root or appropriate BPF/`sched_ext` privileges.

## Architecture Overview

- **BPF scheduler (`bpf/scx_claw.bpf.c`, `bpf/claw_types.h`)**:
  - Dual-cluster custom dispatch queues (`LUNAR_DSQ_P = 0xCC000`, `LUNAR_DSQ_E = 0xCC001`) with per-task vtime ordering, slice sizing, and bounded `SCX_DSQ_LOCAL` fast path (enabled by default; disable with `--no-local-fast`).
  - Per-task EWMA tracking (`run_avg_ns`, `util_avg`, `wake_freq`, `waker_freq`, `lat_crit`) for cluster selection, hysteresis, overflow spilling, and guarded `SCX_KICK_IDLE` / `SCX_KICK_PREEMPT`.
  - Fail-closed CPU hotplug callbacks (`claw_cpu_online`, `claw_cpu_offline`) and exit reporting (`exit_recorder`).
- **Rust control plane (`src/`)**:
  - **Topology & safety (`profile.rs`, `hotplug.rs`)**: Validates DMI product (`Claw 8 AI+ A2VM`), `sysfs` `core_type` (`0x40` P / `0x20` E, with `cpu_capacity` fallback only if all `core_type` files are absent), `Cpus_allowed_list`, and cgroup v2. Optional `--hotplug-recovery` waits for two stable 500 ms full-topology (`0xff`) observations and retries with 1/2/4/8 s backoff.
  - **Steam & QoS tracking (`steam.rs`, `game_activity.rs`)**: Polls `app-steam-app` cgroup v2 scopes every 250 ms, verifies TID `start_boottime` ticks in `tid_qos` (`LUNAR_QOS_TTL_NS = 3s`), and supports optional `--app-id`, `--game-process`, and repeatable `--critical-tid` pinning. Compositor/audio group leaders (`gamescope-wl`, `Xwayland`, `mangoapp`, `pipewire`, `wireplumber`, `kwin_wayland`, `plasmashell`, `inputplumber`) receive `INTERACTIVE` classification.
  - **Power & idle helpers (`power_shift.rs`, `idle_efficiency.rs`)**:
    - `--compact-idle`: Restricts non-critical P-core placement to `active_p_mask=0x03` (`CFG_FLAG_COMPACT_IDLE`) when no game is active and total CPU `<= 20%`, P-cluster `<= 25%`, GPU `< 25%`.
    - `--gpu-power-shift`: Parks 1 P-core (`active_p_mask=0x07`, `CFG_FLAG_GPU_POWER_SHIFT`) during active games when GPU busy `>= 90%` and P-cluster `< 55%` (sampling Intel `xe` `gtidle/idle_residency_ms` scaled by `act_freq`/`rp0_freq`, `i915` RC6 fallback, or `gpu_busy_percent`).
    - `--idle-efficiency`: Conservative userspace EPP-only helper that switches CPUs to `balance_power` after a 15 s quiet window and restores original EPP on activity or exit.
  - **Telemetry (`telemetry.rs`)**: Reports per-interval dispatches, local fast-path hits, DSQ enqueues, preempt/idle kicks, cross-cluster migrations per 1,000 starts (`cross_per_1k`), wait-time p50/p95/p99 quantiles (`wait_us`, `game_wait_us`), active masks/flags, CPU/P-CPU/GPU utilization, and error counts.

## Build & Verification

### Build

`Makefile` builds both the BPF object (`build/scx_lunar.bpf.o` by default) and the release `lunarctl` binary (`target/release/lunarctl`). Pass `VMLINUX_H` if your `vmlinux.h` is not at `../target-xess/vmlinux.h`:

```sh
make VMLINUX_H=/path/to/vmlinux.h all
```

Or build components separately:

```sh
make -B OUT=build VMLINUX_H=/path/to/vmlinux.h bpf
cargo build --release --offline
```

### Tests & Audits

```sh
cargo fmt --all -- --check
cargo test --offline
python3 -m unittest discover -s tools -p 'test_*.py' -v
python3 tools/inspect_bpf_calls.py build/scx_lunar.bpf.o
```

- `cargo test --offline` runs 43 unit tests covering ABI v30 struct layouts, CLI parsing, profile/topology validation, hotplug gating, Steam cgroup/TID reconciliation, power-shift/GPU sampling, idle efficiency, and telemetry math.
- `tools/test_lunar3_policy.py` compiles and executes the BPF policy helpers on the host under `-fsanitize=undefined` (UBSan).
- `tools/inspect_bpf_calls.py` audits BPF ELF subprogram call depth (`<= 4` frames, observed 2) and worst-case stack usage (`<= 512` bytes, observed 192 bytes).

## CLI Usage

```text
lunarctl <inspect|show|dry-run|verify|activate|monitor> [OPTIONS]
```

### Subcommands

- `inspect`: Print detected DMI product, online/allowed CPU masks, topology validation evidence, `sched_ext` state, and cgroup v2 status.
- `show`: Print host profile plus active ABI version (`30`, marker `lunar_abi_v30`), selected mode, flags, and BPF object path.
- `dry-run`: Inspect host profile, evaluate effective masks and Steam scope snapshot, and preview `--compact-idle` / `--gpu-power-shift` decisions without loading BPF.
- `verify`: Open and run kernel BPF verifier load validation on the BPF object without attaching.
- `activate`: Load, configure, attach `scx_lunar_ops`, and run the control loop (with optional telemetry and map pinning).
- `monitor`: Attach read-only telemetry to pinned BPF maps (default `/sys/fs/bpf/scx_lunar` or `--pin-dir`).

### Options

- `--bpf-object <path>` (or positional path for `verify`, `activate`, `show`; defaults to first found of `/usr/local/share/scx_lunar/scx_lunar.bpf.o`, `build-xess/scx_lunar.bpf.o`, `build/scx_lunar.bpf.o`)
- `--mode <gaming|gaming-strict|balanced|battery>` (default `gaming`; `gaming_strict` alias accepted)
- `--allow-cpus <cpulist>` (e.g. `0-7`)
- `--steam-uid <uid>`
- `--app-id <id>` (repeatable)
- `--game-process <name>` (exact executable basename)
- `--critical-tid <tid>` (repeatable)
- `--local-fast-path` / `--no-local-fast` (`SCX_DSQ_LOCAL` fast path is enabled by default)
- `--idle-efficiency`
- `--compact-idle`
- `--gpu-power-shift`
- `--hotplug-recovery` (alias `--recover-hotplug`)
- `--duration-sec <sec>` (for `activate` and `monitor`)
- `--telemetry-interval-sec <sec>` (default `5`; `0` disables in `activate`)
- `--pin-dir <path>`

Example:

```sh
sudo target/release/lunarctl verify build/scx_lunar.bpf.o
sudo target/release/lunarctl activate build/scx_lunar.bpf.o \
  --mode gaming --compact-idle --gpu-power-shift --hotplug-recovery --telemetry-interval-sec 5
```

## Observed `Xess` Verification Highlights

Observed on the target Lunar Lake (`Xess`, 4P + 4LPE) system with `scx_lunar` v3.0 active:

- **Scaling throughput & cluster saturation**:
  - `N=4`: `1128.4M`, P `81-84%`, E `22-32%`
  - `N=6`: `1509.1M`, P `95-96%`, E `62-66%`
  - `N=8`: `1810.1M`, P `100%`, E `99-100%`
  - `N=12`: `1800.2M`, all cores `100%`
- **Idle behavior & telemetry**:
  - Queue wait quantiles: `wait_us=50/50/50`
  - Preemption kicks: `preempt=0-1`
  - Cross-cluster transitions: `cross_per_1k=6.15-8.09`
  - Power-shift & GPU telemetry: stable `COMPACT_IDLE` (`active_p=0x03 flags=0x05`) and Intel `xe` GPU busy reporting
