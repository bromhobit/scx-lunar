# How SCX Lunar places a thread

[Project overview](README.md) · [Controller options](scx_lunar_v3/README.md#cli-usage)

```mermaid
flowchart LR
    A[Steam scopes] --> C[lunarctl]
    B[CPU and GPU samples] --> C
    C -->|Configuration and thread classes| M[(BPF maps)]
    M --> S[sched_ext policy]
    T[Runnable thread] --> S
    S -->|Local dispatch| L[Eligible CPU]
    S --> P[P-core queue]
    S --> E[Low-power E-core queue]
    P --> L
    E --> L
    S -->|Counters and wait histograms| C
```

### 1. Validate the machine

The [profile check](scx_lunar_v3/src/profile.rs) reads DMI, online CPUs, allowed CPUs and core types. The masks assume four P-cores followed by four low-power E-cores. The [hotplug handler](scx_lunar_v3/src/hotplug.rs) checks for a stable topology before attempting recovery.

### 2. Identify game threads

The [Steam tracker](scx_lunar_v3/src/steam.rs) follows cgroup v2 scopes. Entries pair a thread ID with its start time to distinguish reused IDs. New threads can inherit game status before the next refresh. The controller refreshes classifications through the [shared map ABI](scx_lunar_v3/bpf/claw_types.h).

### 3. Choose a CPU

The [BPF policy](scx_lunar_v3/bpf/scx_claw.bpf.c) tracks runtime and wakeup history. It can dispatch directly to an eligible CPU or queue work by virtual time in a cluster queue. CPU affinity still limits placement.

### 4. Adjust placement and observe

The [power policy](scx_lunar_v3/src/power_shift.rs) adjusts the preferred P-core mask. A mask of `0x03` selects CPUs 0–1 and `0x07` selects CPUs 0–2. These masks do not offline cores.

[Telemetry](scx_lunar_v3/src/telemetry.rs) aggregates per-CPU counters and wait histograms. Compare `cross_per_1k` alongside queue delay under the same workload. Fewer migrations alone do not establish a latency improvement.
