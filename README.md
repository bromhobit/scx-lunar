# SCX Lunar

![Status](https://img.shields.io/badge/status-experimental-d97706)
![Policy](https://img.shields.io/badge/BPF_policy-3.1-2563eb)
![Controller](https://img.shields.io/badge/lunarctl-3.0-475569)

SCX Lunar is a Linux `sched_ext` CPU scheduler for the **MSI Claw 8 AI+**. It tracks Steam game threads and uses CPU and GPU load to decide when to concentrate work on fewer performance cores.

[Build and test](#build-and-test) · [Architecture](ARCHITECTURE.md) · [Command reference](scx_lunar_v3/README.md#cli-usage) · [Source](scx_lunar_v3/)

## How it schedules work

| Scenario | Scheduling policy |
| --- | --- |
| A game starts | New threads can inherit the parent's game classification while the Steam tracker catches up. |
| A thread wakes a peer | Synchronous wakeups take CPU locality into account. Idle core selection rotates across candidates. |
| The GPU is busy | With `--gpu-power-shift`, the preferred P-core set can shrink from four cores to three when CPU demand is low. |
| The handheld is idle | With `--compact-idle`, ordinary P-core work can concentrate on two cores. |

The power options change CPU placement. They do not set GPU clocks or a power budget.

## Hardware and kernel

The current profile checks for `Claw 8 AI+ A2VM` with Intel Lunar Lake P-cores on CPUs 0–3 and low-power E-cores on CPUs 4–7. It requires cgroup v2 and a Linux kernel with BTF and compatible `sched_ext` support.

> [!WARNING]
> Activating the scheduler changes CPU scheduling system-wide. Start with the read-only checks below. If `inspect` reports an incompatible profile or another scheduler is active, stop before activation.

## Build and test

Install Git, Make, Clang with the BPF target, bpftool, libbpf headers and library, Rust and Cargo. The policy tests also use Python 3 and a C compiler with UBSan. The ELF audit requires pyelftools.

```sh
git clone https://github.com/bromhobit/scx-lunar.git
cd scx-lunar/scx_lunar_v3
mkdir -p build
bpftool btf dump file /sys/kernel/btf/vmlinux format c > build/vmlinux.h
make VMLINUX_H=build/vmlinux.h all
target/release/lunarctl inspect
target/release/lunarctl dry-run --mode gaming
```

These commands build for the running kernel and leave the active scheduler unchanged. See the [test suite and verifier instructions](scx_lunar_v3/README.md#tests--audits) before trying a live session.

## Reading the results

Use `game_p` and `game_e` to check that the tracker sees game activity. If both stay at zero, the sample cannot tell you how game threads performed. The `game_wait_us` histogram estimates queue delay at p50, p95 and p99. Measure frame times separately when comparing schedulers.

The 3.1 BPF policy uses the 3.0 Rust controller and map ABI 30. A 3.0 controller banner is expected.
