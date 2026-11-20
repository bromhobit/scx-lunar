# Claw Scheduler (`scx_lunar`)

Experimental `sched_ext` scheduler development for hybrid Intel Lunar Lake (4P + 4LPE) processors.

## Repository Contents

- [`scx_lunar_v3/`](scx_lunar_v3/README.md) — Current `scx_lunar` v3.0 (ABI v30): BPF scheduler, `lunarctl` Rust control plane, C UBSan & BPF call-depth verification tools, idle compaction / GPU power-shift (`xe` GPU telemetry), and `Xess` verification highlights.
- [`scx_lunar_lavd_v24/`](scx_lunar_lavd_v24/README.md) — Previous v2.4 snapshot (LAVD hybrid / Clutch-Edge design notes, source, and tests).
- [`ARCHITECTURE.md`](ARCHITECTURE.md) — System architecture and design notes.
- [`BACKLOG.md`](BACKLOG.md) — Engineering backlog and open tasks.

Generated BPF objects, `target/` build directories, logs, and host-specific scripts or configurations are excluded from this repository. This is **development source**, not a signed or verified kernel component.
