mod game_activity;
mod hotplug;
mod idle_efficiency;
mod power_shift;
mod profile;
mod steam;
mod telemetry;

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::fs;
use std::io;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use game_activity::{flags as set_flag_bit, GameActivity};
use hotplug::{
    gate_decision, recovery_is_justified, retry_backoff, GateDecision, StableTopology,
    EXPECTED_MASK,
};
use idle_efficiency::IdleEfficiency;
use power_shift::{
    evaluate_power_shift, PowerMetrics, PowerShiftController, PowerShiftDecision,
    CFG_FLAG_COMPACT_IDLE, CFG_FLAG_GPU_POWER_SHIFT,
};
use profile::{classify, parse_core_type, parse_cpu_list, Profile, TopologyEvidence, MAX_CPUS};
use steam::{
    current_starttime, snapshot, validate_process_name, QosEntry, QosMap, ScopeTracker,
    SnapshotOptions, SCAN_INTERVAL_MS,
};
use telemetry::{
    counter_delta, histogram_delta, percpu_stride, quantile_upper_us, transitions_per_1000_starts,
    WAIT_HIST_BINS, WAIT_LIMITS_NS,
};

const ABI_VERSION: u32 = 30;
const ABI_MARKER_MAP: &str = "lunar_abi_v30";
const STRUCT_OPS_MAP: &str = "scx_lunar_ops";

const CFG_FLAG_LOCAL_FAST: u32 = 1 << 0;
const CFG_FLAG_GAME_ACTIVE: u32 = 1 << 1;

const MODE_GAMING: u32 = 0;
const MODE_BALANCED: u32 = 1;
const MODE_BATTERY: u32 = 2;
const MODE_GAMING_STRICT: u32 = 3;

const DEFAULT_BPF_PATHS: [&str; 3] = [
    "/usr/local/share/scx_lunar/scx_lunar.bpf.o",
    "build-xess/scx_lunar.bpf.o",
    "build/scx_lunar.bpf.o",
];
const DEFAULT_PIN_DIR: &str = "/sys/fs/bpf/scx_lunar";

const PRIO_PROCESS: c_int = 0;
const CLOCK_MONOTONIC: c_int = 1;
const SIGINT: c_int = 2;
const SIGTERM: c_int = 15;

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: c_int) {
    STOP_REQUESTED.store(true, Ordering::Relaxed);
}

#[repr(C)]
struct BpfObject {
    _unused: [u8; 0],
}

#[repr(C)]
struct BpfMap {
    _unused: [u8; 0],
}

#[repr(C)]
struct BpfLink {
    _unused: [u8; 0],
}

#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

#[link(name = "bpf")]
unsafe extern "C" {
    fn bpf_object__open_file(path: *const c_char, opts: *const c_void) -> *mut BpfObject;
    fn bpf_object__load(obj: *mut BpfObject) -> c_int;
    fn bpf_object__find_map_by_name(obj: *const BpfObject, name: *const c_char) -> *mut BpfMap;
    fn bpf_object__close(obj: *mut BpfObject);
    fn bpf_map__fd(map: *const BpfMap) -> c_int;
    fn bpf_map__attach_struct_ops(map: *const BpfMap) -> *mut BpfLink;
    fn bpf_map__pin(map: *mut BpfMap, path: *const c_char) -> c_int;
    fn bpf_link__destroy(link: *mut BpfLink) -> c_int;
    fn bpf_map_lookup_elem(fd: c_int, key: *const c_void, value: *mut c_void) -> c_int;
    fn bpf_map_update_elem(
        fd: c_int,
        key: *const c_void,
        value: *const c_void,
        flags: u64,
    ) -> c_int;
    fn bpf_map_delete_elem(fd: c_int, key: *const c_void) -> c_int;
    fn bpf_obj_get(pathname: *const c_char) -> c_int;
    fn libbpf_num_possible_cpus() -> c_int;
    fn libbpf_strerror(err: c_int, buf: *mut c_char, size: usize) -> c_int;
}

unsafe extern "C" {
    fn setpriority(which: c_int, who: u32, prio: c_int) -> c_int;
    fn clock_gettime(clk_id: c_int, tp: *mut Timespec) -> c_int;
    fn signal(sig: c_int, handler: usize) -> usize;
    fn close(fd: c_int) -> c_int;
    fn getuid() -> u32;
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClawConfig {
    pub abi_version: u32,
    pub cpu_count: u32,
    pub online_mask: u64,
    pub allowed_mask: u64,
    pub p_mask: u64,
    pub e_mask: u64,
    pub active_p_mask: u64,
    pub generation: u64,
    pub mode: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClawStats {
    pub dispatches: u64,
    pub direct_local_p: u64,
    pub direct_local_e: u64,
    pub dsq_enqueued_p: u64,
    pub dsq_enqueued_e: u64,
    pub global_enqueued: u64,
    pub preempt_kicks: u64,
    pub idle_kicks: u64,
    pub running_starts: u64,
    pub migrations: u64,
    pub migration_p_to_p: u64,
    pub migration_e_to_e: u64,
    pub migration_p_to_e: u64,
    pub migration_e_to_p: u64,
    pub game_runs_p: u64,
    pub game_runs_e: u64,
    pub runtime_p_ns: u64,
    pub runtime_e_ns: u64,
    pub queue_wait_ns: u64,
    pub errors: u64,
}

impl ClawStats {
    fn saturating_add_assign(&mut self, rhs: &Self) {
        self.dispatches = self.dispatches.saturating_add(rhs.dispatches);
        self.direct_local_p = self.direct_local_p.saturating_add(rhs.direct_local_p);
        self.direct_local_e = self.direct_local_e.saturating_add(rhs.direct_local_e);
        self.dsq_enqueued_p = self.dsq_enqueued_p.saturating_add(rhs.dsq_enqueued_p);
        self.dsq_enqueued_e = self.dsq_enqueued_e.saturating_add(rhs.dsq_enqueued_e);
        self.global_enqueued = self.global_enqueued.saturating_add(rhs.global_enqueued);
        self.preempt_kicks = self.preempt_kicks.saturating_add(rhs.preempt_kicks);
        self.idle_kicks = self.idle_kicks.saturating_add(rhs.idle_kicks);
        self.running_starts = self.running_starts.saturating_add(rhs.running_starts);
        self.migrations = self.migrations.saturating_add(rhs.migrations);
        self.migration_p_to_p = self.migration_p_to_p.saturating_add(rhs.migration_p_to_p);
        self.migration_e_to_e = self.migration_e_to_e.saturating_add(rhs.migration_e_to_e);
        self.migration_p_to_e = self.migration_p_to_e.saturating_add(rhs.migration_p_to_e);
        self.migration_e_to_p = self.migration_e_to_p.saturating_add(rhs.migration_e_to_p);
        self.game_runs_p = self.game_runs_p.saturating_add(rhs.game_runs_p);
        self.game_runs_e = self.game_runs_e.saturating_add(rhs.game_runs_e);
        self.runtime_p_ns = self.runtime_p_ns.saturating_add(rhs.runtime_p_ns);
        self.runtime_e_ns = self.runtime_e_ns.saturating_add(rhs.runtime_e_ns);
        self.queue_wait_ns = self.queue_wait_ns.saturating_add(rhs.queue_wait_ns);
        self.errors = self.errors.saturating_add(rhs.errors);
    }

    fn delta(prev: &Self, curr: &Self) -> Self {
        Self {
            dispatches: counter_delta(prev.dispatches, curr.dispatches),
            direct_local_p: counter_delta(prev.direct_local_p, curr.direct_local_p),
            direct_local_e: counter_delta(prev.direct_local_e, curr.direct_local_e),
            dsq_enqueued_p: counter_delta(prev.dsq_enqueued_p, curr.dsq_enqueued_p),
            dsq_enqueued_e: counter_delta(prev.dsq_enqueued_e, curr.dsq_enqueued_e),
            global_enqueued: counter_delta(prev.global_enqueued, curr.global_enqueued),
            preempt_kicks: counter_delta(prev.preempt_kicks, curr.preempt_kicks),
            idle_kicks: counter_delta(prev.idle_kicks, curr.idle_kicks),
            running_starts: counter_delta(prev.running_starts, curr.running_starts),
            migrations: counter_delta(prev.migrations, curr.migrations),
            migration_p_to_p: counter_delta(prev.migration_p_to_p, curr.migration_p_to_p),
            migration_e_to_e: counter_delta(prev.migration_e_to_e, curr.migration_e_to_e),
            migration_p_to_e: counter_delta(prev.migration_p_to_e, curr.migration_p_to_e),
            migration_e_to_p: counter_delta(prev.migration_e_to_p, curr.migration_e_to_p),
            game_runs_p: counter_delta(prev.game_runs_p, curr.game_runs_p),
            game_runs_e: counter_delta(prev.game_runs_e, curr.game_runs_e),
            runtime_p_ns: counter_delta(prev.runtime_p_ns, curr.runtime_p_ns),
            runtime_e_ns: counter_delta(prev.runtime_e_ns, curr.runtime_e_ns),
            queue_wait_ns: counter_delta(prev.queue_wait_ns, curr.queue_wait_ns),
            errors: counter_delta(prev.errors, curr.errors),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ClawExitReport {
    pub exited: u32,
    pub exit_kind: i32,
    pub exit_code: i64,
    pub reason: [u8; 64],
    pub msg: [u8; 64],
}

impl Default for ClawExitReport {
    fn default() -> Self {
        Self {
            exited: 0,
            exit_kind: 0,
            exit_code: 0,
            reason: [0; 64],
            msg: [0; 64],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Command {
    Inspect,
    Show,
    DryRun,
    Verify,
    Activate,
    Monitor,
}

#[derive(Clone, Debug)]
struct Cli {
    command: Command,
    bpf_object: PathBuf,
    mode: u32,
    mode_name: String,
    allow_cpus: Option<u64>,
    steam_uid: Option<u32>,
    app_ids: BTreeSet<u32>,
    game_process: Option<String>,
    critical_tids: Vec<u32>,
    local_fast: bool,
    idle_efficiency: bool,
    compact_idle: bool,
    gpu_power_shift: bool,
    hotplug_recovery: bool,
    duration_sec: Option<u64>,
    telemetry_interval_sec: u64,
    pin_dir: Option<PathBuf>,
}

fn usage() -> &'static str {
    "Usage: lunarctl <inspect|show|dry-run|verify|activate|monitor> [OPTIONS]\n\
     Options:\n\
       --bpf-object <path>             BPF object path (default /usr/local/share/scx_lunar/scx_lunar.bpf.o)\n\
       --mode <gaming|gaming-strict|balanced|battery>  Scheduler mode (default gaming)\n\
       --allow-cpus <cpulist>          Restrict allowed CPUs (e.g. 0-7)\n\
       --steam-uid <uid>               Steam user UID for cgroup discovery\n\
       --app-id <id>                   Limit game tracking to Steam AppID (repeatable)\n\
       --game-process <name>           Limit game tracking to exact executable basename\n\
       --critical-tid <tid>            Mark critical TID with pinned priority (repeatable)\n\
       --no-local-fast                 Disable SCX_DSQ_LOCAL fast path\n\
       --idle-efficiency               Enable userspace idle-efficiency helper\n\
       --compact-idle                  Compact idle P-cores (CPU 0-1) when non-game & CPU <= 20%\n\
       --gpu-power-shift               Park 1 P-core (CPU 3) when game & GPU >= 90% & P < 55%\n\
       --hotplug-recovery              Recover scheduler cleanly across CPU hotplug changes\n\
       --duration-sec <sec>            Stop activate/monitor after N seconds\n\
       --telemetry-interval-sec <sec>  Telemetry print interval in seconds (default 5, 0 disables)\n\
       --pin-dir <path>                BPF map pin directory"
}

fn default_bpf_path() -> PathBuf {
    for candidate in DEFAULT_BPF_PATHS {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return p;
        }
    }
    PathBuf::from(DEFAULT_BPF_PATHS[0])
}

fn parse_mode(s: &str) -> Result<(u32, String), String> {
    match s {
        "gaming" => Ok((MODE_GAMING, "gaming".into())),
        "balanced" => Ok((MODE_BALANCED, "balanced".into())),
        "battery" => Ok((MODE_BATTERY, "battery".into())),
        "gaming-strict" | "gaming_strict" => Ok((MODE_GAMING_STRICT, "gaming-strict".into())),
        _ => Err(format!("unknown mode {s:?}")),
    }
}

fn parse_cli<I: Iterator<Item = String>>(mut args: I) -> Result<Cli, String> {
    let _bin = args.next();
    let cmd_str = args
        .next()
        .ok_or_else(|| format!("missing subcommand\n{}", usage()))?;
    if cmd_str == "-h" || cmd_str == "--help" {
        println!("{}", usage());
        process::exit(0);
    }
    let command = match cmd_str.as_str() {
        "inspect" => Command::Inspect,
        "show" => Command::Show,
        "dry-run" => Command::DryRun,
        "verify" => Command::Verify,
        "activate" => Command::Activate,
        "monitor" => Command::Monitor,
        _ => return Err(format!("unknown subcommand {cmd_str:?}\n{}", usage())),
    };

    let mut cli = Cli {
        command,
        bpf_object: default_bpf_path(),
        mode: MODE_GAMING,
        mode_name: "gaming".into(),
        allow_cpus: None,
        steam_uid: None,
        app_ids: BTreeSet::new(),
        game_process: None,
        critical_tids: Vec::new(),
        local_fast: true,
        idle_efficiency: false,
        compact_idle: false,
        gpu_power_shift: false,
        hotplug_recovery: false,
        duration_sec: None,
        telemetry_interval_sec: 5,
        pin_dir: None,
    };

    let mut seen_positional_bpf = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{}", usage());
                process::exit(0);
            }
            "--bpf-object" => {
                let val = args.next().ok_or("--bpf-object requires a value")?;
                cli.bpf_object = PathBuf::from(val);
            }
            "--mode" => {
                let val = args.next().ok_or("--mode requires a value")?;
                let (m, name) = parse_mode(&val)?;
                cli.mode = m;
                cli.mode_name = name;
            }
            "--allow-cpus" => {
                let val = args.next().ok_or("--allow-cpus requires a value")?;
                cli.allow_cpus = Some(parse_cpu_list(&val)?);
            }
            "--steam-uid" => {
                let val = args.next().ok_or("--steam-uid requires a value")?;
                cli.steam_uid = Some(
                    val.parse::<u32>()
                        .map_err(|_| format!("invalid --steam-uid {val:?}"))?,
                );
            }
            "--app-id" => {
                let val = args.next().ok_or("--app-id requires a value")?;
                let id = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --app-id {val:?}"))?;
                cli.app_ids.insert(id);
            }
            "--game-process" => {
                let val = args.next().ok_or("--game-process requires a value")?;
                cli.game_process = Some(validate_process_name(&val)?);
            }
            "--critical-tid" => {
                let val = args.next().ok_or("--critical-tid requires a value")?;
                let tid = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --critical-tid {val:?}"))?;
                cli.critical_tids.push(tid);
            }
            "--local-fast-path" => cli.local_fast = true,
            "--no-local-fast" => cli.local_fast = false,
            "--idle-efficiency" => cli.idle_efficiency = true,
            "--compact-idle" => cli.compact_idle = true,
            "--gpu-power-shift" => cli.gpu_power_shift = true,
            "--hotplug-recovery" | "--recover-hotplug" => cli.hotplug_recovery = true,
            "--duration-sec" => {
                let val = args.next().ok_or("--duration-sec requires a value")?;
                cli.duration_sec = Some(
                    val.parse::<u64>()
                        .map_err(|_| format!("invalid --duration-sec {val:?}"))?,
                );
            }
            "--telemetry-interval-sec" => {
                let val = args
                    .next()
                    .ok_or("--telemetry-interval-sec requires a value")?;
                cli.telemetry_interval_sec = val
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --telemetry-interval-sec {val:?}"))?;
            }
            "--pin-dir" => {
                let val = args.next().ok_or("--pin-dir requires a value")?;
                cli.pin_dir = Some(PathBuf::from(val));
            }
            other
                if !other.starts_with('-')
                    && !seen_positional_bpf
                    && matches!(
                        cli.command,
                        Command::Verify | Command::Activate | Command::Show
                    ) =>
            {
                cli.bpf_object = PathBuf::from(other);
                seen_positional_bpf = true;
            }
            other => return Err(format!("unknown option {other:?}\n{}", usage())),
        }
    }

    Ok(cli)
}

fn libbpf_error_string(err: c_int) -> String {
    let mut buf = [0u8; 256];
    let rc = unsafe { libbpf_strerror(err, buf.as_mut_ptr() as *mut c_char, buf.len()) };
    if rc == 0 {
        let cstr = unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) };
        cstr.to_string_lossy().into_owned()
    } else {
        format!("libbpf error {err}")
    }
}

fn mono_now_ns() -> u64 {
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { clock_gettime(CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 {
        return 0;
    }
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64)
}

fn c_str_trimmed(bytes: &[u8]) -> String {
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..len]).into_owned()
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_owned())
}

fn parse_allowed_from_status(status: &str) -> Result<u64, String> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Cpus_allowed_list:") {
            return parse_cpu_list(rest);
        }
    }
    Err("Cpus_allowed_list not found in /proc/self/status".into())
}

fn inspect_host() -> Profile {
    let dmi = read_trimmed(Path::new("/sys/class/dmi/id/product_name")).unwrap_or_default();
    let online = read_trimmed(Path::new("/sys/devices/system/cpu/online"))
        .and_then(|s| parse_cpu_list(&s).ok())
        .unwrap_or(0);
    let allowed = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| parse_allowed_from_status(&s).ok())
        .unwrap_or(online);

    let mut core_types = [None; 8];
    let mut core_type_files_present = [false; 8];
    let mut cpu_capacities = [None; 8];

    for cpu in 0..MAX_CPUS as usize {
        let ct_path = PathBuf::from(format!(
            "/sys/devices/system/cpu/cpu{cpu}/topology/core_type"
        ));
        if ct_path.exists() {
            core_type_files_present[cpu] = true;
            if let Some(raw) = read_trimmed(&ct_path) {
                core_types[cpu] = parse_core_type(&raw);
            }
        }
        let cap_path = PathBuf::from(format!("/sys/devices/system/cpu/cpu{cpu}/cpu_capacity"));
        if let Some(raw) = read_trimmed(&cap_path) {
            cpu_capacities[cpu] = raw.parse::<u32>().ok();
        }
    }

    let sched_ext_state = read_trimmed(Path::new("/sys/kernel/sched_ext/state"));
    let cgroup2 = Path::new("/sys/fs/cgroup/cgroup.controllers").exists();

    classify(
        dmi,
        online,
        allowed,
        core_types,
        core_type_files_present,
        cpu_capacities,
        sched_ext_state,
        cgroup2,
    )
}

fn resolve_steam_uid(explicit: Option<u32>) -> u32 {
    if let Some(uid) = explicit {
        return uid;
    }
    if let Some(env_uid) = env::var("CLAW_STEAM_UID")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
    {
        return env_uid;
    }
    if let Ok(entries) = fs::read_dir("/sys/fs/cgroup/user.slice") {
        let mut uids = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if let Some(rest) = s
                .strip_prefix("user-")
                .and_then(|r| r.strip_suffix(".slice"))
            {
                if let Ok(uid) = rest.parse::<u32>() {
                    if uid >= 1000 {
                        uids.push(uid);
                    }
                }
            }
        }
        uids.sort_unstable();
        for uid in &uids {
            let app_slice = PathBuf::from(format!(
                "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/app.slice"
            ));
            if app_slice.is_dir() {
                return *uid;
            }
        }
        if let Some(uid) = uids.first() {
            return *uid;
        }
    }
    let real_uid = unsafe { getuid() };
    if real_uid >= 1000 {
        real_uid
    } else {
        1000
    }
}

fn steam_app_slice_path(uid: u32) -> PathBuf {
    PathBuf::from(format!(
        "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/app.slice"
    ))
}

fn print_profile(p: &Profile) {
    println!("dmi: {}", p.dmi);
    println!("online_mask: 0x{:02x}", p.online);
    println!("allowed_mask: 0x{:02x}", p.allowed);
    println!("p_effective: 0x{:02x}", p.p_effective);
    println!("e_effective: 0x{:02x}", p.e_effective);
    println!("topology_valid: {}", p.topology_valid);
    let ev = match p.topology_evidence {
        TopologyEvidence::SysfsCoreType => "sysfs-core_type",
        TopologyEvidence::SysfsCpuCapacityFallback => "sysfs-cpu_capacity-fallback",
        TopologyEvidence::Unavailable => "unavailable",
    };
    println!("topology_evidence: {ev}");
    println!(
        "sched_ext_state: {}",
        p.sched_ext_state.as_deref().unwrap_or("missing")
    );
    println!("cgroup2: {}", p.cgroup2);
    println!("compatible: {}", p.compatible);
    if !p.reasons.is_empty() {
        println!("reasons: {}", p.reasons.join("; "));
    }
}

fn cmd_inspect() -> i32 {
    let profile = inspect_host();
    print_profile(&profile);
    0
}

fn cmd_show(cli: &Cli) -> i32 {
    let profile = inspect_host();
    print_profile(&profile);
    println!("abi_version: {ABI_VERSION} (marker={ABI_MARKER_MAP})");
    println!("mode: {} ({})", cli.mode_name, cli.mode);
    println!("local_fast: {}", cli.local_fast);
    println!("idle_efficiency: {}", cli.idle_efficiency);
    println!("compact_idle: {}", cli.compact_idle);
    println!("gpu_power_shift: {}", cli.gpu_power_shift);
    println!("hotplug_recovery: {}", cli.hotplug_recovery);
    println!("bpf_object: {}", cli.bpf_object.display());
    0
}

fn cmd_dry_run(cli: &Cli) -> i32 {
    let profile = inspect_host();
    print_profile(&profile);
    let allowed = cli
        .allow_cpus
        .map(|m| m & profile.allowed)
        .unwrap_or(profile.allowed)
        & profile.online;
    let p_eff = profile.p_effective & allowed;
    let e_eff = profile.e_effective & allowed;
    let steam_uid = resolve_steam_uid(cli.steam_uid);
    let app_slice = steam_app_slice_path(steam_uid);
    let snap_opts = SnapshotOptions {
        app_ids: if cli.app_ids.is_empty() {
            None
        } else {
            Some(cli.app_ids.clone())
        },
        process_name: cli.game_process.clone(),
    };
    let snap = snapshot(&app_slice, Path::new("/proc"), &snap_opts);
    let game_tids = snap.as_ref().map(|m| m.len()).unwrap_or(0);
    let mut power_ctrl = PowerShiftController::new(cli.compact_idle, cli.gpu_power_shift);
    let (_, _) = power_ctrl.sample_and_evaluate(game_tids > 0, p_eff, profile.online, 0);
    let idle_compact_preview = evaluate_power_shift(
        cli.compact_idle,
        cli.gpu_power_shift,
        false,
        p_eff,
        PowerMetrics {
            total_cpu_pct: Some(12.0),
            p_cluster_pct: Some(8.0),
            gpu_busy_pct: Some(5.0),
        },
    );
    let gpu_shift_preview = evaluate_power_shift(
        cli.compact_idle,
        cli.gpu_power_shift,
        true,
        p_eff,
        PowerMetrics {
            total_cpu_pct: Some(45.0),
            p_cluster_pct: Some(42.0),
            gpu_busy_pct: Some(95.0),
        },
    );
    println!(
        "dry-run effective_masks: mode={} allowed=0x{:02x} p=0x{:02x} e=0x{:02x} steam_uid={} app_slice={} matched_tids={}",
        cli.mode_name,
        allowed,
        p_eff,
        e_eff,
        steam_uid,
        app_slice.display(),
        game_tids,
    );
    println!(
        "dry-run power_shift: gpu_sysfs={} idle_preview=(p=0x{:02x},flags=0x{:02x}) gpu_bound_preview=(p=0x{:02x},flags=0x{:02x})",
        power_ctrl.gpu_available(),
        idle_compact_preview.active_p_mask,
        idle_compact_preview.flags,
        gpu_shift_preview.active_p_mask,
        gpu_shift_preview.flags,
    );
    0
}

struct BpfSession {
    obj: *mut BpfObject,
    link: *mut BpfLink,
    active_config_fd: c_int,
    tid_qos_fd: c_int,
    stats_fd: c_int,
    queue_wait_hist_fd: c_int,
    game_queue_wait_hist_fd: c_int,
    exit_recorder_fd: c_int,
    pinned_paths: Vec<CString>,
}

impl BpfSession {
    fn open_and_load(bpf_path: &Path) -> Result<Self, String> {
        let path_str = bpf_path
            .to_str()
            .ok_or_else(|| format!("non-UTF8 path {}", bpf_path.display()))?;
        let c_path = CString::new(path_str).map_err(|_| "NUL byte in BPF object path")?;
        let obj = unsafe { bpf_object__open_file(c_path.as_ptr(), std::ptr::null()) };
        if obj.is_null() {
            return Err(format!(
                "bpf_object__open_file failed for {}: {}",
                bpf_path.display(),
                io::Error::last_os_error()
            ));
        }

        let load_rc = unsafe { bpf_object__load(obj) };
        if load_rc != 0 {
            let msg = libbpf_error_string(load_rc);
            unsafe { bpf_object__close(obj) };
            return Err(format!(
                "bpf_object__load failed for {}: {msg}",
                bpf_path.display()
            ));
        }

        let session = Self {
            obj,
            link: std::ptr::null_mut(),
            active_config_fd: -1,
            tid_qos_fd: -1,
            stats_fd: -1,
            queue_wait_hist_fd: -1,
            game_queue_wait_hist_fd: -1,
            exit_recorder_fd: -1,
            pinned_paths: Vec::new(),
        };

        // Fail closed on missing ABI marker or core maps.
        let mut s = session;
        s.require_map(ABI_MARKER_MAP)?;
        s.active_config_fd = s.require_map_fd("active_config")?;
        s.tid_qos_fd = s.require_map_fd("tid_qos")?;
        s.stats_fd = s.require_map_fd("stats")?;
        s.queue_wait_hist_fd = s.require_map_fd("queue_wait_hist")?;
        s.game_queue_wait_hist_fd = s.require_map_fd("game_queue_wait_hist")?;
        s.exit_recorder_fd = s.require_map_fd("exit_recorder")?;
        s.require_map(STRUCT_OPS_MAP)?;
        Ok(s)
    }

    fn require_map(&self, name: &str) -> Result<*mut BpfMap, String> {
        let c_name = CString::new(name).map_err(|_| "NUL in map name")?;
        let map = unsafe { bpf_object__find_map_by_name(self.obj, c_name.as_ptr()) };
        if map.is_null() {
            return Err(format!("missing required BPF map {name:?}"));
        }
        Ok(map)
    }

    fn require_map_fd(&self, name: &str) -> Result<c_int, String> {
        let map = self.require_map(name)?;
        let fd = unsafe { bpf_map__fd(map) };
        if fd < 0 {
            return Err(format!("invalid fd for BPF map {name:?}"));
        }
        Ok(fd)
    }

    fn pin_maps(&mut self, pin_dir: &Path) -> Result<(), String> {
        fs::create_dir_all(pin_dir)
            .map_err(|e| format!("create pin dir {}: {e}", pin_dir.display()))?;
        let map_names = [
            "active_config",
            "tid_qos",
            "stats",
            "queue_wait_hist",
            "game_queue_wait_hist",
            "exit_recorder",
        ];
        for name in map_names {
            let map = self.require_map(name)?;
            let target = pin_dir.join(name);
            let _ = fs::remove_file(&target);
            let target_str = target
                .to_str()
                .ok_or_else(|| format!("non-UTF8 pin path {}", target.display()))?;
            let c_target = CString::new(target_str).map_err(|_| "NUL in pin path")?;
            let rc = unsafe { bpf_map__pin(map, c_target.as_ptr()) };
            if rc != 0 {
                return Err(format!(
                    "bpf_map__pin({name} -> {}) failed: {}",
                    target.display(),
                    libbpf_error_string(rc)
                ));
            }
            self.pinned_paths.push(c_target);
        }
        Ok(())
    }

    fn attach(&mut self) -> Result<(), String> {
        let ops_map = self.require_map(STRUCT_OPS_MAP)?;
        let link = unsafe { bpf_map__attach_struct_ops(ops_map) };
        if link.is_null() {
            return Err(format!(
                "bpf_map__attach_struct_ops({STRUCT_OPS_MAP}) failed: {}",
                io::Error::last_os_error()
            ));
        }
        self.link = link;
        Ok(())
    }

    fn detach(&mut self) {
        if !self.link.is_null() {
            unsafe { bpf_link__destroy(self.link) };
            self.link = std::ptr::null_mut();
        }
    }

    fn update_config(&self, cfg: &ClawConfig) -> io::Result<()> {
        let zero: u32 = 0;
        let rc = unsafe {
            bpf_map_update_elem(
                self.active_config_fd,
                &zero as *const u32 as *const c_void,
                cfg as *const ClawConfig as *const c_void,
                0,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn read_exit_report(&self) -> Option<ClawExitReport> {
        read_exit_report_fd(self.exit_recorder_fd)
    }
}

impl Drop for BpfSession {
    fn drop(&mut self) {
        self.detach();
        for c_path in &self.pinned_paths {
            let _ = fs::remove_file(c_path.to_string_lossy().as_ref());
        }
        if !self.obj.is_null() {
            unsafe { bpf_object__close(self.obj) };
            self.obj = std::ptr::null_mut();
        }
    }
}

fn read_exit_report_fd(fd: c_int) -> Option<ClawExitReport> {
    if fd < 0 {
        return None;
    }
    let zero: u32 = 0;
    let mut rep = ClawExitReport::default();
    let rc = unsafe {
        bpf_map_lookup_elem(
            fd,
            &zero as *const u32 as *const c_void,
            &mut rep as *mut ClawExitReport as *mut c_void,
        )
    };
    if rc == 0 && rep.exited != 0 {
        Some(rep)
    } else {
        None
    }
}

fn possible_cpus() -> Result<usize, String> {
    let n = unsafe { libbpf_num_possible_cpus() };
    if n <= 0 {
        return Err(format!("libbpf_num_possible_cpus failed: {n}"));
    }
    Ok(n as usize)
}

fn read_percpu_stats(stats_fd: c_int, ncpus: usize) -> io::Result<ClawStats> {
    let stride = percpu_stride(size_of::<ClawStats>());
    let mut buf = vec![0u8; ncpus * stride];
    let zero: u32 = 0;
    let rc = unsafe {
        bpf_map_lookup_elem(
            stats_fd,
            &zero as *const u32 as *const c_void,
            buf.as_mut_ptr() as *mut c_void,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut total = ClawStats::default();
    for cpu in 0..ncpus {
        let offset = cpu * stride;
        let slice = unsafe { std::ptr::read_unaligned(buf[offset..].as_ptr() as *const ClawStats) };
        total.saturating_add_assign(&slice);
    }
    Ok(total)
}

fn read_percpu_wait_hist(hist_fd: c_int, ncpus: usize) -> io::Result<[u64; WAIT_HIST_BINS]> {
    let stride = percpu_stride(size_of::<u64>());
    let mut buf = vec![0u8; ncpus * stride];
    let mut out = [0u64; WAIT_HIST_BINS];
    for (bin, slot) in out.iter_mut().enumerate() {
        let key = bin as u32;
        buf.fill(0);
        let rc = unsafe {
            bpf_map_lookup_elem(
                hist_fd,
                &key as *const u32 as *const c_void,
                buf.as_mut_ptr() as *mut c_void,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut sum = 0u64;
        for cpu in 0..ncpus {
            let val =
                unsafe { std::ptr::read_unaligned(buf[cpu * stride..].as_ptr() as *const u64) };
            sum = sum.saturating_add(val);
        }
        *slot = sum;
    }
    Ok(out)
}

struct BpfQosMap {
    fd: c_int,
}

impl QosMap for BpfQosMap {
    fn update(&mut self, tid: u32, value: QosEntry) -> io::Result<()> {
        let rc = unsafe {
            bpf_map_update_elem(
                self.fd,
                &tid as *const u32 as *const c_void,
                &value as *const QosEntry as *const c_void,
                0,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn delete(&mut self, tid: u32) -> io::Result<()> {
        let rc = unsafe { bpf_map_delete_elem(self.fd, &tid as *const u32 as *const c_void) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(2) {
                return Ok(());
            }
            return Err(err);
        }
        Ok(())
    }
}

struct ConfigPublisher<'a> {
    session: &'a BpfSession,
    base_flags: u32,
    full_p_mask: u64,
    cfg: ClawConfig,
}

impl<'a> ConfigPublisher<'a> {
    fn new(session: &'a BpfSession, initial: ClawConfig) -> Self {
        let base_flags = initial.flags & CFG_FLAG_LOCAL_FAST;
        let full_p_mask = initial.p_mask;
        Self {
            session,
            base_flags,
            full_p_mask,
            cfg: initial,
        }
    }

    fn publish_game_active(&mut self, active: bool) -> io::Result<()> {
        let mut next_flags = set_flag_bit(self.cfg.flags, active, CFG_FLAG_GAME_ACTIVE);
        let mut next_active_p = self.cfg.active_p_mask;
        if active {
            // Never enter active game state with leftover idle compaction.
            next_flags &= !CFG_FLAG_COMPACT_IDLE;
            if (next_flags & CFG_FLAG_GPU_POWER_SHIFT) == 0 {
                next_active_p = self.full_p_mask;
            }
        } else {
            // Leaving game immediately releases GPU power-shift until re-evaluated.
            next_flags &= !CFG_FLAG_GPU_POWER_SHIFT;
            if (next_flags & CFG_FLAG_COMPACT_IDLE) == 0 {
                next_active_p = self.full_p_mask;
            }
        }
        self.apply_if_changed(next_active_p, next_flags)
    }

    fn publish_power_shift(&mut self, decision: PowerShiftDecision) -> io::Result<()> {
        let game_bit = self.cfg.flags & CFG_FLAG_GAME_ACTIVE;
        let power_bits = decision.flags & (CFG_FLAG_COMPACT_IDLE | CFG_FLAG_GPU_POWER_SHIFT);
        let next_flags = self.base_flags | game_bit | power_bits;
        self.apply_if_changed(decision.active_p_mask, next_flags)
    }

    fn apply_if_changed(&mut self, next_active_p: u64, next_flags: u32) -> io::Result<()> {
        if self.cfg.active_p_mask == next_active_p && self.cfg.flags == next_flags {
            return Ok(());
        }
        self.cfg.active_p_mask = next_active_p;
        self.cfg.flags = next_flags;
        self.cfg.generation = self.cfg.generation.wrapping_add(1).max(1);
        self.session.update_config(&self.cfg)
    }
}

#[derive(Default)]
struct TelemetryTracker {
    prev_stats: Option<ClawStats>,
    prev_all_hist: Option<[u64; WAIT_HIST_BINS]>,
    prev_game_hist: Option<[u64; WAIT_HIST_BINS]>,
}

impl TelemetryTracker {
    fn sample_and_print(
        &mut self,
        ncpus: usize,
        stats_fd: c_int,
        all_hist_fd: c_int,
        game_hist_fd: c_int,
        cfg: Option<&ClawConfig>,
        pm: Option<PowerMetrics>,
    ) {
        let Ok(curr_stats) = read_percpu_stats(stats_fd, ncpus) else {
            return;
        };
        let Ok(curr_all) = read_percpu_wait_hist(all_hist_fd, ncpus) else {
            return;
        };
        let Ok(curr_game) = read_percpu_wait_hist(game_hist_fd, ncpus) else {
            return;
        };

        if let (Some(ps), Some(pa), Some(pg)) = (
            self.prev_stats.as_ref(),
            self.prev_all_hist.as_ref(),
            self.prev_game_hist.as_ref(),
        ) {
            let ds = ClawStats::delta(ps, &curr_stats);
            let da = histogram_delta(pa, &curr_all);
            let dg = histogram_delta(pg, &curr_game);

            let p50 = quantile_upper_us(&da, &WAIT_LIMITS_NS, 50);
            let p95 = quantile_upper_us(&da, &WAIT_LIMITS_NS, 95);
            let p99 = quantile_upper_us(&da, &WAIT_LIMITS_NS, 99);
            let gp50 = quantile_upper_us(&dg, &WAIT_LIMITS_NS, 50);
            let gp95 = quantile_upper_us(&dg, &WAIT_LIMITS_NS, 95);
            let gp99 = quantile_upper_us(&dg, &WAIT_LIMITS_NS, 99);

            let cross_1k = transitions_per_1000_starts(
                ds.running_starts,
                ds.migration_p_to_e.saturating_add(ds.migration_e_to_p),
            );
            let (act_p, flg) = cfg.map(|c| (c.active_p_mask, c.flags)).unwrap_or((0, 0));
            let cpu_pct = pm
                .and_then(|m| m.total_cpu_pct)
                .map(|v| format!("{v:.1}%"))
                .unwrap_or_else(|| "-".into());
            let p_pct = pm
                .and_then(|m| m.p_cluster_pct)
                .map(|v| format!("{v:.1}%"))
                .unwrap_or_else(|| "-".into());
            let gpu_pct = pm
                .and_then(|m| m.gpu_busy_pct)
                .map(|v| format!("{v:.1}%"))
                .unwrap_or_else(|| "-".into());

            println!(
                "scx_lunar metrics: dispatches={} direct_p={} direct_e={} dsq_p={} dsq_e={} global={} preempt={} idle_kicks={} starts={} game_p={} game_e={} mig_p2e={} mig_e2p={} cross_per_1k={:.2} wait_us={}/{}/{} game_wait_us={}/{}/{} active_p=0x{:02x} flags=0x{:02x} cpu={} p_cpu={} gpu={} errs={}",
                ds.dispatches,
                ds.direct_local_p,
                ds.direct_local_e,
                ds.dsq_enqueued_p,
                ds.dsq_enqueued_e,
                ds.global_enqueued,
                ds.preempt_kicks,
                ds.idle_kicks,
                ds.running_starts,
                ds.game_runs_p,
                ds.game_runs_e,
                ds.migration_p_to_e,
                ds.migration_e_to_p,
                cross_1k,
                p50,
                p95,
                p99,
                gp50,
                gp95,
                gp99,
                act_p,
                flg,
                cpu_pct,
                p_pct,
                gpu_pct,
                ds.errors,
            );
        }

        self.prev_stats = Some(curr_stats);
        self.prev_all_hist = Some(curr_all);
        self.prev_game_hist = Some(curr_game);
    }
}

fn cmd_verify(cli: &Cli) -> i32 {
    if !cli.bpf_object.is_file() {
        eprintln!("BPF object not found: {}", cli.bpf_object.display());
        return 1;
    }
    match BpfSession::open_and_load(&cli.bpf_object) {
        Ok(_session) => {
            println!(
                "verify ok: {} (abi_version={ABI_VERSION}, marker={ABI_MARKER_MAP})",
                cli.bpf_object.display()
            );
            0
        }
        Err(err) => {
            eprintln!("verify failed: {err}");
            1
        }
    }
}

fn build_critical_map(tids: &[u32]) -> BTreeMap<u32, u64> {
    let mut out = BTreeMap::new();
    let proc_root = Path::new("/proc");
    for &tid in tids {
        if let Ok(Some(st)) = current_starttime(proc_root, tid) {
            out.insert(tid, st);
        } else {
            eprintln!("warning: could not read starttime for --critical-tid {tid}, skipping");
        }
    }
    out
}

fn run_active_once(
    cli: &Cli,
    profile: &Profile,
    ncpus: usize,
    start_instant: Instant,
) -> Result<bool, String> {
    let allowed = cli
        .allow_cpus
        .map(|m| m & profile.allowed)
        .unwrap_or(profile.allowed)
        & profile.online;
    let p_eff = profile.p_effective & allowed;
    let e_eff = profile.e_effective & allowed;
    let cpu_count = (profile.online.count_ones()).clamp(1, MAX_CPUS);
    if p_eff == 0 && e_eff == 0 {
        return Err("effective online/allowed CPU mask is empty".into());
    }

    let mut session = BpfSession::open_and_load(&cli.bpf_object)?;
    if let Some(pin_dir) = cli.pin_dir.as_deref() {
        session.pin_maps(pin_dir)?;
    }

    let steam_uid = resolve_steam_uid(cli.steam_uid);
    let app_slice = steam_app_slice_path(steam_uid);
    let snap_opts = SnapshotOptions {
        app_ids: if cli.app_ids.is_empty() {
            None
        } else {
            Some(cli.app_ids.clone())
        },
        process_name: cli.game_process.clone(),
    };

    let init_tids = snapshot(&app_slice, Path::new("/proc"), &snap_opts).unwrap_or_default();
    let init_game_active = !init_tids.is_empty();
    let base_flags = if cli.local_fast {
        CFG_FLAG_LOCAL_FAST
    } else {
        0
    };
    let init_flags = set_flag_bit(base_flags, init_game_active, CFG_FLAG_GAME_ACTIVE);

    let init_cfg = ClawConfig {
        abi_version: ABI_VERSION,
        cpu_count,
        online_mask: profile.online,
        allowed_mask: allowed,
        p_mask: p_eff,
        e_mask: e_eff,
        active_p_mask: p_eff,
        generation: 1,
        mode: cli.mode,
        flags: init_flags,
    };
    session
        .update_config(&init_cfg)
        .map_err(|e| format!("failed to write initial active_config: {e}"))?;

    session.attach()?;
    eprintln!(
        "scx_lunar v3.0 active: mode={} p=0x{:02x} e=0x{:02x} local_fast={} compact_idle={} gpu_power_shift={} steam_uid={}",
        cli.mode_name,
        p_eff,
        e_eff,
        cli.local_fast,
        cli.compact_idle,
        cli.gpu_power_shift,
        steam_uid,
    );

    let mut tracker = ScopeTracker::with_critical_tids(build_critical_map(&cli.critical_tids));
    let mut game_activity = GameActivity::new(false);
    let mut idle_eff = IdleEfficiency::new();
    let mut power_ctrl = PowerShiftController::new(cli.compact_idle, cli.gpu_power_shift);
    if cli.gpu_power_shift && !power_ctrl.gpu_available() {
        eprintln!("warning: --gpu-power-shift enabled but no supported GPU residency/busy sysfs node found");
    }

    let mut publisher = ConfigPublisher::new(&session, init_cfg);
    let mut qos_map = BpfQosMap {
        fd: session.tid_qos_fd,
    };
    let mut telemetry = TelemetryTracker::default();
    let mut last_telemetry = Instant::now();
    let mut last_power_sample = Instant::now() - Duration::from_secs(1);
    let mut last_power_metrics: Option<PowerMetrics> = None;
    let mut need_hotplug_recover = false;

    while !STOP_REQUESTED.load(Ordering::Relaxed) {
        if let Some(dur) = cli.duration_sec {
            if start_instant.elapsed() >= Duration::from_secs(dur) {
                break;
            }
        }

        if let Some(state) = read_trimmed(Path::new("/sys/kernel/sched_ext/state")) {
            if state != "enabled" {
                eprintln!("sched_ext left enabled state (state={state})");
                if let Some(rep) = session.read_exit_report() {
                    eprintln!(
                        "scx_lunar exit report: kind={} code={} reason={:?} msg={:?}",
                        rep.exit_kind,
                        rep.exit_code,
                        c_str_trimmed(&rep.reason),
                        c_str_trimmed(&rep.msg),
                    );
                }
                if cli.hotplug_recovery {
                    let online_now = read_trimmed(Path::new("/sys/devices/system/cpu/online"))
                        .and_then(|s| parse_cpu_list(&s).ok());
                    if recovery_is_justified(profile.online != EXPECTED_MASK, online_now) {
                        need_hotplug_recover = true;
                    }
                }
                break;
            }
        }

        let now_ns = mono_now_ns();
        let snap = snapshot(&app_slice, Path::new("/proc"), &snap_opts);
        let observed_active = snap.as_ref().map(|m| !m.is_empty()).ok();
        let active_for_eval = match &snap {
            Ok(curr) => {
                let is_active = !curr.is_empty();
                let res = game_activity.reconcile(
                    Ok(is_active),
                    |a| publisher.publish_game_active(a),
                    || tracker.reconcile(curr, now_ns, &mut qos_map),
                );
                if let Err(err) = res {
                    eprintln!("warning: QoS reconciliation error: {err}");
                }
                is_active
            }
            Err(err) => {
                eprintln!("warning: cgroup snapshot aborted: {err}");
                (publisher.cfg.flags & CFG_FLAG_GAME_ACTIVE) != 0
            }
        };

        if cli.idle_efficiency {
            idle_eff.tick(observed_active);
        }

        if (cli.compact_idle || cli.gpu_power_shift)
            && last_power_sample.elapsed() >= Duration::from_millis(1500)
        {
            let now_ms = now_ns / 1_000_000;
            let (decision, pm) =
                power_ctrl.sample_and_evaluate(active_for_eval, p_eff, profile.online, now_ms);
            last_power_metrics = Some(pm);
            last_power_sample = Instant::now();
            if let Err(err) = publisher.publish_power_shift(decision) {
                eprintln!("warning: failed updating active_config power-shift: {err}");
            }
        }

        if cli.telemetry_interval_sec > 0
            && last_telemetry.elapsed() >= Duration::from_secs(cli.telemetry_interval_sec)
        {
            telemetry.sample_and_print(
                ncpus,
                session.stats_fd,
                session.queue_wait_hist_fd,
                session.game_queue_wait_hist_fd,
                Some(&publisher.cfg),
                last_power_metrics,
            );
            last_telemetry = Instant::now();
        }

        thread::sleep(Duration::from_millis(SCAN_INTERVAL_MS));
    }

    Ok(need_hotplug_recover)
}

fn cmd_activate(cli: &Cli) -> i32 {
    unsafe {
        signal(SIGINT, handle_signal as *const () as usize);
        signal(SIGTERM, handle_signal as *const () as usize);
        if setpriority(PRIO_PROCESS, 0, -10) != 0 {
            eprintln!(
                "warning: setpriority(-10) failed: {} (continuing without -10 priority)",
                io::Error::last_os_error()
            );
        }
    }

    if !cli.bpf_object.is_file() {
        eprintln!("BPF object not found: {}", cli.bpf_object.display());
        return 1;
    }
    let ncpus = match possible_cpus() {
        Ok(n) => n,
        Err(err) => {
            eprintln!("{err}");
            return 1;
        }
    };

    let start = Instant::now();
    let mut failed_attempts = 0u32;

    loop {
        let profile = inspect_host();
        if !profile.compatible {
            if !cli.hotplug_recovery {
                print_profile(&profile);
                eprintln!("host topology/environment incompatible for scx_lunar activation");
                return 1;
            }
            let mut stable = StableTopology::default();
            while !STOP_REQUESTED.load(Ordering::Relaxed) {
                let p = inspect_host();
                let is_full = stable.observe(p.online, p.allowed, p.online);
                match gate_decision(STOP_REQUESTED.load(Ordering::Relaxed), is_full) {
                    GateDecision::Attach => break,
                    GateDecision::Stop => return 0,
                    GateDecision::Wait => thread::sleep(Duration::from_millis(500)),
                }
            }
            if STOP_REQUESTED.load(Ordering::Relaxed) {
                return 0;
            }
        }

        let profile = inspect_host();
        match run_active_once(cli, &profile, ncpus, start) {
            Ok(true) if cli.hotplug_recovery && !STOP_REQUESTED.load(Ordering::Relaxed) => {
                failed_attempts = 0;
                eprintln!("hotplug recovery: waiting for full topology (0x{EXPECTED_MASK:02x})");
                let mut stable = StableTopology::default();
                while !STOP_REQUESTED.load(Ordering::Relaxed) {
                    let p = inspect_host();
                    let ok = stable.observe(p.online, p.allowed, p.online);
                    match gate_decision(STOP_REQUESTED.load(Ordering::Relaxed), ok) {
                        GateDecision::Attach => break,
                        GateDecision::Stop => return 0,
                        GateDecision::Wait => thread::sleep(Duration::from_millis(500)),
                    }
                }
            }
            Ok(_) => return 0,
            Err(err) => {
                eprintln!("activate failed: {err}");
                if !cli.hotplug_recovery || STOP_REQUESTED.load(Ordering::Relaxed) {
                    return 1;
                }
                failed_attempts = failed_attempts.saturating_add(1);
                let backoff = retry_backoff(failed_attempts);
                eprintln!("hotplug recovery backoff: sleeping {backoff:?}");
                thread::sleep(backoff);
            }
        }
    }
}

fn open_pinned_map(pin_dir: &Path, name: &str) -> Result<c_int, String> {
    let p = pin_dir.join(name);
    let s = p
        .to_str()
        .ok_or_else(|| format!("non-UTF8 pinned path {}", p.display()))?;
    let c_path = CString::new(s).map_err(|_| "NUL in pinned path")?;
    let fd = unsafe { bpf_obj_get(c_path.as_ptr()) };
    if fd < 0 {
        return Err(format!(
            "bpf_obj_get({}) failed: {}",
            p.display(),
            io::Error::last_os_error()
        ));
    }
    Ok(fd)
}

fn cmd_monitor(cli: &Cli) -> i32 {
    unsafe {
        signal(SIGINT, handle_signal as *const () as usize);
        signal(SIGTERM, handle_signal as *const () as usize);
    }
    let ncpus = match possible_cpus() {
        Ok(n) => n,
        Err(err) => {
            eprintln!("{err}");
            return 1;
        }
    };
    let pin_dir = cli
        .pin_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_PIN_DIR));

    let stats_fd = match open_pinned_map(&pin_dir, "stats") {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let all_hist_fd = match open_pinned_map(&pin_dir, "queue_wait_hist") {
        Ok(fd) => fd,
        Err(e) => {
            unsafe { close(stats_fd) };
            eprintln!("{e}");
            return 1;
        }
    };
    let game_hist_fd = match open_pinned_map(&pin_dir, "game_queue_wait_hist") {
        Ok(fd) => fd,
        Err(e) => {
            unsafe {
                close(stats_fd);
                close(all_hist_fd);
            }
            eprintln!("{e}");
            return 1;
        }
    };
    let cfg_fd = open_pinned_map(&pin_dir, "active_config").ok();

    let mut telemetry = TelemetryTracker::default();
    let interval = cli.telemetry_interval_sec.max(1);
    let start = Instant::now();

    while !STOP_REQUESTED.load(Ordering::Relaxed) {
        if let Some(dur) = cli.duration_sec {
            if start.elapsed() >= Duration::from_secs(dur) {
                break;
            }
        }
        let cfg = cfg_fd.and_then(|fd| {
            let zero: u32 = 0;
            let mut val = ClawConfig::default();
            let rc = unsafe {
                bpf_map_lookup_elem(
                    fd,
                    &zero as *const u32 as *const c_void,
                    &mut val as *mut ClawConfig as *mut c_void,
                )
            };
            if rc == 0 {
                Some(val)
            } else {
                None
            }
        });
        telemetry.sample_and_print(
            ncpus,
            stats_fd,
            all_hist_fd,
            game_hist_fd,
            cfg.as_ref(),
            None,
        );
        thread::sleep(Duration::from_secs(interval));
    }

    unsafe {
        close(stats_fd);
        close(all_hist_fd);
        close(game_hist_fd);
        if let Some(fd) = cfg_fd {
            close(fd);
        }
    }
    0
}

fn main() {
    let cli = match parse_cli(env::args()) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("{err}");
            process::exit(2);
        }
    };

    let code = match cli.command {
        Command::Inspect => cmd_inspect(),
        Command::Show => cmd_show(&cli),
        Command::DryRun => cmd_dry_run(&cli),
        Command::Verify => cmd_verify(&cli),
        Command::Activate => cmd_activate(&cli),
        Command::Monitor => cmd_monitor(&cli),
    };
    process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn abi_v30_struct_sizes_and_offsets_match_c_header() {
        assert_eq!(size_of::<ClawConfig>(), 64);
        assert_eq!(offset_of!(ClawConfig, abi_version), 0);
        assert_eq!(offset_of!(ClawConfig, cpu_count), 4);
        assert_eq!(offset_of!(ClawConfig, online_mask), 8);
        assert_eq!(offset_of!(ClawConfig, allowed_mask), 16);
        assert_eq!(offset_of!(ClawConfig, p_mask), 24);
        assert_eq!(offset_of!(ClawConfig, e_mask), 32);
        assert_eq!(offset_of!(ClawConfig, active_p_mask), 40);
        assert_eq!(offset_of!(ClawConfig, generation), 48);
        assert_eq!(offset_of!(ClawConfig, mode), 56);
        assert_eq!(offset_of!(ClawConfig, flags), 60);

        assert_eq!(size_of::<ClawStats>(), 160);
        assert_eq!(offset_of!(ClawStats, dispatches), 0);
        assert_eq!(offset_of!(ClawStats, running_starts), 64);
        assert_eq!(offset_of!(ClawStats, migration_e_to_p), 104);
        assert_eq!(offset_of!(ClawStats, errors), 152);

        assert_eq!(size_of::<ClawExitReport>(), 144);
        assert_eq!(offset_of!(ClawExitReport, exited), 0);
        assert_eq!(offset_of!(ClawExitReport, exit_kind), 4);
        assert_eq!(offset_of!(ClawExitReport, exit_code), 8);
        assert_eq!(offset_of!(ClawExitReport, reason), 16);
        assert_eq!(offset_of!(ClawExitReport, msg), 80);

        assert_eq!(size_of::<QosEntry>(), 32);
        assert_eq!(offset_of!(QosEntry, qos_class), 0);
        assert_eq!(offset_of!(QosEntry, expires_ns), 8);
        assert_eq!(offset_of!(QosEntry, generation), 16);
        assert_eq!(offset_of!(QosEntry, starttime_ticks), 24);
    }

    #[test]
    fn cli_parses_v3_flags_and_modes() {
        let cli = parse_cli(
            [
                "lunarctl",
                "activate",
                "--mode",
                "gaming-strict",
                "--compact-idle",
                "--gpu-power-shift",
                "--no-local-fast",
                "--app-id",
                "3513350",
                "--game-process",
                "Client-Win64-Shipping.exe",
                "--telemetry-interval-sec",
                "1",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();

        assert_eq!(cli.command, Command::Activate);
        assert_eq!(cli.mode, MODE_GAMING_STRICT);
        assert!(!cli.local_fast);
        assert!(cli.compact_idle);
        assert!(cli.gpu_power_shift);
        assert!(cli.app_ids.contains(&3513350));
        assert_eq!(
            cli.game_process.as_deref(),
            Some("Client-Win64-Shipping.exe")
        );
        assert_eq!(cli.telemetry_interval_sec, 1);
    }

    #[test]
    fn cli_accepts_xess_service_positional_and_alias_flags() {
        let cli = parse_cli(
            [
                "lunarctl",
                "activate",
                "/usr/local/libexec/scx-lunar/lunar-v3/scx_lunar.bpf.o",
                "--mode",
                "gaming",
                "--local-fast-path",
                "--recover-hotplug",
                "--idle-efficiency",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();

        assert_eq!(cli.command, Command::Activate);
        assert_eq!(
            cli.bpf_object,
            PathBuf::from("/usr/local/libexec/scx-lunar/lunar-v3/scx_lunar.bpf.o")
        );
        assert!(cli.local_fast);
        assert!(cli.hotplug_recovery);
        assert!(cli.idle_efficiency);

        let verify_cli = parse_cli(
            ["lunarctl", "verify", "/tmp/test.bpf.o"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(verify_cli.command, Command::Verify);
        assert_eq!(verify_cli.bpf_object, PathBuf::from("/tmp/test.bpf.o"));
    }

    #[test]
    fn claw_stats_delta_and_saturation_work() {
        let a = ClawStats {
            dispatches: 100,
            direct_local_p: 20,
            errors: 1,
            ..Default::default()
        };
        let b = ClawStats {
            dispatches: 150,
            direct_local_p: 10, // simulated wrap
            errors: 3,
            ..Default::default()
        };
        let d = ClawStats::delta(&a, &b);
        assert_eq!(d.dispatches, 50);
        assert_eq!(d.direct_local_p, 0);
        assert_eq!(d.errors, 2);

        let mut acc = ClawStats::default();
        acc.saturating_add_assign(&a);
        acc.saturating_add_assign(&b);
        assert_eq!(acc.dispatches, 250);
        assert_eq!(acc.direct_local_p, 30);
    }
}
