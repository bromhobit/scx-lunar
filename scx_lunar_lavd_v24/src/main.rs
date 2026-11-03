#[cfg(test)]
mod clutch_model;
mod game_activity;
mod hotplug;
mod idle_efficiency;
#[cfg(test)]
mod lavd;
#[cfg(test)]
mod local_fast;
mod profile;
#[cfg(test)]
mod routing;
mod steam;
mod telemetry;

use profile::{classify, parse_cpu_list, Profile};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{c_char, c_int, c_long, c_void, CString},
    fs, io,
    path::{Path, PathBuf},
    ptr,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use steam::{QosEntry, QosMap, ScopeTracker, SnapshotOptions};

const LUNAR_ABI_VERSION: u32 = 25;
const LUNAR_LOCAL_FAST_FLAG: u32 = 1;
const LUNAR_GAME_ACTIVE_FLAG: u32 = 2;

#[repr(C)]
struct ClawConfig {
    abi_version: u32,
    cpu_count: u32,
    online_mask: u64,
    allowed_mask: u64,
    p_mask: u64,
    e_mask: u64,
    generation: u64,
    mode: u32,
    reserved: u32,
}
#[repr(C)]
struct BpfObject {
    _opaque: [u8; 0],
}
#[repr(C)]
struct BpfMap {
    _opaque: [u8; 0],
}
#[repr(C)]
struct BpfLink {
    _opaque: [u8; 0],
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
#[allow(non_snake_case)]
struct ClawStats {
    dispatches: u64,
    empty_masks: u64,
    game_dispatch_to_E: u64,
    game_dispatch_to_P: u64,
    game_runtime_slices_P: u64,
    game_runtime_slices_E: u64,
    queued: u64,
    errors: u64,
    dispatch_by_class: [u64; 6],
    runtime_p_ns: [u64; 5],
    runtime_e_ns: [u64; 5],
    periodic_candidates: u64,
    critical_p: u64,
    critical_e: u64,
    migrations: u64,
    run_ns: u64,
    queue_wait_ns: u64,
    migration_p_to_e: u64,
    migration_e_to_p: u64,
    routed_to_p: [u64; 6],
    routed_to_e: [u64; 6],
    game_e_overflow: u64,
    game_e_no_eligible_p: u64,
    game_e_battery: u64,
    game_e_other: u64,
    local_fast_attempted: u64,
    local_fast_inserted: u64,
    migration_p_to_p: u64,
    migration_e_to_e: u64,
    running_starts: u64,
    affinity_route_exact: u64,
    affinity_route_cluster: u64,
    affinity_route_global: u64,
    route_enqueued: [u64; 4],
    route_started: [u64; 4],
    route_canceled: [u64; 4],
    route_max_wait_ns: [u64; 4],
    critical_tagged_starts: u64,
    critical_identity_mismatches: u64,
    tagged_game_migration_p_to_p: u64,
    tagged_game_migration_e_to_e: u64,
    tagged_game_migration_p_to_e: u64,
    tagged_game_migration_e_to_p: u64,
    untagged_game_migration_p_to_p: u64,
    untagged_game_migration_e_to_e: u64,
    untagged_game_migration_p_to_e: u64,
    untagged_game_migration_e_to_p: u64,
    class_deadline_selected: u64,
    aged_background_served: u64,
    fallback_rotations: u64,
    group_lookups: u64,
    group_lookup_failures: u64,
    group_adjustments: u64,
    deadline_warps: u64,
    starvation_selections: u64,
    root_deadline_updates: u64,
    group_vtime_insertions: u64,
    group_vtime_clamps: u64,
    slice_policy_selections: u64,
    deadline_fallbacks: u64,
    thread_vtime_decays: u64,
    edge_latency_samples: u64,
    edge_move_p_to_e: u64,
    edge_move_e_to_p: u64,
    edge_preferred_kept: u64,
    edge_game_denied: u64,
    edge_hysteresis_prevented: u64,
    edge_decision_p_to_e: u64,
    edge_decision_e_to_p: u64,
    edge_cross_enqueued_p: u64,
    edge_cross_enqueued_e: u64,
    edge_foreign_started_p: u64,
    edge_foreign_started_e: u64,
    edge_reclaimed_enqueue_p: u64,
    edge_reclaimed_enqueue_e: u64,
    edge_steal_attempts: u64,
    edge_steal_successes: u64,
    edge_cross_started_p: u64,
    edge_cross_started_e: u64,
    edge_cross_canceled_p: u64,
    edge_cross_canceled_e: u64,
    group_blocked_samples: u64,
    group_pending_samples: u64,
    group_interactivity_charges: u64,
    group_lane_enqueued: u64,
    group_lane_dispatched: u64,
    group_collisions: u64,
    group_lane_fallbacks: u64,
    group_lane_starvation: u64,
    group_slot_enqueued: u64,
    group_slot_pulled: u64,
    group_slot_allocated: u64,
    group_slot_exhausted: u64,
    group_slots_compared: u64,
    group_starve_picks: u64,
    group_legacy_fallback: u64,
    lavd_deadline_boosted: u64,
    lavd_slice_short: u64,
    lavd_slice_long: u64,
    lavd_estimator_samples: u64,
}
#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
extern "C" fn request_stop(_signal: c_int) {
    STOP_REQUESTED.store(true, Ordering::Relaxed);
}
#[link(name = "bpf")]
unsafe extern "C" {
    fn bpf_object__open_file(path: *const c_char, opts: *const c_void) -> *mut BpfObject;
    fn bpf_object__load(obj: *mut BpfObject) -> c_int;
    fn bpf_object__close(obj: *mut BpfObject);
    fn bpf_object__find_map_by_name(obj: *const BpfObject, name: *const c_char) -> *mut BpfMap;
    fn bpf_object__next_map(obj: *const BpfObject, prev: *const BpfMap) -> *mut BpfMap;
    fn bpf_map__name(map: *const BpfMap) -> *const c_char;
    fn bpf_map__fd(map: *const BpfMap) -> c_int;
    fn bpf_map_update_elem(
        fd: c_int,
        key: *const c_void,
        value: *const c_void,
        flags: u64,
    ) -> c_int;
    fn bpf_map_lookup_elem(fd: c_int, key: *const c_void, value: *mut c_void) -> c_int;
    fn bpf_map_delete_elem(fd: c_int, key: *const c_void) -> c_int;
    fn bpf_obj_get(path: *const c_char) -> c_int;
    fn bpf_map__attach_struct_ops(map: *const BpfMap) -> *mut BpfLink;
    fn bpf_link__destroy(link: *mut BpfLink) -> c_int;
    fn libbpf_get_error(ptr: *const c_void) -> c_long;
    fn libbpf_num_possible_cpus() -> c_int;
}

unsafe extern "C" {
    fn poll(fds: *mut PollFd, nfds: usize, timeout: c_int) -> c_int;
}

#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}
unsafe extern "C" {
    fn clock_gettime(clock_id: c_int, tp: *mut Timespec) -> c_int;
}

fn monotonic_ns() -> io::Result<u64> {
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { clock_gettime(1, &mut ts) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64))
}

struct FdMap(c_int);
impl QosMap for FdMap {
    fn update(&mut self, tid: u32, value: QosEntry) -> io::Result<()> {
        let ret = unsafe {
            bpf_map_update_elem(
                self.0,
                (&tid as *const u32).cast(),
                (&value as *const QosEntry).cast(),
                0,
            )
        };
        if ret == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    fn delete(&mut self, tid: u32) -> io::Result<()> {
        let ret = unsafe { bpf_map_delete_elem(self.0, (&tid as *const u32).cast()) };
        if ret == 0 {
            Ok(())
        } else {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::NotFound {
                Ok(())
            } else {
                Err(err)
            }
        }
    }
}

fn resolve_steam_uid(
    current_uid: u32,
    claw_uid: Option<&str>,
    sudo_uid: Option<&str>,
) -> Result<u32, String> {
    fn parse(value: &str, variable: &str) -> Result<u32, String> {
        let uid = value.parse::<u32>().map_err(|_| {
            format!("{variable} must contain a decimal non-root UID; got {value:?}")
        })?;
        if uid == 0 {
            return Err(format!(
                "{variable} must identify a non-root Steam user, not UID 0"
            ));
        }
        Ok(uid)
    }

    if let Some(uid) = claw_uid {
        return parse(uid, "CLAW_STEAM_UID");
    }
    if let Some(uid) = sudo_uid {
        return parse(uid, "SUDO_UID");
    }
    if current_uid != 0 {
        return Ok(current_uid);
    }
    Err("cannot resolve the Steam user while running as root: set CLAW_STEAM_UID to the deck user's numeric UID (recommended for systemd), or run through sudo with a valid SUDO_UID".into())
}

fn cgroup_app_slice(uid: u32) -> PathBuf {
    PathBuf::from(format!(
        "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/app.slice"
    ))
}
unsafe extern "C" {
    fn getuid() -> u32;
}

fn read_scope_snapshot(root: &Path, options: &SnapshotOptions) -> io::Result<BTreeMap<u32, u64>> {
    steam::snapshot(root, Path::new("/proc"), options)
}

fn tid_allowed_mask(tid: u32) -> io::Result<u64> {
    let status = fs::read_to_string(format!("/proc/{tid}/status"))?;
    parse_tid_allowed_mask(&status)
}

fn parse_tid_allowed_mask(status: &str) -> io::Result<u64> {
    let value = status
        .lines()
        .find_map(|line| line.strip_prefix("Cpus_allowed_list:").map(str::trim))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing Cpus_allowed_list"))?;
    parse_cpu_list(value).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DryRunChoice {
    PPreferred,
    EPreferredOrAffinityFallback,
    NoEligibleCpu,
    StrictRequiresExit,
}

fn dry_run_choice(
    mode: Mode,
    task_allowed: u64,
    p_effective: u64,
    e_effective: u64,
) -> DryRunChoice {
    let eligible_p = task_allowed & p_effective;
    let eligible_e = task_allowed & e_effective;
    if mode == Mode::GamingStrict && eligible_p == 0 {
        return DryRunChoice::StrictRequiresExit;
    }
    if mode == Mode::Battery && eligible_e != 0 {
        DryRunChoice::EPreferredOrAffinityFallback
    } else if eligible_p != 0 {
        DryRunChoice::PPreferred
    } else if eligible_e != 0 {
        DryRunChoice::EPreferredOrAffinityFallback
    } else {
        DryRunChoice::NoEligibleCpu
    }
}

/// Read-only estimate for the selected Steam GAME scope. This deliberately
/// reports affinity-constrained E-only tasks separately; it does not change
/// affinity, load BPF, or predict queue pressure and dynamic overflow.
fn dry_run(
    mode: Mode,
    game_app_ids: Option<BTreeSet<u32>>,
    process_name: Option<String>,
) -> Result<(), String> {
    let steam_uid = resolve_steam_uid(
        unsafe { getuid() },
        std::env::var("CLAW_STEAM_UID").ok().as_deref(),
        std::env::var("SUDO_UID").ok().as_deref(),
    )?;
    let scope_root = cgroup_app_slice(steam_uid);
    if !scope_root.is_dir() {
        return Err(format!(
            "Steam cgroup directory {} is unavailable; no snapshot was taken",
            scope_root.display()
        ));
    }
    let profile = inspect();
    if !profile.compatible {
        return Err(format!(
            "profile check failed: {}",
            profile.reasons.join("; ")
        ));
    }
    let snapshot = read_scope_snapshot(
        &scope_root,
        &SnapshotOptions {
            app_ids: game_app_ids,
            process_name,
        },
    )
    .map_err(|error| format!("Steam scope scan failed; no policy was applied: {error}"))?;

    let mut p_preferred = 0usize;
    let mut e_only = 0usize;
    let mut no_supported_cpu = 0usize;
    let mut vanished_or_unreadable = 0usize;
    let mut strict_requires_exit = 0usize;
    for (tid, starttime) in &snapshot {
        if steam::current_starttime(Path::new("/proc"), *tid)
            .ok()
            .flatten()
            != Some(*starttime)
        {
            vanished_or_unreadable += 1;
            continue;
        }
        let task_allowed = match tid_allowed_mask(*tid) {
            Ok(mask) => mask,
            Err(_) => {
                vanished_or_unreadable += 1;
                continue;
            }
        };
        if steam::current_starttime(Path::new("/proc"), *tid)
            .ok()
            .flatten()
            != Some(*starttime)
        {
            vanished_or_unreadable += 1;
            continue;
        }
        match dry_run_choice(mode, task_allowed, profile.p_effective, profile.e_effective) {
            DryRunChoice::PPreferred => p_preferred += 1,
            DryRunChoice::EPreferredOrAffinityFallback => e_only += 1,
            DryRunChoice::NoEligibleCpu => no_supported_cpu += 1,
            DryRunChoice::StrictRequiresExit => strict_requires_exit += 1,
        }
    }
    println!("read-only dry run; no BPF object loaded and no system state changed");
    println!(
        "mode: {mode:?}; selected Steam GAME TIDs: {}",
        snapshot.len()
    );
    println!("P-preferred with eligible P affinity: {p_preferred}");
    println!("E-preferred or E-only affinity: {e_only}");
    println!("no supported CPU in observed affinity: {no_supported_cpu}");
    println!("strict policy impossible; would refuse or exit: {strict_requires_exit}");
    println!("vanished/unreadable during snapshot: {vanished_or_unreadable}");
    println!("prediction omits queue pressure, dynamic spill, and later affinity changes");
    Ok(())
}

fn parse_app_ids(values: &[String]) -> Result<Option<BTreeSet<u32>>, String> {
    if values.is_empty() {
        return Ok(None);
    }
    let mut ids = BTreeSet::new();
    for value in values {
        for item in value.split(',') {
            if item.is_empty() || !item.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!(
                    "--game-app-id must contain decimal IDs, got {item:?}"
                ));
            }
            ids.insert(
                item.parse()
                    .map_err(|_| format!("invalid Steam app ID {item:?}"))?,
            );
        }
    }
    if ids.is_empty() {
        return Err("--game-app-id requires at least one ID".into());
    }
    Ok(Some(ids))
}

fn parse_critical_tids(values: &[String]) -> Result<BTreeSet<u32>, String> {
    let mut tids = BTreeSet::new();
    for value in values {
        for item in value.split(',') {
            let tid = item.parse::<u32>().map_err(|_| {
                format!("invalid critical TID {item:?}; expected a positive decimal TID")
            })?;
            if tid == 0 {
                return Err("critical TID must be greater than zero".into());
            }
            tids.insert(tid);
        }
    }
    Ok(tids)
}

fn stats_map(obj: *const BpfObject) -> Result<c_int, String> {
    let name = CString::new("stats").unwrap();
    let map = unsafe { bpf_object__find_map_by_name(obj, name.as_ptr()) };
    if map.is_null() {
        return Err("BPF object has no stats map".into());
    }
    let fd = unsafe { bpf_map__fd(map) };
    if fd < 0 {
        return Err("could not obtain stats map FD".into());
    }
    Ok(fd)
}

fn percpu_values(fd: c_int, key: u32, stride: usize, cpus: usize) -> io::Result<Vec<u64>> {
    let mut raw = vec![0u64; (stride * cpus).div_ceil(8)];
    if unsafe { bpf_map_lookup_elem(fd, (&key as *const u32).cast(), raw.as_mut_ptr().cast()) } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok((0..cpus).map(|cpu| raw[cpu * stride / 8]).collect())
}

fn possible_cpus() -> io::Result<usize> {
    let cpus = unsafe { libbpf_num_possible_cpus() };
    if cpus <= 0 || cpus > 1_000_000 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid possible CPU count",
        ));
    }
    Ok(cpus as usize)
}

fn lookup_histogram(fd: c_int) -> io::Result<[u64; 9]> {
    // Kernel PERCPU values use round_up(value_size, 8) bytes per possible CPU.
    let cpus = possible_cpus()?;
    let stride = telemetry::percpu_stride(std::mem::size_of::<u64>());
    let mut totals = [0u64; 9];
    for (bucket, total) in totals.iter_mut().enumerate() {
        let per_cpu = percpu_values(fd, bucket as u32, stride, cpus)?;
        *total = telemetry::aggregate_per_cpu(&per_cpu);
    }
    Ok(totals)
}

fn lookup_route_histograms(fd: c_int) -> io::Result<[[u64; 9]; 4]> {
    let cpus = possible_cpus()?;
    let stride = telemetry::percpu_stride(std::mem::size_of::<u64>());
    let mut totals = [[0u64; 9]; 4];
    for (route, bins) in totals.iter_mut().enumerate() {
        for (bucket, total) in bins.iter_mut().enumerate() {
            let key = (route * 9 + bucket) as u32;
            let per_cpu = percpu_values(fd, key, stride, cpus)?;
            *total = telemetry::aggregate_per_cpu(&per_cpu);
        }
    }
    Ok(totals)
}

fn map_fd(obj: *const BpfObject, name: &str) -> Option<c_int> {
    let name = CString::new(name).ok()?;
    let map = unsafe { bpf_object__find_map_by_name(obj, name.as_ptr()) };
    if map.is_null() {
        return None;
    }
    let fd = unsafe { bpf_map__fd(map) };
    (fd >= 0).then_some(fd)
}

fn read_stats(fd: c_int) -> Option<ClawStats> {
    let key: u32 = 0;
    let mut s = ClawStats::default();
    if unsafe {
        bpf_map_lookup_elem(
            fd,
            (&key as *const u32).cast(),
            (&mut s as *mut ClawStats).cast(),
        )
    } == 0
    {
        Some(s)
    } else {
        None
    }
}

fn quantile_label(hist: &[u64; 9], percentile: u32) -> String {
    match telemetry::quantile_upper_us(hist, percentile) {
        None => "NA".into(),
        Some(u64::MAX) => ">=16000 (unbounded)".into(),
        Some(bound) => bound.to_string(),
    }
}

#[derive(Clone, Copy, Default)]
struct HistSnapshots {
    overall: [u64; 9],
    game: [u64; 9],
    routes: [[u64; 9]; 4],
    overall_at_ns: u64,
    game_at_ns: u64,
    routes_at_ns: u64,
    overall_valid: bool,
    game_valid: bool,
    routes_valid: bool,
}

#[derive(Clone, Copy)]
struct PreviousStats {
    at_ns: u64,
    stats: ClawStats,
    hist: HistSnapshots,
}

fn print_stats(
    fd: c_int,
    hist_fd: Option<c_int>,
    game_hist_fd: Option<c_int>,
    route_hist_fd: Option<c_int>,
    previous: &mut Option<PreviousStats>,
) {
    if let Some(s) = read_stats(fd) {
        let now = monotonic_ns().unwrap_or(0);
        let hist_result = hist_fd.and_then(|fd| lookup_histogram(fd).ok());
        let game_hist_result = game_hist_fd.and_then(|fd| lookup_histogram(fd).ok());
        let route_hist_result = route_hist_fd.and_then(|fd| lookup_route_histograms(fd).ok());
        let hist_read_ok = hist_result.is_some();
        let game_hist_read_ok = game_hist_result.is_some();
        let route_hist_read_ok = route_hist_result.is_some();
        let previous_hist = previous.as_ref().map(|p| p.hist).unwrap_or_default();
        let hist = hist_result.unwrap_or(previous_hist.overall);
        let game_hist = game_hist_result.unwrap_or(previous_hist.game);
        let route_hist = route_hist_result.unwrap_or(previous_hist.routes);
        let (
            elapsed_s,
            delta_starts,
            delta_migrations,
            delta_hist,
            delta_game_hist,
            delta_game_dispatch_p,
            delta_game_dispatch_e,
            delta_game_runtime_p,
            delta_game_runtime_e,
            delta_route_hist,
            hist_span_s,
            game_hist_span_s,
            route_hist_span_s,
        ) = if let Some(prev) = *previous {
            let elapsed = now.saturating_sub(prev.at_ns) as f64 / 1e9;
            let starts = s.running_starts.saturating_sub(prev.stats.running_starts);
            let migrations = s.migrations.saturating_sub(prev.stats.migrations);
            (
                elapsed,
                starts,
                migrations,
                if hist_read_ok && prev.hist.overall_valid {
                    telemetry::histogram_delta(&hist, &prev.hist.overall)
                } else {
                    [0; 9]
                },
                if game_hist_read_ok && prev.hist.game_valid {
                    telemetry::histogram_delta(&game_hist, &prev.hist.game)
                } else {
                    [0; 9]
                },
                s.game_dispatch_to_P
                    .saturating_sub(prev.stats.game_dispatch_to_P),
                s.game_dispatch_to_E
                    .saturating_sub(prev.stats.game_dispatch_to_E),
                s.game_runtime_slices_P
                    .saturating_sub(prev.stats.game_runtime_slices_P),
                s.game_runtime_slices_E
                    .saturating_sub(prev.stats.game_runtime_slices_E),
                std::array::from_fn(|route| {
                    if route_hist_read_ok && prev.hist.routes_valid {
                        telemetry::histogram_delta(&route_hist[route], &prev.hist.routes[route])
                    } else {
                        [0; 9]
                    }
                }),
                if hist_read_ok && prev.hist.overall_valid {
                    now.saturating_sub(prev.hist.overall_at_ns) as f64 / 1e9
                } else {
                    0.0
                },
                if game_hist_read_ok && prev.hist.game_valid {
                    now.saturating_sub(prev.hist.game_at_ns) as f64 / 1e9
                } else {
                    0.0
                },
                if route_hist_read_ok && prev.hist.routes_valid {
                    now.saturating_sub(prev.hist.routes_at_ns) as f64 / 1e9
                } else {
                    0.0
                },
            )
        } else {
            (
                0.0,
                0,
                0,
                [0; 9],
                [0; 9],
                0,
                0,
                0,
                0,
                [[0; 9]; 4],
                0.0,
                0.0,
                0.0,
            )
        };
        let migration_per_1000 =
            telemetry::transitions_per_1000_starts(delta_migrations, delta_starts);
        let starts_per_s = if elapsed_s > 0.0 {
            delta_starts as f64 / elapsed_s
        } else {
            0.0
        };
        let transitions_per_s = if elapsed_s > 0.0 {
            delta_migrations as f64 / elapsed_s
        } else {
            0.0
        };
        let route_pending = telemetry::route_pending_estimate(
            &s.route_enqueued,
            &s.route_started,
            &s.route_canceled,
        );
        let (route_enqueued_delta, route_started_delta, route_canceled_delta) =
            previous.map_or(([0; 4], [0; 4], [0; 4]), |prev| {
                (
                    telemetry::array_counter_delta(&s.route_enqueued, &prev.stats.route_enqueued),
                    telemetry::array_counter_delta(&s.route_started, &prev.stats.route_started),
                    telemetry::array_counter_delta(&s.route_canceled, &prev.stats.route_canceled),
                )
            });
        eprintln!(
            "scx_lunar metrics: timestamp_ns={} interval_s={:.6} delta_running_starts={} running_starts_per_s={:.3} delta_observed_cpu_transitions={} observed_cpu_transitions_per_s={:.3} observed_cpu_transitions_per_1000_starts={:.3} periodic_candidates={} critical_runtime_slices_P={} critical_runtime_slices_E={} actual_migrations={} migration_P_to_P={} migration_E_to_E={} migration_P_to_E={} migration_E_to_P={} local_fast_attempted={} local_fast_inserted={} run_ns={} queue_wait_ns={} queue_wait_hist_read_ok={} game_queue_wait_hist_read_ok={} route_wait_hist_read_ok={} queue_wait_hist_span_s={:.6} game_queue_wait_hist_span_s={:.6} route_wait_hist_span_s={:.6} queue_wait_hist={:?} queue_wait_hist_delta={:?} queue_wait_p50_upper_us={} queue_wait_p95_upper_us={} queue_wait_p99_upper_us={} game_queue_wait_hist={:?} game_queue_wait_hist_delta={:?} game_queue_wait_p50_upper_us={} game_queue_wait_p95_upper_us={} game_queue_wait_p99_upper_us={} route_exact_wait_hist={:?} route_exact_wait_hist_delta={:?} route_exact_wait_p50_upper_us={} route_exact_wait_p95_upper_us={} route_exact_wait_p99_upper_us={} route_cluster_wait_hist={:?} route_cluster_wait_hist_delta={:?} route_cluster_wait_p50_upper_us={} route_cluster_wait_p95_upper_us={} route_cluster_wait_p99_upper_us={} route_global_wait_hist={:?} route_global_wait_hist_delta={:?} route_global_wait_p50_upper_us={} route_global_wait_p95_upper_us={} route_global_wait_p99_upper_us={} route_fast_direct_wait_hist={:?} route_fast_direct_wait_hist_delta={:?} route_fast_direct_wait_p50_upper_us={} route_fast_direct_wait_p95_upper_us={} route_fast_direct_wait_p99_upper_us={} route_enqueued={:?} route_enqueued_delta={:?} route_started={:?} route_started_delta={:?} route_canceled={:?} route_canceled_delta={:?} route_pending_approx={:?} route_max_completed_wait_ns={:?} game_dispatch_P={} game_dispatch_E={} delta_game_dispatch_P={} delta_game_dispatch_E={} game_runtime_slices_P={} game_runtime_slices_E={} delta_game_runtime_slices_P={} delta_game_runtime_slices_E={} game_E_route_overflow={} game_E_route_no_eligible_P={} game_E_route_battery={} game_E_route_other={} queued_approx={} dsq_dispatches={} errors={} empty_masks={} affinity_route_exact={} affinity_route_cluster={} affinity_route_global={} dispatch_by_class={:?} routed_to_P_by_class={:?} routed_to_E_by_class={:?} runtime_p_ns={:?} runtime_e_ns={:?} class_deadline_selected={} aged_background_served={} fallback_rotations={} group_lookups={} group_lookup_failures={} group_adjustments={}",
            now, elapsed_s, delta_starts, starts_per_s, delta_migrations, transitions_per_s, migration_per_1000,
            s.periodic_candidates, s.critical_p, s.critical_e, s.migrations, s.migration_p_to_p, s.migration_e_to_e, s.migration_p_to_e, s.migration_e_to_p, s.local_fast_attempted, s.local_fast_inserted, s.run_ns, s.queue_wait_ns, hist_read_ok as u8, game_hist_read_ok as u8, route_hist_read_ok as u8, hist_span_s, game_hist_span_s, route_hist_span_s, hist, delta_hist,
            quantile_label(&delta_hist, 50), quantile_label(&delta_hist, 95), quantile_label(&delta_hist, 99), game_hist, delta_game_hist,
            quantile_label(&delta_game_hist, 50), quantile_label(&delta_game_hist, 95), quantile_label(&delta_game_hist, 99),
            route_hist[0], delta_route_hist[0], quantile_label(&delta_route_hist[0], 50), quantile_label(&delta_route_hist[0], 95), quantile_label(&delta_route_hist[0], 99),
            route_hist[1], delta_route_hist[1], quantile_label(&delta_route_hist[1], 50), quantile_label(&delta_route_hist[1], 95), quantile_label(&delta_route_hist[1], 99),
            route_hist[2], delta_route_hist[2], quantile_label(&delta_route_hist[2], 50), quantile_label(&delta_route_hist[2], 95), quantile_label(&delta_route_hist[2], 99),
            route_hist[3], delta_route_hist[3], quantile_label(&delta_route_hist[3], 50), quantile_label(&delta_route_hist[3], 95), quantile_label(&delta_route_hist[3], 99),
            s.route_enqueued, route_enqueued_delta, s.route_started, route_started_delta,
            s.route_canceled, route_canceled_delta, route_pending, s.route_max_wait_ns,
            s.game_dispatch_to_P, s.game_dispatch_to_E, delta_game_dispatch_p, delta_game_dispatch_e, s.game_runtime_slices_P, s.game_runtime_slices_E, delta_game_runtime_p, delta_game_runtime_e,
            s.game_e_overflow, s.game_e_no_eligible_p, s.game_e_battery, s.game_e_other,
            s.queued, s.dispatches, s.errors, s.empty_masks,
            s.affinity_route_exact, s.affinity_route_cluster, s.affinity_route_global,
            s.dispatch_by_class, s.routed_to_p, s.routed_to_e, s.runtime_p_ns, s.runtime_e_ns, s.class_deadline_selected, s.aged_background_served, s.fallback_rotations, s.group_lookups, s.group_lookup_failures, s.group_adjustments
        );
        eprintln!(
            "scx_lunar identity/migration metrics: critical_tagged_starts={} critical_identity_mismatches={} tagged_game_migrations_p2p_e2e_p2e_e2p={:?} untagged_game_migrations_p2p_e2e_p2e_e2p={:?}",
            s.critical_tagged_starts, s.critical_identity_mismatches,
            [s.tagged_game_migration_p_to_p, s.tagged_game_migration_e_to_e, s.tagged_game_migration_p_to_e, s.tagged_game_migration_e_to_p],
            [s.untagged_game_migration_p_to_p, s.untagged_game_migration_e_to_e, s.untagged_game_migration_p_to_e, s.untagged_game_migration_e_to_p]
        );
        eprintln!(
            "scx_lunar clutch metrics: deadline_warps={} starvation_selections={} root_deadline_updates={} group_vtime_insertions={} group_vtime_clamps={} slice_policy_selections={} deadline_fallbacks={} thread_vtime_decays={} group_blocked_samples={} group_pending_samples={} group_interactivity_charges={} group_lane_enqueued={} group_lane_dispatched={} group_collisions={} group_lane_fallbacks={} group_lane_starvation={}",
            s.deadline_warps, s.starvation_selections, s.root_deadline_updates,
            s.group_vtime_insertions, s.group_vtime_clamps, s.slice_policy_selections,
            s.deadline_fallbacks, s.thread_vtime_decays, s.group_blocked_samples,
            s.group_pending_samples, s.group_interactivity_charges, s.group_lane_enqueued, s.group_lane_dispatched, s.group_collisions, s.group_lane_fallbacks, s.group_lane_starvation
        );
        println!("scx_lunar group arbitration: group_slot_enqueued={} group_slot_pulled={} group_slot_allocated={} group_slot_exhausted={} group_slots_compared={} group_starve_picks={} group_legacy_fallback={}", s.group_slot_enqueued, s.group_slot_pulled, s.group_slot_allocated, s.group_slot_exhausted, s.group_slots_compared, s.group_starve_picks, s.group_legacy_fallback);
        println!("scx_lunar edge metrics: edge_latency_samples={} edge_move_p_to_e={} edge_move_e_to_p={} edge_preferred_kept={} edge_game_denied={} edge_hysteresis_prevented={} edge_decision_p_to_e={} edge_decision_e_to_p={} edge_cross_enqueued_p={} edge_cross_enqueued_e={} edge_cross_started_p={} edge_cross_started_e={} edge_cross_canceled_p={} edge_cross_canceled_e={} edge_foreign_started_p={} edge_foreign_started_e={} edge_reclaimed_enqueue_p={} edge_reclaimed_enqueue_e={} edge_steal_attempts={} edge_steal_successes={}",
            s.edge_latency_samples, s.edge_move_p_to_e, s.edge_move_e_to_p, s.edge_preferred_kept,
            s.edge_game_denied, s.edge_hysteresis_prevented, s.edge_decision_p_to_e, s.edge_decision_e_to_p,
            s.edge_cross_enqueued_p, s.edge_cross_enqueued_e, s.edge_cross_started_p, s.edge_cross_started_e,
            s.edge_cross_canceled_p, s.edge_cross_canceled_e, s.edge_foreign_started_p, s.edge_foreign_started_e,
            s.edge_reclaimed_enqueue_p, s.edge_reclaimed_enqueue_e, s.edge_steal_attempts, s.edge_steal_successes);
        println!("scx_lunar lavd metrics: lavd_deadline_boosted={} lavd_slice_short={} lavd_slice_long={} lavd_estimator_samples={}", s.lavd_deadline_boosted, s.lavd_slice_short, s.lavd_slice_long, s.lavd_estimator_samples);
        *previous = Some(PreviousStats {
            at_ns: now,
            stats: s,
            hist: HistSnapshots {
                overall: hist,
                game: game_hist,
                routes: route_hist,
                overall_at_ns: if hist_read_ok {
                    now
                } else {
                    previous_hist.overall_at_ns
                },
                game_at_ns: if game_hist_read_ok {
                    now
                } else {
                    previous_hist.game_at_ns
                },
                routes_at_ns: if route_hist_read_ok {
                    now
                } else {
                    previous_hist.routes_at_ns
                },
                overall_valid: hist_read_ok || previous_hist.overall_valid,
                game_valid: game_hist_read_ok || previous_hist.game_valid,
                routes_valid: route_hist_read_ok || previous_hist.routes_valid,
            },
        });
    } else {
        eprintln!(
            "scx_lunar metrics unavailable: {}",
            io::Error::last_os_error()
        );
    }
}

fn read(path: &str) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_owned())
}

fn inspect() -> Profile {
    let dmi = read("/sys/class/dmi/id/product_name").unwrap_or_else(|| "unknown".into());
    let online = read("/sys/devices/system/cpu/online")
        .and_then(|s| parse_cpu_list(&s).ok())
        .unwrap_or(0);
    let allowed = read("/sys/fs/cgroup/cpuset.cpus.effective")
        .or_else(|| {
            read("/proc/self/status").and_then(|s| {
                s.lines().find_map(|line| {
                    line.strip_prefix("Cpus_allowed_list:")
                        .map(str::trim)
                        .map(str::to_owned)
                })
            })
        })
        .or_else(|| read("/sys/devices/system/cpu/online"))
        .and_then(|s| parse_cpu_list(&s).ok())
        .unwrap_or(0);
    let core_type_paths: [String; 8] =
        std::array::from_fn(|cpu| format!("/sys/devices/system/cpu/cpu{cpu}/topology/core_type"));
    // Treat an existence-check error as present: only confirmed absence of every
    // core_type file permits the narrow capacity fallback.
    let core_type_files_present: [bool; 8] = std::array::from_fn(|cpu| {
        Path::new(&core_type_paths[cpu])
            .try_exists()
            .unwrap_or(true)
    });
    let core_types: [Option<u32>; 8] = std::array::from_fn(|cpu| {
        read(&core_type_paths[cpu]).and_then(|s| profile::parse_core_type(&s))
    });
    let cpu_capacities: [Option<u32>; 8] = std::array::from_fn(|cpu| {
        read(&format!("/sys/devices/system/cpu/cpu{cpu}/cpu_capacity"))
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|capacity| *capacity > 0)
    });
    let state = read("/sys/kernel/sched_ext/state");
    let cgroup2 = Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
    classify(
        dmi,
        online,
        allowed,
        core_types,
        core_type_files_present,
        cpu_capacities,
        state,
        cgroup2,
    )
}

fn show(p: &Profile) {
    println!(
        "scx_lunar profile: {}",
        if p.compatible {
            "compatible (read-only check)"
        } else {
            "INCOMPATIBLE"
        }
    );
    println!("  DMI: {}", p.dmi);
    println!(
        "  online: {}  allowed: {}",
        fmt_mask(p.online),
        fmt_mask(p.allowed)
    );
    println!(
        "  effective P: {}  effective E: {}",
        fmt_mask(p.p_effective),
        fmt_mask(p.e_effective)
    );
    println!(
        "  topology evidence: {}",
        match p.topology_evidence {
            profile::TopologyEvidence::SysfsCoreType =>
                "sysfs core_type validated (Intel core type values)",
            profile::TopologyEvidence::SysfsCpuCapacityFallback =>
                "sysfs cpu_capacity fallback validated (capacity is not hardware CPUID)",
            profile::TopologyEvidence::Unavailable => "unavailable or mismatched",
        }
    );
    println!(
        "  sched_ext: {}",
        p.sched_ext_state.as_deref().unwrap_or("unavailable")
    );
    println!(
        "  cgroup v2: {}",
        if p.cgroup2 { "mounted" } else { "not detected" }
    );
    for reason in &p.reasons {
        println!("  blocked: {reason}");
    }
}
fn fmt_mask(mask: u64) -> String {
    (0..8)
        .filter(|cpu| mask & (1 << cpu) != 0)
        .map(|cpu| cpu.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Gaming = 0,
    Balanced = 1,
    Battery = 2,
    GamingStrict = 3,
}
fn parse_mode(value: &str) -> Result<Mode, String> {
    match value {
        "gaming" => Ok(Mode::Gaming),
        "balanced" => Ok(Mode::Balanced),
        "battery" => Ok(Mode::Battery),
        "gaming-strict" => Ok(Mode::GamingStrict),
        _ => Err(format!(
            "unknown mode {value:?}; expected gaming, gaming-strict, balanced, or battery"
        )),
    }
}

fn activate(
    object_path: &str,
    mode: Mode,
    local_fast_path: bool,
    idle_efficiency_enabled: bool,
    require_full_topology: bool,
    game_app_ids: Option<BTreeSet<u32>>,
    game_process_name: Option<String>,
    critical_tids: BTreeSet<u32>,
) -> Result<ActivationExit, String> {
    let steam_uid = resolve_steam_uid(
        unsafe { getuid() },
        std::env::var("CLAW_STEAM_UID").ok().as_deref(),
        std::env::var("SUDO_UID").ok().as_deref(),
    )?;
    let scope_root = cgroup_app_slice(steam_uid);
    if !scope_root.is_dir() {
        return Err(format!(
            "Steam cgroup directory {} is unavailable; verify CLAW_STEAM_UID/SUDO_UID and that the Steam user's systemd app.slice exists",
            scope_root.display()
        ));
    }
    let p = inspect();
    if !p.compatible {
        return Err(format!("profile check failed: {}", p.reasons.join("; ")));
    }
    if require_full_topology
        && (p.online != hotplug::EXPECTED_MASK || p.allowed != hotplug::EXPECTED_MASK)
    {
        return Err(format!(
            "recovery activation requires online and allowed masks 0xff (observed online {}, allowed {})",
            fmt_mask(p.online),
            fmt_mask(p.allowed)
        ));
    }
    if p.sched_ext_state.as_deref() != Some("disabled") {
        return Err(
            "sched_ext is active or its state is unknown; refusing to replace a scheduler".into(),
        );
    }
    let snapshot_options = SnapshotOptions {
        app_ids: game_app_ids.clone(),
        process_name: game_process_name.clone(),
    };
    let initial_scope = read_scope_snapshot(&scope_root, &snapshot_options)
        .map_err(|error| format!("Steam scope scan failed; critical tags refused: {error}"))?;
    let mut critical_identities = BTreeMap::new();
    for tid in critical_tids {
        let starttime = initial_scope.get(&tid).copied().ok_or_else(|| {
            format!("critical TID {tid} is not a member of the configured Steam scope snapshot")
        })?;
        if steam::current_starttime(Path::new("/proc"), tid)
            .ok()
            .flatten()
            != Some(starttime)
        {
            return Err(format!(
                "critical TID {tid} starttime changed during validation; retry activation"
            ));
        }
        if mode == Mode::GamingStrict {
            let mask =
                tid_allowed_mask(tid).map_err(|error| format!("critical TID {tid}: {error}"))?;
            if mask & p.p_effective == 0 {
                return Err(format!(
                    "critical TID {tid} has no eligible P CPU in gaming-strict; tag refused"
                ));
            }
        }
        critical_identities.insert(tid, starttime);
    }
    if mode == Mode::GamingStrict {
        let options = SnapshotOptions {
            app_ids: game_app_ids.clone(),
            process_name: game_process_name.clone(),
        };
        let tasks = read_scope_snapshot(&scope_root, &options)
            .map_err(|error| format!("strict preflight scope scan failed: {error}"))?;
        for (tid, identity) in tasks {
            if steam::current_starttime(Path::new("/proc"), tid)
                .ok()
                .flatten()
                != Some(identity)
            {
                return Err("strict preflight task identity changed; retry activation".into());
            }
            let mask = tid_allowed_mask(tid)
                .map_err(|error| format!("strict preflight TID {tid}: {error}"))?;
            if mask & p.p_effective == 0 {
                return Err(format!("strict preflight refused: GAME TID {tid} has no eligible P CPU; task affinity was preserved"));
            }
        }
    }
    let path = CString::new(object_path).map_err(|_| "object path contains NUL".to_string())?;
    let obj = unsafe { bpf_object__open_file(path.as_ptr(), ptr::null()) };
    if obj.is_null() {
        return Err(format!(
            "libbpf could not open BPF object: {}",
            io::Error::last_os_error()
        ));
    }
    let open_err = unsafe { libbpf_get_error(obj.cast()) };
    if open_err != 0 {
        return Err(format_libbpf_error("libbpf object open failed", open_err));
    }
    let _object_guard = LoadedObject(obj);
    verify_object_abi(obj)?;
    let loaded = unsafe { bpf_object__load(obj) };
    if loaded != 0 {
        return Err(format_libbpf_error(
            "BPF load/verifier failed",
            loaded as c_long,
        ));
    }
    let qos_name = CString::new("tid_qos").unwrap();
    let qos_map_ptr = unsafe { bpf_object__find_map_by_name(obj, qos_name.as_ptr()) };
    if qos_map_ptr.is_null() {
        return Err("BPF object has no tid_qos map".into());
    }
    let qos_fd = unsafe { bpf_map__fd(qos_map_ptr) };
    if qos_fd < 0 {
        return Err("could not obtain tid_qos map FD".into());
    }
    let map_name = CString::new("active_config").unwrap();
    let map = unsafe { bpf_object__find_map_by_name(obj, map_name.as_ptr()) };
    if map.is_null() {
        return Err("BPF object has no active_config map".into());
    }
    let mut cfg = ClawConfig {
        abi_version: LUNAR_ABI_VERSION,
        cpu_count: 8,
        online_mask: p.online,
        allowed_mask: p.allowed,
        p_mask: 0x0f,
        e_mask: 0xf0,
        generation: 1,
        mode: mode as u32,
        reserved: (if local_fast_path {
            LUNAR_LOCAL_FAST_FLAG
        } else {
            0
        }) | (if initial_scope.is_empty() {
            0
        } else {
            LUNAR_GAME_ACTIVE_FLAG
        }),
    };
    let key: u32 = 0;
    let fd = unsafe { bpf_map__fd(map) };
    let update = unsafe {
        bpf_map_update_elem(
            fd,
            (&key as *const u32).cast(),
            (&cfg as *const ClawConfig).cast(),
            0,
        )
    };
    if update != 0 {
        return Err(format!(
            "failed to publish the complete ABI v25 profile: {}",
            io::Error::last_os_error()
        ));
    }
    let ops_name = CString::new("scx_lunar_ops").unwrap();
    let ops = unsafe { bpf_object__find_map_by_name(obj, ops_name.as_ptr()) };
    if ops.is_null() {
        return Err("BPF object has no scx_lunar_ops struct_ops map".into());
    }
    if require_full_topology {
        let current = inspect();
        if current.online != hotplug::EXPECTED_MASK
            || current.allowed != hotplug::EXPECTED_MASK
            || read_online_mask() != Some(hotplug::EXPECTED_MASK)
        {
            return Err(format!(
                "CPU topology changed before struct_ops attach (online {}, allowed {}); object was not attached",
                fmt_mask(current.online),
                fmt_mask(current.allowed)
            ));
        }
    }
    let link = unsafe { bpf_map__attach_struct_ops(ops) };
    if link.is_null() {
        return Err(format!(
            "sched_ext struct_ops attach failed: {}",
            io::Error::last_os_error()
        ));
    }
    let link_err = unsafe { libbpf_get_error(link.cast()) };
    if link_err != 0 {
        return Err(format_libbpf_error(
            "sched_ext struct_ops attach failed",
            link_err,
        ));
    }
    let _link_guard = AttachedLink(link);
    eprintln!("scx_lunar attached in {mode:?} mode; local fast path {}; explicit critical TIDs {}; Steam scopes are scanned every 250 ms. Critical tags require stable identity across two scans. Send SIGINT or SIGTERM for controlled detach.", if local_fast_path { "opted in (GAME prev-CPU, critical GAME may scan P)" } else { "disabled" }, critical_identities.len());
    let mut scope_tracker = ScopeTracker::with_critical_tids(critical_identities);
    let mut qos_map = FdMap(qos_fd);
    let metrics_fd = stats_map(obj).ok();
    let hist_fd = map_fd(obj, "queue_wait_hist");
    let game_hist_fd = map_fd(obj, "game_queue_wait_hist");
    let route_hist_fd = map_fd(obj, "route_wait_hist");
    let mut previous = None;
    let mut game_activity = game_activity::GameActivity::new(!initial_scope.is_empty());
    let mut idle_efficiency = idle_efficiency_enabled.then(idle_efficiency::IdleEfficiency::new);
    if idle_efficiency_enabled {
        eprintln!(
            "scx_lunar idle: 15s low-load gate enabled; EPP-only, no CPU hotplug or Turbo changes"
        );
    }
    let mut last_metrics = 0u64;
    let mut last_non_full_topology = None;
    while !STOP_REQUESTED.load(Ordering::Relaxed) {
        let ready = unsafe { poll(ptr::null_mut(), 0, steam::SCAN_INTERVAL_MS as c_int) };
        if ready < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("activation wait failed: {err}"));
        }
        if STOP_REQUESTED.load(Ordering::Relaxed) {
            break;
        }
        if read_online_mask().is_some_and(|mask| mask != hotplug::EXPECTED_MASK) {
            last_non_full_topology = Some(Instant::now());
        }
        if read("/sys/kernel/sched_ext/state").as_deref() != Some("enabled") {
            return Ok(ActivationExit::SchedExtExited {
                saw_non_full_topology: last_non_full_topology
                    .is_some_and(|at| at.elapsed() <= Duration::from_secs(15)),
            });
        }
        match read_scope_snapshot(&scope_root, &snapshot_options).and_then(|snapshot| {
            if let Some(idle) = idle_efficiency.as_mut() { idle.tick(Some(!snapshot.is_empty())); }
            let now = monotonic_ns()?;
            game_activity.reconcile(
                Ok(!snapshot.is_empty()),
                |active| {
                    let reserved = cfg.reserved;
                    cfg.reserved = game_activity::flags(reserved, active, LUNAR_GAME_ACTIVE_FLAG);
                    let result = unsafe { bpf_map_update_elem(fd,
                        (&key as *const u32).cast(), (&cfg as *const ClawConfig).cast(), 0) };
                    if result != 0 {
                        cfg.reserved = reserved;
                        return Err(io::Error::last_os_error());
                    }
                    eprintln!("scx_lunar: Steam GAME_ACTIVE={active}; dynamic interactive placement updated");
                    Ok(())
                },
                || scope_tracker.reconcile(&snapshot, now, &mut qos_map).map(|_| ()),
            )?;
            if now.saturating_sub(last_metrics) >= 1_000_000_000 {
                if let Some(fd) = metrics_fd { print_stats(fd, hist_fd, game_hist_fd, route_hist_fd, &mut previous); }
                last_metrics = now;
            }
            Ok(())
        }) {
            Ok(()) => (),
            Err(err) => {
                if let Some(idle) = idle_efficiency.as_mut() { idle.tick(None); }
                eprintln!("scx_lunar: Steam scope scan/update failed; expiring entries provide fallback: {err}");
            },
        }
    }
    drop(_link_guard);
    eprintln!("scx_lunar detached; kernel scheduler fallback is now in control");
    Ok(ActivationExit::Stopped)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActivationExit {
    Stopped,
    SchedExtExited { saw_non_full_topology: bool },
}

fn install_stop_handlers() {
    STOP_REQUESTED.store(false, Ordering::Relaxed);
    unsafe {
        signal(2, request_stop); // SIGINT
        signal(15, request_stop); // SIGTERM
    }
}

fn read_online_mask() -> Option<u64> {
    read("/sys/devices/system/cpu/online").and_then(|value| parse_cpu_list(&value).ok())
}

fn wait_for_full_topology() -> Result<(), String> {
    let mut gate = hotplug::StableTopology::default();
    loop {
        if hotplug::gate_decision(STOP_REQUESTED.load(Ordering::Relaxed), false)
            == hotplug::GateDecision::Stop
        {
            return Ok(());
        }
        let profile = inspect();
        let online = read_online_mask().unwrap_or(0);
        let stable = gate.observe(online, profile.allowed, profile.online);
        match hotplug::gate_decision(STOP_REQUESTED.load(Ordering::Relaxed), stable) {
            hotplug::GateDecision::Stop | hotplug::GateDecision::Attach => return Ok(()),
            hotplug::GateDecision::Wait => (),
        }
        eprintln!(
            "scx_lunar recovery waiting for stable 4P+4E topology (online {}, allowed {})",
            fmt_mask(online),
            fmt_mask(profile.allowed)
        );
        interruptible_wait(Duration::from_millis(500))?;
    }
}

fn interruptible_wait(duration: Duration) -> Result<(), String> {
    let timeout = duration.as_millis().min(c_int::MAX as u128) as c_int;
    let result = unsafe { poll(ptr::null_mut(), 0, timeout) };
    if result < 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(format!("supervisor wait failed: {error}"));
        }
    }
    Ok(())
}

fn activate_with_hotplug_recovery(
    object_path: &str,
    mode: Mode,
    local_fast_path: bool,
    idle_efficiency_enabled: bool,
    game_app_ids: Option<BTreeSet<u32>>,
    game_process_name: Option<String>,
    critical_tids: BTreeSet<u32>,
) -> Result<(), String> {
    let mut failed_attempts = 0u32;
    loop {
        if STOP_REQUESTED.load(Ordering::Relaxed) {
            return Ok(());
        }
        wait_for_full_topology()?;
        if STOP_REQUESTED.load(Ordering::Relaxed) {
            return Ok(());
        }
        match activate(
            object_path,
            mode,
            local_fast_path,
            idle_efficiency_enabled,
            true,
            game_app_ids.clone(),
            game_process_name.clone(),
            critical_tids.clone(),
        ) {
            Ok(ActivationExit::Stopped) => return Ok(()),
            Ok(ActivationExit::SchedExtExited {
                saw_non_full_topology,
            }) => {
                let online_after_exit = read_online_mask();
                if !hotplug::recovery_is_justified(saw_non_full_topology, online_after_exit) {
                    return Err("sched_ext exited while the full 0xff CPU topology remained online; treating this as an unexpected scheduler exit".into());
                }
                eprintln!("scx_lunar: sched_ext detached during an observed CPU topology change; waiting for stable 4P+4E topology before recovery");
                failed_attempts = 0;
            }
            Err(error) => {
                let online_after_error = read_online_mask();
                if online_after_error.is_some_and(|mask| mask != hotplug::EXPECTED_MASK) {
                    eprintln!("scx_lunar: activation interrupted by partial CPU topology; waiting for stable 4P+4E topology before retry: {error}");
                    failed_attempts = 0;
                    continue;
                }
                failed_attempts += 1;
                if failed_attempts >= 5 {
                    return Err(format!("activation failed {failed_attempts} times; stopping recovery retries: {error}"));
                }
                let delay = hotplug::retry_backoff(failed_attempts);
                eprintln!("scx_lunar: activation attempt {failed_attempts}/5 failed; retrying in {:.1}s: {error}", delay.as_secs_f64());
                interruptible_wait(delay)?;
            }
        }
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("check") | Some("status") | None => { let p = inspect(); show(&p); if !p.compatible { std::process::exit(2); } }
        Some("dry-run") => {
            let mut mode = Mode::GamingStrict;
            let mut app_ids = Vec::new();
            let mut process_name = None;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--mode" => {
                        let Some(value) = args.next() else {
                            eprintln!("--mode requires gaming|gaming-strict|balanced|battery");
                            std::process::exit(2);
                        };
                        mode = parse_mode(&value).unwrap_or_else(|error| {
                            eprintln!("{error}");
                            std::process::exit(2);
                        });
                    }
                    "--game-app-id" => {
                        let Some(value) = args.next() else {
                            eprintln!("--game-app-id requires an ID (repeatable or comma-separated)");
                            std::process::exit(2);
                        };
                        app_ids.push(value);
                    }
                    "--game-process-name" => {
                        let Some(value) = args.next() else {
                            eprintln!("--game-process-name requires an exact executable basename");
                            std::process::exit(2);
                        };
                        process_name = Some(
                            steam::validate_process_name(&value).unwrap_or_else(|error| {
                                eprintln!("{error}");
                                std::process::exit(2);
                            }),
                        );
                    }
                    _ => {
                        eprintln!("usage: lunarctl dry-run [--mode gaming|gaming-strict|balanced|battery] [--game-app-id ID[,ID...]] [--game-process-name BASENAME]");
                        std::process::exit(2);
                    }
                }
            }
            let game_app_ids = parse_app_ids(&app_ids).unwrap_or_else(|error| {
                eprintln!("{error}");
                std::process::exit(2);
            });
            if let Err(error) = dry_run(mode, game_app_ids, process_name) {
                eprintln!("dry-run failed: {error}");
                std::process::exit(2);
            }
        }
        Some("monitor") => {
            let path = args.next();
            if args.next().is_some() || path.is_none() { eprintln!("usage: lunarctl monitor <pinned-stats-map>"); std::process::exit(2); }
            if let Err(err) = monitor_pinned_stats(&path.unwrap()) { eprintln!("monitor failed: {err}"); std::process::exit(2); }
        }
        Some("verify") => {
            let object = args.next();
            if args.next().is_some() || object.is_none() { eprintln!("usage: lunarctl verify <BPF-object>"); std::process::exit(2); }
            if let Err(err) = verify(object.as_deref().unwrap()) { eprintln!("BPF verifier validation failed: {err}"); std::process::exit(2); }
            println!("BPF object loaded successfully; this verifies load acceptance only, not scheduler policy correctness");
        }
        Some("activate") => {
            let object = args.next(); let mut mode = Mode::Gaming; let mut local_fast_path = false; let mut idle_efficiency_enabled = false;
            let mut recover_hotplug = false;
            let mut app_ids = Vec::new(); let mut process_name = None; let mut critical_tid_args = Vec::new();
            while let Some(arg) = args.next() { if arg == "--mode" { let Some(value) = args.next() else { eprintln!("--mode requires gaming|gaming-strict|balanced|battery"); std::process::exit(2); }; mode = parse_mode(&value).unwrap_or_else(|e| { eprintln!("{e}"); std::process::exit(2); }); } else if arg == "--local-fast-path" { local_fast_path = true; } else if arg == "--idle-efficiency" { idle_efficiency_enabled = true; } else if arg == "--recover-hotplug" { recover_hotplug = true; } else if arg == "--critical-tid" { let Some(value) = args.next() else { eprintln!("--critical-tid requires a decimal TID (repeatable or comma-separated)"); std::process::exit(2); }; critical_tid_args.push(value); } else if arg == "--game-app-id" { let Some(value) = args.next() else { eprintln!("--game-app-id requires an ID (repeatable or comma-separated)"); std::process::exit(2); }; app_ids.push(value); } else if arg == "--game-process-name" { let Some(value) = args.next() else { eprintln!("--game-process-name requires an exact executable basename"); std::process::exit(2); }; process_name = Some(steam::validate_process_name(&value).unwrap_or_else(|e| { eprintln!("{e}"); std::process::exit(2); })); } else { eprintln!("unexpected activate argument {arg:?}"); std::process::exit(2); } }
            if object.is_none() { eprintln!("usage: lunarctl activate <scx_lunar.bpf.o> [--mode gaming|gaming-strict|balanced|battery] [--local-fast-path] [--idle-efficiency] [--recover-hotplug] [--critical-tid TID[,TID...]] [--game-app-id ID[,ID...]] [--game-process-name BASENAME]"); std::process::exit(2); }
            let game_app_ids = parse_app_ids(&app_ids).unwrap_or_else(|e| { eprintln!("{e}"); std::process::exit(2); });
            let critical_tids = parse_critical_tids(&critical_tid_args).unwrap_or_else(|e| { eprintln!("{e}"); std::process::exit(2); });
            install_stop_handlers();
            let result = if recover_hotplug {
                activate_with_hotplug_recovery(object.as_deref().unwrap(), mode, local_fast_path, idle_efficiency_enabled, game_app_ids, process_name, critical_tids)
            } else {
                activate(object.as_deref().unwrap(), mode, local_fast_path, idle_efficiency_enabled, false, game_app_ids, process_name, critical_tids).and_then(|exit| match exit {
                    ActivationExit::Stopped => Ok(()),
                    ActivationExit::SchedExtExited { .. } => Err("sched_ext exited while active; inspect the kernel journal for its exit reason".into()),
                })
            };
            if let Err(err) = result { eprintln!("activation refused/failed: {err}"); std::process::exit(2); }
        }
        Some("help") | Some("--help") | Some("-h") => println!("lunarctl check|status|dry-run [--mode gaming|gaming-strict|balanced|battery] [--game-app-id ID[,ID...]] [--game-process-name BASENAME]|monitor <pinned-stats-map>|verify <BPF-object>|activate <scx_lunar.bpf.o> [--mode gaming|gaming-strict|balanced|battery] [--local-fast-path] [--idle-efficiency] [--recover-hotplug] [--critical-tid TID[,TID...]] [--game-app-id ID[,ID...]] [--game-process-name BASENAME]\ncheck/status and dry-run are read-only; dry-run reports an affinity-based estimate for selected Steam GAME TIDs and omits live queue pressure. monitor is read-only. verify loads the object for verifier validation without attaching sched_ext. Activation defaults to gaming and all Steam scopes; no thread is critical by default. --critical-tid is opt-in and requires current membership in the configured Steam snapshot, stable starttime across two scans, and P eligibility in gaming-strict. TID tags are checked against task_struct.start_boottime in BPF. LAVD task deadlines and slices adapt within the existing QoS class; no automatic QoS promotion. The experimental local fast path is disabled unless explicitly requested and uses eligible GAME previous P CPU (other P only for explicitly critical GAME). --recover-hotplug keeps the supervisor alive across observed partial CPU topology and waits for stable 4P+4E before reattaching."),
        Some(command) => { eprintln!("unknown command {command:?}"); std::process::exit(2); }
    }
}

fn verify(object_path: &str) -> Result<(), String> {
    let path = CString::new(object_path).map_err(|_| "object path contains NUL".to_string())?;
    let obj = unsafe { bpf_object__open_file(path.as_ptr(), ptr::null()) };
    if obj.is_null() {
        return Err(format!(
            "libbpf could not open BPF object: {}",
            io::Error::last_os_error()
        ));
    }
    let open_err = unsafe { libbpf_get_error(obj.cast()) };
    if open_err != 0 {
        return Err(format_libbpf_error("libbpf object open failed", open_err));
    }
    let _object_guard = LoadedObject(obj);
    verify_object_abi(obj)?;
    let loaded = unsafe { bpf_object__load(obj) };
    if loaded != 0 {
        return Err(format_libbpf_error(
            "BPF load/verifier failed",
            loaded as c_long,
        ));
    }
    Ok(())
}

fn abi_from_map_name(name: &str) -> Option<u32> {
    name.strip_prefix("lunar_abi_v")?.parse().ok()
}

/// Inspect libbpf map metadata from the opened ELF, before loading any BPF
/// program into the kernel. The inert version marker guards mode semantics
/// as well as map layouts, without requiring BPF privileges.
fn verify_object_abi(obj: *const BpfObject) -> Result<(), String> {
    let mut found = Vec::new();
    let mut map = ptr::null();
    loop {
        map = unsafe { bpf_object__next_map(obj, map) };
        if map.is_null() {
            break;
        }
        let name_ptr = unsafe { bpf_map__name(map) };
        if name_ptr.is_null() {
            continue;
        }
        let name = unsafe { std::ffi::CStr::from_ptr(name_ptr) }.to_string_lossy();
        if let Some(version) = abi_from_map_name(&name) {
            found.push(version);
        }
    }
    found.sort_unstable();
    found.dedup();
    validate_object_abi_markers(LUNAR_ABI_VERSION, &found)
}

fn validate_object_abi_markers(expected: u32, found: &[u32]) -> Result<(), String> {
    match found {
        [version] if *version == expected => Ok(()),
        [] => Err(format!(
            "BPF object ABI mismatch: expected {expected}, found missing version marker"
        )),
        [version] => Err(format!(
            "BPF object ABI mismatch: expected {expected}, found {version}"
        )),
        versions => Err(format!(
            "BPF object ABI mismatch: expected {expected}, found ambiguous markers {versions:?}"
        )),
    }
}

fn format_libbpf_error(context: &str, code: c_long) -> String {
    if code < 0 {
        let errno = (-code) as i32;
        format!(
            "{context} (errno {errno}: {})",
            io::Error::from_raw_os_error(errno)
        )
    } else {
        format!("{context} (libbpf error {code})")
    }
}

fn monitor_pinned_stats(path: &str) -> Result<(), String> {
    let path = CString::new(path).map_err(|_| "map path contains NUL".to_string())?;
    let fd = unsafe { bpf_obj_get(path.as_ptr()) };
    if fd < 0 {
        return Err(format!(
            "could not open pinned stats map: {}",
            io::Error::last_os_error()
        ));
    }
    print_stats(fd, None, None, None, &mut None);
    unsafe {
        close(fd);
    }
    Ok(())
}
unsafe extern "C" {
    fn close(fd: c_int) -> c_int;
    fn signal(signal: c_int, handler: extern "C" fn(c_int)) -> usize;
}

struct AttachedLink(*mut BpfLink);
impl Drop for AttachedLink {
    fn drop(&mut self) {
        unsafe {
            bpf_link__destroy(self.0);
        }
    }
}
struct LoadedObject(*mut BpfObject);
impl Drop for LoadedObject {
    fn drop(&mut self) {
        unsafe {
            bpf_object__close(self.0);
        }
    }
}

#[cfg(test)]
mod abi_tests {
    use super::{
        abi_from_map_name, dry_run_choice, parse_app_ids, parse_critical_tids,
        parse_tid_allowed_mask, resolve_steam_uid, validate_object_abi_markers, ClawConfig,
        ClawStats, DryRunChoice, Mode, LUNAR_ABI_VERSION,
    };
    use crate::steam::QosEntry;
    use crate::telemetry::RouteTag;
    use std::collections::BTreeSet;
    #[test]
    fn rust_config_matches_c_map_abi_v25_size() {
        assert_eq!(LUNAR_ABI_VERSION, 25);
        assert!(validate_object_abi_markers(LUNAR_ABI_VERSION, &[25]).is_ok());
        assert!(validate_object_abi_markers(LUNAR_ABI_VERSION, &[24]).is_err());
        assert_eq!(std::mem::size_of::<ClawConfig>(), 56);
        assert_eq!(std::mem::align_of::<ClawConfig>(), 8);
        assert_eq!(std::mem::offset_of!(ClawConfig, online_mask), 8);
        assert_eq!(std::mem::offset_of!(ClawConfig, generation), 40);
        assert_eq!(std::mem::offset_of!(ClawConfig, mode), 48);
    }

    #[test]
    fn object_abi_metadata_distinguishes_v07_from_v06_fixture() {
        assert_eq!(abi_from_map_name("lunar_abi_v22"), Some(22));
        assert_eq!(abi_from_map_name("lunar_abi_v9"), Some(9)); // synthetic v07 object marker
        assert_eq!(abi_from_map_name("active_config"), None);
        assert!(validate_object_abi_markers(22, &[22]).is_ok());
        assert!(validate_object_abi_markers(22, &[21]).is_err());
        assert!(validate_object_abi_markers(22, &[11]).is_err());
        assert_eq!(
            validate_object_abi_markers(22, &[9]).unwrap_err(),
            "BPF object ABI mismatch: expected 22, found 9"
        );
        assert!(validate_object_abi_markers(17, &[])
            .unwrap_err()
            .contains("found missing version marker"));
        assert_eq!(parse_app_ids(&[]).unwrap(), None);
        assert_eq!(
            parse_app_ids(&["1407200,570".into(), "730".into()])
                .unwrap()
                .unwrap()
                .into_iter()
                .collect::<Vec<_>>(),
            vec![570, 730, 1_407_200]
        );
        assert!(parse_app_ids(&["1407200x".into()]).is_err());
        assert_eq!(
            parse_critical_tids(&["123,456".into(), "123".into()]).unwrap(),
            BTreeSet::from([123, 456])
        );
        assert!(parse_critical_tids(&["0".into()]).is_err());
        assert!(parse_critical_tids(&["abc".into()]).is_err());
    }

    #[test]
    fn rust_qos_and_metrics_match_c_map_abi() {
        assert_eq!(std::mem::size_of::<QosEntry>(), 32);
        assert_eq!(std::mem::align_of::<QosEntry>(), 8);
        assert_eq!(std::mem::offset_of!(QosEntry, expires_ns), 8);
        assert_eq!(std::mem::offset_of!(QosEntry, generation), 16);
        assert_eq!(std::mem::offset_of!(QosEntry, starttime_ticks), 24);
        assert_eq!(std::mem::size_of::<ClawStats>(), 1080);
        assert_eq!(std::mem::align_of::<ClawStats>(), 8);
        assert_eq!(std::mem::offset_of!(ClawStats, lavd_deadline_boosted), 1048);
        assert_eq!(std::mem::offset_of!(ClawStats, lavd_slice_short), 1056);
        assert_eq!(std::mem::offset_of!(ClawStats, lavd_slice_long), 1064);
        assert_eq!(
            std::mem::offset_of!(ClawStats, lavd_estimator_samples),
            1072
        );

        assert_eq!(std::mem::offset_of!(ClawStats, dispatch_by_class), 64);
        assert_eq!(std::mem::offset_of!(ClawStats, runtime_p_ns), 112);
        assert_eq!(std::mem::offset_of!(ClawStats, runtime_e_ns), 152);
        assert_eq!(std::mem::offset_of!(ClawStats, periodic_candidates), 192);
        assert_eq!(std::mem::offset_of!(ClawStats, migration_p_to_e), 240);
        assert_eq!(std::mem::offset_of!(ClawStats, routed_to_p), 256);
        assert_eq!(std::mem::offset_of!(ClawStats, routed_to_e), 304);
        assert_eq!(std::mem::offset_of!(ClawStats, game_e_overflow), 352);
        assert_eq!(std::mem::offset_of!(ClawStats, local_fast_attempted), 384);
        assert_eq!(std::mem::offset_of!(ClawStats, running_starts), 416);
        assert_eq!(std::mem::offset_of!(ClawStats, affinity_route_exact), 424);
        assert_eq!(std::mem::offset_of!(ClawStats, affinity_route_cluster), 432);
        assert_eq!(std::mem::offset_of!(ClawStats, affinity_route_global), 440);
        assert_eq!(std::mem::offset_of!(ClawStats, route_enqueued), 448);
        assert_eq!(std::mem::offset_of!(ClawStats, route_started), 480);
        assert_eq!(std::mem::offset_of!(ClawStats, route_canceled), 512);
        assert_eq!(std::mem::offset_of!(ClawStats, route_max_wait_ns), 544);
        assert_eq!(std::mem::offset_of!(ClawStats, game_e_no_eligible_p), 360);
        assert_eq!(std::mem::offset_of!(ClawStats, critical_tagged_starts), 576);
        assert_eq!(
            std::mem::offset_of!(ClawStats, untagged_game_migration_e_to_p),
            648
        );
        assert_eq!(
            std::mem::offset_of!(ClawStats, class_deadline_selected),
            656
        );
        assert_eq!(std::mem::offset_of!(ClawStats, group_adjustments), 696);
        assert_eq!(std::mem::offset_of!(ClawStats, deadline_warps), 704);
        assert_eq!(std::mem::offset_of!(ClawStats, deadline_fallbacks), 752);
        assert_eq!(std::mem::offset_of!(ClawStats, thread_vtime_decays), 760);
        assert_eq!(std::mem::offset_of!(ClawStats, edge_latency_samples), 768);
        assert_eq!(std::mem::offset_of!(ClawStats, edge_decision_e_to_p), 824);
        assert_eq!(std::mem::offset_of!(ClawStats, edge_cross_enqueued_p), 832);
        assert_eq!(std::mem::offset_of!(ClawStats, edge_steal_successes), 888);
        assert_eq!(std::mem::offset_of!(ClawStats, edge_cross_started_p), 896);
        assert_eq!(std::mem::offset_of!(ClawStats, group_blocked_samples), 928);
        assert_eq!(std::mem::offset_of!(ClawStats, group_pending_samples), 936);
        assert_eq!(
            std::mem::offset_of!(ClawStats, group_interactivity_charges),
            944
        );
        assert_eq!(std::mem::offset_of!(ClawStats, group_lane_enqueued), 952);
        assert_eq!(std::mem::offset_of!(ClawStats, group_slot_enqueued), 992);
        assert_eq!(std::mem::offset_of!(ClawStats, group_slot_pulled), 1000);
        assert_eq!(std::mem::offset_of!(ClawStats, group_slot_allocated), 1008);
        assert_eq!(std::mem::offset_of!(ClawStats, group_slot_exhausted), 1016);
        assert_eq!(std::mem::offset_of!(ClawStats, group_slots_compared), 1024);
        assert_eq!(std::mem::offset_of!(ClawStats, group_starve_picks), 1032);
        assert_eq!(std::mem::offset_of!(ClawStats, group_legacy_fallback), 1040);
        assert_eq!(std::mem::size_of::<ClawStats>(), 1080);
    }

    #[test]
    fn percpu_histogram_value_has_kernel_stride_alignment() {
        let value_size = std::mem::size_of::<u64>();
        let value_align = std::mem::align_of::<u64>();
        let kernel_stride = (value_size + 7) & !7;
        assert_eq!(value_align, 8);
        assert_eq!(kernel_stride, 8);
    }

    #[test]
    fn route_histogram_category_order_matches_reported_map_layout() {
        assert_eq!(RouteTag::Exact as usize, 0);
        assert_eq!(RouteTag::Cluster as usize, 1);
        assert_eq!(RouteTag::Global as usize, 2);
        assert_eq!(RouteTag::FastDirect as usize, 3);
        assert_eq!(4 * 9, 36);
    }

    #[test]
    fn steam_uid_resolution_prefers_explicit_then_sudo_then_unprivileged_uid() {
        assert_eq!(
            resolve_steam_uid(0, Some("1001"), Some("1002")).unwrap(),
            1001
        );
        assert_eq!(resolve_steam_uid(0, None, Some("1002")).unwrap(), 1002);
        assert_eq!(resolve_steam_uid(1003, None, None).unwrap(), 1003);
    }

    #[test]
    fn steam_uid_resolution_rejects_invalid_or_root_fallbacks() {
        assert!(resolve_steam_uid(0, None, None)
            .unwrap_err()
            .contains("CLAW_STEAM_UID"));
        assert!(resolve_steam_uid(1010, Some("bad"), None)
            .unwrap_err()
            .contains("CLAW_STEAM_UID"));
        assert!(resolve_steam_uid(0, None, Some("0"))
            .unwrap_err()
            .contains("non-root"));
    }

    #[test]
    fn supported_modes_parse_and_unknown_modes_fail_closed() {
        use super::{parse_mode, Mode};

        assert_eq!(parse_mode("gaming").unwrap(), Mode::Gaming);
        assert_eq!(parse_mode("gaming-strict").unwrap(), Mode::GamingStrict);
        assert_eq!(parse_mode("balanced").unwrap(), Mode::Balanced);
        assert_eq!(parse_mode("battery").unwrap(), Mode::Battery);
        assert!(parse_mode("strict").is_err());
        assert!(parse_mode("").is_err());
    }

    #[test]
    fn dry_run_cpu_mask_parser_reads_allowed_list_and_rejects_missing_or_invalid_data() {
        assert_eq!(
            parse_tid_allowed_mask("Name:\ttest\nCpus_allowed_list:\t0-3,6\n").unwrap(),
            0b0100_1111
        );
        assert!(parse_tid_allowed_mask("Name:\ttest\n").is_err());
        assert!(parse_tid_allowed_mask("Cpus_allowed_list:\t0-9\n").is_err());
    }

    #[test]
    fn dry_run_estimate_respects_mode_and_affinity() {
        let p = 0x0f;
        let e = 0xf0;
        assert_eq!(
            dry_run_choice(Mode::GamingStrict, p | e, p, e),
            DryRunChoice::PPreferred
        );
        assert_eq!(
            dry_run_choice(Mode::GamingStrict, e, p, e),
            DryRunChoice::StrictRequiresExit
        );
        assert_eq!(
            dry_run_choice(Mode::Battery, p | e, p, e),
            DryRunChoice::EPreferredOrAffinityFallback
        );
        assert_eq!(
            dry_run_choice(Mode::Balanced, p, 0, e),
            DryRunChoice::NoEligibleCpu
        );
    }
}
