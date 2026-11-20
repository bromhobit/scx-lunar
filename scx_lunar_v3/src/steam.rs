use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs, io,
    path::Path,
};

pub const STEAM_SCOPE_PREFIX: &str = "app-steam-app";
pub const TID_MAP_CAPACITY: usize = 65_536;
pub const QOS_TTL_NS: u64 = 3_000_000_000;
pub const SCAN_INTERVAL_MS: u64 = 250;
pub const QOS_CRITICAL_GAME: u32 = 1;

#[derive(Clone, Debug, Default)]
pub struct SnapshotOptions {
    /// None preserves historical all-Steam behavior; Some limits app IDs.
    pub app_ids: Option<BTreeSet<u32>>,
    /// Exact executable basename. This deliberately excludes launchers/helpers.
    pub process_name: Option<String>,
}

pub fn validate_process_name(value: &str) -> Result<String, String> {
    if value.is_empty() || value.contains('/') || value.contains('\\') || value.contains('\0') {
        return Err("game process name must be a non-empty executable basename".into());
    }
    Ok(value.to_owned())
}

/// Return TID -> process start time for selected Steam scopes. With a process
/// name, only threads whose TGID has an exact cmdline or /proc/<tgid>/exe
/// basename match and whose cgroup is inside that Steam scope are included.
/// Any unreadable cgroup tree/file aborts the snapshot so reconciliation cannot
/// mistake a partial scan for process exit.
pub fn snapshot(
    root: &Path,
    proc_root: &Path,
    options: &SnapshotOptions,
) -> io::Result<BTreeMap<u32, u64>> {
    let mut out = BTreeMap::new();
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = entry?;
        let ty = match entry.file_type() {
            Ok(ty) => ty,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let Some(app_id) = parse_scope_app_id(&name) else {
            continue;
        };
        if !ty.is_dir()
            || options
                .app_ids
                .as_ref()
                .is_some_and(|ids| !ids.contains(&app_id))
        {
            continue;
        }
        let mut tids = BTreeMap::new();
        walk_cgroup(&entry.path(), proc_root, &mut tids)?;
        if let Some(process_name) = options.process_name.as_deref() {
            // Process executable/cmdline checks are per TGID, not per TID.
            // The target scope can contain hundreds of threads per process.
            let mut process_matches_by_tgid = HashMap::new();
            for (tid, starttime) in tids {
                let Some(tgid) = proc_tgid(proc_root, tid)? else {
                    continue;
                };
                let identity_matches = if let Some(matches) = process_matches_by_tgid.get(&tgid) {
                    *matches
                } else {
                    let matches = process_matches(proc_root, tgid, process_name, root, &name)?;
                    process_matches_by_tgid.insert(tgid, matches);
                    matches
                };
                let member_before = proc_cgroup_matches_scope(proc_root, tid, root, &name)?;
                let start_after = proc_starttime(proc_root, tid)?;
                let tgid_after = proc_tgid(proc_root, tid)?.unwrap_or(0);
                let member_after = proc_cgroup_matches_scope(proc_root, tid, root, &name)?;
                if !identity_matches
                    || !same_thread_identity(
                        starttime,
                        tgid,
                        member_before,
                        start_after.unwrap_or(0),
                        tgid_after,
                        member_after,
                    )
                {
                    continue;
                }
                // The cgroup membership and stat starttime are sampled on both
                // sides of the commit check. procfs cannot make this atomic,
                // but a moved/reused TID is rejected in the common race cases.
                out.insert(tid, starttime);
            }
        } else {
            out.extend(tids);
        }
        if out.len() > TID_MAP_CAPACITY {
            return Err(io::Error::other(
                "Steam scope TID snapshot exceeds BPF map capacity",
            ));
        }
    }
    Ok(out)
}

fn parse_scope_app_id(name: &str) -> Option<u32> {
    let rest = name.strip_prefix(STEAM_SCOPE_PREFIX)?;
    let (app_id, pid) = rest.split_once('-')?;
    let pid = pid.strip_suffix(".scope")?;
    if app_id.is_empty()
        || !app_id.bytes().all(|b| b.is_ascii_digit())
        || pid.is_empty()
        || !pid.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    app_id.parse().ok()
}

fn walk_cgroup(dir: &Path, proc_root: &Path, out: &mut BTreeMap<u32, u64>) -> io::Result<()> {
    let threads = dir.join("cgroup.threads");
    let data = match fs::read_to_string(&threads) {
        Ok(data) => data,
        Err(e) if e.kind() == io::ErrorKind::NotFound && !dir.exists() => return Ok(()),
        Err(e) => return Err(e),
    };
    for line in data.lines() {
        let Ok(tid) = line.trim().parse::<u32>() else {
            continue;
        };
        if let Some(starttime) = proc_starttime(proc_root, tid)? {
            out.insert(tid, starttime);
        }
    }
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound && !dir.exists() => return Ok(()),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        match entry.file_type() {
            Ok(ty) if ty.is_dir() => walk_cgroup(&entry.path(), proc_root, out)?,
            Ok(_) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn proc_tgid(proc_root: &Path, tid: u32) -> io::Result<Option<u32>> {
    let status = match fs::read_to_string(proc_root.join(tid.to_string()).join("status")) {
        Ok(status) => status,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let tgid = status
        .lines()
        .find_map(|line| line.strip_prefix("Tgid:")?.trim().parse().ok())
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "proc status has no valid Tgid")
        })?;
    Ok(Some(tgid))
}

fn same_thread_identity(
    start_before: u64,
    tgid_before: u32,
    member_before: bool,
    start_after: u64,
    tgid_after: u32,
    member_after: bool,
) -> bool {
    start_before == start_after && tgid_before == tgid_after && member_before && member_after
}

fn basename_any(path: &str) -> Option<&str> {
    path.trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .filter(|part| !part.is_empty())
}

fn exact_basename(path: &str, expected: &str) -> bool {
    basename_any(path).is_some_and(|base| base.eq_ignore_ascii_case(expected))
}

fn cgroup_path_matches_scope(path: &str, root: &Path, scope_name: &str) -> bool {
    let root_parts: Vec<_> = root
        .components()
        .filter_map(|part| part.as_os_str().to_str())
        .filter(|part| *part != "/")
        .collect();
    let mount_end = root_parts
        .windows(3)
        .position(|parts| parts == ["sys", "fs", "cgroup"])
        .map(|index| index + 3)
        .or_else(|| {
            root_parts
                .iter()
                .position(|part| *part == "cgroup")
                .map(|i| i + 1)
        })
        .unwrap_or(root_parts.len().saturating_sub(1));
    let mut expected: Vec<_> = root_parts[mount_end..].to_vec();
    expected.push(scope_name);
    let actual: Vec<_> = Path::new(path)
        .components()
        .filter_map(|part| part.as_os_str().to_str())
        .filter(|part| *part != "/")
        .collect();
    actual.starts_with(&expected)
}

fn proc_cgroup_matches_scope(
    proc_root: &Path,
    pid: u32,
    root: &Path,
    scope_name: &str,
) -> io::Result<bool> {
    let cgroup = match fs::read_to_string(proc_root.join(pid.to_string()).join("cgroup")) {
        Ok(cgroup) => cgroup,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    Ok(cgroup.lines().any(|line| {
        let Some((hierarchy, path)) = line.split_once(':') else {
            return false;
        };
        let Some((controllers, path)) = path.split_once(':') else {
            return false;
        };
        hierarchy == "0"
            && controllers.is_empty()
            && cgroup_path_matches_scope(path, root, scope_name)
    }))
}

fn process_matches(
    proc_root: &Path,
    tgid: u32,
    expected: &str,
    cgroup_root: &Path,
    scope_name: &str,
) -> io::Result<bool> {
    let process = proc_root.join(tgid.to_string());
    // Validate the full app.slice-to-scope path prefix before considering
    // executable names; a same-named process from another user is ignored.
    if !proc_cgroup_matches_scope(proc_root, tgid, cgroup_root, scope_name)? {
        return Ok(false);
    }
    let cmdline_match = read_proc_bytes(&process.join("cmdline"))?.is_some_and(|bytes| {
        bytes
            .split(|b| *b == 0)
            .filter_map(|arg| std::str::from_utf8(arg).ok())
            .any(|arg| exact_basename(arg, expected))
    });
    let exe_match = match fs::read_link(process.join("exe")) {
        Ok(path) => path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    }
    .is_some_and(|name| exact_basename(&name, expected));
    Ok(cmdline_match || exe_match)
}

fn read_proc_bytes(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn proc_starttime(proc_root: &Path, tid: u32) -> io::Result<Option<u64>> {
    let stat = match fs::read_to_string(proc_root.join(tid.to_string()).join("stat")) {
        Ok(stat) => stat,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let Some(end) = stat.rfind(')') else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed proc stat",
        ));
    };
    let fields: Vec<_> = stat[end + 1..].split_whitespace().collect();
    let starttime = fields
        .get(19)
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "proc stat has invalid starttime",
            )
        })?;
    Ok(Some(starttime))
}

/// Read a thread's current starttime for callers that need to validate a
/// point-in-time TID snapshot against reuse before consuming adjacent proc data.
pub fn current_starttime(proc_root: &Path, tid: u32) -> io::Result<Option<u64>> {
    proc_starttime(proc_root, tid)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct QosEntry {
    pub qos_class: u32,
    pub reserved: u32,
    pub expires_ns: u64,
    pub generation: u64,
    pub starttime_ticks: u64,
}

pub trait QosMap {
    fn update(&mut self, tid: u32, value: QosEntry) -> io::Result<()>;
    fn delete(&mut self, tid: u32) -> io::Result<()>;
}

#[derive(Default)]
pub struct ScopeTracker {
    previous: BTreeMap<u32, u64>,
    critical_requested: BTreeMap<u32, u64>,
    critical_confirmations: BTreeMap<u32, u8>,
    generation: u64,
}

impl ScopeTracker {
    pub fn with_critical_tids(critical_requested: BTreeMap<u32, u64>) -> Self {
        Self {
            critical_requested,
            ..Self::default()
        }
    }

    pub fn reconcile<M: QosMap>(
        &mut self,
        current: &BTreeMap<u32, u64>,
        now_ns: u64,
        map: &mut M,
    ) -> io::Result<()> {
        self.generation = self.generation.wrapping_add(1).max(1);
        for (tid, starttime) in current {
            if self.previous.get(tid).is_some_and(|old| old != starttime) {
                map.delete(*tid)?;
            }
            let confirmed = if self.critical_requested.get(tid) == Some(starttime)
                && self.previous.get(tid) == Some(starttime)
            {
                let count = self.critical_confirmations.entry(*tid).or_default();
                *count = count.saturating_add(1).min(2);
                *count >= 1
            } else {
                self.critical_confirmations.remove(tid);
                false
            };
            let value = QosEntry {
                qos_class: 1,
                reserved: if confirmed { QOS_CRITICAL_GAME } else { 0 },
                expires_ns: now_ns.saturating_add(QOS_TTL_NS),
                generation: self.generation,
                starttime_ticks: *starttime,
            };
            map.update(*tid, value)?;
        }
        for tid in self.previous.keys() {
            if !current.contains_key(tid) {
                map.delete(*tid)?;
            }
        }
        self.previous = current.clone();
        self.critical_confirmations
            .retain(|tid, _| current.contains_key(tid));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::BTreeMap,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "scx-claw-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn stat(tid: u32, starttime: u64) -> String {
        let mut fields = vec!["S".to_string()];
        fields.extend((0..18).map(|_| "0".to_string()));
        fields.push(starttime.to_string());
        format!("{tid} (a thread name) {}\n", fields.join(" "))
    }
    fn write_thread(root: &Path, tid: u32, tgid: u32, starttime: u64, exe: &str) {
        let proc_dir = root.join("proc").join(tid.to_string());
        fs::create_dir_all(&proc_dir).unwrap();
        fs::write(proc_dir.join("stat"), stat(tid, starttime)).unwrap();
        fs::write(
            proc_dir.join("status"),
            format!("Name:\ttest\nTgid:\t{tgid}\n"),
        )
        .unwrap();
        fs::write(
            proc_dir.join("cgroup"),
            "0::/user/app.slice/app-steam-app1407200-16212.scope\n",
        )
        .unwrap();
        if tid == tgid {
            fs::write(proc_dir.join("cmdline"), format!("{exe}\0--arg\0")).unwrap();
            #[cfg(unix)]
            std::os::unix::fs::symlink(exe, proc_dir.join("exe")).unwrap();
        }
    }
    fn root(temp: &Temp) -> PathBuf {
        temp.0.join("cgroup/user/app.slice")
    }
    #[derive(Default)]
    struct FakeMap {
        entries: BTreeMap<u32, QosEntry>,
        deletes: Vec<u32>,
    }
    impl QosMap for FakeMap {
        fn update(&mut self, tid: u32, value: QosEntry) -> io::Result<()> {
            self.entries.insert(tid, value);
            Ok(())
        }
        fn delete(&mut self, tid: u32) -> io::Result<()> {
            self.entries.remove(&tid);
            self.deletes.push(tid);
            Ok(())
        }
    }

    #[test]
    fn filters_app_ids_and_exact_process_threads_but_keeps_default_scope_behavior() {
        let temp = Temp::new();
        let root = root(&temp);
        let scope = root.join("app-steam-app1407200-16212.scope");
        let other = root.join("app-steam-app570-1.scope");
        fs::create_dir_all(scope.join("nested")).unwrap();
        fs::create_dir_all(&other).unwrap();
        fs::write(scope.join("cgroup.threads"), "101\n102\n103\n105\n").unwrap();
        fs::write(scope.join("nested/cgroup.threads"), "104\n").unwrap();
        fs::write(other.join("cgroup.threads"), "201\n").unwrap();
        write_thread(&temp.0, 101, 101, 1, "S:\\game\\WorldOfTanks.exe");
        write_thread(&temp.0, 102, 101, 2, "");
        write_thread(&temp.0, 103, 103, 3, "C:\\wgc.exe");
        write_thread(&temp.0, 104, 104, 4, "C:\\other.exe");
        write_thread(&temp.0, 105, 101, 6, "");
        fs::write(
            temp.0.join("proc/105/cgroup"),
            "0::/different-user/app.slice/app-steam-app1407200-16212.scope\n",
        )
        .unwrap();
        write_thread(&temp.0, 201, 201, 5, "C:\\other.exe");
        let options = SnapshotOptions {
            app_ids: Some(BTreeSet::from([1_407_200])),
            process_name: Some("WorldOfTanks.exe".into()),
        };
        assert_eq!(
            snapshot(&root, &temp.0.join("proc"), &options).unwrap(),
            BTreeMap::from([(101, 1), (102, 2)])
        );
        let filtered = SnapshotOptions {
            app_ids: Some(BTreeSet::from([1_407_200])),
            process_name: None,
        };
        assert_eq!(
            snapshot(&root, &temp.0.join("proc"), &filtered)
                .unwrap()
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            vec![101, 102, 103, 104, 105]
        );
        assert_eq!(
            snapshot(&root, &temp.0.join("proc"), &SnapshotOptions::default())
                .unwrap()
                .len(),
            6
        );
    }

    #[test]
    fn process_basename_is_exact_and_validated() {
        assert!(validate_process_name("WorldOfTanks.exe").is_ok());
        assert!(validate_process_name("wot").is_ok());
        assert!(validate_process_name("WorldOfTanks.exe.old").is_ok());
        for bad in ["", "../game.exe", "dir\\game.exe", "a\0b"] {
            assert!(validate_process_name(bad).is_err());
        }
        assert!(!exact_basename(
            "C:\\Program Files\\wgc.exe",
            "WorldOfTanks.exe"
        ));
        assert!(!exact_basename(
            "/games/WorldOfTanks.exe.old",
            "WorldOfTanks.exe"
        ));
        assert!(exact_basename(
            "S:\\games\\WorldOfTanks.exe",
            "worldoftanks.exe"
        ));
    }

    #[test]
    fn commit_identity_check_rejects_tid_reuse_and_membership_changes() {
        assert!(same_thread_identity(10, 20, true, 10, 20, true));
        assert!(!same_thread_identity(10, 20, true, 11, 21, true));
        assert!(!same_thread_identity(10, 20, true, 10, 20, false));
        assert!(!same_thread_identity(10, 20, false, 10, 20, true));
    }

    #[test]
    fn proc_identity_read_errors_abort_snapshot_instead_of_looking_like_exit() {
        let temp = Temp::new();
        let root = root(&temp);
        let scope = root.join("app-steam-app1407200-16212.scope");
        fs::create_dir_all(&scope).unwrap();
        fs::write(scope.join("cgroup.threads"), "301\n").unwrap();
        write_thread(&temp.0, 301, 301, 1, "C:\\game.exe");
        let proc_cgroup = temp.0.join("proc/301/cgroup");
        fs::remove_file(&proc_cgroup).unwrap();
        fs::create_dir(&proc_cgroup).unwrap();
        let options = SnapshotOptions {
            app_ids: Some(BTreeSet::from([1_407_200])),
            process_name: Some("game.exe".into()),
        };
        assert!(snapshot(&root, &temp.0.join("proc"), &options).is_err());
    }

    #[test]
    fn game_startup_and_disappearance_return_empty_or_populated_scans() {
        let temp = Temp::new();
        let root = root(&temp);
        let scope = root.join("app-steam-app1407200-16212.scope");
        fs::create_dir_all(&scope).unwrap();
        fs::write(scope.join("cgroup.threads"), "").unwrap();
        let options = SnapshotOptions {
            app_ids: None,
            process_name: Some("game.exe".into()),
        };
        assert!(snapshot(&root, &temp.0.join("proc"), &options)
            .unwrap()
            .is_empty());
        fs::write(scope.join("cgroup.threads"), "301\n").unwrap();
        write_thread(&temp.0, 301, 301, 1, "C:\\game.exe");
        assert_eq!(
            snapshot(&root, &temp.0.join("proc"), &options)
                .unwrap()
                .len(),
            1
        );
        fs::write(scope.join("cgroup.threads"), "").unwrap();
        assert!(snapshot(&root, &temp.0.join("proc"), &options)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn incomplete_nested_scan_fails_without_destructive_reconcile() {
        let temp = Temp::new();
        let root = root(&temp);
        let scope = root.join("app-steam-app570-123.scope");
        let child = scope.join("nested");
        fs::create_dir_all(&child).unwrap();
        fs::write(scope.join("cgroup.threads"), "101\n").unwrap();
        fs::write(child.join("cgroup.threads"), "").unwrap();
        write_thread(&temp.0, 101, 101, 1, "game.exe");
        let opts = SnapshotOptions::default();
        let proc_root = temp.0.join("proc");
        let first = snapshot(&root, &proc_root, &opts).unwrap();
        let mut tracker = ScopeTracker::default();
        let mut map = FakeMap::default();
        tracker.reconcile(&first, 1, &mut map).unwrap();
        fs::remove_file(child.join("cgroup.threads")).unwrap();
        assert!(snapshot(&root, &proc_root, &opts).is_err()); // nested file absent
        assert!(map.entries.contains_key(&101));
        fs::remove_dir_all(&scope).unwrap();
        let removed = snapshot(&root, &proc_root, &opts).unwrap();
        tracker.reconcile(&removed, 2, &mut map).unwrap();
        assert!(!map.entries.contains_key(&101));
    }

    #[test]
    fn disappearance_and_tid_reuse_are_reconciled() {
        let mut tracker = ScopeTracker::default();
        let mut map = FakeMap::default();
        tracker
            .reconcile(&BTreeMap::from([(42, 1)]), 10, &mut map)
            .unwrap();
        let first_generation = map.entries[&42].generation;
        tracker
            .reconcile(&BTreeMap::from([(42, 2)]), 20, &mut map)
            .unwrap();
        assert_ne!(map.entries[&42].generation, first_generation);
        assert_eq!(map.entries[&42].expires_ns, 20 + QOS_TTL_NS);
        tracker.reconcile(&BTreeMap::new(), 30, &mut map).unwrap();
        assert!(!map.entries.contains_key(&42));
        assert_eq!(map.deletes, vec![42, 42]);
    }

    #[test]
    fn absent_root_is_empty_snapshot() {
        let temp = Temp::new();
        assert!(snapshot(
            &temp.0.join("absent"),
            &temp.0.join("proc"),
            &SnapshotOptions::default()
        )
        .unwrap()
        .is_empty());
    }

    #[test]
    fn critical_tag_requires_stable_scope_identity_for_two_scans_and_expires_on_exit() {
        let mut tracker = ScopeTracker::with_critical_tids(BTreeMap::from([(101, 42)]));
        let current = BTreeMap::from([(101, 42)]);
        let mut map = FakeMap::default();
        tracker.reconcile(&current, 1, &mut map).unwrap();
        assert_eq!(map.entries[&101].reserved, 0);
        tracker.reconcile(&current, 250_000_001, &mut map).unwrap();
        assert_eq!(map.entries[&101].reserved, QOS_CRITICAL_GAME);
        assert_eq!(map.entries[&101].starttime_ticks, 42);
        tracker
            .reconcile(&BTreeMap::new(), 500_000_001, &mut map)
            .unwrap();
        assert!(!map.entries.contains_key(&101));
    }

    #[test]
    fn requested_tid_with_reused_starttime_is_never_critical() {
        let mut tracker = ScopeTracker::with_critical_tids(BTreeMap::from([(101, 42)]));
        let mut map = FakeMap::default();
        let current = BTreeMap::from([(101, 43)]);
        tracker.reconcile(&current, 1, &mut map).unwrap();
        tracker.reconcile(&current, 250_000_001, &mut map).unwrap();
        assert_eq!(map.entries[&101].reserved, 0);
        assert_eq!(map.entries[&101].starttime_ticks, 43);
    }
}
