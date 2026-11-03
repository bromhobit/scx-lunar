#!/usr/bin/env python3
"""Read-only affinity evidence for one explicitly selected Steam app scope."""
import argparse
import collections
import datetime
import json
import re
from pathlib import Path


def status(path):
    return dict(line.split(":", 1) for line in path.read_text().splitlines() if ":" in line)


def starttime(path):
    text = path.read_text()
    return int(text[text.rindex(")") + 1:].split()[19])


def collect(app_id, proc_root=Path("/proc"), sys_root=Path("/sys")):
    scope = re.compile(r"app-steam-app" + re.escape(app_id) + r"-[0-9]+\.scope")
    result = {"captured_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "app_id": app_id, "read_only": True, "processes": [], "skipped_processes": 0,
              "limitations": "Non-atomic proc snapshot; records masks, not their setter or scheduler performance."}
    for directory in sorted(proc_root.iterdir(), key=lambda p: (not p.name.isdecimal(), p.name)):
        if not directory.name.isdecimal():
            continue
        try:
            cgroup = directory.joinpath("cgroup").read_text()
            if not any(scope.fullmatch(part.strip()) for part in cgroup.split("/")):
                continue
            before = starttime(directory / "stat")
            info = status(directory / "status")
            masks = collections.Counter()
            skipped = 0
            for task in (directory / "task").iterdir():
                try:
                    identity = starttime(task / "stat")
                    mask = status(task / "status")["Cpus_allowed_list"].strip()
                    if starttime(task / "stat") != identity:
                        skipped += 1
                    else:
                        masks[mask] += 1
                except (OSError, ValueError, KeyError):
                    skipped += 1
            if starttime(directory / "stat") != before or directory.joinpath("cgroup").read_text() != cgroup:
                result["skipped_processes"] += 1
                continue
            result["processes"].append({"pid": int(directory.name), "ppid": int(info["PPid"]),
                "name": info["Name"].strip(), "starttime_ticks": before,
                "leader_allowed_cpus": info["Cpus_allowed_list"].strip(),
                "thread_mask_counts": dict(masks), "skipped_threads": skipped})
        except (OSError, ValueError, KeyError):
            result["skipped_processes"] += 1
    for label, path in (("pmu_performance_cpus", "devices/cpu_core/cpus"),
                        ("pmu_efficiency_cpus", "devices/cpu_atom/cpus"),
                        ("online_cpus", "devices/system/cpu/online")):
        try:
            result[label] = sys_root.joinpath(path).read_text().strip()
        except OSError:
            result[label] = None
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app-id", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9]+", args.app_id):
        parser.error("--app-id must contain decimal digits only")
    report = collect(args.app_id)
    print(json.dumps(report, indent=2))
    return 0 if report["processes"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
