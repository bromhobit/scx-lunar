#!/usr/bin/env python3
"""Convert scx_lunar metrics snapshots from stdin into interval CSV rows."""
import argparse
import csv
import datetime as dt
import glob
import re
import sys
from pathlib import Path

ARRAY_RE = re.compile(r"([A-Za-z0-9_]+)=\[([^]]*)\]")
SCALAR_RE = re.compile(r"([A-Za-z0-9_]+)=([^ ]+)")
HIST_FIELDS = [f"queue_wait_bin_{i}" for i in range(9)]
GAME_HIST_FIELDS = [f"game_queue_wait_bin_{i}" for i in range(9)]
ROUTES = ("exact", "cluster", "global", "fast_direct")


SCOPE_RE = re.compile(r"app-steam-app([0-9]+)-[0-9]+\.scope\Z")


def discover_app_ids(cgroup_root):
    """List numeric app IDs currently visible in Steam scope names; this does not identify a game."""
    found = set()
    for path in Path(cgroup_root).glob("**/app-steam-app*.scope"):
        match = SCOPE_RE.fullmatch(path.name)
        if path.is_dir() and match:
            found.add(match.group(1))
    return sorted(found, key=int)


def app_running(cgroup_root, app_id):
    if not re.fullmatch(r"[0-9]+", str(app_id)):
        return False
    pattern = f"{cgroup_root}/**/app-steam-app{app_id}-*.scope"
    return any(
        Path(path).is_dir() and SCOPE_RE.fullmatch(Path(path).name)
        for path in glob.glob(pattern, recursive=True)
    )


def parse_snapshot(line):
    if "scx_lunar metrics:" not in line:
        return None
    values = {k: v for k, v in SCALAR_RE.findall(line)}
    for key, body in ARRAY_RE.findall(line):
        values[key] = [int(x.strip()) for x in body.split(",") if x.strip()]
    try:
        values["timestamp_ns"] = int(values["timestamp_ns"])
        for key, value in list(values.items()):
            if key in ("timestamp_ns",) or isinstance(value, list):
                continue
            if re.fullmatch(r"-?\d+", value):
                values[key] = int(value)
            elif re.fullmatch(r"-?\d+(?:\.\d+)?", value):
                values[key] = float(value)
        return values
    except (KeyError, ValueError):
        return None


def quantile_upper_us(hist, pct):
    total = sum(hist)
    if not total:
        return ""
    rank = (total * pct + 99) // 100
    upper = [50, 100, 250, 500, 1000, 2000, 4000, 16000, "16ms+ (unbounded)"]
    seen = 0
    for count, bound in zip(hist, upper):
        seen += count
        if seen >= rank:
            return bound
    return upper[-1]


def counter_delta(current, previous):
    return current - previous if current >= previous else current


def rows(lines, mode, version, mangohud_csv=""):
    previous = None
    for line in lines:
        current = parse_snapshot(line)
        if current is None:
            continue
        if previous is None:
            previous = current
            continue
        dt_ns = current["timestamp_ns"] - previous["timestamp_ns"]
        if dt_ns <= 0:
            previous = current
            continue
        row = {
            "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
            "snapshot_monotonic_ns": current["timestamp_ns"],
            "interval_seconds": dt_ns / 1e9,
            "mode": mode,
            "version": version,
            "mangohud_csv": mangohud_csv,
            "scheduler_wait_metric": "enqueue_or_fast_insert_to_running",
            "queue_wait_hist_read_ok": current.get("queue_wait_hist_read_ok", 0),
            "game_queue_wait_hist_read_ok": current.get("game_queue_wait_hist_read_ok", 0),
            "route_wait_hist_read_ok": current.get("route_wait_hist_read_ok", 0),
            "queue_wait_hist_span_seconds": current.get("queue_wait_hist_span_s", 0),
            "game_queue_wait_hist_span_seconds": current.get("game_queue_wait_hist_span_s", 0),
            "route_wait_hist_span_seconds": current.get("route_wait_hist_span_s", 0),
        }
        for key, value in current.items():
            before = previous.get(key)
            if isinstance(value, int) and isinstance(before, int) and key not in ("timestamp_ns",):
                row[f"delta_{key}"] = counter_delta(value, before)
        if "actual_migrations" in current and "actual_migrations" in previous:
            row["delta_observed_cpu_transitions"] = counter_delta(current["actual_migrations"], previous["actual_migrations"])
        for source, prefix, fields in (("queue_wait_hist", "", HIST_FIELDS), ("game_queue_wait_hist", "game_", GAME_HIST_FIELDS)):
            cur, prev = current.get(source, []), previous.get(source, [])
            bins = [counter_delta(c, p) for c, p in zip(cur, prev)] if len(cur) == 9 and len(prev) == 9 else [0] * 9
            row[f"{prefix}queue_wait_samples"] = sum(bins)
            for field, value in zip(fields, bins):
                row[field] = value
            for pct in (50, 95, 99):
                row[f"{prefix}queue_wait_p{pct}_upper_us"] = quantile_upper_us(bins, pct)
        for route in ROUTES:
            cur = current.get(f"route_{route}_wait_hist", [])
            prev = previous.get(f"route_{route}_wait_hist", [])
            bins = [counter_delta(c, p) for c, p in zip(cur, prev)] if len(cur) == 9 and len(prev) == 9 else [0] * 9
            row[f"route_{route}_wait_samples"] = sum(bins)
            for bucket, value in enumerate(bins):
                row[f"route_{route}_wait_bin_{bucket}"] = value
            for pct in (50, 95, 99):
                row[f"route_{route}_wait_p{pct}_upper_us"] = quantile_upper_us(bins, pct)
        starts = row.get("delta_running_starts", 0)
        transitions = row.get("delta_observed_cpu_transitions", 0)
        row["observed_cpu_transitions_per_1000_starts"] = transitions * 1000.0 / starts if starts else 0.0
        yield row
        previous = current


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("gaming", "gaming-strict", "balanced", "battery"))
    parser.add_argument("--version")
    parser.add_argument("--app-id", help="explicit numeric Steam app ID; required for a performance-comparison recording")
    parser.add_argument("--list-app-ids", action="store_true", help="diagnostically list numeric IDs in currently visible Steam scopes")
    parser.add_argument("--cgroup-root", default="/sys/fs/cgroup")
    parser.add_argument("--mangohud-csv", default="", help="optional path recorded as run metadata")
    args = parser.parse_args()
    if args.list_app_ids:
        for app_id in discover_app_ids(args.cgroup_root):
            print(app_id)
        return 0
    if args.app_id is None:
        print("APP_ID_REQUIRED: pass --app-id explicitly; scope discovery cannot identify World of Tanks", file=sys.stderr)
        return 2
    if args.mode is None or args.version is None:
        print("RUN_METADATA_REQUIRED: pass --mode and --version for a performance-comparison recording", file=sys.stderr)
        return 2
    if not re.fullmatch(r"[0-9]+", args.app_id):
        print("INVALID_APP_ID: --app-id must contain decimal digits only", file=sys.stderr)
        return 2
    if not app_running(args.cgroup_root, args.app_id):
        print(f"GAME_NOT_RUNNING: Steam app {args.app_id} cgroup not found; refusing to record an A/B run", file=sys.stderr)
        return 2
    if args.mangohud_csv and not __import__("os").path.isfile(args.mangohud_csv):
        parser.error("--mangohud-csv must point to an existing CSV")
    output = csv.DictWriter(sys.stdout, fieldnames=[
        "timestamp_utc", "snapshot_monotonic_ns", "interval_seconds", "mode", "version", "mangohud_csv", "scheduler_wait_metric",
        "delta_running_starts", "delta_observed_cpu_transitions", "observed_cpu_transitions_per_1000_starts",
        "delta_game_dispatch_to_P", "delta_game_dispatch_to_E", "delta_game_runtime_slices_P", "delta_game_runtime_slices_E",
        "queue_wait_hist_read_ok", "game_queue_wait_hist_read_ok", "route_wait_hist_read_ok",
        "queue_wait_hist_span_seconds", "game_queue_wait_hist_span_seconds", "route_wait_hist_span_seconds",
        "queue_wait_samples", "queue_wait_p50_upper_us", "queue_wait_p95_upper_us", "queue_wait_p99_upper_us",
        *HIST_FIELDS, "game_queue_wait_samples", "game_queue_wait_p50_upper_us", "game_queue_wait_p95_upper_us", "game_queue_wait_p99_upper_us", *GAME_HIST_FIELDS,
        *[f"route_{route}_wait_{suffix}" for route in ROUTES for suffix in (
            "samples", *(f"bin_{bucket}" for bucket in range(9)), "p50_upper_us", "p95_upper_us", "p99_upper_us"
        )],
    ], extrasaction="ignore")
    output.writeheader()
    for row in rows(sys.stdin, args.mode, args.version, args.mangohud_csv):
        output.writerow(row)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
