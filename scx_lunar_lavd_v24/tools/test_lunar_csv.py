import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("lunar_csv", Path(__file__).with_name("lunar_csv.py"))
csvtool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(csvtool)


def snapshot(ts, starts, migrations, hist, exact=None, cluster=None, global_route=None, fast=None):
    empty = "[0, 0, 0, 0, 0, 0, 0, 0, 0]"
    return ("scx_lunar metrics: timestamp_ns={} interval_s=1.0 delta_running_starts=1 "
            "delta_observed_cpu_transitions=1 observed_cpu_transitions_per_1000_starts=1.0 "
            "running_starts={} actual_migrations={} queue_wait_hist_read_ok=1 game_queue_wait_hist_read_ok=1 route_wait_hist_read_ok=1 queue_wait_hist_span_s=1.0 game_queue_wait_hist_span_s=1.0 route_wait_hist_span_s=1.0 queue_wait_hist={} game_queue_wait_hist={} "
            "route_exact_wait_hist={} route_cluster_wait_hist={} route_global_wait_hist={} route_fast_direct_wait_hist={} "
            "game_dispatch_P={} game_dispatch_E={} game_runtime_slices_P={} game_runtime_slices_E={}").format(
                ts, starts, migrations, hist, hist, exact or empty, cluster or empty,
                global_route or empty, fast or empty, starts, starts, starts, starts)


class CsvTests(unittest.TestCase):
    def test_interval_histogram_quantiles_and_normalization(self):
        lines = [snapshot(1_000_000_000, 10, 2, "[1, 0, 0, 0, 0, 0, 0, 0, 0]",
                          global_route="[1, 0, 0, 0, 0, 0, 0, 0, 0]"),
                 snapshot(2_000_000_000, 30, 7, "[2, 1, 1, 0, 0, 0, 0, 0, 0]",
                          global_route="[2, 1, 1, 0, 0, 0, 0, 0, 0]")]
        row = list(csvtool.rows(lines, "gaming", "0.5"))[0]
        self.assertEqual(row["delta_running_starts"], 20)
        self.assertEqual(row["delta_observed_cpu_transitions"], 5)
        self.assertEqual(row["observed_cpu_transitions_per_1000_starts"], 250.0)
        self.assertEqual(row["queue_wait_samples"], 3)
        self.assertEqual(row["queue_wait_p50_upper_us"], 100)
        self.assertEqual(row["queue_wait_p99_upper_us"], 250)
        self.assertEqual(row["scheduler_wait_metric"], "enqueue_or_fast_insert_to_running")
        self.assertEqual(row["route_wait_hist_read_ok"], 1)
        self.assertEqual(row["route_global_wait_samples"], 3)
        self.assertEqual(row["route_global_wait_p50_upper_us"], 100)
        self.assertEqual(row["route_wait_hist_span_seconds"], 1.0)
        self.assertFalse(any("fps" in key.lower() or "frametime" in key.lower() for key in row))

    def test_target_app_gate_requires_explicit_id_and_exact_scope(self):
        with tempfile.TemporaryDirectory() as root:
            self.assertFalse(csvtool.app_running(root, "570"))
            Path(root, "user.slice", "app-steam-app3513350.scope").parent.mkdir(parents=True)
            Path(root, "user.slice", "app-steam-app3513350.scope").touch()
            self.assertFalse(csvtool.app_running(root, "3513350"))
            scope = Path(root, "user.slice", "app-steam-app3513350-4242.scope")
            scope.touch()
            self.assertFalse(csvtool.app_running(root, "3513350"))
            scope.unlink()
            scope.mkdir()
            self.assertTrue(csvtool.app_running(root, "3513350"))
            self.assertFalse(csvtool.app_running(root, "351335"))
            self.assertFalse(csvtool.app_running(root, "3513350x"))
            self.assertEqual(csvtool.discover_app_ids(root), ["3513350"])

    def test_comparison_refuses_missing_app_id_and_discovery_is_diagnostic(self):
        script = Path(__file__).with_name("lunar_csv.py")
        with tempfile.TemporaryDirectory() as root:
            missing = subprocess.run(
                [sys.executable, str(script), "--mode", "gaming", "--version", "v07", "--cgroup-root", root],
                text=True, capture_output=True, check=False,
            )
            self.assertEqual(missing.returncode, 2)
            self.assertIn("APP_ID_REQUIRED", missing.stderr)
            diagnostic = subprocess.run(
                [sys.executable, str(script), "--cgroup-root", root, "--list-app-ids"],
                text=True, capture_output=True, check=False,
            )
            self.assertEqual(diagnostic.returncode, 0)
            self.assertEqual(diagnostic.stdout, "")

    def test_comparison_accepts_strict_mode_for_explicit_live_app_scope(self):
        script = Path(__file__).with_name("lunar_csv.py")
        with tempfile.TemporaryDirectory() as root:
            Path(root, "user.slice", "app-steam-app1407200-4242.scope").mkdir(parents=True)
            result = subprocess.run(
                [sys.executable, str(script), "--mode", "gaming-strict", "--version", "v0.8",
                 "--app-id", "1407200", "--cgroup-root", root],
                input="", text=True, capture_output=True, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("mode", result.stdout.splitlines()[0])
            self.assertNotIn("GAME_NOT_RUNNING", result.stderr)

    def test_counter_reset_or_wrap_keeps_post_reset_histogram_samples(self):
        self.assertEqual(csvtool.counter_delta(2, (1 << 64) - 1), 2)

    def test_scalar_counter_reset_uses_new_epoch_delta(self):
        lines = [snapshot(1_000_000_000, 1000, 20, "[0, 0, 0, 0, 0, 0, 0, 0, 0]"),
                 snapshot(2_000_000_000, 3, 2, "[0, 0, 0, 0, 0, 0, 0, 0, 0]")]
        row = list(csvtool.rows(lines, "gaming", "v07"))[0]
        self.assertEqual(row["delta_running_starts"], 3)
        self.assertEqual(row["delta_actual_migrations"], 2)
        self.assertEqual(row["delta_observed_cpu_transitions"], 2)


if __name__ == "__main__":
    unittest.main()
