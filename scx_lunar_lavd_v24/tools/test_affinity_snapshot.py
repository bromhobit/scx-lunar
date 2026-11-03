import importlib.util
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("affinity_snapshot", Path(__file__).with_name("affinity_snapshot.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class AffinitySnapshotTests(unittest.TestCase):
    def test_exact_app_scope_nested_tasks_and_masks(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for pid, app, suffix in ((10, "1407200", ""), (20, "14072000", ""), (30, "1407200", "/child")):
                directory = root / str(pid)
                directory.mkdir()
                (directory / "cgroup").write_text(f"0::/user/app-steam-app{app}-1.scope{suffix}\n")
                fields = ["0"] * 20
                fields[19] = "123"
                stat = f"{pid} (name with ) paren) " + " ".join(fields)
                (directory / "stat").write_text(stat)
                info = "Name:\ttest\nPPid:\t1\nCpus_allowed_list:\t4-7\n"
                (directory / "status").write_text(info)
                task = directory / "task" / str(pid)
                task.mkdir(parents=True)
                (task / "stat").write_text(stat)
                (task / "status").write_text(info)
            report = module.collect("1407200", root, root / "sys")
            self.assertEqual({row["pid"] for row in report["processes"]}, {10, 30})
            self.assertTrue(all(row["thread_mask_counts"] == {"4-7": 1} for row in report["processes"]))
            self.assertTrue(all(row["starttime_ticks"] == 123 for row in report["processes"]))
            self.assertIsNone(report["pmu_performance_cpus"])


if __name__ == "__main__":
    unittest.main()
