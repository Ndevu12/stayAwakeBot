"""saw-platform counts the workers a sweep uses exactly as main does: the count asked for against the items and the
CPU budget, the whole CPUs a cgroup quota allows, and the CPUs this process may use on the machine running the test."""
import itertools
import shutil
import unittest
from unittest import mock

from stayawake.utils import parallel
from tests.support.rust_probe import ProbeCase

_LIMITS = ("max 100000", "200000 100000", "50000 100000", "150000 100000\n", "abc 100000", "200000", "200000  100000",
           "-1 100000", "", "max", "+300000 100000", "300000 100000 x", " 400000 100000 ", "300000 -100000", "max x")
_V1 = (None, ("150000", "100000"), ("-1", "100000"), ("0", "100000"), ("x", "100000"), ("300000\n", "50000"),
       ("150000", "0"), ("150000", None))


def _write(path, text) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class WorkersAreCountedAsMainCountsThem(ProbeCase):
    package = "saw-platform"
    example = "workers_probe"

    def test_the_count_asked_for_meets_the_items_and_the_budget_as_main_has_it(self):
        cases = list(itertools.product((None, -3, 0, 1, 2, 3, 5, 8, 64), range(0, 10), (1, 2, 3, 7)))
        expected = []
        for requested, count, budget in cases:
            with mock.patch.object(parallel, "cpu_budget", lambda budget=budget: budget):
                expected.append(parallel.resolve_jobs(requested, count))
        answers = self.probe([{"op": "jobs", "requested": requested, "count": count, "budget": budget}
                              for requested, count, budget in cases])
        self.assertEqual([case for case, got, want in zip(cases, answers, expected) if got != want], [])

    def test_a_cgroup_quota_reads_as_main_reads_it(self):
        requests, expected = [], []
        for number, (limit, v1) in enumerate(itertools.product((None, "folder", *_LIMITS), _V1)):
            root = self.work / f"cgroup-{number}"
            root.mkdir()
            if limit == "folder":
                (root / "cpu.max").mkdir()
            elif limit is not None:
                _write(root / "cpu.max", limit)
            for name, text in zip(("cpu.cfs_quota_us", "cpu.cfs_period_us"), v1 or ()):
                if text is not None:
                    _write(root / "cpu" / name, text)
            with mock.patch.object(parallel, "Path", lambda text, root=root: root / text.removeprefix("/sys/fs/cgroup/")):
                expected.append(parallel._cgroup_cpu_quota())
            requests.append({"op": "cgroup", "root": str(root)})
        self.assertIn(None, expected)
        self.assertGreater(len({answer for answer in expected if answer is not None}), 2)
        answers = self.probe(requests)
        self.assertEqual([(request["root"].rsplit("-", 1)[-1], got, want)
                          for request, got, want in zip(requests, answers, expected) if got != want], [])

    def test_this_machine_gives_the_same_cpus_and_budget_as_main(self):
        self.assertEqual(self.probe([{"op": "allowed"}]), [[parallel._allowed_cpus(), parallel.cpu_budget()]])


if __name__ == "__main__":
    unittest.main()
