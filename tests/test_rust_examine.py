"""The engine examines a target and judges it as main's scan of a target does, with the matchers
that need no git or advisory store. A file one matcher cannot read is recorded unread and every
other finding is kept, where main loses the whole target."""
import json
import shutil
import subprocess
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from stayawake.bots.security import scanner
from stayawake.bots.security.matchers import content, destructive, heuristic, obfuscation, symlink
from stayawake.bots.security.signatures import every_signature, load_signatures
from stayawake.bots.security.targets.base import ScanOptions
from stayawake.bots.security.targets.local import LocalRepoTarget
from tests.support import samples
from tests.support.editor_task_cases import write_task_cases
from tests.support.matcher_findings import stand_in_analysis
from tests.support.rust_probe import built_example
from tests.support.symlink_cases import in_dependency_cache
from tests.support.workflow_cases import write_workflow_cases

EXAMINED = ("content", "filename", "structural-json", "heuristic", "obfuscation", "destructive", "npm-manifest",
            "workflow-yaml", "symlink", "task-package-script", "config-secret")
LEFT_OUT = {"node_modules", ".git", "dist"}
UNREADABLE_WORKFLOW = ".github/workflows/build.yml"


def stand_in_wipe(text: str):
    """Stand in for main's wipe detection. Takes the text. Returns a verdict for text holding WIPE."""
    if "WIPE-SECURE" in text:
        return SimpleNamespace(variant=destructive.SECURE, reason="stand-in secure wipe")
    return SimpleNamespace(variant="plain", reason="stand-in wipe") if "WIPE" in text else None


def mains_result(root: Path, include_only=None) -> dict:
    """Scan a target with main's matchers and judge it. Takes the folder and the files it is
    narrowed to. Returns main's result."""
    signatures = load_signatures()
    every = every_signature(signatures)
    order = [name for name in signatures if name in EXAMINED]
    target = LocalRepoTarget(root, "repo", ScanOptions(exclude_dirs=set(LEFT_OUT)),
                             include_only=tuple(include_only) if include_only is not None else None)
    never = lambda _text: False  # noqa: E731
    with ExitStack() as patches:
        patches.enter_context(mock.patch.object(content, "_has_exec_sink_beyond_decoding", never))
        patches.enter_context(mock.patch.dict(content.CORROBORATORS, {"exec-sink": never}))
        patches.enter_context(mock.patch.object(destructive, "detect_destructive", stand_in_wipe))
        patches.enter_context(mock.patch.object(destructive.env, "is_ephemeral_runner", lambda: False))
        patches.enter_context(mock.patch.object(obfuscation, "analyze_file", stand_in_analysis))
        patches.enter_context(mock.patch.object(heuristic, "analyze_file", stand_in_analysis))
        patches.enter_context(mock.patch.object(symlink, "in_dependency_cache", in_dependency_cache))
        by_matcher = scanner.run_matchers(target, order, signatures, every)
    result = scanner.finalize("repo", "local", by_matcher, order, target.read_errors, target.coverage_notes,
                              SimpleNamespace(date_findings=False), None, [], every,
                              merges_left_unchecked=target.merges_left_unchecked)
    return ids_as_text(json.loads(json.dumps(result.to_dict())))


def ids_as_text(result: dict) -> dict:
    """Turn each finding's signature id into text. Takes a result. Returns it."""
    for kind in ("findings", "advisories", "informational"):
        for finding in result.get(kind, []):
            finding["signature_id"] = str(finding["signature_id"])
    return result


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class ExaminationMatchesMain(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-engine", "examine_probe")

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="examine-")).resolve()
        self.addCleanup(shutil.rmtree, self.root, True)
        samples.write_infected_project(self.root)

    def rusts_result(self, include_only=None, root=None) -> dict:
        config = self.root.parent / f"{self.root.name}-saw.yml"
        config.write_text("{}\n")
        self.addCleanup(config.unlink, True)
        request = {"root": str(root or self.root), "include_only": include_only, "config": str(config)}
        return json.loads(subprocess.run([str(self.tool)], input=json.dumps(request), capture_output=True,
                                         text=True, check=True).stdout)

    def test_the_infected_sample_is_judged_as_main_judges_it(self):
        main = mains_result(self.root)
        self.assertTrue(main["findings"])
        self.assertEqual(main, self.rusts_result())

    def test_a_narrowed_examination_reads_the_whole_target_for_its_whole_target_matchers(self):
        tasks = write_task_cases(self.root / "tasks")
        narrowed = ["web/package.json"]
        main = mains_result(tasks, narrowed)
        self.assertTrue(any(finding["path"] not in narrowed for finding in main["findings"]))
        self.assertEqual(main, self.rusts_result(narrowed, tasks))

    def test_a_file_one_matcher_cannot_read_keeps_every_other_finding(self):
        write_workflow_cases(self.root)
        readable = mains_result(self.root)
        self.assertTrue(any(finding["path"].startswith(".github/") for finding in readable["findings"]))
        workflow = self.root / UNREADABLE_WORKFLOW
        workflow.parent.mkdir(parents=True, exist_ok=True)
        workflow.write_text("on: !!int x\njobs: {}\n")
        with self.assertRaises(Exception):
            mains_result(self.root)
        rust = self.rusts_result()
        self.assertEqual(readable["findings"], rust["findings"])
        self.assertIn(UNREADABLE_WORKFLOW, rust["error"])


if __name__ == "__main__":
    unittest.main()
