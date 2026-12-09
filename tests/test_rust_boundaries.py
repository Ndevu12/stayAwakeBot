"""Commands and renderers reach detection only through the engine, and renderers never judge."""

import tempfile
import unittest
from pathlib import Path

from tests.support.rust_workspace import REPO_ROOT, copy_manifests, declared_dependencies, load_toml, member_manifests


def boundary_problems(root: Path) -> list[str]:
    """Return each dependency a crate declares on a crate `crates/layers.toml` forbids it. Takes the
    repository root."""
    forbidden = load_toml(root / "crates" / "layers.toml")["never_depends_on"]
    problems = []
    for name, path in member_manifests(root).items():
        for dependency, spec in declared_dependencies(root, load_toml(path)):
            if "path" in spec and dependency in forbidden.get(name, []):
                problems.append(f"{name} depends on {dependency}, which crates/layers.toml forbids for it")
    return problems


class EachCrateKeepsItsBoundary(unittest.TestCase):

    def test_no_crate_depends_on_a_crate_it_must_not(self):
        self.assertEqual(boundary_problems(REPO_ROOT), [])


class EachBoundaryCatchesItsViolation(unittest.TestCase):

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        copy_manifests(self.root)

    def _depend(self, crate: str, dependency: str) -> None:
        path = self.root / "crates" / crate / "Cargo.toml"
        text = path.read_text()
        self.assertIn("[dependencies]\n", text)
        path.write_text(text.replace("[dependencies]\n", f'[dependencies]\n{dependency} = {{ path = "../{dependency}" }}\n', 1))

    def test_a_command_that_reaches_detection_is_reported(self):
        self._depend("saw-cli", "saw-detect")
        self.assertEqual(boundary_problems(self.root),
                         ["saw-cli depends on saw-detect, which crates/layers.toml forbids for it"])

    def test_a_renderer_that_reaches_the_engine_is_reported(self):
        self._depend("saw-present", "saw-engine")
        self.assertEqual(len(boundary_problems(self.root)), 1)


if __name__ == "__main__":
    unittest.main()
