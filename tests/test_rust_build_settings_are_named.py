"""The Rust programs branch only on build settings their build identity names.

A clean record is kept under the build that judged: its commit and the system it was built for
(family, name and architecture). Code that branched on any finer setting, such as the C library,
the CPU features or the build profile, would judge differently under the same name.
"""

import re
import shutil
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

UNNAMED_SETTINGS = re.compile(
    r"\b(?:target_env|target_vendor|target_abi|target_pointer_width|target_endian|target_feature"
    r"|target_has_atomic|debug_assertions|overflow_checks|panic|feature|relocation_model)\b")
CONDITION_START = re.compile(r"\bcfg(?:_attr)?\s*!?\s*\(")
FEATURES_TABLE = re.compile(r"^\s*\[features\]", re.MULTILINE)
_LINE_COMMENT = re.compile(r"//[^\n]*")
_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)


def _conditions(code: str):
    """Yield each build condition in Rust code with the offset it starts at."""
    for start in CONDITION_START.finditer(code):
        depth, at = 1, start.end()
        while at < len(code) and depth:
            depth += {"(": 1, ")": -1}.get(code[at], 0)
            at += 1
        yield start.start(), code[start.start():at]


def unnamed_setting_problems(root: Path) -> list[str]:
    """Return each place a crate branches on a build setting the build identity does not name, as
    `file:line: condition`, and each crate that declares features."""
    problems = []
    for manifest in sorted((root / "crates").glob("*/Cargo.toml")):
        if FEATURES_TABLE.search(manifest.read_text(encoding="utf-8")):
            problems.append(f"{manifest.relative_to(root)}: declares features")
    for source in sorted((root / "crates").glob("*/src/**/*.rs")):
        code = _LINE_COMMENT.sub("", _BLOCK_COMMENT.sub("", source.read_text(encoding="utf-8")))
        for offset, condition in _conditions(code):
            if UNNAMED_SETTINGS.search(condition):
                line = code.count("\n", 0, offset) + 1
                problems.append(f"{source.relative_to(root)}:{line}: {' '.join(condition.split())}")
    return problems


class BuildSettingsAreNamed(unittest.TestCase):
    def test_the_workspace_branches_only_on_named_build_settings(self):
        self.assertEqual(unnamed_setting_problems(REPO_ROOT), [])

    def test_a_finer_build_setting_or_a_feature_is_reported(self):
        root = Path(tempfile.mkdtemp(prefix="saw-build-settings-"))
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        source = root / "crates" / "saw-detect" / "src" / "matchers.rs"
        source.parent.mkdir(parents=True)
        source.write_text(
            "#[cfg(unix)]\nfn named() {}\n"
            "#[cfg(all(unix, target_env = \"musl\"))]\nfn libc() {}\n"
            "// #[cfg(debug_assertions)]\n"
            "fn profile() -> bool { cfg!(debug_assertions) }\n"
            "#[cfg_attr(target_feature = \"sse2\", inline)]\nfn cpu() {}\n"
            "#[cfg(windows)]\nfn other() {}\n",
            encoding="utf-8")
        (root / "crates" / "saw-detect" / "Cargo.toml").write_text("[package]\n[features]\nfast = []\n", encoding="utf-8")
        self.assertEqual(unnamed_setting_problems(root), [
            "crates/saw-detect/Cargo.toml: declares features",
            "crates/saw-detect/src/matchers.rs:3: cfg(all(unix, target_env = \"musl\"))",
            "crates/saw-detect/src/matchers.rs:6: cfg!(debug_assertions)",
            "crates/saw-detect/src/matchers.rs:7: cfg_attr(target_feature = \"sse2\", inline)",
        ])


if __name__ == "__main__":
    unittest.main()
