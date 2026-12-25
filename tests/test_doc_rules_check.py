"""The publishing checker refuses Rust named after Python, doc comments that retell it, and Takes/Returns lists."""
from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

CHECKER = Path(__file__).resolve().parents[1] / ".claude" / "skills" / "before-publishing" / "doc_rules_check.py"
spec = importlib.util.spec_from_file_location("doc_rules_check", CHECKER)
doc_rules_check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(doc_rules_check)


def changed(path: str, *lines: str, new: bool = False) -> str:
    before = "--- /dev/null" if new else f"--- a/{path}"
    return "\n".join([f"diff --git a/{path} b/{path}", before, f"+++ b/{path}", "@@ -1 +1 @@", *lines]) + "\n"


def problems(diff: str) -> list[str]:
    return doc_rules_check.check_diff(diff)


class RustNamedAfterPython(unittest.TestCase):
    def test_a_new_module_and_its_uses_are_refused(self):
        diff = changed("crates/a/src/lib.rs", "+pub mod python_paths;", "+use crate::python_paths::normpath;",
                       "+    python_paths::normpath(path)", "+struct PythonPath;")
        self.assertEqual(4, sum("names Rust after Python" in problem for problem in problems(diff)))

    def test_a_new_file_named_after_python_is_refused(self):
        diff = changed("crates/a/src/python_text.rs", "+fn trimmed() {}", new=True)
        self.assertEqual(["crates/a/src/python_text.rs: names Rust after Python: python_text.rs"], problems(diff))

    def test_a_renamed_file_named_after_python_is_refused(self):
        diff = "diff --git a/crates/a/src/x.rs b/crates/a/src/python_view.rs\nrename from crates/a/src/x.rs\nrename to crates/a/src/python_view.rs\n"
        self.assertEqual(["crates/a/src/python_view.rs: names Rust after Python: python_view.rs"], problems(diff))

    def test_names_for_the_python_ecosystem_pass(self):
        diff = changed("crates/a/src/lib.rs", "+    PYTHON_EXEC_SINK.is_match(window)", "+    found.sideloaded_python(host)",
                       "+pub fn every_tree(normalize_python_name: Normalizer) {}", "+    let python = &trees[1];")
        self.assertEqual([], problems(diff))

    def test_text_comments_and_existing_lines_pass(self):
        diff = changed("crates/a/src/python_text.rs", ' fn old() { python_strip() }', '-use crate::python_paths;',
                       '+const LAUNCHERS: &[&str] = &["python", "python3"];', '+let exec = r"(?:python[23]?|perl)";',
                       "+let quote = '\"'; // python is named here", "+// a plain python comment")
        self.assertEqual([], problems(diff))

    def test_python_files_pass(self):
        diff = changed("tests/test_paths.py", "+import python_helpers", "+def python_paths():", "+    pass")
        self.assertEqual([], problems(diff))


class RustDocComments(unittest.TestCase):
    def test_a_doc_comment_naming_python_or_its_calls_is_refused(self):
        for text in ("Join a value to a folder as Python's `os.path.join` does.", "Join as `os.path.join` does.",
                     "Read it as `PurePosixPath` does.", "Write it as `Path(path)` holds it.",
                     "Read the bytes as `os.fsdecode` does.", "Match a name as `fnmatch` does.",
                     "Write text as Python holds it.", "Sort names the way Python does.", "Wrap text as main does."):
            with self.subTest(text=text):
                diff = changed("crates/a/src/lib.rs", f"+/// {text}")
                self.assertEqual([f"crates/a/src/lib.rs: doc comment retells Python: {text}"], problems(diff))

    def test_a_takes_or_returns_sentence_is_refused(self):
        for line in ("+/// Join two paths. Takes the folder.", "+//! Returns the path.", "+///     Returns the text."):
            with self.subTest(line=line):
                found = problems(changed("crates/a/src/lib.rs", line))
                self.assertEqual(1, len(found))
                self.assertIn("doc comment lists Takes/Returns", found[0])

    def test_plain_doc_comments_pass(self):
        for line in ("+/// Join a value to a folder.", "+/// Give the PathBuf it returns.",
                     "+/// Reads a Python package's metadata.", "+//! Lists Python packages and their versions.",
                     " /// Returns the text, as Python's str does."):
            with self.subTest(line=line):
                self.assertEqual([], problems(changed("crates/a/src/lib.rs", line)))


class PullRequestBodies(unittest.TestCase):
    OPENING = "<!-- This is an auto-generated comment: release notes by coderabbit.ai -->"
    ENDING = "<!-- end of auto-generated comment: release notes by coderabbit.ai -->"

    def problems(self, body: str) -> list[str]:
        return doc_rules_check.check_prose(doc_rules_check.without_a_bots_text(body), "PR body", 3)

    def test_the_summary_a_review_bot_adds_is_left_out(self):
        summary = f"{self.OPENING}\n\n## Summary\n\n* **Bug Fixes**\n  * One.\n\n{self.ENDING}"
        self.assertEqual([], self.problems(f"One change.\n\nRefs #1\n\n{summary}"))

    def test_the_text_around_a_bots_summary_is_still_checked(self):
        summary = f"{self.OPENING}\nNotes.\n{self.ENDING}"
        self.assertEqual(["PR body: headings or lists"], self.problems(f"One change.\n\n{summary}\n\n## More"))

    def test_a_mark_that_never_ends_hides_nothing(self):
        self.assertEqual(["PR body: headings or lists"], self.problems(f"One change.\n\n{self.OPENING}\n\n## More"))


if __name__ == "__main__":
    unittest.main()
