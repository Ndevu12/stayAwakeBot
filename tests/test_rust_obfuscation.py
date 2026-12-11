"""saw-detect's obfuscation analysis answers what main's answers: the whole-file and added-text verdicts, the
code-running constructs, the character-code arrays, the folded strings and the escape runs, on the same texts."""
import shutil
import unittest

from stayawake.bots.security.obfuscation import entry, execsink, heuristics
from tests.support import obfuscation_cases, taint_cases
from tests.support.rust_probe import REPO_ROOT, ProbeCase

_CHUNK = 250


def _reason(verdict):
    return verdict.reason if verdict else None


def _raised(ask):
    """Give main's answer, or that main raised. Takes the question. Returns the answer, or a mark for a raise."""
    try:
        return ask()
    except ValueError:
        return "raised"


def mains_answers(text: str, before: str) -> dict:
    """Ask main's obfuscation analysis every question the probe answers. Takes the text and the file before it.
    Returns the answers, each raise marked."""
    return {"file": _raised(lambda: _reason(entry.analyze_file(text, ".js"))),
            "file_constructs_only": _raised(lambda: _reason(entry.analyze_file(text, ".js", constructs_only=True))),
            "delta": _reason(entry.analyze_delta(text, before)),
            "exec_sink": execsink._has_exec_sink(text), "exec_sink_strict": execsink._has_exec_sink(text, strict=True),
            "exec_sink_beyond_decoding": execsink._has_exec_sink_beyond_decoding(text),
            "charcode_shuffler": execsink._is_charcode_shuffler(text), "folded": execsink._fold_string_concats(text),
            "escape_run": _raised(lambda: heuristics._escape_run(text))}


def _marked(answer: dict) -> dict:
    """Mark each error the probe gives where main raises. Takes the probe's answers. Returns them marked."""
    return {key: "raised" if isinstance(value, dict) and "error" in value else value for key, value in answer.items()}


def _has_lone_surrogate(text: str) -> bool:
    return any("\ud800" <= ch <= "\udfff" for ch in text)


def _fixture_texts() -> list[str]:
    texts = []
    for folder in sorted(p for p in (REPO_ROOT / "tests").rglob("fixtures") if p.is_dir()):
        for path in sorted(p for p in folder.rglob("*") if p.is_file()):
            try:
                texts.append(path.read_text(encoding="utf-8"))
            except (UnicodeDecodeError, OSError):
                continue
    return texts


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class ObfuscationAnalysisMatchesMain(ProbeCase):
    """Main measures entropy with Python's `sum`, which adds floats with Neumaier's compensation from Python 3.12 on;
    the Rust does the same. On Python 3.11 the plain sum can differ in the last bit, so a reason's entropy there may
    differ and, at a threshold's exact edge, so may a verdict."""

    def _assert_same(self, cases: list[tuple[str, str]]) -> None:
        cases = [case for case in cases if not _has_lone_surrogate(case[0]) and not _has_lone_surrogate(case[1])]
        requests = [{"kind": "obfuscation", "cases": [list(case) for case in cases[at:at + _CHUNK]]}
                    for at in range(0, len(cases), _CHUNK)]
        answers = [answer for chunk in self.probe(requests) for answer in chunk]
        self.assertEqual(len(answers), len(cases))
        for (text, before), answer in zip(cases, answers):
            with self.subTest(text=text[:120]):
                self.assertEqual(_marked(answer), mains_answers(text, before))

    def test_the_texts_mains_tests_hand_the_analysis_get_mains_answers(self):
        recorded = obfuscation_cases.recorded_texts()
        self.assertGreater(len(recorded), 300)
        self.assertTrue(any(entry.analyze_file(text, ".js") for text in recorded))
        self._assert_same(obfuscation_cases.with_files_before(recorded, seed=3))

    def test_the_taint_texts_get_mains_answers(self):
        self._assert_same(obfuscation_cases.with_files_before(taint_cases.recorded_texts(), seed=5))

    def test_a_seeded_soup_of_packed_code_pieces_gets_mains_answers(self):
        cases = obfuscation_cases.soup(seed=21, count=1200)
        self.assertTrue(any(mains_answers(*case)["escape_run"] is True for case in cases))
        self.assertTrue(any(mains_answers(*case)["escape_run"] == "raised" for case in cases))
        self._assert_same(cases)

    def test_require_vm_behind_runs_of_comments_gets_mains_answers(self):
        """Main's pattern for `require('vm').runInContext(` takes time exponential in the comments before the module
        name when the call does not finish: twenty empty comments take main seconds, forty would take it days. The
        Rust finds the same match in time that grows with the text; past what main can finish, the Rust tests in
        saw-detect hold it to the answer main's pattern gives once it finishes."""
        texts = obfuscation_cases.require_vm_texts(seed=1, count=1500)
        texts.append("require(" + "/**/" * 20 + "'x')" + "x" * 200)
        texts.append('var s = "require(' + "/**/" * 20 + "'x')" + "x" * 200 + '";')
        self.assertTrue(any(execsink._has_exec_sink(text) for text in texts))
        self._assert_same([(text, "") for text in texts])

    def test_the_fixtures_get_mains_answers(self):
        self._assert_same(obfuscation_cases.with_files_before(_fixture_texts(), seed=9))


if __name__ == "__main__":
    unittest.main()
