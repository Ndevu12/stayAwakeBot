"""saw-detect's taint analysis answers what main's answers: the dropper, the home-folder wipe, the forms that run
code built at run time, the scrubbed views and the primitives under them, on the same texts."""
import shutil
import sys
import unittest

from stayawake.bots.security import sourcescan
from stayawake.bots.security.taint import analyzer, destructive, flow, model
from tests.support import taint_cases
from tests.support.rust_probe import REPO_ROOT, ProbeCase

_CHUNK = 500
# Python's `sum` adds floats with Neumaier's compensation from 3.12 on, as the Rust does.
_SUM_COMPENSATED = sys.version_info >= (3, 12)
_VOCABULARY = ["sh", "/opt/homebrew/bin/bash", "PowerShell", " 'cmd.exe' ", "C:\\Windows\\pwsh", "convert", "git", "base64",
               " HEX ", "utf8", "base64url", "\u0130", ""]


def mains_answers(text: str) -> dict:
    """Ask main's taint analysis every question the probe answers. Takes the text. Returns the answers."""
    wipe = destructive.detect_destructive(text)
    return {"dropper": analyzer.detect_dropper(text), "dropper_forms": analyzer._run_dropper_arms(text),
            "destructive": None if wipe is None else {"secure": wipe.variant == destructive.SECURE, "reason": wipe.reason,
                                                      "gated": wipe.gated},
            "dynamic_exec": flow._has_corroborated_dynamic_exec(text),
            "dynamic_exec_strict": flow._has_corroborated_dynamic_exec(text, strict=True),
            "scrubbed": flow._scrub_comments_and_strings(text),
            "comments_scrubbed": flow._scrub_comments_and_strings(text, scrub_strings=False),
            "encoded_payload": flow._has_encoded_payload(text),
            "decoded_variable_reaches_exec": flow._decode_var_into_exec(text),
            "decode_nested_in_exec": bool(flow._DECODE_INTO_EXEC.search(text)), "shannon": sourcescan._shannon(text),
            "decode_encoding": model.is_decode_encoding(text), "shell_interpreter": model.is_shell_interpreter(text)}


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
class TaintAnalysisMatchesMain(ProbeCase):
    """Main sums the entropy of a text with Python's `sum`, which adds floats with Neumaier's compensation from
    Python 3.12 on; the Rust does the same. Before Python 3.12 the plain sum can differ in the last bit, so there an
    entropy is held to main's within that bit and, at a threshold's exact edge, a blob's reading may differ."""

    def _assert_same(self, texts: list[str]) -> None:
        texts = [text for text in texts if not any("\ud800" <= ch <= "\udfff" for ch in text)]
        requests = [{"kind": "taint", "texts": texts[at:at + _CHUNK]} for at in range(0, len(texts), _CHUNK)]
        answers = [answer for chunk in self.probe(requests) for answer in chunk]
        self.assertEqual(len(answers), len(texts))
        for text, answer in zip(texts, answers):
            with self.subTest(text=text[:120]):
                expected = mains_answers(text)
                if not _SUM_COMPENSATED:
                    self.assertAlmostEqual(answer.pop("shannon"), expected.pop("shannon"), delta=1e-12)
                self.assertEqual(answer, expected)

    def test_the_texts_mains_tests_hand_the_analysis_get_mains_answers(self):
        recorded = taint_cases.recorded_texts()
        self.assertGreater(len(recorded), 300)
        self.assertTrue(any(analyzer.detect_dropper(text) for text in recorded))
        self.assertTrue(any(destructive.detect_destructive(text) for text in recorded))
        self._assert_same(recorded + _VOCABULARY)

    def test_positions_are_counted_in_characters_as_main_counts_them(self):
        self._assert_same(taint_cases.widened(taint_cases.recorded_texts(), seed=7))

    def test_a_seeded_soup_of_dropper_and_wipe_pieces_gets_mains_answers(self):
        self._assert_same(taint_cases.soup(seed=11, count=1500))

    def test_imports_and_requires_behind_runs_of_comments_get_mains_answers(self):
        """Main's dynamic-exec patterns take time exponential in the comments before what is loaded when the rest
        does not follow: twenty-three empty comments take main a second, forty would take it days. The Rust finds the
        same matches in time that grows with the text; past what main can finish, the Rust tests in saw-detect hold it
        to the answer main's patterns give once they finish."""
        texts = taint_cases.comment_run_texts(seed=4, count=1500)
        texts += ["`import(" + "/**/" * 23 + "'`", "`import(" + "/**/" * 23 + "x` data:",
                  "'require(" + "/**/" * 23 + "x' child_process"]
        self.assertTrue(any(flow._has_corroborated_dynamic_exec(text) for text in texts))
        self._assert_same(texts)

    def test_recursive_rm_flag_runs_of_every_shape_get_mains_answers(self):
        texts = taint_cases.rm_flag_texts(seed=6, count=3000) + ["rm -" + "rf" * 200 + " " * 200 + ";"]
        self.assertTrue(any(destructive.detect_destructive(text) for text in texts))
        self._assert_same(texts)

    def test_shell_variables_with_calls_and_spaces_get_mains_answers(self):
        texts = taint_cases.shell_variable_texts(seed=8, count=2000)
        self.assertTrue(any(analyzer.detect_dropper(text) for text in texts))
        self._assert_same(texts)

    def test_the_fixtures_get_mains_answers(self):
        self._assert_same(_fixture_texts())


if __name__ == "__main__":
    unittest.main()
