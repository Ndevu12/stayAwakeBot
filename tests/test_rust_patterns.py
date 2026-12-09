"""saw-utils matches every pattern main's ported detection code uses exactly as main's Python `re`
does: the same matches, spans and groups, from each start, over every test file and fixture."""
import random
import re
import shutil
import tempfile
import unittest
from pathlib import Path

from tests.support import samples
from tests.support.pattern_samples import matching_texts
from tests.support.rust_probe import REPO_ROOT, ProbeCase
from tests.support.patterns_oracle import PORTED, mains_patterns, python_answers, python_point_answers, rust_pattern

MODES = ["search", "match", "finditer"]

_EDGES = ["", "\n", "\r\n", "a\r\nb\rc\n", "\u0085\u2028\u2029\x0b\x0c\x1c\x1d\x1e\x1f", "e\u0301\u200d\u200cx",
          "x\u00b2\u00bd\u2160\u0663y", "\u212a\u212b\u0130\u0131\u017f\u0345\u03c2\u1e9e\u00df", "\ufeff\u00a0\u3000",
          "\U0001f600\U00010400\U00010428", "_\u0301_", "a\u0345b", "SVG <svg\n></svg>\n", "</svg >  \n\n",
          "curl x |\u00a0sh", "wget\u0131x | bash", "e\u0301val(x) \u0131mport", "x.eval(1) _eval(2) (exec (3)",
          "os . system (", "subprocess\u3000.\u2028run(", " " * 130 + "\u00a0hidden()", "\t" * 125 + "x" * 3,
          "dist/a.min.js\n", "a/node_modules/b", "Cargo.lock\n", "x.generated.ts", "\u200bx\u202e",
          samples.joined("global", "['x'] = require"), samples.joined("globalThis", ".load = require"),
          samples.joined("glo", "bal[\"require\"] = require"), samples.joined("global", ".a ??= module.x"),
          samples.joined("$global", "['k'] = require"), samples.joined("global", "[\n'k'] ||= require ("),
          "# environment\n\n  \n.envrc\n", "#environ\r\n\r\n\t\r\n.env"]


def _corpus(work: Path) -> list[str]:
    folders = sorted(p for p in (REPO_ROOT / "tests").rglob("fixtures") if p.is_dir())
    folders += [REPO_ROOT / "tests" / "bots" / "security", samples.write_fixtures(work / "projects")]
    files = sorted({p for folder in folders for p in folder.rglob("*") if p.is_file()})
    return [p.read_text(encoding="utf-8", errors="replace") for p in files] + _EDGES


_MUTATIONS = "\n\r \t\u00a0\u0131\u212a\u0130\u017f\u0301\u200b_$.([\"'=|;&-"


def _mutated(text: str, rng: random.Random) -> str:
    chars = list(text)
    for _ in range(rng.randint(1, 3)):
        at = rng.randint(0, len(chars))
        if chars and rng.random() < 0.4:
            del chars[min(at, len(chars) - 1)]
        else:
            chars.insert(at, rng.choice(_MUTATIONS))
    return "".join(chars)


_SURROGATE_PATTERNS = [r"(.)\1", r"(.).*\1", r"\W", r"\W+", r"\S\S", r"\D", r"[^a]", r"[^a]+$", r"\w+", r"\s",
                       r"\b.", r"\B.", r".", r"(?s).", r"[\ud7ff-\ue000]", r"[^\ud7ff-\ue000]+", r"[\x00-\uffff]+",
                       r"[^\W\d]", r"[\W\d]+", r"(?<=\W).", r"(?<!\S)\S", r"(?a)\W+", r"\ufffd"]
_LONE = ["\ud800", "\udbff", "\udc00", "\udfff", "\ud83d", "\ude00"]


def _with_surrogates(text: str, rng: random.Random) -> str:
    chars = list(text)
    for _ in range(rng.randint(1, 3)):
        chars.insert(rng.randint(0, len(chars)), rng.choice(_LONE))
    return "".join(chars)


def _starts(text: str) -> list[int]:
    length = len(text)
    return sorted({0, 1, 2, length // 3, length // 2, length - 1, length} & set(range(length + 1)))


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class PatternsMatchMain(ProbeCase):

    package = "saw-utils"
    example = "patterns_probe"

    def test_each_ported_pattern_is_mains_text_with_mains_flags(self):
        for path, names in PORTED.items():
            for name, rx in names.items():
                with self.subTest(name=name):
                    self.assertEqual(rust_pattern(path, name), (rx.pattern, bool(rx.flags & 2)))

    def test_every_pattern_main_uses_compiles(self):
        patterns = mains_patterns()
        for ignore_case in (True, False):
            sources = [source for source, flag in patterns if flag == ignore_case]
            answers = self.probe([{"patterns": sources, "ignore_case": ignore_case, "text": "", "starts": [0],
                                   "modes": ["search"]}])[0]
            self.assertEqual([(source, answer.get("error")) for source, answer in zip(sources, answers)],
                             [(source, None) for source in sources])

    def test_every_pattern_answers_as_main_over_every_test_file(self):
        with tempfile.TemporaryDirectory() as work:
            corpus = _corpus(Path(work))
        patterns = mains_patterns()
        requests, expected = [], []
        for text in corpus:
            starts = _starts(text)
            for ignore_case in (True, False):
                sources = [source for source, flag in patterns if flag == ignore_case]
                requests.append({"patterns": sources, "ignore_case": ignore_case, "text": text, "starts": starts,
                                 "modes": MODES})
                expected.append([python_answers(source, ignore_case, text, starts, MODES) for source in sources])
        self.assertGreater(self._compare(requests, expected), 10_000)

    def test_a_seeded_fuzz_of_each_patterns_texts_finds_no_difference(self):
        requests, expected = [], []
        for index, (source, ignore_case) in enumerate(mains_patterns()):
            rng = random.Random(index)
            matched = matching_texts(source, re.IGNORECASE if ignore_case else 0, tries=60, seed=index)
            texts = matched + [_mutated(rng.choice(matched or [""]) * rng.randint(1, 2), rng) for _ in range(60)]
            for text in texts:
                starts = list(range(len(text) + 1))
                requests.append({"patterns": [source], "ignore_case": ignore_case, "text": text, "starts": starts,
                                 "modes": MODES})
                expected.append([python_answers(source, ignore_case, text, starts, MODES)])
        self.assertGreater(self._compare(requests, expected), 1_500)

    def test_texts_holding_lone_surrogates_answer_as_main(self):
        texts = ["\ud800", "\ud800\udbff", "\ud800\ud800", "\ud800\udc00", "\ufffd\ud800\ufffd", "a\udfffb",
                 "\ud83d\ude00 \U0001f600", "x\udcff y\n\ud800", "curl x | sh # \ud800", "\ud800" * 3 + "a"]
        rng = random.Random(2142)
        texts += [_with_surrogates(text, rng) for text in _EDGES]
        for index, (source, ignore_case) in enumerate(mains_patterns()):
            matched = matching_texts(source, re.IGNORECASE if ignore_case else 0, tries=4, seed=index)
            texts += [_with_surrogates(text, rng) for text in matched]
        sources = [(source, flag) for source in _SURROGATE_PATTERNS for flag in (True, False)] + mains_patterns()
        requests, expected = [], []
        for text in texts:
            starts = _starts(text)
            for ignore_case in (True, False):
                patterns = [source for source, flag in sources if flag == ignore_case]
                requests.append({"patterns": patterns, "ignore_case": ignore_case, "points": [ord(ch) for ch in text],
                                 "starts": starts, "modes": ["search", "match", "fullmatch"]})
                expected.append([python_point_answers(source, ignore_case, text, starts, ["search", "match", "fullmatch"])
                                 for source in patterns])
        matched = sum(answer.get("matches", False) for answers in expected for answer in answers)
        self.assertGreater(matched, 1_000)
        self.assertGreater(self._compare(requests, expected), 10_000)

    def _compare(self, requests: list[dict], expected: list[list[dict]]) -> int:
        compared = 0
        for request, answers, mains in zip(requests, self.probe(requests), expected):
            for source, answer, main in zip(request["patterns"], answers, mains):
                answer.pop("steps", None)
                compared += 1
                if answer != main:
                    text = request.get("text") or "".join(map(chr, request["points"]))
                    self.fail(f"{source!r} over {text[:80]!r}: {answer} != {main}")
        return compared


if __name__ == "__main__":
    unittest.main()
