"""saw-utils reads each construct of Python's pattern syntax, with and without each flag, exactly as
Python's `re` does, refuses what it does not take, and a seeded fuzz of patterns finds no difference."""
import random
import re
import shutil
import sys
import unittest

from tests.support.rust_probe import ProbeCase
from tests.support.patterns_oracle import python_answers

MODES = ["search", "match", "fullmatch", "finditer"]
FLAG_PREFIXES = ["", "(?m)", "(?s)", "(?a)", "(?ms)"]
EDGE_TEXTS = ["", "a", "\n", "aB_\u00e9\u0301 \t\u00b2\u00bd\u0663\u212a\u0131\u0130\u017fsSkK\u0345\u00df\u1e9e\u2028\x1c\n"]

CONSTRUCTS = [
    (r"abc", ["xabcx ABC"]), (r"a.c", ["a\nc abc"]), (r"^ab$", ["ab", "ab\n", "x\nab\nc\n"]), (r"\Aab\Z", ["ab", "ab\n"]),
    (r"\bfoo\b", ["foo xfoo foo_ \u00e9foo foo\u0301 \u00b2foo"]), (r"\Bo\B", ["foo o"]), (r"\B", ["", "ab"]),
    (r"[\w$]+", ["$a_b9 c \u00b2\u0301x \u2160"]), (r"[^\W\d]+", ["9ab_c \u0663x"]), (r"\S+\s\S+", ["a\x1cb a\u00a0b a\u200bb"]),
    (r"\d{2,}", ["1 22 333 \u0663\u0663 \u00b2\u00b2"]), (r"\D\W\S", ["a b-c"]), (r"[a-c-]+", ["a-c"]), (r"[]a]+", ["]a]"]),
    (r"[^]a]+", ["]ab"]), (r"x{", ["x{"]), (r"a{,3}b", ["aaaab b"]), (r"a{2", ["a{2"]), (r"a{2}", ["aaa"]), (r"a{1,}?", ["aa"]),
    (r"\x41\101\0\u00e9\U0001F600\n\t\\", ["AA\x00\u00e9\U0001F600\n\t\\"]), (r"[\b]", ["\x08"]), (r"\.\*\?", [".*?"]),
    (r"(?i)stra\u00dfe", ["STRASSE stra\u00dfe STRA\u1e9eE"]), (r"(?i)fil[e-j]\x49", ["FILEi FIL\u0130\u0131"]),
    (r"(?i:i)I", ["iI \u0130I"]), (r"(?i)a(?-i:i)", ["Ai AI"]), (r"(?i)\u212a", ["k K \u212a"]), (r"(?i)[a-z]+", ["\u212a\u017f\u0130"]),
    (r"(?i)[^k]", ["k\u212aK"]), (r"(?i)\u00df|a", ["\u1e9e\u00df"]), (r"(?i)[\u00df]", ["\u1e9e"]), (r"(?i)\u0345", ["\u0399\u03b9\u1fbe"]),
    (r"(?i)[\w]", ["\u0345"]), (r"(?i)[^\W\d]", ["\u0130"]), (r"(?a)(?i)[k]", ["\u212aK"]), (r"(?a)\w+\b", ["ab\u00e9 cd"]),
    (r"foo(?=bar)", ["foobaz foobar"]), (r"foo(?!bar)", ["foobar foobaz"]), (r"(?<=a)b", ["bab"]), (r"(?<!\$)\bvar", ["$var var"]),
    (r"a(?=b)c|ab", ["abc ab"]), (r"(?<=ab|cd)e", ["abe cde xe"]), (r"(?<=\n)x", ["\nx"]), (r"(?#note)abc", ["abc"]),
    (r"(?P<n>a)(b)?(?P=n)", ["aba aa"]), (r"(a)\1", ["aa aA"]), (r"(?i)(a)\1", ["aA"]), (r"(?:x|y)+?z", ["xyxz"]),
    (r"(a|ab)(c|bcd)(d*)", ["abcd"]), (r"(a*)*b", ["aab b"]), (r"(a*)+b", ["aab"]), (r"(?:a|())*b", ["aab"]), (r"(a?)*?b", ["aab"]),
    (r"(?>a+)b", ["aab aaa"]), (r"a*+a", ["aaa"]), (r"(?:ab)*+ab", ["abab"]), (r"(?:a|b)++", ["abab"]), (r"(a){2,3}+", ["aaaa"]),
    (r"((a)|b)+", ["ab ba"]), (r"(?:(a)|b)*c", ["abc"]), (r"(a)|(b)", ["b a"]), (r"\s*(?!x)", ["  x  y"]), (r"[\s\S]{2}", ["\x1d\x1e"]),
    (r"(?i)\U00010400[^\U00010428]", ["\U00010428\U00010400\U00010400a"]), (r"\0\07\101x", ["\x00\x07Ax"]),
    (r"(?:(a)|b)+?c", ["babac"]), (r"(?=(a))a", ["a"]), (r"(?!(a))b", ["b"]), (r"(?:a(?=(b))|c)+", ["abc"]), (r"(?>(a)|b)+", ["ab"]),
    (r"(a|)+b", ["ab"]), (r"(?:()|a)+b", ["ab"]), (r"(?:a*?)*b", ["aab"]), (r"(?:(?:a|b)*?c)+", ["abcc"]), (r"(?:x(a)|y)*", ["xaxy"]),
]
REFUSED = [r"(?x)a b", r"(a)(?(1)b|c)", r"\N{DIGIT ONE}", r"(a)(?<=\1)b", r"\z", "(?P<\u00e9>a)", r"\ud800", r"(?i)[\U00010400a]"]
INVALID = [r"a{2,1}", r"(?<=a+)b", r"*a", r"a**", r"(?P=x)", r"(a", r"a)", r"[a", r"\q", r"(?i)a(?m)b", r"[z-a]", r"\1", r"(a\1)",
           r"(?L)a", r"(?a)(?u)a", r"x(?<!a|bc)", "a\\"]
_NON_BOUNDARY_MATCHES_EMPTY_TEXT = sys.version_info >= (3, 14)


_NON_BOUNDARY = re.compile(r"(?<!\\)((?:\\\\)*)\\B")


def _expected(source: str, ignore_case: bool, text: str, starts: list[int]) -> dict:
    if text == "" and not _NON_BOUNDARY_MATCHES_EMPTY_TEXT:
        source = _NON_BOUNDARY.sub(lambda found: found.group(1) + r"(?:\B|(?<![\s\S])(?![\s\S]))", source)
    return python_answers(source, ignore_case, text, starts, MODES)


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class PatternSyntaxReadsAsMainReadsIt(ProbeCase):

    package = "saw-utils"
    example = "patterns_probe"

    def _assert_answers_as_python(self, cases: list[tuple[str, bool, str]]) -> int:
        requests = [{"patterns": [source], "ignore_case": ignore_case, "text": text, "starts": list(range(len(text) + 1)),
                     "modes": MODES} for source, ignore_case, text in cases]
        for request, answer in zip(requests, self.probe(requests)):
            answer, source, text = answer[0], request["patterns"][0], request["text"]
            answer.pop("steps", None)
            main = _expected(source, request["ignore_case"], text, request["starts"])
            if main.get("error"):
                self.assertIn(answer.get("error"), ("invalid", "unsupported"), (source, text))
                continue
            self.assertEqual(answer, main, (source, request["ignore_case"], text))
        return len(requests)

    def test_each_construct_reads_as_python_reads_it_under_each_flag(self):
        cases = [(prefix + source, ignore_case, text) for source, texts in CONSTRUCTS for prefix in FLAG_PREFIXES
                 for ignore_case in (False, True) for text in texts + EDGE_TEXTS]
        self.assertGreater(self._assert_answers_as_python(cases), 3000)

    def test_a_construct_the_engine_does_not_take_is_refused_and_an_invalid_one_too(self):
        requests = [{"patterns": REFUSED + INVALID, "ignore_case": True, "text": "x", "starts": [0], "modes": ["search"]}]
        answers = [answer.get("error") for answer in self.probe(requests)[0]]
        self.assertEqual(answers, ["unsupported"] * len(REFUSED) + ["invalid"] * len(INVALID))
        for source in INVALID:
            self.assertEqual(python_answers(source, True, "x", [0], ["search"]), {"error": "invalid"}, source)

    def test_a_seeded_fuzz_of_patterns_and_texts_finds_no_difference(self):
        rng = random.Random(20261209)
        cases = [(_random_pattern(rng, 3), rng.random() < 0.5, _random_text(rng)) for _ in range(4000)]
        self.assertEqual(self._assert_answers_as_python(cases), 4000)


_ATOMS = ["a", "b", "A", "k", "_", " ", ".", r"\w", r"\W", r"\s", r"\d", r"\b", r"\B", "^", "$", r"\A", r"\Z", "[ab]", "[^a]",
          "[a-c]", r"[\w ]", "\u0131", "\u212a", "\u00e9", r"\n"]
_QUANTIFIERS = ["", "", "", "*", "+", "?", "{0,2}", "{2}", "*?", "+?", "??", "{1,3}?", "*+", "++", "?+"]
_ALPHABET = "aabAkK_ \n\u0131\u212a\u00e9\u0301b"


def _random_pattern(rng: random.Random, depth: int) -> str:
    parts = []
    for _ in range(rng.randint(1, 4)):
        roll = rng.random()
        if depth and roll < 0.3:
            opener = rng.choice(["(", "(?:", "(?=", "(?!", "(?>", "(?<=", "(?<!"])
            inner = rng.choice(["a", "b", r"\w", "[ab]", " "]) if "<" in opener else _random_pattern(rng, depth - 1)
            if rng.random() < 0.3 and "<" not in opener:
                inner += "|" + _random_pattern(rng, depth - 1)
            atom = opener + inner + ")"
        elif roll < 0.35 and "(" in "".join(parts):
            atom = r"\1"
        else:
            atom = rng.choice(_ATOMS)
        quantifier = rng.choice(_QUANTIFIERS) if atom not in ("^", "$", r"\A", r"\Z", r"\b", r"\B") else ""
        parts.append(atom + quantifier)
    return "".join(parts)


def _random_text(rng: random.Random) -> str:
    return "".join(rng.choice(_ALPHABET) for _ in range(rng.randint(0, 7)))


if __name__ == "__main__":
    unittest.main()
