"""saw-utils reads YAML exactly as main's loader does: the same values, refusals and error text."""
import json
import random
import re
import shutil
import subprocess
import sys
import unittest

import yaml

from tests.support.rust_probe import REPO_ROOT, ProbeCase
from tests.support.yaml_corpus import COLLECTIONS, DOCUMENT_STREAMS, LONG_FLOATS, MALFORMED, SCALARS
from tests.support.yaml_reference import REFERENCE_VERSION, main_answer

FUZZ_SEED = 20261209
FUZZ_CASES = 3000
OLDER_DATETIME_WORDS = re.compile(r"day is out of range for month|month must be in 1\.\.12$|year -?\d+ is out of range|"
                                  r"(hour|minute|second) must be in 0\.\.\d+$|offset must be .*\.$")
NON_ASCII_ESCAPE = re.compile(r"\\(x[0-9a-f]{2}|u[0-9a-f]{4}|U[0-9a-f]{8})")
MUTATION_ALPHABET = list(" \t\n-?:,[]{}#&*!|>'\"%@`=<.0123456789abcxyzé\\") + ["<<", "!!", "---", "...", "\r\n"]


def mutated(text: str, chooser: random.Random) -> str:
    """Change a text in up to three places. Takes it and the random source. Returns the new text."""
    for _ in range(chooser.randint(1, 3)):
        at = chooser.randint(0, len(text))
        change = chooser.choice(("insert", "delete", "replace"))
        piece = chooser.choice(MUTATION_ALPHABET)
        if change == "insert":
            text = text[:at] + piece + text[at:]
        elif change == "delete":
            text = text[:at] + text[at + chooser.randint(1, 4):]
        else:
            text = text[:at] + piece + text[at + 1:]
    return text


def unescaped(match: re.Match) -> str:
    """Return the character a Python escape of a non-ASCII character names. Takes the match. Returns it."""
    return chr(int(match[1][1:], 16)) if int(match[1][1:], 16) >= 0x80 else match[0]


def read_differently_by_this_interpreter(text: str, rust: dict, main: dict) -> bool:
    """Tell whether a difference is one the running Python makes and Python 3.14 does not, or the
    known gap of saw's text repr: non-ASCII characters Python escapes. Takes the text and both
    answers. Returns the answer."""
    rust_error, main_error = rust.get("error", [""]), main.get("error", [""])
    if rust_error[0] == main_error[0] != "" and rust_error[1] == NON_ASCII_ESCAPE.sub(unescaped, main_error[1]):
        return True
    if sys.version_info < (3, 13) and main_error[0] == "OverflowError" and rust_error[1].startswith("chr() arg"):
        return True
    if sys.version_info < (3, 14) and rust_error[0] == main_error[0] == "ValueError":
        return bool(OLDER_DATETIME_WORDS.search(main_error[1])) or "Exceeds the limit" in main_error[1]
    return sys.version_info < (3, 13) and "!!binary" in text


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class YamlReadsAsMainReadsIt(ProbeCase):
    package = "saw-utils"
    example = "documents_probe"

    def assert_same_as_main(self, texts: list[str], every_document: bool = False):
        answers = self.probe([{"utf8_hex": text.encode().hex(), "all": every_document} for text in texts])
        expected = [main_answer(text, every_document) for text in texts]
        differing = [(text, rust, main) for text, rust, main in zip(texts, answers, expected)
                     if rust != main and not read_differently_by_this_interpreter(text, rust, main)]
        self.assertEqual(differing[:5], [], f"{len(differing)} of {len(texts)} texts read differently")

    def outcomes(self, texts: list[str]) -> list[str]:
        """Load texts and name each outcome, "read" or the exception, without decoding deep values.
        Takes the texts. Returns the names."""
        requests = "\n".join(json.dumps({"utf8_hex": text.encode().hex()}) for text in texts)
        lines = subprocess.run([str(self.tool)], input=requests, capture_output=True, text=True, check=True).stdout
        return ["read" if line.startswith('{"value"') else json.loads(line)["error"][0] for line in lines.split("\n")[:-1]]

    def test_every_yaml_file_in_the_repository_reads_as_main_reads_it(self):
        listed = subprocess.run(["git", "ls-files", "*.yml", "*.yaml"], cwd=REPO_ROOT, capture_output=True, text=True,
                                check=True).stdout.splitlines()
        texts = [(REPO_ROOT / name).read_bytes().decode("utf-8") for name in listed if (REPO_ROOT / name).is_file()]
        self.assertGreater(len(texts), 20)
        self.assert_same_as_main(texts)

    def test_every_scalar_style_resolves_and_constructs_as_main_does(self):
        self.assert_same_as_main(SCALARS + LONG_FLOATS + [f"key: {scalar}\n" for scalar in SCALARS] + [f"[{s}]" for s in SCALARS])

    def test_collections_anchors_merges_and_tags_construct_as_main_does(self):
        self.assert_same_as_main(COLLECTIONS)

    def test_malformed_texts_are_refused_with_mains_words(self):
        self.assert_same_as_main(MALFORMED)

    def test_document_streams_load_as_main_loads_them(self):
        self.assert_same_as_main(DOCUMENT_STREAMS)
        self.assert_same_as_main(DOCUMENT_STREAMS, every_document=True)

    def test_mutated_texts_read_as_main_reads_them(self):
        chooser = random.Random(FUZZ_SEED)
        seeds = SCALARS + COLLECTIONS + MALFORMED
        self.assert_same_as_main([mutated(chooser.choice(seeds), chooser) for _ in range(FUZZ_CASES)])

    def test_nesting_and_chains_stop_where_main_runs_out_of_recursion(self):
        def merge_chain(length):
            anchors = ", ".join(f"&a{i} {{<<: *a{i - 1}, k{i}: 1}}" if i else "&a0 {k: 1}" for i in range(length))
            return f"[[{anchors}], {{<<: *a{length - 1}}}]"

        def value_chain(length):
            anchors = ", ".join(f"&a{i} {{=: *a{i - 1}}}" if i else "&a0 {=: 1}" for i in range(length))
            return f"[[{anchors}], !!int {{=: *a{length - 1}}}]"

        texts = ["[" * depth + "]" * depth for depth in (492, 493, 494)]
        texts += ["- " * depth + "x" for depth in (489, 490, 491)] + [merge_chain(990), value_chain(986)]
        self.assertEqual(self.outcomes(texts), ["read", "read", "RecursionError", "read", "read", "read", "read", "read"])

    def test_merges_repeated_without_end_finish_quickly(self):
        levels = ["a0: &a0 {k: 1}"] + [f"a{i}: &a{i} {{<<: [*a{i - 1}, *a{i - 1}], k{i}: {i}}}" for i in range(1, 40)]
        answer = self.probe([{"utf8_hex": "\n".join(levels).encode().hex()}])[0]
        self.assertIn("value", answer)

    @unittest.skipIf(yaml.__version__ == REFERENCE_VERSION, "main's pinned PyYAML is installed")
    def test_a_later_pyyaml_merges_some_repeated_keys_differently(self):
        text = "a: &a {xy: 1}\nb: &b {xy: 2}\nc: {<<: [*a, *b]}\n"
        self.assertEqual(yaml.safe_load(text)["c"], {"xy": 2})
        self.assertEqual(self.probe([{"utf8_hex": text.encode().hex()}])[0], main_answer(text))


if __name__ == "__main__":
    unittest.main()
