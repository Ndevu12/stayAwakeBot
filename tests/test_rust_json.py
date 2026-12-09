"""saw-utils reads JSON exactly as main's json.loads does: the same values, refusals and error text."""
import json
import random
import shutil
import subprocess
import sys
import unittest

from tests.support.rust_probe import REPO_ROOT, ProbeCase
from tests.support.json_corpus import BYTES, LONG_FLOATS, TEXTS
from tests.support.typed_tree import typed

FUZZ_SEED = 20261209
FUZZ_CASES = 4000
TEXT_PIECES = list(' \t\n\r\f[]{},:"\\/-+.eE0123456789abfnrtuxzNIé\x00\x1f ') + ["\\u", "\\ud800", "NaN", "null", "1e400"]
BYTE_PIECES = [b"\x00", b"\xff", b"\xfe", b"\xef\xbb\xbf", b"\xed\xa0\x80", b"\xc3", b"\xd8", b"\xdc", b'"', b"[", b"]", b"1"]


def main_answer(document) -> dict:
    """Read a document as main does. Takes its text or bytes. Returns the typed value, or the
    exception's name and text."""
    try:
        value = json.loads(document)
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError, ValueError) as error:
        return {"error": [type(error).__name__, str(error)]}
    limit = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(0)
    try:
        return {"value": typed(value, {})}
    finally:
        sys.set_int_max_str_digits(limit)


def mutated(document, pieces: list, chooser: random.Random):
    """Change a document in up to three places. Takes it, the pieces to insert and the random
    source. Returns the new document."""
    for _ in range(chooser.randint(1, 3)):
        at = chooser.randint(0, len(document))
        piece = chooser.choice(pieces)
        document = chooser.choice((document[:at] + piece + document[at:], document[:at] + document[at + chooser.randint(1, 3):]))
    return document


def read_differently_by_this_interpreter(rust: dict, main: dict) -> bool:
    """Tell whether a difference is one the running Python makes and Python 3.14 does not. Takes
    both answers. Returns the answer."""
    rust_error, main_error = rust.get("error", [""]), main.get("error", [""])
    if sys.version_info < (3, 13) and rust_error[1].startswith(("Illegal trailing comma", "Unterminated string")):
        return main_error[0] == "JSONDecodeError"
    return sys.version_info < (3, 12) and rust_error[0] == main_error[0] == "ValueError"


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class JsonReadsAsMainReadsIt(ProbeCase):
    package = "saw-utils"
    example = "documents_probe"

    def assert_same_as_main(self, documents: list):
        requests = [{"utf8_hex": d.hex(), "format": "json_bytes"} if isinstance(d, bytes) else
                    {"utf8_hex": d.encode("utf-8", "surrogatepass").hex(), "format": "json"} for d in documents]
        answers = self.probe(requests)
        differing = [(document, rust, main) for document, rust, main in zip(documents, answers, map(main_answer, documents))
                     if rust != main and not read_differently_by_this_interpreter(rust, main)]
        self.assertEqual(differing[:5], [], f"{len(differing)} of {len(documents)} documents read differently")

    def test_every_json_file_in_the_repository_reads_as_main_reads_it(self):
        listed = subprocess.run(["git", "ls-files", "*.json"], cwd=REPO_ROOT, capture_output=True, text=True,
                                check=True).stdout.splitlines()
        raw = [(REPO_ROOT / name).read_bytes() for name in listed if (REPO_ROOT / name).is_file()]
        self.assertGreater(len(raw), 10)
        self.assert_same_as_main(raw + [data.decode("utf-8") for data in raw])

    def test_crafted_texts_read_as_main_reads_them(self):
        crafted = TEXTS + LONG_FLOATS
        self.assert_same_as_main(crafted + [f'{{"k": {text}}}' for text in crafted] + [f"[{text}]" for text in crafted])

    def test_crafted_bytes_read_as_main_reads_them(self):
        self.assert_same_as_main(BYTES + [text.encode(codec) for text in TEXTS[:60] for codec in
                                          ("utf-8-sig", "utf-16", "utf-16-le", "utf-16-be", "utf-32", "utf-32-le", "utf-32-be")])

    def test_mutated_documents_read_as_main_reads_them(self):
        chooser = random.Random(FUZZ_SEED)
        texts = [mutated(chooser.choice(TEXTS), TEXT_PIECES, chooser) for _ in range(FUZZ_CASES)]
        raw = [mutated(chooser.choice(BYTES), BYTE_PIECES, chooser) for _ in range(FUZZ_CASES // 2)]
        self.assert_same_as_main(texts + raw)

    def test_nesting_is_read_past_the_deepest_main_reads(self):
        texts = ["[" * depth + "]" * depth for depth in (116_231, 200_000, 200_001)] + ['{"a":' * 200_001 + "1" + "}" * 200_001]
        requests = "\n".join(json.dumps({"utf8_hex": text.encode().hex(), "format": "json", "outcome_only": True}) for text in texts)
        lines = subprocess.run([str(self.tool)], input=requests, capture_output=True, text=True, check=True).stdout.split("\n")
        outcomes = ["read" if line.startswith('{"value"') else json.loads(line)["error"] for line in lines[:-1]]
        self.assertEqual(outcomes[:2], ["read", "read"])
        self.assertEqual(outcomes[2:], [
            ["RecursionError", "maximum recursion depth exceeded while decoding a JSON array from a unicode string"],
            ["RecursionError", "maximum recursion depth exceeded while decoding a JSON object from a unicode string"]])


if __name__ == "__main__":
    unittest.main()
