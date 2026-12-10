"""saw-utils reads TOML exactly as main's `tomllib` does: the same values, refusals and error text,
and the same nesting at which Python runs out of recursion."""
import hashlib
import json
import os
from pathlib import Path
import random
from concurrent.futures import ThreadPoolExecutor
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest

from tests.support.older_pythons import following_nesting_as_deep_as_python_3_12
from tests.support.rust_probe import REPO_ROOT, ProbeCase
from tests.support.toml_corpus import REFUSED, VALID
from tests.support.typed_tree import typed

FUZZ_SEED = 20261209
FUZZ_CASES = 4000
MUTATION_ALPHABET = list(" \t\n=.,[]{}#'\"\\0123456789-_:+eExobTZaz") + ['"""', "'''", "\r\n", "\x01", chr(0xE9)]
SHALLOW_STACK = ThreadPoolExecutor(max_workers=1)
# A copy of the `saw` console script that also reports how deep in Python's stack main's
# dependency audit calls `tomllib.loads`: the script calls main from its top level, as pip's does.
SCAN_ENTRY = """import sys
import tomllib

reading = tomllib.loads


def loads(text, **options):
    frame, depth = sys._getframe(), 0
    while frame is not None:
        frame, depth = frame.f_back, depth + 1
    print(f"loads called {depth} frames deep", file=sys.stderr)
    return reading(text, **options)


tomllib.loads = loads
from stayawake.cli import main
sys.exit(main())
"""
MAX_FRAMES = int(re.search(r"pub const MAX_FRAMES: usize = (\d+);", (REPO_ROOT / "crates/saw-utils/src/toml/mod.rs").read_text())[1])



def nested_array(depth: int, inside: str) -> str:
    return "a = " + "[" * depth + inside + "]" * depth


# Python 3.11 also counts a call from Python into a C function against the recursion limit, so where
# tomllib's deepest frame makes one, 3.11 runs out of recursion a frame sooner than 3.12 and later.
# Each text 3.11 reads differently, with the fingerprint of the answer from 3.12 on, which the Rust
# gives; 3.11 raises RECURSION_ERROR_IN_A_C_CALL on each.
RECURSION_ERROR_IN_A_C_CALL = {"error": ["RecursionError", "maximum recursion depth exceeded while calling a Python object"]}
READ_DIFFERENTLY_BY_PYTHON_3_11 = {
    nested_array(489, "1"): "c91ceed77b9c7199",
    nested_array(489, "1 # c\n"): "83bf6f685576f187",
    nested_array(489, '"""x' + chr(92) + 'n"""'): "83bf6f685576f187",
    nested_array(489, "1979-05-27"): "664a180e3315020f",
    nested_array(489, "1x"): "79cbd4345e2eed66",
}


def answer_fingerprint(answer: dict) -> str:
    return hashlib.sha256(json.dumps(answer, sort_keys=True).encode()).hexdigest()[:16]


def at_stack_depth(depth: int, call):
    """Run a call in a frame at a given depth of Python's stack, the outermost frame counted as one,
    so that tomllib meets the recursion limit where saw's reader counts it. Takes the depth and the
    call. Returns its answer."""
    frame, current = sys._getframe(), 0
    while frame is not None:
        frame, current = frame.f_back, current + 1
    if current + 2 > depth:
        raise RuntimeError(f"the stack is already {current} frames deep")
    return _deeper(depth - current - 2, call)


def _deeper(remaining: int, call):
    return _deeper(remaining - 1, call) if remaining > 0 else call()


def main_answer(text: str) -> dict:
    """Read a text with tomllib, its `loads` at the depth saw's reader assumes: the frame that leaves
    MAX_FRAMES frames to Python's recursion limit. Takes the text. Returns the typed value or the error."""
    def read():
        try:
            return tomllib.loads(text), None
        except Exception as error:  # noqa: BLE001 - every exception is part of the answer
            return None, {"error": [type(error).__name__, str(error)]}
    value, error = SHALLOW_STACK.submit(at_stack_depth, sys.getrecursionlimit() - MAX_FRAMES, read).result()
    if error:
        return error
    digits_limit, recursion_limit = sys.get_int_max_str_digits(), sys.getrecursionlimit()
    sys.set_int_max_str_digits(0)
    sys.setrecursionlimit(recursion_limit * 4)
    try:
        return {"value": typed(value, {})}
    finally:
        sys.set_int_max_str_digits(digits_limit)
        sys.setrecursionlimit(recursion_limit)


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


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class TomlReadsAsMainReadsIt(ProbeCase):
    package = "saw-utils"
    example = "documents_probe"

    def assert_same_as_main(self, texts: list[str]) -> set:
        """Read texts with the probe and with main. Takes the texts. Returns those this Python is known
        to read differently from 3.12 and later."""
        with following_nesting_as_deep_as_python_3_12():
            answers = self.probe([{"utf8_hex": text.encode().hex(), "format": "toml"} for text in texts])
        mains = [main_answer(text) for text in texts]
        differing, read_differently = [], set()
        with following_nesting_as_deep_as_python_3_12():
            for text, rust, main in zip(texts, answers, mains):
                newer = READ_DIFFERENTLY_BY_PYTHON_3_11.get(text) if sys.version_info[:2] == (3, 11) else None
                if newer:
                    self.assertEqual(main, RECURSION_ERROR_IN_A_C_CALL, text[:200])
                    read_differently.add(text)
                    if answer_fingerprint(rust) != newer:
                        differing.append((text[:200], answer_fingerprint(rust), newer))
                elif rust != main:
                    differing.append((text[:200], json.dumps(rust)[:300], json.dumps(main)[:300]))
        self.assertEqual(differing[:5], [], f"{len(differing)} of {len(texts)} texts read differently")
        return read_differently

    def test_every_value_kind_reads_as_main_reads_it(self):
        self.assert_same_as_main(VALID)

    def test_texts_main_refuses_are_refused_with_mains_words(self):
        self.assert_same_as_main(REFUSED)

    def test_every_toml_file_in_the_repository_reads_as_main_reads_it(self):
        listed = subprocess.run(["git", "ls-files", "*.toml", "*.lock"], cwd=REPO_ROOT, capture_output=True, text=True,
                                check=True).stdout.splitlines()
        texts = [(REPO_ROOT / name).read_bytes().decode("utf-8", "replace") for name in listed if (REPO_ROOT / name).is_file()]
        self.assertGreater(len(texts), 5)
        self.assert_same_as_main(texts)

    def test_mutated_texts_read_as_main_reads_them(self):
        chooser = random.Random(FUZZ_SEED)
        self.assert_same_as_main([mutated(chooser.choice(VALID + REFUSED), chooser) for _ in range(FUZZ_CASES)])

    def test_nesting_stops_where_main_runs_out_of_recursion(self):
        texts = []
        for depth in range(470, 500):
            texts.append("a = " + "[" * depth + "]" * depth)
            texts.append("a = " + "[" * depth + "1" + "]" * depth)
            texts.append("a = " + "[\n# c\n" * depth + "]" * depth)
            texts.append("a = " + "[" * depth + "1 # c\n" + "]" * depth)
            texts.append("a = " + "[" * depth + '"x' + chr(92) + 'n"' + "]" * depth)
            texts.append("a = " + "[" * depth + '"""x' + chr(92) + 'n"""' + "]" * depth)
            texts.append("a = " + "[" * depth + "1979-05-27" + "]" * depth)
            texts.append("a = " + "[" * depth + "1x" + "]" * depth)
        for tables in range(1, 4):
            texts += ["a = " + "{b = " * tables + "[" * depth + "]" * depth + "}" * tables for depth in range(478, 492)]
        for depth in range(310, 335):
            texts.append("a = " + "{b = " * depth + "1" + "}" * depth)
            texts.append("a = " + "{b = [" * depth + "1" + "]}" * depth)
            texts.append("a = " + "{b = " * depth + "{}" + "}" * depth)
        read_differently = self.assert_same_as_main(texts)
        self.assertEqual(read_differently, set(READ_DIFFERENTLY_BY_PYTHON_3_11) if sys.version_info[:2] == (3, 11) else set())

    def test_max_frames_leaves_tomllib_the_room_mains_scan_leaves_it(self):
        work = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, work, True)
        (Path(work) / "Cargo.lock").write_text('[[package]]\nname = "a"\nversion = "1.0.0"\n')
        (Path(work) / "entry.py").write_text(SCAN_ENTRY)
        import_paths = os.pathsep.join(filter(None, [str(REPO_ROOT / "src"), os.environ.get("PYTHONPATH")]))
        environment = {**os.environ, "PYTHONPATH": import_paths, "HOME": work, "XDG_CACHE_HOME": work,
                       "XDG_CONFIG_HOME": work, "XDG_STATE_HOME": work, "XDG_DATA_HOME": work}
        run = subprocess.run([sys.executable, str(Path(work) / "entry.py"), "scan", work], cwd=work, env=environment,
                             capture_output=True, text=True, timeout=300, check=False)
        depths = re.findall(r"^loads called (\d+) frames deep$", run.stderr, re.MULTILINE)
        self.assertTrue(depths, run.stdout[-2000:] + run.stderr[-2000:])
        self.assertEqual({sys.getrecursionlimit() - int(depth) + 1 for depth in depths}, {MAX_FRAMES})

    def test_keys_stop_at_mains_number_of_parts(self):
        self.assert_same_as_main([".".join(["k"] * parts) + " = 1" for parts in (999, 1000, 1001)]
                                 + ["[" + ".".join(["k"] * parts) + "]" for parts in (1000, 1001)])


if __name__ == "__main__":
    unittest.main()
