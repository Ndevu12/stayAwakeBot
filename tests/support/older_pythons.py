"""How the older Pythons CI runs main on differ from the newest, CPython 3.14.11, which the Rust
follows. Each difference is named here with the versions it holds on, so a differential test on an
older Python expects exactly it and nothing else."""
import contextlib
import re
import sys

# Exception texts 3.14 words with more detail than the Pythons before it: (what changed, the first
# Python that words it the new way, the new wording, the older wording).
EXCEPTIONS_WORDED_DIFFERENTLY = [
    ("too many values to unpack says how many", (3, 14),
     re.compile(r"too many values to unpack \(expected (\d+), got \d+\)"), r"too many values to unpack (expected \1)"),
    ("an unhashable set element is named as a set element", (3, 14),
     re.compile(r"cannot use '(\w+)' as a set element \(unhashable type: '\1'\)"), r"unhashable type: '\1'"),
]

# Python 3.11's C JSON decoder counts each level of nesting against the recursion limit; 3.12 and
# later decode as deep as the C stack allows.
DECODING_TOO_DEEP_FOR_PYTHON_3_11 = ["RecursionError", "maximum recursion depth exceeded while decoding a JSON array from a unicode string"]


def worded_as_this_python_words_it(exception: list) -> list:
    """Word an exception as the running Python words it, from the words 3.14.11 gives it. Takes the
    exception as [type, text]. Returns it reworded."""
    exception_type, text = exception[0], exception[1]
    for _change, first, newer, older in EXCEPTIONS_WORDED_DIFFERENTLY:
        if sys.version_info[:2] < first and newer.fullmatch(text):
            text = newer.sub(older, text)
    return [exception_type, text, *exception[2:]]


@contextlib.contextmanager
def following_nesting_as_deep_as_python_3_12():
    """Let Python 3.11 decode, write and compare nested values as deep as later Pythons do, by
    raising the recursion limit its JSON decoder, its repr and its comparisons count against. Does
    nothing on later Pythons."""
    limit = sys.getrecursionlimit()
    if sys.version_info[:2] == (3, 11):
        sys.setrecursionlimit(max(limit, 20000))
    try:
        yield
    finally:
        sys.setrecursionlimit(limit)
