"""How the older Pythons CI runs main on differ from the newest, CPython 3.14.11, which the Rust
follows. Each difference is named here with the versions it holds on, so a differential test on an
older Python expects exactly it and nothing else."""
import contextlib
import html.parser
import os
import pathlib
import re
import sys
from unittest import mock

# Exception texts 3.14 words with more detail than the Pythons before it: (what changed, the first
# Python that words it the new way, the new wording, the older wording).
EXCEPTIONS_WORDED_DIFFERENTLY = [
    ("too many values to unpack says how many", (3, 14),
     re.compile(r"too many values to unpack \(expected (\d+), got \d+\)"), r"too many values to unpack (expected \1)"),
    ("an unhashable set element is named as a set element", (3, 14),
     re.compile(r"cannot use '(\w+)' as a set element \(unhashable type: '\1'\)"), r"unhashable type: '\1'"),
    ("a day out of its month names the day, the month and the year", (3, 14),
     re.compile(r"day -?\d+ must be in range 1\.\.\d+ for month \d+ in year -?\d+"), "day is out of range for month"),
    ("a year out of range names the range", (3, 14), re.compile(r"year must be in 1\.\.9999, not (-?\d+)"), r"year \1 is out of range"),
    ("a month or a time field out of range names the value", (3, 14),
     re.compile(r"(month|hour|minute|second|microsecond) must be in (\d+\.\.\d+), not -?\d+"), r"\1 must be in \2"),
    ("a pattern matched against a value that is not text names the value's type", (3, 12),
     re.compile(r"expected string or bytes-like object, got '\w+'"), "expected string or bytes-like object"),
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


def decoding_as_deep_as_python_3_12(decode):
    """Give a JSON decoder alone, on Python 3.11, the room 3.12 and later decode in: every reader
    around it keeps the recursion limit it has on every Python. Takes the decoder. Returns it
    wrapped."""
    def decode_with_room(*args, **kwargs):
        with following_nesting_as_deep_as_python_3_12():
            return decode(*args, **kwargs)
    return decode_with_room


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


# The choices of an invalid choice: bare on Python 3.12, `(choose from update, status)`, and quoted on
# 3.11, 3.13 and 3.14, `(choose from 'update', 'status')`. Seen on 3.11.18, 3.12.16 and 3.14.11.
CHOICES_LISTED_BARE = sys.version_info[:2] == (3, 12)
_CHOICES = re.compile(r"\(choose from ((?:'[^']*', )*'[^']*')\)")


def choices_as_this_python_lists_them(text: str) -> str:
    """Word the choices of an invalid choice in the running Python's form. Takes the text 3.14.11
    prints. Returns the text."""
    if not CHOICES_LISTED_BARE:
        return text
    return _CHOICES.sub(lambda found: "(choose from " + re.sub(r"'([^']*)'", r"\1", found.group(1)) + ")", text)


# An empty comment, `<!-->` or `<!--->`, closes where it stands from CPython 3.13.15 and 3.14.7 on
# (gh-135661, GH-153007). Every 3.11 and 3.12 release, 3.13 before 3.13.15 and 3.14 before 3.14.7
# close it at the next `-->` or `--!>` instead and drop the markup between. Seen on 3.11.18 and
# 3.12.16.
EMPTY_COMMENTS_CLOSE_AT_A_LATER_END = sys.version_info[:3] < (3, 13, 15) or (3, 14) <= sys.version_info[:3] < (3, 14, 7)
_EMPTY_COMMENT_END = re.compile(r"-?>")
_COMMENT_END = re.compile(r"--!?>")


def _parse_comment_as_python_3_14_7(parser, i, report=True):
    rawdata = parser.rawdata
    found = _EMPTY_COMMENT_END.match(rawdata, i + 4) or _COMMENT_END.search(rawdata, i + 4)
    if not found:
        return -1
    if report:
        parser.handle_comment(rawdata[i + 4:found.start()])
    return found.end()


@contextlib.contextmanager
def comments_closed_as_python_3_14_7():
    """Let HTMLParser close an empty comment where it stands, as 3.13.15, 3.14.7 and later do, by
    giving it their comment parsing. Does nothing on a Python that already closes it there."""
    if not EMPTY_COMMENTS_CLOSE_AT_A_LATER_END:
        yield
        return
    with mock.patch.object(html.parser.HTMLParser, "parse_comment", _parse_comment_as_python_3_14_7):
        yield


# A path's suffix and stem split its name as os.path.splitext does from CPython 3.14 on (GH-82805):
# leading dots belong to the stem and a lone trailing dot is a suffix. `..lnk` has no suffix there.
# 3.11, 3.12 and 3.13 take the suffix from the last dot after the first character: `..lnk` ends in
# `.lnk` on them. Seen on 3.11.18 and 3.12.16.
SUFFIX_TAKEN_FROM_THE_LAST_DOT = sys.version_info[:2] < (3, 14)


@contextlib.contextmanager
def suffixes_as_python_3_14_splits_them():
    """Let a path's suffix and stem split its name as 3.14 and later do. Does nothing on 3.14 and
    later."""
    if not SUFFIX_TAKEN_FROM_THE_LAST_DOT:
        yield
        return
    with mock.patch.object(pathlib.PurePath, "suffix", property(lambda path: os.path.splitext(path.name)[1])), \
            mock.patch.object(pathlib.PurePath, "stem", property(lambda path: os.path.splitext(path.name)[0])):
        yield


# Path.is_symlink answers False for a path that cannot be looked up from CPython 3.14 on, by
# os.path.islink. 3.11, 3.12 and 3.13 raise the error for any refusal other than a missing path: a
# file under a folder that cannot be searched raises PermissionError there. Seen on 3.11.18 and
# 3.12.16, and in the 3.13 source.
IS_SYMLINK_RAISES_ON_A_REFUSED_LOOKUP = sys.version_info[:2] < (3, 14)


@contextlib.contextmanager
def links_told_as_python_3_14():
    """Let Path.is_symlink answer by os.path.islink, as 3.14 and later do. Does nothing on 3.14 and
    later."""
    if not IS_SYMLINK_RAISES_ON_A_REFUSED_LOOKUP:
        yield
        return
    with mock.patch.object(pathlib.Path, "is_symlink", lambda path: os.path.islink(path)):
        yield
