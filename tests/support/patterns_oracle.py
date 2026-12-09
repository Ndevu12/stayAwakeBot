"""What main's Python `re` answers for a pattern, in the shape saw-utils' patterns probe answers,
and every pattern main's ported detection code matches with."""
import re
from pathlib import Path

from stayawake.bots.security.matchers import base, content, heuristic
from stayawake.bots.security.obfuscation import heuristics
from stayawake.bots.security.signatures import load_signatures

REPO_ROOT = Path(__file__).resolve().parents[2]
REGEX_MATCHERS = ("content", "npm-manifest")
PORTED = {
    "crates/saw-detect/src/matchers/content.rs": {"PYTHON_EXEC_SINK": content._PY_EXEC_SINK},
    "crates/saw-detect/src/matchers/heuristic/mod.rs": {"HIDDEN_WHITESPACE_RUN": heuristic._HIDDEN_WHITESPACE_RUN,
                                                       "CONCEALMENT_CHARACTER": heuristic._CONCEALMENT_CHARS},
    "crates/saw-detect/src/matchers/heuristic/magic_bytes.rs": {
        "SVG_START": heuristic._SVG_START, "SVG_END": heuristic._SVG_END,
        "SVG_RUNS_SOMETHING": heuristic._SVG_RUNS_SOMETHING,
        "REMOTE_FETCH_INTO_INTERPRETER": base.REMOTE_FETCH_INTO_INTERPRETER},
    "crates/saw-detect/src/obfuscation/mod.rs": {"GENERATED_PATH": heuristics._GENERATED_PATH},
}
_LITERAL = re.compile(r'r"((?:[^"])*)"|"((?:[^"\\]|\\.)*)"')
_RUST_ESCAPE = re.compile(r"\\u\{([0-9a-fA-F]+)\}|\\(.)")


def mains_patterns() -> list[tuple[str, bool]]:
    """List every pattern main matches with in the ported code. Returns `(pattern, ignores case)`
    pairs: the signatures' patterns, then the ported code's own."""
    signatures = load_signatures()
    found = [(s["pattern"], True) for name in REGEX_MATCHERS for s in signatures.get(name, []) if s.get("pattern")]
    found += [(rx.pattern, bool(rx.flags & re.IGNORECASE)) for names in PORTED.values() for rx in names.values()]
    return found


def rust_pattern(path: str, name: str) -> tuple[str, bool]:
    """Read the pattern a Rust static holds. Takes the file and the static's name. Returns its text,
    with Rust's escapes read, and whether it ignores case."""
    code = (REPO_ROOT / path).read_text(encoding="utf-8")
    start = code.index(f"static {name}:")
    body = code[start:code.index(";\n", start)]
    pieces = []
    for raw, cooked in _LITERAL.findall(body[body.index("Pattern::"):]):
        if raw or not cooked:
            pieces.append(raw)
        else:
            pieces.append(_RUST_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)) if m.group(1) else m.group(2), cooked))
    return "".join(pieces), "Pattern::ignoring_case" in body


def _one(found):
    return None if found is None else {"span": [found.start(), found.end()], "text": found.group(0),
                                       "groups": list(found.groups())}


def python_answers(source: str, ignore_case: bool, text: str, starts: list[int], modes: list[str]) -> dict:
    """Answer a probe request with Python's `re`. Takes the pattern, whether it ignores case, the
    text, the starts and the modes. Returns the answers, or the error kind when Python refuses it."""
    try:
        rx = re.compile(source, re.IGNORECASE if ignore_case else 0)
    except (re.error, OverflowError, ValueError):
        return {"error": "invalid"}
    calls = {"search": rx.search, "match": rx.match, "fullmatch": rx.fullmatch}
    answers = {mode: [_one(calls[mode](text, start)) for start in starts] for mode in modes if mode in calls}
    if "finditer" in modes:
        answers["finditer"] = [_one(found) for found in rx.finditer(text)]
    return answers


def _spans(found):
    if found is None:
        return None
    groups = [None if found.span(number) == (-1, -1) else list(found.span(number)) for number in range(1, found.re.groups + 1)]
    return {"span": [found.start(), found.end()], "groups": groups}


def python_point_answers(source: str, ignore_case: bool, text: str, starts: list[int], modes: list[str]) -> dict:
    """Answer a probe request that sends its text as code points with Python's `re`. Takes the
    pattern, whether it ignores case, the text, the starts and the modes. Returns whether it matches
    anywhere and the spans each mode finds, or the error kind when Python refuses the pattern."""
    try:
        rx = re.compile(source, re.IGNORECASE if ignore_case else 0)
    except (re.error, OverflowError, ValueError):
        return {"error": "invalid"}
    calls = {"search": rx.search, "match": rx.match, "fullmatch": rx.fullmatch}
    answers = {"matches": rx.search(text) is not None}
    answers.update({mode: [_spans(calls[mode](text, start)) for start in starts] for mode in modes})
    return answers
