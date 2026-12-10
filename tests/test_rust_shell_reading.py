"""saw-utils splits, quotes and decodes text holding lone surrogates as Python's `shlex` and
`unicode_escape` do, and reads a JSON string's surrogates as Python's `json` reads them."""
import codecs
import json
import re
import shlex
import shutil
import unittest

from stayawake.bots.security.matchers.command_shape import _decoded, _tokens
from tests.support.rust_probe import ProbeCase

HIGH, LOW = chr(0xD800), chr(0xDFFF)
_ANSI_C = re.compile(r"\$'((?:[^'\\]|\\.)*)'")
_SPLIT_ERRORS = {"No closing quotation": "NoClosingQuotation", "No escaped character": "NoEscapedCharacter"}
_DECODE_ERRORS = (("at end of string", "TrailingBackslash"), ("truncated", "Truncated"),
                  ("illegal Unicode character", "PastLastCodePoint"), ("\\N", "NamedCharacter"),
                  ("unknown Unicode character name", "NamedCharacter"))

ESCAPED_LINES = [
    "$'\\ud800'", "a$'\\ud800'b", "echo x$'\\ud800'y z", "'q'$'\\ud800'\"r\"", "$'\\ud800'''", "$'it\\'s\\ud800'",
    "$'\\U0000dc80'", "bash -c $'\\U0000dc80 x'", "$'\\ud83d\\ude00'", "$'\\ud83d'$'\\ude00'", "$'\\udc80\\ud800' | sh",
    "$'\\U00110000'", "$'\\ud800\\x41\\101'", "echo $'a\\ud800' # $'\\udfff'",
]
TEXTS = [
    HIGH, LOW, f"a{HIGH}b", f"echo a{HIGH}b 'c{LOW}'|x", f"'{HIGH}'", f'"{HIGH}"', f"it's{HIGH}", f"{HIGH}|{LOW}",
    f"x #{HIGH}", f"\\{HIGH}", f"a\\{HIGH}b", f"'{HIGH}", f"{HIGH}\\", f"{HIGH} \t{LOW}\n{HIGH}", f"{HIGH}\\x41",
    f"\\ud800{HIGH}", "\u00e9\\xe9\u30a2", f"{HIGH}{LOW}", "\ud83d\ude00", f"a{HIGH}&&b{LOW};c",
]
JSON_STRINGS = ['"\\ud800"', '"\\udc80"', '"\\ud83d\\ude00"', '"echo a\\ud800b \'c\\udfff\'"', '"x\\ud83d\\ude00y \\uDBFF"',
                '"\\ude00\\ud83d"', '"$\'\\\\ud800\' \\ud800"']


def _words(text: str, shell: bool):
    try:
        if not shell:
            return shlex.split(text)
        lexer = shlex.shlex(text, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        return list(lexer)
    except ValueError as error:
        return {"error": _SPLIT_ERRORS[str(error)]}


def _escapes_decoded(text: str):
    try:
        return codecs.decode(text.encode("latin-1", "backslashreplace"), "unicode_escape")
    except UnicodeDecodeError as error:
        return {"error": next(name for part, name in _DECODE_ERRORS if part in error.reason)}


def _points(answer):
    if isinstance(answer, dict):
        return answer
    if isinstance(answer, str):
        return [ord(char) for char in answer]
    return [_points(word) for word in answer]


def _expected(text: str) -> dict:
    return {"text": _points(text), "split": _points(_words(text, False)), "shell": _points(_words(text, True)),
            "quote": _points(shlex.quote(text)), "decode": _points(_escapes_decoded(text))}


def _escape_steps(line: str) -> list[str]:
    steps = [_decoded(line)]
    for inner in _ANSI_C.findall(line):
        decoded = _escapes_decoded(inner)
        steps += [inner] + ([decoded] if isinstance(decoded, str) else [])
    return steps


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class ShellReadingMatchesPython(ProbeCase):
    package = "saw-utils"
    example = "shell_reading_probe"

    def test_text_holding_lone_surrogates_splits_quotes_and_decodes_as_shlex_and_unicode_escape_do(self):
        texts = TEXTS + ESCAPED_LINES + [step for line in ESCAPED_LINES for step in _escape_steps(line)]
        answers = self.probe([{"points": _points(text)} for text in texts])
        for text, answer in zip(texts, answers):
            with self.subTest(text=ascii(text)):
                self.assertEqual(answer, _expected(text))

    def test_a_dollar_quoted_surrogate_reaches_the_shell_words_as_mains_tokens_hold_it(self):
        answers = self.probe([{"points": _points(_decoded(line))} for line in ESCAPED_LINES])
        for line, answer in zip(ESCAPED_LINES, answers):
            with self.subTest(line=line):
                self.assertEqual(answer["shell"], _points(_tokens(line)))

    def test_a_json_string_holds_its_lone_surrogates_and_joins_its_pairs(self):
        answers = self.probe([{"json": document} for document in JSON_STRINGS])
        for document, answer in zip(JSON_STRINGS, answers):
            with self.subTest(document=document):
                self.assertEqual(answer, _expected(json.loads(document)))


if __name__ == "__main__":
    unittest.main()
