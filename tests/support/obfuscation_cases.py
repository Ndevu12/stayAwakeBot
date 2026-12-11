"""The texts the obfuscation analysis is asked about: every text main's own obfuscation, sink and evil-merge tests
hand the analysis, and a seeded soup of the pieces packed code is made of, character-code arrays, escape runs,
aliases of code runners and minified lines, each paired with a file before a change."""
import io
import random
import unittest
from unittest import mock

from stayawake.bots.security.obfuscation import execsink
from stayawake.bots.security.taint import flow
from tests.support import samples

MAINS_TESTS = ("test_obfuscation_file", "test_sinks", "test_fromcharcode_corroboration", "test_evil_merge_regions",
               "test_evil_merge", "test_git_exec_surface", "test_comments_do_not_run", "test_template_interpolation_is_code",
               "test_deleted_fp_shapes_stay_deleted")


def recorded_texts() -> list[str]:
    """Run main's obfuscation, sink and evil-merge tests and keep every text they hand the analysis: the raw text a
    whole file is read as, and each view the sink checks fold. The inner steps are recorded, as each is looked up
    when it runs. Returns the texts, each once, in the order first seen."""
    seen: dict[str, None] = {}

    def recording(step):
        def recorded(text, *args, **kwargs):
            if isinstance(text, str):
                seen.setdefault(text)
            return step(text, *args, **kwargs)
        return recorded

    with mock.patch.object(execsink, "_fold_string_concats", recording(execsink._fold_string_concats)), \
            mock.patch.object(flow, "_scrub_comments_and_strings", recording(flow._scrub_comments_and_strings)):
        suite = unittest.TestLoader().loadTestsFromNames([f"tests.bots.security.{name}" for name in MAINS_TESTS])
        unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(suite)
    return list(seen)


def with_files_before(texts: list[str], seed: int) -> list[tuple[str, str]]:
    """Pair each text with a file before it: none, a short ordinary file, or the text before it. Takes the texts and
    the seed. Returns the pairs."""
    chance = random.Random(seed)
    return [(text, chance.choice(["", "const a = 1;\nmodule.exports = a;\n", texts[index - 1]])) for index, text in enumerate(texts)]


def _escapes(chance: random.Random, count: int, bytes_only: bool) -> str:
    """Write a run of numeric escapes: of bytes, with now and then a code point past the bytes or past the last
    one, or of any width."""
    forms = (lambda: f"\\x{chance.randrange(256):02x}", lambda: f"\\{chance.randrange(4)}{chance.randrange(8)}{chance.randrange(8)}",
             lambda: "\\u{" + f"{chance.choice([chance.randrange(256), chance.randrange(0x120000)]):x}" + "}",
             lambda: f"\\u{chance.randrange(65536):04x}")
    weights = (45, 45, 8, 2) if bytes_only else (1, 1, 1, 1)
    return "".join(chance.choices(forms, weights)[0]() for _ in range(count))


def _packed_line(chance: random.Random, length: int) -> str:
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=;(){}[]._$,!"
    return "".join(chance.choice(alphabet) for _ in range(length))


def _pieces(chance: random.Random) -> list[str]:
    runners = [samples.joined("ev", "al("), samples.joined("new Func", "tion("), samples.joined("Function(", "'"),
               samples.joined("String.from", "CharCode("), samples.joined("String['from", "CharCode']("), "fromCodePoint(",
               samples.joined("globalThis['ev", "al']"), samples.joined("const e = ev", "al;"), "e(", "run(",
               samples.joined("const run = Func", "tion;\n"), samples.joined("const { ev", "al: x } = globalThis;"),
               samples.joined("(0, ev", "al)("), samples.joined("['constr", "uctor']("), samples.joined(".constr", "uctor.constructor("),
               samples.joined("const k = 'constr", "uctor';"), "a[k](", "new Thing[k](", "new X['constructor'](",
               samples.joined("setTime", "out('x()')"), samples.joined("'ev'", " + 'al'"), "\"a\" + \"b\"",
               samples.joined("require('v", "m').runInContext("), samples.joined("Reflect.apply(ev", "al"),
               samples.joined("glo", "bal['!'] = 1"), "/x/g.exec(", "re.exec(", "cp.exec(", "exec(", "child.exec(",
               samples.joined("const cp = require('child_", "process');"), samples.joined("const sh = require('shel", "ljs');"),
               samples.joined("obj = { run: require('child_", "process') };"), "const re = /a/;", "const re = new RegExp('a');",
               "x.y = cp;", "const alias = cp;", "atob(", "execSync(", "spawn(", "require(name).exec("]
    arrays = ["[" + ", ".join(str(chance.randrange(256)) for _ in range(chance.randrange(6, 14))) + "]",
              "[" + ",".join(hex(chance.randrange(256)) for _ in range(10)) + "]"]
    code = ["\n", ";", " ", "(", ")", "{", "}", "x", "'", '"', "// c\n", "/* c */", "data:text/javascript;base64,QUFB", "\t"]
    escape_runs = [_escapes(chance, 50, True), _escapes(chance, 50, True) + "\\u{110000}", _escapes(chance, 60, False),
                   _escapes(chance, 40, True) + '" + "' + _escapes(chance, 20, True)]
    return runners + arrays + code + escape_runs + [_packed_line(chance, 450), _packed_line(chance, 2500), "a " * 120]


def soup(seed: int, count: int) -> list[tuple[str, str]]:
    """Put together texts from the pieces packed code is made of, each with a file before it: none, a short
    ordinary file, or another text. Takes the seed and how many. Returns the pairs."""
    chance = random.Random(seed)
    pieces = _pieces(chance)
    texts = ["".join(chance.choice(pieces) for _ in range(chance.randrange(2, 24))) for _ in range(count)]
    return with_files_before(texts, seed)


def require_vm_texts(seed: int, count: int) -> list[str]:
    """Put together calls of `require` with runs of block comments before the module name, ending in a call of
    `runInContext` or not, each run short enough for main's `re` to answer. Takes the seed and how many. Returns
    the texts."""
    chance = random.Random(seed)
    comments = ["/**/", "/* a */", "/*/", "/***/", "/* */ ", "/*" + "x" * 199 + "*/", "/*" + "x" * 201 + "*/", "/* 'vm' */",
                "/* */\n", "/*" + chr(0xe9) + "*/"]
    others = [" ", "\n", "'vm'", '"vm"', "'vm')", "'vm' )", ")", ".runInContext(", "?.runInContext(", "?. runInContext (", "*/",
              "/*", "x", "eval(", "'x')", "require(", "REQUIRE(", "require (", ";"]
    texts = []
    for _ in range(count):
        pieces = [chance.choice(["require(", "Require (", "x.require(", "require(\n"])]
        for _ in range(chance.randrange(0, 10)):
            pieces.append(chance.choice(comments))
        for _ in range(chance.randrange(0, 5)):
            pieces.append(chance.choice(others + comments))
        pieces.append(chance.choice(["'vm').runInContext(c)", '"vm")?.runInContext(c)', "'vm')", "'x')", ""]))
        texts.append("".join(pieces))
    return texts
