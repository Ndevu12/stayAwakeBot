"""The source texts the taint analysis is asked about: every text main's own taint, wipe and obfuscation tests
hand the analysis, those texts with characters past ASCII put in, and a seeded soup of the pieces droppers and wipes
are made of."""
import io
import random
import unittest
from unittest import mock

from stayawake.bots.security.taint import analyzer, destructive, flow
from tests.support import samples

MAINS_TESTS = ("test_taint_dropper", "test_destructive_intent", "test_walk_delete_scope",
               "test_a_named_cleanup_in_home_is_not_a_wipe", "test_template_interpolation_is_code", "test_obfuscation_file",
               "test_comments_do_not_run", "test_deleted_fp_shapes_stay_deleted", "test_taint_model_derivation")
_WIDE = ("\u00e9", "\u2192", "\u65e5\u672c", "\u0130", "\u00df", "\U0001f600", "\u2028", "\u00a0", "\u0301")


def recorded_texts() -> list[str]:
    """Run main's taint, wipe and obfuscation tests and keep every text they hand the analysis. The inner steps are
    recorded, as each is looked up when it runs, so the texts do not depend on which tests imported what first.
    Returns the texts, each once, in the order first seen."""
    seen: dict[str, None] = {}

    def recording(step):
        def recorded(text, *args, **kwargs):
            if isinstance(text, str):
                seen.setdefault(text)
            return step(text, *args, **kwargs)
        return recorded

    with mock.patch.object(analyzer, "_run_dropper_arms", recording(analyzer._run_dropper_arms)), \
            mock.patch.object(destructive, "_without_comment_lines", recording(destructive._without_comment_lines)), \
            mock.patch.object(flow, "_scrub_comments_and_strings", recording(flow._scrub_comments_and_strings)):
        suite = unittest.TestLoader().loadTestsFromNames([f"tests.bots.security.{name}" for name in MAINS_TESTS])
        unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(suite)
    return list(seen)


def widened(texts: list[str], seed: int) -> list[str]:
    """Put characters past ASCII into texts: in front, in a comment and string before them, and at random places,
    so every position is counted in characters as main counts them. Takes the texts and the seed. Returns the new
    texts."""
    chance = random.Random(seed)
    out = []
    for text in texts:
        wide = chance.choice(_WIDE)
        out.append(wide + text)
        out.append(f"// {wide * 3}\nconst s = '{wide}{wide}';\n" + text)
        places = sorted(chance.randrange(len(text) + 1) for _ in range(3))
        pieces, last = [], 0
        for place in places:
            pieces += [text[last:place], chance.choice(_WIDE)]
            last = place
        out.append("".join(pieces) + text[last:])
    return out


def _blob(chance: random.Random, length: int) -> str:
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    return "".join(chance.choice(alphabet) for _ in range(length))


def _pieces(chance: random.Random) -> list[str]:
    home = [samples.joined("o", "s.homedir()"), samples.joined("process.env.", "HOME"), samples.joined("$", "HOME"), "~",
            samples.joined("os.path.expand", "user('~')"), samples.joined("Path.", "home()"), "%USERPROFILE%"]
    deletes = [samples.joined("r", "imraf("), samples.joined("rm -", "rf "), samples.joined("fs.r", "mSync("),
               samples.joined("u", "nlinkSync("), samples.joined("shutil.r", "mtree("), "{ recursive: true }", "-delete",
               samples.joined("find ", "~ -name x -type f -delete"), samples.joined("Remove-", "Item -Recurse ")]
    walks = [samples.joined("read", "dirSync("), samples.joined("wa", "lk("), samples.joined("glo", "b("), "listdir(",
             samples.joined("fi", "nd ")]
    decodes = ["atob(", "Buffer.from(", "Buffer . from (", "'base64')", ".toString()", "'hex'"]
    sinks = ["execSync(", "spawn(", "spawn('sh', ['-c', ", "execFileSync('/bin/bash', ['-c', ", "execSync('sh -c ' + ",
             "import(", "new Worker(", "require('child_process').exec(", "import('data:text/javascript;base64,",
             "execSync(`sh -c ${", "['bash', '-e', ", "fork("]
    code = ["const d = ", "let x = ", "var data = ", "d", "x", "data", " = ", ";", "\n", "(", ")", "{", "}", "[", "]", ", ",
            "'", '"', "`", "${", "// note ", "/* c */", "# hash\n", "function f(d) {", "def walk():\n    ", "=> ",
            "if (d) {", "class A:\n", "writeFileSync(", "randomBytes(", "GITHUB_TOKEN", "wipe = false", "+", "\\"]
    return home + deletes + walks + decodes + sinks + code + list(_WIDE) + [_blob(chance, 130), "ab12" * 60]


def soup(seed: int, count: int) -> list[str]:
    """Put together texts from the pieces droppers and wipes are made of, at random. Takes the seed and how many.
    Returns the texts."""
    chance = random.Random(seed)
    pieces = _pieces(chance)
    return ["".join(chance.choice(pieces) for _ in range(chance.randrange(3, 40))) for _ in range(count)]


def comment_run_texts(seed: int, count: int) -> list[str]:
    """Put together calls of `import` and `require` with runs of block comments before what they load, in code and
    inside strings and templates, ending in what the dynamic-exec forms look for or not, each run short enough for
    main's `re` to answer. Takes the seed and how many. Returns the texts."""
    chance = random.Random(seed)
    heads = ["import(", "import (", "x.import(", "require(", "Require (", "`import(", "'require(", '"import(', "require(\n"]
    comments = ["/**/", "/* a */", "/*/", "/***/", "/* */ ", "/*" + "x" * 199 + "*/", "/*" + "x" * 201 + "*/", "/* 'x' */",
                "/* */\n", "/*" + chr(0xe9) + "*/"]
    tails = ["'data:text/javascript;base64,QUFB')", "`data:application/ecmascript;base64,x`", "name)", "`./x${a}`)",
             "`x${a}`)", "'child_process').execSync(atob(x))", "'node:child_process')?.spawn(Buffer.from(x, 'base64'))",
             "'shelljs').exec(atob(x))", "'m').exec(cmd + x)", "'m').execSync(`a${b}`)", "'x')", "", "'", "`"]
    texts = []
    for _ in range(count):
        pieces = [chance.choice(heads)]
        for _ in range(chance.randrange(0, 10)):
            pieces.append(chance.choice(comments + [" ", "\n"]))
        pieces.append(chance.choice(tails))
        pieces.append(chance.choice(["", "'", "`", "\n", "; x"]))
        texts.append("".join(pieces))
    return texts


def rm_flag_texts(seed: int, count: int) -> list[str]:
    """Put together recursive `rm` commands with flag runs of every shape before home, the root or a name, each
    short enough for main's `re` to answer. Takes the seed and how many. Returns the texts."""
    chance = random.Random(seed)
    letters = ["r", "f", "R", "F", "v", "i", "d", chr(0x212A), chr(0x17F), "rf", "fr", "x"]
    ends = ["~", "/", "/ ", "'/'", samples.joined("$", "HOME"), samples.joined("o", "s.homedir()"), "name", "~/x", "; ~", "\n~",
            "a" * 81 + "~", ""]
    texts = []
    for _ in range(count):
        flags = "".join(chance.choice(letters) for _ in range(chance.randrange(0, 12)))
        spaces = chance.choice([" ", "  ", "\t", " " * chance.randrange(1, 40), "\n", chr(0xa0)])
        texts.append(chance.choice(["rm", "Rm", "xrm", "rm  "]) + chance.choice([" ", "\t"]) + "-" + flags + spaces + chance.choice(ends))
    return texts


def shell_variable_texts(seed: int, count: int) -> list[str]:
    """Put together decoded variables handed to a shell in an argument array or run by a runner, with calls chained
    on the name and runs of spaces before the comma or bracket, beside a baked blob. Takes the seed and how many.
    Returns the texts."""
    chance = random.Random(seed)
    blob = _blob(chance, 200)
    heads = ["spawn('sh', ['-c', ", "['bash', '-c', ", "execFileSync('/bin/sh', ['-c', ", "fork('sh',[", "execSync(", "import(",
             "new Worker("]
    calls = ["", ".toString()", ".trim()", " . toString ( )", ".a().b()", ".x(1).y(2).z(3).w(4).v(5)", ".f(" + "a" * 81 + ")", ".g(a\n)"]
    texts = []
    for _ in range(count):
        decode = chance.choice(["const x = atob(y);\n", "const x = Buffer.from(y, 'base64');\n", ""])
        spaces = " " * chance.choice([0, 1, 2, 5, 40, 300])
        tail = chance.choice([",", "]", ")", "];", ", x", ""])
        texts.append(decode + f'var b = "{blob}";\n' + chance.choice(heads) + "x" + chance.choice(calls) + spaces + tail
                     + chance.choice(["", "\nrun(x);\n"]))
    return texts
