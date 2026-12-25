"""YAML texts that exercise every part of main's loader: well-formed ones and ones it refuses."""

SCALARS = [
    "~", "null", "Null", "NULL", "", "true", "True", "TRUE", "yes", "Yes", "on", "Off", "n", "y", "NO",
    "0", "-0", "+12", "0o17", "017", "0x1F", "0b1010", "-0b11", "1_000", "190:20:30", "-1:30", "0_1",
    "12e3", "1.5", "-1.5e+3", ".5", "1.", "+.inf", "-.INF", ".NaN", ".nan", "1_0.5", "190:20:30.15",
    "1e5", "6.8523015e+5", "685.230_15e+03", "-0.0", "0.0", "1:2:3:4:5", "08", "09", "0x_1F", "0b_1",
    "2001-12-14", "2001-12-14t21:59:43.10-05:00", "2001-12-14 21:59:43.10 -5", "2001-12-15T02:59:43.1Z",
    "2002-12-14", "2001-12-14 21:59:43.10", "2001-1-1 1:00:00", "2001-12-14T21:59:43+14:30",
    "2001-02-29", "2000-02-29", "0000-01-01", "2001-13-01", "2001-12-14 24:00:00", "2001-12-14 21:60:00",
    "2001-12-14 21:59:43.1234567 +99", "2001-12-14 21:59:43 -00:30", "=", "<<", "!!int 0b", "!!float .",
    "!!int -", "!!float ''", "!!int ''", "!!bool maybe", "!!null x", "!!str 12", "!!timestamp 2001",
    "!!binary aGVsbG8=", "!!binary aGVs\n bG8=", "!!binary a", "!!binary aGVsbG8", "!!binary 'aG=Vs'",
    "! 12", "! \"12\"", "!!float 1:2:3", "!!int 1:0x2", "!!int ١٢٣", "!!float ١٫٢", "!!int ' 12 '",
    "!!int 12\u00a0", "!!float infinity", "!!float -iNF", "!!float nan", "!!int 0x", "!!int 0o",
    "'single ''quoted'''", '"double \\"quoted\\" \\x41 \\u00e9 \\U0001F600 \\t\\n\\0\\a\\b\\e\\f\\r\\v\\/"',
    '"\\N \\_ \\L \\P \\ \\\n  continued"', '"lone \\ud800 surrogate"', '"pair \\ud83d\\ude00"',
    "plain  with  spaces", "plain # comment", "'multi\n  line\n\n  folded'", '"x\\\n  y"', "-", "--- x",
    "a: |\n  literal\n   kept\n\n", "a: >\n  folded\n  lines\n\n  para\n", "a: |-\n  strip\n", "a: |+\n  keep\n\n",
    "a: |2\n    indented\n", "a: >1-\n  x\n", "a: |\n\n\n", "a: >\n \n  x\n",
]
COLLECTIONS = [
    "a: 1\nb: 2\na: 3\n", "{a: 1, b: [x, y], c: {d: e}}", "[1, [2, [3]], {}, []]", "- a\n- - b\n  - c\n- d: e\n",
    "? [a, b]\n: c\n", "? a\n? b\n: c\n", "{? a, b: c, ? : d}", "[a: b, c]", "1: a\n1.0: b\ntrue: c\n0: d\n-0.0: e\n",
    "{.nan: a, .nan: b}", "a: &x .nan\nb: {*x: 1, *x: 2}", "2001-01-01: a\n2001-01-01 00:00:00: b\n",
    "2001-01-01 00:00:00Z: a\n2001-01-01 01:00:00+01:00: b\n", "!!set {a, b, c}", "!!set {[a]: b}", "!!set []",
    "!!omap [a: 1, b: 2, a: 3]", "!!pairs [a: 1, b: 2]", "!!omap [a, b]", "!!omap {a: 1}", "!!pairs [{a: 1, b: 2}]",
    "!!seq {a: 1}", "!!map [a]", "!!str [a]", "!!int {=: 12}", "!!str {=: {=: x}}", "!!float {a: 1}",
    "&a {=: *a}", "x: !!timestamp {=: 2001-01-01}", "!!map {=: 1, a: 2}", "{=: 1}", "!!omap [=: 1]",
    "a: &a [1, *a]", "a: &a {b: *a}", "a: &x 1\nb: *x\nc: &x 2\nd: *x\n", "a: *undefined\n", "[&a x, &a y]",
    "base: &b {x: 1, y: 2}\nover: {<<: *b, y: 3}\n", "a: &a {x: 1}\nb: &b {x: 2, z: 3}\nc: {<<: [*a, *b], w: 4}\n",
    "a: &a {xy: 1}\nb: &b {xy: 2}\nc: {<<: [*a, *b]}\n", "a: &a {<<: *a, x: 1}\n", "a: {<<: 1}\n", "a: {<<: [1]}\n",
    "a: &a {k: 1}\nb: &b {<<: *a}\nc: {<<: [*b, *a], <<: *b}\n", "a: &a {=: 1, x: 2}\nb: {<<: *a}\nc: !!int {=: 5}\n",
    "!foo x", "!<tag:yaml.org,2002:str> 12", "!!python/tuple [a]", "%TAG !e! tag:example.com,2000:\n--- !e!x 1",
    "%TAG !! tag:yaml.org,2002:\n--- !!int 3", "%YAML 1.1\n--- a", "%YAML 1.2\n--- a", "%FOO bar\n--- a",
    "\ufeffa: 1", "a:\tb", "# only a comment\n", "a: 'é ü 中 😀'", "- \t a", "--- a\n...\n", "---\n...\n",
    "a: [1, 2,]", "{a: 1,}", "a:\n  - b\n  -\n  - c", "- !!null\n- &a\n- !!str\n", "[!!str , !!null ]",
]
MALFORMED = [
    "a: b: c", "[1, 2", "{a: 1", "a: 'unterminated", 'a: "bad \\q escape"', '"\\x4"', '"\\uD8"', '"\\U00110000"',
    "a:\n- b\n c", "- a\nb: c", "a: |\n  x\n y", "&a &b x", "!a !b x", "*a", "--- a\n--- b", "a\n---\nb",
    "%YAML 1.1\n%YAML 1.1\n--- a", "%YAML 2.0\n--- a", "%TAG !x! a\n%TAG !x! b\n--- a", "%YAML\n--- a",
    "%YAML 1\n--- a", "%TAG ! \n--- a", "!<> x", "!x!y z", "!%zz x", "!%C3 x", "! %41 x", "a: !<%c3%28> x",
    "\x07", "a: \x01", "\ud7ff\ue000", "`x", "@x", "a: @b", "a: |0\n x", "a: |x\n", "a: >-+\n x", "? a: b\n: c\n",
    "{a: b}: c", "[a, b]]", "a: b\n  c: d", "\t- a", "a:\n\t- b", "- a\n -b", "a: 'x\n---\n'", "[a, ---]",
    "x: !!binary é", "x: !!binary '%%%'", "x: !!int 99999999999999999999999999999999999999999999999999999999",
    "'" + "x" * 50 + "\n" + "y" * 50, "a: b\n" * 3 + "c: [d, e\n" + "f: g\n" * 3,
]
DOCUMENT_STREAMS = ["", "--- a\n--- b\n", "a\n...\n--- b\n...\n", "---\n---\n", "--- [x]\n--- *y\n", "%YAML 1.1\n--- a\n...\n%YAML 1.1\n--- b"]
LONG_FLOATS = [
    "0." + "0" * 655359 + "1e+655360", "-0." + "0" * 655359 + "e+655360", "1" + "0" * 655360 + ".e-655360", "!!float 1e-655360",
    "!!float -1e655360", "9007199254740993." + "0" * 1000 + "1e+0",
]
