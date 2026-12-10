"""saw-detect reads the installed trees under a folder, the RECORD files of Python's installs and the text
helpers that reading uses exactly as main does."""
import base64
import contextlib
import csv
import errno
import hashlib
import io
import itertools
import json
import os
import random
import shutil
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security.dependencies import installed, layout
from stayawake.bots.security.targets.base import ScanOptions, Target
from stayawake.utils import textsafe
from tests.support.rust_probe import ProbeCase


def _text(value: str):
    try:
        value.encode("utf-8")
        return value
    except UnicodeEncodeError:
        return {"code_points": [ord(ch) for ch in value]}


def _error_name(error: Exception) -> str:
    for kind, name in ((RecursionError, "RecursionError"), (csv.Error, "csv.Error"), (ValueError, "ValueError"),
                       (OSError, "OSError")):
        if isinstance(error, kind):
            return name
    raise error


def _stand_in_normalize(name: str) -> str:
    return f"normalized({name})"


def _package(tree, pkg) -> dict:
    return {"ecosystem": pkg.ecosystem, "name": _text(pkg.name), "path": _text(pkg.path),
            "version": None if pkg.version is None else _text(pkg.version),
            "hooks": None if pkg.hooks is None else [[key, _text(command)] for key, command in pkg.hooks.items()],
            "entries": [_text(entry) for entry in pkg.entries], "install_folder": _text(tree.install_folder(pkg.path))}


def _sources(tree, target, pkg, stop_after) -> dict:
    truncated: list = []
    files = list(itertools.islice(tree.source_files(target, pkg, truncated), stop_after))
    return {"files": [_text(file) for file in files], "truncated": bool(truncated)}


def _tree_answer(tree, target, deep: bool, stop_after) -> dict:
    try:
        installations = []
        for owner, folder, packages in tree.installations(target):
            installations.append({
                "owner": None if owner is None else _text(str(owner)), "folder": None if folder is None else _text(folder),
                "packages": [_package(tree, pkg) for pkg in packages],
                "sources": [_sources(tree, target, pkg, stop_after) for pkg in packages] if deep else []})
    except Exception as error:  # noqa: BLE001 - main's error is part of its answer
        installations = {"error": _error_name(error)}
    try:
        tampered = [[t.ecosystem, _text(t.package), _text(t.path), t.detail] for t in tree.tampered(target)]
    except Exception as error:  # noqa: BLE001 - main's error is part of its answer
        tampered = {"error": _error_name(error)}
    return {"ecosystem": tree.ecosystem, "ghost_reconcilable": tree.ghost_reconcilable,
            "installations": installations, "tampered": tampered}


class _FailingRaw(io.RawIOBase):
    """A file's bytes, read until a set place where every read after fails."""

    def __init__(self, data: bytes, fails_at: int):
        super().__init__()
        self._data, self._fails_at, self._at = data, fails_at, 0

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        if self._at >= self._fails_at:
            raise OSError(errno.EIO, "read failed")
        count = min(len(buffer), self._fails_at - self._at, len(self._data) - self._at)
        buffer[:count] = self._data[self._at:self._at + count]
        self._at += count
        return count


def _failing_open(fails_at: dict):
    """Open as main opens, except that each named file fails every read past its set place."""
    def opened(path, *args, **kwargs):
        place = fails_at.get(os.fspath(path))
        if place is None:
            return open(path, *args, **kwargs)
        return io.TextIOWrapper(io.BufferedReader(_FailingRaw(Path(path).read_bytes(), place)), encoding=kwargs["encoding"],
                                errors=kwargs["errors"], newline=kwargs["newline"])
    return opened


def _main_installed(root: Path, within=None, exclude=None, deep=False, stop_after=None, hash_limits=None,
                    failing_reads=None):
    """Read every installed tree with main's readers. Takes the folder and the scan's options, and the place each
    named file's reads fail at. Returns main's answer and the request that asks the probe the same."""
    options = ScanOptions() if exclude is None else ScanOptions(exclude_dirs=set(exclude))
    target = Target(root, "probe", options, within=within)
    patches = [mock.patch.object(installed, "normalize_pypi_name", _stand_in_normalize)]
    if hash_limits:
        patches += [mock.patch.object(installed.PythonInstalledTree, "_MAX_HASH_BYTES", hash_limits[0]),
                    mock.patch.object(installed.PythonInstalledTree, "_INTEGRITY_BUDGET", hash_limits[1])]
    if failing_reads:
        patches.append(mock.patch.object(installed, "open", _failing_open(failing_reads), create=True))
    with contextlib.ExitStack() as stack:
        for patch in patches:
            stack.enter_context(patch)
        answer = [_tree_answer(tree, target, deep, stop_after) for tree in installed.INSTALLED_TREES]
    request = {"kind": "installed", "root": str(root), "scan_root": str(target.scan_root),
               "exclude_dirs": sorted(target.opts.exclude_dirs), "deep": deep, "stop_after": stop_after,
               "hash_limits": hash_limits, "failing_reads": failing_reads}
    return answer, request


def _write(path: Path, data) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
    return path


def _manifest(folder: Path, data) -> Path:
    return _write(folder / "package.json", data if isinstance(data, (bytes, str)) else json.dumps(data))


def _digest(data: bytes) -> str:
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def _write_npm_tree(app: Path, outside: Path) -> None:
    modules = app / "node_modules"
    _manifest(modules / "left-pad", {"name": "left-pad", "version": "1.0.0", "main": "lib/main",
                                     "scripts": {"postinstall": "node build.js", "test": "x", "install": 5,
                                                 "prepare": "\ud800 tsc", "dependencies": "node d.js"}})
    _manifest(modules / "binned", '{"name": "binned", "bin": {"a": "bin/a.js", "b": "../../escape", "c": 5, '
                                  '"a": "bin/a2", "d": "/etc/passwd", "e": "", "f": "x.d/y", "g": ".hidden", "h": "a..",'
                                  ' "i": "bin/a2.js", "j": "\\udcff/x"}, "main": 7}')
    _manifest(modules / "one-bin", {"name": "one-bin", "bin": "cli", "main": "\ud83d\ude00.js", "version": 3})
    _manifest(modules / "many-bins", {"name": "many-bins", "bin": {f"b{n}": f"b{n}.js" for n in range(20)}})
    _manifest(modules / "@scope" / "thing", {"name": "@scope/thing", "version": "2.0.0", "scripts": {"test": "jest"}})
    _write(modules / "@scope" / "not-a-folder", "x")
    _manifest(modules / "outer", {"name": "outer", "version": "1.0.0"})
    _manifest(modules / "outer" / "node_modules" / "inner", {"name": "inner", "version": "0.1.0"})
    store = modules / ".pnpm" / "left-pad@1.0.0" / "node_modules" / "left-pad"
    _manifest(store, {"name": "left-pad", "version": "1.0.0", "scripts": []})
    (modules / "left-pad-alias").symlink_to(store)
    for name, data in (("no-name", {"version": "1"}), ("name-number", {"name": 5}), ("array", "[1, 2]"),
                       ("broken", '{"name": '), ("bom", '\ufeff{"name": "bom"}'), ("empty", "{}"),
                       ("dupes", '{"name": "first", "name": "second", "version": "1", "version": null}'),
                       ("bad-bytes", b'{"name": "bad\xff\xfebytes", "version": "1\xc3"}'),
                       ("surrogate-name", '{"name": "a\\udcff\\ud800b", "version": "\\udfff"}')):
        _manifest(modules / name, data)
    (modules / "folder-manifest" / "package.json").mkdir(parents=True)
    (modules / "fifo-manifest").mkdir()
    os.mkfifo(modules / "fifo-manifest" / "package.json")
    _manifest(modules / os.fsdecode(b"b\xffd"), {"name": "bad-folder"})
    _manifest(modules / "b\ue000d", {"name": "private-use-folder"})
    _manifest(app / "packages" / "web" / "node_modules" / "evil-dep", {"name": "evil-dep"})
    _manifest(app / ".saw" / "rollback" / "node_modules" / "kept", {"name": "kept"})
    _manifest(app / ".saw" / "node_modules" / "hidden", {"name": "hidden"})
    _manifest(app / ".git" / "node_modules" / "never", {"name": "never"})
    _write(app / "file-tree" / "node_modules", "a file, not a tree")
    here = app / "deep" / "node_modules"
    for depth in range(11):
        here = _manifest(here / f"p{depth}", {"name": f"p{depth}"}).parent / "node_modules"
    (outside / ".git").mkdir(parents=True)
    _manifest(outside / "lib" / "node_modules" / "linked", {"name": "linked", "version": "9.9.9"})
    _manifest(outside / "lib" / "node_modules" / "@s" / "scoped", {"name": "@s/scoped"})
    _manifest(outside / "other" / "node_modules" / "shared", {"name": "shared"})
    (modules / "linked").symlink_to(outside / "lib" / "node_modules" / "linked")
    (modules / "@scope" / "scoped-out").symlink_to(outside / "lib" / "node_modules" / "@s" / "scoped")
    (modules / "shared").symlink_to(outside / "other" / "node_modules" / "shared")
    (modules / ".bin").mkdir()
    (modules / ".bin" / "x").symlink_to(outside / "other" / "node_modules" / "shared")
    (modules / "dangling").symlink_to(outside / "nowhere")
    (app / "linked-tree").mkdir()
    (app / "linked-tree" / "node_modules").symlink_to(outside / "other" / "node_modules")


def _write_sources(package: Path, count: int) -> None:
    _manifest(package, {"name": package.name})
    for name in ("a.js", "b.ts", "c.txt", "d.MJS", "e.cts", ".internal/f.mjs", "sub/g.jsx", "node_modules/x/h.js",
                 "x.js/i.tsx", "1/2/3/4/5/6/7/8/deep.js", "1/2/3/4/5/6/7/8/9/too-deep.js"):
        _write(package / name, "x")
    _write(package / os.fsdecode(b"bad\xff.js"), "x")
    (package / "link.js").symlink_to(package / "a.js")
    (package / "linked-folder").symlink_to(package / "sub")
    for n in range(count):
        _write(package / "many" / f"m{n}.js", "x")


def _write_python_tree(app: Path) -> None:
    site = app / ".venv" / "lib" / "python3.12" / "site-packages"
    good, changed, comma = b"print('ok')\n", b"print('changed')\n", b"x = 1\n"
    _write(site / "foo_bar" / "__init__.py", good)
    _write(site / "foo_bar" / "changed.py", changed)
    _write(site / "foo_bar" / "with,comma.py", comma)
    _write(site / "foo_bar" / "big.py", b"y" * 5000)
    _write(site / "foo_bar" / "linked.py", good)
    (site / "foo_bar" / "link.py").symlink_to(site / "foo_bar" / "linked.py")
    os.mkfifo(site / "foo_bar" / "pipe.py")
    _write(app / "escape.py", good)
    dist = site / "Foo_Bar-1.0.dist-info"
    _write(dist / "METADATA", "Metadata-Version: 2.1\nName: Foo_Bar \nVersion:  1.0\nName: Other\n\nName: body\n")
    rows = ["foo_bar,sha256=folder,1", f"foo_bar/__init__.py,{_digest(good)},12", "foo_bar/changed.py,sha256-x,1", f"foo_bar/changed.py,{_digest(good)},12",
            f'"foo_bar/with,comma.py",{_digest(b"other")},6', "foo_bar/none.pyc,,", f"foo_bar/missing.py,{_digest(good)},1",
            f"../../../escape.py,{_digest(b'z')},1", f"{app}/escape.py,{_digest(b'z')},1",
            f"foo_bar/link.py,{_digest(b'z')},1", f"foo_bar/pipe.py,{_digest(b'z')},1", f"foo_bar/big.py,{_digest(b'z')},1",
            "foo_bar/changed.py,md5=abc,1", f"foo_bar//./changed.py,{_digest(b'zz')},1", "", "Foo_Bar-1.0.dist-info/RECORD,,"]
    _write(dist / "RECORD", "\r\n".join(rows) + "\r\n")
    _write(site / "plain_egg.egg-info" / "PKG-INFO", "Name: plain-egg\r\nVersion: 0.1\r\n")
    _write(site / "no_meta-2.0.dist-info" / "RECORD", f"foo_bar/changed.py,{_digest(b'q')},1\n")
    _write(site / "empty_version-1.dist-info" / "METADATA", "NAME: empty-version\nVERSION:\n")
    _write(site / "empty_version-1.dist-info" / "RECORD", f"foo_bar/changed.py,{_digest(b'r')},1\n")
    _write(site / "dotted-1.dist-info" / "METADATA", "VERS\u0130ON: 9\nNAME: dotted\nversion: 1\n")
    _write(site / "kelvin-1.dist-info" / "METADATA", "\u212aame: kelvin\nname : spaced\n")
    _write(site / "blank-first-1.dist-info" / "METADATA", "\x1c\nName: never\n")
    _write(site / "cr-1.dist-info" / "METADATA", b"Name: cr\rVersion: 3\r\rName: x\r")
    _write(site / "bytes-1.dist-info" / "METADATA", b"Name: by\xfftes\nVersion: \xc3\n")
    _write(site / "no-name-1.dist-info" / "METADATA", "Version: 1\n")
    _write(site / "twice-1.dist-info" / "METADATA", "Name: first\nName: second\nVersion: 2\nVersion: 3\n")
    _write(site / "vendored" / "site-packages" / "inner-1.dist-info" / "METADATA", "Name: inner\n")
    _write(site / os.fsdecode(b"bad\xffname-1.dist-info") / "RECORD", f"foo_bar/changed.py,{_digest(b's')},1\n")
    _write(site / "quoted-1.dist-info" / "RECORD", f'"foo_bar/changed.py","{_digest(b"t")}"\n"a""b",{_digest(b"u")}\n'
                                                     f'"open,{_digest(b"v")}\n')
    (site / "metadata-folder-1.dist-info" / "METADATA").mkdir(parents=True)
    (site / "linked-1.dist-info").symlink_to(site / "Foo_Bar-1.0.dist-info")
    _write(site / "file.dist-info", "a file")
    _write(app / "backend" / "env" / "lib" / "site-packages" / "x-1.dist-info" / "METADATA", "Name: x\nVersion: 1\n")
    _write(app / "node_modules" / "py" / "site-packages" / "hidden-1.dist-info" / "METADATA", "Name: hidden\n")
    _write(app / "skipped" / "site-packages" / "skip-1.dist-info" / "METADATA", "Name: skip\n")
    _write(app / "a" / "b" / "c" / "d" / "e" / "f" / "g" / "site-packages" / "deep-1.dist-info" / "METADATA", "Name: deep\n")
    _write(app / "a" / "b" / "c" / "d" / "e" / "f" / "g" / "h" / "site-packages" / "deeper-1.dist-info" / "METADATA",
           "Name: deeper\n")
    (app / "linked-site").mkdir()
    (app / "linked-site" / "site-packages").symlink_to(site)


def _write_cut_records(site: Path) -> dict:
    """Write RECORD files, each listing changed files, whose reads fail at places that cut a line, a line end,
    a character or a quoted field. Returns the place each file's reads fail at, by its path."""
    bad = _digest(b"y")
    for n in range(10):
        _write(site / "pkg" / f"f{n}.py", b"x")
    lines = [f"pkg/f{n}.py,{bad},1".encode() for n in range(10)]
    fails_at = {}

    def record(name: str, data: bytes, place) -> None:
        path = _write(site / f"{name}-1.dist-info" / "RECORD", data)
        if place is not None:
            fails_at[str(path)] = place

    first_two = len(lines[0]) + len(lines[1])
    by_lf, by_crlf, by_cr = (end.join(lines[:4]) + end for end in (b"\n", b"\r\n", b"\r"))
    record("a-mid-line", by_lf, first_two + 2 + 5)
    record("b-between-cr-and-lf", by_crlf, first_two + 3)
    record("c-after-crlf", by_crlf, first_two + 4)
    record("d-after-cr", by_cr, first_two + 2)
    record("e-one-past-cr", by_cr, first_two + 3)
    accented = lines[0] + b"\r" + "\xe9/x.py".encode() + b"," + bad.encode() + b",1\r"
    record("f-mid-character", accented, len(lines[0]) + 2)
    record("g-whole-character", accented, len(lines[0]) + 3)
    quoted = lines[0] + b"\n" + f'pkg/f1.py,"{bad}\nmore",1\n'.encode() + lines[2] + b"\n"
    record("h-open-quote", quoted, quoted.index(b"more"))
    record("i-past-a-chunk", b"\n".join(lines[n % 10] for n in range(400)) + b"\n", 20_000)
    record("j-at-once", by_lf, 0)
    record("k-at-the-end", by_lf, len(by_lf))
    record("l-at-the-end-unended", by_lf[:-1], len(by_lf) - 1)
    record("m-at-the-end-cr", by_cr, len(by_cr))
    record("n-whole", by_lf, None)
    return fails_at


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class InstalledTreesReadAsMainReadsThem(ProbeCase):

    def _assert_same(self, cases: list) -> None:
        answers = self.probe([request for _, request in cases])
        for (expected, request), answer in zip(cases, answers):
            with self.subTest(request={key: value for key, value in request.items() if key != "kind"}):
                self.assertEqual(answer, expected)

    def test_an_npm_tree_reads_as_main_reads_it(self):
        app, outside = self.work / "app", self.work / "outside"
        _write_npm_tree(app, outside)
        self._assert_same([_main_installed(app), _main_installed(app, within="packages"),
                           _main_installed(app, within="linked-tree")])

    def test_a_python_tree_reads_and_checks_as_main_does(self):
        app = self.work / "app"
        _write_python_tree(app)
        self._assert_same([_main_installed(app), _main_installed(app, exclude=["skipped", ".venv"]),
                           _main_installed(app, exclude=[]), _main_installed(app, hash_limits=[10, 1000]),
                           _main_installed(app, hash_limits=[4_000_000, 30]), _main_installed(app, hash_limits=[4_000_000, 29]),
                           _main_installed(app, within="backend")])

    def test_a_record_main_raises_on_stops_the_reading_as_main_does(self):
        cases = []
        for name, record in (("huge", "a" * 131_073 + ",sha256=x\n"), ("nul", "foo/\x00x.py,sha256=x\n"),
                             ("huge-after-budget", f"x.py,{_digest(b'q')}\n" + "a" * 131_073 + ",sha256=x\n")):
            app = self.work / name
            site = app / "venv" / "site-packages"
            _write(site / "x.py", b"12345")
            _write(site / "p-1.dist-info" / "RECORD", record)
            cases.append(_main_installed(app))
            cases.append(_main_installed(app, hash_limits=[4_000_000, 3]))
        self._assert_same(cases)

    def test_a_record_whose_read_fails_partway_keeps_the_rows_main_keeps(self):
        app = self.work / "app"
        fails_at = _write_cut_records(app / "venv" / "site-packages")
        cases = [_main_installed(app, failing_reads=fails_at), _main_installed(app, failing_reads=fails_at, hash_limits=[4_000_000, 30])]
        line = f"x.py,{_digest(b'q')},1\n"
        for name, fails_after in (("field-limit-before-the-cut", 131_090), ("field-limit-after-the-cut", 70_000)):
            other = self.work / name
            site = other / "venv" / "site-packages"
            _write(site / "x.py", b"12345")
            record = _write(site / "p-1.dist-info" / "RECORD", line + "a" * 131_073 + ",sha256=x\n" + line)
            cases.append(_main_installed(other, failing_reads={str(record): len(line) + fails_after}))
        self.assertTrue(all(answer[1]["tampered"] for answer, _ in cases[:2]))
        self._assert_same(cases)

    def test_a_manifest_main_raises_on_stops_the_reading_as_main_does(self):
        app = self.work / "app"
        _manifest(app / "node_modules" / "nested", "[" * 250_000 + "]" * 250_000)
        self._assert_same([_main_installed(app)])

    def test_the_source_walk_reads_as_main_does_whether_deep_or_not(self):
        app = self.work / "app"
        _write_sources(app / "node_modules" / "pkg", 0)
        _write_sources(app / "node_modules" / "capped", 2001)
        _write_sources(app / "node_modules" / "full", 1990)
        cases = [_main_installed(app, deep=deep, stop_after=stop) for deep, stop in
                 ((False, None), (True, None), (True, 5), (True, 2000), (True, 2001), (True, 0))]
        self._assert_same(cases)


def _main_layout(root: Path) -> tuple:
    unreadable: list = []
    trees = layout.installed_trees(root, unreadable)
    answer = {"trees": [{"tree": _text(str(tree)),
                         "linked_outside": None if layout.linked_outside(tree, root) is None
                         else _text(str(layout.linked_outside(tree, root))),
                         "outside_links": [_text(str(link)) for link in layout.outside_package_links(tree, root)],
                         "package_dirs": [_text(str(folder)) for folder in layout.package_dirs(tree)]} for tree in trees],
              "unreadable": [_text(str(folder)) for folder in unreadable]}
    return answer, {"kind": "installed_layout", "root": str(root)}


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class LayoutReadsAsMainReadsIt(ProbeCase):

    def test_every_layout_reads_as_main_reads_it(self):
        app, outside = self.work / "app", self.work / "outside"
        _write_npm_tree(app, outside)
        locked = app / "locked"
        (locked / "node_modules").mkdir(parents=True)
        locked.chmod(0o000)
        self.addCleanup(locked.chmod, 0o755)
        cases = [_main_layout(app), _main_layout(app / "node_modules"), _main_layout(app / ".saw" / "rollback"),
                 _main_layout(self.work / "absent")]
        for (expected, request), answer in zip(cases, self.probe([request for _, request in cases])):
            with self.subTest(root=request["root"]):
                self.assertEqual(answer, expected)

    def test_a_package_cache_is_named_as_main_names_it(self):
        home = self.work / "home"
        (home / ".pub-cache" / "hosted").mkdir(parents=True)
        moved = self.work / "moved"
        (moved / "git").mkdir(parents=True)
        (self.work / "link-to-moved").symlink_to(moved)
        paths = [str(home / ".pub-cache" / "hosted" / "x"), str(home / ".pub-cache" / "hosted"),
                 str(home / ".pub-cache" / "other"), str(moved / "git" / "y"), str(moved / "hosted"), "/elsewhere"]
        cases = []
        for pub_cache, home_given in ((None, home), ("", home), (str(self.work / "link-to-moved"), home),
                                      (str(moved), None), (None, None)):
            environ = {key: value for key, value in os.environ.items() if key != "PUB_CACHE"}
            if pub_cache is not None:
                environ["PUB_CACHE"] = pub_cache
            homed = (mock.patch.object(Path, "home", return_value=home_given) if home_given is not None
                     else mock.patch.object(Path, "home", side_effect=RuntimeError("no home")))
            with mock.patch.dict(os.environ, environ, clear=True), homed:
                expected = [layout.in_dependency_cache(Path(path)) for path in paths]
            cases.append((expected, {"kind": "dependency_cache", "paths": paths, "pub_cache": pub_cache,
                                     "home": None if home_given is None else str(home_given)}))
        for (expected, request), answer in zip(cases, self.probe([request for _, request in cases])):
            with self.subTest(pub_cache=request["pub_cache"], home=request["home"]):
                self.assertEqual(answer, expected)


def _main_csv(text: str) -> dict:
    records = []
    try:
        for record in csv.reader(io.StringIO(text, newline="")):
            records.append(record)
    except csv.Error as error:
        return {"records": records, "error": str(error)}
    return {"records": records, "error": None}


def _main_csv_before_failed_read(data: bytes) -> dict:
    records = []
    reader = csv.reader(io.TextIOWrapper(io.BufferedReader(_FailingRaw(data, len(data))), encoding="utf-8",
                                         errors="replace", newline=""))
    try:
        for record in reader:
            records.append(record)
    except csv.Error as error:
        return {"records": records, "error": str(error)}
    except OSError:
        pass
    return {"records": records, "error": None}


def _points(text: str):
    shown = _text(text)
    return shown if isinstance(shown, str) else shown["code_points"]


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class TextHelpersMatchMain(ProbeCase):

    def test_csv_records_read_as_pythons_reader_reads_them(self):
        texts = ["", "a,b\r\nc,d\n", "a,b", "\n\n", '"a,b",c', '"a""b",c', '"a"b,c', '"open\nline",x\r\ny',
                 '"never closed', '"never closed\n', "a,\n", ",", "a\rb\r\n\rc", '"x"\r', ' "a",b', 'a"b"c,d',
                 "\x00,\x00", "a" * 131_072 + ",b", "a" * 131_073 + ",b", "ok\n" + "b" * 131_073, '"' + "c" * 131_073 + '"',
                 '""', '"",""\n', '"a"\n"b"', "é,\u2028,\x85\n"]
        generator = random.Random(2156)
        alphabet = [",", '"', "\r", "\n", "a", " ", "\x00", "é"]
        texts += ["".join(generator.choice(alphabet) for _ in range(generator.randrange(0, 24))) for _ in range(3000)]
        self.assertEqual(self.probe([{"kind": "csv", "texts": texts}])[0], [_main_csv(text) for text in texts])

    def test_csv_records_read_before_a_failed_read_are_the_ones_pythons_reader_returns(self):
        generator = random.Random(2156)
        alphabet = [b",", b'"', b"\r", b"\n", b"a", b"\xc3", b"\xa9", b"\xe2", b"\x82", b"\xac", b"\xf0", b"\x90", b"\xed",
                    b"\xa0", b"\xff", b"\x80"]
        byte_lists = [b"", b"a\r", b"a\r\r", b"a\r\n\r", b"a\rb", b"a\n\xe2\x82", b"a\r\xe2\x82", b"a\r\xff", b"a\r\xe2\x82a",
                      b'"a\nb', b"a" * 131_073 + b"\n", b"a" * 131_073, b"a\r\xed\xa0", b"a\r\xed\xbf", b"a\r\xed\x9f",
                      b"a\r\xf4\x8f", b"a\r\xf4\x90", b"a\r\xe0\x9f", b"a\r\xe0\xa0"]
        byte_lists += [b"".join(generator.choice(alphabet) for _ in range(generator.randrange(0, 24))) for _ in range(3000)]
        byte_lists += [b"".join(generator.choice(alphabet) for _ in range(generator.randrange(8000, 20000))) for _ in range(10)]
        self.assertEqual(self.probe([{"kind": "csv_before_failed_read", "byte_lists": [list(data) for data in byte_lists]}])[0],
                         [_main_csv_before_failed_read(data) for data in byte_lists])

    def test_digests_encode_as_urlsafe_b64encode_writes_them_unpadded(self):
        generator = random.Random(2156)
        data = [bytes(generator.randrange(256) for _ in range(length)) for length in list(range(12)) * 20]
        data += [hashlib.sha256(bytes([n])).digest() for n in range(64)] + [b"\xfb\xff\xfe", b"\xff" * 7]
        expected = [base64.urlsafe_b64encode(raw).rstrip(b"=").decode() for raw in data]
        self.assertEqual(self.probe([{"kind": "base64", "hex": [raw.hex() for raw in data]}])[0], expected)

    def test_plain_text_and_home_paths_read_as_main_writes_them(self):
        texts = ["path ::error:: and ##[warning] here", "\na b\n", "y" * 5000, ":::", "##[[", "#\x00#[", "a\u2028b\u2029c",
                 "rtl\u202eltr", "tab\tbell\x07", "\x1c\u3000 x \x85", "private\ue000", "unassigned\U000e0080",
                 "lone\udcff\ud800", "", "  ", ":\x00:", "\u00a0nbsp\u00a0", "zero\u200bwidth"]
        cases = []
        for limit in (300, 40, 3, 0):
            cases.append(({"kind": "plain", "texts": [_points(text) for text in texts], "limit": limit},
                          [textsafe.plain(text, limit=limit) for text in texts]))
        paths = ["/home/someone/dev/app", "/home/someone", "/home/someoneelse/app", "/srv/app", "/home/someone/",
                 "/home/someone/a::b", "~/x", "/home/some\udcffone/x", "\n/home/someone/x", "/"]
        for home in ("/home/someone", "/home/someone///", "/", "", "/home/some\udcffone", "/home/some one"):
            for limit in (4096, 10):
                with mock.patch.object(textsafe.os.path, "expanduser", return_value=home):
                    expected = [textsafe.home_shown(path, limit=limit) for path in paths]
                cases.append(({"kind": "home_shown", "home": _points(home), "paths": [_points(path) for path in paths],
                               "limit": limit}, expected))
        for (request, expected), answer in zip(cases, self.probe([request for request, _ in cases])):
            with self.subTest(kind=request["kind"], limit=request["limit"], home=request.get("home")):
                self.assertEqual(answer, expected)


if __name__ == "__main__":
    unittest.main()
