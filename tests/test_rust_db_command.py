"""The Rust `saw db update` and `saw db status` print and exit exactly as main's do, in text, on
fresh, stale, missing, partial and corrupt databases, on a refused request and a refused download.
`saw db status --json`, which main lacks, holds the fields of main's own health report and ends
with the text's exit status. Main downloads from a local server and the Rust probe copies the same
archives. No test reaches the advisory host."""
import contextlib
import datetime
import http.server
import io
import json
import os
import subprocess
import sys
import threading
import warnings
from pathlib import Path
from unittest import mock

from stayawake.bots.security.dependencies import db
from stayawake.cli import dispatch
from tests.support.older_pythons import choices_as_this_python_lists_them
from tests.support.rust_probe import REPO_ROOT, ProbeCase, built_program
from tests.test_rust_advisory_update import _NOT_UTF8, _NPM, _PYPI, _SAVED_NOW

_ARCHIVES = {"npm": _NPM, "PyPI": _PYPI}
# The variables a case sets for itself, blank unless it sets them: saw reads a blank one as unset.
_SET_BY_EACH_CASE = ("SAW_ADVISORY_CACHE_DIR", "XDG_CACHE_HOME", "STAYAWAKE_NO_STREAM", "NO_STREAM", "STAYAWAKE_STREAM",
                     "COLUMNS", "http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "ALL_PROXY")


class _Exports(http.server.BaseHTTPRequestHandler):
    """Serves each export archive at main's path for it, and refuses with the status a path names."""

    archives: dict = {}

    def do_GET(self):  # noqa: N802 - the name the server calls
        bucket = self.path.strip("/").split("/")[0]
        if bucket.isdigit():
            self.send_error(int(bucket))
            return
        data = self.archives[bucket]
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


class DbCommandMatchesMain(ProbeCase):
    package = "saw-cli"
    example = "db_probe"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.saw = built_program("saw-cli", "saw")

    def setUp(self):
        super().setUp()
        self.home = self.work / "home"
        self.home.mkdir()

    def _case_variables(self, extra: dict) -> dict:
        """Return what a case sets over the suite's environment: its home, every variable it sets
        for itself, and blanks for the rest of those."""
        return {**{name: "" for name in _SET_BY_EACH_CASE}, "HOME": str(self.home), **extra}

    def _environment(self, extra: dict) -> dict:
        return {**os.environ, **self._case_variables(extra)}

    def _main_update(self, argv: list, archives: dict, refused: dict, extra: dict) -> dict:
        _Exports.archives = {**archives, **{bucket: b"" for bucket in refused}}
        server = http.server.HTTPServer(("127.0.0.1", 0), _Exports)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{server.server_port}"
        out, err = io.StringIO(), io.StringIO()
        real_fetch = db.fetch_ecosystem_zip

        def fetch(bucket, **kwargs):
            with mock.patch.object(db, "_OSV_EXPORT_BASE", f"{base}/{refused[bucket]}" if bucket in refused else base):
                return real_fetch(bucket, **kwargs)
        try:
            with mock.patch.dict(os.environ, self._case_variables(extra)), \
                    mock.patch.object(db, "fetch_ecosystem_zip", fetch), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), warnings.catch_warnings():
                warnings.simplefilter("ignore", ResourceWarning)
                status = dispatch.main(argv)
        finally:
            server.shutdown()
            server.server_close()
        return {"stdout": out.getvalue(), "stderr": err.getvalue(), "status": status}

    def _served(self, archives: dict) -> dict:
        paths = {}
        for bucket, data in archives.items():
            path = self.work / "served" / f"{bucket}.zip"
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(data)
            paths[bucket] = str(path)
        return paths

    def _updates(self, name: str, argv: list, archives: dict = _ARCHIVES, refused: dict = None, named=True):
        refused = refused or {}
        sides = {}
        for side in ("main", "rust"):
            folder = self.work / name / side
            line = argv + (["--cache-dir", str(folder)] if named else [])
            extra = {} if named else {"SAW_ADVISORY_CACHE_DIR": str(folder)}
            if side == "main":
                sides[side] = self._main_update(line, archives, refused, extra)
            else:
                request = {"argv": line, "env": self._environment(extra), "archives": self._served(archives),
                           "refusals": refused, "now": _SAVED_NOW}
                sides[side] = self.probe([request])[0]
            sides[side]["stdout"] = sides[side]["stdout"].replace(str(folder), "<cache>")
        self.assertEqual(sides["rust"], sides["main"])
        self._update_json_matches_main(name, argv, archives, refused, sides["main"])
        return self.work / name / "main", self.work / name / "rust", sides["main"]

    def _update_json_matches_main(self, name: str, argv: list, archives: dict, refused: dict, text: dict):
        """Run the same update with `--json` and compare it with main's own update results on the
        same archives, its error with main's words, and its exit with the text's."""
        folder = self.work / name / "rust-json"
        request = {"argv": argv + ["--cache-dir", str(folder), "--json"], "env": self._environment({}),
                   "archives": self._served(archives), "refusals": refused, "now": _SAVED_NOW}
        answer = self.probe([request])[0]
        self.assertEqual([answer["status"], answer["stderr"]], [text["status"], text["stderr"]])
        document = json.loads(answer["stdout"])
        asked = [argv[index + 1] for index, word in enumerate(argv) if word == "-e"]
        expected = []
        for ecosystem in db.resolved_ecosystems(asked):
            bucket = db._OSV_BUCKETS.get(ecosystem)
            if bucket is None or bucket in refused:
                break
            try:
                result = db.update_ecosystem(ecosystem, self.work / name / "main-results", fetch=lambda wanted: archives[wanted])
            except ValueError:
                break
            expected.append({key: result[key] for key in ("ecosystem", "count", "malicious", "vulnerabilities")} | {"error": None})
        written = [entry for entry in document["ecosystems"] if entry["error"] is None]
        error = document["error"]
        self.assertEqual(written, expected if error is None else [])
        if error is None:
            self.assertEqual([document["verdict"], document["run"], len(written)], ["updated", None, len(document["ecosystems"])])
            self.assertEqual(document["snapshot"], json.loads((folder / "manifest.json").read_text())["snapshot"])
        else:
            worded = f"saw db update: {error['message']}" if error["kind"] in ("ValueError", "UnicodeDecodeError") \
                else f"saw db update failed: {error['kind']}: {error['message']}"
            self.assertEqual(text["stderr"], worded + "\n")
            self.assertEqual(document["verdict"], "failed")
            self.assertFalse(any((folder / "records").glob("*.jsonl")))

    def _status(self, argv: list, extra: dict = None) -> dict:
        variables = self._case_variables(extra or {})
        main = subprocess.run([sys.executable, "-m", "stayawake", *argv], capture_output=True, text=True, cwd=self.work,
                              env={**os.environ, **variables, "PYTHONPATH": f"{REPO_ROOT / 'src'}{os.pathsep}{REPO_ROOT}"})
        rust = subprocess.run([str(self.saw), *argv], capture_output=True, text=True, cwd=self.work, env={**os.environ, **variables})
        answers = [{"stdout": run.stdout, "stderr": run.stderr, "status": run.returncode} for run in (main, rust)]
        answers[1]["stderr"] = choices_as_this_python_lists_them(answers[1]["stderr"])
        self.assertEqual(answers[1], answers[0], argv)
        answers[0]["verdict"] = self._json_matches_main(argv, variables, answers[0]["status"])
        return answers[0]

    def _json_matches_main(self, argv: list, variables: dict, text_status: int):
        """Read the health report as JSON from the Rust saw, and compare it with main's own report
        on the same database. Takes the text command line, what the case sets over the suite's
        environment, and the text's exit status. Returns the verdict the JSON gives."""
        if argv[:2] != ["db", "status"]:
            return None
        rust = subprocess.run([str(self.saw), *argv, "--json"], capture_output=True, text=True, cwd=self.work, env={**os.environ, **variables})
        self.assertEqual(rust.returncode, text_status, argv)
        document = json.loads(rust.stdout)
        named = argv[argv.index("--cache-dir") + 1] if "--cache-dir" in argv else None
        here = os.getcwd()
        os.chdir(self.work)
        try:
            with mock.patch.dict(os.environ, variables):
                expected = db.cache_status(named)
        finally:
            os.chdir(here)
        verdict, run = document.pop("verdict"), document.pop("run")
        self.assertEqual(document, json.loads(json.dumps(expected)), argv)
        self.assertEqual(list(document), list(expected), argv)
        if verdict != "snapshot-differs":
            self.assertEqual(run, None if verdict == "fresh" else "saw db update", argv)
        return verdict

    def _rewritten(self, folder: Path, **fields) -> Path:
        manifest = json.loads((folder / "manifest.json").read_text())
        manifest.update(fields)
        (folder / "manifest.json").write_text(json.dumps(manifest, indent=2))
        return folder

    def test_an_update_prints_and_writes_what_main_does(self):
        main_folder, rust_folder, answer = self._updates("whole", ["db", "update", "-e", "npm", "-e", "pypi", "-e", "npm"])
        self.assertEqual(answer["status"], 0)
        self.assertIn("Advisory database updated.", answer["stdout"])
        for records in sorted((main_folder / "records").iterdir()):
            self.assertEqual((rust_folder / "records" / records.name).read_bytes(), records.read_bytes())
        snapshots = [json.loads((folder / "manifest.json").read_text())["snapshot"] for folder in (main_folder, rust_folder)]
        self.assertEqual(snapshots[1], snapshots[0])
        self._updates("default", ["db", "update", "-e", "pypi"], named=False)

    def test_a_refused_update_prints_and_exits_as_main_does(self):
        self.assertEqual(self._updates("unsupported", ["db", "update", "-e", "hackage"])[2]["status"], 2)
        self.assertEqual(self._updates("not-utf-8", ["db", "update", "-e", "npm"], {"npm": _NOT_UTF8})[2]["status"], 2)
        for status in (404, 503):
            with self.subTest(status):
                answer = self._updates(f"refused-{status}", ["db", "update", "-e", "pypi", "-e", "npm"], refused={"npm": status})[2]
                self.assertEqual(answer["status"], 1)
                self.assertIn(f"HTTPError: HTTP Error {status}", answer["stderr"])

    def test_status_reports_every_database_as_main_does(self):
        fresh, _, _ = self._updates("fresh", ["db", "update", "-e", "npm", "-e", "pypi"])
        snapshot = json.loads((fresh / "manifest.json").read_text())["snapshot"]
        answer = self._status(["db", "status", "--cache-dir", str(fresh), "--max-age-days", "1", "--require-snapshot", snapshot])
        self.assertEqual([answer["status"], answer["verdict"]], [0, "fresh"])
        self._status(["db", "status", "--cache-dir", str(fresh), "--require-snapshot", "0" * 16])
        self._status(["db", "status"], {"SAW_ADVISORY_CACHE_DIR": str(fresh)})
        self._status(["db", "status"], {"XDG_CACHE_HOME": str(self.work / "nothing")})
        self._status(["db", "status", "--cache-dir", "./fresh/main/"])
        self._status(["db", "status", "--cache-dir", ""])
        stale = self._updates("stale", ["db", "update", "-e", "npm"])[0]
        old = datetime.datetime.now(datetime.timezone.utc).astimezone() - datetime.timedelta(days=40, hours=1)
        self._rewritten(stale, generated_at=old.isoformat())
        answer = self._status(["db", "status", "--cache-dir", str(stale), "--max-age-days", "30", "--require-snapshot", "x"])
        self.assertEqual([answer["status"], answer["verdict"]], [3, "snapshot-differs"])
        self.assertEqual(self._status(["db", "status", "--cache-dir", str(stale), "--max-age-days", "30"])["verdict"], "stale")
        self._status(["db", "status", "--cache-dir", str(stale), "--max-age-days", "-99999999999999999999"])
        self._status(["db", "status", "--cache-dir", str(stale), "--max-age-days", "99999999999999999999"])
        answer = self._status(["db", "status", "--cache-dir", str(self.work / "missing"), "--max-age-days", "1"])
        self.assertEqual([answer["status"], answer["verdict"]], [1, "absent"])
        partial = self._updates("partial", ["db", "update", "-e", "npm", "-e", "pypi"])[0]
        (partial / "records" / "pypi.jsonl").unlink()
        answer = self._status(["db", "status", "--cache-dir", str(partial)])
        self.assertEqual([answer["status"], answer["verdict"]], [2, "integrity-failed"])
        corrupt = self._updates("corrupt", ["db", "update", "-e", "npm", "-e", "pypi"])[0]
        with (corrupt / "records" / "npm.jsonl").open("a") as records:
            records.write("{}\n")
        self._status(["db", "status", "--cache-dir", str(corrupt), "--require-snapshot", "x", "--max-age-days", "0"])
        verdicts = {"older-format": "older-format", "older-saw": "older-saw", "legacy": "snapshot-differs",
                    "bad-date": "snapshot-differs", "odd": "older-format"}
        for name, fields in {"older-format": {"schema": 1}, "older-saw": {"filter": 0}, "legacy": {"snapshot": None, "generated_at": ""},
                             "bad-date": {"generated_at": "yesterday"}, "odd": {"schema": [1, "a"], "snapshot": 7}}.items():
            with self.subTest(name):
                folder = self._rewritten(self._updates(name, ["db", "update", "-e", "pypi"])[0], **fields)
                answer = self._status(["db", "status", "--cache-dir", str(folder), "--max-age-days", "5", "--require-snapshot", "y"])
                self.assertEqual(answer["verdict"], verdicts[name])
                self._status(["db", "status", "--cache-dir", str(folder), "--max-age-days", "5"])
        (corrupt / "manifest.json").write_text("{not json")
        self._status(["db", "status", "--cache-dir", str(corrupt)])

    def test_db_alone_and_a_refused_command_line_print_as_main_does(self):
        for argv in (["db"], ["db", "nope"]):
            with self.subTest(argv):
                self._status(argv, {"COLUMNS": "100"})
