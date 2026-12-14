"""saw-detect updates the advisory database exactly as main's `saw db update` does: from the same
served export archives it writes the same records files and manifest byte for byte, each side
reads the other's database to the same index, and the age that drives the stale-data note is the
same at a fixed clock. No test reaches the advisory host: every export is a local fixture."""
import datetime
import http.server
import io
import json
import subprocess
import threading
import urllib.error
import zipfile
from pathlib import Path
from unittest import mock

from stayawake.bots.security.dependencies import db
from stayawake.bots.security.matchers import dependency_audit
from tests.bots.security._osv_fixtures import mal_record, vuln_record
from tests.support.rust_probe import ProbeCase, built_example
from tests.test_rust_advisory_database import _INSTANT, _NOW, _main_corpus, _main_status

_SAVED = _INSTANT - datetime.timedelta(days=40, microseconds=-123456)
_SAVED_OFFSET = datetime.timedelta(hours=2)
_SAVED_NOW = [int((_SAVED - datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)) / datetime.timedelta(microseconds=1)),
              int(_SAVED_OFFSET.total_seconds())]


def _archive(members: dict) -> bytes:
    """Build an export archive, deflated. Takes each entry's name and bytes. Returns the archive."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def _encoded(record) -> bytes:
    return json.dumps(record).encode("utf-8")


_NPM = _archive({
    "MAL-2.json": _encoded(mal_record("zeta", ["2.0.0", "1.0.0", "10.0.0"], rid="MAL-2024-0002", aliases=["GHSA-x", 7])),
    "MAL-1.json": _encoded(mal_record("alpha", ["1"], rid="MAL-2024-0001")),
    "dup-b.json": _encoded(vuln_record("b-pkg", ["1"], rid="GHSA-same")),
    "dup-a.json": _encoded(vuln_record("a-pkg", ranges=[("0", "1.2.3"), ("2.0.0", None)], rid="GHSA-same")),
    "uni.json": json.dumps(vuln_record("café-\U0001f600", ["1é"], rid="CVE-é")).encode("utf-8"),
    "cwe.json": _encoded({"id": "GHSA-cwe", "database_specific": {"cwe_ids": ["CWE-506"]},
                          "affected": [{"package": {"ecosystem": "npm", "name": "cwe"}, "versions": ["1"],
                                        "ranges": [{"type": " ecosystem ", "events": [{"introduced": 0}, {"last_affected": "3"}]}]}]}),
    "withdrawn.json": _encoded({**mal_record("gone", ["1"], rid="MAL-2024-0003"), "withdrawn": "2024-01-01"}),
    "empty.json": _encoded({"id": "GHSA-none", "affected": [{"package": {"name": "n"}}]}),
    "list.json": b"[1, 2]",
    "broken.json": b"{not json",
    "readme.md": b"not a record",
})
_PYPI = _archive({"p.json": _encoded(vuln_record("requests", ranges=[("0", "2.31.0")], rid="PYSEC-1", ecosystem="PyPI"))})
_SURROGATE = _archive({"s.json": b'{"id": "S-\\ud800\\udc00\\ud800", "affected": [{"package": {"name": "p"}, "versions": ["1"]}]}'})
_NOT_UTF8 = _archive({"s.json": b'{"id": "\xff"}'})


class _Target:
    """The folder a stale-data note is recorded on."""

    def __init__(self):
        self.coverage_notes = []


class _Store:
    """Serves one health report to the stale-data note."""

    def __init__(self, status):
        self._status = status

    def advisory_cache_status(self):
        return self._status


def _stale_note(status) -> list:
    """Build main's stale-data note from a health report. Takes it. Returns the notes recorded."""
    target = _Target()
    dependency_audit._note_stale_advisories(target, _Store(status))
    return target.coverage_notes


class _Refusing(http.server.BaseHTTPRequestHandler):
    """Answers every request with the status its path names, in the standard server's words."""

    def do_GET(self):  # noqa: N802 - the name the server calls
        self.send_error(int(self.path.strip("/").split("/")[0]))

    def log_message(self, *_):
        pass


def _main_download_error(status: int) -> list:
    """Download through main's own fetch from a local server that refuses with a status. Takes the
    status. Returns the exception main raises."""
    server = http.server.HTTPServer(("127.0.0.1", 0), _Refusing)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with mock.patch.object(db, "_OSV_EXPORT_BASE", f"http://127.0.0.1:{server.server_port}/{status}"):
            db.fetch_ecosystem_zip("npm", timeout=10)
    except urllib.error.HTTPError as error:
        return [type(error).__name__, str(error)]
    finally:
        server.shutdown()
        server.server_close()
    return []


class AdvisoryUpdateMatchesMain(ProbeCase):
    example = "advisory_update_probe"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.reader = built_example("saw-detect", "matchers_probe")

    def _served(self, archives: dict) -> dict:
        paths = {}
        for bucket, data in archives.items():
            path = self.work / "served" / f"{bucket}.zip"
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(data)
            paths[bucket] = str(path)
        return paths

    def _main_update(self, folder: Path, ecosystems: list, archives: dict) -> dict:
        saved_at = _SAVED.astimezone(datetime.timezone(_SAVED_OFFSET)).isoformat()
        logged = []
        with mock.patch.object(db, "now_iso", lambda: saved_at):
            try:
                manifest = db.update(ecosystems, folder, fetch=lambda bucket: archives[bucket], log=logged.append)
                return {"log": logged, "snapshot": manifest["snapshot"], "raised": None}
            except Exception as error:  # noqa: BLE001 - every exception main raises is compared
                return {"log": logged, "snapshot": None, "raised": [type(error).__name__, str(error)]}

    def _both(self, name: str, ecosystems: list, archives: dict):
        main_folder, rust_folder = self.work / name / "main", self.work / name / "rust"
        expected = self._main_update(main_folder, ecosystems, archives)
        request = {"folder": str(rust_folder), "ecosystems": ecosystems, "archives": self._served(archives), "now": _SAVED_NOW}
        return main_folder, rust_folder, expected, self.probe([request])[0]

    def _read_by_rust(self, folder: Path) -> list:
        requests = [{"kind": "advisory-corpus", "folder": str(folder)}, {"kind": "advisory-status", "folder": str(folder), "now": _NOW}]
        return [json.loads(line) for line in subprocess.run(
            [str(self.reader)], input="\n".join(json.dumps(r) for r in requests), capture_output=True, text=True,
            check=True).stdout.splitlines()]

    def test_an_update_writes_the_same_bytes_and_each_side_reads_the_other(self):
        main_folder, rust_folder, expected, answer = self._both("whole", ["npm", "pypi", "npm"], {"npm": _NPM, "PyPI": _PYPI})
        self.assertEqual(answer, expected)
        files = sorted(path.relative_to(main_folder) for path in main_folder.rglob("*") if path.is_file())
        self.assertEqual(files, sorted(path.relative_to(rust_folder) for path in rust_folder.rglob("*") if path.is_file()))
        for relative in files:
            self.assertEqual((rust_folder / relative).read_bytes(), (main_folder / relative).read_bytes(), relative)
        self.assertIn('"generated_at": "2026-10-30T17:00:00.123456+02:00"', (rust_folder / "manifest.json").read_text())
        for written_by in (main_folder, rust_folder):
            corpus, status = self._read_by_rust(written_by)
            self.assertEqual(corpus, _main_corpus(written_by))
            self.assertEqual(corpus["verification"], "every-file-verified")
            main_status = _main_status(written_by)
            self.assertEqual(status, main_status)
            self.assertEqual(status["age_days"], 39)
            note = _stale_note({"present": True, "age_days": status["age_days"]})
            self.assertEqual(note, _stale_note({"present": True, "age_days": main_status["age_days"]}))
            self.assertEqual(note, ["The advisory data is 39 days old, so newer CVEs in these dependencies may not be "
                                    "flagged. Run `saw db update`."])

    def test_a_refused_update_raises_what_main_raises(self):
        cases = {"unsupported": (["hackage"], {}), "surrogate": (["npm"], {"npm": _SURROGATE}),
                 "not-utf-8": (["npm"], {"npm": _NOT_UTF8})}
        for name, (ecosystems, archives) in cases.items():
            with self.subTest(name):
                main_folder, rust_folder, expected, answer = self._both(name, ecosystems, archives)
                self.assertEqual(answer, expected)
                self.assertFalse((rust_folder / "manifest.json").exists())
        _, _, expected, answer = self._both("not-an-archive", ["npm"], {"npm": b"not a zip"})
        self.assertEqual([answer["raised"][0], answer["log"]], [expected["raised"][0], expected["log"]])

    def test_a_refused_download_raises_the_error_main_raises(self):
        for status in (404, 503):
            with self.subTest(status):
                answer = self.probe([{"kind": "http-error", "status": status}])[0]
                self.assertEqual(answer["raised"], _main_download_error(status))
