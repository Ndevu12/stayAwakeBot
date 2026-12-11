"""saw-detect reads the advisory database exactly as main reads it: the index of advisories, the
warnings, the health report and the exception main raises, on whole, missing, stale, broken and
hostile databases, and the store over the signatures that opt into it."""
import contextlib
import datetime
import hashlib
import json
import os
import random
import shutil
import sys
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security.dependencies import db, osv
from stayawake.bots.security.dependencies.corpus import AdvisoryCorpus
from stayawake.bots.security.dependencies.store import AdvisoryStore
from stayawake.utils.render import MARKER
from tests.bots.security._osv_fixtures import mal_record, osv_zip, vuln_record
from tests.support.older_pythons import (DECODING_TOO_DEEP_FOR_PYTHON_3_11, following_nesting_as_deep_as_python_3_12,
                                         worded_as_this_python_words_it)
from tests.support.rust_probe import ProbeCase

_HIGH, _LOW = chr(0xD800), chr(0xDC80)
_INSTANT = datetime.datetime(2026, 12, 9, 15, 0, 0, tzinfo=datetime.timezone.utc)
_LOCAL_OFFSET = datetime.timedelta(hours=2)
_NOW = [int((_INSTANT - datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)) / datetime.timedelta(microseconds=1)),
        int(_LOCAL_OFFSET.total_seconds())]


# The Rust reads as CPython 3.14.11 and later read. The older Pythons CI runs main on read some
# written times differently; each difference is named here with the ages it gives at this test's
# instant, and a test on that Python expects exactly it.
_TIMES_READ_DIFFERENTLY = [
    ("24:00 is read as the next midnight", (0,), (3, 14), {
        "0000-12-31.24:00": (None, 739958), "0000-12-31524:00": (None, 739958), "0000-12-31824:00": (None, 739958),
        "0000-12-31924:00": (None, 739958), "0000-12-31T24-00": (None, 739958), "0000-12-31T2400": (None, 739958),
        "0000-12-31T24:00": (None, 739958), "0004-12-31T24:00": (None, 738497), "0020-12-31T24:00": (None, 732653),
        "0040-12-31T24:00": (None, 725348), "0070-12-31T24:00": (None, 714391), "2020W537T24:00": (None, 2165),
        "2026-11-09T24:00": (None, 29), "2026-W41-1T24:00": (None, 64), "2026-W45-1+24:00": (None, 36),
        "2026-W45-1T2400": (None, 36), "2026-W45-1T24:+00": (None, 36), "2026-W45-1T24:00": (None, 36),
        "2026-W45-1W24:00": (None, 36), "2026-W49-1T24:00": (None, 8), "2036-W45-1T24:00": (None, 0),
        "2096-W45-1T24:00": (None, 0), "2326-W45-1T24:00": (None, 0), "2426-W45-1T24:00": (None, 0),
        "3000-12-31T24:00": (None, 0), "4000-12-31T24:00": (None, 0), "6000-12-31T24:00": (None, 0)}),
    ("a decimal mark after the hours or the minutes is refused", (0,), (3, 14), {
        "2026110100000,5-0130": (38, None), "20261109T0000,5-0130": (30, None), "20261109T10,0005-0130": (30, None),
        "20261109T1000,5-0130": (30, None), "20661108T100008,5-01.30": (0, None)}),
    ("a decimal mark with no digit after it is refused", (0,), (3, 13), {
        "20261109T100000,-0130": (30, None), "20261109T100000,-0136": (30, None),
        "20261109" + chr(0x1F600) + "100000,-0130": (30, None), "24261109T100000,-0130": (0, None)}),
    ("24:00 on day zero of a month is refused", (3, 14), (3, 14, 11), {"2026-11-00T24:00": (38, None)}),
]


def _exceptions_worded_as_this_python_words_them(answer):
    """Word each exception a Rust answer raises as the running Python words it. Takes the answer.
    Returns it reworded."""
    if isinstance(answer, list):
        return [_exceptions_worded_as_this_python_words_them(item) for item in answer]
    if not isinstance(answer, dict):
        return answer
    reworded = {key: _exceptions_worded_as_this_python_words_them(value) for key, value in answer.items()}
    raised = answer.get("raised")
    if isinstance(raised, list) and len(raised) == 2 and isinstance(raised[1], str):
        reworded["raised"] = worded_as_this_python_words_it(raised)
    return reworded


def _ages_this_python_reads_differently() -> dict:
    """List the written times the running Python reads differently from 3.14.11. Returns each as
    JSON text with the age main gives on this Python and the age 3.14.11 gives."""
    known = {}
    for _rule, first, last, ages in _TIMES_READ_DIFFERENTLY:
        if first <= sys.version_info[:3] < last:
            known.update({json.dumps(text): pair for text, pair in ages.items()})
    return known


class _FixedNow(datetime.datetime):
    """The clock main's age reads, held at one instant with a local offset of two hours."""

    @classmethod
    def now(cls, tz=None):
        if tz is None:
            return (_INSTANT + _LOCAL_OFFSET).replace(tzinfo=None)
        return _INSTANT.astimezone(tz)


def _raised(error: BaseException) -> list:
    return [type(error).__name__, str(error)]


def _affected(entry) -> dict:
    texts = sorted(version for version in entry.versions if isinstance(version, str))
    return {"ecosystem": repr(entry.ecosystem), "name": repr(entry.name), "versions": [repr(text) for text in texts],
            "other_versions": any(not isinstance(version, str) for version in entry.versions),
            "ranges": [{"type": repr(found.type), "events": [[repr(part) for part in event] for event in found.events]}
                       for found in entry.ranges]}


def _record(found, with_affected=True) -> dict:
    return {"id": repr(found.id), "aliases": [repr(alias) for alias in found.aliases], "malicious": found.malicious,
            "severity": found.severity, "affected": [_affected(entry) for entry in found.affected] if with_affected else []}


def _corpus(index: AdvisoryCorpus) -> dict:
    return {"whole": [[repr(eco), repr(name), [_record(found) for found in records]]
                      for (eco, name), records in sorted(index._whole.items())],
            "bounded": [[repr(eco), repr(name), [[_affected(entry), _record(found, False)] for entry, found in pairs]]
                        for (eco, name), pairs in sorted(index._bounded.items())],
            "is_empty": index.is_empty()}


# Named in the rebuild: a warning starts with the toolkit's icon where main prints its emoji.
_MAINS_WARNING_EMOJI = "\u26a0\ufe0f  "


def with_the_kits_icon(text: str) -> str:
    """Write main's warning with the toolkit's icon in place of main's emoji. Takes the text. Returns it."""
    if text.startswith(_MAINS_WARNING_EMOJI):
        return MARKER["warning"] + "  " + text[len(_MAINS_WARNING_EMOJI):]
    return text


def _shown(text: str) -> str:
    return with_the_kits_icon(text.encode("utf-8", "backslashreplace").decode("utf-8"))


def _main_corpus(folder: Path) -> dict:
    db._CORPUS_MEMO.clear()
    printed = []
    with mock.patch.object(db, "print", lambda text, **_: printed.append(_shown(text)), create=True):
        try:
            found, failure = db.load_corpus(folder), None
        except Exception as error:  # noqa: BLE001 - every exception main raises is compared
            found, failure = None, _raised(error)
    db._CORPUS_MEMO.clear()
    return {"warnings": printed, "corpus": None if found is None else _corpus(found), "raised": failure,
            "verification": "no-index-built" if found is None else _verification(folder)}


def _verification(folder: Path):
    """Say which records files of a database main built an index from it did not verify, deciding
    each as main's own loop does. Takes the folder. Returns each ecosystem with why, in the
    manifest's order, or "every-file-verified"."""
    unverified = []
    for eco, meta in db._ecosystems(db._load_manifest(db._manifest_path(folder))).items():
        path = db._records_path(folder, eco)
        if meta.get("sha256"):
            digest = db._file_sha256(path)
            if digest == meta["sha256"]:
                continue
            why = "could-not-be-read" if digest is None else "differs-from-its-digest"
        else:
            try:
                path.open(encoding="utf-8").close()
                why = "loaded-without-a-digest"
            except OSError:
                why = "could-not-be-read"
        unverified.append([repr(eco), why])
    return unverified or "every-file-verified"


def _main_status(folder: Path) -> dict:
    with mock.patch.object(datetime, "datetime", _FixedNow):
        try:
            status = db.cache_status(folder)
        except Exception as error:  # noqa: BLE001
            return {"raised": _raised(error)}
    if not status["present"]:
        return {"present": False, "cache_dir": status["cache_dir"]}
    return {"present": True, "cache_dir": status["cache_dir"], "schema": repr(status["schema"]),
            "schema_compatible": status["schema_compatible"], "saved_by_this_saw": status["saved_by_this_saw"],
            "snapshot": repr(status["snapshot"]), "generated_at": repr(status["generated_at"]), "age_days": status["age_days"],
            "ecosystems": [[repr(eco), {name: str(count) for name, count in counts.items()}]
                           for eco, counts in status["ecosystems"].items()],
            "total_malicious": str(status["total_malicious"]), "total_vulnerabilities": str(status["total_vulnerabilities"]),
            "integrity_ok": status["integrity_ok"], "mismatches": [repr(eco) for eco in status["mismatches"]]}


def _main_osv(text: str) -> dict:
    try:
        value = json.loads(text)
    except Exception as error:  # noqa: BLE001
        return {"raised": _raised(error)}

    def answer(read):
        try:
            return {"value": read()}
        except Exception as error:  # noqa: BLE001
            return {"raised": _raised(error)}

    def record():
        found = osv.parse_osv_record(value)
        return None if found is None else _record(found)
    return {"record": answer(record), "malicious": answer(lambda: osv.is_malicious(value)),
            "severity": answer(lambda: osv.advisory_severity(value))}


def _main_ages(texts: list) -> list:
    with mock.patch.object(datetime, "datetime", _FixedNow):
        return [db._age_days(json.loads(text)) for text in texts]


def _stand_in_corpus(empty: bool) -> AdvisoryCorpus:
    raw = {"id": "MAL-1", "affected": [{"package": {"ecosystem": "npm", "name": "x"}, "versions": ["1"]}]}
    return AdvisoryCorpus.from_records([] if empty else [osv.parse_osv_record(raw)])


def _main_store(signatures: list, coordinates: list, empty: bool) -> dict:
    loads = []

    def load(_cache_dir=None):
        loads.append(1)
        return _stand_in_corpus(empty)
    with mock.patch.object(db, "load_corpus", load), mock.patch.object(db, "cache_status", lambda _cache_dir=None: {}):
        try:
            store = AdvisoryStore.default(signatures)
        except Exception as error:  # noqa: BLE001
            return {"raised": _raised(error)}
        seeded = [store._by_coordinate[c].signature["id"] if c in store._by_coordinate else None for c in coordinates]
        signature_id = lambda found: None if found is None else found["id"]  # noqa: E731
        empty_answer = store.is_empty()
        return {"seeded": seeded, "corpus_signature": signature_id(store._corpus_signature),
                "vulnerability_signature": signature_id(store._vulnerability_signature), "is_empty": empty_answer,
                "reports_status": store.advisory_cache_status() is not None, "loads": len(loads)}


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _manifest(files: dict, **fields) -> dict:
    ecosystems = {eco: {"count": 1, "malicious": 1, "vulnerabilities": 0, "sha256": _digest(data), "source": "x"}
                  for eco, data in files.items()}
    return {"schema": 2, "snapshot": "abc", "generated_at": "2026-11-01T00:00:00+00:00", "filter": 1,
            "ecosystems": ecosystems, **fields}


def _write(folder: Path, files: dict, manifest) -> Path:
    """Write a database. Takes the folder, each ecosystem's records bytes and the manifest, as an
    object or as raw bytes. Returns the folder."""
    for eco, data in files.items():
        path = folder / "records" / f"{eco}.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "manifest.json").write_bytes(manifest if isinstance(manifest, bytes) else json.dumps(manifest).encode())
    return folder


def _lines(*records) -> bytes:
    return "".join((record if isinstance(record, str) else json.dumps(record)) + "\n" for record in records).encode()


def _stored(name="pkg", versions=["1.0.0"], **fields) -> dict:  # noqa: B006 - never changed
    record = {"id": "CVE-2024-1", "aliases": [], "malicious": False,
              "affected": [{"ecosystem": "npm", "name": name, "versions": versions, "ranges": []}]}
    record.update(fields)
    return record


def _built(folder: Path, exports: dict) -> Path:
    results = [db.update_ecosystem(eco, folder, fetch=lambda _bucket, members=members: osv_zip(members))
               for eco, members in exports.items()]
    db.write_manifest(folder, results)
    return folder


def _deep(levels: int) -> str:
    return "[" * levels + "1" + "]" * levels


def _with_raw(record: dict, **raw_fields: str) -> str:
    """Write a record as JSON with some fields written as raw JSON text, so a deeply nested value is
    never built in Python. Takes the record and the raw fields. Returns the line."""
    text = json.dumps({**record, **{name: chr(0) + name for name in raw_fields}})
    for name, raw in raw_fields.items():
        text = text.replace(json.dumps(chr(0) + name), raw)
    return text


def _mutated_times(count: int) -> list:
    """Write times close to valid ones, the same each run. Takes how many. Returns the texts."""
    generator = random.Random(2155)
    marks = list("0123456789-:T+Z.,W ") + ["t", "_", chr(0), chr(0xE9), chr(0x660), chr(0x1F600), _HIGH, _LOW]
    bases = ["2026-11-09T10:00:00+05:30", "2026W451T1000", "2026-11-09T10:00:00.123456Z", "2026-W45-1T24:00",
             "20261109T100000,5-0130", "0000-12-31T24:00", "2020-W53-7T23:59:59.999999-23:59:59"]
    texts = []
    for _ in range(count):
        letters = list(generator.choice(bases))
        for _ in range(generator.randint(1, 4)):
            at = generator.randint(0, len(letters))
            choice = generator.random()
            if choice < 0.4 and letters:
                letters[min(at, len(letters) - 1)] = generator.choice(marks)
            elif choice < 0.7:
                letters.insert(at, generator.choice(marks))
            elif letters:
                del letters[min(at, len(letters) - 1)]
        texts.append("".join(letters))
    return texts


def _age_values() -> list:
    """List the manifest values whose age is compared: written times, values that are not text, and
    times close to valid ones. Returns them as JSON texts."""
    written = ["2026-12-09T15:00:00", "2026-12-09T17:00:00", "2026-12-08T17:00:01", "2026-11-09", "20261109", "2026-W45",
               "2026W451", "2026-W45-1", "2026W45", "2026-W53", "2020-W53-7", "2026-W53-1", "2026-W00", "2026-W45-8",
               "2026-11-09T24:00", "2026-11-09T24:00:01", "9999-12-31T24:00", "2026-02-29", "2024-02-29T10:00",
               "2026-11-09T10:00:00Z", "2026-11-09T10:00:00+05:30", "2026-11-09T10:00:00-23:59:59.999999",
               "2026-11-09T10:00:00+24:00", "2026-11-09T10:00:00+0530", "2026-11-09T10:00:00+05", "2026-11-09T10:00:00+0",
               "2026-11-09T10:00:00+053", "2026-11-09T10:00:00Z+01", "2026-11-09T1000", "2026-11-09T10:0000",
               "2026-11-09T100000.5", "2026-11-09T10:00:00.1234567", "2026-11-09T10:00:00,5", "2026-11-09T10:00:00.",
               "2026-11-09T10", "2026-11-09T1", "2026-11-09 10:00", "2026-11-09" + chr(0xE9) + "10:00",
               "2026-11-09" + _HIGH + "10:00", "2026-11-09T10:00" + _HIGH, chr(0xFF12) + "026-11-09", "2026-11-9",
               "2026-1109", "202611-09", "2026-11-09T", "2026-11-09TT10", "0000-01-01", "0001-01-01T00:00:00+01:00",
               "2026-13-01", "2026-11-31", "2026-11-09T25:00", "2026-11-09T10:60", "2026-11-09T10:00:60",
               "2026-11-09T10:00:00.000000+00:00", "2026-11-09T10:00:00-00:00", "2026-11-09T10:00:00+99:99",
               "2026-11-09T10:00:00+01:99", "2026-11-09T10:00:00 ", " 2026-11-09", "2026-11-09-10", "1234567",
               "2026W4", "2026W4512", "2026-W45-12", "2026-W4-1", "2026-W451", "2027-12-31T23:00:00-05:00",
               "2026-11-09T10:000+05:30", "2026-11-09T10:00:+05:30", "2026-11-09T10:00:00 +05:30",
               "2026-11-09T10:00:00.123456" + chr(0xE9) + "Z", "2026-11-00T24:00", "0000-12-31T24:00",
               "20261109T1000001+05:30", "2026-11-09T10:00:00Z" + chr(0) + "x", "2026-11-09" + chr(0x1F600) + "10:00",
               "2024-02-29" + _HIGH + "10:00Z", "2026-11-09T10:00:00+00:99", "9999-W52-6", "2020W537T24:00"]
    values = [json.dumps(text) for text in written] + ["null", "0", "1", "true", "[]", '["2026-01-01"]', "20261109", "2026.5"]
    values += [json.dumps(text) for text in _mutated_times(4000)]
    return values


def _padded_to_chunk_end(line: str) -> bytes:
    """Pad a line so that it ends on the last byte of the first 8192-byte chunk Python's text reader
    decodes. Takes the line. Returns the padded bytes."""
    return b" " * (8191 - len(line.encode())) + line.encode()


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class AdvisoryDatabaseMatchesMain(ProbeCase):

    def _whole(self, name: str) -> Path:
        return _built(self.work / name, {
            "npm": {
                "MAL-1.json": mal_record("evil", ["1.0.0", "1.0.1"], rid="MAL-2024-1"),
                "MAL-2.json": mal_record("also-bad", ["2.3.4"], rid="MAL-2024-2", aliases=["GHSA-aaaa"]),
                "CVE.json": vuln_record("shaky", ["2.0.0"], rid="CVE-2024-9"),
                "CVE-range.json": vuln_record("ranged", ranges=[("1.0.0", "2.0.0"), ("3.0.0", None)], rid="GHSA-r"),
                "ALL.json": vuln_record("everything", ranges=[("0", None)], rid="GHSA-all"),
                "MAL-all.json": {"id": "MAL-2024-3", "affected": [
                    {"package": {"ecosystem": "npm", "name": "whole-evil"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]},
                    {"package": {"ecosystem": "NPM", "name": "whole-evil"}, "versions": ["9"]}]},
                "WD.json": {"id": "MAL-2026-5187", "withdrawn": "2026-06-04T21:24:56Z",
                            "affected": [{"package": {"ecosystem": "npm", "name": "gone"}, "versions": ["1"]}]},
            },
            "pypi": {"MAL-py.json": mal_record("evilpy", ["9.0"], rid="MAL-2024-7", ecosystem="PyPI")},
        })

    def _older(self, name: str, keep_filter=None) -> Path:
        folder = _built(self.work / name, {"npm": {
            "MAL.json": mal_record("oldpkg", ["2.0.0"], rid="MAL-2024-9"),
            "MAL-withdrawn.json": mal_record("retired", ["1.0.0"], rid="MAL-2026-5187", aliases=["GHSA-x96m-c5fj-q75c"]),
            "GHSA.json": mal_record("retired2", ["1.0.0"], rid="GHSA-x96m", aliases=["MAL-2026-5187"]),
            "CVE.json": vuln_record("leftpad", ["1.0.0"])}})
        manifest = json.loads((folder / "manifest.json").read_text())
        if keep_filter is None:
            del manifest["filter"]
        else:
            manifest["filter"] = keep_filter
        (folder / "manifest.json").write_text(json.dumps(manifest))
        return folder

    def _manifest_cases(self) -> list:
        base = _lines(_stored("evil", ["1.0.0"], id="MAL-2024-1", malicious=True))
        files = {"npm": base}
        cases = [self.work / "missing"]
        (self.work / "missing").mkdir()
        for index, raw in enumerate([b"null", b"[1, 2, 3]", b"42", b'"hi"', b"{", b"", b"\xef\xbb\xbf{}", b'{"a": "\xff"}',
                                     b'{"schema": 2, "n": ' + b"1" * 5000 + b"}"]):
            cases.append(_write(self.work / f"raw-manifest-{index}", files, raw))
        cases.append(_write(self.work / "deep-manifest", files, b'{"schema": ' + _deep(3000).encode() + b"}"))
        directory = self.work / "manifest-folder"
        (directory / "manifest.json").mkdir(parents=True)
        cases.append(directory)
        for index, fields in enumerate([{"schema": 1}, {"schema": 2.0}, {"schema": True}, {"schema": "2"}, {"schema": None},
                                        {"schema": "x" + _HIGH}, {"schema": [1, {"a": 2.5}]}, {"filter": True}, {"filter": 1.0},
                                        {"filter": "1"}, {"filter": None}]):
            cases.append(_write(self.work / f"fields-{index}", files, _manifest(files, **fields)))
        no_schema = _manifest(files)
        del no_schema["schema"]
        cases.append(_write(self.work / "no-schema", files, no_schema))
        for index, ecosystems in enumerate([[1, 2, 3], "oops", {"npm": [1, 2]}, {"npm": None}, {"npm": {}}]):
            cases.append(_write(self.work / f"ecosystems-{index}", files, _manifest(files, ecosystems=ecosystems)))
        for index, bad in enumerate([None, "lots", [1, 2], True, -5, 10 ** 30, 1.5, 7]):
            manifest = _manifest(files)
            manifest["ecosystems"]["npm"].update(malicious=bad, vulnerabilities=bad, count=bad)
            cases.append(_write(self.work / f"counts-{index}", files, manifest))
        for index, digest in enumerate([None, "", 5, _digest(base).upper(), [_digest(base)], "0" * 64]):
            manifest = _manifest(files)
            manifest["ecosystems"]["npm"]["sha256"] = digest
            cases.append(_write(self.work / f"digest-{index}", files, manifest))
        for index, generated in enumerate(["2020-01-01T00:00:00+00:00", "2026-11-25T12:00:00", "2026-12-09T14:00:00",
                                           "not-a-date", None, "", 0, 20200101, "2026-W48-1", "9999-12-31T23:59:59-23:59"]):
            cases.append(_write(self.work / f"age-{index}", files, _manifest(files, generated_at=generated)))
        duplicated = json.dumps(_manifest(files)).replace('"ecosystems": {', '"ecosystems": {"npm": {"sha256": "x"}, ', 1)
        cases.append(_write(self.work / "duplicate-key", files, duplicated.encode()))
        return cases

    def _records_cases(self) -> list:
        cases = []
        hostile = [
            _stored(affected=5), _stored(affected="abc"), _stored(affected={"k": 1}), _stored(affected=None),
            _stored(versions=5), _stored(versions="1.0"), _stored(versions={"a": 1}), _stored(versions=[[1]]),
            _stored(versions=[{}]), _stored(versions=[1, True, None, 1.5, "x"]), _stored(versions=[1]),
            _stored(versions=[]), {"id": "R1", "affected": [{"name": "r", "ranges": 5}]},
            {"id": "R2", "affected": [{"name": "r", "ranges": [{"events": 5}]}]},
            {"id": "R3", "affected": [{"name": "r", "ranges": [{"events": [5]}]}]},
            {"id": "R4", "affected": [{"name": "r", "ranges": [{"events": ["ab"]}]}]},
            {"id": "R5", "affected": [{"name": "r", "ranges": [{"events": [["introduced", "0"]]}]}]},
            {"id": "R6", "affected": [{"name": "r", "ranges": [{"events": [["introduced"]]}]}]},
            {"id": "R7", "affected": [{"name": "r", "ranges": [{"events": [["introduced", "0", "x"]]}]}]},
            {"id": "R8", "affected": [{"name": "r", "ranges": [{"type": "SEMVER", "events": {"introduced": "0"}}]}]},
            {"id": "R9", "affected": [{"name": "r", "versions": ["1"], "ranges": [{"events": [["a", "b", "c"]]}]}]},
            {"id": "R10", "affected": [{"name": "r", "ranges": [{"type": 5, "events": [["introduced", "0"]]}, {"events": [[1]]}]}]},
            {"id": "R11", "affected": [{"name": "r", "ranges": [{"events": [["introduced", "1"], ["fixed", "2"]]}, {"events": [{}]}]}]},
            {"id": "R12", "affected": [{"name": "r", "ranges": [{"events": [["introduced", 0]]}, {"events": [[None, "0"]]}]}]},
            {"id": "R13", "affected": [{"name": "r", "ranges": [{"events": [[1, 2]]}, {"events": [["introduced", "0"]]}, {"events": [5]}]}]},
            {"id": "R15", "affected": [{"name": "r", "ranges": [{"events": [["introduced", "1"]]}]}]},
            {"id": "R16", "affected": [{"name": "r", "ranges": [{"events": [["introduced", "0"], ["fixed", "2"]]}, {"events": [["introduced", 0]]}]}]},
            {"id": "R14", "affected": [{"name": "r", "ranges": [None, 5, "x", {"events": []}, {"events": None}]}, {"name": "r"}]},
            _stored(name=""), _stored(name=0), _stored(name=5), _stored(name=[1]), _stored(name={"a": [1.5, None]}),
            _stored(id=None), _stored(id=[1, 2]), _stored(id=1e100),
            _stored(aliases=5), _stored(aliases="abc"), _stored(aliases=[[1]]), _stored(aliases=[{"a": 1}]),
            _stored(aliases={"x": 1}), _stored(aliases=[1, None, True, "MAL-2026-5187"]),
            _stored(malicious=0), _stored(malicious=""), _stored(malicious="no"), _stored(malicious=[]),
            _stored(malicious=None), _stored(malicious={"a": 1}),
            {k: v for k, v in _stored().items() if k != "malicious"},
            _stored(affected=[{"ecosystem": None, "name": "n", "versions": ["1"]}, {"ecosystem": "PyPI:x", "name": "n", "versions": ["1"]},
                              {"ecosystem": "Crates.IO", "name": "n", "versions": ["1"]},
                              {"ecosystem": "Py" + _HIGH + ":Pi", "name": "n", "versions": ["1"]},
                              {"ecosystem": chr(0x130) + "Go" + chr(0x3A3), "name": "n", "versions": ["1"]},
                              {"name": "n", "versions": ["1"]}, 5, "s", None]),
            _stored(name="a" + _HIGH + "b"), _stored(name="dup", versions=["1", "1", "2"]),
            [1, 2], 5, "text", None, {"affected": []},
        ]
        lines = [record if isinstance(record, str) else json.dumps(record) for record in hostile]
        lines += ["", "   ", "{ not json", '{"a": 1} trailing', "\x1c" + json.dumps(_stored("ws1")) + "\x85",
                  "NaN", json.dumps(_stored("nan", ["1"], aliases=[float("nan"), float("inf")])),
                  json.dumps(_stored("big", ["1"], aliases=[10 ** 40, -(10 ** 20)]))]
        raising = [
            _stored(affected=5), _stored(versions=5), _stored(versions=[[1]]), _stored(versions=[{}]),
            {"id": "R1", "affected": [{"name": "r", "ranges": 5}]}, {"id": "R2", "affected": [{"name": "r", "ranges": [{"events": 5}]}]},
            {"id": "R3", "affected": [{"name": "r", "ranges": [{"events": [5]}]}]},
            {"id": "R6", "affected": [{"name": "r", "ranges": [{"events": [["introduced"]]}]}]},
            {"id": "R7", "affected": [{"name": "r", "ranges": [{"events": [["introduced", "0", "x"]]}]}]},
            {"id": "R10", "affected": [{"name": "r", "ranges": [{"type": 5, "events": [["introduced", "0"]]}, {"events": [[1]]}]}]},
            {"id": "R11", "affected": [{"name": "r", "ranges": [{"events": [["introduced", "1"], ["fixed", "2"]]}, {"events": [{}]}]}]},
            {"id": "R13", "affected": [{"name": "r", "ranges": [{"events": [[1, 2]]}, {"events": [["introduced", "0"]]}, {"events": [5]}]}]},
            _stored(aliases=5), _stored(malicious=True, affected=[{"name": "x", "versions": ["1"]}, {"name": "y", "versions": 7}]),
        ]
        for index, record in enumerate(raising):
            data = _lines(_stored("before"), record, _stored("after"))
            cases.append(_write(self.work / f"raising-{index}", {"npm": data}, _manifest({"npm": data})))
        deep_id = _lines(_with_raw(_stored(), id=_deep(3000)))
        cases.append(_write(self.work / "deep-record-id", {"npm": deep_id}, _manifest({"npm": deep_id})))
        for index, record in enumerate(hostile):
            data = _lines(record)
            cases.append(_write(self.work / f"hostile-{index}", {"npm": data}, _manifest({"npm": data})))
        data = "\n".join(lines).encode()
        cases.append(_write(self.work / "hostile-together-older", {"npm": data}, {**_manifest({"npm": data}), "filter": 0}))
        for index, aliases in enumerate([[[1]], [{"a": 1}], ["MAL-2026-5187", [1]], [None, "GHSA-x96m-c5fj-q75c"]]):
            data = _lines(_stored("aliased", aliases=aliases))
            for older in (False, True):
                manifest = _manifest({"npm": data})
                if older:
                    del manifest["filter"]
                cases.append(_write(self.work / f"aliases-{index}-{older}", {"npm": data}, manifest))
        good = _lines(_stored("one"), _stored("two"))
        shapes = {
            "crlf": good.replace(b"\n", b"\r\n"), "cr": good.replace(b"\n", b"\r"), "no-final-newline": good.rstrip(b"\n"),
            "bom": b"\xef\xbb\xbf" + good, "truncated-json": good + b'{"id": "CVE-9", "affected": [{"ecosyst',
            "truncated-utf8": good + b'{"id": "\xe2\x82', "bad-utf8-early": b"\xff" + good,
            "bad-utf8-far": good * 200 + b"x\xc3\x28" + good, "bad-utf8-mid-chunk": b" " * 5000 + b"\xff" + good, "bad-utf8-split": b" " * 8191 + "é".encode() + b"\xff\n" + good,
            "bad-utf8-after-error": _lines(_stored(affected=5)) + b"\xff", "error-after-bad-utf8": b" " * 9000 + b"\xff" + _lines(_stored(affected=5)),
            "cr-at-chunk-end": _padded_to_chunk_end(json.dumps(_stored(affected=7))) + b"\r\xff",
            "cr-before-chunk-end": _padded_to_chunk_end(json.dumps(_stored(affected=7)))[1:] + b"\r\n\xff",
            "line-separator": _lines(_stored("sep" + chr(0x2028) + "x")), "huge-int": _lines(_stored("big", ["1"], id=1)) .replace(b'"id": 1', b'"id": ' + b"9" * 5000),
            "deep": _lines(_with_raw(_stored("deep"), aliases="[" + _deep(2000) + "]")), "empty": b"", "blank": b"\n\n   \n",
        }
        for name, data in shapes.items():
            cases.append(_write(self.work / f"shape-{name}", {"npm": data}, _manifest({"npm": data})))
        return cases

    def _file_cases(self) -> list:
        good = _lines(_stored("one"))
        cases = []
        tampered = _write(self.work / "tampered", {"npm": good, "pypi": good}, _manifest({"npm": good, "pypi": good}))
        with (tampered / "records" / "npm.jsonl").open("ab") as handle:
            handle.write(_lines(_stored("injected", id="MAL-INJECTED", malicious=True)))
        cases.append(tampered)
        names = {"nested": "a/b", "absolute": "/nonexistent-saw-advisories/x", "nul": "x" + chr(0) + "y",
                 "high": _HIGH, "low": _LOW, "low-high": _LOW + _HIGH, "high-low": _HIGH + _LOW, "dots": "./a//b/",
                 "missing": "nothing-here"}
        for name, eco in names.items():
            for with_digest in (True, False):
                manifest = _manifest({eco: good, "npm": good})
                if not with_digest:
                    del manifest["ecosystems"][eco]["sha256"]
                folder = self.work / f"name-{name}-{with_digest}"
                written = {"npm": good}
                if name in ("nested", "dots"):
                    written[eco.rstrip("/")] = good
                cases.append(_write(folder, written, manifest))
        for with_digest in (True, False):
            folder = _write(self.work / f"records-folder-{with_digest}", {"npm": good}, _manifest({"npm": good, "pypi": good}))
            (folder / "records" / "pypi.jsonl").mkdir()
            if not with_digest:
                manifest = _manifest({"npm": good, "pypi": good})
                del manifest["ecosystems"]["pypi"]["sha256"]
                (folder / "manifest.json").write_text(json.dumps(manifest))
            cases.append(folder)
        return cases

    def _folders(self) -> list:
        return ([self._whole("whole"), self._older("older"), self._older("older-true", True), self._older("older-zero", 0)]
                + self._manifest_cases() + self._records_cases() + self._file_cases())

    def test_the_database_reads_as_mains_does(self):
        requests, expected = [], []
        for folder in self._folders():
            nested_deep = folder.name in ("deep-manifest", "deep-record-id", "shape-deep")
            if nested_deep and sys.version_info < (3, 12):
                self.assertEqual(_main_corpus(folder)["raised"], DECODING_TOO_DEEP_FOR_PYTHON_3_11)
                if folder.name == "deep-manifest":
                    self.assertEqual(_main_status(folder)["raised"], DECODING_TOO_DEEP_FOR_PYTHON_3_11)
            with following_nesting_as_deep_as_python_3_12() if nested_deep else contextlib.nullcontext():
                requests.append({"kind": "advisory-corpus", "folder": str(folder)})
                expected.append(_main_corpus(folder))
                requests.append({"kind": "advisory-status", "folder": str(folder), "now": _NOW})
                expected.append(_main_status(folder))
        answers = [_exceptions_worded_as_this_python_words_them(answer) for answer in self.probe(requests)]
        for request, answer, main in zip(requests, answers, expected):
            with self.subTest(kind=request["kind"], folder=Path(request["folder"]).name):
                self.assertEqual(answer, main)
        raised = [main for main in expected if main.get("raised")]
        self.assertTrue(raised)
        self.assertTrue(any(main.get("warnings") for main in expected))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "named pipes need a POSIX system")
    def test_a_pipe_in_place_of_a_file_reads_as_a_file_main_cannot_read(self):
        """A named pipe in place of a records file or the manifest ends the read where main ends on a
        file it cannot open, here a folder in the file's place."""
        good = _lines(_stored("one"))
        unhashed = _manifest({"npm": good, "pypi": good})
        del unhashed["ecosystems"]["npm"]["sha256"]
        shapes = {"records-with-digest": ("records/npm.jsonl", _manifest({"npm": good, "pypi": good})),
                  "records-without-digest": ("records/npm.jsonl", unhashed),
                  "manifest": ("manifest.json", _manifest({"npm": good}))}
        for name, (place, manifest) in shapes.items():
            folder = _write(self.work / f"pipe-{name}", {"npm": good, "pypi": good}, manifest)
            (folder / place).unlink()
            (folder / place).mkdir()
            expected = [_main_corpus(folder), _main_status(folder)]
            (folder / place).rmdir()
            os.mkfifo(folder / place)
            answers = self.probe([{"kind": "advisory-corpus", "folder": str(folder)},
                                  {"kind": "advisory-status", "folder": str(folder), "now": _NOW}])
            with self.subTest(pipe=name):
                self.assertEqual(answers, expected)
                if name != "manifest":
                    self.assertEqual(answers[0]["verification"], [["'npm'", "could-not-be-read"]])
                    self.assertEqual(len(answers[0]["warnings"]), int(name == "records-with-digest"))
                else:
                    self.assertEqual(answers[0]["verification"], "no-index-built")
                    self.assertFalse(answers[1]["present"])

    def test_the_index_says_whether_every_records_file_was_verified(self):
        good = _lines(_stored("one"))
        unhashed = _manifest({"npm": good, "pypi": good})
        del unhashed["ecosystems"]["pypi"]["sha256"]
        tampered = _write(self.work / "verified-tampered", {"npm": good, "pypi": good}, _manifest({"npm": good, "pypi": good}))
        with (tampered / "records" / "npm.jsonl").open("ab") as handle:
            handle.write(_lines(_stored("added")))
        missing = _write(self.work / "verified-missing", {"npm": good}, _manifest({"npm": good, "pypi": good}))
        cases = {
            "every-file-verified": _write(self.work / "verified-all", {"npm": good, "pypi": good}, _manifest({"npm": good, "pypi": good})),
            "no-index-built": self.work / "verified-nothing",
            str([["'pypi'", "loaded-without-a-digest"]]): _write(self.work / "verified-unhashed", {"npm": good, "pypi": good}, unhashed),
            str([["'npm'", "differs-from-its-digest"]]): tampered,
            str([["'pypi'", "could-not-be-read"]]): missing,
        }
        answers = self.probe([{"kind": "advisory-corpus", "folder": str(folder)} for folder in cases.values()])
        for (verification, folder), answer in zip(cases.items(), answers):
            with self.subTest(folder=folder.name):
                self.assertEqual(answer, _main_corpus(folder))
                self.assertEqual(str(answer["verification"]) if isinstance(answer["verification"], list) else answer["verification"], verification)

    def test_a_raw_osv_record_reads_as_mains_does(self):
        records = [
            {"id": "MAL-2024-1"}, {"id": "GHSA-x", "aliases": ["MAL-2024-9"]}, {"id": "GHSA-x", "database_specific": {"type": "malware"}},
            {"id": "GHSA-x", "database_specific": {"type": "MALWARE"}}, {"id": "GHSA-x", "database_specific": {"type": "Malwar" + chr(0x212A)}},
            {"id": "GHSA-x", "database_specific": {"cwe_ids": ["CWE-506"]}}, {"id": "GHSA-x", "database_specific": {"cwe_ids": "CWE-506"}},
            {"id": "GHSA-x", "aliases": ["CVE-2024-1"], "database_specific": {"cwe_ids": ["CWE-79"]}},
            {"id": "CVE-2024-2", "summary": "malicious input crash"}, {"database_specific": {"severity": "CRITICAL"}},
            {"database_specific": {"severity": "Moderate"}}, {}, {"database_specific": {"severity": "bogus"}},
            {"database_specific": {"severity": " high"}}, {"database_specific": {"severity": "H" + chr(0x130) + "GH"}},
            {"database_specific": {"severity": 5}}, {"database_specific": []}, {"database_specific": [1]}, {"database_specific": "x"},
            {"database_specific": 0}, {"database_specific": None}, {"aliases": 5}, {"aliases": "MAL-x"}, {"aliases": [1, None, "MAL-"]},
            {"id": None}, {"id": 5}, {"id": ["MAL-1"]}, "not a dict", [1], None, 5,
            {"id": "MAL-2024-1", "affected": [{"package": {"ecosystem": "npm", "name": "evil"}, "versions": ["1.0.0", "1.0.1"]}]},
            {"id": "MAL-2024-2", "affected": [{"package": {"ecosystem": "npm", "name": "r"},
                                               "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]}]}]},
            {"id": "MAL-2026-5187", "withdrawn": "2026-06-04T21:24:56Z",
             "affected": [{"package": {"ecosystem": "npm", "name": "x"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]},
            {"id": "MAL-2026-5187", "withdrawn": "", "affected": [{"package": {"ecosystem": "npm", "name": "x"}, "versions": ["1"]}]},
            {"affected": [{"package": {"ecosystem": "npm", "name": "x"}, "versions": ["1"]}]},
            {"id": "  ", "affected": [{"package": {"ecosystem": "npm", "name": "x"}, "versions": ["1"]}]},
            {"id": "MAL-2024-3"}, {"id": " GHSA-pad ", "aliases": ["A", 5, None, "B"], "database_specific": {"severity": "LOW"},
                                    "affected": [{"package": {"ecosystem": " PyPI ", "name": " x "}, "versions": ["1", 2, None]}]},
            {"id": "G", "affected": [{"package": [1], "versions": ["1"]}]}, {"id": "G", "affected": [{"package": "x", "versions": ["1"]}]},
            {"id": "G", "affected": [{"package": None, "versions": ["1"]}]}, {"id": "G", "affected": [{"package": {"name": 5}, "versions": ["1"]}]},
            {"id": "G", "affected": [{"package": {"name": "x"}, "versions": 5}]}, {"id": "G", "affected": [{"package": {"name": "x"}, "ranges": 5}]},
            {"id": "G", "affected": [{"package": {"name": "x"}, "ranges": [{"type": "semver", "events": 5}]}]},
            {"id": "G", "affected": [{"package": {"name": "x"}, "ranges": [{"type": chr(0x17F) + "emver", "events": [{"introduced": 0}]}]}]},
            {"id": "G", "affected": [{"package": {"name": "x"}, "ranges": [{"type": "  ", "events": [{"introduced": "0"}]},
                                                                           {"type": "git", "events": [{"fixed": None, "last_affected": [1], "other": "x"}, 5]}]}]},
            {"id": "G", "affected": [{"package": {"name": "x"}, "ranges": [{"type": chr(0xDF), "events": [{"introduced": "0"}]}, 5]}]},
            {"id": "G", "affected": 5}, {"id": "G", "affected": "abc"}, {"id": "G", "affected": [5, None, {"package": {"name": "x"}}]},
            {"id": "MAL-1", "database_specific": [1], "affected": [{"package": {"name": "x"}, "versions": ["1"]}]},
            {"id": "x" + _HIGH, "aliases": ["MAL-" + _HIGH], "affected": [{"package": {"name": _LOW}, "versions": [_HIGH]}]},
        ]
        texts = [json.dumps(record) for record in records] + ["{", "[" * 100 + "]" * 100, '{"id": ' + "1" * 5000 + "}"]
        answers = self.probe([{"kind": "osv-record", "text": text} for text in texts])
        for text, answer in zip(texts, answers):
            with self.subTest(record=text[:80]):
                self.assertEqual(answer, _main_osv(text))

    def test_the_age_of_a_database_counts_as_mains_does(self):
        values = _age_values()
        answers = self.probe([{"kind": "iso-ages", "values": values, "now": _NOW}])[0]
        known = _ages_this_python_reads_differently()
        self.assertTrue(set(known) <= set(values))
        for value, answer, main in zip(values, answers, _main_ages(values)):
            with self.subTest(value=value):
                if value in known:
                    self.assertEqual((main, answer), known[value])
                else:
                    self.assertEqual(answer, main)

    def test_the_store_over_the_signatures_answers_as_mains_does(self):
        malware = {"id": "malicious-dependency", "corpus": True, "known_bad": ["html-to-gutenberg@4.2.11", " @scope/pkg@1 ",
                                                                             "@scope/pkg", "bare", "@x", 5, None, "a@" + _HIGH]}
        advisory = {"id": "vulnerable-dependency", "advisory_corpus": True}
        cases = [([malware, advisory], False), ([advisory], False), ([advisory], True), ([{"id": "x"}], False),
                 ([{"id": "x", "corpus": 0}], False), ([{"id": "x", "known_bad": 5}], False), ([{"id": "x", "known_bad": "a@1"}], False),
                 ([{"id": "a", "known_bad": ["p@1"]}, {"id": "b", "known_bad": ["p@1"], "corpus": "yes"}], False),
                 ([{"id": "a", "corpus": True}, {"id": "b", "corpus": True, "advisory_corpus": [1]}], True), ([], False)]
        coordinates = ["html-to-gutenberg@4.2.11", "@scope/pkg@1", " @scope/pkg@1 ", "@scope/pkg", "bare", "@x", "a@" + _HIGH, "p@1"]
        requests = [{"kind": "advisory-store", "signatures": json.dumps(signatures), "coordinates": [json.dumps(c) for c in coordinates],
                     "corpus_is_empty": empty} for signatures, empty in cases]
        for request, answer, (signatures, empty) in zip(requests, self.probe(requests), cases):
            with self.subTest(signatures=request["signatures"][:80], empty=empty):
                self.assertEqual(answer, _main_store(signatures, coordinates, empty))


if __name__ == "__main__":
    unittest.main()
