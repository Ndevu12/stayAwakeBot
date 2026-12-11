"""Scan reports built with main's models, for the tests that compare the Rust report and its writers
with main's: made-up reports that reach every verdict and field, and the reports main's scan makes of
the parity corpus."""
from __future__ import annotations

import io
from contextlib import redirect_stderr
from dataclasses import fields
from pathlib import Path
from unittest import mock

from stayawake.bots.security.models import Finding, ScanReport, ScanResult, Severity

_SCAN_OPTIONS = ({}, {"deep": True}, {"history": True})
# A control character a scanned name may carry. A lone surrogate is left out: the probes read their
# requests with serde, which holds none.
_CONTROL = chr(0x1b)


def finding(signature_id: str = "ghost-package", *, confidence: str = "confirmed",
            severity: Severity = Severity.HIGH, **fields_) -> Finding:
    """Make a finding. Takes its signature, confidence, severity and any other field. Returns it."""
    return Finding(signature_id=signature_id, category=fields_.pop("category", "supply-chain-dep"),
                   severity=severity, path=fields_.pop("path", "node_modules/placeholder/package.json"),
                   description=fields_.pop("description", "a placeholder"), confidence=confidence, **fields_)


def made_up_reports() -> list[ScanReport]:
    """Make reports that reach every verdict, every count and every optional field. Returns them."""
    went_in = {"commit": "0123456789", "date": "2026-01-01T00:00:00+00:00", "how": "blame"}
    unusual = f"node_modules/a{_CONTROL}ü/package.json"
    confirmed = finding("ghost-package", line=3, evidence=f"a{_CONTROL}ü@1.0.0 dropped", went_in=went_in,
                        related_paths=("a", "b"), refs=("origin/x",), composed_evidence=True, path=unusual)
    heuristic = finding("obfuscated-js", confidence="heuristic", severity=Severity.MEDIUM, category="camouflage",
                        evidence="eval(atob('x'))", commit_sha="abc", also_reads=(".vscode/tasks.json",))
    residue = finding("remediation-residue", confidence="residue", severity=Severity.LOW,
                      category="remediation-residue", remediation="remove-file")
    informational = finding("info", confidence="informational", severity=Severity.LOW, category="note")
    advisory = finding("GHSA-xxxx", severity=Severity.CRITICAL, category="supply-chain-vuln", advisory_only=True,
                       fix_advice="upgrade", fixed_version="2.0.0", dependency_state="vulnerable",
                       fix_command="npm uninstall x", package="x@1.0.0", package_name="x",
                       reference="https://osv.dev/vulnerability/GHSA-xxxx", went_in=went_in)
    results = [
        ScanResult("clean", "local"),
        ScanResult("infected é", "remote", findings=[heuristic, confirmed, residue], notes=["n1", "n2", "n1"],
                   advisories=[advisory], informational=[informational], stored_payload="stored"),
        ScanResult("suspect", "local", findings=[residue, heuristic], stored_payload=""),
        ScanResult("residue", "local", findings=[residue, informational], error=""),
        ScanResult("unread", "local", error="could not be read", merges_left_unchecked="merges left"),
        ScanResult("advised", "local", advisories=[advisory, advisory], error=None),
    ]
    return [ScanReport("2026-01-01T00:00:00Z"), ScanReport("2026-01-02T00:00:00Z", results),
            ScanReport("t", [results[0]] * 3), ScanReport("t", list(reversed(results)))]


def fields_of(report: ScanReport) -> dict:
    """Write a report's fields as main's models hold them. Takes the report. Returns its fields."""
    def written(result: ScanResult) -> dict:
        found = {"findings", "advisories", "informational"}
        return {f.name: ([item.to_dict() for item in getattr(result, f.name)] if f.name in found
                         else list(result.notes) if f.name == "notes" else getattr(result, f.name))
                for f in fields(result)}
    return {"generated_at": report.generated_at, "results": [written(r) for r in report.results]}


def corpus_reports(targets: list[Path]) -> list[ScanReport]:
    """Scan the corpus with main's scan as `saw scan --json` runs it, each target alone and all
    together. Takes the targets. Returns each report main's scan handed its writers."""
    from stayawake.bots.security.service import run

    reports: list[ScanReport] = []

    class Kept:
        def emit(self, report: ScanReport) -> None:
            reports.append(report)

    runs = [[str(t)] for t in targets] + [[str(t) for t in targets]]
    with mock.patch.object(run, "JsonSink", Kept), redirect_stderr(io.StringIO()):
        for paths in runs:
            for options in _SCAN_OPTIONS if len(paths) == 1 else ({},):
                run.scan(paths=paths, json_out=True, no_stream=True, **options)
    return reports


def words() -> dict:
    """Read the words of main's packaged signatures as a report needs them. Returns them."""
    from stayawake.bots.security import found
    from stayawake.bots.security.signatures import runs_on_this_machine
    return {"shown_as": found._shown_as(), "descriptions": found._signature_descriptions(),
            "runs_on_this_machine": sorted(runs_on_this_machine())}


# #2081: saw's own evidence for a merge, longer than a terminal line shows.
LONG_MERGE_EVIDENCE = (
    "12 file(s) this merge added that neither side had; "
    "e.g. ['src/components/navigation/sidebar/SidebarItem.tsx', "
    "'src/components/navigation/sidebar/SidebarSection.tsx', "
    "'src/components/navigation/topbar/TopbarMenu.tsx'] "
    "(recorded content differs from the clean auto-merge at a path that did NOT conflict — git "
    "cannot produce this, so it was edited during the merge); "
    "5 of 12 still present in the working tree byte-for-byte; by dev@example.test")
_BACKTICK = chr(0x60)


def reports_for_writers() -> list[ScanReport]:
    """Make reports that reach every line a writer of scan output writes. Returns them."""
    loader = finding("loader-x", category="code-loader", path="app/loader.js", line=7,
                     evidence="x" * 60, refs=("security/auto-clean",))
    marked = finding(sorted(words()["runs_on_this_machine"])[0], path="", evidence="short")
    merge = finding("evil-merge", confidence="heuristic", severity=Severity.MEDIUM, category="evil-merge",
                    path="0123456789", commit_sha="0123456789abcdef", composed_evidence=True,
                    evidence=LONG_MERGE_EVIDENCE, refs=("origin/security/auto-clean-main", "security/auto-clean-main-2"))
    short_merge = finding("evil-merge", confidence="heuristic", category="evil-merge", composed_evidence=True,
                          evidence="1 new file(s); still present; by dev@example.test",
                          refs=("main", "security/auto-clean-", "feature", "b4", "b5"))
    long_path = finding("ghost-package", path="n/" * 200 + "package.json", line=42,
                        evidence=f"a{_BACKTICK}b::c##[d" + "y" * 400, fix_advice="Remove x" + chr(0x2028) + "now",
                        reference="https://example.test/a")
    shared = ["node_modules was not read", "history was not read"]
    results = [
        ScanResult("~/one", "local", findings=[loader, marked, merge], notes=[*shared, "only one"],
                   stored_payload="history stores it"),
        ScanResult("two", "local", findings=[short_merge, long_path], notes=[*shared, "only one"]),
        ScanResult("owner/three", "remote", findings=[loader], notes=list(shared), error="partly read"),
        ScanResult("four", "local", notes=[*shared, "only one", "only one"]),
        ScanResult("five", "local", notes=[*shared, "only one"]),
    ]
    one = ScanResult("alone", "local", findings=[loader, merge], notes=["n"], stored_payload="stored")
    signature, description = sorted(words()["descriptions"].items())[0]
    worded = [finding(signature, description=description), finding("no-such-signature", description=""),
              finding("no-such-signature", category="no-such-category", description="")]
    return [*made_up_reports(), ScanReport("t", results), ScanReport("t", [one]),
            ScanReport("t", [ScanResult("x", "remote", findings=[loader])]),
            ScanReport("t", [ScanResult("", "local", findings=[loader])]),
            ScanReport("t", [ScanResult("worded", "local", findings=worded, advisories=worded)])]


def advisory(number: int) -> Finding:
    """Make an advisory on a package, known-malicious for odd numbers. Takes a number. Returns it."""
    return finding("GHSA-x", package=f"p{number}@1", dependency_state="malicious" if number % 2 else "vulnerable",
                   fix_command=f"npm uninstall p{number}" if number % 3 else None)


def large_fleet(clean: int, flagged: int) -> ScanReport:
    """Make the report of a large scan. Takes how many targets are clean and how many flagged.
    Returns it."""
    found_ = [finding(confidence="heuristic"), finding(refs=("dev",))]
    results = [ScanResult(f"repo-{n:03d}", "local") for n in range(clean)]
    results += [ScanResult(f"flagged-{n:03d}", "local", findings=list(found_), advisories=[advisory(n)])
                for n in range(flagged)]
    return ScanReport("2026-01-01T00:00:00Z", results)
