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
