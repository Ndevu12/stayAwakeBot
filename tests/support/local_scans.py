"""Main's worker scan of each local target some patterns name, and the engine's scan of the same
targets, for the scan's differential tests."""
import json
import os
import subprocess
import tempfile
import time
from datetime import datetime
from pathlib import Path
from unittest import mock

from stayawake.bots.security import resolution
from stayawake.bots.security.service.workers import LocalScanJob, scan_local
from stayawake.bots.security.signatures import load_signatures
from stayawake.bots.security.targets.base import ScanOptions
from tests.support.examination import EXAMINED, LEFT_OUT, ids_as_text, standing_in_as_the_probes_do


def mains_scans(patterns: list[str], home: str, *, dated: bool = False, advisories: str | None = None,
                printed: list[str] | None = None, history: bool = False,
                examined: tuple[str, ...] = EXAMINED) -> list[dict]:
    """Scan each local target some patterns name with main's worker, named as main's run names it: with
    every matcher and nothing stood in for when given the advisory database's folder, else with the
    matchers the probes examine, stood in for as they stand them in. Takes the patterns, the home
    folder, whether findings are dated, the database's folder, a list each line the worker printed is
    added to, whether history is read and the matchers examined with. Returns main's results."""
    options = ScanOptions(exclude_dirs=set(LEFT_OUT), date_findings=dated, history=history)
    signatures = load_signatures()
    if advisories is None:
        signatures = {name: found for name, found in signatures.items() if name in examined}
    setting = (standing_in_as_the_probes_do(home) if advisories is None
               else mock.patch.dict(os.environ, {"HOME": home, "SAW_ADVISORY_CACHE_DIR": advisories}))
    with setting:
        scopes = resolution.resolve_local_targets(patterns, options)
        scans = [scan_local(LocalScanJob(scope, str(scope.label).replace(home, "~"), options, signatures, []))
                 for scope in scopes]
    if printed is not None:
        printed.extend(line for scan in scans for line in scan.diagnostics.splitlines())
    return [ids_as_text(json.loads(json.dumps(scan.result.to_dict()))) for scan in scans]


def rusts_scans(tool: Path, patterns: list[str], home: str, *, dated: bool = False,
                advisories: str | None = None, warned: list[str] | None = None,
                history: bool = False, examined: tuple[str, ...] = EXAMINED,
                fix_copy: dict | None = None) -> list[dict]:
    """Scan each local target some patterns name with the engine's probe, run with the home folder
    main is given: with every matcher saw examines with when given the advisory database's folder.
    Takes the probe, the patterns, the home folder, whether findings are dated, the database's folder,
    a list each warning the probe gives is added to, whether history is read, the matchers examined
    with and the fix copy scanned in place of the patterns. Returns the engine's results."""
    with tempfile.TemporaryDirectory(prefix="saw-scan-config-") as folder:
        config = Path(folder) / "saw.yml"
        config.write_text("{}\n")
        request = {"patterns": patterns, "config": str(config), "matchers": list(examined), "fix_copy": fix_copy,
                   "exclude_dirs": sorted(LEFT_OUT), "date_findings": dated, "registry": advisories is not None,
                   "history": history,
                   "now": [time.time_ns() // 1000, int(datetime.now().astimezone().utcoffset().total_seconds())]}
        database = {} if advisories is None else {"SAW_ADVISORY_CACHE_DIR": advisories}
        answer = subprocess.run([str(tool)], input=json.dumps(request), capture_output=True, text=True,
                                check=True, env={**os.environ, "HOME": home, **database})
    if warned is not None:
        warned.extend(answer.stderr.splitlines())
    return json.loads(answer.stdout)
