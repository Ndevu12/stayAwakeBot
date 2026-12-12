"""Main's worker scan of each local target some patterns name, and the engine's scan of the same
targets, for the scan's differential tests."""
import json
import os
import subprocess
import tempfile
from pathlib import Path

from stayawake.bots.security import resolution
from stayawake.bots.security.service.workers import LocalScanJob, scan_local
from stayawake.bots.security.signatures import load_signatures
from stayawake.bots.security.targets.base import ScanOptions
from tests.support.examination import EXAMINED, LEFT_OUT, ids_as_text, standing_in_as_the_probes_do


def mains_scans(patterns: list[str], home: str, *, dated: bool = False) -> list[dict]:
    """Scan each local target some patterns name with main's worker, named as main's run names it.
    Takes the patterns, the home folder and whether findings are dated. Returns main's results."""
    options = ScanOptions(exclude_dirs=set(LEFT_OUT), date_findings=dated)
    signatures = {name: found for name, found in load_signatures().items() if name in EXAMINED}
    with standing_in_as_the_probes_do(home):
        scopes = resolution.resolve_local_targets(patterns, options)
        scans = [scan_local(LocalScanJob(scope, str(scope.label).replace(home, "~"), options, signatures, []))
                 for scope in scopes]
    return [ids_as_text(json.loads(json.dumps(scan.result.to_dict()))) for scan in scans]


def rusts_scans(tool: Path, patterns: list[str], home: str, *, dated: bool = False) -> list[dict]:
    """Scan each local target some patterns name with the engine's probe, run with the home folder
    main is given. Takes the probe, the patterns, the home folder and whether findings are dated.
    Returns the engine's results."""
    with tempfile.TemporaryDirectory(prefix="saw-scan-config-") as folder:
        config = Path(folder) / "saw.yml"
        config.write_text("{}\n")
        request = {"patterns": patterns, "config": str(config), "matchers": list(EXAMINED),
                   "exclude_dirs": sorted(LEFT_OUT), "date_findings": dated}
        answer = subprocess.run([str(tool)], input=json.dumps(request), capture_output=True, text=True,
                                check=True, env={**os.environ, "HOME": home})
    return json.loads(answer.stdout)
