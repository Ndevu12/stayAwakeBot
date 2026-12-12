"""Main's scan of one target and the engine's examination of it, for the examination's differential
tests."""
import json
import os
import subprocess
from contextlib import ExitStack, contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from stayawake.bots.security import hookscript, scanner
from stayawake.bots.security.matchers import content, destructive, symlink
from stayawake.bots.security.signatures import every_signature, load_signatures
from stayawake.bots.security.targets.bare import BareTreeTarget
from stayawake.bots.security.targets.base import ScanOptions
from stayawake.bots.security.targets.local import LocalRepoTarget
from tests.support.symlink_cases import in_dependency_cache

EXAMINED = ("content", "filename", "structural-json", "heuristic", "obfuscation", "destructive", "npm-manifest",
            "workflow-yaml", "symlink", "task-package-script", "config-secret", "git-exec-surface")
LEFT_OUT = {"node_modules", ".git", "dist"}
NO_HOME = "/nonexistent-home"


def mains_result(root: Path, include_only=None, home: str = NO_HOME, dated: bool = False, *,
                 stored_tree: bool = False, max_file_bytes: int | None = None) -> dict:
    """Scan a target with main's matchers and judge it. Takes the folder, the files it is narrowed
    to, the home folder, whether findings are dated, whether to read the files HEAD holds and the
    size limit, when one is set. Returns main's result."""
    signatures = load_signatures()
    every = every_signature(signatures)
    order = [name for name in signatures if name in EXAMINED]
    limit = {} if max_file_bytes is None else {"max_file_bytes": max_file_bytes}
    reader = BareTreeTarget if stored_tree else LocalRepoTarget
    target = reader(root, "repo", ScanOptions(exclude_dirs=set(LEFT_OUT), **limit),
                    include_only=tuple(include_only) if include_only is not None else None)
    with standing_in_as_the_probes_do(home):
        by_matcher = scanner.run_matchers(target, order, signatures, every)
    result = scanner.finalize("repo", "local", by_matcher, order, target.read_errors, target.coverage_notes,
                              SimpleNamespace(date_findings=dated), target.scan_root, [], every,
                              merges_left_unchecked=target.merges_left_unchecked)
    return ids_as_text(json.loads(json.dumps(result.to_dict())))


@contextmanager
def standing_in_as_the_probes_do(home: str):
    """Run the body with main standing in for what the engine's probes stand in for, and with the
    home folder set. Takes the home folder."""
    never = lambda _text: False  # noqa: E731
    with ExitStack() as patches:
        patches.enter_context(mock.patch.object(content, "_has_exec_sink_beyond_decoding", never))
        patches.enter_context(mock.patch.dict(content.CORROBORATORS, {"exec-sink": never}))
        patches.enter_context(mock.patch.object(destructive.env, "is_ephemeral_runner", lambda: False))
        patches.enter_context(mock.patch.object(hookscript, "claims_ours", lambda text: "STAND-IN SAW HOOK" in text))
        patches.enter_context(mock.patch.object(hookscript, "is_pristine", lambda text: "STAND-IN UNALTERED" in text))
        patches.enter_context(mock.patch.object(symlink, "in_dependency_cache", in_dependency_cache))
        patches.enter_context(mock.patch.dict(os.environ, {"HOME": home}))
        yield


def rusts_result(tool: Path, root: Path, include_only=None, home: str = NO_HOME, dated: bool = False, *,
                 stored_tree: bool = False, max_file_bytes: int | None = None) -> dict:
    """Examine a target with the engine's probe, run with the home folder main is given. Takes the
    probe, the folder, the files it is narrowed to, the home folder, whether findings are dated,
    whether to read the files HEAD holds and the size limit, when one is set. Returns the engine's
    result."""
    config = root.parent / f"{root.name}-saw.yml"
    config.write_text("{}\n")
    try:
        request = {"root": str(root), "include_only": include_only, "config": str(config), "home": home,
                   "date_findings": dated, "stored_tree": stored_tree, "max_file_bytes": max_file_bytes}
        return json.loads(subprocess.run([str(tool)], input=json.dumps(request), capture_output=True, text=True,
                                         check=True, env={**os.environ, "HOME": home}).stdout)
    finally:
        config.unlink(missing_ok=True)


def ids_as_text(result: dict) -> dict:
    """Turn each finding's signature id into text. Takes a result. Returns it."""
    for kind in ("findings", "advisories", "informational"):
        for finding in result.get(kind, []):
            finding["signature_id"] = str(finding["signature_id"])
    return result
