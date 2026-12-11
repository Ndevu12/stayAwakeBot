"""Main's scan of one target and the engine's examination of it, for the examination's differential
tests."""
import json
import os
import subprocess
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from stayawake.bots.security import hookscript, scanner
from stayawake.bots.security.matchers import content, destructive, git_exec_surface, heuristic, obfuscation, symlink
from stayawake.bots.security.signatures import every_signature, load_signatures
from stayawake.bots.security.targets.bare import BareTreeTarget
from stayawake.bots.security.targets.base import ScanOptions
from stayawake.bots.security.targets.local import LocalRepoTarget
from tests.support.matcher_findings import stand_in_analysis
from tests.support.symlink_cases import in_dependency_cache

EXAMINED = ("content", "filename", "structural-json", "heuristic", "obfuscation", "destructive", "npm-manifest",
            "workflow-yaml", "symlink", "task-package-script", "config-secret", "git-exec-surface")
LEFT_OUT = {"node_modules", ".git", "dist"}
NO_HOME = "/nonexistent-home"


def stand_in_wipe(text: str):
    """Stand in for main's wipe detection. Takes the text. Returns a verdict for text holding WIPE."""
    if "WIPE-SECURE" in text:
        return SimpleNamespace(variant=destructive.SECURE, reason="stand-in secure wipe")
    return SimpleNamespace(variant="plain", reason="stand-in wipe") if "WIPE" in text else None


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
    never = lambda _text: False  # noqa: E731
    with ExitStack() as patches:
        patches.enter_context(mock.patch.object(content, "_has_exec_sink_beyond_decoding", never))
        patches.enter_context(mock.patch.dict(content.CORROBORATORS, {"exec-sink": never}))
        patches.enter_context(mock.patch.object(destructive, "detect_destructive", stand_in_wipe))
        patches.enter_context(mock.patch.object(destructive.env, "is_ephemeral_runner", lambda: False))
        patches.enter_context(mock.patch.object(obfuscation, "analyze_file", stand_in_analysis))
        patches.enter_context(mock.patch.object(heuristic, "analyze_file", stand_in_analysis))
        patches.enter_context(mock.patch.object(git_exec_surface, "analyze_file", stand_in_analysis))
        patches.enter_context(mock.patch.object(hookscript, "claims_ours", lambda text: "STAND-IN SAW HOOK" in text))
        patches.enter_context(mock.patch.object(hookscript, "is_pristine", lambda text: "STAND-IN UNALTERED" in text))
        patches.enter_context(mock.patch.object(symlink, "in_dependency_cache", in_dependency_cache))
        patches.enter_context(mock.patch.dict(os.environ, {"HOME": home}))
        by_matcher = scanner.run_matchers(target, order, signatures, every)
    result = scanner.finalize("repo", "local", by_matcher, order, target.read_errors, target.coverage_notes,
                              SimpleNamespace(date_findings=dated), target.scan_root, [], every,
                              merges_left_unchecked=target.merges_left_unchecked)
    return ids_as_text(json.loads(json.dumps(result.to_dict())))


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
