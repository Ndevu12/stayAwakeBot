"""Symlink cases for the matcher differential test, and a run of main's symlink matcher that records the
links it grades for the Rust matcher to grade."""
import os
from pathlib import Path
from unittest import mock

from stayawake.bots.security.matchers import symlink
from stayawake.bots.security.targets.base import ScanOptions, Target

HOOKS_FOLDER = "githooks"


def in_dependency_cache(resolved) -> bool:
    """Stand in for main's install-cache check: a path under a folder named dependency-cache."""
    return "dependency-cache" in Path(resolved).parts


def exec_paths(repo) -> set:
    """Stand in for asking git where a repository runs code from."""
    return {str(Path(repo).resolve() / HOOKS_FOLDER)}


def _link(root: Path, rel: str, target: str) -> None:
    (root / rel).parent.mkdir(parents=True, exist_ok=True)
    os.symlink(target, root / rel)


def write_symlink_cases(work: Path) -> Path:
    """Write a repository holding links that must and must not fire, with folders outside it. Takes the work
    folder. Returns the repository."""
    repo, outside = work / "linked", work / "outside"
    for folder in (outside / "tools", outside / "dependency-cache" / "pkg", repo / "docs" / "v1", repo / HOOKS_FOLDER):
        folder.mkdir(parents=True, exist_ok=True)
    (repo / "docs" / "v1" / "index.md").write_text("docs\n")
    (repo / "readme.md").write_text("hello\n")
    links = {
        "docs/latest": "v1", "docs/readme-link.md": "../readme.md", "keys": "../../.ssh/authorized_keys",
        "dotfiles/rc": "../../home/u/.bashrc", "shared/tools": "../../outside/tools",
        "shared/cache": "../../outside/dependency-cache/pkg", "node_modules": "../outside/tools",
        "shared/hosts": "/etc/hosts", "hooks": ".git/hooks", "nested/config": "../sub.git/modules/x/config",
        "run/hook-dir": f"../{HOOKS_FOLDER}", "loop/a": "b", "loop/b": "a", "dangling/x": "../../nowhere/.zshrc",
        "persist/agent": "/Users/u/Library/LaunchAgents/x.plist", "fish": "../../.config/fish/conf.d",
    }
    for rel, target in links.items():
        _link(repo, rel, target)
    return repo


def named_target(repo: Path) -> Target:
    """Build a target naming single paths of the case repository. Takes the repository. Returns the target."""
    target = Target(repo, "named", ScanOptions())
    target.names_one_file = True
    target.include_only = ("shared/tools", "node_modules", "keys", "readme.md", "docs/latest")
    return target


def stored_target(repo: Path) -> Target:
    """Build a target whose links are stored in a repository's objects. Takes the folder. Returns the target."""
    target = Target(repo, "stored", ScanOptions())
    nodes = ("n0", "n1", "n2", "n3", ".profile")
    mesh = {f"mesh/{node}": [other for other in nodes if other != node] for node in nodes}
    target.stored_links = {
        "a/keys": ["../../../home/u/.ssh"], "b/hooks": ["../.git/hooks"], "c/x": ["y"], "c/y": ["../../.bashrc"],
        "d/ok": ["docs"], "e/abs": ["/etc/cron.d/job"], "f/a": ["b"], "f/b": ["a"], "g/two": ["v1", "../../.aws"],
        "h/via": ["../c/x"], "i/inside": ["../j/.git"], "z/escape": ["../../../tmp/elsewhere"], **mesh,
    }
    return target


def run_main_symlink(target: Target, signatures: list) -> tuple[list, dict]:
    """Run main's symlink matcher, recording each link it grades on disk. Takes the target and the signatures.
    Returns the findings and the links in the form the Rust probe reads."""
    graded, real = [], symlink._graded

    def recording(rel, raw, resolved, root, redirect, escape, is_dir, runs_from=None):
        graded.append([rel, raw, str(resolved), is_dir, escape is None])
        return real(rel, raw, resolved, root, redirect, escape, is_dir, runs_from)

    with mock.patch.object(symlink, "_graded", recording), \
            mock.patch.object(symlink, "in_dependency_cache", in_dependency_cache), \
            mock.patch.object(symlink, "exec_paths", exec_paths):
        found = symlink.SymlinkMatcher().scan(target, signatures)
    stored = getattr(target, "stored_links", None)
    if stored is not None and not getattr(target, "names_one_file", False):
        return found, {"stored": stored}
    return found, {"root": str(target.root.resolve()), "runs_from": sorted(exec_paths(target.root)), "links": graded}
