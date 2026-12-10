"""Builders of the repositories the git-history differential test reads: a start, two sides merged with what the merge
records on top, and one merge per branch. Each builds in a test's own sandbox."""
from __future__ import annotations


def start_repo(box, name: str, files: dict) -> object:
    """Build a repository with one commit. Takes the sandbox, the name and the files. Returns the repository."""
    repo = box.new_repo(name)
    apply_files(box, repo, files)
    box.commit(repo, "start")
    return repo


def apply_files(box, repo, files: dict) -> None:
    """Write files into a repository's working tree. Takes the sandbox, the repository and the files: text,
    bytes, or None to remove one."""
    for rel, text in files.items():
        if text is None:
            (repo / rel).unlink(missing_ok=True)
        elif isinstance(text, bytes):
            (repo / rel).parent.mkdir(parents=True, exist_ok=True)
            (repo / rel).write_bytes(text)
        else:
            box.write(repo, rel, text)


def merge_sides(box, name: str, start: dict, side: dict, main: dict, merged: dict, *, args=("--no-ff",)) -> object:
    """Build a repository whose `main` merges `side` and records `merged` on top. Takes the sandbox, the
    name and each version's files, None to remove one. Returns the repository."""
    repo = start_repo(box, name, {**start, "a.txt": "a\n"})
    box.git(repo, "checkout", "-q", "-b", "side")
    apply_files(box, repo, side)
    box.commit(repo, "side")
    box.git(repo, "checkout", "-q", "main")
    apply_files(box, repo, {**main, "a.txt": "a2\n"})
    box.commit(repo, "main")
    box.git_may_fail(repo, "merge", "-q", "--no-commit", *args, "side")
    for rel, text in merged.items():
        if text is None:
            box.git_may_fail(repo, "rm", "-q", "--cached", rel)
    apply_files(box, repo, merged)
    box.git(repo, "add", "-A")
    box.git(repo, "commit", "-qm", "Merge branch side")
    return repo


def merge_branches(box, name: str, branches: list, *, forged_first=False) -> tuple:
    """Build a repository holding one merge per branch, oldest first. Takes the sandbox, the name, the
    branches and whether the oldest merge also writes a file neither parent has. Returns the repository
    and the merges."""
    repo = start_repo(box, name, {"README.md": "readme\n"})
    merges = []
    for index, branch in enumerate(branches):
        box.git(repo, "checkout", "-q", "-b", branch)
        box.write(repo, f"{branch}.js", f"{branch}\n")
        box.commit(repo, f"{branch} work")
        box.git(repo, "checkout", "-q", "main")
        box.write(repo, f"main-{branch}.js", "main\n")
        box.commit(repo, f"main work beside {branch}")
        box.git(repo, "merge", "--no-ff", "--no-commit", "-q", branch)
        if forged_first and index == 0:
            box.write(repo, "payload.js", "PAYLOAD\n")
        merges.append(box.commit(repo, f"Merge branch '{branch}'"))
    return repo, merges
