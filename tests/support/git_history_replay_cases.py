"""Repositories where main cannot replay a merge: one whose objects git cannot place, so main warns and reads each
merge against its first parent, a scratch folder that cannot be made, where main's scan stops, and a shallow clone,
whose replay must carry the clone's boundary."""
from __future__ import annotations

from tests.support.git_history_repos import merge_branches, merge_sides, start_repo


def _shallow(box) -> object:
    """Build a shallow clone whose newest merge was edited by hand, its merge base the oldest commit it holds.
    Takes the sandbox. Returns the clone."""
    repo = start_repo(box, "shallow-source", {"app.js": "const a = 1;\n", "old.txt": "0\n"})
    box.write(repo, "old.txt", "1\n")
    box.commit(repo, "older")
    box.git(repo, "checkout", "-q", "-b", "side")
    box.write(repo, "f.js", "f\n")
    box.commit(repo, "side")
    box.git(repo, "checkout", "-q", "main")
    box.write(repo, "a.txt", "a2\n")
    box.commit(repo, "main")
    box.git(repo, "merge", "--no-ff", "--no-commit", "-q", "side")
    box.write(repo, "app.js", "const a = 1;\nconst stolen = readSecrets();\n")
    box.commit(repo, "Merge branch side")
    clone = box.root / "shallow"
    box.git(repo, "clone", "-q", "--depth", "3", f"file://{repo}", str(clone))
    return clone


def replay_cases(box, case) -> None:
    """Build every case where the replay is in question. Takes the sandbox and the function that records a case."""
    unplaced, _ = merge_branches(box, "objects\nunplaced", ["one", "two"], forged_first=True)
    case("a repository whose objects git cannot place", unplaced)
    blocked = merge_sides(box, "scratch-blocked", {"app.js": "const a = 1;\n"}, {"f.js": "f\n"}, {}, {"app.js": "const a = 1;\nconst b = 2;\n"})
    case("a scratch folder that cannot be made", blocked, scratch_blocked=True)
    case("a scratch folder that cannot be made, and no merges", start_repo(box, "scratch-no-merges", {"a.txt": "a\n"}), scratch_blocked=True)
    plain = box.root / "scratch-not-a-repository"
    plain.mkdir()
    case("a scratch folder that cannot be made, and no repository", plain, scratch_blocked=True)
    case("a shallow clone", _shallow(box))
