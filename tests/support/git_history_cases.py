"""Repositories whose merges main's git-history matcher reads, one per shape its tests name, each built in a test's own
sandbox. Payload text is put together when a test runs."""
from __future__ import annotations

from tests.support import samples
from tests.support.git_history_name_cases import name_cases
from tests.support.git_history_payload_cases import payload_cases
from tests.support.git_history_replay_cases import replay_cases
from tests.support.git_history_repos import apply_files, merge_branches, merge_sides, start_repo
from tests.support.matcher_findings import PACKED

CHARCODE_LOADER = f"eval(String.{samples.FROM_CHAR_CODE}(1, 2, 3));\n"


def history_cases(box) -> list:
    """Build every repository. Takes the sandbox test. Returns `(name, folder, request fields)` per case."""
    cases = []

    def case(name, repo, **fields):
        cases.append((name, repo, fields))

    plain = box.root / "not-a-repository"
    plain.mkdir()
    (plain / "a.txt").write_text("a\n")
    case("no repository", plain)
    case("no merges", start_repo(box, "no-merges", {"a.txt": "a\n"}))
    case("honest merge", merge_sides(box, "honest", {}, {"b.txt": "b\n"}, {}, {}))
    case("file born at the merge", merge_sides(box, "born", {}, {"b.txt": "b\n"}, {}, {"evil.txt": "injected\n", "dír/ünï code.txt": "x\n"}))
    case("hand edit of a cleanly merged path", merge_sides(box, "hand", {"app.js": "const a = 1;\n"}, {"feat.js": "f\n"}, {},
                                                      {"app.js": "const a = 1;\nconst stolen = readSecrets();\n"}))
    case("a hand edit and a file born at the same merge", merge_sides(box, "hand-and-born", {"app.js": "const a = 1;\n"}, {"feat.js": "f\n"}, {},
                                                                   {"app.js": "const a = 1;\nconst b = 2;\n", "evil.txt": "injected\n"}))
    case("a deviation that adds nothing", merge_sides(box, "nothing", {"app.js": "const a = 1;\n"}, {"feat.js": "f\n"}, {}, {"app.js": ""}))
    case("a dropped one-sided add", merge_sides(box, "dropped", {}, {"b.txt": "b\n"}, {}, {"b.txt": None}))
    case("overlapping clean edits", merge_sides(box, "overlap", {"s.txt": "l1\nl2\nl3\nl4\nl5\n"}, {"s.txt": "l1-side\nl2\nl3\nl4\nl5\n"},
                                           {"s.txt": "l1\nl2\nl3\nl4\nl5-base\n"}, {}))
    conflict = ({"g.js": "line\n"}, {"g.js": "feat side\n"}, {"g.js": "main side\n"})
    case("benign conflict resolution", merge_sides(box, "benign", *conflict, {"g.js": "feat side\nmain side\n"}))
    case("obfuscated conflicted hunk", merge_sides(box, "packed", *conflict, {"g.js": "resolved\n" + PACKED + " here\n"}))
    case("loader in a conflicted hunk", merge_sides(box, "loader-conflict", *conflict, {"g.js": "resolved\n" + CHARCODE_LOADER}))
    case("loader in a clean hunk", merge_sides(box, "loader", {"x.js": "var ok = 1;\n"}, {"b.txt": "b\n"}, {},
                                          {"x.js": "var ok = 1;\n" + CHARCODE_LOADER}))
    case("loader taken verbatim from a side", merge_sides(box, "theirs", {"u.js": "export const id = (x) => x;\n"},
                                                     {"u.js": "export const id = (x) => x;\n" + CHARCODE_LOADER},
                                                     {"u.js": "export const id = (y) => y;\n"}, {}, args=("--no-ff", "-X", "theirs")))
    case("line endings and bad bytes", merge_sides(box, "bytes", {"c.txt": b"c\r\n"}, {"b.txt": "b\n"}, {},
                                              {"c.txt": b"c\r\nnew\rline \xff\xfe " + PACKED.encode() + b"\n"}))
    for folder in ("", "sub/"):
        both = ({f"{folder}.gitattributes": ("deep/*.txt" if folder else "*.txt") + " merge=union\n", f"{folder}deep/x.txt": "x\n"}, {f"{folder}deep/x.txt": "x\nside\n"},
                {f"{folder}deep/x.txt": "x\nmain\n"}, {f"{folder}deep/x.txt": "x\nmain\nside\nadded\n"})
        case(f"attributes that make git merge both sides ({folder or 'root'})", merge_sides(box, f"union-{folder.strip('/')}", *both))
    _octopus(box, case)
    _unrelated(box, case)
    _later(box, case)
    payload_cases(box, case)
    name_cases(box, case)
    replay_cases(box, case)
    _reads_that_fail(box, case)
    _caps(box, case)
    return cases


def _octopus(box, case) -> None:
    """Build merges of three branches at once: one carrying a packed loader, one honest, one edited by hand, and a
    merge that makes a submodule a folder. Takes the sandbox and the function that records a case."""
    repo = start_repo(box, "octopus", {"util.js": "export const id = (x) => x;\n"})
    for branch, rel, text in (("o1", "o1.js", "1\n"), ("o2", "util.js", "export const id = (x) => x;\n" + PACKED + " " + CHARCODE_LOADER),
                              ("o3", "o3.js", "3\n")):
        box.git(repo, "checkout", "-q", "-b", branch, "main")
        box.write(repo, rel, text)
        box.commit(repo, branch)
    box.git(repo, "checkout", "-q", "main")
    box.git(repo, "merge", "--no-ff", "-q", "-X", "theirs", "-m", "octopus", "o1", "o2", "o3")
    case("octopus carrying a payload", repo)
    benign = start_repo(box, "octopus-benign", {"a.txt": "a\n"})
    for branch in ("o1", "o2", "o3"):
        box.git(benign, "checkout", "-q", "-b", branch, "main")
        box.write(benign, f"{branch}.js", f"export const {branch} = 1;\n")
        box.commit(benign, branch)
    box.git(benign, "checkout", "-q", "main")
    box.git(benign, "merge", "--no-ff", "-q", "-m", "octopus", "o1", "o2", "o3")
    case("benign octopus", benign)
    edited = start_repo(box, "octopus-edited", {"util.js": "u\n"})
    for branch, rel, text in (("o1", "util.js", "u\no1\n"), ("o2", "o2.js", "2\n"), ("o3", "o3.js", "3\n")):
        box.git(edited, "checkout", "-q", "-b", branch, "main")
        box.write(edited, rel, text)
        box.commit(edited, branch)
    box.git(edited, "checkout", "-q", "main")
    box.git(edited, "merge", "--no-ff", "--no-commit", "-q", "o1", "o2", "o3")
    box.write(edited, "util.js", "u\no1\n" + PACKED + "\n")
    box.git(edited, "add", "util.js")
    box.git(edited, "commit", "-qm", "octopus")
    case("an octopus edited by hand", edited)
    held = start_repo(box, "submodule-replaced", {"a.txt": "a\n"})
    box.git(held, "update-index", "--add", "--cacheinfo", f"160000,{box.rev(held)},vendor/x")
    box.git(held, "commit", "-qm", "vendor a submodule")
    for branch, rel, text in (("side", "b.txt", "b\n"), ("main", "a.txt", "a2\n")):
        box.git(held, "checkout", "-q", *(("-b", branch) if branch == "side" else (branch,)))
        box.write(held, rel, text)
        box.git(held, "add", rel)
        box.git(held, "commit", "-qm", branch)
    box.git(held, "merge", "-q", "--no-commit", "--no-ff", "side")
    box.git(held, "rm", "-q", "--cached", "vendor/x")
    if (held / "vendor" / "x").is_dir():
        (held / "vendor" / "x").rmdir()
    box.write(held, "vendor/x/inner.js", PACKED + "\n")
    box.git(held, "add", "vendor/x/inner.js")
    box.git(held, "commit", "-qm", "Merge branch side")
    case("a submodule a merge made a folder", held)


def _unrelated(box, case) -> None:
    """Build merges of histories with no merge base, honest and infected. Takes the sandbox and the recorder."""
    for name, extra in (("unrelated", {}), ("unrelated-infected", {"dropped.js": CHARCODE_LOADER})):
        repo = start_repo(box, name, {"a.js": "export const a = 1;\n"})
        box.git(repo, "checkout", "-q", "--orphan", "other")
        box.git(repo, "rm", "-q", "-rf", ".")
        for rel in ("b.js", "c.js"):
            box.write(repo, rel, "export const x = 'y';\n" + "z" * 500 + "\n")
        box.commit(repo, "root two")
        box.git(repo, "checkout", "-q", "main")
        box.git(repo, "merge", "--no-ff", "--no-commit", "-q", "--allow-unrelated-histories", "other")
        apply_files(box, repo, extra)
        box.commit(repo, "Merge")
        case(f"no merge base ({name})", repo)


def _later(box, case) -> None:
    """Build merges whose file changed or went after them, or that only a fetched branch holds. Takes the sandbox and
    the recorder."""
    changed = merge_sides(box, "changed-later", {"app.js": "const a = 1;\n"}, {"f.js": "f\n"}, {}, {"app.js": "const a = 1;\nconst s = 2;\n"})
    box.write(changed, "app.js", "const a = 1;\nconst s = 2;\nconst extra = 3;\n")
    box.commit(changed, "later edit")
    case("changed after the merge", changed)
    gone = merge_sides(box, "gone-later", {}, {"f.js": "f\n"}, {}, {"evil.txt": "x\n"})
    box.git(gone, "rm", "-q", "evil.txt")
    box.commit(gone, "remove")
    box.git(gone, "tag", "v1")
    box.git(gone, "symbolic-ref", "refs/heads/alias", "refs/heads/main")
    case("removed after the merge", gone)
    remote = merge_sides(box, "remote-only", {}, {"f.js": "f\n"}, {}, {"evil.txt": "x\n"})
    box.git(remote, "update-ref", "refs/remotes/origin/main", box.rev(remote))
    box.git(remote, "reset", "-q", "--hard", "HEAD~1")
    box.write(remote, "a.txt", "dirty\n")
    box.git(remote, "stash", "-q")
    case("merge only on a fetched branch, and a stash", remote)


def _reads_that_fail(box, case) -> None:
    """Build histories git cannot read in full, and bare ones. Takes the sandbox and the recorder."""
    missing = merge_sides(box, "missing-blob", {"app.js": "const a = 1;\n"}, {"f.js": "f\n"}, {}, {"app.js": "const a = 1;\nconst b = 2;\n"})
    blob = box.git(missing, "rev-parse", "HEAD:app.js").strip()
    (missing / ".git" / "objects" / blob[:2] / blob[2:]).unlink()
    case("a blob git cannot read", missing)
    case("a merge that does not exist", missing, merge_scope=["0" * 40])
    case("no merges named", missing, merge_scope=[])
    unlisted = merge_sides(box, "unlisted", {}, {"f.js": "f\n"}, {}, {"evil.txt": "x\n"})
    (unlisted / ".git" / "refs" / "heads" / "broken").write_text("a" * 40 + "\n")
    case("merges git cannot list", unlisted)
    repo, merges = merge_branches(box, "bare-source", ["one"], forged_first=True)
    bare = box.root / "bare.git"
    box.git(repo, "clone", "-q", "--bare", str(repo), str(bare))
    case("a bare repository", bare)
    case("a bare repository with its merges named", bare, merge_scope=merges)


def _caps(box, case) -> None:
    """Build histories with more merges than a low cap. Takes the sandbox and the recorder."""
    repo, merges = merge_branches(box, "capped", ["one", "two", "three"])
    case("merges past the cap", repo, limits={"most_merges_checked": 2})
    case("merges within the cap", repo, limits={"most_merges_checked": 3})
    case("named merges past the cap", repo, limits={"most_merges_checked": 1}, merge_scope=merges[:2])
    forged, _ = merge_branches(box, "forged", ["forged", "later"], forged_first=True)
    case("a forged merge within the cap", forged, limits={"most_merges_checked": 2})
    case("a forged merge past the cap", forged, limits={"most_merges_checked": 1})
