"""Repositories whose merges name files that are not UTF-8: names main reads with every such byte kept when it lists
a tree, and with each such byte replaced when it lists what a merge changed."""
from __future__ import annotations

from tests.support.git_history_payload_cases import MARKERS
from tests.support.git_history_repos import merge_sides, start_repo

FE, FF = chr(0xDCFE), chr(0xDCFF)
"""The bytes FE and FF, as main holds a name it read with surrogateescape."""


def _unrelated(box, name: str, other: dict, merged: dict) -> object:
    """Build a merge of two histories with no merge base. Takes the sandbox, the name, the files of the second
    history and what the merge records on top. Returns the repository."""
    repo = start_repo(box, name, {"a.txt": "a\n"})
    box.git(repo, "checkout", "-q", "--orphan", "other")
    box.git(repo, "rm", "-q", "-rf", ".")
    for rel, text in other.items():
        box.write(repo, rel, text)
    box.commit(repo, "root two")
    box.git(repo, "checkout", "-q", "main")
    box.git(repo, "merge", "--no-ff", "--no-commit", "-q", "--allow-unrelated-histories", "other")
    for rel, text in merged.items():
        box.write(repo, rel, text)
    box.commit(repo, "Merge")
    return repo


def name_cases(box, case) -> None:
    """Build every case of names that are not UTF-8. Takes the sandbox and the function that records a case."""
    case("two names a merge wrote that differ in one byte that is not UTF-8",
         merge_sides(box, "names-born", {}, {"b.txt": "b\n"}, {}, {f"dup{FE}.txt": "one\n", f"dup{FF}.txt": "two\n"}))
    for held, other, shown in ((FE, FF, "FE"), (FF, FE, "FF")):
        parent_files = {f"w{held}/.gitignore": MARKERS, f"w{other}/.gitignore": "x\n"}
        case(f"markers an unrelated parent wrote under a name that is not UTF-8 ({shown})",
             _unrelated(box, f"names-unrelated-{shown}", parent_files, {"tools/.gitignore": MARKERS}))
    case("markers a side wrote under a name that is not UTF-8, with a merge base",
         merge_sides(box, "names-side", {"b.txt": "b\n"}, {f"w{FE}/.gitignore": MARKERS, f"w{FF}/.gitignore": "x\n"}, {},
                     {"tools/.gitignore": MARKERS}))
    case("a hand edit under a folder that is not UTF-8",
         merge_sides(box, "names-folder", {f"d{FE}/app.js": "const a = 1;\n", f"d{FF}/app.js": "const a = 1;\n"}, {"f.js": "f\n"}, {},
                     {f"d{FE}/app.js": "const a = 1;\nconst stolen = readSecrets();\n"}))
