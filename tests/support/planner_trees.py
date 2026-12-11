"""Folder trees for comparing the engine's planner with main's target resolution: repositories,
nested and bare repositories, `.git` links that lead nowhere, links, hidden and left-out folders,
and a home folder with repositories of its own."""
import os
import subprocess
from pathlib import Path

from tests.support.gitrepo import GitSandbox


def bare_repository(sandbox: GitSandbox, relative: str) -> Path:
    """Make a bare repository. Takes the sandbox and its path under the sandbox root. Returns it."""
    folder = sandbox.owned(sandbox.root / relative)
    folder.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "--bare", str(folder)], check=True, capture_output=True,
                   stdin=subprocess.DEVNULL, timeout=120)
    return folder


def write(path: Path, text: str = "export const ok = 1;\n") -> Path:
    """Write a file, making its folders. Takes the path and the text. Returns the path."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def build_tree(sandbox: GitSandbox) -> Path:
    """Build the tree every planning question is asked about. Takes the sandbox. Returns the tree's
    folder."""
    tree = sandbox.owned(sandbox.root / "tree")
    repository = sandbox.new_repo("tree/a")
    write(repository / "src" / "deep" / "x.js")
    sandbox.new_repo("tree/a/inner")
    sandbox.new_repo("tree/plain/x/y")
    write(tree / "plain" / "notes.txt")
    write(tree / "plain" / "x" / "y" / "f.txt")
    bare_repository(sandbox, "tree/mirror.git")
    nowhere = tree / "vendored" / "pkg" / "sdk-core"
    write(nowhere / ".git", "gitdir: ../../../.git/modules/sdk-core\n")
    write(nowhere / "a.js")
    elsewhere = bare_repository(sandbox, "elsewhere/real.git")
    write(tree / "linked" / ".git", f"gitdir: {elsewhere}\n")
    sandbox.new_repo("tree/node_modules/dep")
    sandbox.new_repo("tree/dist/r")
    (tree / "emptygit" / ".git").mkdir(parents=True)
    write(tree / "partial" / "HEAD", "ref: refs/heads/main\n")
    write(tree / "partial" / "README.md", "hello\n")
    sandbox.new_repo("tree/.hidden/r")
    write(tree / "star*name.js")
    (tree / "head-link" / "objects").mkdir(parents=True)
    (tree / "head-link" / "refs").mkdir()
    os.symlink("refs", tree / "head-link" / "HEAD")
    sandbox.new_repo("tree/head-link/below")
    os.symlink("a", tree / "link-to-a")
    return tree


def build_links(tree: Path, home: Path) -> Path:
    """Add links to a tree: to a file, to a repository, to nothing, into the home folder's keys and
    startup file, and to itself. Takes the tree and the home folder. Returns the folder holding them."""
    links = tree / "plain" / "links"
    links.mkdir(parents=True)
    write(home / ".ssh" / "id_test", "not a key\n")
    write(home / ".bashrc", "true\n")
    os.symlink("../../a/src/deep/x.js", links / "to-file.js")
    os.symlink("../../a", links / "to-repo")
    os.symlink("missing", links / "dangling")
    os.symlink(os.path.relpath(home / ".ssh" / "id_test", links), links / "keys")
    os.symlink(str(home / ".bashrc"), links / "rc")
    os.symlink("loop", links / "loop")
    os.symlink("src/deep/x.js", tree / "a" / "link-in-repo.js")
    return links


def build_home(sandbox: GitSandbox, home: Path) -> None:
    """Give the home folder repositories of its own and a folder with none. Takes the sandbox and the
    home folder."""
    sandbox.new_repo(str((home / "code" / "r1").relative_to(sandbox.root)))
    sandbox.new_repo(str((home / "code" / "r2").relative_to(sandbox.root)))
    write(home / "notes" / "todo.txt", "nothing\n")
