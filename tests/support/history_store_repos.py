"""Builds the repositories the history-store differential asks main and the rebuild about: refs, tags at a
blob and a tree, symlinks, stashes, a linked checkout's own refs, gitlinks, missing objects, odd tree modes and
names, and Git LFS pointers with their objects."""
import hashlib
import os
import subprocess
from pathlib import Path

ODD_MODES = (b"100644", b"100664", b"+100644", b"0o100644", b"1_00644", b"\t100644", b"-100000", b"777777",
             b"1__0644", b"_100644", b"100644_", b"0o_100644", b"12x")


def stored(case, repo: Path, data: bytes, kind: str = "blob") -> str:
    """Store bytes unchanged in an object of a given type. Takes the test, the repo, the bytes and the type. Returns
    its id."""
    done = subprocess.run(["git", "-C", str(case.owned(repo)), "hash-object", "-w", "--literally", "-t", kind, "--stdin"],
                          input=data, capture_output=True, check=True, timeout=120)
    return done.stdout.decode().strip()


def raw_tree(entries: list[tuple[bytes, bytes, str]]) -> bytes:
    """Write a tree object's body. Takes each entry's mode, name and id. Returns the body."""
    return b"".join(mode + b" " + name + b"\0" + bytes.fromhex(oid) for mode, name, oid in entries)


def pinned(case, repo: Path, tree: str, ref: str, message: str = "pinned") -> str:
    """Commit a tree on a ref. Takes the test, the repo, the tree, the ref and the message. Returns the commit."""
    commit = case.git(repo, "commit-tree", tree, "-m", message).strip()
    case.git(repo, "update-ref", ref, commit)
    return commit


def relink(repo: Path, rel: str, target: str) -> None:
    """Point a symlink at a target, replacing what is there. Takes the repo, the link's path and the target."""
    link = repo / rel
    if link.is_symlink() or link.exists():
        link.unlink()
    os.symlink(target, link)


def history_repo(case) -> Path:
    """Build a repository with branches, tags at a commit, a blob and a tree, a symlink that changes target, two
    stash entries and a linked checkout holding its own refs and an ORIG_HEAD."""
    repo = case.new_repo("history")
    case.write(repo, "README.md", "one\n")
    case.write(repo, "src/app/core/a.js", "export const a = 1;\n")
    relink(repo, "link", "README.md")
    first = case.commit(repo, "init")
    case.write(repo, "src/app/core/a.js", "export const a = 2;\n")
    relink(repo, "link", "src/app/core/a.js")
    case.commit(repo, "second")
    case.git(repo, "checkout", "-q", "-b", "side")
    case.write(repo, "only-on-side.js", "side\n")
    relink(repo, "link", "only-on-side.js")
    case.commit(repo, "side")
    case.git(repo, "tag", "-a", "-m", "annotated", "v1")
    case.git(repo, "checkout", "-q", "main")
    case.git(repo, "tag", "a-blob", f"{first}:README.md")
    case.git(repo, "tag", "a-tree", f"{first}^{{tree}}")
    case.git(repo, "tag", "-a", "-m", "a blob", "annotated-blob", f"{first}:src/app/core/a.js")
    case.write(repo, ".gitignore", "kept by the older stash entry\n")
    case.git(repo, "stash", "push", "-qu", "-m", "older")
    case.write(repo, "README.md", "draft\n")
    case.git(repo, "stash", "push", "-q", "-m", "newer")
    other = case.root / "history-other"
    case.git(repo, "worktree", "add", "-q", str(other), "-b", "wt")
    case.git(other, "checkout", "-q", "--detach")
    case.write(other, "drafts/a/b/note.txt", "draft\n")
    case.commit(other, "drafts")
    case.git(other, "update-ref", "refs/bisect/bad", "HEAD")
    case.git(other, "tag", "-a", "-m", "kept", "kept")
    case.git(other, "update-ref", "refs/worktree/kept", case.rev(other, "refs/tags/kept"))
    case.git(other, "tag", "-d", "kept")
    case.git(other, "checkout", "-q", "wt")
    case.write(other, "reset-away.txt", "reset away\n")
    case.commit(other, "reset away")
    case.git(other, "reset", "-q", "--hard", "HEAD~1")
    return repo


def gitlink_repo(case, name: str, held: bool) -> Path:
    """Build a repository whose history stores a gitlink. Takes the test, the name and whether the gitlink names
    a commit the repository holds."""
    repo = case.new_repo(name)
    case.write(repo, "a.txt", "a\n")
    first = case.commit(repo, "a")
    case.git(repo, "update-index", "--add", "--cacheinfo", f"160000,{first if held else '1' * 40},vendored")
    case.git(repo, "commit", "-qm", "a gitlink")
    return repo


def missing_object_repo(case, name: str, rel: str) -> Path:
    """Build a repository missing one loose object. Takes the test, the name and the path whose object to delete."""
    repo = case.new_repo(name)
    case.write(repo, "a.txt", "a\n")
    case.write(repo, "dir/b.txt", "b\n")
    case.commit(repo, "two files")
    oid = case.rev(repo, f"HEAD:{rel}")
    (repo / ".git" / "objects" / oid[:2] / oid[2:]).unlink()
    return repo


def deep_repo(case, name: str = "deep") -> Path:
    """Build a repository whose history holds several commits of nested folders."""
    repo = case.new_repo(name)
    for n in range(4):
        case.write(repo, f"src/app/core/f{n}.js", f"{n}\n")
        case.write(repo, f"lib/util/g{n}.txt", f"{n}\n")
        case.commit(repo, f"c{n}")
    return repo


def odd_tree_repo(case) -> Path:
    """Build a repository whose history holds a tree with odd modes and a name that is not UTF-8."""
    repo = case.new_repo("odd-trees")
    blob = stored(case, repo, b"content\n")
    link = stored(case, repo, b"target\0ignored")
    inner = stored(case, repo, raw_tree([(b"100644", b"inner.txt", blob)]), "tree")
    entries = [(mode, b"m%d" % at, blob) for at, mode in enumerate(ODD_MODES)]
    entries += [(b"40000", b"dir", inner), (b"120000", b"link", link), (b"100644", b"caf\xe9.txt", blob)]
    pinned(case, repo, stored(case, repo, raw_tree(entries), "tree"), "refs/heads/main")
    return repo


def lfs_object(case, repo: Path, content: bytes) -> tuple[bytes, Path]:
    """Keep a Git LFS object in a repository's store. Takes the test, the repo and the object's bytes. Returns
    the pointer naming it and the object's path."""
    oid = hashlib.sha256(content).hexdigest()
    path = case.owned(repo / ".git" / "lfs" / "objects" / oid[:2] / oid[2:4] / oid)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return pointer_bytes(oid, len(content)), path


def pointer_bytes(oid: str, size: int) -> bytes:
    """Write a Git LFS pointer. Takes the object's id and size. Returns the pointer."""
    return f"version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize {size}\n".encode()
