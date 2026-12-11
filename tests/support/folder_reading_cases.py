"""Builds the folders the engine's folder reading is compared with main's on."""
import os
import sys
from pathlib import Path

SMALL_LIMIT = 4096
TEXT = "const a = 1;\nconsole.log(a);\n"
LONG_SOURCE = "".join(f"line {number} {'x' * (number % 41)}\n" for number in range(900))
BINARY_WITH_TEXT = (b"\x00\x01\x02" + b"readable text run number one\n" + b"\xff" * 300
                    + b"second readable run of text here" + b"\x00" * 50 + b"A" * 15 + b"\x01" + b"B" * 16 + b"\x02") * 40


def permissions_hold() -> bool:
    """Tell whether removing a permission stops this process reading. Returns False for the superuser."""
    return hasattr(os, "geteuid") and os.geteuid() != 0


def names_need_not_be_text() -> bool:
    """Tell whether this system lets a file name hold bytes that are not UTF-8. Returns the answer."""
    return sys.platform.startswith("linux")


def write(root: Path, name: str, content: bytes | str = TEXT) -> Path:
    """Write a file under a folder. Takes the folder, the file's name and its content. Returns its path."""
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, str):
        content = content.encode()
    path.write_bytes(content)
    return path


def build_tree(work: Path) -> Path:
    """Lay out one folder holding every case. Takes the work folder. Returns the folder's root."""
    root = work / "tree"
    for name in ("a.js", "z.txt", "sub/b.py", "sub/deeper/c.md", "node_modules/x.js", "keep/node_modules/y.js",
                 "dist/out.js", "other/e.js", "café/d.md"):
        write(root, name)
    write(root, "nul.js", b"const a\x00 = 1;\n")
    write(root, "nul.png", b"\x89PNG\x00\x00binary")
    write(root, "bad.js", b"const s = '\xff\xfe';\n")
    write(root, "empty.txt", b"")
    write(root, "big.js", LONG_SOURCE)
    write(root, "big.txt", LONG_SOURCE.replace("line", "word"))
    write(root, "big.bin", BINARY_WITH_TEXT)
    os.symlink(root / "other", root / "linked-folder")
    os.symlink(root / "a.js", root / "linked.js")
    os.symlink(root / "missing.js", root / "dangling.js")
    os.symlink("loop.js", root / "loop.js")
    secret = write(work, "outside/.ssh/id_rsa", "PRIVATE KEY MATERIAL\n")
    os.symlink(secret, root / "keys.js")
    if hasattr(os, "mkfifo"):
        os.mkfifo(root / "pipe.js")
    if permissions_hold():
        write(root, "locked/inside.js").parent.chmod(0)
        write(root, "unreadable.js").chmod(0)
        write(root, "unenterable/f.js")
        (root / "unenterable/sub").mkdir()
        (root / "unenterable").chmod(0o444)
    return root


def release(root: Path) -> None:
    """Give back the permissions the tree took away. Takes the tree's root."""
    for name in ("locked", "unenterable"):
        if (root / name).exists():
            (root / name).chmod(0o755)


def shown(name: str) -> str:
    """Replace each escaped byte of a name with U+FFFD. Takes the name. Returns the result."""
    return "".join("\ufffd" if 0xDC80 <= ord(character) <= 0xDCFF else character for character in name)


def sent(name: str) -> str | dict:
    """Encode a name for the probe. Takes the name. Returns it, or its bytes in hex when not text."""
    return name if name == shown(name) else {"bytes": os.fsencode(name).hex()}


def every_read(files: list[str]) -> list[list]:
    """List the reads to compare for a listing. Takes the files listed. Returns each read."""
    reads: list[list] = []
    for name in files + ["missing.js", "linked-folder"]:
        reads += [["bytes", name, None], ["bytes", name, 7], ["text", name], ["windows", name]]
    return reads
