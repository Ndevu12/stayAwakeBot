#!/usr/bin/env python3
"""Autorun PROVENANCE — approximate "who put this here" without process-level visibility."""
from __future__ import annotations

import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from stayawake.bots.security import hookscript, schedule
from stayawake.utils import pathsafe
from stayawake.utils import onpath

_PROBE_TIMEOUT = 5

_TRUSTED_PREFIXES = (
    "/usr/", "/bin/", "/sbin/", "/opt/homebrew/", "/usr/local/", "/System/", "/Library/Apple/",
    "/nix/store/", "/opt/local/",
)
_UNTRUSTED_ROOTS = ("/tmp/", "/var/tmp/", "/private/tmp/", "/dev/shm/")
_UNTRUSTED_COMPONENTS = ("node_modules", ".npm", ".cache", ".claude", ".npm-global", ".cursor")
_WINDOWS_TRUSTED = ("c:/windows/", "c:/program files/", "c:/program files (x86)/", "%systemroot%/",
                    "%windir%/", "%programfiles%/", "%programfiles(x86)%/", "/systemroot/", "system32/")
_WINDOWS_UNTRUSTED_ROOTS = ("%temp%/", "%tmp%/", "%localappdata%/temp/", "%public%/",
                            "c:/windows/temp/", "c:/users/public/")
_WINDOWS_UNTRUSTED_COMPONENTS = ("appdata/local/temp", "downloads", "$recycle.bin")


@dataclass
class Attribution:
    """What the entry's referenced executable is statically attributable to."""
    exec_class: str
    owner: str | None = None
    signed: bool | None = None

    @property
    def attributed(self) -> bool:
        """Attributed = owned by a package/app, OR running from a trusted path and not proven-unsigned.
        Anything unowned that runs from a scratch/cache path, or that fails signature verification, is
        NOT attributed — the conservative default a foothold cannot escape by simply being unknown."""
        if self.owner:
            return True
        return self.exec_class == "trusted" and self.signed is not False


def _run(argv: list[str]) -> subprocess.CompletedProcess | None:
    try:
        return subprocess.run(onpath.resolved(argv), capture_output=True, text=True, errors="replace",
                              timeout=_PROBE_TIMEOUT, check=False)
    except (OSError, subprocess.SubprocessError):
        return None


def _norm(exec_path: str) -> str:
    return os.path.normpath(os.path.expanduser(exec_path))


def classify_path(exec_path: str) -> str:
    """Grade where a program lives: trusted, untrusted or unknown. Takes the path. Returns the
    class; a Windows path is graded against the Windows folders, a folder any program can write
    to before a trusted one it sits inside."""
    if pathsafe.is_windows_path(exec_path):
        return _classify_windows_path(pathsafe.comparable(exec_path))
    return _classify_path(exec_path)


def _classify_windows_path(low: str) -> str:
    if low.startswith(_WINDOWS_UNTRUSTED_ROOTS) or any(
            f"/{c}/" in low or low.endswith(f"/{c}") for c in _WINDOWS_UNTRUSTED_COMPONENTS):
        return "untrusted"
    if low.startswith(_WINDOWS_TRUSTED):
        return "trusted"
    return "unknown"


def _classify_path(exec_path: str) -> str:
    p = _norm(exec_path)
    if p.startswith(_TRUSTED_PREFIXES):
        return "trusted"
    # inside an app bundle anywhere → trusted (a signed .app ships its own agents)
    if ".app/" in p:
        return "trusted"
    low = p.lower()
    if low.startswith(_UNTRUSTED_ROOTS) or any(f"/{c}/" in low or low.endswith(f"/{c}")
                                               for c in _UNTRUSTED_COMPONENTS):
        return "untrusted"
    return "unknown"


def _package_owner(exec_path: str) -> str | None:
    """The distro package that owns the executable (Linux), or None. dpkg (Debian/Ubuntu) then rpm
    (Fedora/RHEL/SUSE). A path owned by no package is user-/manually-installed (or planted)."""
    r = _run(["dpkg", "-S", exec_path])
    if r and r.returncode == 0 and r.stdout.strip():
        return r.stdout.split(":", 1)[0].strip() or None
    r = _run(["rpm", "-qf", exec_path])
    if r and r.returncode == 0 and "not owned" not in r.stdout.lower() and r.stdout.strip():
        return r.stdout.strip().splitlines()[0]
    return None


_BREW_CELLARS = ("/opt/homebrew/cellar/", "/usr/local/cellar/", "/home/linuxbrew/.linuxbrew/cellar/")


def _homebrew_owner(exec_path: str) -> str | None:
    """The Homebrew formula whose keg the referenced program resolves into. Takes the referenced
    path; returns the formula name, or None when it does not resolve into a keg."""
    resolved = os.path.realpath(_norm(exec_path)).lower()
    for cellar in _BREW_CELLARS:
        if resolved.startswith(cellar):
            return resolved[len(cellar):].split("/", 1)[0] or "homebrew"
    return None


def _codesigned(exec_path: str) -> bool | None:
    """macOS only: True if the executable is signed by an identity Apple vouched for, False if it is
    unsigned OR signed only ad-hoc, None if not-applicable / could-not-check. A False is a real signal
    (nobody accountable stands behind this binary); None never asserts anything."""
    if sys.platform != "darwin":
        return None
    p = _norm(exec_path)
    if not os.path.isfile(p):
        return None
    r = _run(["codesign", "--verify", "-R=anchor apple generic", p])
    if r is None:
        return None
    return r.returncode == 0


def attribute(entry) -> Attribution:
    """Statically attribute one entry's referenced executable. Pure-ish + up to two bounded
    subprocesses; fail-closed to UNKNOWN. This is the unit the caller maps over the THREAD seam."""
    exec_path = entry.exec_path
    if not exec_path:                       # a config that references no executable — nothing to run
        return Attribution(exec_class="unknown")
    exec_class = classify_path(exec_path)
    if entry.location == hookscript.LOCATION and hookscript.is_installed(entry.script):
        return Attribution(exec_class=exec_class, owner="saw")
    if exec_class != "untrusted" and schedule.is_ours(entry.path):
        return Attribution(exec_class=exec_class, owner="saw")
    owner = _homebrew_owner(exec_path) or _package_owner(exec_path)
    signed = _codesigned(exec_path)
    return Attribution(exec_class=exec_class, owner=owner, signed=signed)
