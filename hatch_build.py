"""Build hook: compile the Rust `saw`, `saw-git-standin` and `saw-mcp` and install them as scripts,
with `saw` installed a second time as `stayawake`.

Raises when cargo is missing or the build fails: the wheel's `saw` command is the Rust program.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import sysconfig
from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface

PROGRAMS = ("saw", "saw-git-standin", "saw-mcp")
# A second name for `saw`, for a machine where another program is already called `saw`.
SAW_ALSO_NAMED = "stayawake"


class CustomBuildHook(BuildHookInterface):
    PLUGIN_NAME = "custom"

    def initialize(self, version: str, build_data: dict) -> None:
        """Build the programs and add each to the wheel's scripts, tagging the wheel for this platform."""
        if self.target_name != "wheel":
            return
        # SAW_WHEEL_TARGET names the Rust target to cross-compile for, SAW_WHEEL_PLATFORM_TAG the
        # wheel platform to tag it with. Both unset = native.
        cross_target = os.environ.get("SAW_WHEEL_TARGET") or ""
        release_folder = self._build(self.metadata.version, cross_target)
        windows = "windows" in cross_target if cross_target else sys.platform == "win32"
        suffix = ".exe" if windows else ""
        scripts = build_data.setdefault("shared_scripts", {})
        for name in PROGRAMS:
            built = release_folder / f"{name}{suffix}"
            if not built.is_file():
                raise RuntimeError(f"stayawake build: cargo finished but {built} is missing; "
                                   "the wheel would have no saw command.")
            scripts[str(built)] = f"{name}{suffix}"
        also_named = release_folder / f"{SAW_ALSO_NAMED}{suffix}"
        shutil.copy2(release_folder / f"saw{suffix}", also_named)
        scripts[str(also_named)] = also_named.name
        platform = os.environ.get("SAW_WHEEL_PLATFORM_TAG") or sysconfig.get_platform()
        build_data["pure_python"] = False
        build_data["tag"] = f"py3-none-{platform.replace('-', '_').replace('.', '_')}"

    def _build(self, release: str, cross_target: str) -> Path:
        """Build the programs in release mode, naming the release they belong to. Returns the folder
        cargo wrote them to."""
        if shutil.which("cargo") is None:
            raise RuntimeError("stayawake build: cargo was not found. Install Rust (https://rustup.rs) "
                               "to build saw; the wheel's saw command is the Rust program.")
        command = ["cargo", "build", "--release", "-p", "saw-cli"]
        if cross_target:
            command += ["--target", cross_target]
        for name in PROGRAMS:
            command += ["--bin", name]
        try:
            subprocess.run(command, check=True, cwd=self.root, env={**os.environ, "SAW_RELEASE": release})
        except (OSError, subprocess.CalledProcessError) as exc:
            raise RuntimeError(f"stayawake build: the Rust build of saw failed ({exc}).") from exc
        target_folder = Path(self.root) / (os.environ.get("CARGO_TARGET_DIR") or "target")
        return target_folder / cross_target / "release" if cross_target else target_folder / "release"
