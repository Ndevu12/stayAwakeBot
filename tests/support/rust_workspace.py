"""Reads the Rust workspace's manifests, and copies them for tests that break a rule on purpose."""

import shutil
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
_DEPENDENCY_SECTIONS = ("dependencies", "dev-dependencies", "build-dependencies")


def load_toml(path: Path) -> dict:
    """Read a TOML file. Takes its path. Returns its tables."""
    with path.open("rb") as handle:
        return tomllib.load(handle)


def workspace_table(root: Path) -> dict:
    """Return the workspace table of the root manifest. Takes the repository root."""
    return load_toml(root / "Cargo.toml")["workspace"]


def member_manifests(root: Path) -> dict[str, Path]:
    """Return each workspace member's package name with its manifest. Takes the repository root."""
    members = {}
    for pattern in workspace_table(root).get("members", []):
        for manifest in sorted(root.glob(f"{pattern}/Cargo.toml")):
            members[load_toml(manifest)["package"]["name"]] = manifest
    return members


def separate_manifests(root: Path) -> dict[str, Path]:
    """Return each crate built outside the workspace with its manifest. Takes the repository root."""
    found = {}
    for folder in workspace_table(root).get("exclude", []):
        manifest = root / folder / "Cargo.toml"
        found[load_toml(manifest)["package"]["name"]] = manifest
    return found


def _dependency_tables(manifest: dict) -> list[dict]:
    tables = [manifest.get(section, {}) for section in _DEPENDENCY_SECTIONS]
    for target in manifest.get("target", {}).values():
        tables += [target.get(section, {}) for section in _DEPENDENCY_SECTIONS]
    return tables


def declared_dependencies(root: Path, manifest: dict) -> list[tuple[str, dict]]:
    """Return each (crate name, spec) a manifest declares, with inherited specs filled in. Takes the
    repository root and the manifest's tables."""
    shared = workspace_table(root).get("dependencies", {})
    declared = []
    for table in _dependency_tables(manifest):
        for key, spec in table.items():
            spec = {"version": spec} if isinstance(spec, str) else dict(spec)
            if spec.pop("workspace", False):
                inherited = shared.get(key, {})
                inherited = {"version": inherited} if isinstance(inherited, str) else inherited
                spec = {**inherited, **spec}
            declared.append((spec.get("package", key), spec))
    return declared


def copy_manifests(destination: Path) -> None:
    """Copy the workspace's manifests, lock files and records. Takes the folder to copy into."""
    for source in [REPO_ROOT / "Cargo.toml", REPO_ROOT / "Cargo.lock",
                   *REPO_ROOT.glob("crates/*.toml"), *REPO_ROOT.glob("crates/*/Cargo.toml"),
                   *(path.parent / name for path in separate_manifests(REPO_ROOT).values()
                     for name in ("Cargo.toml", "Cargo.lock"))]:
        target = destination / source.relative_to(REPO_ROOT)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
