#!/usr/bin/env python3
"""npm-ecosystem resolver — package.json + npm/yarn/pnpm lockfiles → `Purl`s."""
from __future__ import annotations

import re
from typing import Iterator

import yaml

from stayawake.bots.security.dependencies.purl import Purl, ResolvedDependency
from stayawake.bots.security.dependencies.resolvers.base import Resolver
from stayawake.bots.security.jsonc import load_jsonc

_MANIFEST = "package.json"
_NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json")
_EXACT_VERSION = re.compile(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?$")
_DECLARED_DEP_FIELDS = ("dependencies", "devDependencies",
                        "optionalDependencies", "peerDependencies")
_MAX_NPM_V1_DEPTH = 100
_PNPM_KEY = re.compile(r"^/?(?P<name>.+?)[@/](?P<version>\d+\.\d+\.\d+[0-9A-Za-z.\-+]*)")


class NpmResolver(Resolver):
    ecosystem = "npm"
    label = "npm"
    manifests = ("package.json",)

    def resolve(self, target) -> Iterator[ResolvedDependency]:
        for rel in target.iter_files():
            base = rel.rsplit("/", 1)[-1]
            if base == _MANIFEST:
                deps = self._manifest_deps(self._read_whole(target, rel))
            elif base in _NPM_LOCKS:
                deps = self._npm_lock_deps(self._read_whole(target, rel))
            elif base == "yarn.lock":
                deps = self._yarn_lock_deps(self._read_whole(target, rel))
            elif base == "pnpm-lock.yaml":
                deps = self._pnpm_lock_deps(self._read_whole(target, rel))
            else:
                continue
            for name, version in deps:
                yield ResolvedDependency(Purl(self.ecosystem, name, version), rel)

    def bundled(self, target) -> Iterator[tuple[str, str, str, frozenset[str]]]:
        """Name the packages each pnpm lockfile says a locked package ships inside its own tarball.
        Takes the target. Yields the lockfile's path, the package's name and version, and the names
        it bundles."""
        for rel in target.iter_files():
            if rel.rsplit("/", 1)[-1] == "pnpm-lock.yaml":
                for (name, version), names in self._pnpm_bundled(self._read_whole(target, rel)).items():
                    yield rel, name, version, names

    # ── package.json — exact-pinned declared deps only (ranges defer to the lockfile) ──
    def _manifest_deps(self, text) -> list[tuple[str, str]]:
        data = load_jsonc(text or "")
        if not isinstance(data, dict):
            return []
        out = []
        for field in _DECLARED_DEP_FIELDS:
            deps = data.get(field)
            if not isinstance(deps, dict):
                continue
            for name, spec in deps.items():
                if isinstance(name, str) and isinstance(spec, str):
                    version = _exact_version(spec)
                    if version:
                        out.append((name, version))
        return out

    # ── npm — package-lock.json / npm-shrinkwrap.json (v2/v3 `packages` + v1 `dependencies`) ──
    def _npm_lock_deps(self, text) -> list[tuple[str, str]]:
        data = load_jsonc(text or "")
        if not isinstance(data, dict):
            return []
        out: list[tuple[str, str]] = []
        packages = data.get("packages")
        if isinstance(packages, dict):
            for path, meta in packages.items():
                if not (isinstance(path, str) and isinstance(meta, dict)):
                    continue
                version = meta.get("version")
                if "node_modules/" not in path or not isinstance(version, str):
                    continue
                name = meta.get("name") or path.rsplit("node_modules/", 1)[-1]
                if isinstance(name, str) and name:
                    out.append((name, version))
        self._walk_npm_v1(data.get("dependencies"), out, 0)   # lockfile v1: nested tree
        return out

    def _walk_npm_v1(self, deps, out, depth) -> None:
        if not isinstance(deps, dict) or depth > _MAX_NPM_V1_DEPTH:
            return
        for name, meta in deps.items():
            if not (isinstance(name, str) and isinstance(meta, dict)):
                continue
            version = meta.get("version")
            if isinstance(version, str):
                out.append((name, version))
            self._walk_npm_v1(meta.get("dependencies"), out, depth + 1)

    # ── yarn.lock — classic (`version "x"`) and berry (`version: x`) ──
    def _yarn_lock_deps(self, text) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        names: list[str] = []
        for line in (text or "").splitlines():
            stripped = line.strip()
            if line and not line[0].isspace() and line.rstrip().endswith(":"):
                header = line.rstrip()[:-1]
                names = [_yarn_spec_name(part.strip().strip('"'))
                         for part in header.split(",")]
            elif stripped.startswith("version"):
                m = re.match(r'version:?\s+"?([^"\s]+)"?', stripped)
                if m:
                    for name in names:
                        if name:
                            out.append((_real_name(name), m.group(1)))
        return out

    # ── pnpm-lock.yaml (`packages:` keyed by /name@version(peers) or /name/version_peer) ──
    def _pnpm_lock_deps(self, text) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        for data in _pnpm_documents(text):
            for section in ("packages", "snapshots"):        # v9 splits packages/snapshots
                block = data.get(section)
                if isinstance(block, dict):
                    for key in block:
                        nv = _pnpm_key_name_version(key)
                        if nv:
                            out.append((_real_name(nv[0]), nv[1]))
        return out

    def _pnpm_bundled(self, text) -> dict[tuple[str, str], frozenset[str]]:
        """The names each locked package bundles, by its name and version. Takes the lockfile."""
        out: dict[tuple[str, str], frozenset[str]] = {}
        for data in _pnpm_documents(text):
            block = data.get("packages")
            for key, entry in (block.items() if isinstance(block, dict) else ()):
                nv = _pnpm_key_name_version(key)
                names = entry.get("bundledDependencies") if isinstance(entry, dict) else None
                if nv and isinstance(names, list):
                    held = (_real_name(nv[0]), nv[1])
                    out[held] = out.get(held, frozenset()) | {n for n in names if isinstance(n, str)}
        return out


def _pnpm_documents(text) -> list[dict]:
    """Every document of a pnpm lockfile: pnpm 12 writes one for pnpm itself, then the project's.
    Takes the text. Returns the documents that are mappings, or none when any does not parse."""
    try:
        documents = list(yaml.safe_load_all(text or ""))
    except yaml.YAMLError:
        return []
    return [data for data in documents if isinstance(data, dict)]


def _exact_version(spec: str) -> str | None:
    """An exactly-pinned semver (no range operator) → the version, else None. `^`/`~`/`>`/`<`/`*`/
    `x`/`||`/url/git/`npm:`alias specs are ranges/indirections and are left to the lockfile."""
    s = spec.strip().lstrip("=").strip()
    if s[:1] == "v" and s[1:2].isdigit():          # a `v1.2.3` pin → drop the leading v
        s = s[1:]
    return s if _EXACT_VERSION.match(s) else None


def _real_name(name: str) -> str:
    """Name the package a lockfile entry installs. Takes the entry's name, which an alias writes as
    `alias@npm:package`. Returns the package's own name."""
    at = name.find("@npm:", 1)
    return name[at + len("@npm:"):] if at > 0 else name


def _yarn_spec_name(spec: str) -> str:
    """`name` from a yarn `name@range` / `@scope/name@range` header spec — everything before the
    LAST '@' (a lone leading scope '@' is kept). Handles berry's `name@npm:^1.2.3` too."""
    at = spec.rfind("@")
    return spec[:at] if at > 0 else spec


def _pnpm_key_name_version(key) -> tuple[str, str] | None:
    """(name, version) from a pnpm `packages:`/`snapshots:` key across v5 (`/name/version[_peer]`)
    and v6+/v9 (`/name@version[(peer)]`, leading '/' optional), scoped or not. The version is the
    semver at the first '@'/'/' boundary that precedes a digit; peer suffixes are excluded."""
    if not isinstance(key, str):
        return None
    m = _PNPM_KEY.match(key)
    if not m:
        return None
    return (m.group("name"), m.group("version"))
