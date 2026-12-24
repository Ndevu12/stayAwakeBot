//! Reads the packages an npm project's `package.json` and its npm, yarn and pnpm lockfiles pin.

mod package_lock;
mod pnpm;
mod yarn;

use std::sync::LazyLock;

use saw_utils::characters::{is_digit, is_space};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::jsonc::load_jsonc;
use saw_utils::patterns::{Pattern, PatternError};

use crate::tool_names::{file_is_named, is_named};
use crate::matchers::{FilePath, Target};

use super::reading::{LockfileError, LockfileReader, Pinned, read_each, read_whole, text_of};
use super::{Declared, ResolveError, Resolved, Resolver};

pub use pnpm::BundledPackages;

const DECLARED_DEPENDENCY_FIELDS: [&str; 4] = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];
const NPM_LOCKS: [&str; 2] = ["package-lock.json", "npm-shrinkwrap.json"];
const ALIAS_MARK: &str = "@npm:";
const ALIAS_SPEC: &str = "npm:";
/// How a spec that names a folder of this machine or of the workspace begins.
const LOCAL_SPECS: [&str; 8] = ["workspace:", "file:", "link:", "portal:", "./", "../", "/", "~/"];

static EXACT_VERSION: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?$"));

/// The npm reader: `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock` and
/// `pnpm-lock.yaml`.
pub struct NpmResolver;

impl Resolver for NpmResolver {
    fn ecosystem(&self) -> &'static str {
        "npm"
    }

    fn label(&self) -> &'static str {
        "npm"
    }

    fn manifests(&self) -> &'static [&'static str] {
        &["package.json"]
    }

    fn is_lockfile(&self, _folder: &str, base: &str) -> bool {
        NPM_LOCKS.iter().chain(&["yarn.lock", "pnpm-lock.yaml"]).any(|lock| is_named(base, lock))
    }

    fn declared(&self, _base: &str, text: &str) -> Result<Declared, LockfileError> {
        declared_without_version(text)
    }

    fn resolve(&self, target: &dyn Target) -> Result<Resolved, ResolveError> {
        read_each(target, self.ecosystem(), &|_, base| match base {
            _ if is_named(base, "package.json") => Some(manifest_pins as LockfileReader),
            _ if NPM_LOCKS.iter().any(|lock| is_named(base, lock)) => Some(package_lock::npm_lock_packages as LockfileReader),
            _ if is_named(base, "yarn.lock") => Some(yarn::yarn_lock_packages as LockfileReader),
            _ if is_named(base, "pnpm-lock.yaml") => Some(pnpm::pnpm_lock_packages as LockfileReader),
            _ => None,
        })
    }

    fn bundled(&self, target: &dyn Target) -> Result<Vec<(FilePath, BundledPackages)>, ResolveError> {
        let mut found = Vec::new();
        for path in target.files() {
            if file_is_named(path.shown(), "pnpm-lock.yaml") {
                match pnpm::pnpm_bundled(&read_whole(target, &path)) {
                    Ok(bundled) => found.push((path, bundled)),
                    Err(LockfileError::NotParsed) => {}
                    Err(error) => return Err(ResolveError::at(&path, error)),
                }
            }
        }
        Ok(found)
    }
}


/// Read the exactly pinned packages a `package.json` declares, ranges left to the lockfile. Takes
/// its text. Returns the pins, or the error main raises reading the JSON.
fn manifest_pins(text: &str) -> Result<Vec<Pinned>, LockfileError> {
    let mut pinned = Vec::new();
    let Some(data @ Value::Map(_)) = load_jsonc(text)? else { return Ok(pinned) };
    for field in DECLARED_DEPENDENCY_FIELDS {
        let Some(Value::Map(declared)) = data.get(field) else { continue };
        for (name, spec) in declared.iter() {
            if let (Some(name), Some(spec)) = (name.to_surrogate_text(), spec.as_text())
                && let Some(version) = exact_version(spec)?
            {
                pinned.push((name, SurrogateText::Text(version)));
            }
        }
    }
    Ok(pinned)
}

/// Read a `package.json`'s own name and the packages it asks for without an exact version, an alias by the package it installs.
fn declared_without_version(text: &str) -> Result<Declared, LockfileError> {
    let Some(data @ Value::Map(_)) = load_jsonc(text)? else { return Ok(Declared::packages(Vec::new())) };
    let mut without_version = Vec::new();
    for field in DECLARED_DEPENDENCY_FIELDS {
        let Some(Value::Map(declared)) = data.get(field) else { continue };
        for (name, spec) in declared.iter() {
            let (Some(name), Some(spec)) = (name.to_surrogate_text(), spec.as_text().map(|spec| spec.trim_matches(is_space))) else { continue };
            if LOCAL_SPECS.iter().any(|local| spec.starts_with(local)) || exact_version(spec)?.is_some() {
                continue;
            }
            without_version.push(spec.strip_prefix(ALIAS_SPEC).map_or(name, aliased_package));
        }
    }
    Ok(Declared { own_name: text_of(data.get("name").as_ref()), without_version: Some(without_version) })
}

/// Name the package an alias's `package@range` installs.
fn aliased_package(alias: &str) -> SurrogateText {
    let at = alias.char_indices().skip(1).find(|(_, character)| *character == '@').map_or(alias.len(), |(at, _)| at);
    SurrogateText::from(&alias[..at])
}

/// Read an exactly pinned semver from a dependency spec, a leading `=` or `v` dropped. Takes the
/// spec. Returns the version, None for a range, a URL or an alias, or why the search stopped.
fn exact_version(spec: &str) -> Result<Option<String>, PatternError> {
    let pattern = EXACT_VERSION.as_ref().map_err(Clone::clone)?;
    let mut version = spec.trim_matches(is_space).trim_start_matches('=').trim_matches(is_space);
    let mut chars = version.chars();
    if chars.next() == Some('v') && chars.next().is_some_and(is_digit) {
        version = &version[1..];
    }
    Ok(pattern.match_at(version, 0)?.map(|_| version.to_string()))
}

/// Name the package a lockfile entry installs, an alias written `alias@npm:package` read as the
/// package. Takes the entry's name. Returns the package's own name.
fn real_name(name: &SurrogateText) -> SurrogateText {
    let points = name.code_points();
    let mark: Vec<u32> = ALIAS_MARK.chars().map(u32::from).collect();
    let found = (1..=points.len().saturating_sub(mark.len())).find(|at| points[*at..].starts_with(&mark));
    match found {
        Some(at) => crate::dependencies::text::from_points(&points[at + mark.len()..]),
        None => name.clone(),
    }
}
