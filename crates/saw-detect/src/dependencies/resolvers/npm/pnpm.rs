//! Reads the packages a `pnpm-lock.yaml` locks, keyed `/name/version_peer` (v5) or
//! `/name@version(peer)` (v6 on), and the packages each one bundles.

use std::sync::LazyLock;

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::patterns::{Anchor, Pattern, PatternError};
use saw_utils::yaml::load_all;

use super::super::reading::{LockfileError, Pinned};
use crate::dependencies::text::from_points;
use super::real_name;

static PACKAGE_KEY: LazyLock<Result<Pattern, PatternError>> =
    LazyLock::new(|| Pattern::new(r"^/?(?P<name>.+?)[@/](?P<version>\d+\.\d+\.\d+[0-9A-Za-z.\-+]*)"));

/// The packages a pnpm lockfile's locked packages bundle: each locked package's name and version with
/// the names it bundles, in the order the lockfile first names them.
pub type BundledPackages = Vec<(Pinned, Vec<SurrogateText>)>;

/// Read every document of a pnpm lockfile that is a mapping. Takes the text. Returns them, none when
/// a document does not parse, or the error main's loader raises past its YAML errors.
fn documents(text: &str) -> Result<Vec<Value>, LockfileError> {
    match load_all(text) {
        Ok(documents) => Ok(documents.into_iter().filter(|document| matches!(document, Value::Map(_))).collect()),
        Err(error) if error.is_yaml_error() => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}

/// Read a package's name and version from its key. Takes the key. Returns them, None for a key
/// that names no version, or why the search stopped.
fn key_name_version(key: &Value) -> Result<Option<Pinned>, PatternError> {
    let pattern = PACKAGE_KEY.as_ref().map_err(Clone::clone)?;
    match key {
        Value::Text(key) => Ok(pattern.match_at(key, 0)?.map(|found| {
            let group = |number| SurrogateText::Text(found.group(number).unwrap_or_default().to_string());
            (group(1), group(2))
        })),
        Value::TextWithSurrogates(points) => Ok(pattern.run_code_points(points, 0, Anchor::Match)?.map(|found| {
            let group = |number: usize| found.groups[number - 1].map_or(SurrogateText::Text(String::new()), |(start, end)| from_points(&points[start..end]));
            (group(1), group(2))
        })),
        _ => Ok(None),
    }
}

/// Read each package a pnpm lockfile's `packages` and `snapshots` maps lock. Takes the lockfile's
/// text. Returns the packages, or the error main raises.
pub(super) fn pnpm_lock_packages(text: &str) -> Result<Vec<Pinned>, LockfileError> {
    let mut pinned = Vec::new();
    for data in documents(text)? {
        for section in ["packages", "snapshots"] {
            let Some(Value::Map(block)) = data.get(section) else { continue };
            for (key, _) in block.iter() {
                if let Some((name, version)) = key_name_version(&key)? {
                    pinned.push((real_name(&name), version));
                }
            }
        }
    }
    Ok(pinned)
}

/// Read the names each locked package bundles. Takes the lockfile's text. Returns them, or the
/// error main raises.
pub(super) fn pnpm_bundled(text: &str) -> Result<BundledPackages, LockfileError> {
    let mut bundled: BundledPackages = Vec::new();
    for data in documents(text)? {
        let Some(Value::Map(block)) = data.get("packages") else { continue };
        for (key, entry) in block.iter() {
            let held = key_name_version(&key)?;
            let names = if matches!(entry, Value::Map(_)) { entry.get("bundledDependencies") } else { None };
            let (Some((name, version)), Some(Value::List(names))) = (held, names) else { continue };
            let held = (real_name(&name), version);
            let index = match bundled.iter().position(|(known, _)| *known == held) {
                Some(index) => index,
                None => {
                    bundled.push((held, Vec::new()));
                    bundled.len() - 1
                }
            };
            for name in names.iter().filter_map(|name| name.to_surrogate_text()) {
                if !bundled[index].1.contains(&name) {
                    bundled[index].1.push(name);
                }
            }
        }
    }
    Ok(bundled)
}
