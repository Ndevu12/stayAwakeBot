//! Reads the packages a Dart or Flutter project's `pubspec.lock` pins from pub.dev.

use std::sync::LazyLock;

use saw_utils::characters::is_space;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::patterns::{Pattern, PatternError};

use crate::lines::split_lines;
use crate::tool_names::is_named;
use crate::matchers::Target;

use super::reading::{LockfileError, LockfileReader, Pinned, read_each};
use super::{ResolveError, Resolved, Resolver};

static PACKAGE_LINE: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"^ {2}(?P<name>[A-Za-z0-9_][A-Za-z0-9_.-]*):[ \t]*$"));
static FIELD_LINE: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"^ {4}(?P<key>source|version):[ \t]+(?P<val>.+)$"));

/// The Dart and Flutter reader: `pubspec.lock`.
pub struct PubResolver;

impl Resolver for PubResolver {
    fn ecosystem(&self) -> &'static str {
        "pub"
    }

    fn label(&self) -> &'static str {
        "Dart/Flutter"
    }

    fn manifests(&self) -> &'static [&'static str] {
        &["pubspec.yaml"]
    }

    fn is_lockfile(&self, _folder: &str, base: &str) -> bool {
        is_named(base, "pubspec.lock")
    }

    fn resolve(&self, target: &dyn Target) -> Result<Resolved, ResolveError> {
        read_each(target, self.ecosystem(), &|_, base| is_named(base, "pubspec.lock").then_some(pubspec_lock_packages as LockfileReader))
    }
}

/// One package entry of a `pubspec.lock` as it is read.
#[derive(Default)]
struct Entry<'t> {
    name: Option<&'t str>,
    source: Option<String>,
    version: Option<String>,
}

impl Entry<'_> {
    /// Keep the entry when it is a hosted package with a version. Takes the list it goes in.
    fn flush(&self, pinned: &mut Vec<Pinned>) {
        if let (Some(name), Some("hosted"), Some(version)) = (self.name, self.source.as_deref(), self.version.as_deref())
            && !name.is_empty()
            && !version.is_empty()
        {
            pinned.push((SurrogateText::Text(name.to_string()), SurrogateText::Text(version.to_string())));
        }
    }
}

/// Read each hosted package under `packages:` with its version. Takes the lockfile's text. Returns
/// the packages, or why a search stopped.
fn pubspec_lock_packages(text: &str) -> Result<Vec<Pinned>, LockfileError> {
    let (package_line, field_line) = (PACKAGE_LINE.as_ref().map_err(Clone::clone)?, FIELD_LINE.as_ref().map_err(Clone::clone)?);
    let mut pinned = Vec::new();
    let mut entry = Entry::default();
    let mut in_packages = false;
    for line in split_lines(text) {
        let stripped = line.trim_matches(is_space);
        if stripped.is_empty() || line.trim_start_matches(is_space).starts_with('#') {
            continue;
        }
        if !line.starts_with(is_space) {
            entry.flush(&mut pinned);
            entry = Entry::default();
            in_packages = stripped == "packages:";
            continue;
        }
        if !in_packages {
            continue;
        }
        if let Some(found) = package_line.match_at(line, 0)? {
            entry.flush(&mut pinned);
            entry = Entry { name: found.group_span(1).map(|(start, end)| &line[start..end]), source: None, version: None };
            continue;
        }
        if let Some(found) = field_line.match_at(line, 0)?
            && entry.name.is_some()
        {
            let value = found.group(2).unwrap_or_default().trim_matches(is_space).trim_matches('"').to_string();
            if found.group(1) == Some("source") {
                entry.source = Some(value);
            } else {
                entry.version = Some(value);
            }
        }
    }
    entry.flush(&mut pinned);
    Ok(pinned)
}
