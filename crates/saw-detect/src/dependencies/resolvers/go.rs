//! Reads the modules a Go project's `go.sum` and `go.mod` pin.

use std::sync::LazyLock;

use saw_utils::characters::{is_digit, is_space};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::patterns::{Pattern, PatternError};

use crate::lines::split_lines;
use crate::tool_names::is_named;
use crate::matchers::Target;

use super::reading::{LockfileError, LockfileReader, Pinned, read_each};
use super::{Declared, ResolveError, Resolved, Resolver};

static REQUIRED_MODULE: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"^(?P<module>[^\s]+)\s+(?P<version>v[^\s/]+)"));

/// The Go reader: `go.sum` and `go.mod`.
pub struct GoResolver;

impl Resolver for GoResolver {
    fn ecosystem(&self) -> &'static str {
        "golang"
    }

    fn label(&self) -> &'static str {
        "Go"
    }

    fn manifests(&self) -> &'static [&'static str] {
        &["go.mod"]
    }

    fn is_lockfile(&self, _folder: &str, base: &str) -> bool {
        is_named(base, "go.sum")
    }

    fn declared(&self, _base: &str, _text: &str) -> Result<Declared, LockfileError> {
        Ok(Declared::packages(Vec::new()))
    }

    fn resolve(&self, target: &dyn Target) -> Result<Resolved, ResolveError> {
        read_each(target, self.ecosystem(), &|_, base| {
            if is_named(base, "go.sum") {
                Some(go_sum_modules as LockfileReader)
            } else {
                is_named(base, "go.mod").then_some(go_mod_modules as LockfileReader)
            }
        })
    }
}

/// Write a module version as OSV writes it: the `/go.mod` suffix cut and a `v` before a digit
/// dropped. Takes the version. Returns it.
fn osv_version(version: &str) -> SurrogateText {
    let version = version.split('/').next().unwrap_or_default();
    let mut chars = version.chars();
    let bare = if chars.next() == Some('v') && chars.next().is_some_and(is_digit) { &version[1..] } else { version };
    SurrogateText::Text(bare.to_string())
}

/// Read the module and version of each `go.sum` line. Takes the file's text. Returns them.
fn go_sum_modules(text: &str) -> Result<Vec<Pinned>, LockfileError> {
    let mut pinned = Vec::new();
    for line in split_lines(text) {
        let mut words = line.split(is_space).filter(|word| !word.is_empty());
        if let (Some(module), Some(version)) = (words.next(), words.next())
            && version.starts_with('v')
        {
            pinned.push((SurrogateText::Text(module.to_string()), osv_version(version)));
        }
    }
    Ok(pinned)
}

/// Read the module and version of each `require` directive of a `go.mod`, one by one or in a
/// block. Takes the file's text. Returns them, or why a search stopped.
fn go_mod_modules(text: &str) -> Result<Vec<Pinned>, LockfileError> {
    let pattern = REQUIRED_MODULE.as_ref().map_err(Clone::clone)?;
    let mut pinned = Vec::new();
    let mut in_block = false;
    for raw in split_lines(text) {
        let line = raw.split("//").next().unwrap_or_default().trim_matches(is_space);
        if line.is_empty() {
            continue;
        }
        if line.starts_with("require (") {
            in_block = true;
            continue;
        }
        let directive = if in_block {
            if line == ")" {
                in_block = false;
                continue;
            }
            Some(line)
        } else {
            line.strip_prefix("require ").map(|rest| rest.trim_matches(is_space))
        };
        let Some(directive) = directive else { continue };
        if let Some(found) = pattern.match_at(directive, 0)? {
            let (module, version) = (found.group(1).unwrap_or_default(), found.group(2).unwrap_or_default());
            pinned.push((SurrogateText::Text(module.to_string()), osv_version(version)));
        }
    }
    Ok(pinned)
}
