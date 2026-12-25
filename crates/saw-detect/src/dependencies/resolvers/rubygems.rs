//! Reads the gems a Ruby project's `Gemfile.lock` pins.

use std::sync::LazyLock;

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::patterns::{Pattern, PatternError};

use crate::lines::split_lines;
use crate::tool_names::is_named;
use crate::matchers::Target;

use super::reading::{LockfileError, LockfileReader, Pinned, read_each};
use super::{ResolveError, Resolved, Resolver};

static LOCKED_GEM: LazyLock<Result<Pattern, PatternError>> =
    LazyLock::new(|| Pattern::new(r"^ {4}(?P<name>[A-Za-z0-9._-]+) \((?P<version>[0-9][^)]*)\)$"));

/// The Ruby reader: `Gemfile.lock`.
pub struct RubyGemsResolver;

impl Resolver for RubyGemsResolver {
    fn ecosystem(&self) -> &'static str {
        "gem"
    }

    fn label(&self) -> &'static str {
        "Ruby"
    }

    fn manifests(&self) -> &'static [&'static str] {
        &["Gemfile"]
    }

    fn is_lockfile(&self, _folder: &str, base: &str) -> bool {
        is_named(base, "Gemfile.lock")
    }

    fn resolve(&self, target: &dyn Target) -> Result<Resolved, ResolveError> {
        read_each(target, self.ecosystem(), &|_, base| is_named(base, "Gemfile.lock").then_some(gemfile_lock_gems as LockfileReader))
    }
}

/// Read each four-space `name (version)` line of a `Gemfile.lock`, a platform suffix cut from the
/// version. Takes the lockfile's text. Returns the gems, or why a search stopped.
fn gemfile_lock_gems(text: &str) -> Result<Vec<Pinned>, LockfileError> {
    let pattern = LOCKED_GEM.as_ref().map_err(Clone::clone)?;
    let mut pinned = Vec::new();
    for line in split_lines(text) {
        if let Some(found) = pattern.match_at(line, 0)? {
            let version = found.group(2).unwrap_or_default().split('-').next().unwrap_or_default();
            pinned.push((SurrogateText::Text(found.group(1).unwrap_or_default().to_string()), SurrogateText::Text(version.to_string())));
        }
    }
    Ok(pinned)
}
