//! Reads the packages a PHP project's `composer.lock` pins.

use saw_utils::data_value::Value;
use saw_utils::jsonc::load_jsonc;

use crate::tool_names::is_named;
use crate::matchers::Target;

use super::reading::{LockfileError, LockfileReader, Pinned, listed_items, read_each, text_of};
use crate::dependencies::text::without_v_before_digit;
use super::{ResolveError, Resolved, Resolver};

/// The PHP reader: `composer.lock`.
pub struct ComposerResolver;

impl Resolver for ComposerResolver {
    fn ecosystem(&self) -> &'static str {
        "composer"
    }

    fn label(&self) -> &'static str {
        "PHP"
    }

    fn manifests(&self) -> &'static [&'static str] {
        &["composer.json"]
    }

    fn is_lockfile(&self, _folder: &str, base: &str) -> bool {
        is_named(base, "composer.lock")
    }

    fn resolve(&self, target: &dyn Target) -> Result<Resolved, ResolveError> {
        read_each(target, self.ecosystem(), &|_, base| is_named(base, "composer.lock").then_some(composer_lock_packages as LockfileReader))
    }
}

/// Read the packages and development packages a `composer.lock` pins, a leading `v` dropped from
/// each version. Takes the lockfile's text. Returns the packages, or the error main raises.
fn composer_lock_packages(text: &str) -> Result<Vec<Pinned>, LockfileError> {
    let mut pinned = Vec::new();
    let Some(data @ Value::Map(_)) = load_jsonc(text)? else { return Err(LockfileError::NotParsed) };
    for section in ["packages", "packages-dev"] {
        for package in listed_items(data.get(section))? {
            if let (Some(name), Some(version)) = (text_of(package.get("name").as_ref()), text_of(package.get("version").as_ref())) {
                pinned.push((name, without_v_before_digit(&version)));
            }
        }
    }
    Ok(pinned)
}
