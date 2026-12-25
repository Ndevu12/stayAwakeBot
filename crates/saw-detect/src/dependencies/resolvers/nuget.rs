//! Reads the packages a .NET project's `packages.lock.json` pins.

use saw_utils::data_value::Value;
use saw_utils::jsonc::load_jsonc;

use crate::tool_names::is_named;
use crate::matchers::Target;

use super::reading::{LockfileError, LockfileReader, Pinned, read_each, text_of};
use super::{ResolveError, Resolved, Resolver};

/// The .NET reader: `packages.lock.json`.
pub struct NuGetResolver;

impl Resolver for NuGetResolver {
    fn ecosystem(&self) -> &'static str {
        "nuget"
    }

    fn label(&self) -> &'static str {
        ".NET"
    }

    fn manifests(&self) -> &'static [&'static str] {
        &["*.csproj", "*.vbproj", "*.fsproj"]
    }

    fn is_lockfile(&self, _folder: &str, base: &str) -> bool {
        is_named(base, "packages.lock.json")
    }

    fn resolve(&self, target: &dyn Target) -> Result<Resolved, ResolveError> {
        read_each(target, self.ecosystem(), &|_, base| is_named(base, "packages.lock.json").then_some(nuget_lock_packages as LockfileReader))
    }
}

/// Read the resolved version of each package of each target framework. Takes the lockfile's text.
/// Returns the packages, or the error main raises reading the JSON.
fn nuget_lock_packages(text: &str) -> Result<Vec<Pinned>, LockfileError> {
    let mut pinned = Vec::new();
    let Some(data @ Value::Map(_)) = load_jsonc(text)? else { return Err(LockfileError::NotParsed) };
    let Some(Value::Map(frameworks)) = data.get("dependencies") else { return Ok(pinned) };
    for (_, packages) in frameworks.iter() {
        let Value::Map(packages) = packages else { continue };
        for (name, meta) in packages.iter() {
            if let (Some(name), Value::Map(_)) = (name.to_surrogate_text(), &meta)
                && let Some(version) = text_of(meta.get("resolved").as_ref())
            {
                pinned.push((name, version));
            }
        }
    }
    Ok(pinned)
}
