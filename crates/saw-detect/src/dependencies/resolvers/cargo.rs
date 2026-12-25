//! Reads the crates a Rust project's `Cargo.lock` pins.

use crate::tool_names::is_named;
use crate::matchers::Target;

use super::lockfiles::toml_packages;
use super::reading::{LockfileReader, read_each};
use super::{ResolveError, Resolved, Resolver};

/// The Rust reader: `Cargo.lock`.
pub struct CargoResolver;

impl Resolver for CargoResolver {
    fn ecosystem(&self) -> &'static str {
        "cargo"
    }

    fn label(&self) -> &'static str {
        "Rust"
    }

    fn manifests(&self) -> &'static [&'static str] {
        &["Cargo.toml"]
    }

    fn is_lockfile(&self, _folder: &str, base: &str) -> bool {
        is_named(base, "Cargo.lock")
    }

    fn resolve(&self, target: &dyn Target) -> Result<Resolved, ResolveError> {
        read_each(target, self.ecosystem(), &|_, base| is_named(base, "Cargo.lock").then_some(toml_packages as LockfileReader))
    }
}
