//! Reads the crates a Rust project's `Cargo.lock` pins.

use crate::dependencies::purl::ResolvedDependency;
use crate::matchers::Target;

use super::lockfiles::toml_packages;
use super::reading::{LockfileReader, read_each};
use super::{ResolveError, Resolver};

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

    fn resolve(&self, target: &dyn Target) -> Result<Vec<ResolvedDependency>, ResolveError> {
        read_each(target, self.ecosystem(), &|_, base| (base == "Cargo.lock").then_some(toml_packages as LockfileReader))
    }
}
