//! The lockfile readers: one per ecosystem, each turning a project's manifests and lockfiles into
//! the packages they pin, registered in the order main runs them.

mod cargo;
mod composer;
mod go;
mod lockfiles;
mod maven;
pub mod npm;
mod nuget;
mod pubspec;
pub mod pypi;
mod reading;
mod rubygems;
mod unaudited;

pub use cargo::CargoResolver;
pub use composer::ComposerResolver;
pub use go::GoResolver;
pub use maven::MavenResolver;
pub use npm::NpmResolver;
pub use nuget::NuGetResolver;
pub use pubspec::PubResolver;
pub use pypi::{PyPiResolver, normalized_pypi_name};
pub use reading::{LockfileError, LockfileReader, MAX_LOCKFILE_BYTES, Pinned, ResolveError, read_whole};
pub use rubygems::RubyGemsResolver;
pub use unaudited::unaudited_ecosystems;

use crate::dependencies::purl::ResolvedDependency;
use crate::matchers::Target;

/// One ecosystem's reader of the manifests and lockfiles in a scanned folder.
pub trait Resolver {
    /// Return the package type of the packages it reads. Returns it.
    fn ecosystem(&self) -> &'static str;

    /// Return the name a coverage note gives the ecosystem's projects. Returns it.
    fn label(&self) -> &'static str;

    /// List the file names that mark a project of the ecosystem. Returns the shell patterns.
    fn manifests(&self) -> &'static [&'static str];

    /// Read the packages a folder's manifests and lockfiles pin. Takes the folder. Returns each
    /// package with the file that names it, in file order, or the error main raises reading a file.
    fn resolve(&self, target: &dyn Target) -> Result<Vec<ResolvedDependency>, ResolveError>;
}

/// Every lockfile reader, in the order main runs them.
pub const RESOLVERS: [&dyn Resolver; 9] = [
    &NpmResolver,
    &PyPiResolver,
    &CargoResolver,
    &GoResolver,
    &RubyGemsResolver,
    &ComposerResolver,
    &NuGetResolver,
    &MavenResolver,
    &PubResolver,
];
