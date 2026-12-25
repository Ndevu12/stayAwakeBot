//! The lockfile readers: one per ecosystem, each turning a project's manifests and lockfiles into
//! the packages they pin, registered in the order main runs them.

mod cargo;
mod composer;
mod declared;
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
pub use declared::Declared;
pub use go::GoResolver;
pub use maven::MavenResolver;
pub use npm::{BundledPackages, NpmResolver};
pub use nuget::NuGetResolver;
pub use pubspec::PubResolver;
pub use pypi::{PyPiResolver, normalized_pypi_name};
pub use reading::{LockfileError, LockfileReader, MAX_LOCKFILE_BYTES, Pinned, ResolveError, Resolved, read_whole};
pub use rubygems::RubyGemsResolver;
pub(crate) use unaudited::split;
pub use unaudited::{UnauditedManifest, is_a_lockfile, is_covered_by, unaudited_manifests};

use crate::matchers::{FilePath, Target};

/// One ecosystem's reader of the manifests and lockfiles in a scanned folder.
pub trait Resolver {
    /// Return the package type of the packages it reads. Returns it.
    fn ecosystem(&self) -> &'static str;

    /// Return the name a coverage note gives the ecosystem's projects. Returns it.
    fn label(&self) -> &'static str;

    /// List the names of the files a project of the ecosystem asks for packages in, as shell patterns.
    fn manifests(&self) -> &'static [&'static str];

    /// Tell whether a file, by its folder and name, is a lockfile of the ecosystem.
    fn is_lockfile(&self, folder: &str, base: &str) -> bool;

    /// Tell whether the versions a file gives also hold for the manifests in the folders below it.
    fn gives_versions_below(&self, folder: &str, base: &str) -> bool {
        self.is_lockfile(folder, base)
    }

    /// Read what a manifest asks for from its name and text.
    fn declared(&self, _base: &str, _text: &str) -> Result<Declared, LockfileError> {
        Ok(Declared::default())
    }

    /// Say what to do about a manifest that gives no exact version.
    fn how_to_give_versions(&self, _base: &str) -> &'static str {
        "Commit a lockfile"
    }

    /// Read the packages a folder's manifests and lockfiles pin, and name the lockfiles that did not parse.
    fn resolve(&self, target: &dyn Target) -> Result<Resolved, ResolveError>;

    /// List the packages each lockfile says a locked package ships inside its own tarball. Takes
    /// the folder. Returns, per lockfile in file order, its path and the packages it names, none
    /// for an ecosystem whose lockfiles name none, or the error main raises reading one.
    fn bundled(&self, _target: &dyn Target) -> Result<Vec<(FilePath, BundledPackages)>, ResolveError> {
        Ok(Vec::new())
    }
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
