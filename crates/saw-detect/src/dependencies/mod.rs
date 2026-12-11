//! Reads what a dependency audit needs: the advisory database, what a project depends on, the
//! order of the versions it names, and the packages installed in it.
//!
//! The installed-package reading follows POSIX path rules, as main does on Unix, and is built on Unix.

pub mod advisories;
pub mod ecosystems;
#[cfg(unix)]
pub mod installed;
pub mod purl;
pub mod remediation;
pub mod resolvers;
pub mod text;
pub mod versions;
