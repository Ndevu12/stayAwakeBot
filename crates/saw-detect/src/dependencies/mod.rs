//! Reads what a dependency audit needs: the advisory database, what a project depends on, the
//! order of the versions it names, and the packages installed in it.

pub mod advisories;
pub mod ecosystems;
pub mod installed;
pub mod purl;
pub mod remediation;
pub mod resolvers;
pub mod text;
pub mod versions;
