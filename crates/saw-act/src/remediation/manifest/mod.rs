//! Removes a named dependency from the `package.json` files that declare it.

mod edit;
mod files;
mod findings;

pub use edit::drop_from_manifest;
pub use files::{drop_dependencies, manifests, proposed_text};
pub use findings::{DeclaredPackage, declared_malicious, dropping, manifests_cleared};

/// The file name of a manifest saw may rewrite.
pub const MANIFEST: &str = "package.json";

/// The fields of a manifest that declare dependencies.
const DEPENDENCY_FIELDS: [&str; 4] = [
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
];

/// The largest manifest saw rewrites, in bytes.
const MAX_MANIFEST_BYTES: u64 = 2_000_000;
