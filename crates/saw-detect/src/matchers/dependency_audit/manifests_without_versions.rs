//! Names the manifests that ask for a package without an exact version, in the scan's notes.

use crate::dependencies::resolvers::{Resolver, UnauditedManifest};
use crate::matchers::Target;

const NAMED_AT_MOST: usize = 20;

/// A manifest without exact versions, and the reader of its ecosystem.
pub(super) struct WithoutVersions {
    pub manifest: UnauditedManifest,
    pub resolver: &'static dyn Resolver,
}

/// Note each manifest with what to do about it, in the order of their paths up to a number, then how many more there are.
pub(super) fn note_without_versions(target: &dyn Target, found: &mut [WithoutVersions]) {
    found.sort_by(|first, second| first.manifest.path.cmp(&second.manifest.path));
    for WithoutVersions { manifest: UnauditedManifest { path, was_read }, resolver } in found.iter().take(NAMED_AT_MOST) {
        let (label, advice) = (resolver.label(), resolver.how_to_give_versions(path.rsplit('/').next().unwrap_or_default()));
        target.record_coverage_note(if *was_read {
            format!("{path} does not give the exact version of every {label} dependency. {advice} so saw can audit them.")
        } else {
            format!("{path} belongs to a {label} project. If it declares dependencies, commit a lockfile so saw can audit them.")
        });
    }
    if let Some(more) = found.len().checked_sub(NAMED_AT_MOST).filter(|more| *more > 0) {
        target.record_coverage_note(format!("{more} more manifest(s) do not give exact versions either. Commit a lockfile for each too."));
    }
}
