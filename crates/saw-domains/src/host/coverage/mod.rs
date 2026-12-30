//! Checks that the user-owned persistence locations could actually be read. A run that could
//! not enumerate the surface reports unknown. Changes no detection finding.

pub mod locations;
pub mod storage;

use std::collections::BTreeSet;

use saw_platform::files::presence::{grade, Grade};
use saw_utils::encodings::surrogate_text::{SurrogateText, SurrogateTextBuilder};

use self::locations::{must_verify_locations, CertifiedPlaces, ANCHOR_LABEL};
use super::autorun::surface::listing::unread_text;
use super::models::{persistence_surface_is_enumerable, HygieneIssue, SURFACE_NOT_IMPLEMENTED_ID, WIPER_NOTE};

/// The finding for locations that exist but could not be read.
pub const SURFACE_UNVERIFIED_ID: &str = "persistence-surface-unverified";
/// The finding for a surface every location of which is absent.
pub const SURFACE_NOT_ESTABLISHED_ID: &str = "persistence-surface-not-established";

fn surface_is_absent(graded: &[(&str, SurrogateText, Grade)]) -> bool {
    graded.iter().any(|(label, _, _)| *label == ANCHOR_LABEL) && graded.iter().all(|(_, _, state)| *state == Grade::Absent)
}

/// Report a persistence surface that could not be established: locations that exist but could not
/// be read, or a surface wholly absent with nothing examined, each unknown.
/// Takes the places to certify. Returns the findings.
pub fn check_persistence_coverage(places: &CertifiedPlaces) -> Vec<HygieneIssue> {
    if !persistence_surface_is_enumerable() {
        return vec![HygieneIssue::new(
            SURFACE_NOT_IMPLEMENTED_ID,
            "unknown",
            "Not every start-up place is examined on this platform",
            "Some of the places this platform starts programs from are read, not all of them, so no result covers the rest.",
            format!("Inspect the start-up surface yourself, and do not rotate credentials until you have — {WIPER_NOTE}."),
        )];
    }
    let graded: Vec<(&str, SurrogateText, Grade)> =
        must_verify_locations(places).into_iter().map(|(label, path)| (label, unread_text(&path), grade(&path))).collect();
    let mut issues = Vec::new();
    let unverified: Vec<_> = graded.iter().filter(|(_, _, state)| *state == Grade::Unverified).collect();
    if !unverified.is_empty() {
        let mut detail = SurrogateTextBuilder::default();
        detail.push_str("These persistence locations exist but could not be read, so this host is UNKNOWN, not clean: ");
        for (at, (label, path, _)) in unverified.iter().enumerate() {
            detail.push_str(if at > 0 { "; " } else { "" });
            detail.push_str(&format!("{label} ("));
            detail.push_view(path.view());
            detail.push_str(")");
        }
        detail.push_str(".");
        issues.push(HygieneIssue::new(
            SURFACE_UNVERIFIED_ID,
            "unknown",
            "Persistence surface could not be fully verified",
            detail.finish(),
            format!("Read them, or inspect them by hand. Until then do not rotate credentials: {WIPER_NOTE}."),
        ));
    }
    if surface_is_absent(&graded) {
        let kinds: BTreeSet<&str> = graded.iter().map(|(label, _, _)| *label).collect();
        issues.push(HygieneIssue::new(
            SURFACE_NOT_ESTABLISHED_ID,
            "unknown",
            "Persistence surface could not be established",
            format!(
                "Every persistence location this audit certifies is absent ({}), so nothing was examined. That is a new account, a \
                 container or a CI image — or a destroyed home directory. From disk they are indistinguishable.",
                kinds.into_iter().collect::<Vec<_>>().join(", ")
            ),
            format!(
                "Confirm which it is. If files are gone, treat it as an incident: image the disk before any further write — what is \
                 recoverable depends on the wipe variant. Do not rotate credentials — {WIPER_NOTE}. New account, container or CI image: \
                 nothing to do."
            ),
        ));
    }
    issues
}
