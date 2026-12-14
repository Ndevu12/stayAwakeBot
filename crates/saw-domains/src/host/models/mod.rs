//! The finding every host check returns, the ids the response is sequenced on, and the response
//! steps themselves.

pub mod guidance;
pub mod ids;
pub mod sequencing;

use serde::Serialize;

pub use guidance::{credential_exposure_note, incident_response_sequence, left_outside_a_control_note, unconfirmed_staging_note};
pub use ids::*;
pub use sequencing::{display_rank, incident_tier, response_order, rotation_safety, IncidentTier, RotationSafety, TIERS};

/// The warning every step that holds rotation back carries.
pub const WIPER_NOTE: &str = "rotating can trigger a reported wiper that deletes your home directory";

/// One thing a host check found. Serializes with every field present.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HygieneIssue {
    pub id: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub remediation: String,
    pub command: Option<String>,
    pub reference: Option<String>,
}

impl HygieneIssue {
    /// Build a finding without a command or a reference. Takes its id, severity, title, detail and
    /// remediation. Returns it.
    pub fn new(id: &str, severity: &str, title: &str, detail: &str, remediation: &str) -> HygieneIssue {
        HygieneIssue {
            id: id.to_string(),
            severity: severity.to_string(),
            title: title.to_string(),
            detail: detail.to_string(),
            remediation: remediation.to_string(),
            command: None,
            reference: None,
        }
    }
}

/// List the ids of some findings. Takes the findings. Returns their ids, in order.
pub fn ids_of(issues: &[HygieneIssue]) -> Vec<&str> {
    issues.iter().map(|issue| issue.id.as_str()).collect()
}

/// Tell whether this platform has a user-scope start-up surface saw enumerates. Returns the answer.
pub fn persistence_surface_is_enumerable() -> bool {
    !cfg!(windows)
}

/// Build the finding for locations that exist but could not be read. Takes the locations. Returns
/// the finding.
pub fn could_not_read<S: AsRef<str>>(paths: &[S]) -> HygieneIssue {
    let shown: Vec<&str> = paths.iter().map(AsRef::as_ref).collect();
    HygieneIssue::new(
        SURFACE_UNREADABLE_ID,
        "unknown",
        "A location this check needed could not be read",
        &format!("These locations exist but could not be read, so this host is UNKNOWN, not clean: {}.", shown.join("; ")),
        &format!("Read them, or inspect them by hand. Until then do not rotate credentials: {WIPER_NOTE}."),
    )
}
