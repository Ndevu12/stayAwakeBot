//! The finding every host check returns, the ids the response is sequenced on, and the response
//! steps themselves.

pub mod guidance;
pub mod ids;
pub mod sequencing;

use saw_utils::encodings::surrogate_text::{SurrogateText, SurrogateTextBuilder};
use serde::Serialize;

pub use guidance::{credential_exposure_note, incident_response_sequence, left_outside_a_control_note, unconfirmed_staging_note};
pub use ids::*;
pub use sequencing::{display_rank, incident_tier, response_order, rotation_safety, IncidentTier, RotationSafety, TIERS};

/// The warning every step that holds rotation back carries.
pub const WIPER_NOTE: &str = "rotating can trigger a reported wiper that deletes your home directory";

/// One thing a host check found, its text fields able to hold lone surrogates. Serializes with every
/// field present.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HygieneIssue {
    pub id: String,
    pub severity: String,
    pub title: SurrogateText,
    pub detail: SurrogateText,
    pub remediation: SurrogateText,
    pub command: Option<SurrogateText>,
    pub reference: Option<SurrogateText>,
}

impl HygieneIssue {
    /// Build a finding without a command or a reference. Takes its id, severity, title, detail and
    /// remediation, each text as Rust text or as surrogate text. Returns it.
    pub fn new(
        id: &str,
        severity: &str,
        title: impl Into<SurrogateText>,
        detail: impl Into<SurrogateText>,
        remediation: impl Into<SurrogateText>,
    ) -> HygieneIssue {
        HygieneIssue {
            id: id.to_string(),
            severity: severity.to_string(),
            title: title.into(),
            detail: detail.into(),
            remediation: remediation.into(),
            command: None,
            reference: None,
        }
    }

    /// Give the finding a command to run. Takes the command. Returns the finding.
    pub fn with_command(mut self, command: impl Into<SurrogateText>) -> HygieneIssue {
        self.command = Some(command.into());
        self
    }

    /// Give the finding a reference. Takes the reference. Returns the finding.
    pub fn with_reference(mut self, reference: impl Into<SurrogateText>) -> HygieneIssue {
        self.reference = Some(reference.into());
        self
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
pub fn could_not_read<S: Clone + Into<SurrogateText>>(paths: &[S]) -> HygieneIssue {
    let mut detail = SurrogateTextBuilder::default();
    detail.push_str("These locations exist but could not be read, so this host is UNKNOWN, not clean: ");
    for (at, path) in paths.iter().enumerate() {
        if at > 0 {
            detail.push_str("; ");
        }
        detail.push_view(path.clone().into().view());
    }
    detail.push_str(".");
    HygieneIssue::new(
        SURFACE_UNREADABLE_ID,
        "unknown",
        "A location this check needed could not be read",
        detail.finish(),
        format!("Read them, or inspect them by hand. Until then do not rotate credentials: {WIPER_NOTE}."),
    )
}
