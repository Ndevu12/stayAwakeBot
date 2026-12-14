//! How a run's findings order the incident response: its tier, whether rotating is safe, and the
//! rank and place each finding is shown at. Rotating credentials always comes last.

use super::ids::{
    any_in, ACTIVE_PERSISTENCE_IDS, CREDENTIAL_EXPOSURE_IDS, LEFT_OUTSIDE_A_CONTROL_IDS, UNCONFIRMED_STAGING_IDS,
    UNVERIFIED_PERSISTENCE_IDS, VERIFY_BEFORE_ROTATE_IDS,
};

/// The kind of incident a run's findings indicate, most urgent first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncidentTier {
    ActivePersistence,
    CredentialExposure,
    UnconfirmedStaging,
    LeftOutsideAControl,
}

impl IncidentTier {
    /// Name the tier as main does. Returns the name.
    pub fn name(self) -> &'static str {
        match self {
            IncidentTier::ActivePersistence => "active-persistence",
            IncidentTier::CredentialExposure => "credential-exposure",
            IncidentTier::UnconfirmedStaging => "unconfirmed-staging",
            IncidentTier::LeftOutsideAControl => "left-outside-a-control",
        }
    }

    /// Return the finding ids of the tier.
    pub fn ids(self) -> &'static [&'static str] {
        match self {
            IncidentTier::ActivePersistence => ACTIVE_PERSISTENCE_IDS,
            IncidentTier::CredentialExposure => CREDENTIAL_EXPOSURE_IDS,
            IncidentTier::UnconfirmedStaging => UNCONFIRMED_STAGING_IDS,
            IncidentTier::LeftOutsideAControl => LEFT_OUTSIDE_A_CONTROL_IDS,
        }
    }
}

/// Every tier, most urgent first: the one table the tier and the response order read.
pub const TIERS: [IncidentTier; 4] = [
    IncidentTier::ActivePersistence,
    IncidentTier::CredentialExposure,
    IncidentTier::UnconfirmedStaging,
    IncidentTier::LeftOutsideAControl,
];

/// The rotation-safety verdict of a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationSafety {
    Safe,
    UnsafePersistence,
    UnsafeStaging,
    UnsafeUnknown,
    SafePendingCheck,
}

impl RotationSafety {
    /// Name the verdict as main does. Returns the name.
    pub fn name(self) -> &'static str {
        match self {
            RotationSafety::Safe => "safe",
            RotationSafety::UnsafePersistence => "unsafe-persistence",
            RotationSafety::UnsafeStaging => "unsafe-staging",
            RotationSafety::UnsafeUnknown => "unsafe-unknown",
            RotationSafety::SafePendingCheck => "safe-pending-check",
        }
    }

    /// Tell whether the verdict holds rotation back. Returns the answer.
    pub fn is_unsafe(self) -> bool {
        matches!(self, RotationSafety::UnsafePersistence | RotationSafety::UnsafeStaging | RotationSafety::UnsafeUnknown)
    }
}

/// Decide a run's incident tier. Takes the run's finding ids. Returns the most urgent tier any of
/// them is in, or none when no incident is indicated.
pub fn incident_tier(issue_ids: &[&str]) -> Option<IncidentTier> {
    TIERS.into_iter().find(|tier| any_in(issue_ids.iter().copied(), tier.ids()))
}

/// Decide whether rotating credentials is safe. Takes the run's finding ids. Returns the verdict:
/// active persistence first, then staging, then a surface that could not be read.
pub fn rotation_safety(issue_ids: &[&str]) -> RotationSafety {
    let any = |group: &[&str]| any_in(issue_ids.iter().copied(), group);
    if any(ACTIVE_PERSISTENCE_IDS) {
        return RotationSafety::UnsafePersistence;
    }
    if any(UNCONFIRMED_STAGING_IDS) || any(LEFT_OUTSIDE_A_CONTROL_IDS) {
        return RotationSafety::UnsafeStaging;
    }
    if any(UNVERIFIED_PERSISTENCE_IDS) {
        return RotationSafety::UnsafeUnknown;
    }
    if any(VERIFY_BEFORE_ROTATE_IDS) {
        return RotationSafety::SafePendingCheck;
    }
    RotationSafety::Safe
}

/// Place one finding in the response order. Takes its id. Returns the place of its tier, or the
/// place after every tier.
pub fn response_order(issue_id: &str) -> usize {
    TIERS.iter().position(|tier| tier.ids().contains(&issue_id)).unwrap_or(TIERS.len())
}

/// Name the rank a finding is shown at. Takes its id and severity. Returns `critical` for a
/// warning of active persistence, else the severity.
pub fn display_rank<'a>(issue_id: &str, severity: &'a str) -> &'a str {
    if severity == "warning" && ACTIVE_PERSISTENCE_IDS.contains(&issue_id) {
        "critical"
    } else {
        severity
    }
}
