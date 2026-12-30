//! The finding ids the host judge sequences its response on, and the groups each belongs to.

/// The folders scratch files are written to, where a staging kit is looked for.
pub const SCRATCH_ROOTS: [&str; 4] = ["/tmp", "/var/tmp", "/private/tmp", "/dev/shm"];

/// The finding a known worm's staging kit raises: that worm ran on this host.
pub const WORM_STAGING_KIT_ID: &str = "host-worm-staging-kit";

/// Findings of live persistence on this host: rotating a credential now can set off a wiper.
pub const ACTIVE_PERSISTENCE_IDS: &[&str] = &[
    "self-hosted-runner-persistence",
    "os-service-persistence",
    "host-drop-artifacts",
    WORM_STAGING_KIT_ID,
    "host-artifact-content-infected",
    "app-bundle-payload",
    "live-obfuscated-process",
    "ssh-authorized-keys-forced-command",
    "shell-profile-fetch-exec",
    "git-fsmonitor-command",
    "git-hookspath-unsafe",
    "git-config-fetch-exec",
    "autorun-unattributed-foothold",
];

/// Findings of one staging artifact in several places, not yet a confirmed implant.
pub const UNCONFIRMED_STAGING_IDS: &[&str] = &["host-drop-artifacts-staging"];

/// Findings of a location a control did not cover.
pub const LEFT_OUTSIDE_A_CONTROL_IDS: &[&str] = &["host-drop-artifact-outside-a-control"];

/// Findings of an exposed credential.
pub const CREDENTIAL_EXPOSURE_IDS: &[&str] = &["git-credentials-plaintext"];

/// A location the check needed exists but could not be read.
pub const SURFACE_UNREADABLE_ID: &str = "persistence-surface-unverified";
/// The start-up surface could not be established at all.
pub const SURFACE_ABSENT_ID: &str = "persistence-surface-not-established";
/// A check that does not certify the start-up surface did not finish.
pub const BLOCKED_ID: &str = "check-blocked";
/// A check that certifies the start-up surface did not finish.
pub const BLOCKED_SURFACE_ID: &str = "surface-check-blocked";
/// A start-up surface this platform has no check for.
pub const SURFACE_NOT_IMPLEMENTED_ID: &str = "persistence-surface-not-implemented";
/// The arguments of running processes could not be read.
pub const PROCESSES_NOT_READABLE_ID: &str = "process-arguments-not-readable";
/// The scan of installed application bundles did not finish.
pub const APP_BUNDLE_SCAN_BLOCKED_ID: &str = "app-bundle-scan-blocked";
/// An installed application's signed files differ from what its publisher signed.
pub const APP_BUNDLE_SEAL_CHANGED_ID: &str = "app-bundle-seal-changed";
/// The code seal of an installed application gave no answer.
pub const APP_BUNDLE_SEAL_UNREAD_ID: &str = "app-bundle-seal-unread";
/// A module an installed application loads could not be read.
pub const APP_BUNDLE_MODULE_UNREADABLE_ID: &str = "app-bundle-module-unreadable";
/// The content scan of host artifacts did not finish.
pub const HOST_ARTIFACT_SCAN_BLOCKED_ID: &str = "host-artifact-scan-blocked";
/// Whether a repository requires the worm gate could not be checked.
pub const WORM_GATE_UNCHECKED_ID: &str = "saw-guard-requirement-unchecked";
/// The git credential file could not be read.
pub const GIT_CREDENTIALS_UNREAD_ID: &str = "git-credentials-unread";
/// The checks for a warning that gave no answer.
pub const UNANSWERED_WARNING_IDS: &[&str] = &[WORM_GATE_UNCHECKED_ID, GIT_CREDENTIALS_UNREAD_ID];

/// Findings that leave the start-up surface unverified.
pub const UNVERIFIED_PERSISTENCE_IDS: &[&str] = &[
    SURFACE_UNREADABLE_ID,
    SURFACE_ABSENT_ID,
    BLOCKED_SURFACE_ID,
    SURFACE_NOT_IMPLEMENTED_ID,
    PROCESSES_NOT_READABLE_ID,
    APP_BUNDLE_SCAN_BLOCKED_ID,
    APP_BUNDLE_MODULE_UNREADABLE_ID,
    APP_BUNDLE_SEAL_UNREAD_ID,
    HOST_ARTIFACT_SCAN_BLOCKED_ID,
];

/// Findings that are the operator's to confirm before rotating.
pub const VERIFY_BEFORE_ROTATE_IDS: &[&str] = &["host-drop-artifact-weak", "autorun-entry-returned", "autorun-removals-dropped", APP_BUNDLE_SEAL_CHANGED_ID];

/// Tell whether any of the ids is in a group. Takes the ids and the group. Returns the answer.
pub fn any_in<'a>(ids: impl IntoIterator<Item = &'a str>, group: &[&str]) -> bool {
    ids.into_iter().any(|id| group.contains(&id))
}

/// Tell whether a finding id starts an incident response. Takes the id. Returns the answer.
pub fn is_incident_trigger(id: &str) -> bool {
    ACTIVE_PERSISTENCE_IDS.contains(&id) || CREDENTIAL_EXPOSURE_IDS.contains(&id)
}

/// Tell whether a finding id makes rotating a credential unsafe. Takes the id. Returns the answer.
pub fn is_rotation_unsafe(id: &str) -> bool {
    [ACTIVE_PERSISTENCE_IDS, UNVERIFIED_PERSISTENCE_IDS, UNCONFIRMED_STAGING_IDS, LEFT_OUTSIDE_A_CONTROL_IDS]
        .iter()
        .any(|group| group.contains(&id))
}
