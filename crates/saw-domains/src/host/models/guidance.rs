//! The response steps the audit prints for each kind of incident. Rotating credentials is always
//! the last step.

use super::WIPER_NOTE;

/// List the steps of a response to a suspected worm compromise, in order, rotation last. Returns them,
/// unnumbered.
pub fn incident_response_sequence() -> Vec<String> {
    vec![
        "If files are missing, image the disk before rebuilding or running any fix — every write \
         can overwrite content, and how much is recoverable depends on the wipe variant."
            .to_string(),
        "Run `saw harden` to end the code running here and put the host controls in place.".to_string(),
        "Take self-hosted CI runners offline and rebuild affected hosts from known-clean images.".to_string(),
        "Neutralize per-host persistence: unexpected services, planted CI workflows, and editor \
         or agent auto-run hooks."
            .to_string(),
        format!(
            "ONLY THEN rotate credentials, in order: npm → GitHub PATs → cloud keys → SSH keys. \
             Rotating earlier is dangerous: {WIPER_NOTE}. If the step above could not be confirmed, \
             image first and rotate anyway."
        ),
    ]
}

/// List what to do about one kind of staging artifact in more than one place. Takes whether this
/// audit already content-scanned what it found. Returns the points.
pub fn unconfirmed_staging_note(content_scanned: bool) -> Vec<String> {
    staging_points(
        "Inspect each location before trusting it — ordinary tooling puts one there, not several.",
        "`saw audit --verify` content-scans them for payload code.",
        content_scanned,
    )
}

/// List what to do about one location a control did not cover. Takes whether this audit already
/// content-scanned what it found. Returns the points.
pub fn left_outside_a_control_note(content_scanned: bool) -> Vec<String> {
    staging_points("Inspect it before trusting it.", "`saw audit --verify` content-scans it for payload code.", content_scanned)
}

fn staging_points(inspect: &str, verify: &str, content_scanned: bool) -> Vec<String> {
    let mut points = vec![inspect.to_string()];
    if !content_scanned {
        points.push(verify.to_string());
    }
    points.push(format!("Do NOT rotate credentials yet: {WIPER_NOTE}."));
    points.push("Rebuild the host only if a scan or your own inspection finds payload code.".to_string());
    points
}

/// List what to do about an exposed credential when no active persistence was found. Returns the
/// points.
pub fn credential_exposure_note() -> Vec<String> {
    vec![
        "Move the exposed credential to a safer store — see the fix on each item below.".to_string(),
        "No active host persistence was found, so this is exposure rather than a confirmed \
         compromise; rebuilding is not warranted on this alone."
            .to_string(),
        "Detection is best-effort: if you suspect this host for any other reason, run \
         `saw audit --verify` and `saw harden` before rotating anything."
            .to_string(),
        "Do not make a bulk credential rotation your first move — a rotation-triggered wiper cannot be fully \
         excluded."
            .to_string(),
    ]
}
