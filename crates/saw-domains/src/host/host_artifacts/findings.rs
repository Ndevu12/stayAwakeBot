//! Words each finding this check makes, as main words it.

use std::path::{Path, PathBuf};

use super::locations::shown;

/// One thing this check found, as `saw audit` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub id: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub remediation: String,
}

impl Finding {
    fn new(id: &str, severity: &str, title: &str, detail: String, remediation: String) -> Finding {
        Finding { id: id.into(), severity: severity.into(), title: title.into(), detail, remediation }
    }
}

pub const WIPER_NOTE: &str = "rotating can trigger a reported wiper that deletes your home directory";
pub const NOT_CLEARED: &str = "The program that used them can be the harmful part.";
pub const CONTENT_INFECTED_ID: &str = "host-artifact-content-infected";
const STAGING_ID: &str = "host-drop-artifacts-staging";
const STAGING_TITLE: &str = "The same staging artifact is in more than one place on this host";
const WEAK_ID: &str = "host-drop-artifact-weak";
const WEAK_TITLE: &str = "Something unusual is on this host (weak indicator)";

/// The finding for locations that exist and could not be read.
pub fn could_not_read(paths: &[PathBuf]) -> Finding {
    let shown_paths: Vec<String> = paths.iter().map(|path| shown(path)).collect();
    Finding::new(
        "persistence-surface-unverified",
        "unknown",
        "A location this check needed could not be read",
        format!("These locations exist but could not be read, so this host is UNKNOWN, not clean: {}.", shown_paths.join("; ")),
        format!("Read them, or inspect them by hand. Until then do not rotate credentials: {WIPER_NOTE}."),
    )
}

/// One staging kit finding, with its title and detail.
pub fn staging_kit_finding(title: &str, detail: &str) -> Finding {
    Finding::new("host-worm-staging-kit", "warning", title, detail.into(), "Run `saw harden`, and do NOT rotate any credential yet.".into())
}

/// The corroborated finding: evidence of a live implant when `active`, else staging in more than
/// one place.
pub fn corroborated(count: usize, active: bool) -> Finding {
    if active {
        return Finding::new(
            "host-drop-artifacts",
            "warning",
            "Files this wave leaves on a developer host are on this machine",
            format!("{count} of them. Treat as a possible live compromise."),
            format!("Run `saw harden`, and rotate credentials LAST — {WIPER_NOTE}."),
        );
    }
    staging(format!("{count} places. Ordinary tooling puts one there, not several."), "Run `saw audit --verify`, and do NOT rotate any credential yet.")
}

/// The staging finding once a scan read every place in full and found no markers.
pub fn staging_found_clean(count: usize) -> Finding {
    staging(
        format!("{count} places. Ordinary tooling puts one there, not several. A scan of what they hold found no worm markers. {NOT_CLEARED}"),
        "Confirm you put them there. If you did not, run `saw harden`. Either way, do NOT rotate any credential yet.",
    )
}

/// The staging finding once a scan could not finish reading every place.
pub fn staging_not_read_in_full(count: usize) -> Finding {
    staging(
        format!("{count} places. Ordinary tooling puts one there, not several. The scan could not finish reading every place, so what they hold is not known to be clean."),
        "Inspect them yourself, or run `saw harden`. Either way, do NOT rotate any credential yet.",
    )
}

fn staging(detail: String, remediation: &str) -> Finding {
    Finding::new(STAGING_ID, "warning", STAGING_TITLE, detail, remediation.into())
}

/// A lone indicator left outside a control that covers a sibling location.
pub fn outside_a_control() -> Finding {
    Finding::new(
        "host-drop-artifact-outside-a-control",
        "warning",
        "A global package folder is not covered by a saw harden control",
        "A saw harden control is not in place for it.".into(),
        "Run `saw harden`, and do not rotate any credential yet.".into(),
    )
}

/// The same, once a scan could not finish reading it.
pub fn outside_a_control_not_read_in_full() -> Finding {
    let mut finding = outside_a_control();
    finding.detail.push_str(" The scan could not finish reading it, so what it holds is not known to be clean.");
    finding
}

/// A finding whose content scan of one place could not complete, still standing.
pub fn with_scan_failure(mut finding: Finding, place: &Path, failure: &str) -> Finding {
    finding.detail.push_str(&format!(" (a content scan of {} could not complete: {failure} — the artifacts above were still found.)", shown(place)));
    finding
}

/// The lone weak indicator, before any scan.
pub fn weak_indicator() -> Finding {
    Finding::new(WEAK_ID, "info", WEAK_TITLE, "Ordinary tooling creates these too — Node's GLOBAL_FOLDERS, a pip bootstrap.".into(), "Run `saw audit --verify`.".into())
}

/// The lone weak indicator once a scan gave its outcome.
pub fn weak_indicator_scanned(outcome: &str) -> Finding {
    Finding::new(
        WEAK_ID,
        "info",
        WEAK_TITLE,
        format!("Ordinary tooling creates these. {outcome}"),
        "Confirm you created it. If not, run `saw harden` and rotate credentials LAST.".into(),
    )
}

/// The finding for confirmed worm markers inside a host artifact.
pub fn content_infected(markers: usize, files: usize) -> Finding {
    Finding::new(
        CONTENT_INFECTED_ID,
        "warning",
        "Content scan found worm markers inside a host artifact",
        format!("{markers} confirmed marker(s) in {files} files. There is worm code on this host."),
        format!("Treat as a LIVE compromise. Run `saw harden`, and rotate credentials LAST — {WIPER_NOTE}."),
    )
}

/// The content scan asked for did not run.
pub fn scan_blocked(failure: &str) -> Finding {
    Finding::new(
        "host-artifact-scan-blocked",
        "unknown",
        "The content scan asked for did not run",
        format!("The scan did not run ({failure}), so the contents are UNKNOWN, not clean."),
        "Resolve what stopped it and re-run. Do not rotate credentials yet.".into(),
    )
}
