//! The findings the application-bundle checks report: a modified module, an application whose signed
//! files changed, and what they could not read or clear.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use saw_platform::files::path_text;
use saw_utils::encodings::surrogate_text::{joined, SurrogateText};

use super::marker_scan::MarkerScan;
use super::seal::SealedChange;
use crate::host::models::{
    HygieneIssue, APP_BUNDLE_MODULE_UNREADABLE_ID, APP_BUNDLE_SCAN_BLOCKED_ID, APP_BUNDLE_SEAL_CHANGED_ID, APP_BUNDLE_SEAL_UNREAD_ID, WIPER_NOTE,
};

const LONGEST_SHOWN: usize = 160;
const MOST_NAMED: usize = 10;

/// Build the finding for a module that looks modified, in npm's own client or an application, a payload when a scan of its folder confirmed markers.
pub fn modified_module(module: &Path, scan: &MarkerScan, is_npm_client: bool) -> HygieneIssue {
    if is_npm_client {
        return modified_npm_client(module, scan);
    }
    if !scan.markers.is_empty() {
        return HygieneIssue::new(
            "app-bundle-payload",
            "warning",
            "Worm markers inside an installed application's own JavaScript",
            joined([path_text(module).view(), format!(" looks modified, and a scan of its directory is CONFIRMED: {}.", scan.markers.join(", ")).as_str().into()], ""),
            format!(
                "Treat as a LIVE compromise: run `saw harden`, reinstall the application, rotate credentials LAST — {WIPER_NOTE}."
            ),
        );
    }
    HygieneIssue::new(
        "app-bundle-appended-module",
        "info",
        "An application module looks modified",
        joined([path_text(module).view(), format!(" carries content its build would not have produced. {}", corroboration(scan)).as_str().into()], ""),
        "Compare it against the vendor's published copy, or reinstall the application. If it is not theirs, run `saw harden`.",
    )
}

/// Build the finding for a module of npm's own client that looks modified, a payload when a scan of its folder confirmed markers.
fn modified_npm_client(module: &Path, scan: &MarkerScan) -> HygieneIssue {
    if !scan.markers.is_empty() {
        return HygieneIssue::new(
            "app-bundle-payload",
            "warning",
            "Worm markers inside npm's own client",
            joined([path_text(module).view(), format!(" looks modified, and a scan of its directory is CONFIRMED: {}.", scan.markers.join(", ")).as_str().into()], ""),
            format!(
                "Treat as a LIVE compromise and do not run npm: run `saw harden`, reinstall Node.js from its installer or your version manager, rotate credentials LAST — {WIPER_NOTE}."
            ),
        );
    }
    HygieneIssue::new(
        "app-bundle-appended-module",
        "info",
        "npm's own client looks modified",
        joined([path_text(module).view(), format!(" carries content npm's release would not have produced. {}", corroboration(scan)).as_str().into()], ""),
        "Do not run npm until you have compared it against npm's published copy, or reinstalled Node.js from its installer or your version manager. If it is not theirs, run `saw harden`.",
    )
}

/// Build the finding for a module packed in an application's archive that looks modified.
pub fn modified_packed_module(module: &Path) -> HygieneIssue {
    HygieneIssue::new(
        "app-bundle-appended-module",
        "info",
        "An application module looks modified",
        joined([path_text(module).view(), " carries content its build would not have produced.".into()], ""),
        "Compare the application against the vendor's published copy, or reinstall it. If it is not theirs, run `saw harden`.",
    )
}

/// Build the finding for an application whose signed files differ from what its publisher signed.
pub fn changed_seal(bundle: &Path, changes: &[(SealedChange, PathBuf)]) -> HygieneIssue {
    let files: Vec<PathBuf> = changes.iter().map(|(_, file)| file.clone()).collect();
    HygieneIssue::new(
        APP_BUNDLE_SEAL_CHANGED_ID,
        "warning",
        "An application's signed files were changed",
        joined([path_text(bundle).view(), " differs from what its publisher signed: ".into(), named(&files).view(), ".".into()], ""),
        "Confirm you changed it yourself. If not, reinstall it from its publisher, run `saw harden` and rotate credentials LAST.",
    )
}

/// Build the note that some applications' code seals gave no answer or a folder holding them could not be listed, none when neither happened.
pub fn unread_seals(bundles: &[PathBuf], unlistable: &[PathBuf]) -> Option<HygieneIssue> {
    if bundles.is_empty() && unlistable.is_empty() {
        return None;
    }
    let mut said = Vec::new();
    if !bundles.is_empty() {
        said.push(joined(["Whether these applications' signed files changed is UNKNOWN: ".into(), named(bundles).view(), ".".into()], ""));
    }
    if !unlistable.is_empty() {
        said.push(joined(["These folders could not be read, and the applications they hold are UNKNOWN rather than clean: ".into(), named(unlistable).view(), ".".into()], ""));
    }
    Some(HygieneIssue::new(
        APP_BUNDLE_SEAL_UNREAD_ID,
        "unknown",
        "An application's code seal gave no answer",
        joined(said.iter().map(SurrogateText::view), " "),
        format!("Run `codesign --verify --deep -v <application>` yourself, or reinstall the application from its publisher. Do not rotate credentials yet: {WIPER_NOTE}."),
    ))
}

fn corroboration(scan: &MarkerScan) -> &'static str {
    if scan.blocked() {
        return "The scan that would clear it did not complete.";
    }
    if scan.ran() {
        return "A scan of its directory found no confirmed markers, which does not clear it.";
    }
    "`saw audit --verify` looks harder at it."
}

/// Build the note that some application files were not checked in full. Takes the count of files
/// whose tail starts too far back, the count of trees cut short, and the folders never entered.
/// Returns the note, or none when every file was checked.
pub fn unexamined_note(unbounded: usize, truncated: usize, never_entered: &[PathBuf]) -> Option<HygieneIssue> {
    if unbounded == 0 && truncated == 0 && never_entered.is_empty() {
        return None;
    }
    Some(HygieneIssue::new(
        "app-bundle-partly-examined",
        "info",
        "Some application files were not checked in full",
        "This result does not cover every file of the applications installed here.",
        "Reinstall any application you do not recognise.",
    ))
}

/// Build the finding that names what the host would not let this read. Takes the locations.
/// Returns the finding, or none when there are none.
pub fn unreadable_note(locations: &[PathBuf]) -> Option<HygieneIssue> {
    if locations.is_empty() {
        return None;
    }
    Some(HygieneIssue::new(
        APP_BUNDLE_MODULE_UNREADABLE_ID,
        "unknown",
        "Part of an application could not be read",
        joined(
            [
                "These could not be read, so nothing about what they hold was established, and they are UNKNOWN rather than clean: ".into(),
                named(locations).view(),
                ".".into(),
            ],
            "",
        ),
        format!("Read them yourself, or reinstall the applications they belong to. Do not rotate credentials yet: {WIPER_NOTE}."),
    ))
}

/// Build the finding that `--verify` did not clear some modules. Takes what stopped each scan,
/// each named once. Returns the finding, or none when every scan cleared.
pub fn unscanned_note(reasons: &[String]) -> Option<HygieneIssue> {
    if reasons.is_empty() {
        return None;
    }
    Some(HygieneIssue::new(
        APP_BUNDLE_SCAN_BLOCKED_ID,
        "unknown",
        "A module that looks modified was not cleared",
        format!("`--verify` was asked for and the scan did not clear these modules: {}. They are UNKNOWN, not clean.", reasons.join("; ")),
        format!(
            "Resolve what stopped it and re-run, or compare each module against the vendor's copy. Do not rotate credentials yet: {WIPER_NOTE}."
        ),
    ))
}

/// Name locations once each, how many there were said first, each long one cut in the middle.
/// Takes the locations. Returns the text, each path as main's text for it.
pub fn named(locations: &[PathBuf]) -> SurrogateText {
    let mut seen = HashSet::new();
    let unique: Vec<SurrogateText> = locations.iter().map(|location| path_text(location)).filter(|text| seen.insert(text.clone())).collect();
    let shown = joined(unique.iter().take(MOST_NAMED).map(elided).collect::<Vec<_>>().iter().map(SurrogateText::view), "; ");
    let count = unique.len();
    let lead = if count > MOST_NAMED {
        format!("{count} of them, the first {MOST_NAMED} being — ")
    } else if count > 1 {
        format!("{count} of them — ")
    } else {
        String::new()
    };
    joined([lead.as_str().into(), shown.view()], "")
}

fn elided(path: &SurrogateText) -> SurrogateText {
    let points = path.code_points();
    if points.len() <= LONGEST_SHOWN {
        return path.clone();
    }
    let keep = (LONGEST_SHOWN - 3) / 2;
    let mut cut = points[..keep].to_vec();
    cut.extend("...".chars().map(u32::from));
    cut.extend_from_slice(&points[points.len() - keep..]);
    SurrogateText::from_code_points(cut)
}
