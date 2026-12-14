//! The findings the application-bundle check reports: a modified module, and what it could not
//! read or clear.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use saw_platform::files::presence::name_text;

use super::marker_scan::MarkerScan;
use crate::host::models::{HygieneIssue, APP_BUNDLE_MODULE_UNREADABLE_ID, APP_BUNDLE_SCAN_BLOCKED_ID, WIPER_NOTE};

const LONGEST_SHOWN: usize = 160;
const MOST_NAMED: usize = 10;

/// Build the finding for a module that looks modified. Takes the module and what a content scan of
/// its folder established. Returns the finding: a payload when the scan confirmed markers.
pub fn modified_module(module: &Path, scan: &MarkerScan) -> HygieneIssue {
    if !scan.markers.is_empty() {
        return HygieneIssue::new(
            "app-bundle-payload",
            "warning",
            "Worm markers inside an installed application's own JavaScript",
            &format!("{} looks modified, and a scan of its directory is CONFIRMED: {}.", shown(module), scan.markers.join(", ")),
            &format!(
                "Treat as a LIVE compromise: run `saw harden`, reinstall the application, rotate credentials LAST — {WIPER_NOTE}."
            ),
        );
    }
    HygieneIssue::new(
        "app-bundle-appended-module",
        "info",
        "An application module looks modified",
        &format!("{} carries content its build would not have produced. {}", shown(module), corroboration(scan)),
        "Compare it against the vendor's published copy, or reinstall the application. If it is not theirs, run `saw harden`.",
    )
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
        &format!(
            "These could not be read, so nothing about what they hold was established, and they are UNKNOWN rather than clean: {}.",
            named(locations)
        ),
        &format!("Read them yourself, or reinstall the applications they belong to. Do not rotate credentials yet: {WIPER_NOTE}."),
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
        &format!("`--verify` was asked for and the scan did not clear these modules: {}. They are UNKNOWN, not clean.", reasons.join("; ")),
        &format!(
            "Resolve what stopped it and re-run, or compare each module against the vendor's copy. Do not rotate credentials yet: {WIPER_NOTE}."
        ),
    ))
}

/// Name locations once each, how many there were said first, each long one cut in the middle.
/// Takes the locations. Returns the text.
pub fn named(locations: &[PathBuf]) -> String {
    let mut seen = HashSet::new();
    let unique: Vec<String> =
        locations.iter().filter(|location| seen.insert(name_text(location.as_os_str()).code_points())).map(|location| shown(location)).collect();
    let shown = unique.iter().take(MOST_NAMED).map(|path| elided(path)).collect::<Vec<_>>().join("; ");
    if unique.len() <= MOST_NAMED {
        return if unique.len() > 1 { format!("{} of them — {shown}", unique.len()) } else { shown };
    }
    format!("{} of them, the first {MOST_NAMED} being — {shown}", unique.len())
}

/// Write a path the way the report prints main's text for it, each byte that is not UTF-8 becoming
/// a space. Takes the path. Returns the text, one character for each of main's.
fn shown(path: &Path) -> String {
    name_text(path.as_os_str()).code_points().into_iter().map(|point| char::from_u32(point).unwrap_or(' ')).collect()
}

fn elided(path: &str) -> String {
    let characters: Vec<char> = path.chars().collect();
    if characters.len() <= LONGEST_SHOWN {
        return path.to_string();
    }
    let keep = (LONGEST_SHOWN - 3) / 2;
    let head: String = characters[..keep].iter().collect();
    let tail: String = characters[characters.len() - keep..].iter().collect();
    format!("{head}...{tail}")
}
