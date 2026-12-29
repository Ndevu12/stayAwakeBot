//! Turns the staged files found into findings, scanning their contents when asked.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use saw_platform::files::presence::{Grade, grade, is_folder, names_in};
use saw_utils::encodings::surrogate_text::{SurrogateText, joined};

use super::findings::{self, CONTENT_INFECTED_ID, NOT_CLEARED, could_not_read};
use crate::host::models::HygieneIssue;
use super::probe::{Weak, WeakKind, look_over_the_host};
use super::{ArtifactJudges, HostFacts};

const NPM_CACHE_BOOKKEEPING: [&str; 5] = ["_cacache", "_logs", "_npx", "_locks", "_update-notifier-last-checked"];
const A_PROJECT_S_PACKAGES: &str = "node_modules";

/// A finding from one content scan, and whether that scan read the place in full and found nothing.
struct Scanned {
    finding: HygieneIssue,
    found_clean: bool,
}

/// Grade the staged files on the host. Takes the host's facts, the other parts' answers, whether to
/// scan what is found, and the places the staging kit look could not read. Returns the findings.
pub fn graded_drop_files(host: &HostFacts, judges: &dyn ArtifactJudges, verify: bool, also_unread: &[PathBuf]) -> Vec<HygieneIssue> {
    let evidence = look_over_the_host(host, judges);
    let found = evidence.strong.len() + evidence.weak.len();
    let mut unread: Vec<PathBuf> = Vec::new();
    for path in evidence.unread.iter().chain(also_unread) {
        if !unread.contains(path) {
            unread.push(path.clone());
        }
    }
    let mut extra: Vec<HygieneIssue> = if unread.is_empty() { Vec::new() } else { vec![could_not_read(&unread)] };
    if found == 0 {
        return extra;
    }
    let weak = &evidence.weak;
    let staged: Vec<&Weak> = weak.iter().filter(|item| holds_something_staged(item)).collect();
    let leading = if !evidence.strong.is_empty() || staged.len() >= 2 {
        let active = !evidence.strong.is_empty() || toolchains(&staged) >= 2;
        let issue = findings::corroborated(found, active);
        let all: Vec<&Weak> = weak.iter().collect();
        match (verify, active) {
            (false, _) => issue,
            (true, true) => escalate_with_scan(issue, &all, None, None, judges),
            (true, false) => escalate_with_scan(
                issue,
                &all,
                Some(findings::staging_found_clean(found)),
                Some(findings::staging_not_read_in_full(found)),
                judges,
            ),
        }
    } else if !evidence.controlled.is_empty() && !staged.is_empty() {
        let issue = findings::outside_a_control();
        if verify { escalate_with_scan(issue, &staged, None, Some(findings::outside_a_control_not_read_in_full()), judges) } else { issue }
    } else if let Some(project) = weak.iter().find(|item| holds_a_project(item)) {
        let issue = findings::project_in_global_folder();
        let found_clean = Some(findings::project_in_global_folder_found_clean());
        let not_read_in_full = Some(findings::project_in_global_folder_not_read_in_full());
        if verify { escalate_with_scan(issue, &[project], found_clean, not_read_in_full, judges) } else { issue }
    } else {
        if verify {
            match scan_or_reason(&weak[0].path, judges) {
                Ok(Some(graded)) => {
                    let mut out = vec![graded.finding];
                    out.append(&mut extra);
                    return out;
                }
                Ok(None) => {}
                Err(failure) => extra.insert(0, findings::scan_blocked(&failure)),
            }
        }
        findings::weak_indicator()
    };
    let mut out = vec![leading];
    out.append(&mut extra);
    out
}

/// Tell whether anything is staged at a weak indicator, ignoring the entries its own tool writes.
fn holds_something_staged(item: &Weak) -> bool {
    if item.kind != WeakKind::NpmCache || !is_folder(&item.path).unwrap_or(false) {
        return true;
    }
    names_in(&item.path).map_or(true, |names| names.iter().any(|name| !NPM_CACHE_BOOKKEEPING.iter().any(|kept| name == *kept)))
}

/// Tell whether a global module folder holds a project, with packages one folder down, where Node keeps them directly.
fn holds_a_project(item: &Weak) -> bool {
    item.kind == WeakKind::GlobalFolder
        && names_in(&item.path).is_ok_and(|names| names.iter().any(|name| name == A_PROJECT_S_PACKAGES))
        && is_folder(&item.path.join(A_PROJECT_S_PACKAGES)).unwrap_or(false)
}

/// Count the separate toolchains these indicators are evidence of.
fn toolchains(staged: &[&Weak]) -> usize {
    let named: HashSet<&str> = staged
        .iter()
        .map(|item| match item.kind {
            WeakKind::GlobalFolder | WeakKind::NpmCache => "node",
            WeakKind::PipBootstrap => "python",
        })
        .collect();
    named.len()
}

/// Scan every candidate and grade the finding by what the scans found. Takes the finding, the
/// candidates, the findings for a clean and for an incomplete read, and the scanner. Returns one.
fn escalate_with_scan(
    issue: HygieneIssue,
    weak: &[&Weak],
    found_clean: Option<HygieneIssue>,
    not_read_in_full: Option<HygieneIssue>,
    judges: &dyn ArtifactJudges,
) -> HygieneIssue {
    let mut every_place_clean = !weak.is_empty();
    let mut first_failure: Option<(&Path, String)> = None;
    for item in weak {
        match scan_or_reason(&item.path, judges) {
            Err(failure) => {
                first_failure.get_or_insert((&item.path, failure));
                every_place_clean = false;
            }
            Ok(graded) => {
                if let Some(graded) = &graded
                    && graded.finding.id == CONTENT_INFECTED_ID
                {
                    return graded.finding.clone();
                }
                every_place_clean = every_place_clean && graded.is_some_and(|graded| graded.found_clean);
            }
        }
    }
    if every_place_clean {
        return found_clean.unwrap_or(issue);
    }
    if let (false, Some(not_read_in_full)) = (weak.is_empty(), not_read_in_full) {
        return not_read_in_full;
    }
    match first_failure {
        Some((place, failure)) => findings::with_scan_failure(issue, place, &failure),
        None => issue,
    }
}

/// Scan one place and grade it. Returns the graded finding, none when the place is not a folder,
/// or the name of what stopped the scan.
fn scan_or_reason(path: &Path, judges: &dyn ArtifactJudges) -> Result<Option<Scanned>, String> {
    if grade(path) == Grade::Unverified {
        return Ok(Some(Scanned { finding: could_not_read(&[path.to_path_buf()]), found_clean: false }));
    }
    match is_folder(path) {
        Err(_) => return Ok(Some(Scanned { finding: could_not_read(&[path.to_path_buf()]), found_clean: false })),
        Ok(false) => return Ok(None),
        Ok(true) => {}
    }
    let scan = judges.scan_folder(path)?;
    if !scan.markers.is_empty() {
        return Ok(Some(Scanned { finding: findings::content_infected(scan.markers.len(), scan.files), found_clean: false }));
    }
    let outcome: SurrogateText = if scan.scanned_clean {
        format!("A scan found no markers. {NOT_CLEARED}").into()
    } else if scan.too_large {
        "Too large to scan.".into()
    } else if scan.partial && !scan.unread.is_empty() {
        let unread = joined(scan.unread.iter().map(SurrogateText::view), "; ");
        let after = format!(". {NOT_CLEARED}");
        joined(["It was not fully scanned: ".into(), unread.view(), after.as_str().into()], "")
    } else if scan.partial {
        "Part of it was unreadable.".into()
    } else {
        "It could not be scanned.".into()
    };
    Ok(Some(Scanned { finding: findings::weak_indicator_scanned(&outcome), found_clean: scan.scanned_clean }))
}
