//! Fuses the four signals for one entry, novelty, provenance, content shape and correlation, into
//! one graded finding, and finds the payloads several unattributed entries share.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use saw_platform::files::Disk;
use saw_utils::encodings::surrogate_text::{joined, SurrogateStr, SurrogateText, SurrogateTextBuilder};
use saw_utils::posix_paths::{code_points, normalised};

use super::super::super::models::{HygieneIssue, WIPER_NOTE};
use super::super::baseline::Novelty;
use super::super::entry::AutorunEntry;
use super::content::{SAW_HOOK_ALTERED, SAW_HOOK_FOREIGN};
use super::{AttributionFacts, ContentSignal};

/// The finding for an entry that re-runs code nothing accounts for, with a decisive shape.
pub const FOOTHOLD_ID: &str = "autorun-unattributed-foothold";
/// The finding for a new or changed unattributed entry without a decisive shape.
pub const REVIEW_ID: &str = "autorun-new-unattributed";
/// The finding for an unattributed entry that came back after it was removed.
pub const RETURN_ID: &str = "autorun-entry-returned";

/// Find the unattributed entries whose program is shared by two or more unattributed entries.
/// Takes the entries, whether each key was attributed, and the disk. Returns their keys.
pub fn correlate(entries: &[AutorunEntry], attributed: &HashMap<SurrogateText, bool>, disk: &dyn Disk) -> HashSet<SurrogateText> {
    let unattributed_program = |entry: &AutorunEntry| {
        let program = entry.exec_path().filter(|program| !program.is_empty())?;
        (!attributed.get(&entry.key()).copied().unwrap_or(false)).then(|| normalised(&code_points(&disk.expand_user(Path::new(program)).to_string_lossy())))
    };
    let mut counts: HashMap<Vec<u32>, usize> = HashMap::new();
    for program in entries.iter().filter_map(unattributed_program) {
        *counts.entry(program).or_default() += 1;
    }
    entries
        .iter()
        .filter(|entry| unattributed_program(entry).is_some_and(|program| counts.get(&program).copied().unwrap_or(0) >= 2))
        .map(AutorunEntry::key)
        .collect()
}

/// Describe what an entry does in the words an operator acts on, never where it is. Takes the entry
/// and its attribution. Returns the description.
fn shape_of(entry: &AutorunEntry, attribution: &dyn AttributionFacts) -> SurrogateText {
    let mut tags: Vec<SurrogateStr<'_>> = entry.persistence.iter().map(SurrogateText::view).collect();
    if attribution.signed() == Some(false) {
        tags.push("unsigned".into());
    }
    if attribution.exec_class() == "untrusted" {
        tags.push("runs from a scratch path".into());
    }
    if tags.is_empty() { "no distinguishing shape".into() } else { joined(tags, ", ") }
}

/// Write a finding's detail around an entry's shape: the words before it, the shape, then the words
/// after it. Takes the three parts. Returns the detail.
fn around_shape(before: &str, shape: &SurrogateText, after: &str) -> SurrogateText {
    let mut detail = SurrogateTextBuilder::default();
    detail.push_str(before);
    detail.push_view(shape.view());
    detail.push_str(after);
    detail.finish()
}

/// Grade one entry from its four signals. Takes the entry, its attribution, its novelty, its
/// content signal and whether its payload is shared. Returns the finding, or None when it is clean.
pub fn grade(
    entry: &AutorunEntry,
    attribution: &dyn AttributionFacts,
    novel: Novelty,
    shape: &ContentSignal,
    correlated: bool,
) -> Option<HygieneIssue> {
    let is_new = matches!(novel, Novelty::New | Novelty::Changed | Novelty::Returned);
    let returned = novel == Novelty::Returned;
    let unattributed = !attribution.attributed();
    let strong = shape.hit || (unattributed && (correlated || (attribution.exec_class() == "untrusted" && !entry.persistence.is_empty())));
    if strong {
        let mut why = shape.reasons.clone();
        if correlated {
            why.push("shared payload across multiple autorun entries".to_string());
        }
        if returned {
            why.push("was removed and has come back".to_string());
        }
        let after = if why.is_empty() { ".".to_string() } else { format!(". It {}.", why.join("; ")) };
        let detail =
            around_shape("An autorun entry re-executes code no package, app or signed binary accounts for — ", &shape_of(entry, attribution), &after);
        let mut issue = HygieneIssue::new(
            FOOTHOLD_ID,
            "warning",
            "Unattributed autorun foothold (re-runs after the package is gone)",
            detail,
            format!("Confirm you installed it. If not, run `saw harden` and rotate credentials LAST — {WIPER_NOTE}."),
        );
        if why.iter().any(|reason| reason == SAW_HOOK_ALTERED || reason == SAW_HOOK_FOREIGN) {
            issue = issue.with_command("saw hook repair");
        }
        return Some(issue);
    }
    if unattributed && returned && entry.exec_path().is_some_and(|program| !program.is_empty()) {
        return Some(HygieneIssue::new(
            RETURN_ID,
            "warning",
            "An autorun entry came back after it was removed",
            around_shape(
                "An autorun entry that was gone has come back — ",
                &shape_of(entry, attribution),
                ". No package, app or signed binary accounts for it.",
            ),
            format!("Confirm you put it back. If not, run `saw harden` and rotate credentials LAST — {WIPER_NOTE}."),
        ));
    }
    if unattributed && is_new {
        let verb = if novel == Novelty::Changed { "changed" } else { "appeared" };
        return Some(HygieneIssue::new(
            REVIEW_ID,
            "info",
            "New unattributed autorun entry since your last audit",
            around_shape(&format!("An autorun entry {verb} that no package, app or signed binary accounts for — "), &shape_of(entry, attribution), "."),
            "Confirm you set it up. If not, run `saw harden`.",
        ));
    }
    None
}
