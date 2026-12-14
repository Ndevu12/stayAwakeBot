//! Builds what the next run reads: this run's entries, the earlier entries carried while their
//! absence is unconfirmed, and the removals remembered within a bound.

use std::path::Path;

use saw_utils::encodings::surrogate_text::SurrogateText;

use super::super::entry::{AutorunEntry, DirectoryListing, STAYS_REMOVED};
use super::{Baseline, Remembered, Seen};

/// The most removals, and the most unconfirmed earlier entries, the baseline remembers.
pub const MAX_REMEMBERED: usize = 256;

/// What the next run reads: the entry map, the removal record, and how many earlier removals did
/// not fit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextState {
    pub entries: Remembered<Seen>,
    pub removed: Remembered<SurrogateText>,
    pub dropped: usize,
}

/// Build what the next run reads. Takes this run's entries, the baseline they were graded against,
/// what each folder listed whole held, and the moment to stamp a new removal with. Returns it.
pub fn next_state(entries: &[AutorunEntry], base: &Baseline, listing: &DirectoryListing, now: &str) -> NextState {
    let mut keep: Remembered<Seen> = Remembered::default();
    for entry in entries {
        keep.insert(entry.key(), Seen { digest: SurrogateText::from(entry.digest()), location: entry.location.clone(), observed: true });
    }
    if !base.trusted() {
        return NextState { entries: keep, removed: Remembered::default(), dropped: 0 };
    }
    let mut fresh: Remembered<SurrogateText> = Remembered::default();
    let mut carried_forward = 0;
    for (key, was) in base.entries.iter() {
        if keep.contains(key) || (!was.location.is_empty() && !STAYS_REMOVED.contains(&was.location.as_str())) {
            continue;
        }
        if confirmed_gone(key, listing) {
            fresh.insert(key.clone(), SurrogateText::from(now));
        } else if !was.location.is_empty() && carried_forward < MAX_REMEMBERED {
            keep.insert(key.clone(), Seen { observed: false, ..was.clone() });
            carried_forward += 1;
        }
    }
    let mut carried: Remembered<SurrogateText> = Remembered::default();
    for (key, when) in base.removed.iter() {
        if !keep.contains(key) && !fresh.contains(key) {
            carried.insert(key.clone(), when.clone());
        }
    }
    let (removed, dropped) = bounded(&fresh, &carried);
    NextState { entries: keep, removed, dropped }
}

/// Tell whether an entry is known to have gone: its folder was listed whole this run and its name
/// was not in it, or is now a folder. Takes its key and the listing. Returns the answer.
fn confirmed_gone(key: &SurrogateText, listing: &DirectoryListing) -> bool {
    let Some(path) = key_path(key) else { return false };
    let parent = match path.parent() {
        Some(parent) if parent.as_os_str().is_empty() => Path::new(".").to_path_buf(),
        Some(parent) => parent.to_path_buf(),
        None => path.clone(),
    };
    let Some(held) = listing.get(&parent) else { return false };
    match path.file_name() {
        Some(name) if held.contains(name) => path.is_dir(),
        _ => true,
    }
}

#[cfg(unix)]
fn key_path(key: &SurrogateText) -> Option<std::path::PathBuf> {
    saw_platform::files::path_of_text(key)
}

#[cfg(not(unix))]
fn key_path(key: &SurrogateText) -> Option<std::path::PathBuf> {
    Some(std::path::PathBuf::from(key.with_surrogates_replaced()))
}

/// Fit this run's removals and earlier ones into the bound, each with a reserved share. Takes both.
/// Returns the bounded record and how many earlier removals did not fit.
fn bounded(fresh: &Remembered<SurrogateText>, carried: &Remembered<SurrogateText>) -> (Remembered<SurrogateText>, usize) {
    let mut out: Remembered<SurrogateText> = Remembered::default();
    for (key, when) in fresh.iter().take(MAX_REMEMBERED / 2) {
        out.insert(key.clone(), when.clone());
    }
    for (key, when) in carried.iter().chain(fresh.iter()) {
        if out.len() >= MAX_REMEMBERED {
            break;
        }
        out.insert_if_absent(key.clone(), when.clone());
    }
    let dropped = carried.iter().filter(|(key, _)| !out.contains(key)).count();
    (out, dropped)
}
