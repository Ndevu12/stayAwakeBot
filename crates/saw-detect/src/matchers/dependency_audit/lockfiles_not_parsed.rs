//! Names the lockfiles that did not parse, in the scan's notes.

use crate::matchers::{FilePath, Target};

const NAMED_AT_MOST: usize = 5;

/// Note each lockfile that did not parse, by name up to a few, then by their number.
pub(crate) fn note_not_parsed(target: &dyn Target, lockfiles: &[FilePath]) {
    let mut names: Vec<&str> = lockfiles.iter().map(FilePath::shown).collect();
    names.sort_unstable();
    for name in names.iter().take(NAMED_AT_MOST) {
        target.record_coverage_note(format!("The lockfile {name} cannot be read. Create it again with your package manager, then scan again to check the packages it lists."));
    }
    if let Some(more) = names.len().checked_sub(NAMED_AT_MOST).filter(|more| *more > 0) {
        target.record_coverage_note(format!("{more} more lockfile(s) cannot be read. Create them again too, then scan again."));
    }
}
