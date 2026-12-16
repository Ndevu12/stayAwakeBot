//! Joins the two readings of a git folder git says nothing about: the files HEAD holds, with the
//! gap left when they could not be read, and the files on disk. Main reads only the files HEAD
//! holds there, and misses a finding on disk.

use std::collections::HashSet;

use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::judge::Evidence;

/// Join what the files on disk gave to what the files HEAD holds gave. Takes both examinations.
/// Returns the first, holding each finding of the second whose signature and path it lacks, as
/// main joins what it reads beside a target, every read error of both, and each note once.
pub(super) fn with_the_files_on_disk(mut stored: Evidence, on_disk: Evidence) -> Evidence {
    for (name, found) in on_disk.by_matcher {
        let kept = stored.by_matcher.entry(name).or_default();
        let known: HashSet<(String, SurrogateText)> = kept.iter().map(|finding| (finding.signature_id.clone(), finding.path.clone())).collect();
        kept.extend(found.into_iter().filter(|finding| !known.contains(&(finding.signature_id.clone(), finding.path.clone()))));
    }
    stored.read_errors.extend(on_disk.read_errors);
    for note in on_disk.coverage_notes {
        if !stored.coverage_notes.contains(&note) {
            stored.coverage_notes.push(note);
        }
    }
    stored.merges_left_unchecked.extend(on_disk.merges_left_unchecked);
    stored.out_of_time |= on_disk.out_of_time;
    for part in on_disk.narrowed_to {
        if !stored.narrowed_to.contains(&part) {
            stored.narrowed_to.push(part);
        }
    }
    stored
}
