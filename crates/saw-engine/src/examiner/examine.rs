//! Examines one local target: runs every matcher its signatures name and gathers what they found,
//! with what could not be read.

use saw_detect::signatures::Signatures;
use saw_model::judgement::Source;

use crate::examiner::local::LocalTarget;
use crate::examiner::matcher_runs::{MatcherFindings, run_matchers};
use crate::examiner::matchers::MatcherSet;
use crate::judge::Evidence;

/// Examine a local target. Takes the target, the matchers and the signatures. Returns what each
/// matcher found, in the order the signatures name the matchers, with the target's read errors and
/// notes. A matcher that cannot read a file has that file recorded unread and is run again without
/// it. A matcher that cannot go on is recorded unread under its name, and the other matchers run.
/// Each git command a matcher's pass did not run, or that did not answer, is recorded unread under
/// the matcher's name after what the matcher recorded, as main records it.
pub fn examine(target: &LocalTarget<'_>, matchers: &MatcherSet, signatures: &Signatures) -> Evidence {
    let MatcherFindings { order, by_matcher } = run_matchers(target, matchers, signatures);
    let gaps = target.folder().gaps();
    Evidence {
        target: target.folder().display().to_string(),
        source: Source::Local,
        by_matcher,
        matcher_order: order,
        read_errors: gaps.read_errors(),
        coverage_notes: gaps.coverage_notes(),
        merges_left_unchecked: target.merges_left_unchecked(),
        checkout: target.checkout_evidence(),
    }
}
