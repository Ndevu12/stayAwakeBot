//! Examines one local target: runs every matcher its signatures name and gathers what they found,
//! with what could not be read.

use std::collections::HashMap;

use saw_detect::matchers::{Matcher, MatcherError, Target};
use saw_detect::signatures::{Signature, Signatures};
use saw_git::stalls_recorded;
use saw_model::finding::Finding;
use saw_model::judgement::Source;

use crate::examiner::local::LocalTarget;
use crate::examiner::matchers::MatcherSet;
use crate::judge::Evidence;

/// Examine a local target. Takes the target, the matchers and the signatures. Returns what each
/// matcher found, in the order the signatures name the matchers, with the target's read errors and
/// notes. A matcher that cannot read a file has that file recorded unread and is run again without
/// it. A matcher that cannot go on is recorded unread under its name, and the other matchers run.
/// Each git command a matcher's pass did not run, or that did not answer, is recorded unread under
/// the matcher's name after what the matcher recorded, as main records it.
pub fn examine(target: &LocalTarget<'_>, matchers: &MatcherSet, signatures: &Signatures) -> Evidence {
    let order: Vec<String> = signatures.groups().iter().map(|(name, _)| name.clone()).collect();
    let mut by_matcher = HashMap::new();
    let mut whole = None;
    for name in &order {
        let Some(matcher) = matchers.get(name) else { continue };
        let reads = if matcher.partitionable() { target } else { &*whole.get_or_insert_with(|| target.unnarrowed()) };
        let (found, stalled) = stalls_recorded(|| findings_of(matcher, reads, signatures.for_matcher(name)));
        for why in stalled {
            reads.record_unread(format!("{name}: {why}"));
        }
        by_matcher.insert(name.clone(), found);
    }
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

/// Run one matcher over a target until it reads every file it can. Takes the matcher, the target
/// and the signatures it is served. Returns its findings. Each git command the matcher's last run
/// did not get answered is recorded unread under the matcher's name.
fn findings_of(matcher: &dyn Matcher, target: &LocalTarget<'_>, served: &[Signature]) -> Vec<Finding> {
    loop {
        let mark = target.mark();
        let stalls_before = target.git_stalls().len();
        match matcher.scan(target, served) {
            Ok(found) => {
                record_stalls(matcher, target, stalls_before);
                return found.into_iter().map(|matched| Finding { matched_text: matched.matched_text, ..matched.finding }).collect();
            }
            Err(MatcherError::Unreadable { path, error }) if !target.is_set_aside(&path) => {
                target.rewind(mark);
                target.record_unread(format!("{}: {path}: {error}", matcher.handles()));
                target.set_aside(path);
            }
            Err(error) => {
                target.record_unread(format!("{}: {error}", matcher.handles()));
                record_stalls(matcher, target, stalls_before);
                return Vec::new();
            }
        }
    }
}

/// Record unread, under a matcher's name, each git command its run did not get answered. Takes the
/// matcher, the target and how many such commands the pass held before the run.
fn record_stalls(matcher: &dyn Matcher, target: &LocalTarget<'_>, stalls_before: usize) {
    for stalled in target.git_stalls().into_iter().skip(stalls_before) {
        target.record_unread(format!("{}: {stalled}", matcher.handles()));
    }
}
