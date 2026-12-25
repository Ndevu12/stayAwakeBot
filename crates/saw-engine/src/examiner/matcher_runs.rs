//! Runs every matcher a target's signatures name over it, each until it reads every file it can,
//! and records what a matcher's pass left unread.

use std::collections::HashMap;

use saw_detect::matchers::{FilePath, Matcher, MatcherError, Target};
use saw_detect::signatures::{Signature, Signatures};
use saw_git::stalls_recorded;
use saw_platform::deadline::finished_before_deadline;
use saw_model::finding::Finding;

use crate::examiner::matchers::MatcherSet;

/// A target the matchers can be run over again without a file one of them could not read.
pub trait Examined: Target + Sized {
    /// How much the target's records held at one moment.
    type Mark: Copy;

    /// Return the target read in full, or None for one read in full already.
    fn unnarrowed(&self) -> Option<Self>;

    /// Mark how much the target's records hold. Returns the mark.
    fn mark(&self) -> Self::Mark;

    /// Drop what the target recorded after a mark. Takes the mark.
    fn rewind(&self, mark: Self::Mark);

    /// Leave a file out of every reading of the target. Takes its name.
    fn set_aside(&self, name: FilePath);

    /// Tell whether a file is left out of every reading of the target. Takes its name. Returns it.
    fn is_set_aside(&self, name: &FilePath) -> bool;
}

/// What the matchers found in a target: each matcher's findings, the matchers in the order the
/// signatures name them, whether one of them stopped before it had an answer for every file, and
/// whether the deadline stopped them before the last one ended.
pub struct MatcherFindings {
    pub order: Vec<String>,
    pub by_matcher: HashMap<String, Vec<Finding>>,
    pub one_stopped: bool,
    pub out_of_time: bool,
}

/// Run each matcher the signatures name over a target until its deadline, giving what each one that
/// ended found and recording under its name each git command its pass did not run.
pub fn run_matchers<T: Examined>(target: &T, matchers: &MatcherSet, signatures: &Signatures) -> MatcherFindings {
    let order: Vec<String> = signatures.groups().iter().map(|(name, _)| name.clone()).collect();
    let mut by_matcher = HashMap::new();
    let mut whole: Option<Option<T>> = None;
    let mut one_stopped = false;
    for name in &order {
        if target.deadline().passed() {
            return MatcherFindings { order, by_matcher, one_stopped, out_of_time: true };
        }
        let Some(matcher) = matchers.get(name) else { continue };
        let reads = if matcher.partitionable() { target } else { whole.get_or_insert_with(|| target.unnarrowed()).as_ref().unwrap_or(target) };
        let mark = reads.mark();
        let Some((found, stalled)) = finished_before_deadline(|| stalls_recorded(|| findings_of(matcher, reads, signatures.for_matcher(name)))) else {
            reads.rewind(mark);
            return MatcherFindings { order, by_matcher, one_stopped, out_of_time: true };
        };
        one_stopped = one_stopped || found.is_none() || !stalled.is_empty();
        for why in stalled {
            reads.record_unread(format!("{name}: {why}"));
        }
        by_matcher.insert(name.clone(), found.unwrap_or_default());
    }
    MatcherFindings { order, by_matcher, one_stopped, out_of_time: false }
}

/// Run one matcher over a target, setting aside each file it cannot read and running it again.
/// Give its findings, None when it stopped on an error that names no file.
fn findings_of<T: Examined>(matcher: &dyn Matcher, target: &T, served: &[Signature]) -> Option<Vec<Finding>> {
    loop {
        let mark = target.mark();
        match matcher.scan(target, served) {
            Ok(found) => return Some(found.into_iter().map(|matched| Finding { matched_text: matched.matched_text, ..matched.finding }).collect()),
            Err(MatcherError::Unreadable { path, error }) if !target.is_set_aside(&path) => {
                target.rewind(mark);
                target.record_unread(format!("{}: {}: {error}", matcher.handles(), path.shown()));
                target.set_aside(path);
            }
            Err(error) => {
                target.record_unread(format!("{}: {error}", matcher.handles()));
                return None;
            }
        }
    }
}
