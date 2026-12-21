//! An amend outcome grades the operator's remaining work from its structure.

use saw_model::fix_report::amend_outcome::{BranchResult, OutcomeError, Reason, amended, refused};
use saw_model::fix_report::cause::Cause;

fn branch(name: &str, force_updated: bool) -> BranchResult {
    BranchResult { name: name.into(), force_updated, reason: None }
}

#[test]
fn a_clean_refusal_needs_no_review_and_any_other_cause_does() {
    assert!(!refused("o/r", Reason::bare(Cause::NoConfirmedPayload), "", Vec::new()).needs_review());
    assert!(refused("o/r", Reason::bare(Cause::NoRemote), "", Vec::new()).needs_review());
    let unsettled = refused("o/r", Reason::bare(Cause::NoConfirmedPayload), "", Vec::new()).with_checkout(vec!["c".into()], false);
    assert!(unsettled.needs_review());
}

#[test]
fn completion_follows_the_pushes() {
    let done = amended("o/r", "c", vec![branch("main", true)], Vec::new(), Vec::new(), "").unwrap();
    assert!(done.completed && !done.needs_review());
    let left = amended("o/r", "c", vec![branch("main", true), branch("dev", false)], Vec::new(), Vec::new(), "").unwrap();
    assert!(!left.completed && left.needs_review());
    assert_eq!(amended("o/r", "c", Vec::new(), Vec::new(), Vec::new(), ""), Err(OutcomeError::AmendTouchedNoBranch));
}

#[test]
fn every_cause_is_found_by_its_name() {
    for cause in Cause::ALL {
        assert_eq!(Cause::named(cause.name()), Some(*cause));
    }
    assert_eq!(Cause::named("no-such-cause"), None);
}
