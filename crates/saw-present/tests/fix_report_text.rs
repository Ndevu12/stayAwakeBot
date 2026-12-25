//! The fix's report text names what moved, what did not, and what a submit left behind.

use saw_model::fix_report::amend_outcome::{BranchResult, Reason, amended, refused};
use saw_model::fix_report::cause::Cause;
use saw_model::fix_report::submit_result::{SubmitKind, SubmitResult};
use saw_present::fix_report::amend_line::render_amend_line;
use saw_present::fix_report::submit_text::{PARTIAL_MARK, render_submit};

#[test]
fn a_refusal_says_nothing_moved_and_why() {
    let outcome = refused("o/r", Reason::with(Cause::ManyConfirmedCommits, "2", "a, b"), "", Vec::new());
    assert_eq!(render_amend_line(&outcome), "o/r: nothing was force-updated \u{2014} 2 confirmed past commits (a, b)");
}

#[test]
fn a_branch_left_behind_leads_with_the_remote_not_fully_updated() {
    let left = BranchResult { name: "dev".into(), force_updated: false, reason: Some(Reason::bare(Cause::RemoteDidNotMove)) };
    let outcome = amended("o/r", "", vec![left], Vec::new(), Vec::new(), "").unwrap();
    let line = "o/r: 'dev' was not force-updated; the remote was not fully updated; the remote branch did not move";
    assert_eq!(render_amend_line(&outcome), line);
}

#[test]
fn an_author_written_another_way_is_told_and_leaves_nothing_to_do() {
    let moved = BranchResult { name: "main".into(), force_updated: true, reason: None };
    let outcome = amended("o/r", "", vec![moved], vec![Reason::with(Cause::AuthorsWrittenAnotherWay, "2", "")], Vec::new(), "").unwrap();
    assert_eq!(render_amend_line(&outcome), "o/r: force-updated 'main'; on 2 of the new commits git wrote the author another way than recorded");
    assert!(!outcome.needs_review());
}

#[test]
fn a_partial_fix_is_marked_where_its_line_does_not_say_so() {
    let refused_pr = SubmitResult::of(SubmitKind::PullRequestNotCreated);
    let line = render_submit(&refused_pr, "o/r", "main", true, "security/auto-clean-main");
    assert!(line.starts_with("o/r: branch pushed but PR API call failed"));
    assert!(line.contains("`saw discard --branch --remote o/r`"));
    assert!(line.ends_with(PARTIAL_MARK));
}
