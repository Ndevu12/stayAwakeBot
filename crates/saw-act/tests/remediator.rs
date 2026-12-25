//! Tests grading, tallying and labelling a fix run's outcomes through the public interface.

use std::path::Path;

use saw_act::remediator::{
    FixOutcome, FixStatus, Grade, bases_for, board_detail, fix_status, fix_tag, fix_tally, item_label, named_but_absent, review,
    shown_from_home,
};
use saw_platform::sandbox::Isolated;

fn graded(grade: Grade, acted: bool) -> FixOutcome<()> {
    FixOutcome { summary: String::new(), grade, acted, repository: String::new(), verdict: None }
}

#[test]
fn each_grade_is_tagged_tallied_and_ends_the_run_as_it_should() {
    let outcomes = [graded(Grade::Done, true), graded(Grade::Done, false), graded(Grade::HistoryRemains, true), review("x".into(), "x")];
    let tags: Vec<&str> = outcomes.iter().map(fix_tag).collect();
    assert_eq!(tags, ["[cleaned ]", "[clean   ]", "[history ]", "[review  ]"]);
    assert_eq!(fix_tally(&outcomes), "\nProcessed 4 repositories; 1 need review; 1 still carry it in their history.");
    assert_eq!(fix_status(&outcomes), FixStatus::Incomplete);
    assert_eq!(fix_status(&outcomes[..3]), FixStatus::Findings);
    assert_eq!(fix_status(&outcomes[..1]), FixStatus::Clean);
    assert_eq!(fix_tally(&outcomes[..1]), "\nProcessed 1 repository.");
}

#[test]
fn a_repository_with_only_something_suspicious_left_ends_the_run_well_and_is_not_tagged_clean() {
    let outcomes = [graded(Grade::Suspicious, false), graded(Grade::Suspicious, true), graded(Grade::Done, false)];
    assert_eq!(outcomes.iter().map(fix_tag).collect::<Vec<_>>(), ["[suspect ]", "[suspect ]", "[clean   ]"]);
    assert_eq!(fix_tally(&outcomes), "\nProcessed 3 repositories; 2 with only suspicious findings left.");
    assert_eq!(fix_status(&outcomes), FixStatus::Clean);
}

#[test]
fn a_repository_is_labelled_once_on_the_board() {
    assert_eq!(board_detail("~/a", "~/a: cleaned"), "cleaned");
    assert_eq!(board_detail("~/a", "~/a"), "~/a");
    assert_eq!(board_detail("~/a", "other"), "other");
    assert_eq!(item_label("~/a", Some("dev")), "~/a@dev");
    assert_eq!(shown_from_home(Path::new("/home/me/code"), Path::new("/home/me")), "~/code");
}

#[test]
fn a_named_branch_missing_locally_and_on_origin_is_refused() {
    let known = ["refs/heads/dev", "refs/remotes/origin/rel"];
    let (bases, missing) = bases_for(&["dev".into(), "rel".into(), "nope".into()], |name| known.contains(&name));
    assert_eq!(bases, [Some("dev".to_string()), Some("rel".to_string())]);
    assert_eq!(missing, ["nope"]);
    assert_eq!(bases_for(&[], |_| false), (vec![None], Vec::new()));
}

#[test]
fn a_named_path_that_is_not_there_is_reported_and_a_glob_is_not() {
    let isolated = Isolated::new("remediator-paths").unwrap();
    let home = isolated.folder("home").unwrap();
    isolated.folder("home/code").unwrap();
    let named = ["~/code".into(), "~/gone".into(), "x*".into()];
    assert_eq!(named_but_absent(&named, &home), ["~/gone"]);
}
