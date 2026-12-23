//! Tests for a scan of one file of a folder and of the whole folder: the parts the judgement names,
//! its verdict, and whether the folder held nothing to read.

#![cfg(unix)]

#[allow(dead_code)]
mod support {
    pub mod planner_folders;
}

use std::fs;
use std::path::Path;

use saw_detect::matchers::Matcher;
use saw_detect::matchers::content::{ContentMatcher, Corroborators};
use saw_engine::examiner::local::GitAccess;
use saw_engine::examiner::matchers::MatcherSet;
use saw_engine::judge::Judgement;
use saw_engine::planner::{LocalPlanner, PlannedTarget};
use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_engine::scan::LocalScan;
use saw_git::Pass;
use saw_model::judgement::Outcome;
use saw_platform::deadline::Deadline;
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;
use support::planner_folders::{git_for, options, pattern};

/// Scan what a pattern names, like a run, giving its judgement.
fn scanned(isolated: &Isolated, named: &SurrogateText) -> Judgement {
    scanned_planned(isolated, named, PlannedTarget::clone)
}

/// Scan what a pattern names after changing its plan, like a run, giving its judgement.
fn scanned_planned(isolated: &Isolated, named: &SurrogateText, planned: impl Fn(&PlannedTarget) -> PlannedTarget) -> Judgement {
    let git = git_for(isolated);
    let pass = Pass::default();
    let options = options(&[]);
    let config = isolated.file("saw.yml", b"{}\n").unwrap();
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the folder", switches: Switches::default() };
    let policy = resolve(&request).policy.unwrap();
    let signatures = policy.signatures().only(|name| name == "content");
    let matchers = MatcherSet::new(vec![Box::new(ContentMatcher::new(Corroborators::new(Box::new(|_| Ok(false))))) as Box<dyn Matcher>]);
    let home = isolated.sandbox().env().home();
    let planner = LocalPlanner::new(&git, Some(&pass), home.clone(), &options);
    let plan = planner.resolve_local_targets(std::slice::from_ref(named)).unwrap();
    assert_eq!(plan.targets.len(), 1);
    let scan = LocalScan {
        planner: &planner,
        options: &options,
        signatures: &signatures,
        matchers: &matchers,
        allowlist: policy.allowlist(),
        home,
        git: Some(GitAccess { git: &git, pass: Some(&pass), scratch: isolated.sandbox().scratch(), copies: None }),
        date_findings: false,
        deadline: Deadline::none(),
    };
    scan.scan(&planned(&plan.targets[0]), &"target".into())
}

fn tree(isolated: &Isolated) -> std::path::PathBuf {
    let folder = isolated.folder("tree").unwrap();
    fs::write(folder.join("a.js"), "module.exports = 1;\n").unwrap();
    fs::write(folder.join("b.js"), "module.exports = 2;\n").unwrap();
    folder
}

#[test]
fn a_scan_of_one_file_names_it_and_keeps_its_verdict() {
    let isolated = Isolated::new("narrowed-file").unwrap();
    let folder = tree(&isolated);
    let judged = scanned(&isolated, &pattern(&folder.join("a.js")));
    assert_eq!(judged.outcome(), Outcome::Clean);
    assert!(judged.coverage().is_complete());
    assert!(!judged.coverage().reads_the_whole_subject());
    assert_eq!(judged.coverage().narrowed_to.len(), 1, "{:?}", judged.coverage().narrowed_to);
    assert!(judged.coverage().narrowed_to[0].ends_with("a.js"), "{:?}", judged.coverage().narrowed_to);
}

#[test]
fn a_scan_of_the_whole_folder_reads_the_whole_subject() {
    let isolated = Isolated::new("whole-folder").unwrap();
    let folder = tree(&isolated);
    let judged = scanned(&isolated, &pattern(Path::new(&folder)));
    assert_eq!(judged.outcome(), Outcome::Clean);
    assert!(judged.coverage().reads_the_whole_subject(), "{:?}", judged.coverage());
}

#[test]
fn a_scan_of_the_changes_since_a_commit_names_the_commit_and_no_narrowing() {
    let isolated = Isolated::new("changes-since-reading").unwrap();
    let folder = tree(&isolated);
    let since = "c".repeat(40);
    let judged = scanned_planned(&isolated, &pattern(Path::new(&folder)), |whole| whole.changes_since(since.clone(), vec!["a.js".into()], Vec::new()));
    assert_eq!(judged.outcome(), Outcome::Clean);
    assert_eq!(judged.coverage().changes_since.as_deref(), Some(since.as_str()));
    assert!(judged.coverage().narrowed_to.is_empty());
    assert!(!judged.coverage().reads_the_whole_subject());
}

#[test]
fn an_empty_folder_held_nothing_to_read_and_one_that_cannot_be_opened_is_unread() {
    use std::os::unix::fs::PermissionsExt;
    let isolated = Isolated::new("narrowed-empty").unwrap();
    let folder = isolated.folder("tree").unwrap();
    let judged = scanned(&isolated, &pattern(&folder));
    assert!(judged.held_nothing_to_read(), "{:?}", judged.error());
    let locked = isolated.folder("tree/locked").unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let opened = fs::read_dir(&locked).is_ok();
    let judged = scanned(&isolated, &pattern(&folder));
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(opened || !judged.held_nothing_to_read());
    fs::write(folder.join("a.js"), "module.exports = 1;\n").unwrap();
    assert!(!scanned(&isolated, &pattern(&folder)).held_nothing_to_read());
}
