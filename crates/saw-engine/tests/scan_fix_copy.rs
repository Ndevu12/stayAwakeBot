//! Tests for a scan of a copy of a repository's files planned with that repository and a revision:
//! the merge that brought in a payload is found from the repository's history.

#![cfg(unix)]

#[allow(dead_code)]
mod support {
    pub mod planner_folders;
    pub mod real_repositories;
}

use std::fs;
use std::path::Path;

use saw_detect::matchers::Matcher;
use saw_detect::matchers::content::Corroborators;
use saw_detect::matchers::git_history::{GitHistoryMatcher, Limits};
use saw_detect::obfuscation::analyze_delta;
use saw_engine::examiner::local::GitAccess;
use saw_engine::examiner::matchers::MatcherSet;
use saw_engine::planner::{LocalPlanner, PlannedTarget, RepositoryRevision, SettingsOf, TargetKind};
use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_engine::scan::LocalScan;
use saw_git::Pass;
use saw_model::finding::Finding;
use saw_platform::deadline::Deadline;
use saw_platform::sandbox::Isolated;
use support::planner_folders::{git_for, options};
use support::real_repositories::{committed, git};

/// Give the text the marker signature names, built when the test runs.
fn marker() -> String {
    ["fix", "copy", "marker"].join("-")
}

/// Give the signatures: the marker, confirmed, and the evil-merge signature.
fn signatures_text() -> String {
    format!(
        "signatures:\n  - {{id: copy-marker, category: c, severity: critical, matcher: content, description: d, confidence: confirmed, pattern: \"{}\"}}\n  - {{id: evil-merge-payload, category: evil-merge, severity: critical, matcher: git-history, confidence: confirmed, kind: evil-merge, description: d, remediation: report}}\n",
        marker()
    )
}

/// Build a repository whose last commit merges a side branch and brings in a file holding the
/// marker. Gives the repository, its files at the merge and the merge commit.
fn repository_with_an_evil_merge(isolated: &Isolated) -> (std::path::PathBuf, Vec<(&'static str, String)>, String) {
    let repo = isolated.folder("repo").unwrap();
    git(isolated, &repo, &["init", "-q", "-b", "main"]);
    committed(isolated, &repo, &[("README.md", "readme\n")], "start");
    git(isolated, &repo, &["checkout", "-q", "-b", "side"]);
    committed(isolated, &repo, &[("side.js", "side\n")], "side");
    git(isolated, &repo, &["checkout", "-q", "main"]);
    committed(isolated, &repo, &[("main.js", "main\n")], "main");
    git(isolated, &repo, &["merge", "-q", "--no-ff", "--no-commit", "side"]);
    let born = format!("var note = \"{}\";\n", marker());
    committed(isolated, &repo, &[("born.js", &born)], "Merge branch side");
    let merge = git(isolated, &repo, &["rev-parse", "HEAD"]);
    let files = vec![("README.md", "readme\n".to_string()), ("side.js", "side\n".to_string()), ("main.js", "main\n".to_string()), ("born.js", born)];
    (repo, files, merge)
}

/// Give the findings of a scan of a planned target by the git-history matcher alone.
fn findings_of(isolated: &Isolated, planned: &PlannedTarget) -> Vec<Finding> {
    let git_runner = git_for(isolated);
    let pass = Pass::default();
    let options = options(&[]);
    isolated.file("signatures.yml", signatures_text().as_bytes()).unwrap();
    let config = isolated.file("signatures-saw.yml", b"settings:\n  signatures_path: signatures.yml\n").unwrap();
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the folder", switches: Switches::default() };
    let policy = resolve(&request).policy.unwrap();
    let every: Vec<_> = policy.signatures().every_signature().into_iter().cloned().collect();
    let corroborators = Corroborators::new(Box::new(|_| Ok(false)));
    let matchers = MatcherSet::new(vec![Box::new(GitHistoryMatcher::new(Box::new(analyze_delta), corroborators, every, Limits::default())) as Box<dyn Matcher>]);
    let home = isolated.sandbox().env().home();
    let planner = LocalPlanner::new(&git_runner, Some(&pass), home.clone(), &options);
    let scan = LocalScan {
        planner: &planner,
        options: &options,
        signatures: policy.signatures(),
        matchers: &matchers,
        allowlist: policy.allowlist(),
        home,
        git: Some(GitAccess { git: &git_runner, pass: Some(&pass), scratch: isolated.sandbox().scratch(), copies: None }),
        date_findings: false,
        deadline: Deadline::none(),
    };
    scan.scan(planned, &"copy".into()).findings().to_vec()
}

/// Give the merge commits the findings name as bringing in a payload.
fn evil_merges(findings: &[Finding]) -> Vec<Option<String>> {
    findings.iter().filter(|finding| finding.vector.as_deref() == Some("evil-merge")).map(|finding| finding.commit_sha.clone()).collect()
}

#[test]
fn a_copy_planned_as_its_repository_at_a_revision_finds_the_evil_merge_a_plain_folder_misses() {
    let isolated = Isolated::new("scan-fix-copy").unwrap();
    let (repo, files, merge) = repository_with_an_evil_merge(&isolated);
    let copy = isolated.folder("copy").unwrap();
    for (name, text) in &files {
        fs::write(copy.join(name), text).unwrap();
    }

    let as_its_repository = PlannedTarget::fix_copy(copy.clone(), repo.clone(), "main".into());
    let as_a_folder = PlannedTarget::whole(copy.clone(), TargetKind::Directory);

    assert_eq!(evil_merges(&findings_of(&isolated, &as_its_repository)), vec![Some(merge)]);
    assert_eq!(evil_merges(&findings_of(&isolated, &as_a_folder)), Vec::<Option<String>>::new());
}

#[test]
fn a_fix_copy_is_a_whole_repository_read_from_the_copy_with_its_history_read_from_the_repository() {
    let planned = PlannedTarget::fix_copy("/copy".into(), "/repository".into(), "origin/main".into());
    assert_eq!((planned.root.as_path(), planned.kind, planned.include_only.as_ref(), planned.within.as_ref()), (Path::new("/copy"), TargetKind::Repository, None, None));
    assert_eq!(planned.stands_for, Some(RepositoryRevision { repository: "/repository".into(), revision: "origin/main".into(), settings_of: SettingsOf::TheRepository }));
    assert_eq!(planned.history_folder(), Path::new("/repository"));
    assert_eq!(PlannedTarget::whole("/copy".into(), TargetKind::Repository).history_folder(), Path::new("/copy"));
}

#[test]
fn a_branch_copy_is_judged_with_the_copy_s_own_git_settings() {
    let planned = PlannedTarget::branch_copy("/copy".into(), "/repository".into(), "main".into());
    assert_eq!(planned.stands_for.as_ref().map(|stands_for| &stands_for.settings_of), Some(&SettingsOf::TheCopy));
    assert_eq!(planned.history_folder(), Path::new("/repository"));
    let fix = PlannedTarget::fix_copy("/copy".into(), "/repository".into(), "main".into());
    assert_eq!(fix.stands_for.map(|stands_for| stands_for.settings_of), Some(SettingsOf::TheRepository));
}
