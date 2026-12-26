//! Tests for scanning a repository whose configuration every git command would wait on: what git
//! was not run for is a gap of the scan, and the files on disk are matched whatever git says.

#![cfg(unix)]

#[allow(dead_code)]
mod support {
    pub mod planner_folders;
}

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use saw_detect::matchers::Matcher;
use saw_detect::matchers::content::{ContentMatcher, Corroborators};
use saw_detect::matchers::symlink::SymlinkMatcher;
use saw_engine::examiner::local::GitAccess;
use saw_engine::examiner::matchers::MatcherSet;
use saw_engine::judge::Judgement;
use saw_engine::planner::LocalPlanner;
use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_engine::scan::LocalScan;
use saw_git::owned_repository::make_owned_repository;
use saw_git::{Pass, disown, own};
use saw_model::judgement::Outcome;
use saw_platform::deadline::Deadline;
use saw_platform::files::answers_in_other_letters;
use saw_platform::sandbox::Isolated;
use support::planner_folders::{git_directory, git_for, options, pattern};

/// The matchers these tests examine with: one that asks git where hooks run from, and one that
/// reads files only.
const EXAMINED: [&str; 2] = ["symlink", "content"];

/// Build the inert loader sample saw confirms, from its pieces, like the suite's samples. Returns
/// its line.
fn loader_line() -> String {
    ["glo", "bal['!']='inert';", "var _$_", "1e42= 'inert';", "func", "tion s", "fL(w){return w}; var x =s",
     "fL(\"inert\"); ", "glo", "bal[_$_", "1e42[0]]= req", "uire;", "String.from", "CharCode(127);"]
        .concat()
}

/// Make the settings of a git folder include a named pipe: every git command there would wait.
/// Takes the sandbox and the git folder.
fn include_a_pipe(isolated: &Isolated, git_folder: &Path) {
    let pipe = isolated.pipe("waiting/pipe").unwrap();
    let settings = git_folder.join("config");
    let mut text = fs::read_to_string(&settings).unwrap_or_default();
    text.push_str(&format!("[include]\n\tpath = {}\n", pipe.display()));
    fs::write(settings, text).unwrap();
}

/// Scan one folder within a pass, like a run. Takes the sandbox, the folder and the matchers to
/// examine with. Returns its judgement and the pass.
fn scanned(isolated: &Isolated, folder: &Path, examined: &[&str]) -> (Judgement, Pass) {
    let git = git_for(isolated);
    let pass = Pass::default();
    let options = options(&[]);
    let config = isolated.file("saw.yml", b"{}\n").unwrap();
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the folder", switches: Switches::default() };
    let policy = resolve(&request).policy.unwrap();
    let signatures = policy.signatures().only(|name| examined.contains(&name));
    let matchers = MatcherSet::new(vec![
        Box::new(ContentMatcher::new(Corroborators::new(Box::new(|_| Ok(false))))) as Box<dyn Matcher>,
        Box::new(SymlinkMatcher::new(Box::new(|_| false))),
    ]);
    let home = isolated.sandbox().env().home();
    let judged = {
        let planner = LocalPlanner::new(&git, Some(&pass), home.clone(), &options);
        let plan = planner.resolve_local_targets(&[pattern(folder)]).unwrap();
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
        scan.scan(&plan.targets[0], &"target".into())
    };
    (judged, pass)
}

fn found_paths(judged: &Judgement) -> Vec<(String, String)> {
    judged.findings().iter().map(|finding| (finding.signature_id.clone(), finding.path.with_surrogates_replaced())).collect()
}

/// Make a repository with a working tree. Takes the sandbox. Returns its folder.
fn work_tree_repository(isolated: &Isolated) -> PathBuf {
    let git = git_for(isolated);
    let repo: PathBuf = isolated.folder("repo").unwrap();
    own(&repo);
    make_owned_repository(&git, &repo).unwrap();
    disown(&repo);
    repo
}

/// Give the gap a repository git could not list leaves on a disk that takes two names for one, none on another disk.
fn case_blind_gap(repo: &Path) -> Option<String> {
    answers_in_other_letters(&repo.join(".git"))
        .then(|| ".git: git could not list the files of this repository, and this disk can show one file in the place of another".to_string())
}

#[test]
fn a_matcher_that_git_was_not_run_for_leaves_a_gap_in_main_s_words() {
    let isolated = Isolated::new("would-wait-links").unwrap();
    let repo = work_tree_repository(&isolated);
    fs::write(repo.join(".git/config"), format!("{}[core]\n\thooksPath = myhooks\n", fs::read_to_string(repo.join(".git/config")).unwrap())).unwrap();
    fs::create_dir_all(repo.join("myhooks")).unwrap();
    symlink("myhooks", repo.join("evil")).unwrap();
    include_a_pipe(&isolated, &repo.join(".git"));
    let (judged, pass) = scanned(&isolated, &repo, &EXAMINED);
    assert!(pass.stalled().iter().any(|line| line.starts_with("git rev-parse was not run")));
    assert_eq!(judged.outcome(), Outcome::NotVerified);
    let waits = |sub: &str| format!("git {sub} was not run: every git command would wait on the configuration of {}", repo.display());
    let gaps: Vec<String> = case_blind_gap(&repo).into_iter().chain([waits("rev-list"), format!("symlink: {}", waits("rev-parse"))]).collect();
    assert_eq!(judged.error(), Some(format!("{} path(s) unreadable: {}", gaps.len(), gaps.join(", "))));
}

#[test]
fn a_git_folder_git_says_nothing_about_has_its_files_on_disk_matched() {
    let isolated = Isolated::new("would-wait-bareness").unwrap();
    let folder = isolated.folder("unknown").unwrap();
    git_directory(&folder);
    include_a_pipe(&isolated, &folder);
    fs::write(folder.join("index.js"), loader_line() + "\n").unwrap();
    let (judged, _) = scanned(&isolated, &folder, &EXAMINED);
    assert_eq!(judged.outcome(), Outcome::Infected);
    assert!(found_paths(&judged).iter().any(|(_, path)| path == "index.js"), "{:?}", found_paths(&judged));
    let waits = |matcher: &str, sub: &str| format!("{matcher}: git {sub} was not run: every git command would wait on the configuration of {}", folder.display());
    let gaps = [waits("content", "rev-list"), waits("symlink", "rev-parse"), "the files of HEAD".to_string()];
    assert_eq!(judged.error(), Some(format!("3 path(s) unreadable: {}", gaps.join(", "))));
}

#[test]
fn git_not_run_outside_every_matcher_leaves_a_gap() {
    let isolated = Isolated::new("would-wait-checkout").unwrap();
    let repo = work_tree_repository(&isolated);
    fs::write(repo.join("index.js"), "export const ok = 1;\n").unwrap();
    include_a_pipe(&isolated, &repo.join(".git"));
    let (judged, _) = scanned(&isolated, &repo, &["content"]);
    assert_eq!(judged.outcome(), Outcome::NotVerified);
    let gap = format!("git rev-list was not run: every git command would wait on the configuration of {}", repo.display());
    let gaps: Vec<String> = case_blind_gap(&repo).into_iter().chain([gap]).collect();
    assert_eq!(judged.error(), Some(format!("{} path(s) unreadable: {}", gaps.len(), gaps.join(", "))));
    assert!(judged.notes().iter().all(|note| !note.with_surrogates_replaced().starts_with("This covers the files checked out now,")));
}
