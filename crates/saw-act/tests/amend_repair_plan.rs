//! Tests the repair plan of `saw fix amend` through the public interface, each in a sandbox of its own.

#[path = "../../saw-git/tests/support/mod.rs"]
mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use saw_act::amend::plan::{
    PlanRepo, Purges, Removals, Scheduled, Stop, Substitutes, checkout_in_the_way, clean_ancestor, delivered_removals, former_paths, refs_still_reaching,
    register_blob_removal, register_merge_file_removal, register_purge, register_removal, register_substitute, register_supply,
};
use saw_act::remediation::oracle::ContentJudge;
use saw_git::history::GitRepo;
use saw_git::history::reads::{Entry, ObjectReads};
use saw_git::own_view::OwnView;
use saw_git::{Folders, Git};
use saw_model::fix_report::cause::Cause;
use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_text::SurrogateText;

/// The start of the payload sample, written backwards and turned round at run time.
fn mark() -> String {
    "'=]'!'[labolg".chars().rev().collect::<String>()
}

fn payload(name: &str) -> String {
    format!("{}{name}aGVsbG8gd29ybGQ';\n", mark())
}

struct SampleJudge;

impl ContentJudge for SampleJudge {
    fn confirms(&self, content: &[u8], _path: &str, _is_symlink: bool) -> Option<String> {
        String::from_utf8_lossy(content).contains(&mark()).then(|| "payload".to_string())
    }
}

fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

fn run(git: &Git, repo: &Path, args: &[&str]) -> String {
    support::fixture_git(&git.inherited, repo, args, &[]).trim().to_string()
}

fn new_repo(isolated: &Isolated, git: &Git) -> PathBuf {
    let repo = isolated.folder("repo").unwrap();
    run(git, &repo, &["init", "-q", "-b", "main"]);
    for (key, value) in [("user.name", "T"), ("user.email", "t@t.test"), ("commit.gpgsign", "false")] {
        run(git, &repo, &["config", key, value]);
    }
    repo
}

fn commit(git: &Git, repo: &Path, name: &str, files: &[(&str, &str)]) -> String {
    for (path, text) in files {
        std::fs::write(repo.join(path), text).unwrap();
    }
    run(git, repo, &["add", "-A"]);
    run(git, repo, &["commit", "-qm", name]);
    run(git, repo, &["rev-parse", "HEAD"])
}

/// Run a check on the plan's view of a repository, judging a version by the payload sample.
fn with_plan<T>(git: &Git, repo: &Path, check: impl FnOnce(&PlanRepo<'_>, &dyn Fn(&str, &SurrogateText) -> Option<String>) -> T) -> T {
    let objects = GitRepo::new(repo, git, None);
    let view = OwnView::new(git, None, repo);
    let plan = PlanRepo::new(git, repo, &objects, &view);
    let survives = |commit: &str, path: &SurrogateText| -> Option<String> {
        let text = objects.entry_at(commit, path).flatten().and_then(|entry| objects.blob_text(&entry.oid));
        text.is_some_and(|text| text.contains(&mark())).then(|| "carries".to_string())
    };
    check(&plan, &survives)
}

fn path(text: &str) -> SurrogateText {
    SurrogateText::from(text)
}

#[test]
fn a_whole_file_is_removed_from_every_commit_holding_its_blob() {
    let isolated = Isolated::new("plan-removal").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    commit(&git, &repo, "A", &[("readme.md", "hello\n")]);
    let added = commit(&git, &repo, "B", &[("evil.txt", &payload("evil")), ("copy.txt", &payload("evil"))]);
    let mut removals = Removals::default();
    let outcome = with_plan(&git, &repo, |plan, _| register_removal(plan, &path("evil.txt"), &mut removals, "HEAD"));
    assert_eq!(outcome, Ok(Scheduled::Done));
    assert_eq!(removals.commits, BTreeSet::from([added.clone()]));
    let former = with_plan(&git, &repo, |plan, _| former_paths(plan.objects, &path("evil.txt"), std::slice::from_ref(&added)));
    assert_eq!(former.unwrap().unwrap().into_iter().map(|(other, _)| other).collect::<Vec<_>>(), vec![path("copy.txt")]);
    let dropped = delivered_removals(&BTreeMap::new(), &BTreeSet::from([added]), &removals.holders, None);
    assert_eq!(dropped, BTreeSet::from([path("evil.txt")]));
    assert!(delivered_removals(&BTreeMap::new(), &BTreeSet::new(), &removals.holders, None).is_empty());
}

#[test]
fn a_delivery_no_branch_holds_any_more_is_refused() {
    let isolated = Isolated::new("plan-delivery-gone").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    commit(&git, &repo, "A", &[("readme.md", "hello\n")]);
    run(&git, &repo, &["checkout", "-q", "-b", "gone"]);
    let tagged = commit(&git, &repo, "T", &[("tagged.txt", &payload("tagged"))]);
    run(&git, &repo, &["tag", "t1"]);
    run(&git, &repo, &["checkout", "-q", "main"]);
    run(&git, &repo, &["branch", "-D", "gone"]);
    let blob = run(&git, &repo, &["rev-parse", &format!("{tagged}:tagged.txt")]);
    let mut removals = Removals::default();
    let outcome = with_plan(&git, &repo, |plan, _| register_blob_removal(plan, &path("tagged.txt"), &blob, &mut removals, std::slice::from_ref(&tagged)));
    assert_eq!(outcome, Err(Stop::DeliveryGone(path("tagged.txt"))));
    let (holding, unsure) = with_plan(&git, &repo, |plan, _| refs_still_reaching(plan, &BTreeSet::from([blob]), &[]));
    assert_eq!((holding, unsure), (vec!["refs/tags/t1".to_string()], Vec::new()));
}

#[test]
fn a_carrying_file_is_purged_and_its_clean_ancestor_put_back() {
    let isolated = Isolated::new("plan-substitute").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    let clean = commit(&git, &repo, "A", &[("keep.js", "const a = 1;\n")]);
    let carrying = commit(&git, &repo, "B", &[("keep.js", &payload("keep"))]);
    let mut purges = Purges::default();
    let mut substitutes = Substitutes::default();
    with_plan(&git, &repo, |plan, survives| {
        assert_eq!(register_purge(plan, &path("keep.js"), &mut purges, survives, None), Ok(Scheduled::Done));
        let ancestor = clean_ancestor(plan, &path("keep.js"), survives).unwrap().unwrap();
        assert_eq!(ancestor.commit, clean);
        assert_eq!(register_substitute(plan, &path("keep.js"), ancestor.entry, &mut substitutes, "HEAD", None), Ok(Scheduled::Done));
    });
    assert_eq!(purges.commits, BTreeSet::from([carrying.clone()]));
    assert_eq!(substitutes.commits, BTreeSet::from([carrying]));
}

#[test]
fn supplied_content_that_carries_the_payload_is_refused() {
    let isolated = Isolated::new("plan-supply").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    let carrying = commit(&git, &repo, "A", &[("keep.js", &payload("keep"))]);
    let mut substitutes = Substitutes::default();
    with_plan(&git, &repo, |plan, _| {
        let refused = register_supply(plan, &path("keep.js"), payload("supplied").as_bytes(), &mut substitutes, &SampleJudge, None);
        assert_eq!(refused, Ok(Scheduled::Carries));
        assert!(substitutes.by_path.is_empty());
        let taken = register_supply(plan, &path("keep.js"), b"const a = 2;\n", &mut substitutes, &SampleJudge, None);
        assert_eq!(taken, Ok(Scheduled::Done));
    });
    let (_old, Entry { oid, .. }) = substitutes.by_path.get(&path("keep.js")).cloned().unwrap();
    assert_eq!(run(&git, &repo, &["cat-file", "blob", &oid]), "const a = 2;");
    assert_eq!(substitutes.commits, BTreeSet::from([carrying]));
}

#[test]
fn a_file_an_evil_merge_injected_is_removed_with_the_merge() {
    let isolated = Isolated::new("plan-merge-file").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    commit(&git, &repo, "A", &[("readme.md", "hello\n")]);
    run(&git, &repo, &["checkout", "-q", "-b", "side"]);
    let side = commit(&git, &repo, "S", &[("merged.txt", &payload("merged"))]);
    run(&git, &repo, &["checkout", "-q", "main"]);
    run(&git, &repo, &["merge", "-q", "--no-ff", "-m", "merge side", "side"]);
    let merge = run(&git, &repo, &["rev-parse", "HEAD"]);
    let (mut purges, mut taken) = (Purges::default(), Removals::default());
    let outcome = with_plan(&git, &repo, |plan, survives| register_merge_file_removal(plan, &merge, &path("merged.txt"), survives, &mut purges, &mut taken));
    assert_eq!(outcome, Ok((Scheduled::Done, true)));
    assert!(purges.commits.contains(&side));
    let absent = with_plan(&git, &repo, |plan, survives| register_merge_file_removal(plan, &merge, &path("absent.txt"), survives, &mut purges, &mut taken));
    assert_eq!(absent, Ok((Scheduled::Done, false)));
}

#[test]
fn a_checkout_of_the_branch_with_changes_is_in_the_way() {
    let isolated = Isolated::new("plan-checkout").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    commit(&git, &repo, "A", &[("readme.md", "hello\n")]);
    run(&git, &repo, &["branch", "feature"]);
    let held = isolated.folder("held").unwrap();
    run(&git, &repo, &["worktree", "add", "-q", &held.join("wt").to_string_lossy(), "feature"]);
    std::fs::write(held.join("wt").join("work.txt"), "work\n").unwrap();
    let scratch = Scratch::new(isolated.folder("scratch").unwrap(), isolated.folder("scratch/kept").unwrap());
    let found = with_plan(&git, &repo, |plan, _| (checkout_in_the_way(plan, &scratch, "feature"), checkout_in_the_way(plan, &scratch, "main")));
    assert_eq!(found.0.get("feature").map(|reason| (reason.cause, reason.detail.clone())), Some((Cause::WorkingTreeNotClean, "feature".to_string())));
    assert!(found.1.is_empty());
}

#[test]
fn a_history_past_the_walk_bound_is_too_large_to_purge() {
    let isolated = Isolated::new("plan-too-large").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    commit(&git, &repo, "A", &[("keep.js", "const a = 1;\n")]);
    commit(&git, &repo, "B", &[("keep.js", &payload("keep"))]);
    let objects = GitRepo::new(&repo, &git, None);
    let view = OwnView::new(&git, None, &repo);
    let mut plan = PlanRepo::new(&git, &repo, &objects, &view);
    plan.most_path_commits = 2;
    let survives = |_: &str, _: &SurrogateText| Some("carries".to_string());
    let mut purges = Purges::default();
    assert_eq!(register_purge(&plan, &path("keep.js"), &mut purges, &survives, None), Ok(Scheduled::TooLarge));
    assert!(purges.paths.is_empty() && clean_ancestor(&plan, &path("keep.js"), &survives).unwrap().is_none());
}
