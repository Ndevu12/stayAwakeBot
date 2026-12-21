//! Tests the fix verdict, what the history still holds and the taken-out arrivals through the public interface, each in a sandbox of its own.

#[path = "../../saw-git/tests/support/mod.rs"]
mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use saw_act::fix::{
    ArrivalAnswers, BaseFix, BaseState, Checkout, FixVerdict, HistoryHold, HoldPlace, Remedy, checkout_of, history_holds, remediation_record,
    render_fix_verdict, settled_arrivals, versions_held,
};
use saw_act::remediation::live::{CheckoutResult, StoredContent};
use saw_act::remediation::oracle::ContentJudge;
use saw_act::remediator::Grade;
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;

const MARK: &str = concat!("global[", "'!'", "]='");

/// Confirms content carrying the payload sample.
struct SampleJudge;

impl ContentJudge for SampleJudge {
    fn confirms(&self, content: &[u8], _path: &str, _is_symlink: bool) -> Option<String> {
        String::from_utf8_lossy(content).contains(MARK).then(|| "payload".to_string())
    }
}

fn text(path: &str) -> SurrogateText {
    SurrogateText::from(path)
}

fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

fn run(git: &Git, repo: &Path, args: &[&str]) -> String {
    support::fixture_git(&git.inherited, repo, args, &[])
}

/// A repository whose first commit on main carries the payload and whose second removes it, a branch kept at the first.
fn cleared_repo(isolated: &Isolated, git: &Git) -> PathBuf {
    let repo = isolated.folder("repo").unwrap();
    run(git, &repo, &["init", "-q", "-b", "main"]);
    for (key, value) in [("user.name", "T"), ("user.email", "t@t.test"), ("commit.gpgsign", "false")] {
        run(git, &repo, &["config", key, value]);
    }
    std::fs::write(repo.join("evil.js"), format!("{MARK}x';\n")).unwrap();
    run(git, &repo, &["add", "-A"]);
    run(git, &repo, &["commit", "-q", "-m", "init"]);
    run(git, &repo, &["branch", "old"]);
    run(git, &repo, &["rm", "-q", "evil.js"]);
    run(git, &repo, &["commit", "-q", "-m", "clear"]);
    repo
}

fn prepared(state: BaseState) -> BaseFix {
    let mut fix = BaseFix::new(state, "acme/app: fix prepared");
    fix.base = "main".to_string();
    fix
}

#[test]
fn a_clean_checkout_with_a_settled_base_is_done() {
    let _isolated = Isolated::new("verdict-done").unwrap();
    let verdict = FixVerdict::new("acme/app", prepared(BaseState::NothingToFix), Checkout::Clean);
    assert_eq!(verdict.grade(), Grade::Done);
    assert_eq!(render_fix_verdict(&verdict, false), "acme/app: fix prepared\n    your checkout is clean");
    assert_eq!(remediation_record("acme/app", Some(&verdict), &[])["remediation"], "skipped");
}

#[test]
fn a_held_commit_leaves_history_and_an_unsettled_base_needs_review() {
    let _isolated = Isolated::new("verdict-held").unwrap();
    let mut verdict = FixVerdict::new("acme/app", prepared(BaseState::Prepared), Checkout::Cleaned);
    verdict.history.holds.push(HistoryHold { place: HoldPlace::Stash, name: "stash@{0}".into(), paths: vec![text("evil.js")], remedy: Remedy::NamedOnly, on_remote: false });
    assert_eq!(verdict.grade(), Grade::HistoryRemains);
    assert!(render_fix_verdict(&verdict, true).ends_with("      stash entry stash@{0} carries it (evil.js)"));
    verdict.base_fix.state = BaseState::Aborted;
    assert!(verdict.needs_review());
    assert_eq!(remediation_record("acme/app", Some(&verdict), &[])["cause"], "aborted");
    assert_eq!(remediation_record("acme/app", None, &[])["cause"], "error");
}

#[test]
fn a_refused_path_leaves_the_checkout_not_clean() {
    let _isolated = Isolated::new("verdict-checkout").unwrap();
    let mut result = CheckoutResult { confirmed: 1, ..CheckoutResult::default() };
    assert_eq!(checkout_of(&result).0, Checkout::Cleaned);
    result.removed.refused.push(text("a.js"));
    let (state, detail) = checkout_of(&result);
    assert_eq!((state, detail.still_in), (Checkout::NotClean, vec![text("a.js")]));
    result.index_unread = "locked".into();
    assert_eq!(checkout_of(&result).0, Checkout::Unread);
}

#[test]
fn a_branch_the_base_reaches_is_fixed_by_the_pull_request() {
    let isolated = Isolated::new("verdict-history").unwrap();
    let git = git_in(&isolated);
    let repo = cleared_repo(&isolated, &git);
    let judge = SampleJudge;
    let stored = StoredContent::new(&git, &repo, &judge);
    let history = history_holds(&git, &repo, &[text("evil.js")], "main", &stored, "");
    assert_eq!(history.holds.len(), 1, "{history:?}");
    assert_eq!((history.holds[0].place, history.holds[0].name.as_str(), history.holds[0].remedy), (HoldPlace::Branch, "old", Remedy::FixPr));
    assert!(history_holds(&git, &repo, &[text("evil.js")], "main", &stored, "old").holds.is_empty());
    assert!(!history_holds(&git, &repo, &[text("evil.js")], "no-such-ref", &stored, "").unread.is_empty());
}

#[test]
fn a_taken_out_version_is_found_where_it_is_stored() {
    let isolated = Isolated::new("verdict-taken").unwrap();
    let git = git_in(&isolated);
    let repo = cleared_repo(&isolated, &git);
    let blob = run(&git, &repo, &["rev-parse", "old:evil.js"]);
    let added = run(&git, &repo, &["rev-parse", "old"]);
    let versions: BTreeMap<SurrogateText, BTreeSet<String>> = [(text("evil.js"), [blob.clone()].into())].into();
    assert_eq!(versions_held(&git, &repo, &versions, "main", "").holds.len(), 1);
    let answers = ArrivalAnswers { taken: vec![(text("evil.js"), blob, vec![added])], holds_its_history: true, ..ArrivalAnswers::default() };
    let found = settled_arrivals(&git, &repo, answers, "main", "");
    assert_eq!(found.taken_out_held.len(), 1);
    assert!(!found.undecided());
}
