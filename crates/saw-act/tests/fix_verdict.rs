//! Tests the fix verdict, what the history still holds and the taken-out arrivals through the public interface, each in a sandbox of its own.

#[path = "../../saw-git/tests/support/mod.rs"]
mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use saw_act::fix::{
    ArrivalAnswers, BaseFix, BaseState, Checkout, CheckoutDetail, FixVerdict, HistoryHold, HoldPlace, Remedy, SuspiciousInCheckout, checkout_clauses, checkout_of, history_holds, remediation_record,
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

/// Give what a fix says of a commit that is also on the base and stores these files.
fn told_of(fix: BaseFix, held: &[&str]) -> String {
    let mut verdict = FixVerdict::new("acme/app", fix, Checkout::Cleaned);
    let paths = held.iter().map(|path| text(path)).collect();
    verdict.history.holds.push(HistoryHold { place: HoldPlace::Head, name: "main".into(), paths, remedy: Remedy::FixPr, on_remote: true });
    let said = render_fix_verdict(&verdict, false);
    said.lines().find(|line| line.contains("the commit you are on")).unwrap().trim().to_string()
}

#[test]
fn a_fix_branch_is_said_to_remove_only_what_it_removes() {
    let _isolated = Isolated::new("verdict-partial").unwrap();
    let branch = |still: &[&str]| BaseFix { branch: "fix".into(), published: true, still_infected: still.iter().map(|path| text(path)).collect(), ..prepared(BaseState::Partial) };
    let told = |still: &[&str]| told_of(branch(still), &["a.js", "b.js"]);
    assert_eq!(told(&[]), "the commit you are on is also on 'main' — 'fix' removes it from 'main' once merged");
    assert_eq!(told(&["b.js"]), "the commit you are on is also on 'main' — 'fix' removes only some of the files with it from 'main' once merged");
    assert_eq!(told(&["a.js", "b.js"]), "the commit you are on is also on 'main' — 'fix' does not remove it from 'main' once merged");
    let opened = BaseFix { pull_request: Some(7), ..branch(&["b.js"]) };
    assert!(told_of(opened, &["a.js", "b.js"]).ends_with("pull request #7 removes only some of the files with it from 'main'"));
}

#[test]
fn a_base_with_folders_left_out_is_never_said_to_be_free_of_what_is_in_them() {
    let _isolated = Isolated::new("verdict-left-out").unwrap();
    let base = || BaseFix { left_out: vec!["vendor".into()], ..prepared(BaseState::NothingToFix) };
    assert_eq!(told_of(base(), &["vendor/a.js"]), "the commit you are on is also on 'main'");
    assert_eq!(told_of(base(), &["vendored/a.js"]), "the commit you are on is also on 'main' — 'main' no longer carries it; update from 'main'");
    let said = render_fix_verdict(&FixVerdict::new("acme/app", base(), Checkout::Clean), false);
    assert!(said.ends_with("'main' is not called clean, because your `exclude_dirs` setting leaves out vendor"), "{said}");
}

/// Render a run that cleaned a checkout and left the finding on the local base branch.
fn cleaned_beside_a_stored_base(detail: CheckoutDetail) -> String {
    let mut verdict = FixVerdict { checkout_detail: detail, ..FixVerdict::new("acme/app", prepared(BaseState::Prepared), Checkout::Cleaned) };
    verdict.history.holds.push(HistoryHold { place: HoldPlace::Branch, name: "main".into(), paths: vec![text("a.js")], remedy: Remedy::FixPr, on_remote: false });
    render_fix_verdict(&verdict, false).split_once('\n').unwrap().1.to_string()
}

#[test]
fn notes_come_before_the_places_that_still_store_what_was_found() {
    let _isolated = Isolated::new("verdict-order").unwrap();
    let said = cleaned_beside_a_stored_base(CheckoutDetail { removed: 1, notes: vec!["a note".into()], ..CheckoutDetail::default() });
    assert_eq!(said, "    your checkout is cleaned — removed 1 file(s)\n    a note\n    your history still carries it:\n      branch 'main' carries it");
}

#[test]
fn a_run_names_only_the_kinds_of_change_it_made() {
    let _isolated = Isolated::new("verdict-changed").unwrap();
    let told = |removed, stripped| cleaned_beside_a_stored_base(CheckoutDetail { removed, stripped, ..CheckoutDetail::default() }).lines().next().unwrap().trim().to_string();
    assert_eq!(told(0, 0), "your checkout is cleaned");
    assert_eq!(told(0, 2), "your checkout is cleaned — took what was found out of 2 file(s)");
    assert_eq!(told(1, 2), "your checkout is cleaned — removed 1 file(s); took what was found out of 2 more");
}

#[test]
fn a_checkout_with_suspicious_findings_is_never_called_clean() {
    let _isolated = Isolated::new("verdict-suspicious").unwrap();
    let detail = |count, not_on_base| CheckoutDetail { suspicious: SuspiciousInCheckout { count, not_on_base, listed: String::new() }, ..CheckoutDetail::default() };
    let told = |checkout, detail: CheckoutDetail| {
        let verdict = FixVerdict { checkout_detail: detail, ..FixVerdict::new("acme/app", prepared(BaseState::NothingToFix), checkout) };
        assert_eq!(verdict.grade(), Grade::Suspicious);
        render_fix_verdict(&verdict, false).split_once('\n').unwrap().1.to_string()
    };
    let ours = "    your checkout has no confirmed finding left\n    ";
    assert_eq!(told(Checkout::Clean, detail(1, Some(1))), format!("{ours}1 suspicious (heuristic) finding is in your checkout and not on 'main'"));
    assert_eq!(told(Checkout::Clean, detail(2, Some(0))), format!("{ours}2 suspicious (heuristic) findings on 'main' are in your checkout too"));
    assert_eq!(told(Checkout::Clean, detail(3, Some(1))), format!("{ours}3 suspicious (heuristic) findings are in your checkout, 1 of them not on 'main'"));
    assert_eq!(told(Checkout::Clean, detail(1, None)), format!("{ours}1 suspicious (heuristic) finding is in your checkout"));
    assert!(told(Checkout::Cleaned, CheckoutDetail { removed: 2, ..detail(1, None) }).starts_with("    your checkout has no confirmed finding left — removed 2 file(s)\n"));
    let clauses = checkout_clauses(Checkout::Clean, &detail(1, None));
    assert_eq!(clauses, ["your checkout has no confirmed finding left", "1 suspicious (heuristic) finding is in your checkout — review with `saw scan`"]);
    assert!(checkout_clauses(Checkout::Clean, &detail(0, None)).is_empty());
}

#[test]
fn a_line_names_the_first_files_still_in_the_checkout_and_the_record_names_all() {
    let _isolated = Isolated::new("verdict-names-files").unwrap();
    let still_in: Vec<SurrogateText> = (1..=7).map(|at| format!("lib/{at}.js").into()).collect();
    let checkout_detail = CheckoutDetail { still_in, left_behind: vec!["read this file, and delete it when nothing needs it: /mine/t.json".into()], ..CheckoutDetail::default() };
    let verdict = FixVerdict { checkout_detail, ..FixVerdict::new("acme/app", prepared(BaseState::NothingToFix), Checkout::NotClean) };
    let said = render_fix_verdict(&verdict, false);
    assert!(said.contains("7 confirmed file(s) are still in it: lib/1.js, lib/2.js, lib/3.js, lib/4.js, lib/5.js and 2 more") && said.contains("/mine/t.json"), "{said}");
    assert!(render_fix_verdict(&verdict, true).contains("lib/5.js, lib/6.js, lib/7.js"));
    let record = remediation_record("acme/app", Some(&verdict), &[]).to_string();
    assert!(record.contains("lib/7.js") && record.contains("/mine/t.json"), "{record}");
}
