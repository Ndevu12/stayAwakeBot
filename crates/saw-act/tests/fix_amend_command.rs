//! Tests for `saw fix amend`'s run over the operator's repositories: the sign-in it asks for, the
//! repositories it names and the outcome it gives each one.

use saw_model::fix_report::discarded::DiscardOutcome;
use std::cell::RefCell;
use std::path::{Path, PathBuf};

use saw_act::pull_request::{REPLACE_INFECTED_COMMITS, sign_in_refusal};
use saw_act::remediator::{AmendResult, AmendServices, FixServices, FixVerdict, Grade, Progress, amend_local, amend_remote_refusal};
use saw_platform::files::{path_of_text, path_text};
#[path = "../../saw-platform/tests/support/loopback_github.rs"]
mod loopback_github;

use loopback_github::{LoopbackGithub, ScriptedAnswer};
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;

const TOKEN: &str = "fake-token-for-tests";

fn amend_refusal(answers: Vec<ScriptedAnswer>, token: Option<&str>) -> Option<String> {
    let sandbox = Isolated::new("fix-amend-sign-in").unwrap();
    let stand_in = LoopbackGithub::start_with_headers(answers).unwrap();
    let fetch = |request: &Request| -> Result<Response, NetworkError> { stand_in.fetch(request) };
    sign_in_refusal(&fetch, token, sandbox.sandbox().env(), &REPLACE_INFECTED_COMMITS)
}

#[test]
fn a_token_that_cannot_push_may_not_replace_infected_commits() {
    let user = r#"{"login": "your-user"}"#.to_string();
    let scopes = vec![("X-OAuth-Scopes".to_string(), "read:org".to_string())];
    let said = amend_refusal(vec![(200, Vec::new(), user.clone()), (200, scopes, "{}".into()), (200, Vec::new(), user)], Some(TOKEN));
    assert_eq!(said.as_deref(), Some(
        "your-user cannot be used for replacing infected commits on GitHub.\nSign in with an account that can push to the repository.\n  → sign in with an account that can push and open pull requests\n  → or give saw its own sign-in with that access: `saw auth app register`"
    ));
}

#[test]
fn a_token_with_the_repo_scope_may_replace_infected_commits() {
    let user = r#"{"login": "your-user"}"#.to_string();
    let scopes = vec![("X-OAuth-Scopes".to_string(), "repo".to_string())];
    assert_eq!(amend_refusal(vec![(200, Vec::new(), user.clone()), (200, scopes, "{}".into()), (200, Vec::new(), user)], Some(TOKEN)), None);
}

#[test]
fn the_remote_form_needs_each_repository_named_as_owner_and_name() {
    assert_eq!(amend_remote_refusal(&[]).as_deref(), Some("error: name the GitHub repository to amend: `saw fix amend --remote owner/repo`. Nothing was changed."));
    let named = ["your-org/your-repo".to_string(), "loose".to_string(), "it's/a/b".to_string()];
    assert_eq!(amend_remote_refusal(&named).as_deref(), Some("error: --remote targets must be owner/repo slugs; got ['loose', \"it's/a/b\"]"));
    assert_eq!(amend_remote_refusal(&named[..1]), None);
}

/// A verdict no amend gives.
struct NoVerdict;

impl FixVerdict for NoVerdict {
    fn grade(&self) -> Grade {
        Grade::Done
    }
    fn acted(&self) -> bool {
        false
    }
    fn render(&self, _attended: bool) -> String {
        String::new()
    }
}

/// One repository's amend, as its line says it.
struct Line(String, bool);

impl AmendResult for Line {
    fn needs_review(&self) -> bool {
        self.1
    }
    fn line(&self) -> String {
        self.0.clone()
    }
}

/// Repositories under a home, a sign-in check and amends that say what they were given.
struct Stub {
    home: PathBuf,
    repos: Vec<PathBuf>,
    preflight: Option<String>,
    source: String,
}

impl FixServices for Stub {
    type Verdict = NoVerdict;
    fn home(&self) -> PathBuf {
        self.home.clone()
    }
    fn bare_run_targets(&self) -> Vec<SurrogateText> {
        Vec::new()
    }
    fn enclosing_repo_root(&self) -> PathBuf {
        self.repos[0].clone()
    }
    fn local_repos(&self, patterns: &[SurrogateText], _sweep: bool) -> Vec<PathBuf> {
        self.repos.iter().filter(|repo| patterns.iter().any(|pattern| path_of_text(pattern).as_ref() == Some(*repo))).cloned().collect()
    }
    fn no_repository_in(&self, _patterns: &[SurrogateText]) -> String {
        "no repository".into()
    }
    fn resolve_token(&self) -> (Option<String>, Option<String>) {
        (Some(TOKEN.into()), Some(self.source.clone()))
    }
    fn preflight(&self, _token: Option<&str>) -> Option<String> {
        None
    }
    fn act_token(&self, token: Option<&str>, _source: Option<&str>, _repo: &Path) -> (Option<String>, Option<String>) {
        (token.map(str::to_string), None)
    }
    fn ref_exists(&self, _repo: &Path, _name: &str) -> bool {
        false
    }
    fn attended(&self) -> bool {
        false
    }
    fn prepare_fix(&self, _: &Path, _: Option<&str>, _: bool, _: bool) -> Result<Option<NoVerdict>, String> {
        Ok(None)
    }
    fn submit_fix_pr(&self, _: &Path, _: Option<&str>, _: Option<&str>, _: bool, _: bool) -> Result<Option<NoVerdict>, String> {
        Ok(None)
    }
    fn discard_branch(&self, _: &Path) -> Result<DiscardOutcome, String> {
        Ok(DiscardOutcome::done(String::new()))
    }
    fn discard_pr(&self, _: &Path, _: Option<&str>) -> Result<DiscardOutcome, String> {
        Ok(DiscardOutcome::done(String::new()))
    }
}

impl AmendServices for Stub {
    type Amended = Line;
    fn amend_preflight(&self, _token: Option<&str>) -> Option<String> {
        self.preflight.clone()
    }
    fn no_repository_to_amend(&self, patterns: &[SurrogateText]) -> String {
        format!("no repository in {}", patterns.iter().map(SurrogateText::with_surrogates_replaced).collect::<Vec<_>>().join(", "))
    }
    fn display(&self, repo: &Path) -> String {
        repo.file_name().unwrap().to_string_lossy().into_owned()
    }
    fn identity_fallback(&self) -> Option<String> {
        Some("operator-session".into())
    }
    fn amend_repository(&self, _repo: &Path, display: &str, token: Option<&str>, identity_fallback: Option<&str>, ask: bool) -> Result<Line, String> {
        if display == "broken" {
            return Err("it stopped".into());
        }
        let fallback = identity_fallback.map(|session| format!(" through {session}")).unwrap_or_default();
        Ok(Line(format!("{display}: amended with {}{fallback} asking {ask}", token.unwrap_or("none")), false))
    }
}

/// Keeps every line a run prints.
#[derive(Default)]
struct Kept(RefCell<Vec<String>>);

impl Progress for Kept {
    fn enabled(&self) -> bool {
        false
    }
    fn line(&self, text: &str) {
        self.0.borrow_mut().push(text.to_string());
    }
    fn target(&self, _label: &str, _index: usize, _of: usize) {}
    fn start(&self, _steps: usize) {}
}

fn stub(isolated: &Isolated, names: &[&str], preflight: Option<&str>) -> Stub {
    let home = isolated.folder("home").unwrap();
    let repos = names.iter().map(|name| isolated.folder(&format!("home/{name}")).unwrap()).collect();
    Stub { home, repos, preflight: preflight.map(str::to_string), source: "env".into() }
}

#[test]
fn each_named_repository_is_amended_with_the_token_and_only_one_alone_is_asked() {
    let isolated = Isolated::new("fix-amend-named").unwrap();
    let services = stub(&isolated, &["one", "broken"], None);
    let named: Vec<SurrogateText> = services.repos.iter().map(|repo| path_text(repo)).collect();
    let kept = Kept::default();
    let outcomes = amend_local(&services, &kept, &named, true);
    let summaries: Vec<&str> = outcomes.iter().map(|outcome| outcome.summary.as_str()).collect();
    assert_eq!(summaries, [format!("one: amended with {TOKEN} asking false").as_str(), "broken: error — it stopped"]);
    assert_eq!(outcomes.iter().map(|outcome| outcome.needs_review()).collect::<Vec<_>>(), [false, true]);
    assert_eq!(kept.0.borrow()[0], "Amending 2 repositories…");
    let alone = amend_local(&services, &Kept::default(), &named[..1], true);
    assert_eq!(alone[0].summary, format!("one: amended with {TOKEN} asking true"));
}

#[test]
fn a_github_app_sign_in_is_named_through_the_operators_own_session() {
    let isolated = Isolated::new("fix-amend-app").unwrap();
    let services = Stub { source: "github-app".into(), ..stub(&isolated, &["one"], None) };
    let named = [path_text(&services.repos[0])];
    let outcomes = amend_local(&services, &Kept::default(), &named, false);
    assert_eq!(outcomes[0].summary, format!("one: amended with {TOKEN} through operator-session asking false"));
}

#[test]
fn a_refused_sign_in_or_a_folder_outside_a_repository_amends_nothing() {
    let isolated = Isolated::new("fix-amend-refused").unwrap();
    let services = stub(&isolated, &["one"], Some("sign in first"));
    let kept = Kept::default();
    assert!(amend_local(&services, &kept, &[], false).is_empty());
    assert_eq!(*kept.0.borrow(), ["sign in first"]);
    let outside = path_text(&isolated.folder("home/elsewhere").unwrap());
    let kept = Kept::default();
    assert!(amend_local(&services, &kept, std::slice::from_ref(&outside), false).is_empty());
    assert_eq!(*kept.0.borrow(), [format!("no repository in {}", outside.with_surrogates_replaced())]);
    let kept = Kept::default();
    assert!(amend_local(&services, &kept, &["~/gone".into()], false).is_empty());
    assert_eq!(*kept.0.borrow(), ["error: no such path: ~/gone"]);
}
