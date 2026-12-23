#![cfg(unix)]
//! `saw discard` on a local repository deletes the fix branches `saw fix` left, keeps one a checkout
//! has checked out and every other branch, and asks to be told what to discard.

mod support;

#[path = "../../saw-platform/tests/support/loopback_github.rs"]
mod loopback_github;

use saw_model::fix_report::discarded::{DiscardOutcome, Discarded};
use std::cell::RefCell;
use std::path::{Path, PathBuf};

use saw_act::pull_request::open_fix_pull_requests_refusal;
use saw_act::remediator::{FixServices, FixVerdict, Grade, Progress, discard_local};
use saw_cli::commands::discard::pull_request_outcome;
use saw_git::origin::origin_slug;
use saw_git::{Folders, Git};
use saw_platform::env::Environment;
use loopback_github::{LoopbackGithub, ScriptedAnswer};
use saw_platform::network::{Fetch, NetworkError, Request, Response};
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;
use support::kept::Home;
use support::loader_sample::payload;
use support::{run_in, Output};

const SAW: &str = env!("CARGO_BIN_EXE_saw");

fn discard(home: &Home, repo: &Path, args: &[&str]) -> Output {
    let target = repo.display().to_string();
    let argv: Vec<&str> = ["discard"].into_iter().chain(args.iter().copied()).chain([target.as_str()]).collect();
    run_in(Path::new(SAW), &argv, repo, &home.variables())
}

fn branches(home: &Home, repo: &Path) -> Vec<String> {
    let listed = run_in(&home.git, &["for-each-ref", "--format=%(refname:short)", "refs/heads"], repo, &home.variables());
    String::from_utf8_lossy(&listed.stdout).lines().map(str::to_string).collect()
}

fn repository_with_fix_branches(name: &str) -> (Home, PathBuf) {
    let home = Home::new(Isolated::new(name).unwrap());
    let repo = home.repository("project");
    for branch in ["security/auto-clean", "security/auto-clean-main", "feature"] {
        home.real(&repo, &["branch", branch]);
    }
    (home, repo)
}

#[test]
fn every_fix_branch_is_deleted_and_every_other_branch_kept() {
    let (home, repo) = repository_with_fix_branches("discard-every-fix-branch");
    let done = discard(&home, &repo, &["--branch"]);
    assert!(done.success(), "{}", done.said());
    assert!(done.said().contains(": discarded local security/auto-clean, local security/auto-clean-main\n"), "{}", done.said());
    assert!(done.said().ends_with("\nProcessed 1 repository.\n"), "{}", done.said());
    assert_eq!(branches(&home, &repo), ["feature", "main"]);
}

#[test]
fn a_branch_of_your_own_named_like_a_fix_branch_is_kept_with_the_command_that_deletes_it() {
    let (home, repo) = repository_with_fix_branches("discard-own-branch");
    home.real(&repo, &["switch", "-q", "-c", "security/auto-clean-rules"]);
    home.real(&repo, &["commit", "-q", "--allow-empty", "-m", "my own work"]);
    home.real(&repo, &["switch", "-q", "main"]);
    let done = discard(&home, &repo, &["--branch"]);
    let line = format!(": discarded local security/auto-clean, local security/auto-clean-main; kept local security/auto-clean-rules, which holds commits saw did not make (to delete it, run `git -C {} branch -D security/auto-clean-rules`)\n", repo.display());
    assert!(done.success() && done.said().contains(&line), "{}", done.said());
    assert_eq!(branches(&home, &repo), ["feature", "main", "security/auto-clean-rules"]);
    assert!(discard(&home, &repo, &["--branch"]).said().contains(": nothing discarded; kept local security/auto-clean-rules"));
}

#[test]
fn a_branch_with_a_very_long_name_gets_a_fix_branch_that_a_discard_finds() {
    for (mark, at_the_cut) in ["dot.2026", "dash-more", "under_more"].iter().enumerate() {
        let home = Home::new(Isolated::new(&format!("discard-long-name-{mark}")).unwrap());
        let repo = home.repository("project");
        let kept = at_the_cut.find(['.', '-', '_']).unwrap();
        let base = format!("release/{}{at_the_cut}", "x".repeat(51 - kept));
        home.real(&repo, &["switch", "-q", "-c", &base]);
        std::fs::create_dir_all(repo.join("lib")).unwrap();
        std::fs::write(repo.join("lib/born.js"), "module.exports = 1;\n").unwrap();
        home.real(&repo, &["add", "-A"]);
        home.real(&repo, &["commit", "-q", "-m", "a clean file"]);
        std::fs::write(repo.join("lib/born.js"), payload()).unwrap();
        home.real(&repo, &["commit", "-q", "-a", "-m", "a payload"]);
        let fixed = run_in(Path::new(SAW), &["fix", ".", "--branch", &base], &repo, &home.variables());
        let named = format!("security/auto-clean-release-{}{}", "x".repeat(51 - kept), &at_the_cut[..kept]);
        assert_eq!(branches(&home, &repo), ["main", &base, &named], "{}", fixed.said());
        let done = discard(&home, &repo, &["--branch"]);
        assert!(done.said().contains(&format!("discarded local {named}\n")), "{}", done.said());
    }
}

#[test]
fn a_checked_out_fix_branch_is_kept_with_the_work_on_it() {
    let (home, repo) = repository_with_fix_branches("discard-checked-out");
    home.real(&repo, &["switch", "-q", "security/auto-clean"]);
    std::fs::write(repo.join("notes.txt"), "my unsaved notes\n").unwrap();
    let done = discard(&home, &repo, &["--branch"]);
    assert!(!done.success() && done.said().ends_with("\nProcessed 1 repository; 1 not finished.\n"), "{}", done.said());
    assert!(done.said().contains("FAILED to delete local security/auto-clean — is it checked out?; deleted local security/auto-clean-main"), "{}", done.said());
    assert_eq!(branches(&home, &repo), ["feature", "main", "security/auto-clean"]);
    assert_eq!(std::fs::read_to_string(repo.join("notes.txt")).unwrap(), "my unsaved notes\n");
}

#[test]
fn a_discard_that_names_neither_the_branch_nor_the_pull_request_touches_nothing() {
    let (home, repo) = repository_with_fix_branches("discard-nothing-named");
    let done = discard(&home, &repo, &[]);
    assert!(!done.success(), "{}", done.said());
    assert_eq!(done.said(), "Nothing to discard: pass --branch (delete the fix branch) and/or --pr (close the fix PR).\n");
    assert_eq!(branches(&home, &repo), ["feature", "main", "security/auto-clean", "security/auto-clean-main"]);
}

#[test]
fn closing_a_pull_request_with_no_sign_in_touches_nothing() {
    let (home, repo) = repository_with_fix_branches("discard-no-sign-in");
    let done = discard(&home, &repo, &["--pr"]);
    assert!(!done.success(), "{}", done.said());
    assert!(done.said().contains("Opening fix pull requests needs you signed in to GitHub: run `saw auth app register`"), "{}", done.said());
    assert!(done.said().ends_with("\nNo repositories to discard.\n"), "{}", done.said());
    assert_eq!(branches(&home, &repo).len(), 4);
}

#[test]
fn a_run_that_stopped_before_acting_does_not_end_well() {
    let (home, repo) = repository_with_fix_branches("stopped-before-acting");
    let absent = repo.join("absent").display().to_string();
    for argv in [&["discard", "--branch", &absent][..], &["discard", "--branch", "--pr", "."], &["fix", &absent], &["fix", "--pr", "."], &["fix", "--remote", "not-a-slug"]] {
        let done = run_in(Path::new(SAW), argv, &repo, &home.variables());
        assert!(!done.success(), "{argv:?}: {}", done.said());
    }
    assert_eq!(branches(&home, &repo), ["feature", "main"]);
}

#[test]
fn a_repository_with_no_github_origin_has_no_pull_request_to_close() {
    for (at, origin) in [None, Some("/srv/github.com/acme/app"), Some("https://mirror.example/github.com/acme/app")].into_iter().enumerate() {
        let (home, repo) = repository_with_fix_branches(&format!("discard-no-origin-{at}"));
        if let Some(address) = origin {
            home.real(&repo, &["remote", "add", "origin", address]);
        }
        let stand_in = LoopbackGithub::start_with_headers(sign_in_accepted()).unwrap();
        let fetch = |request: &Request| -> Result<Response, NetworkError> { stand_in.fetch(request) };
        let services = SignedIn { home: &home, repo: &repo, fetch: &fetch, git: home_git(&home) };
        let said = Said::default();
        let outcomes = discard_local(&services, &said, &[repo.display().to_string().into()], false, true);
        let line = "~/project: no GitHub origin — no PR to discard".to_string();
        assert_eq!(outcomes, Discarded { outcomes: vec![DiscardOutcome::done(line)], complete: true }, "{origin:?}: {}", said.0.borrow());
        let asked: Vec<String> = stand_in.received().iter().map(|request| format!("{} {}", request.method, request.path)).collect();
        assert_eq!(asked, ["GET /user", "GET /rate_limit", "GET /user"], "{origin:?}");
        assert_eq!(branches(&home, &repo).len(), 4);
    }
}

#[test]
fn your_own_ssh_name_for_github_names_the_repository_there() {
    let settings = "Host github.com-work\n  HostName github.com\n  User git\nHost mirror\n  HostName mirror.example\n";
    for (at, (origin, found)) in [("git@github.com-work:acme/app.git", true), ("ssh://git@github.com-work:22/acme/app", true), ("ssh://git@github.com-work:x/acme/app", false), ("deploy@github.com-work:acme/app.git", true), ("ssh://git@github.com-work/acme/app", true), ("git@mirror:acme/app.git", false), ("git@unnamed:acme/app.git", false), ("https://github.com-work/acme/app", false)].into_iter().enumerate() {
        let (home, repo) = repository_with_fix_branches(&format!("discard-ssh-name-{at}"));
        std::fs::create_dir_all(home.dir.join(".ssh")).unwrap();
        std::fs::write(home.dir.join(".ssh/config"), settings).unwrap();
        home.real(&repo, &["remote", "add", "origin", origin]);
        assert_eq!(origin_slug(&home_git(&home), &repo).as_deref(), found.then_some("acme/app"), "{origin}");
    }
}

#[test]
fn an_ssh_name_is_no_github_repository_when_git_runs_an_ssh_command_of_your_own() {
    let (home, repo) = repository_with_fix_branches("discard-ssh-command");
    std::fs::create_dir_all(home.dir.join(".ssh")).unwrap();
    std::fs::write(home.dir.join(".ssh/config"), "Host github.com-work\n  HostName github.com\n").unwrap();
    home.real(&repo, &["remote", "add", "origin", "git@github.com-work:acme/app.git"]);
    assert_eq!(origin_slug(&home_git(&home), &repo).as_deref(), Some("acme/app"));
    home.real(&repo, &["config", "core.sshCommand", "ssh -F other"]);
    assert_eq!(origin_slug(&home_git(&home), &repo), None);
}

#[test]
fn an_address_your_own_git_settings_shorten_names_the_github_repository_it_stands_for() {
    let settings = "[url \"https://github.com/\"]\n\tinsteadOf = gh:\n[url \"git@github.com-work:\"]\n\tinsteadOf = work:\n[url \"https://mirror.example/\"]\n\tinsteadOf = lab:\n";
    for (at, (origin, found)) in [("gh:acme/app", true), ("work:acme/app.git", true), ("https://github.com/acme/app", true), ("lab:acme/app", false), ("other:acme/app", false)].into_iter().enumerate() {
        let (home, repo) = repository_with_fix_branches(&format!("discard-short-address-{at}"));
        std::fs::create_dir_all(home.dir.join(".ssh")).unwrap();
        std::fs::write(home.dir.join(".ssh/config"), "Host github.com-work\n  HostName github.com\n").unwrap();
        std::fs::write(home.dir.join(".gitconfig"), settings).unwrap();
        home.real(&repo, &["remote", "add", "origin", origin]);
        assert_eq!(origin_slug(&home_git(&home), &repo).as_deref(), found.then_some("acme/app"), "{origin}");
    }
}

#[test]
fn a_short_name_names_no_github_repository_when_your_settings_send_github_elsewhere() {
    let mirror = "[url \"https://mirror.example/\"]\n\tinsteadOf = https://github.com/\n";
    let short = "[url \"https://github.com/\"]\n\tinsteadOf = gh:\n";
    for (at, (origin, more, found)) in [("gh:acme/app", "[url \"git@github.com:\"]\n\tinsteadOf = https://github.com/\n", true), ("https://github.com/acme/app", mirror, true), ("gh:acme/app", mirror, false), ("gh:acme/app", "[url \"https://mirror.example/\"]\n\tpushInsteadOf = https://github.com/\n", false), ("gh:acme/app", "[url \"mirror:\"]\n\tinsteadOf = git@github.com:\n", false), ("gh:acme/app", "[url \"https://mirror.example/\"]\n\tpushInsteadOf = gh:\n", false), ("gh:acme/app", "[url \"git@github.com:\"]\n\tpushInsteadOf = gh:\n", true)].into_iter().enumerate() {
        let (home, repo) = repository_with_fix_branches(&format!("discard-short-and-mirror-{at}"));
        std::fs::write(home.dir.join(".gitconfig"), [short, more].concat()).unwrap();
        home.real(&repo, &["remote", "add", "origin", origin]);
        assert_eq!(origin_slug(&home_git(&home), &repo).as_deref(), found.then_some("acme/app"), "{origin} {more}");
    }
}

const TOKEN: &str = "fake-token-for-tests";

/// GitHub's answers to the sign-in check before pull requests are closed.
fn sign_in_accepted() -> Vec<ScriptedAnswer> {
    let user = r#"{"login": "your-user"}"#.to_string();
    vec![(200, Vec::new(), user.clone()), (200, vec![("X-OAuth-Scopes".to_string(), "repo, workflow".to_string())], "{}".into()), (200, Vec::new(), user)]
}

fn home_git(home: &Home) -> Git {
    let folders = Folders { empty_hooks: home.sandbox.folder("saw/hooks").unwrap(), neutral: home.sandbox.folder("saw/neutral/dir").unwrap() };
    Git::new(folders, home.variables().into_iter().collect())
}

/// What a local discard is told, kept as text.
#[derive(Default)]
struct Said(RefCell<String>);

impl Progress for Said {
    fn enabled(&self) -> bool {
        false
    }
    fn line(&self, text: &str) {
        self.0.borrow_mut().push_str(&format!("{text}\n"));
    }
    fn target(&self, _label: &str, _index: usize, _of: usize) {}
    fn start(&self, _steps: usize) {}
}

/// A local discard of one repository, signed in with a token GitHub's stand-in accepts.
struct SignedIn<'a> {
    home: &'a Home,
    repo: &'a Path,
    fetch: Fetch<'a>,
    git: Git,
}

impl FixServices for SignedIn<'_> {
    type Verdict = Unused;

    fn home(&self) -> PathBuf {
        self.home.dir.clone()
    }
    fn bare_run_targets(&self) -> Vec<SurrogateText> {
        Vec::new()
    }
    fn enclosing_repo_root(&self) -> PathBuf {
        self.repo.to_path_buf()
    }
    fn local_repos(&self, _patterns: &[SurrogateText], _sweep: bool) -> Vec<PathBuf> {
        vec![self.repo.to_path_buf()]
    }
    fn no_repository_in(&self, _patterns: &[SurrogateText]) -> String {
        String::new()
    }
    fn resolve_token(&self) -> (Option<String>, Option<String>) {
        (Some(TOKEN.to_string()), Some("GH_SECURITY_TOKEN".to_string()))
    }
    fn preflight(&self, token: Option<&str>) -> Option<String> {
        open_fix_pull_requests_refusal(self.fetch, token, &Environment::from_os_variables(self.home.variables()))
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
    fn prepare_fix(&self, _repo: &Path, _base: Option<&str>, _spin: bool, _ask: bool) -> Result<Option<Unused>, String> {
        Err("a discard prepares no fix".to_string())
    }
    fn submit_fix_pr(&self, _repo: &Path, _token: Option<&str>, _base: Option<&str>, _spin: bool, _ask: bool) -> Result<Option<Unused>, String> {
        Err("a discard opens no pull request".to_string())
    }
    fn discard_branch(&self, _repo: &Path) -> Result<DiscardOutcome, String> {
        Err("this discard keeps the branches".to_string())
    }
    fn discard_pr(&self, repo: &Path, token: Option<&str>) -> Result<DiscardOutcome, String> {
        pull_request_outcome(&self.git, repo, &self.home.dir, token)
    }
}

/// The verdict a discard never gives.
struct Unused;

impl FixVerdict for Unused {
    fn grade(&self) -> Grade {
        unreachable!("a discard gives no verdict")
    }
    fn acted(&self) -> bool {
        false
    }
    fn render(&self, _attended: bool) -> String {
        String::new()
    }
}
