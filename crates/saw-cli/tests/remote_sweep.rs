#![cfg(unix)]
//! `saw fix` and `saw discard` sweeping GitHub repositories served from the sandbox: what each selector
//! resolves, the requests a GitHub stand-in on the loopback receives, and each repository's outcome.

#[path = "../../saw-git/tests/support/mod.rs"]
mod git_support;

#[path = "../../saw-platform/tests/support/loopback_github.rs"]
mod loopback_github;

use std::cell::RefCell;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use saw_act::remediator::{FixVerdict, Grade, Progress};
use saw_cli::commands::discard::discard_remote;
use saw_cli::commands::fix::{RemoteFixWorkers, fix_remote};
use saw_cli::commands::remote_sweep::SweepReach;
use saw_cli::commands::remote_targets::NamedOnLine;
use saw_engine::policy::GithubAccounts;
use saw_model::fix_report::discarded::{DiscardOutcome, Discarded};
use saw_git::remote::GitRunner;
use saw_git::{Folders, Git};
use saw_platform::sandbox::scratch::Scratch;
use saw_platform::network::github::sign_in::{SignIn, TokenSource};
use loopback_github::{LoopbackGithub, ScriptedAnswer};
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::sandbox::Isolated;

const TOKEN: &str = "fake-token-for-tests";
const SLUG: &str = "your-org/your-repo";
const STAND_IN_SSH: &str = "#!/bin/sh\n# Serves the path asked for from this machine; the host is ignored.\neval \"exec git ${2#git-}\"\n";

/// A sandbox whose git reaches every GitHub address through the stand-in ssh command.
struct Served {
    isolated: Isolated,
    git: Git,
    served: PathBuf,
}

impl Served {
    fn new(name: &str) -> Served {
        let isolated = Isolated::new(name).unwrap();
        let served = isolated.folder("served").unwrap();
        let ssh = isolated.folder("bin").unwrap().join("stand-in-ssh");
        saw_platform::sandbox::plant_program(&ssh, STAND_IN_SSH, 0o755).unwrap();
        let settings = isolated.folder("config").unwrap().join("gitconfig");
        let rewrites: String = ["https://github.com/", "https://x-access-token@github.com/", "git@github.com:"].iter().map(|address| format!("\tinsteadOf = {address}\n")).collect();
        std::fs::write(&settings, format!("[url \"ssh://stand-in-host{}/\"]\n{rewrites}[ssh]\n\tvariant = simple\n", served.display())).unwrap();
        let mut env = isolated.sandbox().env().os_variables().clone();
        env.insert(OsString::from("GIT_CONFIG_GLOBAL"), settings.into_os_string());
        env.insert(OsString::from("GIT_SSH_COMMAND"), ssh.into_os_string());
        env.insert(OsString::from("HTTPS_PROXY"), OsString::from("http://127.0.0.1:9"));
        let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
        Served { isolated, git: Git::new(folders, env), served }
    }

    /// A git of its own for one worker, reaching GitHub the same way.
    fn worker_git(&self) -> Git {
        let folders = Folders { empty_hooks: self.isolated.folder("saw/hooks").unwrap(), neutral: self.isolated.folder("saw/neutral/dir").unwrap() };
        Git::new(folders, self.git.inherited.clone())
    }

    fn git(&self, repo: &Path, args: &[&str]) -> String {
        git_support::fixture_git(&self.git.inherited, repo, args, &[])
    }

    /// Serve a repository by its `owner/name`, on `main` with one file and the branches given.
    fn serve(&self, slug: &str, branches: &[&str]) -> PathBuf {
        let repo = self.served.join(format!("{slug}.git"));
        std::fs::create_dir_all(&repo).unwrap();
        self.git(&repo, &["init", "-q", "-b", "main"]);
        for (key, value) in [("user.name", "T"), ("user.email", "t@t.test"), ("commit.gpgsign", "false")] {
            self.git(&repo, &["config", key, value]);
        }
        std::fs::write(repo.join("index.js"), "console.log('hello');\n").unwrap();
        self.git(&repo, &["add", "index.js"]);
        self.git(&repo, &["commit", "-q", "-m", "files"]);
        for branch in branches {
            self.git(&repo, &["branch", branch]);
        }
        repo
    }

    fn branches(&self, repo: &Path) -> Vec<String> {
        self.git(repo, &["for-each-ref", "--format=%(refname:short)", "refs/heads"]).lines().map(str::to_string).collect()
    }
}

/// What the sweep ran with and what it said: the lines, each request as method and path, and the outcomes.
struct Swept<T> {
    said: String,
    asked: Vec<String>,
    outcomes: T,
}

fn accounts(orgs: &[&str]) -> GithubAccounts {
    GithubAccounts { named: !orgs.is_empty(), users: Vec::new(), orgs: orgs.iter().map(|org| org.to_string()).collect(), include_forks: false, include_archived: false, unusable: None }
}

fn signed_in() -> SignIn {
    SignIn { token: Some(TOKEN.to_string()), source: Some(TokenSource::Variable("GH_SECURITY_TOKEN")), reported: Vec::new() }
}

/// GitHub's answers to the sign-in check before a sweep starts.
fn sign_in_accepted() -> Vec<ScriptedAnswer> {
    let user = r#"{"login": "your-user"}"#.to_string();
    vec![(200, Vec::new(), user.clone()), (200, vec![("X-OAuth-Scopes".to_string(), "repo, workflow".to_string())], "{}".into()), (200, Vec::new(), user)]
}

/// GitHub's answer naming `main` the default branch.
fn main_is_the_default() -> ScriptedAnswer {
    (200, Vec::new(), r#"{"default_branch": "main"}"#.to_string())
}

/// GitHub's answer comparing a branch with its base: one commit past it, made by this email.
fn one_commit_by(email: &str) -> ScriptedAnswer {
    (200, Vec::new(), format!(r#"{{"total_commits": 1, "commits": [{{"parents": [{{"sha": "b"}}], "commit": {{"author": {{"email": "{email}"}}, "committer": {{"name": "T", "email": "{email}"}}}}}}]}}"#))
}

fn swept<T>(served: &Served, answers: Vec<ScriptedAnswer>, accounts: &GithubAccounts, sweep: impl FnOnce(&SweepReach<'_>, &mut Vec<u8>) -> T) -> Swept<T> {
    let stand_in = LoopbackGithub::start_with_headers(answers).unwrap();
    let fetch = |request: &Request| -> Result<Response, NetworkError> { stand_in.fetch(request) };
    let reach = SweepReach { fetch: &fetch, git: &served.git, scratch: served.isolated.sandbox().scratch(), environment: served.isolated.sandbox().env(), accounts, sign_in: signed_in() };
    let mut said = Vec::new();
    let outcomes = sweep(&reach, &mut said);
    let asked = stand_in.received().iter().map(|request| format!("{} {}", request.method, request.path)).collect();
    Swept { said: String::from_utf8(said).unwrap(), asked, outcomes }
}

#[test]
fn a_discard_sweep_deletes_each_named_repositorys_fix_branches_on_github() {
    let served = Served::new("sweep-discard-branches");
    let repo = served.serve(SLUG, &["security/auto-clean", "security/auto-clean-main", "feature"]);
    let slugs = [SLUG.to_string()];
    let named = NamedOnLine { slugs: &slugs, users: &[], orgs: &[] };
    let mut answers = sign_in_accepted();
    answers.extend([main_is_the_default(), one_commit_by("security-bot@stayawake.local"), one_commit_by("security-bot@stayawake.local")]);
    let first = served.git(&repo, &["rev-parse", "main"]);
    let done = swept(&served, answers, &accounts(&[]), |reach, err| discard_remote(reach, &named, true, false, false, err).unwrap());
    let outcome = "your-org/your-repo: discarded remote security/auto-clean, remote security/auto-clean-main (PR auto-closed)";
    assert_eq!(done.outcomes, Discarded { outcomes: vec![DiscardOutcome::done(outcome.to_string())], complete: true });
    assert_eq!(done.said, format!("Discarding across 1 GitHub repository (1 named repo(s))…\n  [1/1] your-org/your-repo\n      → {outcome}\n"));
    let compared = format!("GET /repos/your-org/your-repo/compare/{first}...{first}");
    assert_eq!(done.asked, ["GET /user", "GET /rate_limit", "GET /user", "GET /repos/your-org/your-repo", &compared, &compared]);
    assert_eq!(served.branches(&repo), ["feature", "main"]);
}

#[test]
fn a_discard_sweep_keeps_a_branch_holding_a_commit_saw_did_not_make() {
    let served = Served::new("sweep-discard-own-branch");
    let repo = served.serve(SLUG, &["security/auto-clean-rules", "security/auto-clean-web", "security/auto-cleanup"]);
    let slugs = [SLUG.to_string()];
    let mut answers = sign_in_accepted();
    answers.extend([main_is_the_default(), one_commit_by("t@t.test"), main_is_the_default(), (404, Vec::new(), "{}".to_string())]);
    let done = swept(&served, answers, &accounts(&[]), |reach, err| discard_remote(reach, &NamedOnLine { slugs: &slugs, users: &[], orgs: &[] }, true, false, false, err).unwrap());
    let outcome = "your-org/your-repo: nothing discarded; kept remote security/auto-clean-rules, which holds commits saw did not make (to delete it, use its page on GitHub); \
        kept remote security/auto-clean-web, because GitHub did not say who made its commits (to delete it, use its page on GitHub)";
    assert_eq!(done.outcomes, Discarded { outcomes: vec![DiscardOutcome::unfinished(outcome.to_string())], complete: false });
    assert_eq!(served.branches(&repo), ["main", "security/auto-clean-rules", "security/auto-clean-web", "security/auto-cleanup"]);
}

#[test]
fn a_discard_sweep_of_the_configured_organization_closes_its_open_fix_pull_requests() {
    let served = Served::new("sweep-discard-pulls");
    let repo = served.serve(SLUG, &["security/auto-clean"]);
    let mut answers = vec![(200, Vec::new(), format!(r#"[{{"full_name": "{SLUG}", "fork": false, "archived": false}}]"#))];
    answers.extend(sign_in_accepted());
    answers.push((200, Vec::new(), r#"[{"number": 7}]"#.to_string()));
    answers.push((200, Vec::new(), r#"{"number": 7, "state": "closed"}"#.to_string()));
    let done = swept(&served, answers, &accounts(&["your-org"]), |reach, err| discard_remote(reach, &NamedOnLine { slugs: &[], users: &[], orgs: &[] }, false, true, false, err).unwrap());
    assert_eq!(done.outcomes, Discarded { outcomes: vec![DiscardOutcome::done("your-org/your-repo: closed PR #7".to_string())], complete: true });
    assert!(done.said.starts_with("Discarding across 1 GitHub repository (configured targets)…\n"), "{}", done.said);
    assert_eq!(done.asked, [
        "GET /orgs/your-org/repos?per_page=100&page=1&type=all",
        "GET /user",
        "GET /rate_limit",
        "GET /user",
        "GET /repos/your-org/your-repo/pulls?state=open&head=your-org:security/auto-clean",
        "PATCH /repos/your-org/your-repo/pulls/7",
    ]);
    assert_eq!(served.branches(&repo), ["main", "security/auto-clean"]);
}

#[test]
fn a_target_that_is_not_an_owner_and_name_stops_the_sweep_before_github_is_asked() {
    let served = Served::new("sweep-bad-slug");
    let slugs = ["not-a-slug".to_string()];
    let done = swept(&served, Vec::new(), &accounts(&[]), |reach, err| discard_remote(reach, &NamedOnLine { slugs: &slugs, users: &[], orgs: &[] }, true, true, false, err).unwrap());
    assert_eq!(done.outcomes, Discarded::nothing(false));
    assert_eq!(done.said, "error: --remote targets must be owner/repo slugs; got ['not-a-slug']\n");
    assert!(done.asked.is_empty());
}

#[test]
fn a_sweep_that_resolves_no_repository_says_how_to_name_one() {
    let served = Served::new("sweep-none-resolved");
    let mut answers = vec![(200, Vec::new(), "[]".to_string())];
    answers.extend(sign_in_accepted());
    let done = swept(&served, answers, &accounts(&[]), |reach, err| discard_remote(reach, &NamedOnLine { slugs: &[], users: &["your-user".to_string()], orgs: &[] }, true, false, false, err).unwrap());
    assert_eq!(done.outcomes, Discarded::nothing(true));
    assert!(done.said.starts_with("No GitHub repositories resolved."), "{}", done.said);
    assert_eq!(done.asked[0], "GET /users/your-user/repos?per_page=100&page=1&type=all");
}

#[test]
fn a_sweep_of_accounts_of_an_unusable_shape_names_the_setting_and_lists_nothing() {
    let served = Served::new("sweep-accounts-unusable");
    let unusable = GithubAccounts { unusable: Some("error: the config setting `targets.github.users` cannot be used.".to_string()), ..accounts(&[]) };
    let done = swept(&served, sign_in_accepted(), &unusable, |reach, err| discard_remote(reach, &NamedOnLine { slugs: &[], users: &[], orgs: &[] }, true, false, false, err).unwrap());
    assert!(done.said.contains("`targets.github.users` cannot be used") && !done.said.contains("No GitHub repositories resolved."), "{}", done.said);
    assert!(!done.asked.iter().any(|asked| asked.contains("/repos")), "{:?}", done.asked);
}

/// A full page of an account's repositories, every one a fork but the first when a slug is given.
fn full_page(slug: Option<&str>) -> String {
    let fork = r#"{"full_name": "your-org/a-fork", "fork": true}"#.to_string();
    let own = slug.map(|slug| format!(r#"{{"full_name": "{slug}", "fork": false}}"#));
    format!("[{}]", own.into_iter().chain(std::iter::repeat(fork)).take(100).collect::<Vec<_>>().join(", "))
}

#[test]
fn a_sweep_of_a_list_that_ended_early_acts_on_what_it_has_and_is_not_finished() {
    let served = Served::new("sweep-list-cut-short");
    let repo = served.serve(SLUG, &["security/auto-clean"]);
    let orgs = ["your-org".to_string()];
    let named = || NamedOnLine { slugs: &[], users: &[], orgs: &orgs };
    let unread = "GitHub's list of repositories could not be read to its end. Check the names you gave, your connection and your sign-in, then run this again.";
    for (listed, slugs) in [(vec![(200, Vec::new(), full_page(Some(SLUG))), (502, Vec::new(), "gateway".to_string())], vec![SLUG]), (vec![(401, Vec::new(), "Bad credentials".to_string())], Vec::new())] {
        let answers = || [listed.clone(), sign_in_accepted()].concat();
        let submit = |_: &Path, slug: &str, _: Option<&str>, _: bool| Ok(Opened(format!("{slug}: opened")));
        let fixed = swept(&served, answers(), &accounts(&[]), |reach, err| fix_remote(reach, &named(), &submit, &Meeting::waiting(&served, Duration::ZERO), &Lines::default(), 1, false, err).unwrap().unwrap());
        let last = fixed.outcomes.last().unwrap();
        assert_eq!((last.repository.as_str(), last.summary.as_str(), last.grade), ("GitHub's list of repositories", unread, Grade::NeedsReview));
        assert_eq!(fixed.outcomes[..fixed.outcomes.len() - 1].iter().map(|outcome| outcome.repository.as_str()).collect::<Vec<_>>(), slugs);
        assert!(fixed.said.ends_with(&format!("{unread}\n")) && !fixed.said.contains("No GitHub repositories resolved"), "{}", fixed.said);
        let made_by_saw = vec![main_is_the_default(), one_commit_by("security-bot@stayawake.local")];
        let discarded = swept(&served, [answers(), made_by_saw].concat(), &accounts(&[]), |reach, err| discard_remote(reach, &named(), true, false, false, err).unwrap());
        assert_eq!((discarded.outcomes.outcomes.len(), discarded.outcomes.complete), (slugs.len(), false));
        assert!(discarded.said.ends_with(&format!("{unread}\n")), "{}", discarded.said);
    }
    assert_eq!(served.branches(&repo), ["main"]);
}

/// A verdict a test gives for each clone it is handed.
struct Opened(String);

impl FixVerdict for Opened {
    fn grade(&self) -> Grade {
        Grade::Done
    }

    fn acted(&self) -> bool {
        true
    }

    fn render(&self, _attended: bool) -> String {
        self.0.clone()
    }
}

/// Keeps every line a fix sweep reports.
#[derive(Default)]
struct Lines(RefCell<Vec<String>>);

impl Progress for Lines {
    fn enabled(&self) -> bool {
        false
    }

    fn line(&self, text: &str) {
        self.0.borrow_mut().push(text.to_string());
    }

    fn target(&self, _label: &str, _index: usize, _of: usize) {}

    fn start(&self, _steps: usize) {}
}

#[test]
fn a_fix_sweep_opens_each_clone_it_could_make_and_sends_the_rest_for_review() {
    let served = Served::new("sweep-fix");
    served.serve(SLUG, &[]);
    let slugs = [SLUG.to_string(), "your-org/not-served".to_string()];
    let handed: RefCell<Vec<(PathBuf, String, Option<String>, bool)>> = RefCell::default();
    let submit = |clone: &Path, slug: &str, token: Option<&str>, _spin: bool| {
        handed.borrow_mut().push((clone.to_path_buf(), slug.to_string(), token.map(str::to_string), clone.join("index.js").is_file()));
        Ok(Opened(format!("{slug}: opened PR #7")))
    };
    let lines = Lines::default();
    let done = swept(&served, sign_in_accepted(), &accounts(&[]), |reach, err| fix_remote(reach, &NamedOnLine { slugs: &slugs, users: &[], orgs: &[] }, &submit, &Meeting::waiting(&served, Duration::ZERO), &lines, 1, false, err).unwrap().unwrap());
    let summaries: Vec<&str> = done.outcomes.iter().map(|outcome| outcome.summary.as_str()).collect();
    assert_eq!(summaries, ["your-org/not-served: clone failed (check token access)", "your-org/your-repo: opened PR #7"]);
    assert_eq!(done.outcomes.iter().map(|outcome| outcome.grade).collect::<Vec<_>>(), [Grade::NeedsReview, Grade::Done]);
    assert_eq!(done.said, "");
    assert_eq!(lines.0.borrow().as_slice(), [
        "Sweeping 2 GitHub repositories (2 named repo(s))…",
        "  [1/2] your-org/not-served",
        "      → your-org/not-served: clone failed (check token access)",
        "  [2/2] your-org/your-repo",
        "      → your-org/your-repo: opened PR #7",
    ]);
    let handed = handed.borrow();
    assert_eq!(handed.len(), 1);
    assert_eq!((handed[0].1.as_str(), handed[0].2.as_deref(), handed[0].3), (SLUG, Some(TOKEN), true));
    assert!(!handed[0].0.exists(), "the clone is released once its fix is done");
}

/// Opens each fix once another repository is in progress too, up to `wait`, each worker cloning with a git of its own.
struct Meeting<'a> {
    served: &'a Served,
    in_progress: AtomicUsize,
    most_at_once: AtomicUsize,
    wait: Duration,
}

impl<'a> Meeting<'a> {
    fn waiting(served: &'a Served, wait: Duration) -> Meeting<'a> {
        Meeting { served, in_progress: AtomicUsize::new(0), most_at_once: AtomicUsize::new(0), wait }
    }

    fn open(&self, slug: &str) -> Opened {
        let now = self.in_progress.fetch_add(1, Ordering::SeqCst) + 1;
        self.most_at_once.fetch_max(now, Ordering::SeqCst);
        let until = Instant::now() + self.wait;
        while self.most_at_once.load(Ordering::SeqCst) < 2 && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(1));
        }
        if slug != SLUG {
            std::thread::sleep(Duration::from_millis(50));
        }
        self.in_progress.fetch_sub(1, Ordering::SeqCst);
        Opened(format!("{slug}: opened PR #7"))
    }
}

impl RemoteFixWorkers for Meeting<'_> {
    type Verdict = Opened;
    type Worker = Git;

    fn worker(&self) -> Result<Git, String> {
        Ok(self.served.worker_git())
    }

    fn cloning<'w>(&'w self, git: &'w Git) -> (&'w dyn GitRunner, &'w Scratch) {
        (git, self.served.isolated.sandbox().scratch())
    }

    fn say_config_left_out(&self, _slugs: &[String], _err: &mut dyn std::io::Write) -> std::io::Result<()> {
        Ok(())
    }

    fn submit(&self, _git: &Git, clone: &Path, slug: &str, _token: Option<&str>) -> Result<Opened, String> {
        assert!(clone.join("index.js").is_file());
        Ok(self.open(slug))
    }
}

/// Sweep two served repositories on `workers`, giving how many were in progress at once and the outcomes' summaries.
fn met(name: &str, workers: usize, wait: Duration) -> (usize, Vec<String>) {
    let served = Served::new(name);
    served.serve(SLUG, &[]);
    served.serve("your-org/other-repo", &[]);
    let slugs = [SLUG.to_string(), "your-org/other-repo".to_string()];
    let meeting = Meeting::waiting(&served, wait);
    let submit = |_clone: &Path, slug: &str, _token: Option<&str>, _spin: bool| Ok(meeting.open(slug));
    let done = swept(&served, sign_in_accepted(), &accounts(&[]), |reach, err| {
        fix_remote(reach, &NamedOnLine { slugs: &slugs, users: &[], orgs: &[] }, &submit, &meeting, &Lines::default(), workers, false, err).unwrap().unwrap()
    });
    (meeting.most_at_once.load(Ordering::SeqCst), done.outcomes.iter().map(|outcome| outcome.summary.clone()).collect())
}

#[test]
fn two_workers_clone_and_open_two_repositories_at_once_reported_in_the_sweeps_order() {
    let (most_at_once, summaries) = met("sweep-two-workers", 2, Duration::from_secs(10));
    assert_eq!(most_at_once, 2);
    assert_eq!(summaries, ["your-org/other-repo: opened PR #7", "your-org/your-repo: opened PR #7"]);
}

#[test]
fn one_worker_clones_and_opens_one_repository_at_a_time() {
    let (most_at_once, summaries) = met("sweep-one-worker", 1, Duration::from_millis(20));
    assert_eq!(most_at_once, 1);
    assert_eq!(summaries, ["your-org/other-repo: opened PR #7", "your-org/your-repo: opened PR #7"]);
}
