//! Tests for `saw guard setup` through the command line, GitHub answered from a script: the workflow written,
//! the release that cannot be read, and the repositories no token reaches.
#![cfg(unix)]

#[path = "../../saw-git/tests/support/mod.rs"]
mod fixtures;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Mutex;

use saw_cli::arguments::{self, Outcome};
use saw_cli::commands;
use saw_cli::commands::guard::{self, GuardRun};
use saw_platform::network::github::sign_in::{SignIn, TokenSource};
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::sandbox::Isolated;

const GATE_FILE: &str = ".github/workflows/saw-guard.yml";
const RELEASES: [(&str, &str); 3] = [
    ("/repos/Ndevu12/SAW_GUARD/releases/latest", r#"{"tag_name": "v1.4.0"}"#),
    ("/repos/Ndevu12/SAW_GUARD/commits/refs/tags/v1.4.0", r#"{"sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#),
    ("/repos/Ndevu12/SAW_GUARD/contents/locks?ref=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", r#"[{"name": "stayawakebot-0.20.0.txt"}]"#),
];

/// What GitHub answers a commit read for a tag it does not have.
const NO_SUCH_COMMIT: &str = r#"{"message": "No commit found for SHA: refs/tags/v9.9.9", "status": "422"}"#;

/// What a run wrote, whether it was clean, and each token request made for a repository.
struct Ran {
    out: String,
    clean: bool,
    tokens_asked: Vec<(Option<String>, Option<String>, Option<String>)>,
}

/// Run `saw guard setup` with a sign-in whose token reaches no repository when `unreachable` says why.
fn run(isolated: &Isolated, argv: &[&str], script: &[(&str, &str)], sign_in: Option<TokenSource>, unreachable: Option<&str>) -> Ran {
    let argv: Vec<String> = ["guard", "setup"].iter().chain(argv).map(|word| word.to_string()).collect();
    let Ok(Outcome::Run(parsed)) = arguments::parse(&commands::root(), &argv) else { panic!("refused: {argv:?}") };
    let transport = |request: &Request| match script.iter().find(|(url, _)| request.url.ends_with(url)) {
        Some((_, body)) => Ok(Response { status: if *body == NO_SUCH_COMMIT { 422 } else { 200 }, headers: vec![("X-OAuth-Scopes".into(), "repo, workflow".into())], body: body.as_bytes().to_vec() }),
        None => Err(NetworkError::Failed { code: Some(6), detail: "unreachable".into() }),
    };
    let signed = move || SignIn { token: sign_in.map(|_| "fake".to_string()), source: sign_in, reported: Vec::new() };
    let asked = Mutex::new(Vec::new());
    let acting_token = |token: Option<&str>, source: Option<&str>, slug: Option<&str>| {
        asked.lock().unwrap().push((token.map(String::from), source.map(String::from), slug.map(String::from)));
        (token.filter(|_| unreachable.is_none()).map(String::from), unreachable.map(String::from))
    };
    let needs = GuardRun { environment: isolated.sandbox().env(), output_is_terminal: false, error_is_terminal: false, transport: &transport, sign_in: &signed, acting_token: &acting_token };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let status = guard::run(&parsed, &needs, &mut out, &mut err);
    Ran { out: String::from_utf8(out).unwrap(), clean: status == 0, tokens_asked: asked.into_inner().unwrap() }
}

fn repository(isolated: &Isolated) -> PathBuf {
    let repo = isolated.folder("app").unwrap();
    fs::create_dir_all(repo.join(".git")).unwrap();
    repo
}

#[test]
fn a_repository_with_no_gate_is_given_one_and_left_alone_by_a_dry_run() {
    let isolated = Isolated::new("guard-setup-local").unwrap();
    let repo = repository(&isolated);
    let named = repo.display().to_string();
    let dry = run(&isolated, &[&named, "--dry-run"], &RELEASES, None, None);
    assert!(dry.clean && dry.out.contains("dry run: would install") && !repo.join(GATE_FILE).exists(), "{}", dry.out);
    let wrote = run(&isolated, &[&named], &RELEASES, None, None);
    assert!(wrote.clean && wrote.out.ends_with("1 repository: 1 written to the working tree.\n"), "{}", wrote.out);
    assert!(fs::read_to_string(repo.join(GATE_FILE)).unwrap().contains("Ndevu12/SAW_GUARD@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    assert!(run(&isolated, &[&named], &RELEASES, None, None).out.contains("already up to date"));
    assert_eq!(wrote.tokens_asked, []);
}

#[test]
fn a_step_check_calls_outdated_is_updated_by_setup_in_any_workflow() {
    let isolated = Isolated::new("guard-setup-steps").unwrap();
    let repo = repository(&isolated);
    let named = repo.display().to_string();
    run(&isolated, &[&named], &RELEASES, None, None);
    let weekly = format!("on: schedule\njobs:\n  weekly:\n    steps:\n      - uses: Ndevu12/SAW_GUARD@{}\n        with:\n          version: '0.20.1'\n", "b".repeat(40));
    fs::write(repo.join(".github/workflows/weekly.yml"), weekly).unwrap();
    let dry = run(&isolated, &[&named, "--dry-run"], &RELEASES, None, None);
    let pin = format!("- uses: Ndevu12/SAW_GUARD@{}  # v1.4.0", "a".repeat(40));
    let shown: Vec<&str> = dry.out.lines().map(str::trim).filter(|line| !line.is_empty()).collect();
    assert_eq!(shown[2..5], ["— dry run: would update the pin in .github/workflows/weekly.yml  (→ Ndevu12/SAW_GUARD@aaaaaaaaaaaa…)", pin.as_str(), "without `version: '0.20.1'`"]);
    let wrote = run(&isolated, &[&named], &RELEASES, None, None);
    assert!(wrote.clean && wrote.out.contains("wrote .github/workflows/weekly.yml  (repin"), "{}", wrote.out);
    assert_eq!(fs::read_to_string(repo.join(".github/workflows/weekly.yml")).unwrap(), format!("on: schedule\njobs:\n  weekly:\n    steps:\n      - uses: Ndevu12/SAW_GUARD@{}  # v1.4.0\n", "a".repeat(40)));
    assert!(run(&isolated, &[&named], &RELEASES, None, None).out.contains("already up to date"));
}

#[test]
fn nothing_is_written_without_a_release_that_locks_saw() {
    let isolated = Isolated::new("guard-setup-offline").unwrap();
    let repo = repository(&isolated);
    let unlocked = [RELEASES[0], RELEASES[1], (RELEASES[2].0, "[]")];
    for (script, said) in [(&[][..], "couldn't resolve the latest SAW Guard release"), (&RELEASES[..2], "couldn't read which saw this SAW Guard release installs"), (&unlocked[..], "SAW Guard v1.4.0 has no hash lock for saw")] {
        let ran = run(&isolated, &[&repo.display().to_string()], script, None, None);
        assert!(!ran.clean && ran.out.starts_with(said) && !repo.join(GATE_FILE).exists(), "{}", ran.out);
    }
}

#[test]
fn a_release_named_with_ref_that_github_lacks_or_does_not_give_is_named_and_nothing_is_written() {
    let isolated = Isolated::new("guard-setup-no-such-release").unwrap();
    let repo = repository(&isolated);
    let missing = [("/repos/Ndevu12/SAW_GUARD/commits/refs/tags/v9.9.9", NO_SUCH_COMMIT)];
    let lines = [(&missing[..], "SAW Guard has no release v9.9.9. Check the name, or leave --ref out to use the latest.\n"), (&[][..], "couldn't read SAW Guard release v9.9.9 from GitHub. Check your connection, then run this again.\n")];
    for (script, said) in lines {
        let ran = run(&isolated, &[&repo.display().to_string(), "--ref", "v9.9.9", "--dry-run"], script, None, None);
        assert!(!ran.clean && ran.out.starts_with(said) && !ran.out.contains("pass --ref") && !repo.join(GATE_FILE).exists(), "{}", ran.out);
    }
}

#[test]
fn a_name_that_is_no_branch_is_refused_before_anything_is_asked_of_github() {
    let isolated = Isolated::new("guard-setup-branch").unwrap();
    let repo = repository(&isolated);
    for name in ["a..b", "a b", "x\u{1b}[2K"] {
        let ran = run(&isolated, &[&repo.display().to_string(), "-b", "main", "-b", name], &[], None, None);
        assert!(!ran.clean && ran.out.starts_with("error: `") && ran.out.ends_with("` is not a branch name git takes; correct it after -b\n") && !ran.out.contains('\u{1b}'), "{}", ran.out);
    }
}

#[test]
fn a_bare_repository_is_not_written_into() {
    let isolated = Isolated::new("guard-setup-bare").unwrap();
    let bare = isolated.folder("app.git").unwrap();
    for folder in ["objects", "refs"] {
        fs::create_dir(bare.join(folder)).unwrap();
    }
    fs::write(bare.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(bare.join("config"), "[core]\n\trepositoryformatversion = 0\n\tbare = true\n").unwrap();
    let ran = run(&isolated, &[&bare.display().to_string()], &RELEASES, None, None);
    assert!(!ran.clean && ran.out.contains("a bare repository has no working tree") && !bare.join(".github").exists(), "{}", ran.out);
}

#[test]
fn a_pull_request_is_not_planned_on_a_base_that_could_not_be_fetched_or_is_its_own_branch() {
    let isolated = Isolated::new("guard-setup-base").unwrap();
    let repo = repository(&isolated);
    for folder in ["objects", "refs"] {
        fs::create_dir(repo.join(".git").join(folder)).unwrap();
    }
    fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(repo.join(".git/config"), "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = ftp://example.invalid/acme/app.git\n").unwrap();
    let named = repo.display().to_string();
    for (line, said) in [(&["--pr"][..], "couldn't fetch `main` from origin."), (&["--pr", "--dry-run", "-b", "gone"], "couldn't fetch `gone` from origin."), (&["--pr", "-b", "security/guard-setup"], "`security/guard-setup` is the branch the pull request comes from.")] {
        let ran = run(&isolated, &[&[named.as_str()], line].concat(), &RELEASES, None, None);
        assert!(!ran.clean && ran.out.contains(said), "{line:?}: {}", ran.out);
    }
}

#[test]
fn a_pull_request_is_planned_on_the_origins_branch_and_no_local_name_that_looks_like_it() {
    let isolated = Isolated::new("guard-setup-local-names").unwrap();
    let env = isolated.sandbox().env().os_variables().clone();
    let git = |repo: &PathBuf, args: &[&str]| fixtures::fixture_git(&env, repo, args, &[]).trim().to_string();
    let (served, repo) = (isolated.folder("served").unwrap(), isolated.folder("app").unwrap());
    git(&served, &["init", "-q", "-b", "main"]);
    fs::write(served.join("README.md"), "hello\n").unwrap();
    let as_someone = ["-c", "user.name=T", "-c", "user.email=t@t.test"];
    for (at, args) in [(&served, &["add", "-A"][..]), (&served, &[&as_someone[..], &["commit", "-q", "-m", "first"]].concat()), (&repo, &["init", "-q", "-b", "main"])] {
        git(at, args);
    }
    let ssh = isolated.folder("bin").unwrap().join("local-ssh");
    fs::write(&ssh, "#!/bin/sh\nfor last; do :; done\nexec sh -c \"$last\"\n").unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755)).unwrap();
    git(&repo, &["config", "--global", "core.sshCommand", &ssh.display().to_string()]);
    git(&repo, &["remote", "add", "origin", &format!("ssh://example.invalid{}", served.display())]);
    let named = repo.display().to_string();
    run(&isolated, &[&named], &RELEASES, None, None);
    git(&repo, &["add", "-A"]);
    git(&repo, &[&as_someone[..], &["commit", "-q", "-m", "mine"]].concat());
    git(&repo, &["branch", "origin/main"]);
    git(&repo, &["tag", "origin/main"]);
    let dry = run(&isolated, &[&named, "--pr", "--dry-run"], &RELEASES, None, None);
    assert!(dry.clean && dry.out.contains("dry run: would install"), "{}", dry.out);
}

#[test]
fn a_workflow_that_cannot_be_read_stops_the_plan() {
    let isolated = Isolated::new("guard-setup-unread").unwrap();
    let repo = repository(&isolated);
    fs::create_dir_all(repo.join(".github/workflows")).unwrap();
    std::os::unix::fs::symlink("round.yml", repo.join(".github/workflows/round.yml")).unwrap();
    let ran = run(&isolated, &[&repo.display().to_string()], &RELEASES, None, None);
    assert!(!ran.clean && ran.out.contains(".github/workflows/round.yml could not be read: ") && !repo.join(GATE_FILE).exists(), "{}", ran.out);
}

#[test]
fn a_list_of_repositories_github_does_not_give_is_not_an_empty_one() {
    let isolated = Isolated::new("guard-setup-unlisted").unwrap();
    let signed_in = |listed: Option<(&'static str, &'static str)>| [&RELEASES[..], &[("/user", r#"{"login": "someone"}"#), ("/rate_limit", "{}")], listed.as_slice()].concat();
    let argv = ["--org", "acme"];
    let unlisted = run(&isolated, &argv, &signed_in(None), Some(TokenSource::Gh), None);
    assert!(!unlisted.clean && unlisted.out.contains("GitHub's list of repositories could not be read to its end."), "{}", unlisted.out);
    let empty = run(&isolated, &argv, &signed_in(Some(("/orgs/acme/repos?per_page=100&page=1&type=all", "[]"))), Some(TokenSource::Gh), None);
    assert!(empty.clean && empty.out.starts_with("No GitHub repositories resolved."), "{}", empty.out);
}

#[test]
fn a_repository_no_token_reaches_says_why() {
    let isolated = Isolated::new("guard-setup-unreached").unwrap();
    let why = "the App is not installed on acme";
    let signed_in = [&RELEASES[..], &[("/user", r#"{"login": "someone"}"#), ("/rate_limit", "{}")]].concat();
    let ran = run(&isolated, &["--remote", "acme/app"], &signed_in, Some(TokenSource::Gh), Some(why));
    assert!(!ran.clean && ran.out.contains(&format!("acme/app: {why}")), "{}", ran.out);
    assert_eq!(ran.tokens_asked, [(Some("fake".into()), Some("gh".into()), Some("acme/app".into()))]);
}
