//! The branch `saw fix --pr` builds its fix on, fetched from the origin or not.
#![cfg(unix)]

#[path = "../../saw-git/tests/support/mod.rs"]
mod fixtures;
#[path = "../../saw-platform/tests/support/loopback_github.rs"]
mod loopback_github;
mod support;

use std::cell::RefCell;
use std::fs;
use std::io::{Empty, Sink};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use loopback_github::LoopbackGithub;
use saw_act::fix::{FixVerdict, render_fix_verdict};
use saw_cli::commands::fix::kit::FixKit;
use saw_cli::commands::fix::submitted;
use saw_cli::commands::fix::terminal_questions::TerminalQuestions;
use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_engine::scan::ScanSession;
use saw_platform::deadline::Deadline;
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::programs::auditors::AuditorPrograms;
use saw_platform::sandbox::Isolated;
use saw_utils::local_time::Now;
use support::loader_sample::{CLEAN_CONFIG, suspected};
use support::payload_repository::loader_line;

const NOW: Now = Now { utc_microseconds: 1_797_336_000_000_000, local_offset_seconds: 0 };
const OPENED: &str = r#"{"number": 7, "html_url": "https://github.com/acme/app/pull/7"}"#;
const FIX_BRANCH: &str = "security/auto-clean-dev";

/// The clean configuration with a loader saw confirms and takes out, behind a long run of spaces.
fn infected() -> String {
    format!("{}{}{}\n", CLEAN_CONFIG.trim_end(), " ".repeat(300), loader_line())
}

/// Auditors none of which is installed.
struct NoneInstalled;

impl AuditorPrograms for NoneInstalled {
    fn installed(&self, _name: &str) -> bool {
        false
    }
    fn inside(&self, _name: &str, _folder: &Path) -> bool {
        false
    }
    fn printed(&self, _argv: &[String], _folder: &Path) -> Option<Vec<u8>> {
        None
    }
}

/// The repository GitHub serves as `acme/app`, and the operator's clone of it.
struct Cloned {
    isolated: Isolated,
    served: PathBuf,
    clone: PathBuf,
}

impl Cloned {
    fn new(name: &str) -> Cloned {
        let isolated = Isolated::new(name).unwrap();
        let (served, work) = (isolated.folder("served/acme/app.git").unwrap(), isolated.folder("work").unwrap());
        let ssh = isolated.folder("bin").unwrap().join("stand-in-ssh");
        fs::write(&ssh, "#!/bin/sh\neval \"exec git ${2#git-}\"\n").unwrap();
        fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755)).unwrap();
        let cloned = Cloned { clone: work.join("app"), served, isolated };
        let address = format!("url.ssh://stand-in-host{}/.insteadOf", cloned.isolated.root().join("served").display());
        for (key, value) in [("core.sshCommand", ssh.to_str().unwrap()), ("ssh.variant", "simple"), ("user.name", "T"), ("user.email", "t@t.test"), ("commit.gpgsign", "false")] {
            cloned.git(&work, &["config", "--global", key, value]);
        }
        for github in ["https://github.com/", "https://x-access-token@github.com/", "git@github.com:"] {
            cloned.git(&work, &["config", "--global", "--add", &address, github]);
        }
        cloned.git(&cloned.served, &["init", "-q", "-b", "main"]);
        cloned.commit(&cloned.served, "tailwind.config.js", CLEAN_CONFIG);
        cloned.git(&cloned.served, &["branch", "dev"]);
        cloned.git(&work, &["clone", "-q", "https://github.com/acme/app.git", "app"]);
        cloned
    }

    fn git(&self, repo: &Path, args: &[&str]) -> String {
        fixtures::fixture_git(self.isolated.sandbox().env().os_variables(), repo, args, &[]).trim().to_string()
    }

    fn commit(&self, repo: &Path, file: &str, text: &str) {
        fs::write(repo.join(file), text).unwrap();
        self.git(repo, &["add", "-A"]);
        self.git(repo, &["commit", "-q", "-m", file]);
    }

    /// Run the fix of `dev` for a pull request, GitHub giving these answers.
    fn fixed(&self, answers: &[(u16, &str)]) -> FixVerdict {
        let github = LoopbackGithub::start(answers.iter().map(|(status, body)| (*status, body.to_string())).collect()).unwrap();
        let fetch = |request: &Request| -> Result<Response, NetworkError> { github.fetch(request) };
        let config = self.isolated.file("saw.yml", b"{}\n").unwrap();
        let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: self.isolated.root(), acts_on: "the folder", switches: Switches::default() };
        let policy = resolve(&request).policy.unwrap();
        let environment = self.isolated.sandbox().env();
        let session = ScanSession::open(environment.clone(), &policy, NOW, Deadline::none(), Arc::new(NoneInstalled)).unwrap();
        let kit = FixKit::open(&session, &policy).unwrap();
        kit.with_parts(environment, "2026-01-02-030405", None::<&RefCell<TerminalQuestions<Empty, Sink>>>, |parts| submitted(&fetch, parts, &self.clone, "acme/app", Some("fake-token-for-tests"), Some("dev"), false))
    }
}

#[test]
fn a_payload_pushed_since_the_last_fetch_is_in_the_pull_request() {
    let cloned = Cloned::new("fix-pr-refreshed");
    cloned.git(&cloned.served, &["checkout", "-q", "dev"]);
    cloned.commit(&cloned.served, "tailwind.config.js", &infected());
    let pushed = cloned.git(&cloned.served, &["rev-parse", "dev"]);
    let verdict = cloned.fixed(&[(200, "[]"), (201, OPENED), (200, "[]")]);
    assert_eq!(verdict.base_fix.pull_request, Some(7), "{}", render_fix_verdict(&verdict, true));
    assert!(!verdict.base_fix.from_an_earlier_fetch());
    assert_eq!(cloned.git(&cloned.served, &["rev-parse", &format!("{FIX_BRANCH}^")]), pushed);
    assert_eq!(cloned.git(&cloned.served, &["show", &format!("{FIX_BRANCH}:tailwind.config.js")]), CLEAN_CONFIG.trim());
}

#[test]
fn a_local_branch_or_tag_named_like_the_origins_is_not_what_is_fixed_or_pushed() {
    let cloned = Cloned::new("fix-pr-local-names");
    cloned.git(&cloned.served, &["checkout", "-q", "dev"]);
    cloned.commit(&cloned.served, "tailwind.config.js", &infected());
    cloned.git(&cloned.clone, &["checkout", "-q", "-b", "origin/dev"]);
    cloned.commit(&cloned.clone, "private.txt", "mine\n");
    cloned.git(&cloned.clone, &["tag", "origin/dev"]);
    cloned.git(&cloned.clone, &["checkout", "-q", "main"]);
    let verdict = cloned.fixed(&[(200, "[]"), (201, OPENED), (200, "[]")]);
    assert_eq!(verdict.base_fix.pull_request, Some(7), "{}", render_fix_verdict(&verdict, true));
    assert_eq!(cloned.git(&cloned.served, &["ls-tree", "--name-only", FIX_BRANCH]), "tailwind.config.js");
}

#[test]
fn a_base_that_could_not_be_fetched_is_named_and_the_run_is_not_done() {
    let cloned = Cloned::new("fix-pr-unfetched");
    cloned.git(&cloned.served, &["branch", "-D", "dev"]);
    let verdict = cloned.fixed(&[]);
    assert!(verdict.needs_review());
    let said = render_fix_verdict(&verdict, true);
    assert!(said.contains("couldn't fetch `dev` from origin") && said.contains("run this again"), "{said}");
    assert!(said.contains("`dev` had no confirmed finding at your last fetch") && !said.contains("already clean"), "{said}");
}

#[test]
fn a_suspicious_file_only_the_checkout_has_is_named_with_no_pull_request() {
    let cloned = Cloned::new("fix-pr-suspicious");
    fs::write(cloned.clone.join("postcss.config.mjs"), suspected()).unwrap();
    let verdict = cloned.fixed(&[]);
    let said = render_fix_verdict(&verdict, true);
    assert!(said.contains("are in your checkout and not on 'dev'") && said.contains("• postcss.config.mjs"), "{said}");
    assert!(verdict.base_fix.pull_request.is_none() && !said.contains("already clean") && !said.contains("your checkout is clean"), "{said}");
}

#[test]
fn a_private_branch_or_tag_spelled_as_a_full_ref_is_never_pushed() {
    for (number, private) in ["refs/remotes/origin/dev", "refs/heads/dev"].into_iter().enumerate() {
        for tagged in [false, true] {
            let cloned = Cloned::new(&format!("fix-pr-full-name-{number}-{tagged}"));
            cloned.git(&cloned.served, &["branch", "-D", "dev"]);
            cloned.git(&cloned.clone, &["update-ref", "-d", "refs/remotes/origin/dev"]);
            cloned.git(&cloned.clone, &["checkout", "-q", "-b", "mine"]);
            cloned.commit(&cloned.clone, "tailwind.config.js", &infected());
            cloned.git(&cloned.clone, &["update-ref", &format!("refs/{}/{private}", if tagged { "tags" } else { "heads" }), "mine"]);
            cloned.git(&cloned.clone, &["checkout", "-q", "main"]);
            let verdict = cloned.fixed(&[]);
            assert!(verdict.needs_review());
            assert_eq!(cloned.git(&cloned.served, &["for-each-ref", "--format=%(refname)"]), "refs/heads/main", "{private}");
        }
    }
}
