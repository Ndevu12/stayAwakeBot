//! Tests that `saw scan` and `saw fix` leave out the config the hooks were installed with for the repository that
//! holds it, say which one, and use it for every other.

#![cfg(unix)]

#[path = "../../saw-platform/tests/support/loopback_github.rs"]
mod loopback_github;
mod support;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use loopback_github::LoopbackGithub;
use saw_act::remediator::Progress;
use saw_cli::commands::fix::{WorkerSource, fix_remote};
use saw_cli::commands::remote_sweep::SweepReach;
use saw_cli::commands::remote_targets::NamedOnLine;
use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_engine::scan::ScanSession;
use saw_platform::deadline::Deadline;
use saw_platform::network::github::sign_in::{SignIn, TokenSource};
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::programs::auditors::AuditorPrograms;
use saw_platform::sandbox::Isolated;
use saw_utils::local_time::Now;
use support::Output;
use support::hooked_repository::{Hooked, allowing_the_sample};
use support::payload_repository::{commit_the_payload, git, repository_named, saw};

const NOT_IN_USE: &str = "so your allowlist and settings are not in use for it";
const NOW: Now = Now { utc_microseconds: 1_797_336_000_000_000, local_offset_seconds: 0 };

/// Two repositories in one folder of the home folder, each holding the payload the config allows. The first one holds that config,
/// which the hooks were installed with.
struct TwoRepositories {
    sandbox: Isolated,
    folder: PathBuf,
    holding: PathBuf,
    other: PathBuf,
}

impl TwoRepositories {
    fn new(name: &str) -> TwoRepositories {
        TwoRepositories::holding_a_config(name, &allowing_the_sample())
    }

    fn holding_a_config(name: &str, text: &str) -> TwoRepositories {
        let Hooked { sandbox, config, .. } = Hooked::with_config(Isolated::new(name).unwrap(), text);
        let [holding, other] = ["home/dev/holding", "home/dev/other"].map(|name| repository_named(&sandbox, name.as_ref()));
        fs::rename(&config, holding.join("saw.yml")).unwrap();
        commit_the_payload(&sandbox, &holding);
        commit_the_payload(&sandbox, &other);
        let installed = saw(&sandbox, &holding, &["hook", "install", "--config", "saw.yml"], None);
        assert!(installed.success(), "{}", installed.said());
        TwoRepositories { sandbox, folder: holding.parent().unwrap().to_path_buf(), holding, other }
    }

    fn saw(&self, folder: &Path, args: &[&str]) -> Output {
        saw(&self.sandbox, folder, args, None)
    }

    /// Serve both as `acme/holding` and `acme/other` in place of GitHub, each folder a checkout of the one served.
    fn on_github(self) -> TwoRepositories {
        let served = self.sandbox.folder("served/acme").unwrap();
        let ssh = self.sandbox.folder("stand-ins").unwrap().join("ssh");
        fs::write(&ssh, "#!/bin/sh\neval \"exec git ${2#git-}\"\n").unwrap();
        fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755)).unwrap();
        let set = |key: &str, value: &str| git(&self.sandbox, &self.holding, &["config", "--global", "--add", key, value]);
        set("core.sshCommand", ssh.to_str().unwrap());
        set("ssh.variant", "simple");
        for github in ["https://github.com/", "https://x-access-token@github.com/", "git@github.com:"] {
            set(&format!("url.ssh://stand-in-host{}/.insteadOf", served.parent().unwrap().display()), github);
        }
        for (repo, name) in [(&self.holding, "holding"), (&self.other, "other")] {
            git(&self.sandbox, repo, &["clone", "-q", "--bare", ".", served.join(format!("{name}.git")).to_str().unwrap()]);
            git(&self.sandbox, repo, &["remote", "add", "origin", &format!("https://github.com/Acme/{name}.git")]);
        }
        self
    }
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

/// Lines nobody reads.
struct Unread;

impl Progress for Unread {
    fn enabled(&self) -> bool {
        false
    }
    fn line(&self, _text: &str) {}
    fn target(&self, _label: &str, _index: usize, _of: usize) {}
    fn start(&self, _steps: usize) {}
}

fn assert_said(done: &Output, times: usize) {
    assert_eq!(done.said().matches(NOT_IN_USE).count(), times, "{}", done.said());
}

#[test]
fn a_scan_finds_the_payload_in_the_repository_that_holds_the_config() {
    let two = TwoRepositories::new("scan-config-inside");
    for named in [".", "dist", "dist/index.js"] {
        let done = two.saw(&two.holding, &["scan", named]);
        assert_eq!(done.code, Some(1), "{named}: {}", done.said());
        assert_said(&done, 1);
    }
    let other = two.saw(&two.other, &["scan", "."]);
    assert_eq!(other.code, Some(0), "{}", other.said());
    assert_said(&other, 0);
}

#[test]
fn one_run_judges_each_repository_by_whether_it_holds_the_config() {
    let two = TwoRepositories::new("scan-config-inside-one");
    for jobs in ["-j1", "-j2"] {
        let done = two.saw(&two.folder, &["scan", ".", "--json", jobs]);
        assert_eq!(done.code, Some(1), "{}", done.said());
        assert_said(&done, 1);
        let report: serde_json::Value = serde_json::from_slice(&done.stdout).unwrap();
        let found = |name: &str| {
            let results = report["results"].as_array().unwrap();
            let named = results.iter().find(|result| result["target"].as_str().unwrap().ends_with(name)).unwrap();
            named["findings"].as_array().unwrap().len()
        };
        assert!(found("holding") > 0);
        assert_eq!(found("other"), 0);
    }
}

/// Name each repository a run's document reports a finding in, or a file cleaned in.
fn reported(done: &Output) -> Vec<&'static str> {
    let report: serde_json::Value = serde_json::from_slice(&done.stdout).unwrap_or_else(|_| panic!("{}", done.said()));
    let results = report["results"].as_array().unwrap();
    let named = |name: &&str| results.iter().any(|result| { let text = result.to_string(); text.contains(name) && text.contains("dist/index.js") });
    ["dev/holding", "dev/other"].into_iter().filter(named).collect()
}

#[test]
fn a_run_reaches_the_repository_that_holds_the_config_whatever_the_config_leaves_out() {
    let configs = [("settings:\n  exclude_dirs: [holding]\n", vec!["dev/holding", "dev/other"]), ("settings:\n  exclude_dirs: [dev]\n", vec!["dev/holding"]), ("targets:\n  local: [\"HOME/dev/other\"]\n", vec!["dev/holding", "dev/other"])];
    for (at, (config, expected)) in configs.into_iter().enumerate() {
        let two = TwoRepositories::holding_a_config(&format!("scan-config-leaves-out-{at}"), "allowlist: []\n");
        let home = two.folder.parent().unwrap();
        fs::write(two.holding.join("saw.yml"), config.replace("HOME", home.to_str().unwrap())).unwrap();
        for run in ["scan", "fix"] {
            let done = two.saw(home, &[run, "--json"]);
            assert_eq!(reported(&done), expected, "{run} {config}: {}", done.said());
            assert_said(&done, 1);
        }
    }
}

#[test]
fn a_clone_of_the_repository_that_holds_the_config_is_as_deep_as_saw_makes_it() {
    let two = TwoRepositories::holding_a_config("scan-config-clone-depth", "settings:\n  remote_clone_depth: 1\n");
    let environment = two.sandbox.sandbox().env();
    let config = two.holding.join("saw.yml");
    let request = PolicyRequest { named_config: None, installed_with: Some(&config), working_folder: two.sandbox.root(), acts_on: "the folder", switches: Switches::default() };
    let policy = resolve(&request).policy.unwrap();
    let session = ScanSession::open(environment.clone(), &policy, NOW, Deadline::none(), Arc::new(NoneInstalled)).unwrap();
    let slugs = ["acme/holding".to_string(), "acme/other".to_string()];
    let addresses = [("origin", "https://github.com/acme/holding.git"), ("upstream", "https://github.com//Acme/holding"), ("origin", "git@github.com-work:acme/holding.git"), ("origin", "ssh://git@ssh.github.com:443/acme/holding/")];
    for (remote, address) in addresses {
        git(&two.sandbox, &two.holding, &["remote", "add", remote, address]);
        let depths = policy.bytes().clone_depths(&slugs, policy.options().remote_clone_depth, session.git());
        assert_eq!((depths["acme/holding"], depths["acme/other"]), (50, 1), "{address}");
        git(&two.sandbox, &two.holding, &["remote", "remove", remote]);
    }
}

#[test]
fn a_bare_repository_that_lies_in_the_one_holding_the_config_is_judged_without_it() {
    let two = TwoRepositories::new("scan-config-around-a-bare");
    git(&two.sandbox, &two.holding, &["init", "-q", "--bare", "pkg.git"]);
    fs::copy(two.holding.join("dist/index.js"), two.holding.join("pkg.git/index.js")).unwrap();
    let done = two.saw(&two.holding, &["scan", "pkg.git/index.js"]);
    assert_eq!(done.code, Some(1), "{}", done.said());
    assert_said(&done, 1);
}

#[test]
fn a_config_typed_on_the_command_line_is_used_wherever_it_lies() {
    let two = TwoRepositories::new("scan-config-typed");
    let done = two.saw(&two.holding, &["scan", ".", "-c", "saw.yml"]);
    assert_eq!(done.code, Some(0), "{}", done.said());
    assert_said(&done, 0);
}

#[test]
fn a_config_in_a_folder_of_no_repository_is_used_for_that_folder() {
    let hooked = Hooked::with_config(Isolated::new("scan-config-in-a-folder").unwrap(), &allowing_the_sample());
    commit_the_payload(&hooked.sandbox, &hooked.repo);
    let folder = hooked.config.parent().unwrap().to_path_buf();
    fs::copy(hooked.repo.join("dist/index.js"), folder.join("index.js")).unwrap();
    assert_eq!(saw(&hooked.sandbox, &folder, &["scan", "."], None).code, Some(1));
    let installed = saw(&hooked.sandbox, &folder, &["hook", "install", "--config", "saw.yml"], None);
    assert!(String::from_utf8_lossy(&installed.stdout).contains("scanning with your config"), "{}", installed.said());
    let done = saw(&hooked.sandbox, &folder, &["scan", "."], None);
    assert_eq!(done.code, Some(0), "{}", done.said());
    assert_said(&done, 0);
}

#[test]
fn a_fix_acts_on_the_repository_that_holds_the_config_and_leaves_the_other() {
    let two = TwoRepositories::new("fix-config-inside");
    for jobs in ["1", "2"] {
        let done = two.saw(&two.folder, &["fix", ".", "--json", "-j", jobs]);
        assert_said(&done, 1);
        let report: serde_json::Value = serde_json::from_slice(&done.stdout).unwrap();
        let results = report["results"].as_array().unwrap();
        let record_of = |name: &str| results.iter().find(|result| result.to_string().contains(name)).unwrap().to_string();
        assert!(record_of("dev/holding").contains("dist/index.js"), "{report}");
        assert!(!record_of("dev/other").contains("dist/index.js"), "{report}");
    }
}

#[test]
fn a_scan_of_github_repositories_judges_the_one_whose_checkout_holds_the_config_without_it() {
    let two = TwoRepositories::new("scan-config-inside-remote").on_github();
    let done = two.saw(two.sandbox.root(), &["scan", "--remote", "acme/holding", "acme/other", "--json"]);
    assert!(done.said().contains("is inside acme/holding"), "{}", done.said());
    assert_said(&done, 1);
    let report: serde_json::Value = serde_json::from_slice(&done.stdout).unwrap();
    let found: Vec<(&str, bool)> = report["results"].as_array().unwrap().iter().map(|result| (result["target"].as_str().unwrap(), result["findings"].as_array().unwrap().is_empty())).collect();
    assert_eq!(found, [("acme/holding", false), ("acme/other", true)], "{}", done.said());
}

#[test]
fn a_fix_of_github_repositories_acts_on_the_one_whose_checkout_holds_the_config() {
    let two = TwoRepositories::new("fix-config-inside-remote").on_github();
    let environment = two.sandbox.sandbox().env();
    let config = two.holding.join("saw.yml");
    let request = PolicyRequest { named_config: None, installed_with: Some(&config), working_folder: two.sandbox.root(), acts_on: "the folder", switches: Switches::default() };
    let policy = resolve(&request).policy.unwrap();
    let auditors: Arc<dyn AuditorPrograms> = Arc::new(NoneInstalled);
    let session = ScanSession::open(environment.clone(), &policy, NOW, Deadline::none(), Arc::clone(&auditors)).unwrap();
    let asked = Mutex::new(Vec::new());
    let refusing = |request: &Request| -> Result<Response, NetworkError> {
        asked.lock().unwrap().push(request.url.clone());
        Ok(Response { status: 503, headers: Vec::new(), body: Vec::new() })
    };
    let workers = WorkerSource { transport: &refusing, environment, git: session.git(), bytes: policy.bytes(), now: NOW, auditors: &auditors, stamp: "2026-01-02-030405" };

    let user = r#"{"login": "your-user"}"#;
    let github = LoopbackGithub::start_with_headers(vec![(200, Vec::new(), user.into()), (200, vec![("X-OAuth-Scopes".into(), "repo, workflow".into())], "{}".into()), (200, Vec::new(), user.into())]).unwrap();
    let fetch = |request: &Request| -> Result<Response, NetworkError> { github.fetch(request) };
    let sign_in = SignIn { token: Some("fake-token-for-tests".into()), source: Some(TokenSource::Variable("GH_SECURITY_TOKEN")), reported: Vec::new() };
    let reach = SweepReach { fetch: &fetch, git: session.git(), scratch: session.scratch(), environment, accounts: policy.github_accounts(), sign_in };
    let slugs = ["acme/holding".to_string(), "acme/other".to_string()];
    let mut said = Vec::new();
    let on_one_worker = |_: &Path, _: &str, _: Option<&str>, _: bool| panic!("two workers act on two repositories");
    let outcomes = fix_remote(&reach, &NamedOnLine { slugs: &slugs, users: &[], orgs: &[] }, &on_one_worker, &workers, &Unread, 2, false, &mut said).unwrap().unwrap();

    let said = String::from_utf8(said).unwrap();
    assert!(said.matches(NOT_IN_USE).count() == 1 && said.contains("is inside acme/holding"), "{said}");
    let summaries: Vec<&str> = outcomes.iter().map(|outcome| outcome.summary.as_str()).collect();
    assert!(summaries[0].contains("dist/index.js"), "{summaries:?}");
    assert!(summaries[1].contains("already clean") && !summaries.concat().contains(".git/config"), "{summaries:?}");
    let asked = asked.into_inner().unwrap();
    assert!(!asked.is_empty() && asked.iter().all(|url| url.contains("/acme/holding/")), "{asked:?}");
}
