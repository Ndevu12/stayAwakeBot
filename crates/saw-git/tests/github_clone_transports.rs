//! Tests that a GitHub clone tries HTTPS then SSH, remembers what reached a repository,
//! runs with hooks, tags and every prompt off, and takes only a GitHub address and a run folder.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use saw_git::calls::CLONE_GITHUB;
use saw_git::remote::{GitRunner, GithubCloner, SSH_COMMAND, Transport};
use saw_git::{Folders, GitError, Request, prepare};
use saw_platform::programs::{Finished, Invocation};
use saw_platform::sandbox::Isolated;

const SLUG: &str = "your-org/your-repo";

/// Runs no git: prepares each request the way git would receive it and keeps it, SSH succeeding.
struct SshOnly {
    inherited: BTreeMap<OsString, OsString>,
    folders: Folders,
    seen: Mutex<Vec<Invocation>>,
}

impl GitRunner for SshOnly {
    fn run(&self, request: &Request<'_>) -> Result<Finished, GitError> {
        let invocation = prepare(request, Some(Path::new("/usr/bin/git")), &self.folders, &self.inherited)?;
        let code = if invocation.args.iter().any(|word| word.starts_with("git@github.com:")) { 0 } else { 128 };
        self.seen.lock().unwrap().push(invocation);
        Ok(Finished { code: Some(code), stdout: Vec::new(), stderr: Vec::new() })
    }

    fn inherited(&self) -> &BTreeMap<OsString, OsString> {
        &self.inherited
    }
}

fn ssh_only(isolated: &Isolated, extra: &[(&str, &str)]) -> SshOnly {
    let mut inherited = isolated.sandbox().env().os_variables().clone();
    inherited.extend(extra.iter().map(|(key, value)| (OsString::from(key), OsString::from(value))));
    let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
    SshOnly { inherited, folders, seen: Mutex::new(Vec::new()) }
}

fn destination(isolated: &Isolated) -> PathBuf {
    isolated.sandbox().scratch().new_dir("a remote scan", None).unwrap().join("repo")
}

fn address(invocation: &Invocation) -> String {
    invocation.args.iter().find(|word| word.contains("github.com")).cloned().unwrap_or_default()
}

fn variable<'a>(invocation: &'a Invocation, name: &str) -> Option<&'a str> {
    invocation.env.get(&OsString::from(name)).and_then(|value| value.to_str())
}

#[test]
fn https_is_tried_first_then_ssh_and_the_one_that_worked_leads_next_time() {
    let isolated = Isolated::new("github-clone-order").unwrap();
    let runner = ssh_only(&isolated, &[]);
    let cloner = GithubCloner::new(&runner, None);
    assert_eq!(cloner.order(SLUG), vec![Transport::Https, Transport::Ssh]);
    assert!(cloner.clone_into(SLUG, 50, &destination(&isolated)));
    assert_eq!(cloner.order(SLUG), vec![Transport::Ssh, Transport::Https]);
    assert!(cloner.clone_into(SLUG, 50, &destination(&isolated)));
    let addresses: Vec<String> = runner.seen.lock().unwrap().iter().map(address).collect();
    let ssh = "git@github.com:your-org/your-repo.git".to_string();
    assert_eq!(addresses, vec!["https://github.com/your-org/your-repo.git".to_string(), ssh.clone(), ssh]);
}

#[test]
fn hooks_tags_and_every_prompt_are_off_on_both_transports() {
    let isolated = Isolated::new("github-clone-quiet").unwrap();
    let runner = ssh_only(&isolated, &[("GIT_ASKPASS", "/operator/askpass"), ("SSH_ASKPASS", "/operator/ssh-askpass")]);
    assert!(GithubCloner::new(&runner, None).clone_into(SLUG, 7, &destination(&isolated)));
    for invocation in runner.seen.lock().unwrap().iter() {
        let words: Vec<String> = invocation.arguments().map(|word| word.to_string_lossy().into_owned()).collect();
        let clone = words.iter().position(|word| word == "clone").unwrap();
        assert_eq!(&words[clone..clone + 7], ["clone", "--depth", "7", "--no-tags", "--config", "core.hooksPath=/dev/null", "--"]);
        assert_eq!(variable(invocation, "GIT_TERMINAL_PROMPT"), Some("0"));
        assert_eq!(variable(invocation, "GIT_ASKPASS"), Some(""));
        assert_eq!(variable(invocation, "GIT_EDITOR"), Some("true"));
    }
    let seen = runner.seen.lock().unwrap();
    assert_eq!(variable(&seen[0], "GIT_TRACE_REDACT"), Some("1"));
    assert_eq!(variable(&seen[1], "GIT_SSH_COMMAND"), Some(SSH_COMMAND));
    assert_eq!(variable(&seen[1], "GIT_CONFIG_COUNT"), None);
}

#[test]
fn the_operators_own_ssh_command_is_kept() {
    let isolated = Isolated::new("github-clone-ssh-command").unwrap();
    let runner = ssh_only(&isolated, &[("GIT_SSH_COMMAND", "ssh -i /operator/key")]);
    assert!(GithubCloner::new(&runner, None).clone_into(SLUG, 50, &destination(&isolated)));
    assert_eq!(variable(&runner.seen.lock().unwrap()[1], "GIT_SSH_COMMAND"), Some("ssh -i /operator/key"));
}

#[test]
fn the_clone_takes_only_a_github_address_and_a_folder_of_a_saw_run() {
    let isolated = Isolated::new("github-clone-slots").unwrap();
    let runner = ssh_only(&isolated, &[]);
    let inside = destination(&isolated).to_string_lossy().into_owned();
    let outside = isolated.root().join("elsewhere").to_string_lossy().into_owned();
    let climbing = format!("{inside}/../../../elsewhere");
    let cases: [[&str; 3]; 9] = [
        ["50", "https://example.invalid/your-org/your-repo.git", &inside],
        ["50", "https://x-access-token:secret@github.com/your-org/your-repo.git", &inside],
        ["50", "https://x-access-token@github.com/your-org/your-repo.git", &inside],
        ["50", "https://github.com/your-org/your repo.git", &inside],
        ["50", "https://github.com/your-org/your-repo\n.git", &inside],
        ["50", "https://github.com/your-org/your-repo", &inside],
        ["-5", "https://github.com/your-org/your-repo.git", &inside],
        ["50", "https://github.com/your-org/your-repo.git", &outside],
        ["50", "https://github.com/your-org/your-repo.git", &climbing],
    ];
    for values in cases {
        let prepared = prepare(&Request::new(None, CLONE_GITHUB.with(&values)), Some(Path::new("/usr/bin/git")), &runner.folders, &runner.inherited);
        assert!(matches!(prepared, Err(GitError::Refused(_))), "{values:?}");
    }
    for address in ["https://github.com/your-org/your-repo.git", "git@github.com:your-org/your-repo.git"] {
        let prepared = prepare(&Request::new(None, CLONE_GITHUB.with(&["50", address, &inside])), Some(Path::new("/usr/bin/git")), &runner.folders, &runner.inherited);
        assert!(prepared.is_ok(), "{address}");
    }
}
