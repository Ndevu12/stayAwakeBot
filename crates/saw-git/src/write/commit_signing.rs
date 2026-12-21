//! Gives a command that rewrites commits its signing settings and its committer.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;

use crate::calls::CONFIG_LIST_IN_A_REPOSITORY;
use crate::{Git, Request};

const SIGNING_SWITCH: &str = "commit.gpgsign";
const LEFT_TO_THE_COMMIT: [&str; 3] = [SIGNING_SWITCH, "user.name", "user.email"];
const COMMITTER_VARIABLES: [&str; 3] = ["GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL", "GIT_COMMITTER_DATE"];
const NO_PASSPHRASE_PROGRAM: &str = "/nonexistent/saw-refuses-to-prompt";

/// Whether a rewrite signs, and the signing settings it signs with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RewriteSigning {
    pub signs: bool,
    pub settings: Vec<(String, String)>,
}

impl RewriteSigning {
    /// Give the `-c` settings placed before the subcommand, pinning whether it signs and with what.
    pub fn settings_given(&self) -> Vec<String> {
        let mut given = vec!["-c".to_string(), format!("{SIGNING_SWITCH}={}", self.signs)];
        if self.signs {
            for (key, value) in self.settings.iter().filter(|(key, _)| !LEFT_TO_THE_COMMIT.contains(&key.as_str())) {
                given.extend(["-c".to_string(), format!("{key}={value}")]);
            }
        }
        given
    }
}

/// Give the environment a rewrite runs in: the committer is the operator, `committer` when given,
/// else the repository's configured identity, and a signer never asks for a passphrase.
pub fn committer_environment(git: &Git, repo: &Path, mut env: BTreeMap<OsString, OsString>, committer: Option<(&str, &str)>) -> BTreeMap<OsString, OsString> {
    for variable in COMMITTER_VARIABLES {
        env.remove(&OsString::from(variable));
    }
    let (name, email) = match committer {
        Some((name, email)) => (name.to_string(), email.to_string()),
        None => configured_identity(git, repo),
    };
    for (variable, value) in [("GIT_COMMITTER_NAME", name), ("GIT_COMMITTER_EMAIL", email)] {
        if !value.is_empty() {
            env.insert(variable.into(), value.into());
        }
    }
    env.insert("GIT_TERMINAL_PROMPT".into(), "0".into());
    env.insert("SSH_ASKPASS_REQUIRE".into(), "force".into());
    env.insert("SSH_ASKPASS".into(), NO_PASSPHRASE_PROGRAM.into());
    env.remove(&OsString::from("GPG_TTY"));
    env
}

/// Read the `user.name` and `user.email` the repository's settings give, empty where none is set.
fn configured_identity(git: &Git, repo: &Path) -> (String, String) {
    let listed = git.run(&Request::new(Some(repo), CONFIG_LIST_IN_A_REPOSITORY.call())).ok().filter(|done| done.succeeded()).map(|done| done.stdout).unwrap_or_default();
    let (mut name, mut email) = (String::new(), String::new());
    for entry in String::from_utf8_lossy(&listed).split('\0') {
        match entry.split_once('\n') {
            Some(("user.name", value)) => name = value.trim().to_string(),
            Some(("user.email", value)) => email = value.trim().to_string(),
            _ => {}
        }
    }
    (name, email)
}
