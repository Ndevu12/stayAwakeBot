//! Gives a command that rewrites commits its signing settings and its committer.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;

use saw_utils::encodings::stray_bytes::with_stray_bytes_as_latin1;

use crate::commit_identity::CommitIdentity;
use crate::calls::{CAT_FILE_COMMIT, CONFIG_USER_EMAIL, CONFIG_USER_NAME};
use crate::own_view::OwnView;
use crate::{Call, Git, Request};

const SIGNING_SWITCH: &str = "commit.gpgsign";
const LEFT_TO_THE_COMMIT: [&str; 3] = [SIGNING_SWITCH, "user.name", "user.email"];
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

/// Name the committer of a rewritten commit: the one given, else the repository's configured identity.
pub fn committer_named(git: &Git, repo: &Path, committer: Option<(&str, &str)>) -> CommitIdentity {
    let (name, email) = match committer {
        Some((name, email)) => (name.to_string(), email.to_string()),
        None => configured_identity(git, repo),
    };
    let named = [("GIT_COMMITTER_NAME", name), ("GIT_COMMITTER_EMAIL", email)];
    named.into_iter().filter(|(_, value)| !value.is_empty()).map(|(variable, value)| (variable, value.into())).collect()
}

/// Give the environment with every passphrase prompt turned off.
pub fn refusing_to_prompt(mut env: BTreeMap<OsString, OsString>) -> BTreeMap<OsString, OsString> {
    env.insert("GIT_TERMINAL_PROMPT".into(), "0".into());
    env.insert("SSH_ASKPASS_REQUIRE".into(), "force".into());
    env.insert("SSH_ASKPASS".into(), NO_PASSPHRASE_PROGRAM.into());
    env.remove(&OsString::from("GPG_TTY"));
    env
}

/// Read the `user.name` and `user.email` git gives in the repository from every scope, empty where none is set.
fn configured_identity(git: &Git, repo: &Path) -> (String, String) {
    (setting(git, repo, CONFIG_USER_NAME.call()), setting(git, repo, CONFIG_USER_EMAIL.call()))
}

fn setting(git: &Git, repo: &Path, call: Call) -> String {
    git.run(&Request::new(Some(repo), call)).ok().filter(|done| done.succeeded()).map(|done| with_stray_bytes_as_latin1(&done.stdout).trim_ascii().to_string()).unwrap_or_default()
}

/// Tell whether any of the commits carries a signature, yes too when git could not read one of them.
pub fn any_signed(git: &Git, repo: &Path, commits: &[String]) -> bool {
    let view = OwnView::new(git, None, repo);
    commits.iter().any(|commit| {
        let Some(done) = view.untrusted_in(None, CAT_FILE_COMMIT.with(&[commit]), None).filter(|done| done.code == Some(0)) else { return true };
        let text = String::from_utf8_lossy(&done.stdout);
        text.split("\n\n").next().unwrap_or_default().lines().any(|line| line.starts_with("gpgsig"))
    })
}
