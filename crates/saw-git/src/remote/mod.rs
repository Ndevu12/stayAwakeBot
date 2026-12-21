//! Clones a GitHub repository and lists its branches the way main reaches one: over HTTPS, then over
//! SSH, the transport that last reached the repository tried first.

mod fetch_default;
mod github_branches;
mod https;
mod origin_address;
mod origin_branches;
mod push;
mod ssh;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use saw_platform::programs::Finished;

pub use fetch_default::fetch_origin_branch;
pub use origin_address::{origin_address, origin_push_address, reachable_address};
pub use origin_branches::{delete_origin_branch, origin_branches_starting};
pub use https::{HTTPS_VARIABLES, clone_url, https_settings};
pub use push::{PUSH_TIME_LIMIT, branch_patch, push_branch};
pub use ssh::{SSH_COMMAND, ssh_url, ssh_variables};

use saw_utils::program_text::decoded_text;

use crate::calls::{CLONE_GITHUB, LS_REMOTE_GITHUB_HEADS};
use crate::saw_settings::SawSettings;
use crate::{Git, GitError, Request};

/// How long one clone may take.
pub const CLONE_TIME_LIMIT: Duration = Duration::from_secs(300);

/// What a hidden token is written as.
const HIDDEN: &str = "<hidden>";

/// A GitHub token, hidden from every printed form.
#[derive(Clone, PartialEq, Eq)]
pub struct GithubToken(String);

impl GithubToken {
    /// Hold a token's text.
    pub fn new(text: String) -> GithubToken {
        GithubToken(text)
    }

    /// Give the token's text.
    pub(crate) fn text(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for GithubToken {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(HIDDEN)
    }
}

/// The way a clone reaches GitHub.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Https,
    Ssh,
}

/// Runs one git request and gives the environment saw inherited.
pub trait GitRunner: Sync {
    /// Run one request, giving what git did or why it gave no answer.
    fn run(&self, request: &Request<'_>) -> Result<Finished, GitError>;
    /// Give the environment saw inherited.
    fn inherited(&self) -> &BTreeMap<OsString, OsString>;
}

impl GitRunner for Git {
    fn run(&self, request: &Request<'_>) -> Result<Finished, GitError> {
        Git::run(self, request)
    }

    fn inherited(&self) -> &BTreeMap<OsString, OsString> {
        &self.inherited
    }
}

/// Clones GitHub repositories with one sign-in, remembering the transport that last reached each.
pub struct GithubCloner<'a> {
    runner: &'a dyn GitRunner,
    token: Option<GithubToken>,
    reached: Mutex<BTreeMap<String, Transport>>,
}

impl fmt::Debug for GithubCloner<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("GithubCloner").field("token", &self.token).finish_non_exhaustive()
    }
}

impl<'a> GithubCloner<'a> {
    /// Make a cloner from what runs git and the token, none for an anonymous clone.
    pub fn new(runner: &'a dyn GitRunner, token: Option<GithubToken>) -> GithubCloner<'a> {
        GithubCloner { runner, token, reached: Mutex::new(BTreeMap::new()) }
    }

    /// Clone a repository with its last commits into a folder of a saw run, over each transport in
    /// turn, the one that last reached it first. Tell whether a clone succeeded.
    pub fn clone_into(&self, slug: &str, depth: i64, destination: &Path) -> bool {
        for transport in self.order(slug) {
            if self.attempt(transport, slug, depth, destination) {
                self.reached.lock().expect("the transports are never poisoned").insert(slug.to_string(), transport);
                return true;
            }
        }
        false
    }

    /// List the transports to try for a repository: the one that last reached it, then the rest in
    /// main's order, HTTPS before SSH.
    pub fn order(&self, slug: &str) -> Vec<Transport> {
        let last = self.reached.lock().expect("the transports are never poisoned").get(slug).copied();
        let mut order = vec![Transport::Https, Transport::Ssh];
        if let Some(last) = last {
            order.retain(|transport| *transport != last);
            order.insert(0, last);
        }
        order
    }

    /// Clone over one transport. Tell whether git ran and succeeded.
    fn attempt(&self, transport: Transport, slug: &str, depth: i64, destination: &Path) -> bool {
        let (url, env, settings) = self.reach(transport, slug);
        let depth = depth.to_string();
        let call = CLONE_GITHUB.with_bytes(&[depth.as_bytes(), url.as_bytes(), destination.as_os_str().as_encoded_bytes()]);
        let request = Request { env: Some(&env), saw_settings: settings.as_ref(), timeout: CLONE_TIME_LIMIT, ..Request::new(None, call) };
        self.runner.run(&request).is_ok_and(|done| done.succeeded())
    }

    /// List a repository's branches whose names start with the prefix, sorted, over each transport in
    /// turn with the one that last reached it first, or none when no transport could.
    pub fn branches_starting(&self, slug: &str, prefix: &str) -> Option<Vec<String>> {
        for transport in self.order(slug) {
            let (url, env, settings) = self.reach(transport, slug);
            let call = LS_REMOTE_GITHUB_HEADS.with(&[&url, &format!("{prefix}*")]);
            let request = Request { env: Some(&env), saw_settings: settings.as_ref(), timeout: CLONE_TIME_LIMIT, ..Request::new(None, call) };
            let Some(done) = self.runner.run(&request).ok().filter(Finished::succeeded) else { continue };
            self.reached.lock().expect("the transports are never poisoned").insert(slug.to_string(), transport);
            let mut names: Vec<String> = decoded_text(&done.stdout).lines().filter_map(|line| line.split_once("refs/heads/").map(|(_, name)| name.trim().to_string())).collect();
            names.sort();
            names.dedup();
            return Some(names);
        }
        None
    }

    /// Give a repository's address over one transport, the variables git reaches it with, and the settings HTTPS carries the token in.
    fn reach(&self, transport: Transport, slug: &str) -> (String, BTreeMap<OsString, OsString>, Option<SawSettings>) {
        let inherited = self.runner.inherited();
        let (url, added, settings): (String, Vec<(OsString, OsString)>, Option<SawSettings>) = match transport {
            Transport::Https => {
                let url = clone_url(slug);
                let settings = https_settings(&url, self.token.as_ref());
                (url, HTTPS_VARIABLES.iter().map(|(key, value)| (OsString::from(key), OsString::from(value))).collect(), Some(settings))
            }
            Transport::Ssh => (ssh_url(slug), ssh_variables(inherited), None),
        };
        let mut env = inherited.clone();
        env.extend(added);
        (url, env, settings)
    }
}
