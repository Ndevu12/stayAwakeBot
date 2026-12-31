//! Reaches a GitHub repository the way main does, to clone, push to or list it: over HTTPS, then
//! over SSH, the transport that last reached the repository tried first.

mod address;
mod branch_patch;
mod fetch_default;
mod fetch_refs;
mod github_branches;
mod https;
mod lease_push;
mod listing;
mod mirror;
mod origin_address;
mod origin_branches;
mod pull_heads;
mod refusal_words;
mod ssh;
mod ssh_names;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use saw_platform::programs::Finished;

pub use address::{SshPlace, checked_url, host_and_path, ssh_place, transport_of};
pub use fetch_default::{OriginFetch, fetch_origin_branch};
pub use fetch_refs::fetch_refs;
pub use origin_address::{origin_address, origin_push_address, origin_pushes_over_ssh, reachable_address};
pub use origin_branches::{delete_origin_branch, origin_branches_starting};
pub use https::{HTTPS_VARIABLES, clone_url, https_settings};
pub use lease_push::{PUSH_TIME_LIMIT, force_update_head, publish_head};
pub use branch_patch::branch_patch;
pub use pull_heads::WholeClone;
pub use listing::{remote_head, remote_tags_at};
pub use mirror::COMMITS_PER_FETCH;
pub use refusal_words::what_the_remote_said;
pub use ssh::{SSH_COMMAND, ssh_url, ssh_variables};
pub use ssh_names::host_behind;

use saw_utils::program_text::decoded_text;

use crate::branch_deletion::BranchTip;
use crate::calls::{CLONE_GITHUB, CLONE_GITHUB_WHOLE, LS_REMOTE_GITHUB_HEADS};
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

/// Where one attempt reaches a repository: its address, its environment and saw's settings for it.
pub struct Reach<'r> {
    pub url: String,
    pub env: &'r BTreeMap<OsString, OsString>,
    pub settings: Option<&'r SawSettings>,
}

/// Reaches GitHub repositories with one sign-in, remembering the transport that last reached each.
pub struct GithubCloner<'a> {
    runner: &'a dyn GitRunner,
    token: Option<GithubToken>,
    transports: Vec<Transport>,
    reached: Mutex<BTreeMap<String, Transport>>,
}

impl fmt::Debug for GithubCloner<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("GithubCloner").field("token", &self.token).finish_non_exhaustive()
    }
}

/// What git writes when SSH ended with the repository unread.
const UNREAD_OVER_SSH: &[u8] = b"read from remote repository";

/// Tell whether a failed attempt reached the repository.
fn reached_the_repository(done: &Finished) -> bool {
    !done.stderr.windows(UNREAD_OVER_SSH.len()).any(|said| said == UNREAD_OVER_SSH)
}

impl<'a> GithubCloner<'a> {
    /// Make a cloner from what runs git and the token, none for an anonymous clone.
    pub fn new(runner: &'a dyn GitRunner, token: Option<GithubToken>) -> GithubCloner<'a> {
        GithubCloner { runner, token, transports: vec![Transport::Https, Transport::Ssh], reached: Mutex::new(BTreeMap::new()) }
    }

    /// Try only the transports given, in their order.
    pub fn over(mut self, transports: &[Transport]) -> GithubCloner<'a> {
        self.transports = transports.to_vec();
        self
    }

    /// Give what runs git.
    pub fn runner(&self) -> &'a dyn GitRunner {
        self.runner
    }

    /// Run `attempt` over each transport in turn until one succeeds, remembering that transport.
    /// Gives the first success, else the last answer about the repository, none when no attempt ran.
    pub fn reach(&self, slug: &str, attempt: &mut dyn FnMut(&Reach<'_>) -> Option<Finished>) -> Option<Finished> {
        let mut answer = None;
        for transport in self.order(slug) {
            let (url, env, settings) = self.transport_parts(transport, slug);
            let said = attempt(&Reach { url, env: &env, settings: settings.as_ref() });
            if said.as_ref().is_some_and(Finished::succeeded) {
                self.reached.lock().expect("the transports are never poisoned").insert(slug.to_string(), transport);
                return said;
            }
            if answer.is_none() || said.as_ref().is_some_and(reached_the_repository) {
                answer = said;
            }
        }
        answer
    }

    /// Clone a repository with its last commits into a folder of a saw run, over each transport in
    /// turn, the one that last reached it first. Tell whether a clone succeeded.
    pub fn clone_into(&self, slug: &str, depth: i64, destination: &Path) -> bool {
        let depth = depth.to_string();
        let mut attempt = |reach: &Reach<'_>| {
            let call = CLONE_GITHUB.with_bytes(&[depth.as_bytes(), reach.url.as_bytes(), destination.as_os_str().as_encoded_bytes()]);
            let request = Request { env: Some(reach.env), saw_settings: reach.settings, timeout: CLONE_TIME_LIMIT, ..Request::new(None, call) };
            self.runner.run(&request).ok()
        };
        self.reach(slug, &mut attempt).is_some_and(|done| done.succeeded())
    }

    /// Clone a repository's whole history into a folder of a saw run, as `clone_into` does. Tell whether a clone succeeded.
    pub fn clone_whole_into(&self, slug: &str, destination: &Path) -> bool {
        let mut attempt = |reach: &Reach<'_>| {
            let call = CLONE_GITHUB_WHOLE.with_bytes(&[reach.url.as_bytes(), destination.as_os_str().as_encoded_bytes()]);
            let request = Request { env: Some(reach.env), saw_settings: reach.settings, timeout: CLONE_TIME_LIMIT, ..Request::new(None, call) };
            self.runner.run(&request).ok()
        };
        self.reach(slug, &mut attempt).is_some_and(|done| done.succeeded())
    }

    /// List the transports to try for a repository: the one that last reached it, then the rest in
    /// main's order, HTTPS before SSH.
    pub fn order(&self, slug: &str) -> Vec<Transport> {
        let last = self.reached.lock().expect("the transports are never poisoned").get(slug).copied();
        let mut order = self.transports.clone();
        if let Some(last) = last.filter(|last| order.contains(last)) {
            order.retain(|transport| *transport != last);
            order.insert(0, last);
        }
        order
    }

    /// List a repository's branches whose names start with the prefix, sorted, or none when it could not be reached.
    pub fn branches_starting(&self, slug: &str, prefix: &str) -> Option<Vec<String>> {
        Some(self.branch_tips(slug, prefix)?.into_iter().map(|tip| tip.name).collect())
    }

    /// List a repository's branches whose names start with the prefix with their commits, sorted by name, over each
    /// transport in turn with the one that last reached it first, or none when no transport could.
    pub fn branch_tips(&self, slug: &str, prefix: &str) -> Option<Vec<BranchTip>> {
        for transport in self.order(slug) {
            let (url, env, settings) = self.transport_parts(transport, slug);
            let call = LS_REMOTE_GITHUB_HEADS.with(&[&url, &format!("{prefix}*")]);
            let request = Request { env: Some(&env), saw_settings: settings.as_ref(), timeout: CLONE_TIME_LIMIT, ..Request::new(None, call) };
            let Some(done) = self.runner.run(&request).ok().filter(Finished::succeeded) else { continue };
            self.reached.lock().expect("the transports are never poisoned").insert(slug.to_string(), transport);
            return Some(listed_tips(&decoded_text(&done.stdout)));
        }
        None
    }

    /// Give the address, environment and settings one transport reaches a repository with.
    fn transport_parts(&self, transport: Transport, slug: &str) -> (String, BTreeMap<OsString, OsString>, Option<SawSettings>) {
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

/// Read the branches `git ls-remote` lists with their commits, aliases aside, sorted by name.
fn listed_tips(listed: &str) -> Vec<BranchTip> {
    let (aliases, listed): (Vec<&str>, Vec<&str>) = listed.lines().partition(|line| line.starts_with("ref: "));
    let is_alias = |name: &str| aliases.iter().any(|line| line.split_once("\trefs/heads/").is_some_and(|(_, alias)| alias == name));
    let tip = |line: &str| line.split_once("refs/heads/").map(|(commit, name)| BranchTip { name: name.trim().to_string(), commit: commit.trim().to_string() });
    let mut tips: Vec<BranchTip> = listed.into_iter().filter_map(tip).filter(|tip| !is_alias(&tip.name)).collect();
    tips.sort_by(|one, other| one.name.cmp(&other.name));
    tips.dedup_by(|one, other| one.name == other.name);
    tips
}

/// Write the commit a branch must still name to be deleted.
fn leased(tip: &BranchTip) -> String {
    format!("{}:{}", tip.name, tip.commit)
}
