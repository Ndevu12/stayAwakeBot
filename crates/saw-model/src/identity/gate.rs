//! The gate each GitHub action passes before it starts: allowed when the sign-in is live and holds
//! what the action needs, or holds capabilities nobody can read.

use std::collections::BTreeSet;

use super::capabilities::Capability;
use super::intents::Intent;
use super::session::Session;

const REGISTER_APP: &str = "saw auth app register";

/// A way to get the access an action lacks: its kind, what to do and the command that does it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradePath {
    pub kind: &'static str,
    pub detail: String,
    pub command: String,
}

impl UpgradePath {
    fn new(kind: &'static str, detail: &str, command: &str) -> UpgradePath {
        UpgradePath { kind, detail: detail.to_string(), command: command.to_string() }
    }
}

/// Whether an action may start, what it lacks, why not, and how to get the access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub allowed: bool,
    pub intent: Intent,
    pub missing: BTreeSet<Capability>,
    pub reason: String,
    pub upgrades: Vec<UpgradePath>,
}

/// Decide whether an action may start with a sign-in, worded with the line that says how to sign
/// in for a machine with none.
pub fn require(intent: Intent, session: &Session, how_to_sign_in: &str) -> Decision {
    let needed = intent.requirements();
    let refused = |missing, reason: String, upgrades| Decision { allowed: false, intent, missing, reason, upgrades };
    if !session.signed_in {
        return refused(needed, how_to_sign_in.to_string(), Vec::new());
    }
    if !session.live {
        let reason = "GitHub could not be reached, or it did not accept your sign-in — nothing started. Check your connection, then sign in again.";
        let login = UpgradePath::new("login", "sign in again", "gh auth login   # or saw auth app register");
        return refused(needed, reason.to_string(), vec![login]);
    }
    let Some(held) = &session.capabilities else {
        let reason = "capabilities unknown — proceeding; delivery will classify push failures";
        return Decision { allowed: true, intent, missing: BTreeSet::new(), reason: reason.to_string(), upgrades: Vec::new() };
    };
    let missing: BTreeSet<Capability> = needed.difference(held).copied().collect();
    if missing.is_empty() {
        return Decision { allowed: true, intent, missing, reason: String::new(), upgrades: Vec::new() };
    }
    let who = session.actor.as_deref().or(session.source.as_deref()).unwrap_or("This GitHub sign-in");
    let reason = if missing.contains(&Capability::WorkflowsWrite) {
        format!("{who} cannot open a pull request that changes workflow files: sign in with access to workflow files. Write access to the repository is not the problem.")
    } else {
        format!("{who} cannot be used for {}.", intent.what_it_does())
    };
    let upgrades = upgrades_for_missing(&missing, session.source.as_deref());
    refused(missing, reason, upgrades)
}

/// List the ways to get capabilities a sign-in from a source is known to lack.
fn upgrades_for_missing(missing: &BTreeSet<Capability>, source: Option<&str>) -> Vec<UpgradePath> {
    let Some(source) = source else {
        return vec![UpgradePath::new("register_app", "or give saw its own sign-in", REGISTER_APP)];
    };
    let from_gh = source == "gh";
    let need_write = [Capability::ContentsWrite, Capability::PullRequestsWrite, Capability::IssuesWrite].iter().any(|each| missing.contains(each));
    let mut paths = Vec::new();
    if missing.contains(&Capability::WorkflowsWrite) {
        if from_gh {
            paths.push(UpgradePath::new("refresh_gh", "sign in again with access to workflow files", "gh auth refresh -h github.com -s repo,workflow"));
        }
        paths.push(UpgradePath::new("register_app", "or give saw its own sign-in, with access to workflow files", REGISTER_APP));
        if !from_gh {
            paths.push(UpgradePath::new("pat_scopes", "sign in with access to workflow files", ""));
        }
    } else if need_write && from_gh {
        paths.push(UpgradePath::new("refresh_gh", "sign in again with access to push and open pull requests", "gh auth refresh -h github.com -s repo"));
    } else if need_write {
        paths.push(UpgradePath::new("pat_scopes", "sign in with an account that can push and open pull requests", ""));
        paths.push(UpgradePath::new("register_app", "or give saw its own sign-in with that access", REGISTER_APP));
    }
    if paths.is_empty() {
        paths.push(UpgradePath::new("register_app", "give saw its own sign-in with the access it needs", REGISTER_APP));
    }
    paths
}
