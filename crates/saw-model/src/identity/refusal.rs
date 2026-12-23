//! Words a refused GitHub action, and a sign-in that works but cannot reach one repository.

use std::collections::BTreeSet;

use super::gate::{Decision, UpgradePath};
use super::intents::Intent;
use super::session::Session;

/// Where an account's GitHub App installations are managed when the App's own page is not known.
const INSTALLATIONS_PAGE: &str = "https://github.com/settings/installations";

impl Decision {
    /// Say why the action may not start and how to get what it lacks, one step a line.
    pub fn refusal(&self) -> String {
        let mut lines = vec![self.reason.clone()];
        let mut missing: Vec<_> = self.missing.iter().copied().collect();
        missing.sort_by_key(|capability| capability.as_str());
        let words: Vec<&str> = missing.into_iter().map(|capability| capability.what_it_allows()).collect();
        match words.split_last() {
            Some((last, [])) => lines.push(format!("Sign in with an account that can {last}.")),
            Some((last, others)) => lines.push(format!("Sign in with an account that can {} and {last}.", others.join(", "))),
            None => {}
        }
        for upgrade in &self.upgrades {
            lines.push(match (upgrade.detail.as_str(), upgrade.command.as_str()) {
                (detail, "") => format!("  → {detail}"),
                (detail, command) => format!("  → {detail}: `{command}`"),
            });
        }
        lines.join("\n")
    }
}

/// Refuse an action on a repository the sign-in cannot reach though GitHub accepts it, given the
/// App's name on GitHub when one is set up here.
pub fn repository_unreachable(intent: Intent, session: &Session, repo_slug: &str, app_slug: Option<&str>) -> Decision {
    let who = session.actor.as_deref().or(session.source.as_deref()).unwrap_or("This GitHub sign-in");
    let owner = repo_slug.split('/').next().unwrap_or_default();
    let step = |kind, detail: String, command: String| UpgradePath { kind, detail, command };
    let through_an_app = session.source.as_deref() == Some("github-app") || session.kind == "app_installation";
    let (reason, upgrades) = if through_an_app {
        let page = app_slug.map_or_else(|| INSTALLATIONS_PAGE.to_string(), |slug| format!("https://github.com/apps/{slug}/installations/new"));
        (
            format!("{who} cannot access {repo_slug} — the StayAwakeBot App is not installed on '{owner}' (or is installed there with 'Only select repositories' that excludes this repo). A GitHub App is per-account, so each account/org needs its own installation."),
            vec![
                step("register_app", format!("install the StayAwakeBot App on '{owner}' (or add {repo_slug} to its selected repositories)"), format!("open {page}")),
                step("pat_scopes", "confirm `git remote -v` points at the intended owner/repo".to_string(), String::new()),
            ],
        )
    } else {
        (
            format!("{who} cannot access {repo_slug} — you are signed in, but GitHub refused access to that repository (private without permission, SSO, or a bad remote)."),
            vec![step("login", format!("sign in with an account that can reach {repo_slug} (or fix the remote)"), "gh auth login   # or saw auth app register".to_string())],
        )
    };
    Decision { allowed: false, intent, missing: BTreeSet::new(), reason, upgrades }
}
