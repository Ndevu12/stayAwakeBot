//! The things a GitHub sign-in may be allowed to do, and how classic scopes and App permissions
//! grant them.

use std::collections::BTreeSet;

/// One thing a GitHub sign-in may be allowed to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Capability {
    ContentsWrite,
    PullRequestsWrite,
    WorkflowsWrite,
    IssuesWrite,
    Fork,
    AdminRead,
    RepoRead,
}

impl Capability {
    /// Name the capability as main names it.
    pub fn as_str(self) -> &'static str {
        match self {
            Capability::RepoRead => "repo_read",
            Capability::ContentsWrite => "contents_write",
            Capability::PullRequestsWrite => "pull_requests_write",
            Capability::WorkflowsWrite => "workflows_write",
            Capability::IssuesWrite => "issues_write",
            Capability::Fork => "fork",
            Capability::AdminRead => "admin_read",
        }
    }

    /// Say what the capability lets a sign-in do.
    pub fn what_it_allows(self) -> &'static str {
        match self {
            Capability::RepoRead => "read the repository",
            Capability::ContentsWrite => "push to the repository",
            Capability::PullRequestsWrite => "open pull requests",
            Capability::WorkflowsWrite => "change workflow files",
            Capability::IssuesWrite => "file issues",
            Capability::Fork => "fork the repository",
            Capability::AdminRead => "read branch protection",
        }
    }
}

/// Sort capability names as main sorts them, by name.
pub fn sorted_names(capabilities: &BTreeSet<Capability>) -> Vec<String> {
    let mut names: Vec<String> = capabilities.iter().map(|capability| capability.as_str().to_string()).collect();
    names.sort();
    names
}

/// Grant the capabilities of each classic scope, ignoring names main does not know.
pub fn from_classic_scopes(scopes: &BTreeSet<String>) -> BTreeSet<Capability> {
    use Capability::*;
    let mut granted = BTreeSet::new();
    for scope in scopes {
        let grants: &[Capability] = match scope.trim().to_lowercase().as_str() {
            "repo" => &[RepoRead, ContentsWrite, PullRequestsWrite, IssuesWrite, Fork, AdminRead],
            "public_repo" => &[RepoRead, ContentsWrite, PullRequestsWrite, IssuesWrite, Fork],
            "workflow" => &[WorkflowsWrite],
            "read:org" => &[RepoRead],
            _ => &[],
        };
        granted.extend(grants.iter().copied());
    }
    granted
}

/// Grant the capabilities of a GitHub App installation's permissions, given as name and level.
pub fn from_app_permissions(permissions: &[(String, String)]) -> BTreeSet<Capability> {
    use Capability::*;
    let mut granted = BTreeSet::from([RepoRead]);
    for (name, level) in permissions {
        let (name, level) = (name.to_lowercase(), level.to_lowercase());
        let read = match name.as_str() {
            "contents" | "metadata" => Some(RepoRead),
            "administration" => Some(AdminRead),
            _ => None,
        };
        let write = match name.as_str() {
            "contents" => Some(ContentsWrite),
            "pull_requests" => Some(PullRequestsWrite),
            "workflows" => Some(WorkflowsWrite),
            "issues" => Some(IssuesWrite),
            "administration" => Some(AdminRead),
            _ => None,
        };
        if level == "write" {
            granted.extend(write);
        }
        if level == "write" || level == "read" {
            granted.extend(read);
        }
    }
    if granted.contains(&ContentsWrite) {
        granted.insert(Fork);
    }
    granted
}
