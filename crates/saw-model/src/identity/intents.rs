//! The actions saw takes on GitHub, and the capabilities each one needs.

use std::collections::BTreeSet;

use super::capabilities::Capability;

/// One action saw takes on GitHub.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Intent {
    ReadRemote,
    OpenFixPr,
    AmendRefs,
    OpenGuardPr,
    WriteIssues,
    ReadAdmin,
}

impl Intent {
    /// Name the action as main names it.
    pub fn as_str(self) -> &'static str {
        match self {
            Intent::ReadRemote => "read_remote",
            Intent::OpenFixPr => "open_fix_pr",
            Intent::AmendRefs => "amend_refs",
            Intent::OpenGuardPr => "open_guard_pr",
            Intent::WriteIssues => "write_issues",
            Intent::ReadAdmin => "read_admin",
        }
    }

    /// List the capabilities the action needs.
    pub fn requirements(self) -> BTreeSet<Capability> {
        use Capability::*;
        let needed: &[Capability] = match self {
            Intent::ReadRemote => &[RepoRead],
            Intent::OpenFixPr => &[ContentsWrite, PullRequestsWrite],
            Intent::AmendRefs => &[ContentsWrite],
            Intent::OpenGuardPr => &[ContentsWrite, PullRequestsWrite, WorkflowsWrite],
            Intent::WriteIssues => &[IssuesWrite],
            Intent::ReadAdmin => &[AdminRead],
        };
        needed.iter().copied().collect()
    }

    /// Say what the action does, in plain words.
    pub fn what_it_does(self) -> &'static str {
        match self {
            Intent::ReadRemote => "reading repositories on GitHub",
            Intent::OpenFixPr => "opening fix pull requests",
            Intent::AmendRefs => "replacing infected commits on GitHub",
            Intent::OpenGuardPr => "opening guard pull requests",
            Intent::WriteIssues => "filing issues",
            Intent::ReadAdmin => "reading branch protection",
        }
    }
}
