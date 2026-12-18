//! What a replayed pull does after its fetch: the fetched commits it merges, git's message when it
//! fetched none, a pull into an unborn branch, and the upstream its rebase starts from.

use super::reading::PullStep;
use super::run::Pull;
use super::steps::{EMPTY_TREE_SHA1, EMPTY_TREE_SHA256};
use super::values::REBASE_FALSE;
use super::{Pulled, Stop, said};
use crate::calls::{PULL_FETCH, PULL_OCTOPUS_BASE, PULL_READ_TREE, PULL_REMOTE_NAMES, PULL_START_THE_BRANCH};
use crate::governed::listings::zero_id;
use crate::governed::{printed_text, ran, state_bytes};
use crate::{LOCAL_TIMEOUT, Request};

const NOT_FOR_MERGE: &[u8] = b"\tnot-for-merge\t";

impl Pull<'_> {
    /// Fetch the way git's pull runs its fetch, and tell whether it finished.
    pub(super) fn fetch(&mut self) -> bool {
        let mut words = self.reading.handed_to(PullStep::Fetch, &[]);
        if let Some(repository) = self.reading.repository() {
            words.push(repository.to_string());
            words.extend(self.reading.refspecs().iter().cloned());
        }
        let shown: Vec<&str> = words.iter().map(String::as_str).collect();
        let mut request = Request::new(Some(&self.copy.work), PULL_FETCH.with(&shown));
        request.env = Some(&self.env);
        request.timeout = LOCAL_TIMEOUT;
        let done = ran(self.git, &request);
        if let Some(done) = &done {
            self.output.push(printed_text(&done.stdout));
            self.errors.push(printed_text(&done.stderr));
        }
        done.is_some_and(|done| done.succeeded())
    }

    /// Bring the files and index from the commit HEAD named to the one a fetch moved it to.
    pub(super) fn fast_forward_the_files(&mut self, before: &str, after: &str) -> Result<(), Stop> {
        self.errors.push(format!("warning: fetch updated the current branch head.\nfast-forwarding your working tree from\ncommit {before}.\n"));
        if self.git(PULL_READ_TREE.with(&[before, after]), true).is_some_and(|done| done.succeeded()) {
            return Ok(());
        }
        let diff = format!("$ git diff {before}");
        Err(said(["fatal: Cannot fast-forward your working tree.", "After making sure that you saved anything precious from", &diff, "output, run", "$ git reset --hard", "to recover."]))
    }

    /// List the commits `FETCH_HEAD` marks for merging, in its order.
    pub(super) fn merge_heads(&self) -> Result<Vec<String>, Stop> {
        let held = state_bytes(&self.copy.git_dir.join("FETCH_HEAD")).ok_or_else(|| said(["fatal: could not open '.git/FETCH_HEAD' for reading"]))?;
        let size = if self.copy.object_format == "sha256" { 64 } else { 40 };
        let heads = held.split(|byte| *byte == b'\n').filter_map(|line| {
            let id = line.get(..size)?;
            (id.iter().all(u8::is_ascii_hexdigit) && !line[size..].starts_with(NOT_FOR_MERGE)).then(|| String::from_utf8_lossy(id).to_ascii_lowercase())
        });
        Ok(heads.collect())
    }

    /// Write git's pull's message for a fetch that brought nothing to merge.
    pub(super) fn no_candidates(&self, branch: Option<&str>, rebase: &str) -> Vec<String> {
        let lines = |lines: &[&str]| lines.iter().map(|line| line.to_string()).collect::<Vec<_>>();
        let rebasing = rebase != REBASE_FALSE;
        if !self.reading.refspecs().is_empty() {
            let first = if rebasing { "There is no candidate for rebasing against among the refs that you just fetched." } else { "There are no candidates for merging among the refs that you just fetched." };
            return lines(&[first, "Generally this means that you provided a wildcard refspec which had no", "matches on the remote end."]);
        }
        let remote = branch.and_then(|branch| self.seen.read(&format!("branch.{branch}.remote")));
        if let (Some(repository), Some(_)) = (self.reading.repository().filter(|named| !named.is_empty()), branch)
            && remote.as_ref().is_none_or(|remote| remote.as_deref() != Some(repository))
        {
            return vec![
                format!("You asked to pull from the remote '{repository}', but did not specify"),
                "a branch. Because this is not the default configured remote".into(),
                "for your current branch, you must specify a branch on the command line.".into(),
            ];
        }
        let which = if rebasing { "rebase against" } else { "merge with" };
        let mut asking = vec![format!("Please specify which branch you want to {which}."), "See git-pull(1) for details.".into(), String::new(), "    git pull <remote> <branch>".into(), String::new()];
        let Some(branch) = branch else {
            asking.insert(0, "You are not currently on a branch.".into());
            return asking;
        };
        let Some(merged) = self.seen.read(&format!("branch.{branch}.merge")) else {
            let listed = self.answer(PULL_REMOTE_NAMES.call());
            let remotes: Vec<&str> = listed.split_whitespace().collect();
            let remote_name = if remotes.len() == 1 { remotes[0] } else { "<remote>" };
            asking.insert(0, "There is no tracking information for the current branch.".into());
            asking.extend(["If you wish to set tracking information for this branch you can do so with:".into(), String::new()]);
            asking.extend([format!("    git branch --set-upstream-to={remote_name}/<branch> {branch}"), String::new()]);
            return asking;
        };
        vec![format!("Your configuration specifies to merge with the ref '{}'", merged.as_deref().unwrap_or("None")), "from the remote, but no such ref was fetched.".into()]
    }

    /// Start an unborn branch at the fetched commit, keeping what the index and files hold, from the
    /// commit HEAD names now, empty for none.
    pub(super) fn pull_into_void(&mut self, head: &str, curr_head: &str) -> Pulled {
        let empty_tree = if self.copy.object_format == "sha256" { EMPTY_TREE_SHA256 } else { EMPTY_TREE_SHA1 };
        if !self.git(PULL_READ_TREE.with(&[empty_tree, head]), true).is_some_and(|done| done.succeeded()) {
            return (false, self.said(&[]));
        }
        let zero = String::from_utf8_lossy(&zero_id(&self.copy.object_format)).into_owned();
        let old = if curr_head.is_empty() { zero.as_str() } else { curr_head };
        self.step(PULL_START_THE_BRANCH.with(&[head, old]))
    }

    /// Choose the upstream git's pull hands its rebase, from HEAD, the fetched commit and the fork
    /// point, empty for none.
    pub(super) fn rebase_upstream(&self, curr_head: &str, head: &str, fork_point: &str) -> String {
        if fork_point.is_empty() {
            return head.to_string();
        }
        let base = self.answer(PULL_OCTOPUS_BASE.with(&[fork_point, head, curr_head]));
        if base == fork_point { head.to_string() } else { fork_point.to_string() }
    }
}

/// Name the remote-tracking branch a pull's first refspec maps to, the way git's pull does, empty
/// for none.
pub fn tracking_branch(repository: &str, refspec: &str) -> String {
    let source = refspec.strip_prefix('+').unwrap_or(refspec).split(':').next().unwrap_or_default();
    let source = if source.is_empty() || source == "HEAD" {
        "HEAD"
    } else if let Some(rest) = source.strip_prefix("heads/").or_else(|| source.strip_prefix("refs/heads/")) {
        rest
    } else if ["refs/", "tags/", "remotes/"].iter().any(|start| source.starts_with(start)) {
        ""
    } else {
        source
    };
    match (source.is_empty(), repository == ".") {
        (true, _) => String::new(),
        (false, true) => format!("refs/heads/{source}"),
        (false, false) => format!("refs/remotes/{repository}/{source}"),
    }
}
