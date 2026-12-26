//! The git commands a replayed pull runs in its copy, and the settings and checks git's pull reads
//! before it fetches.

use saw_platform::programs::Finished;

use super::run::Pull;
use super::values::{REBASE_FALSE, parse_maybe_bool, parse_rebase};
use super::{Pulled, Stop, said};
use crate::calls::{
    PULL_CURRENT_BRANCH, PULL_FORK_POINT, PULL_HEAD_COMMIT, PULL_INDEX_PATHS, PULL_IS_ANCESTOR, PULL_REFRESH_INDEX, PULL_UNCOMMITTED_CHANGES,
    PULL_UNMERGED_ENTRIES, PULL_UNSTAGED_CHANGES, PULL_UPSTREAM,
};
use crate::commit_identity::named_in_the_environment;
use crate::governed::{printed_text, ran, text_of};
use crate::{Call, LOCAL_TIMEOUT, Request};

const STEP_TIME_FACTOR: u32 = 5;
/// The id of the empty tree in each object format.
pub(super) const EMPTY_TREE_SHA1: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
pub(super) const EMPTY_TREE_SHA256: &str = "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321";

impl Pull<'_> {
    /// Build a request in the copy, with the settings each step takes.
    pub(super) fn request(&self, call: Call) -> Request<'_> {
        let mut request = Request::new(Some(&self.copy.work), call);
        request.typed_options = self.settings.clone();
        request.env = Some(&self.env);
        request.identity = named_in_the_environment(&self.git.inherited);
        request.timeout = LOCAL_TIMEOUT * STEP_TIME_FACTOR;
        request
    }

    /// Run a command in the copy, keeping what it wrote in the pull's output when `recorded`.
    pub(super) fn git(&mut self, call: Call, recorded: bool) -> Option<Finished> {
        let done = ran(self.git, &self.request(call));
        if let (true, Some(done)) = (recorded, &done) {
            self.output.push(printed_text(&done.stdout));
            self.errors.push(printed_text(&done.stderr));
        }
        done
    }

    /// Run a command in the copy and read its trimmed answer, empty when it did not finish.
    pub(super) fn answer(&self, call: Call) -> String {
        text_of(self.git, &self.request(call))
    }

    /// Run a step of the pull in the copy, and give whether it finished with what the pull wrote.
    pub(super) fn step(&mut self, call: Call) -> Pulled {
        let finished = self.git(call, true).is_some_and(|done| done.succeeded());
        (finished, self.said(&[]))
    }

    /// Read a boolean setting the way git's pull does, None when unset.
    pub(super) fn switch(&self, key: &str) -> Result<Option<bool>, Stop> {
        let Some(value) = self.seen.read(key) else { return Ok(None) };
        parse_maybe_bool(value.as_deref()).map(Some).ok_or_else(|| Stop::Said(vec![format!("fatal: bad boolean config value '{}' for '{key}'", shown(&value))]))
    }

    /// Read the fast-forward option `pull.ff` names, None when unset.
    pub(super) fn configured_ff(&self) -> Result<Option<String>, Stop> {
        let Some(value) = self.seen.read("pull.ff") else { return Ok(None) };
        match parse_maybe_bool(value.as_deref()) {
            Some(on) => Ok(Some(if on { "--ff" } else { "--no-ff" }.to_string())),
            None if value.as_deref() == Some("only") => Ok(Some("--ff-only".to_string())),
            None => Err(Stop::Said(vec![format!("fatal: invalid value for 'pull.ff': '{}'", shown(&value))])),
        }
    }

    /// Read how the branch's settings, then `pull.rebase`, say to rebase: the mode and whether a
    /// setting named it.
    pub(super) fn configured_rebase(&self, branch: Option<&str>) -> Result<(&'static str, bool), Stop> {
        let keys: Vec<String> = branch.map(|branch| format!("branch.{branch}.rebase")).into_iter().chain(["pull.rebase".to_string()]).collect();
        for key in keys {
            if let Some(value) = self.seen.read(&key) {
                let mode = parse_rebase(value.as_deref()).ok_or_else(|| Stop::Said(vec![format!("fatal: invalid value for '{key}': '{}'", shown(&value))]))?;
                return Ok((mode, true));
            }
        }
        Ok((REBASE_FALSE, false))
    }

    /// Name the branch HEAD names, None for a detached HEAD.
    pub(super) fn current_branch(&self) -> Option<String> {
        self.answer(PULL_CURRENT_BRANCH.call()).strip_prefix("refs/heads/").map(String::from)
    }

    /// Give the commit HEAD names, empty for an unborn branch.
    pub(super) fn head(&self) -> String {
        self.answer(PULL_HEAD_COMMIT.call())
    }

    /// Tell whether the copy's index holds any entry.
    pub(super) fn index_has_entries(&self) -> bool {
        !self.answer(PULL_INDEX_PATHS.call()).is_empty()
    }

    /// Tell whether one commit is the other or an ancestor of it.
    pub(super) fn is_ancestor(&self, older: &str, newer: &str) -> Result<bool, Stop> {
        let done = ran(self.git, &self.request(PULL_IS_ANCESTOR.with(&[older, newer])));
        match done.and_then(|done| done.code) {
            Some(code @ (0 | 1)) => Ok(code == 0),
            _ => Err(Stop::Said(vec![format!("fatal: could not compare {older} with {newer}")])),
        }
    }

    /// Stop the way git's pull does when the index holds conflicts or a merge is in progress.
    pub(super) fn refuse_an_unfinished_merge(&mut self) -> Result<(), Stop> {
        let Some(done) = self.git(PULL_UNMERGED_ENTRIES.call(), false).filter(Finished::succeeded) else {
            return Err(said(["fatal: the index could not be read"]));
        };
        if !done.stdout.is_empty() {
            return Err(said([
                "error: Pulling is not possible because you have unmerged files.",
                "hint: Fix them up in the work tree, and then use 'git add/rm <file>'",
                "hint: as appropriate to mark resolution and make a commit.",
                "fatal: Exiting because of an unresolved conflict.",
            ]));
        }
        if self.copy.git_dir.join("MERGE_HEAD").exists() {
            return Err(said(["error: You have not concluded your merge (MERGE_HEAD exists).", "hint: Please, commit your changes before merging.", "fatal: Exiting because of unfinished merge."]));
        }
        Ok(())
    }

    /// Stop the way git's pull does before a rebase when the files or the index hold changes, from
    /// the commit HEAD names, empty for none.
    pub(super) fn refuse_uncommitted_work(&mut self, head: &str) -> Result<(), Stop> {
        self.git(PULL_REFRESH_INDEX.call(), false);
        let unstaged = self.differs(PULL_UNSTAGED_CHANGES.call())?;
        let base = if !head.is_empty() { head } else if self.copy.object_format == "sha256" { EMPTY_TREE_SHA256 } else { EMPTY_TREE_SHA1 };
        let uncommitted = self.index_has_entries() && self.differs(PULL_UNCOMMITTED_CHANGES.with(&[base]))?;
        let mut lines: Vec<String> = Vec::new();
        if unstaged {
            lines.push("error: cannot pull with rebase: You have unstaged changes.".into());
        }
        if uncommitted {
            lines.push(if unstaged { "error: additionally, your index contains uncommitted changes." } else { "error: cannot pull with rebase: Your index contains uncommitted changes." }.into());
        }
        if lines.is_empty() {
            return Ok(());
        }
        lines.push("error: Please commit or stash them.".into());
        Err(Stop::Said(lines))
    }

    /// Run a quiet diff in the copy and tell whether it found a change.
    fn differs(&mut self, call: Call) -> Result<bool, Stop> {
        match self.git(call, false).and_then(|done| done.code) {
            Some(code @ (0 | 1)) => Ok(code == 1),
            _ => Err(said(["fatal: the copy's changes could not be read"])),
        }
    }

    /// Find the fork point of the branch from the remote-tracking branch it pulls, empty for none.
    pub(super) fn fork_point(&self, branch: Option<&str>) -> String {
        let Some(branch) = branch else { return String::new() };
        let tracking = match self.reading.refspecs().first() {
            Some(refspec) => super::messages::tracking_branch(self.reading.repository().unwrap_or_default(), refspec),
            None => self.upstream(branch),
        };
        if tracking.is_empty() {
            return String::new();
        }
        self.answer(PULL_FORK_POINT.with(&[&tracking, branch]))
    }

    /// Name the remote-tracking branch the current branch pulls from its own remote, empty for none
    /// or for a pull from another remote.
    fn upstream(&self, branch: &str) -> String {
        let remote = self.seen.read(&format!("branch.{branch}.remote")).flatten().filter(|remote| !remote.is_empty()).unwrap_or_else(|| "origin".into());
        if self.reading.repository().is_some_and(|named| named != remote) {
            return String::new();
        }
        self.answer(PULL_UPSTREAM.with(&[branch]))
    }
}

/// Write a setting's value the way git's pull message shows it.
fn shown(value: &Option<String>) -> &str {
    value.as_deref().unwrap_or("None")
}
