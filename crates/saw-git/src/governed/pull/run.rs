//! Runs one replayed pull the way git's cmd_pull does, from reading its settings to the merge or
//! rebase it hands what was fetched.

use std::collections::BTreeMap;
use std::ffi::OsString;

use super::reading::{PullReading, PullStep, SettingValue, UPDATES_SUBMODULES, RUNS_A_PROGRAM};
use super::table::{GitVersion, table};
use super::values::{REBASE_FALSE, REBASE_INTERACTIVE};
use super::{PullCopy, Pulled, Stop, said};
use crate::Git;
use crate::calls::{REPLAYED_MERGE, REPLAYED_REBASE};
use crate::governed::listings::SettingsSeen;
use crate::governed::replay::carried_settings;

const CLEANUP_MODES: [&str; 5] = ["default", "verbatim", "whitespace", "strip", "scissors"];
const UP_TO_DATE_IS_NOT_DIVERGENT: &str = "an up-to-date branch is not divergent";
const AUTOSTASH_REACHES_A_FAST_FORWARD: &str = "rebase.autostash reaches a fast-forward";
const PULL_AUTOSTASH: &str = "pull.autostash";

/// One pull replayed: the copy, its options, the settings it sees, the version of git, and what its
/// steps wrote.
pub(super) struct Pull<'a> {
    pub(super) git: &'a Git,
    pub(super) copy: &'a PullCopy,
    pub(super) reading: PullReading,
    pub(super) seen: &'a SettingsSeen,
    pub(super) version: GitVersion,
    pub(super) env: BTreeMap<OsString, OsString>,
    pub(super) output: Vec<String>,
    pub(super) errors: Vec<String>,
    pub(super) settings: Vec<String>,
}

impl<'a> Pull<'a> {
    /// Start a pull of these arguments in a copy.
    pub(super) fn new(git: &'a Git, copy: &'a PullCopy, reading: PullReading, seen: &'a SettingsSeen, version: GitVersion, args: &[String]) -> Pull<'a> {
        let mut env = git.inherited.clone();
        let action = std::iter::once("pull").chain(args.iter().map(String::as_str)).collect::<Vec<_>>().join(" ");
        env.insert("GIT_REFLOG_ACTION".into(), action.into());
        let mut settings = carried_settings(seen);
        settings.extend(copy.settings.iter().cloned());
        Pull { git, copy, reading, seen, version, env, output: Vec::new(), errors: Vec::new(), settings }
    }

    /// Give what the pull wrote to its output and to its errors, with these lines last.
    pub(super) fn said(&self, lines: &[String]) -> (String, String) {
        let ended: String = lines.iter().map(|line| format!("{line}\n")).collect();
        (self.output.concat(), self.errors.concat() + &ended)
    }

    /// Tell whether the version of git has a change the pull table names.
    pub(super) fn changed_since(&self, change: &str) -> bool {
        table().changed_in.get(change).is_some_and(|first| &self.version >= first)
    }

    /// Run the pull the way git's cmd_pull does.
    pub(super) fn run(&mut self) -> Result<Pulled, Stop> {
        let rebase_autostash = self.switch("rebase.autostash")?.unwrap_or(false);
        let pull_autostash = if self.changed_since(PULL_AUTOSTASH) { self.switch(PULL_AUTOSTASH)? } else { None };
        let updates_submodules = self.switch("submodule.recurse")?;
        if !self.reading.refused.is_empty() {
            return Err(Stop::Said(vec![self.reading.refused.clone()]));
        }
        let newer = self.reading.taken_only_after(&self.version);
        if !newer.is_empty() {
            return Err(Stop::Said(vec![format!("error: unknown option `{}'", &newer[2..])]));
        }
        if updates_submodules == Some(true) && self.reading.value("recurse_submodules").is_none() {
            return Err(Stop::NotHonoured(UPDATES_SUBMODULES));
        }
        if let Some(cleanup) = self.reading.word("cleanup").filter(|mode| !CLEANUP_MODES.contains(&mode.as_str())) {
            return Err(Stop::Said(vec![format!("fatal: Invalid cleanup mode {cleanup}")]));
        }
        let branch = self.current_branch();
        let mut ff = self.reading.word("ff");
        if ff.is_none() {
            ff = self.configured_ff()?;
            if self.reading.value("rebase").is_some() && ff.as_deref() == Some("--ff-only") {
                ff = Some("--ff".into());
            }
        }
        let (mut rebase, mut rebase_unspecified) = (self.reading.word("rebase").unwrap_or_default(), false);
        if self.reading.word("rebase").is_none() {
            let (mode, configured) = self.configured_rebase(branch.as_deref())?;
            rebase = mode.to_string();
            rebase_unspecified = !configured;
        }
        if rebase == REBASE_INTERACTIVE {
            return Err(Stop::NotHonoured(RUNS_A_PROGRAM));
        }
        self.refuse_an_unfinished_merge()?;
        let orig_head = self.head();
        let mut autostash = match self.reading.value("autostash") {
            Some(SettingValue::Switch(on)) => Some(*on),
            _ => pull_autostash,
        };
        let mut fork_point = String::new();
        if rebase != REBASE_FALSE {
            let stashes = autostash.unwrap_or(rebase_autostash);
            if self.changed_since(AUTOSTASH_REACHES_A_FAST_FORWARD) {
                autostash = Some(stashes);
            }
            if orig_head.is_empty() && self.index_has_entries() {
                return Err(said(["fatal: Updating an unborn branch with changes added to the index."]));
            }
            if !stashes {
                self.refuse_uncommitted_work(&orig_head)?;
            }
            fork_point = self.fork_point(branch.as_deref());
        }
        if !self.fetch() {
            return Ok((false, self.said(&[])));
        }
        if matches!(self.reading.value("dry_run"), Some(SettingValue::Switch(true))) {
            return Ok((true, self.said(&[])));
        }
        let curr_head = self.head();
        if !orig_head.is_empty() && !curr_head.is_empty() && orig_head != curr_head {
            self.fast_forward_the_files(&orig_head, &curr_head)?;
        }
        let heads = self.merge_heads()?;
        if heads.is_empty() {
            return Err(Stop::Said(self.no_candidates(branch.as_deref(), &rebase)));
        }
        if orig_head.is_empty() {
            if heads.len() > 1 {
                return Err(said(["fatal: Cannot merge multiple branches into empty head."]));
            }
            return Ok(self.pull_into_void(&heads[0], &curr_head));
        }
        if heads.len() > 1 && rebase != REBASE_FALSE {
            return Err(said(["fatal: Cannot rebase onto multiple branches."]));
        }
        if heads.len() > 1 && ff.as_deref() == Some("--ff-only") {
            return Err(said(["fatal: Cannot fast-forward to multiple branches."]));
        }
        let can_ff = heads.len() == 1 && self.is_ancestor(&orig_head, &heads[0])?;
        let divergent = !can_ff && !self.all_behind(&heads, &orig_head)?;
        if ff.as_deref() == Some("--ff-only") {
            if divergent {
                return Err(said(["fatal: Not possible to fast-forward, aborting."]));
            }
            rebase = REBASE_FALSE.to_string();
        }
        let counted_as_divergent = if self.changed_since(UP_TO_DATE_IS_NOT_DIVERGENT) { divergent } else { !can_ff };
        if ff.as_deref().unwrap_or_default().is_empty() && rebase_unspecified && counted_as_divergent {
            return Err(said(["fatal: Need to specify how to reconcile divergent branches."]));
        }
        let autostash_given = ("autostash", autostash.map(SettingValue::Switch));
        if rebase == REBASE_FALSE || can_ff {
            let ff = if can_ff && rebase != REBASE_FALSE { Some("--ff-only".to_string()) } else { ff };
            let mut words = self.reading.handed_to(PullStep::Merge, &[("ff", ff.map(SettingValue::Word)), autostash_given]);
            words.push("FETCH_HEAD".into());
            return Ok(self.step(REPLAYED_MERGE.with(&words.iter().map(String::as_str).collect::<Vec<_>>())));
        }
        let upstream = self.rebase_upstream(&curr_head, &heads[0], &fork_point);
        let mut words = self.reading.handed_to(PullStep::Rebase, &[("rebase", Some(SettingValue::Word(rebase))), autostash_given]);
        words.extend(["--onto".to_string(), heads[0].clone(), upstream]);
        Ok(self.step(REPLAYED_REBASE.with(&words.iter().map(String::as_str).collect::<Vec<_>>())))
    }

    /// Tell whether every fetched commit is the branch's commit or an ancestor of it.
    fn all_behind(&self, heads: &[String], orig_head: &str) -> Result<bool, Stop> {
        for head in heads {
            if !self.is_ancestor(head, orig_head)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
