//! Judges what a `git push` sends before it leaves the machine: its new work, what its refs will
//! serve, the history it carries and what an earlier check left, kept in the push record.

mod brought_together;
mod facts;
mod judging;
mod keeping;
mod progress;

use std::collections::HashSet;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

use saw_engine::ledger::push_record::PushRecord;
use saw_engine::records::Records;
use saw_engine::scan::LocalRun;
use saw_git::Git;
use saw_git::pushed::PushUpdate;
use saw_model::push_check::PushCheckFacts;
use saw_platform::deadline::Deadline;

/// The hook event whose push saw checks.
pub const EVENT: &str = "pre-push";

/// What checking a push reads with and keeps its record in.
pub struct PushCheck<'c> {
    pub run: &'c LocalRun<'c>,
    pub git: &'c Git,
    pub git_dir: &'c Path,
    pub records: &'c Records<'c>,
    pub deadline: Deadline,
}

/// The push a check judges, and how its report names it.
pub struct ThePush<'p> {
    pub updates: &'p [PushUpdate],
    /// The remote the push goes to, None for a push to a URL no single remote uses.
    pub named_remote: Option<&'p str>,
    /// The remote git named to the hook, empty for none.
    pub remote: &'p str,
    pub display: &'p str,
}

/// Judge what a push sends and keep the loaded record, and whether it was unreadable. Gives the
/// report's facts, or None when the push could not be checked.
pub fn check_push(check: &PushCheck<'_>, push: &ThePush<'_>, mut record: PushRecord, record_unreadable: bool) -> Option<PushCheckFacts> {
    let read = catch_unwind(AssertUnwindSafe(|| {
        let mut progress = progress::Progress::default();
        let mut reader = judging::Reader {
            run: check.run,
            git: check.git,
            git_dir: check.git_dir,
            record: &record,
            deadline: check.deadline,
            seen: HashSet::new(),
            fresh: HashSet::new(),
            judged_pairs: HashSet::new(),
            confirmed_versions: HashSet::new(),
        };
        reader.read(&mut progress, push.updates, push.named_remote);
        progress
    }));
    let progress = read.ok()?;
    let scope = progress.scope.clone()?;
    let kept = keeping::keep(&progress, &mut record, check.records);
    let shown = facts::Shown { remote: push.remote, display: push.display, record_unreadable };
    Some(facts::facts_of(&progress, &scope, &kept, &shown))
}
