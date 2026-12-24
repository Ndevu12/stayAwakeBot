//! Judges what arrives in a repository whose git folder is not found from its working tree, as one used through
//! `git --git-dir` or `core.worktree`.

use std::collections::BTreeSet;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use saw_engine::ledger::hook_operations::{git_command, git_started, operation_key, outcome_already_found, record_outcome, seconds_now};
use saw_engine::planner::PlannedTarget;
use saw_engine::records::Records;
use saw_engine::scan::ScanSession;
use saw_git::Git;
use saw_git::holds_a_file::a_tracked_file_leads_to;
use saw_git::repository_queries::{RepositoryQueries, git_folder_found};
use saw_git::working_tree::written_since::{files_tracked, files_written_since};
use saw_git::working_tree::head_commit;
use saw_model::scan_report::ScanResult;
use saw_platform::deadline::{Deadline, finished_before_deadline};
use saw_platform::env::Environment;
use saw_platform::files::path_of_bytes;
use saw_present::live_output::a_person_reads;

use super::arrival::{files_git_wrote, head_holds_what_arrived};
use super::run_event::{HookRun, NamedRepository, cut_short, infected, unnamed_report, words_git_gave};
use super::scan_policy::{HookPolicy, LeftOut, hook_policy};
use super::telling::Telling;
use crate::arguments::Parsed;

/// Where git names a repository's git folder to a hook, by its path from the top of the working tree.
const GIT_DIR: &str = "GIT_DIR";

/// A repository git named to a hook, by the top of its working tree and its git folder.
pub(super) struct KeptElsewhere {
    root: PathBuf,
    git_dir: PathBuf,
}

/// What a hook judges an arrival with.
pub(super) struct ArrivalToJudge<'a> {
    pub(super) session: &'a ScanSession,
    pub(super) policy: &'a HookPolicy,
    pub(super) deadline: Deadline,
    pub(super) parsed: &'a Parsed,
    pub(super) event: &'a str,
    pub(super) given: &'a str,
    pub(super) needs: &'a HookRun<'a>,
}

impl KeptElsewhere {
    /// Find the repository git named to the hook, None when it is the one git finds from the working tree by itself.
    pub(super) fn git_named(environment: &Environment, git: &Git, working_folder: &Path) -> Option<KeptElsewhere> {
        let real = |path: &Path| path.canonicalize().ok();
        let git_dir = real(&working_folder.join(environment.untrimmed_path(GIT_DIR)?))?;
        if real(&working_folder.join(".git")).is_some_and(|own| own == git_dir) {
            return None;
        }
        let found = git_folder_found(&RepositoryQueries::new(git, None, working_folder)).and_then(|found| real(&found));
        (found.as_ref() != Some(&git_dir)).then(|| KeptElsewhere { root: working_folder.to_path_buf(), git_dir })
    }

    /// Judge the files that arrived, where the working tree holds them, and say what they are.
    pub(super) fn judged(&self, arrival: ArrivalToJudge<'_>, err: &mut dyn Write) -> io::Result<u8> {
        let ArrivalToJudge { session, policy, deadline, parsed, event, given, needs } = arrival;
        let root = &self.root;
        let named = NamedRepository::new(root, &session.home());
        let report = named.report(needs.colour);
        let queries = RepositoryQueries::new(session.git(), None, root).kept_in(&self.git_dir);
        let Some(tracked) = files_tracked(&queries) else {
            write!(err, "{}", if session.deadline_passed() { report.not_fully_scanned() } else { report.did_not_finish() })?;
            return Ok(2);
        };
        let by_what_is_tracked = match policy.left_out {
            Some(LeftOut::HeldByTheRepository(_)) => Some(hook_policy(parsed, needs.environment, root, &|file| a_tracked_file_leads_to(root, &tracked, file), err)?),
            _ => None,
        };
        let HookPolicy { policy, left_out } = by_what_is_tracked.as_ref().unwrap_or(policy);
        let Some(policy) = policy else {
            write!(err, "{}", report.did_not_finish())?;
            return Ok(2);
        };
        let args = &words_git_gave(parsed);
        let head = head_commit(&queries);
        let stores = session.stores();
        let records_folder = stores.records_folder();
        let records = Records::new(&records_folder, session.git());
        let (now, command) = (seconds_now(), git_command());
        let operation = command.as_deref().zip(head.as_deref()).map(|(command, head)| operation_key(&format!("{head}:"), event, args, given, command));
        if let Some(outcome) = operation.as_deref().and_then(|operation| outcome_already_found(&records, &stores, root, operation, now)) {
            return Ok(outcome);
        }
        if let Some(left_out) = left_out {
            write!(err, "{}", left_out.said(&unnamed_report(needs)))?;
        }
        let files = still_there(root, &arrived(&queries, root, head.as_deref(), event, args, given).unwrap_or(tracked));
        let status = if files.is_empty() {
            0
        } else {
            let judging = ScanSession::open(needs.environment.clone(), policy, needs.now, deadline, Arc::clone(&needs.auditors))?;
            let target = PlannedTarget::tracked_files(root.clone(), files);
            let judged = finished_before_deadline(|| judging.local_run(policy, false).judged(&target, &named.display.as_str().into()));
            let Some(judged) = judged.filter(|judged| !cut_short(judged) || infected(judged)) else {
                write!(err, "{}", report.not_fully_scanned())?;
                return Ok(2);
            };
            let a_person_is_reading = a_person_reads(parsed.flag("force_stream"), needs.environment, needs.error_is_terminal);
            let telling = Telling { report: &report, records: &records, stores: &stores, root, command: command.as_deref(), now, a_person_is_reading, saw_fix_reaches_it: false };
            telling.told(&ScanResult::from(&judged), err)?.unwrap_or(0)
        };
        if let Some(operation) = &operation {
            record_outcome(&records, &stores, root, operation, status, now);
        }
        Ok(status)
    }
}

/// List the tracked files a hook event wrote, None when git could not say which.
fn arrived(queries: &RepositoryQueries<'_>, root: &Path, head: Option<&str>, event: &str, args: &[String], given: &str) -> Option<BTreeSet<Vec<u8>>> {
    let fresh = git_started().and_then(|started| files_written_since(queries, root, started));
    if !head_holds_what_arrived(event, args) {
        return fresh;
    }
    let mut written = files_git_wrote(queries, event, args, given, head?)?;
    written.extend(fresh.unwrap_or_default());
    Some(written)
}

/// Keep the names a file or a link has in the working tree.
fn still_there(root: &Path, names: &BTreeSet<Vec<u8>>) -> Vec<PathBuf> {
    let is_there = |path: &PathBuf| root.join(path).symlink_metadata().is_ok_and(|found| !found.is_dir());
    names.iter().filter_map(|name| path_of_bytes(name)).filter(is_there).collect()
}
