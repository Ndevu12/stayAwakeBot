//! Judges what arrives in a repository whose git folder is not found from its working tree, as one used through
//! `git --git-dir` or `core.worktree`.

use std::collections::BTreeSet;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use saw_engine::ledger::hook_operations::{git_command, git_started, operation_key, seconds_now};
use saw_engine::ledger::clean_trees::{CleanKey, TreesRecord, recorded_clean_commit, remember_not_clean, remember_tracked_files_clean};
use saw_engine::planner::PlannedTarget;
use saw_engine::policy::{AdvisoryDatabase, BuildIdentity};
use saw_engine::records::Records;
use saw_engine::scan::{ScanSession, with_names_through_links};
use saw_git::Git;
use saw_git::holds_a_file::{a_tracked_file_leads_to, a_working_tree_holds};
use saw_git::repository_queries::{RepositoryQueries, git_folder_found};
use saw_git::working_tree::written_since::{files_tracked, files_written_since};
use saw_git::working_tree::{commit_at, head_commit};
use saw_model::scan_report::ScanResult;
use saw_platform::deadline::{Deadline, finished_before_deadline};
use saw_platform::env::Environment;
use saw_platform::files::{SpelledOnDisk, path_of_bytes, same_place};
use saw_present::live_output::a_person_reads;

use super::arrival::{files_git_wrote, head_holds_what_arrived};
use super::kept_outcome::{already_judged, keep_outcome};
use super::run_event::{HookRun, NamedRepository, cut_short, infected, unnamed_report, words_git_gave};
use super::scan_policy::{HookPolicy, LeftOut, hook_policy};
use super::telling::Telling;
use crate::arguments::Parsed;
use crate::commands::shared_options::show_step_while;

/// Where git names a repository's git folder to a hook, by its path from the top of the working tree.
const GIT_DIR: &str = "GIT_DIR";

/// Give the git folder git named to a hook run in the top of its working tree, None for a hook typed by hand.
pub(super) fn git_folder_named(environment: &Environment, working_folder: &Path) -> Option<PathBuf> {
    working_folder.join(environment.untrimmed_path(GIT_DIR)?).canonicalize().ok()
}

/// A repository git named to a hook, by the top of its working tree and its git folder.
pub(super) struct KeptElsewhere {
    root: PathBuf,
    git_dir: PathBuf,
}

/// What a hook judges an arrival with.
#[derive(Clone, Copy)]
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
    /// Find the repository git named to the hook, None when git by itself finds the same one from the working tree, with the same top.
    pub(super) fn git_named(git_dir: Option<&Path>, git: &Git, working_folder: &Path, top: Option<&Path>) -> Option<KeptElsewhere> {
        let git_dir = git_dir?.to_path_buf();
        let real = |path: &Path| path.canonicalize().ok();
        let is_found = |found: Option<PathBuf>| found.and_then(|found| real(&found)).is_some_and(|found| found == git_dir);
        let found = is_found(Some(working_folder.join(".git"))) || is_found(git_folder_found(&RepositoryQueries::new(git, None, working_folder)));
        let another_top = top.is_some_and(|top| !same_place(top, working_folder));
        (!found || another_top).then(|| KeptElsewhere { root: working_folder.to_path_buf(), git_dir })
    }

    /// Judge the files that arrived, or every file it tracks until those were read clean once, and say what they are.
    pub(super) fn judged(&self, arrival: ArrivalToJudge<'_>, err: &mut (dyn Write + Send)) -> io::Result<u8> {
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
            Some(LeftOut::HeldByTheRepository(_)) => Some(hook_policy(parsed, needs.environment, root, &|file| a_tracked_file_leads_to(root, &tracked, file) || a_working_tree_holds(&self.git_dir, file), err)?),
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
        if let Some(outcome) = operation.as_deref().and_then(|operation| already_judged(&records, &stores, root, operation, now)) {
            return Ok(outcome);
        }
        if let Some(left_out) = left_out {
            write!(err, "{}", left_out.said(&unnamed_report(needs)))?;
        }
        let fingerprint = BuildIdentity::of_this_build().and_then(|build| policy.fingerprint(&build, &AdvisoryDatabase::in_folder(&stores.advisories())));
        let read_at = fingerprint.as_ref().and_then(|policy| recorded_clean_commit(&records, &stores, root, policy));
        let read_before = read_at.is_some_and(|commit| commit_at(&queries, &commit).is_some());
        let arrived = if read_before { arrived(&queries, root, head.as_deref(), event, args, given) } else { None };
        let files = still_there(root, &arrived.unwrap_or(tracked));
        let status = if files.is_empty() {
            0
        } else {
            let _ = remember_not_clean(&records, &stores, TreesRecord::SettingsScans, root);
            let judging = ScanSession::open(needs.environment.clone(), policy, needs.now, deadline, Arc::clone(&needs.auditors))?;
            let Some(files) = with_names_through_links(&queries, root, files.into_iter().collect()) else {
                write!(err, "{}", report.did_not_finish())?;
                return Ok(2);
            };
            let target = PlannedTarget::tracked_files(root.clone(), self.git_dir.clone(), files.into_iter().collect());
            let scan = || finished_before_deadline(|| judging.local_run(policy, false).judged(&target, &named.display.as_str().into()));
            let judged = show_step_while(&report.scanning(), parsed, needs.environment, needs.error_is_terminal, err, scan);
            let Some(judged) = judged.filter(|judged| !cut_short(judged) || infected(judged)) else {
                write!(err, "{}", report.not_fully_scanned())?;
                keep_outcome(session, root, operation.as_deref(), 2);
                return Ok(2);
            };
            let a_person_is_reading = a_person_reads(parsed.flag("force_stream"), needs.environment, needs.error_is_terminal);
            let telling = Telling { report: &report, records: &records, stores: &stores, root, command: command.as_deref(), now, a_person_is_reading, saw_fix_reaches_it: false };
            let told = telling.told(&ScanResult::from(&judged), err)?;
            if let (None, Some(key)) = (told, head.as_deref().and_then(|head| CleanKey::of(head, fingerprint.as_ref()))) {
                let _ = remember_tracked_files_clean(&records, &stores, root, &key, &judged);
            }
            told.unwrap_or(0)
        };
        keep_outcome(session, root, operation.as_deref(), status);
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

/// Keep the names a file or a link has in the working tree, and those whose place there something of another name has.
fn still_there(root: &Path, names: &BTreeSet<Vec<u8>>) -> Vec<PathBuf> {
    let disk = SpelledOnDisk::below(root);
    let is_there = |path: &Path| root.join(path).symlink_metadata().is_ok_and(|found| !found.is_dir());
    let is_hidden = |path: &Path| {
        let shown = disk.spelled(path);
        !path.starts_with(&shown) && (is_there(&shown) || shown.components().count() == path.components().count())
    };
    names.iter().filter_map(|name| path_of_bytes(name)).filter(|path| is_there(path) || is_hidden(path)).collect()
}
