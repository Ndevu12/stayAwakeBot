//! `saw hook run`: judges the repository a git hook runs in on the engine, prints what it found as
//! main's hook prints it, and records a clean judgement of a tree that holds its commit.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use saw_engine::judge::Judgement;
use super::arrival::{files_git_wrote, head_holds_what_arrived, is_the_first_checkout, names_no_commit};
use saw_engine::ledger::clean_trees::{CleanKey, TreesRecord, recorded_clean_commit, remember_clean, remember_not_clean, scanned_clean};
use saw_engine::ledger::hook_operations::{git_command, git_started, operation_key, seconds_now};
use saw_engine::policy::{AdvisoryDatabase, BuildIdentity};
use saw_engine::records::Records;
use saw_engine::scan::{ScanSession, with_names_through_links};
use saw_git::blob_copies::top_level;
use saw_git::changes_since::changes_since;
use saw_git::holds_a_file::{a_working_tree_holds, folder_or_its_repository_holds, repository_around};
use saw_git::repository_queries::{RepositoryQueries, is_shallow};
use saw_git::working_tree::written_since::files_written_since;
use saw_git::working_tree::{head_commit, holds_its_commit};
use saw_model::judgement::GapKind;
use saw_model::scan_report::ScanResult;
use saw_platform::deadline::{Deadline, finished_before_deadline};
use saw_platform::env::Environment;
use saw_platform::programs::auditors::AuditorPrograms;
use saw_present::hook_messages::HookReport;
use saw_present::live_output::a_person_reads;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::local_time::Now;
use saw_utils::safe_text::plain;
use saw_utils::shell_words::shell_quoted;

use super::keep_current::bring_up_to_date;
use super::kept_elsewhere::{ArrivalToJudge, KeptElsewhere, git_folder_named};
use super::kept_outcome::{already_judged, keep_outcome};
use super::run_push::{push_checked, lines_git_gave};
use super::repositories_around::{judged_by_their_names_around, lies_in_a_repository, worse_of};
use super::scan_policy::hook_policy;
use super::telling::Telling;
use saw_domains::outbound::EVENT;
use crate::arguments::Parsed;
use crate::commands::shared_options::show_step_while;
use saw_platform::files::path_of_bytes;

/// The events whose checkout the hook judges.
const JUDGED_EVENTS: [&str; 3] = ["post-checkout", "post-merge", "post-rewrite"];

/// The most characters a hook shows of the repository's folder.
const FOLDER_LIMIT: usize = 4096;

/// What a hook run needs from the system it runs on.
pub struct HookRun<'a> {
    pub environment: &'a Environment,
    pub now: Now,
    pub auditors: Arc<dyn AuditorPrograms>,
    pub colour: bool,
    pub error_is_terminal: bool,
}

/// Run a hook event, giving 0 for nothing to report, 1 infected or 2 not verified.
pub fn run(parsed: &Parsed, needs: &HookRun<'_>, err: &mut (dyn Write + Send)) -> Option<u8> {
    if needs.environment.hook_disabled() {
        return Some(0);
    }
    let event = parsed.text("event").unwrap_or_default();
    let judged = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let given = if [EVENT, "post-rewrite"].contains(&event) { lines_git_gave()? } else { String::new() };
        if !parsed.flag("from_settings") {
            bring_up_to_date(needs, err)?;
        }
        if event == EVENT {
            return push_checked(parsed, &given, needs, err);
        }
        if JUDGED_EVENTS.contains(&event) { judged_event(parsed, event, &given, needs, err) } else { Ok(0) }
    }));
    Some(match judged {
        Ok(Ok(status)) => status,
        _ => {
            let _ = write!(err, "{}", unnamed_report(needs).did_not_finish());
            2
        }
    })
}

fn judged_event(parsed: &Parsed, event: &str, given: &str, needs: &HookRun<'_>, err: &mut (dyn Write + Send)) -> io::Result<u8> {
    let working_folder = std::env::current_dir()?;
    let git_dir = git_folder_named(needs.environment, &working_folder);
    let holds = |file: &Path| folder_or_its_repository_holds(&working_folder, file) || git_dir.as_ref().is_some_and(|git_dir| a_working_tree_holds(git_dir, file));
    let hook_policy = hook_policy(parsed, needs.environment, &working_folder, &holds, err)?;
    let Some(policy) = &hook_policy.policy else {
        write!(err, "{}", unnamed_report(needs).did_not_finish())?;
        return Ok(2);
    };
    let budget = needs.environment.hook_timeout(Some(event));
    let deadline = if budget > 0.0 { Deadline::after_seconds(budget) } else { Deadline::none() };
    let session = ScanSession::open(needs.environment.clone(), policy, needs.now, deadline, Arc::clone(&needs.auditors))?;
    let git = session.git();
    let named = top_level(&RepositoryQueries::new(git, None, &working_folder)).filter(|named| named.as_slice() != b"\n" && !named.is_empty());
    let top = named.as_deref().and_then(folder_named);
    if let Some(kept) = KeptElsewhere::git_named(git_dir.as_deref(), git, &working_folder, top.as_deref()) {
        return kept.judged(ArrivalToJudge { session: &session, policy: &hook_policy, deadline, parsed, event, given, needs }, err);
    }
    if named.is_none() {
        return not_found(&session, &working_folder, needs, err);
    }
    let root = top.ok_or_else(|| io::Error::other("git named a folder this system cannot open"))?;
    let queries = RepositoryQueries::new(git, None, &root);
    let head = head_commit(&queries);
    let args = &words_git_gave(parsed);
    let head_holds_the_arrival = head_holds_what_arrived(event, args);
    let from_settings = parsed.flag("from_settings");
    let stores = session.stores();
    let records_folder = stores.records_folder();
    let records = Records::new(&records_folder, git);
    let fingerprint = BuildIdentity::of_this_build().and_then(|build| policy.fingerprint(&build, &AdvisoryDatabase::in_folder(&stores.advisories())));
    let key = head.as_deref().filter(|_| head_holds_the_arrival).and_then(|head| CleanKey::of(head, fingerprint.as_ref()));
    let written = match head.as_deref().filter(|_| head_holds_the_arrival) {
        Some(head) => files_git_wrote(&queries, event, args, given, head),
        None => git_started().and_then(|started| files_written_since(&queries, &root, started)),
    };
    let earlier_reading_counts = head_holds_the_arrival && written.is_some() && !is_the_first_checkout(&queries, event);
    let written = written.unwrap_or_default();
    let nothing_written = earlier_reading_counts && written.is_empty();
    let in_a_repository = lies_in_a_repository(&root);
    let on_record_as_clean = nothing_written && key.as_ref().is_some_and(|key| scanned_clean(&records, &stores, &root, key));
    if on_record_as_clean && !in_a_repository {
        return Ok(0);
    }
    let now = seconds_now();
    let command = git_command();
    let operation = command.as_deref().zip(head.as_deref()).map(|(command, head)| {
        let commit_and_policy = key.as_ref().map_or_else(|| format!("{head}:"), |key| key.as_text().to_string());
        operation_key(&commit_and_policy, event, args, given, command)
    });
    if let Some(outcome) = operation.as_deref().and_then(|operation| already_judged(&records, &stores, &root, operation, now)) {
        return Ok(outcome);
    }
    if let Some(left_out) = &hook_policy.left_out {
        write!(err, "{}", left_out.said(&unnamed_report(needs)))?;
    }
    let status = 'judged: {
    if on_record_as_clean {
        break 'judged 0;
    }
    let named = NamedRepository::new(&root, &session.home());
    let report = named.report(needs.colour);
    let run = session.local_run(policy, false);
    let whole = run.planned_folder(&root);
    let since = fingerprint.as_ref().filter(|_| earlier_reading_counts).and_then(|fingerprint| recorded_clean_commit(&records, &stores, &root, fingerprint));
    let changed = since.and_then(|since| {
        let changes = changes_since(&queries, &since, head.as_deref()?)?;
        let still_there = |name: &&Vec<u8>| path_of_bytes(name).is_some_and(|path| root.join(path).symlink_metadata().is_ok());
        let files = written.iter().filter(still_there).chain(&changes.files).filter_map(|name| path_of_bytes(name)).collect();
        Some((since, with_names_through_links(&queries, &root, files)?, changes.merges))
    });
    let target = match changed {
        Some((since, files, merges)) => whole.changes_since(since, files.into_iter().collect(), merges),
        None => whole.also_reading(written.iter().filter_map(|name| path_of_bytes(name)).collect()),
    };
    let scan = || finished_before_deadline(|| run.judged(&target, &named.display.as_str().into()));
    let Some(judged) = show_step_while(&report.scanning(), parsed, needs.environment, needs.error_is_terminal, err, scan).filter(|judged| !cut_short(judged) || infected(judged)) else {
        write!(err, "{}", report.not_fully_scanned())?;
        break 'judged 2;
    };
    if key.is_some() && !from_settings {
        let _ = remember_not_clean(&records, &stores, TreesRecord::ScanCache, &root);
    }
    let a_person_is_reading = a_person_reads(parsed.flag("force_stream"), needs.environment, needs.error_is_terminal);
    let telling = Telling { report: &report, records: &records, stores: &stores, root: &root, command: command.as_deref(), now, a_person_is_reading, saw_fix_reaches_it: true };
    if let Some(status) = telling.told(&ScanResult::from(&judged), err)? {
        break 'judged status;
    }
    let Some(head) = head.as_deref() else { break 'judged 0 };
    if holds_its_commit(git, &root, head) == Some(true) {
        let which = if from_settings { TreesRecord::SettingsScans } else { TreesRecord::ScanCache };
        if let Some(key) = key.as_ref().filter(|_| !is_shallow(&queries)) {
            let _ = remember_clean(&records, &stores, which, &root, key, &judged);
        }
        if a_person_is_reading && event == "post-checkout" && args.first().is_some_and(|before| names_no_commit(before)) {
            write!(err, "{}", report.scanned_clean())?;
        }
    }
    0
    };
    let status = if in_a_repository && !(status == 2 && session.deadline_passed()) {
        let arrival = ArrivalToJudge { session: &session, policy: &hook_policy, deadline, parsed, event, given, needs };
        worse_of(status, judged_by_their_names_around(arrival, &root, err)?)
    } else {
        status
    };
    keep_outcome(&session, &root, operation.as_deref(), status);
    Ok(status)
}

/// Say that a repository git could not answer about was not judged, nothing in a folder of no repository.
fn not_found(session: &ScanSession, working_folder: &Path, needs: &HookRun<'_>, err: &mut dyn Write) -> io::Result<u8> {
    if git_started().is_none() && repository_around(working_folder).is_none() {
        return Ok(0);
    }
    let named = NamedRepository::new(working_folder, &session.home());
    let report = named.report(needs.colour);
    write!(err, "{}", if session.deadline_passed() { report.not_fully_scanned() } else { report.did_not_finish() })?;
    Ok(2)
}

/// The folder of a repository in the forms a hook shows: with the home folder written `~`, in plain text, and quoted for a shell.
pub(super) struct NamedRepository {
    pub(super) display: String,
    shown: String,
    quoted_root: String,
}

impl NamedRepository {
    pub(super) fn new(root: &Path, home: &Path) -> NamedRepository {
        let display = root.to_string_lossy().replace(&*home.to_string_lossy(), "~");
        let shown = plain(&SurrogateText::from(display.as_str()), FOLDER_LIMIT);
        let quoted_root = shell_quoted(&plain(&SurrogateText::from(root.to_string_lossy().as_ref()), FOLDER_LIMIT));
        NamedRepository { display, shown, quoted_root }
    }

    pub(super) fn report(&self, colour: bool) -> HookReport<'_> {
        HookReport { shown: &self.shown, quoted_root: &self.quoted_root, colour }
    }
}

/// Give the report of a hook that names no repository.
pub(super) fn unnamed_report(needs: &HookRun<'_>) -> HookReport<'static> {
    HookReport { shown: "", quoted_root: "", colour: needs.colour }
}

/// List the words git gave the hook, a byte that is not UTF-8 escaped.
pub(super) fn words_git_gave(parsed: &Parsed) -> Vec<String> {
    parsed.paths("args").iter().map(|word| word.with_surrogates_escaped()).collect()
}

/// Read the folder git named, byte for byte.
pub(super) fn folder_named(named: &[u8]) -> Option<PathBuf> {
    let named = named.strip_suffix(b"\n").unwrap_or(named);
    let named = if cfg!(windows) { named.strip_suffix(b"\r").unwrap_or(named) } else { named };
    path_of_bytes(named).filter(|folder| !folder.as_os_str().is_empty())
}

pub(super) fn cut_short(judged: &Judgement) -> bool {
    judged.coverage().gaps.iter().any(|gap| gap.kind == GapKind::OutOfTime)
}

pub(super) fn infected(judged: &Judgement) -> bool {
    ScanResult::from(judged).infected()
}
