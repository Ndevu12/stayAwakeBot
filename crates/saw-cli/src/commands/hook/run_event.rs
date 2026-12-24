//! `saw hook run`: judges the repository a git hook runs in on the engine, prints what it found as
//! main's hook prints it, and records a clean judgement of a tree that holds its commit.

use std::collections::BTreeSet;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use saw_domains::host::mechanism::git_hooks::{hook_install_record, recorded_hook_install};
use saw_engine::judge::Judgement;
use super::arrival::{files_git_wrote, head_holds_what_arrived, is_the_first_checkout, names_no_commit};
use saw_engine::ledger::clean_trees::{CleanKey, TreesRecord, recorded_clean_commit, remember_clean, remember_not_clean, scanned_clean};
use saw_engine::ledger::hook_operations::{digest_of, findings_shown, git_command, git_started, operation_key, outcome_already_found, record_outcome, remember_shown, seconds_now};
use saw_engine::policy::{AdvisoryDatabase, BuildIdentity, Policy, PolicyRequest, Switches, resolve, signature_words};
use saw_engine::records::Records;
use saw_engine::scan::ScanSession;
use saw_git::blob_copies::top_level;
use saw_git::changes_since::changes_since;
use saw_git::repository_queries::{RepositoryQueries, is_shallow};
use saw_git::working_tree::written_since::files_written_since;
use saw_git::working_tree::{head_commit, holds_its_commit};
use saw_model::judgement::GapKind;
use saw_model::scan_report::ScanResult;
use saw_platform::deadline::{Deadline, finished_before_deadline};
use saw_platform::env::Environment;
use saw_platform::programs::auditors::AuditorPrograms;
use saw_present::hook_messages::{HookReport, Told};
use saw_present::live_output::a_person_reads;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::local_time::Now;
use saw_utils::safe_text::plain;
use saw_utils::shell_words::shell_quoted;

use super::keep_current::bring_up_to_date;
use super::run_push::{push_checked, lines_git_gave};
use saw_domains::outbound::EVENT;
use crate::arguments::Parsed;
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
pub fn run(parsed: &Parsed, needs: &HookRun<'_>, err: &mut dyn Write) -> Option<u8> {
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
            let report = HookReport { shown: "", quoted_root: "", colour: needs.colour };
            let _ = write!(err, "{}", report.did_not_finish());
            2
        }
    })
}

fn judged_event(parsed: &Parsed, event: &str, given: &str, needs: &HookRun<'_>, err: &mut dyn Write) -> io::Result<u8> {
    let working_folder = std::env::current_dir()?;
    let Some(policy) = operator_policy(parsed, needs.environment, &working_folder, err)? else { return Ok(2) };
    let deadline = Deadline::after_seconds(needs.environment.hook_timeout(Some(event)));
    let session = ScanSession::open(needs.environment.clone(), &policy, needs.now, deadline, Arc::clone(&needs.auditors))?;
    let git = session.git();
    let Some(named) = top_level(&RepositoryQueries::new(git, None, &working_folder)).filter(|named| named.as_slice() != b"\n" && !named.is_empty()) else { return Ok(0) };
    let root = folder_named(&named).ok_or_else(|| io::Error::other("git named a folder this system cannot open"))?;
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
    if nothing_written && key.as_ref().is_some_and(|key| scanned_clean(&records, &stores, &root, key)) {
        return Ok(0);
    }
    let now = seconds_now();
    let command = git_command();
    let operation = command.as_deref().zip(head.as_deref()).map(|(command, head)| {
        let commit_and_policy = key.as_ref().map_or_else(|| format!("{head}:"), |key| key.as_text().to_string());
        operation_key(&commit_and_policy, event, args, given, command)
    });
    if let Some(outcome) = operation.as_deref().and_then(|operation| outcome_already_found(&records, &stores, &root, operation, now)) {
        return Ok(outcome);
    }
    let status = 'judged: {
    let display = root.to_string_lossy().replace(&*session.home().to_string_lossy(), "~");
    let shown = plain(&SurrogateText::from(display.as_str()), FOLDER_LIMIT);
    let quoted_root = shell_quoted(&plain(&SurrogateText::from(root.to_string_lossy().as_ref()), FOLDER_LIMIT));
    let report = HookReport { shown: &shown, quoted_root: &quoted_root, colour: needs.colour };
    let run = session.local_run(&policy, false);
    let whole = run.planned_folder(&root);
    let since = fingerprint.as_ref().filter(|_| earlier_reading_counts).and_then(|fingerprint| recorded_clean_commit(&records, &stores, &root, fingerprint));
    let target = match since.and_then(|since| changes_since(&queries, &since, head.as_deref()?).map(|changes| (since, changes))) {
        Some((since, changes)) => {
            let still_there = |name: &Vec<u8>| path_of_bytes(name).is_some_and(|path| root.join(path).symlink_metadata().is_ok());
            let files: BTreeSet<Vec<u8>> = written.into_iter().filter(still_there).chain(changes.files).collect();
            whole.changes_since(since, files.iter().filter_map(|name| path_of_bytes(name)).collect(), changes.merges)
        }
        None => whole.also_reading(written.iter().filter_map(|name| path_of_bytes(name)).collect()),
    };
    let Some(judged) = finished_before_deadline(|| run.judged(&target, &display.as_str().into())).filter(|judged| !cut_short(judged) || infected(judged)) else {
        write!(err, "{}", report.not_fully_scanned())?;
        return Ok(2);
    };
    if key.is_some() && !from_settings {
        let _ = remember_not_clean(&records, &stores, TreesRecord::ScanCache, &root);
    }
    let result = ScanResult::from(&judged);
    if result.infected() {
        let already = command.as_deref().map(|command| findings_shown(&records, &stores, &root, command, now)).unwrap_or_default();
        let new: Vec<_> = result.findings.iter().filter(|finding| !already.contains(&digest_of(finding))).cloned().collect();
        if result.findings.is_empty() || !new.is_empty() {
            write!(err, "{}", report.infected(&new, &signature_words()))?;
            if let Some(command) = &command {
                remember_shown(&records, &stores, &root, command, &already, &new, now);
            }
        }
        break 'judged 1;
    }
    let a_person_is_reading = a_person_reads(parsed.flag("force_stream"), needs.environment, needs.error_is_terminal);
    if let Some((told, text)) = report.told(&result, &result.findings, &signature_words()) {
        let residue_unread = !a_person_is_reading && told == Told::ToReview && !result.suspicious();
        if !residue_unread {
            write!(err, "{text}")?;
        }
        break 'judged if told == Told::NotVerified { 2 } else { 0 };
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
    if let Some(operation) = &operation {
        record_outcome(&records, &stores, &root, operation, status, now);
    }
    Ok(status)
}

pub(super) fn operator_policy(parsed: &Parsed, environment: &Environment, working_folder: &Path, err: &mut dyn Write) -> io::Result<Option<Policy>> {
    let installed_with = recorded_hook_install(&hook_install_record(environment)).and_then(|install| install.config).map(PathBuf::from);
    let resolution = resolve(&PolicyRequest {
        named_config: parsed.path("config"),
        installed_with: installed_with.as_deref(),
        working_folder,
        acts_on: "the current repository",
        switches: Switches::default(),
    });
    for notice in &resolution.notices {
        writeln!(err, "{notice}")?;
    }
    Ok(resolution.policy)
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

fn cut_short(judged: &Judgement) -> bool {
    judged.coverage().gaps.iter().any(|gap| gap.kind == GapKind::OutOfTime)
}

fn infected(judged: &Judgement) -> bool {
    ScanResult::from(judged).infected()
}
