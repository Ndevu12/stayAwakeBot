//! Judges the files of a submodule by the names tools open them by in the repositories around it.

use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;

use saw_engine::ledger::clean_trees::{TreesRecord, remember_not_clean};
use saw_engine::ledger::hook_operations::{git_command, seconds_now};
use saw_engine::planner::PlannedTarget;
use saw_engine::policy::coverage::Coverage;
use saw_engine::records::Records;
use saw_engine::scan::{ScanSession, names_tools_read_in};
use saw_git::blob_copies::superproject;
use saw_git::holds_a_file::{folder_or_its_repository_holds, repository_around};
use saw_git::repository_queries::RepositoryQueries;
use saw_model::scan_report::ScanResult;
use saw_platform::deadline::finished_before_deadline;
use saw_present::live_output::a_person_reads;

use super::kept_elsewhere::ArrivalToJudge;
use super::run_event::{NamedRepository, cut_short, folder_named, infected, unnamed_report};
use super::scan_policy::{HookPolicy, hook_policy};
use super::telling::Telling;

/// Tell whether the folder of a repository lies in another repository.
pub(super) fn lies_in_a_repository(root: &Path) -> bool {
    root.parent().and_then(repository_around).is_some()
}

/// Judge the files a repository holds by each name tools open them by in the repositories it is a submodule of, the nearest first, and say what they are.
/// Gives 0 for nothing to report, 1 infected or 2 not verified.
pub(super) fn judged_by_their_names_around(arrival: ArrivalToJudge<'_>, root: &Path, err: &mut dyn Write) -> io::Result<u8> {
    let (mut status, mut submodule) = (0, root.to_path_buf());
    while lies_in_a_repository(&submodule) {
        let Some(answer) = superproject(&RepositoryQueries::new(arrival.session.git(), None, &submodule)) else {
            let named = NamedRepository::new(root, &arrival.session.home());
            let report = named.report(arrival.needs.colour);
            write!(err, "{}", if arrival.session.deadline_passed() { report.not_fully_scanned() } else { report.did_not_finish() })?;
            return Ok(worse_of(status, 2));
        };
        let Some(around) = folder_named(&answer) else { break };
        status = worse_of(status, judged_in(arrival, &around, root, err)?);
        submodule = around;
    }
    Ok(status)
}

/// Give the status that says more is wrong: infected, then not verified, then nothing to report.
pub(super) fn worse_of(one: u8, other: u8) -> u8 {
    if one == 1 || other == 1 { 1 } else { one.max(other) }
}

/// Judge the files a folder of one repository holds by each name tools open them by there.
fn judged_in(arrival: ArrivalToJudge<'_>, around: &Path, folder: &Path, err: &mut dyn Write) -> io::Result<u8> {
    let ArrivalToJudge { session, policy, deadline, parsed, needs, .. } = arrival;
    let named = NamedRepository::new(around, &session.home());
    let report = named.report(needs.colour);
    let queries = RepositoryQueries::new(session.git(), None, around);
    let Some(mut names) = names_tools_read_in(&queries, around, folder) else {
        write!(err, "{}", if session.deadline_passed() { report.not_fully_scanned() } else { report.did_not_finish() })?;
        return Ok(2);
    };
    if names.is_empty() {
        return Ok(0);
    }
    let HookPolicy { policy: Some(policy_around), left_out } = hook_policy(parsed, needs.environment, &std::env::current_dir()?, &|file| folder_or_its_repository_holds(around, file), &mut io::sink())? else {
        write!(err, "{}", report.did_not_finish())?;
        return Ok(2);
    };
    if let (None, Some(left_out)) = (&policy.left_out, &left_out) {
        write!(err, "{}", left_out.said(&unnamed_report(needs)))?;
    }
    let excluded = Coverage::committed_left_out(policy_around.options());
    names.retain(|name| !name.ancestors().skip(1).filter_map(|above| above.file_name()?.to_str()).any(|above| excluded.contains(above)));
    if names.is_empty() {
        return Ok(0);
    }
    let judging = ScanSession::open(needs.environment.clone(), &policy_around, needs.now, deadline, Arc::clone(&needs.auditors))?;
    let target = PlannedTarget::named_files(around.to_path_buf(), names);
    let judged = finished_before_deadline(|| judging.local_run(&policy_around, false).judged(&target, &named.display.as_str().into()));
    let stores = session.stores();
    let records_folder = stores.records_folder();
    let records = Records::new(&records_folder, session.git());
    let forget_it_was_clean = || [TreesRecord::ScanCache, TreesRecord::SettingsScans].into_iter().for_each(|which| _ = remember_not_clean(&records, &stores, which, around));
    let Some(judged) = judged.filter(|judged| !cut_short(judged) || infected(judged)) else {
        forget_it_was_clean();
        write!(err, "{}", report.not_fully_scanned())?;
        return Ok(2);
    };
    let a_person_is_reading = a_person_reads(parsed.flag("force_stream"), needs.environment, needs.error_is_terminal);
    let command = git_command();
    let telling = Telling { report: &report, records: &records, stores: &stores, root: around, command: command.as_deref(), now: seconds_now(), a_person_is_reading, saw_fix_reaches_it: true };
    let told = telling.told(&ScanResult::from(&judged), err)?;
    if told.is_some() {
        forget_it_was_clean();
    }
    Ok(told.unwrap_or(0))
}
