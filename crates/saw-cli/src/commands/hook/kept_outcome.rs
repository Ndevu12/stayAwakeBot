//! Gives a hook what saw's other hook for the same git operation ended with, and keeps what it ended with itself.

use std::path::Path;

use saw_engine::ledger::hook_operations::{one_run_of, outcome_already_found, ran_out_of_time_already, record_outcome, remember_ran_out_of_time, seconds_now};
use saw_engine::records::Records;
use saw_engine::scan::ScanSession;
use saw_platform::deadline::Deadline;
use saw_platform::sandbox::stores::Stores;

/// The most seconds git may take, once a check has ended, to say whether its outcome can be kept.
pub(super) const SECONDS_TO_KEEP_AN_OUTCOME: f64 = 5.0;

/// Give the status saw's other hook ended with moments ago for the same git operation, 2 for a check that ran out of time.
pub(super) fn already_judged(records: &Records<'_>, stores: &Stores<'_>, root: &Path, operation: &str, now: f64) -> Option<u8> {
    let ran_out = || one_run_of(operation).is_some_and(|run| ran_out_of_time_already(records, stores, root, &run, now));
    outcome_already_found(records, stores, root, operation, now).or_else(|| ran_out().then_some(2))
}

/// Keep the status a check of a git operation ended with: 1, 0 for one that ended within its time limit, and 2 for
/// one that ran out of time.
pub(super) fn keep_outcome(session: &ScanSession, root: &Path, operation: Option<&str>, status: u8) {
    let Some(operation) = operation else { return };
    let git = session.git().clone().until(Deadline::after_seconds(SECONDS_TO_KEEP_AN_OUTCOME));
    let (stores, now) = (session.stores(), seconds_now());
    let records_folder = stores.records_folder();
    let records = Records::new(&records_folder, &git);
    match (status, session.deadline_passed()) {
        (1, _) | (0, false) => record_outcome(&records, &stores, root, operation, status, now),
        (2, true) => {
            if let Some(run) = one_run_of(operation) {
                remember_ran_out_of_time(&records, &stores, root, &run, now);
            }
        }
        _ => {}
    }
}
