//! Marks what `saw watch` had found before a `saw harden` run as dealt with, once the run ended the
//! live code it found.

use std::path::Path;

use saw_domains::host::watch_on_this_machine::settled;
use saw_platform::watch::acknowledgement::{acknowledge, acknowledgement_path, counted_so_far, load_acknowledgement, Counted};
use saw_platform::watch::record::{load, owned_by_another_account, record_path};
use saw_present::harden::{CAME_BACK_DURING, NOT_ACKNOWLEDGED, SETTLE_WITHOUT_SUDO};
use saw_utils::data_value::Value;

/// Read what the watcher, sharing the given folder, had counted before this run, none where its
/// record names no record.
pub fn watcher_counted(shared: &Path) -> Option<Counted> {
    counted_so_far(&load(&record_path(shared)))
}

/// Mark what the watcher had counted when the run started as dealt with, giving the line to print.
pub fn acknowledge_the_watcher(counted: Option<&Counted>, shared: &Path) -> Option<&'static str> {
    let counted = counted?;
    let (record, acknowledgement) = (record_path(shared), acknowledgement_path(shared));
    if owned_by_another_account(&record) {
        return still_open(&load(&record)).then_some(SETTLE_WITHOUT_SUDO);
    }
    if !acknowledge(counted, &acknowledgement) {
        return Some(NOT_ACKNOWLEDGED);
    }
    still_open(&settled(&load(&record), load_acknowledgement(&acknowledgement).as_ref())).then_some(CAME_BACK_DURING)
}

/// Tell whether a watcher's record still holds code that came back or could not be stopped.
fn still_open(record: &Value) -> bool {
    record.get("unacknowledged").is_some() || record.get("not_stopped").is_some()
}
