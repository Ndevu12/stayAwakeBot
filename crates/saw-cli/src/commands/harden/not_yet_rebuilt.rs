//! The steps of `saw harden` still to be rebuilt, each answering like a step that did nothing:
//! stopping live code, saw's git hooks, the `saw watch` schedule and the watcher's acknowledgement.

use saw_model::harden::{Asking, HooksSettled, LiveCodeEnding, LiveCodeStop, WatchSettled, WatchTakenBack};
use saw_platform::sandbox::stores::Stores;

/// Leave the live code found running and unidentified, which the run reports as still running.
pub fn stop_live_code() -> LiveCodeStop {
    LiveCodeStop::Ended(LiveCodeEnding {
        finished: false,
        matched: false,
        survived: false,
        frozen_left: false,
        refused: false,
        cannot_reach_the_machines_root: false,
        asking: Asking::Other,
        left_unidentified: true,
        quiet: true,
    })
}

/// Leave saw's git hooks as they are, which the run reports as clones left unscanned.
pub fn settle_hooks() -> Option<HooksSettled> {
    None
}

/// Report nothing about saw's git hooks beyond their not being settled.
pub fn hooks_altered() -> bool {
    false
}

/// Report nothing about the saw saw's git hooks call beyond their not being settled.
pub fn hooks_run_saw() -> bool {
    true
}

/// Leave the `saw watch` schedule in place, and say nothing of it here.
pub fn settle_watch() -> Option<WatchSettled> {
    None
}

/// Leave the `saw watch` schedule in place: nothing to remove where saw's item is missing, and left
/// in place where it is present or cannot be read.
pub fn take_watch_back(stores: &Stores) -> Option<WatchTakenBack> {
    match std::fs::symlink_metadata(stores.watch_schedule()) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(WatchTakenBack::NothingToRemove),
        _ => Some(WatchTakenBack::Left),
    }
}

/// Mark nothing the watcher found as dealt with after a run that ended the live code it found, and
/// print nothing about it.
pub fn acknowledge_the_watcher() -> Option<&'static str> {
    None
}
