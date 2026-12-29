//! Puts the `saw watch` schedule in place for `saw harden` and takes it back, through `saw watch`'s
//! own placing, in the terms `saw harden`'s report reads.

use std::io::ErrorKind;
use std::path::Path;

use saw_model::harden::{WatchSettled, WatchTakenBack};
use saw_platform::watch::schedule::{Placing, Settled, TakenBack};

/// Put `saw watch`'s item in place, or put back one that was changed or stopped.
pub fn settle_watch(placing: &Placing<'_>, home: &Path) -> WatchSettled {
    let (settled, replaced, changed) = match placing.settle(home) {
        Settled::Placed { .. } => (true, false, true),
        Settled::InPlace => (true, false, false),
        Settled::Replaced { .. } | Settled::StartsThisSaw { .. } => (true, true, true),
        Settled::Problem => return WatchSettled { settled: false, replaced: false, changed: false, problem: true },
    };
    WatchSettled { settled, replaced, changed, problem: false }
}

/// Take back the `saw watch` item saw placed, leaving in place anything else, and an item that
/// cannot be looked at, which is never counted as nothing to remove.
pub fn take_watch_back(placing: &Placing<'_>) -> WatchTakenBack {
    if std::fs::symlink_metadata(placing.item).is_err_and(|error| !matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)) {
        return WatchTakenBack::Left;
    }
    match placing.take_back() {
        TakenBack::Removed => WatchTakenBack::Removed,
        TakenBack::NothingToRemove => WatchTakenBack::NothingToRemove,
        TakenBack::LeftAlone(_) => WatchTakenBack::Left,
    }
}
