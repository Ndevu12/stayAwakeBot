//! Keeps that a hook's check of one run of git ran out of time, apart from the outcome of a complete check.

use std::path::Path;

use saw_platform::sandbox::stores::Stores;

use super::{keep_check, kept_check, text};
use crate::records::Records;

const RAN_OUT_OF_TIME: &str = "ran out of time";

/// Tell whether a check of the same run of git in a repository ran out of time moments ago, no when the
/// record cannot be read. `run` is the text `one_run_of` gives.
pub fn ran_out_of_time_already(records: &Records, stores: &Stores, root: &Path, run: &str, now: f64) -> bool {
    kept_check(records, stores, root, run, now).is_some_and(|outcome| outcome.as_text() == Some(RAN_OUT_OF_TIME))
}

/// Keep that a check of a run of git in a repository ran out of time.
pub fn remember_ran_out_of_time(records: &Records, stores: &Stores, root: &Path, run: &str, now: f64) {
    keep_check(records, stores, root, run, text(RAN_OUT_OF_TIME), now);
}
