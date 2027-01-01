//! Runs `saw fix`, `saw fix amend` and `saw discard` over the operator's repositories, one outcome each, and closes the run.

mod amend;
mod discard;
mod engine;
mod fix_local;
mod outcome;
mod services;
mod sweep;
mod targets;

pub use amend::{AmendServices, amend_local, amend_remote_refusal};
pub use discard::discard_local;
pub use engine::{ScanJudge, judged, settings_matcher};
pub use fix_local::fix_local;
pub use outcome::{FixOutcome, FixStatus, Grade, amend_outcome, amend_tag, fix_status, fix_tag, fix_tally, graded_fix, review, safe};
pub use services::{AmendResult, FixOnWorkers, FixServices, FixVerdict, FixWorkers, Progress, ShownNothing, SweepShown};
pub use sweep::{SweepItems, run_fix_sweep, run_fix_sweep_on_workers};
pub use targets::{bases_for, board_detail, item_label, local_patterns, named_but_absent, shown_from_home};
