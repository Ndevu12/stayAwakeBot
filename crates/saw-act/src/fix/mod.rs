//! What one `saw fix` run established for one repository and the pieces that act on it: its verdict, the lines and record it renders to, what the history still stores, the branch it commits to and the arrival record it keeps.

pub mod arrival_decisions;
pub mod arrival_record;
mod arrivals_beside;
mod arrivals_for_fix;
mod base_history;
pub mod branches;
mod build;
mod build_parts;
mod checkout_grade;
mod dependency_chooser;
mod discarded;
mod engine_reads;
mod evil_merge;
mod fix_checkout;
mod held;
mod opened;
mod prepare;
mod recovery;
mod record_files;
mod remediation_record;
mod verdict;
mod verdict_lines;

pub use build::{FixParts, act_on};
pub use opened::{OpenedFix, open_fix};
pub use dependency_chooser::{AskToTakeOut, DependencyChooser};
pub use discarded::{DiscardedBranches, discard_fix_branches};
pub use build_parts::{Applied, BuiltFix, CheckoutSeen, Stopped};
pub use engine_reads::{EngineReads, FolderScan, SettingsParts, signature_parts};
pub use fix_checkout::{default_branch, ref_exists};
pub use prepare::{Destination, ReviewText, prepared_verdict};
pub use arrivals_for_fix::{ArrivalAnswers, confirmed_versions, delivered_holds, settled_arrivals};
pub use checkout_grade::checkout_of;
pub use held::{ExactVersions, StoredJudge, history_holds, versions_held};
pub use remediation_record::remediation_record;
pub use verdict::{Arrivals, BaseFix, BaseState, Checkout, CheckoutDetail, FixVerdict, History, HistoryHold, HoldPlace, Remedy, TakenOut};
pub use verdict_lines::{KEPT_PACKAGES_SHOWN, checkout_clauses, checkout_sentence, render_fix_verdict};
