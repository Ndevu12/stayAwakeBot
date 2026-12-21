//! What one `saw fix` run established for one repository and the pieces that act on it: its verdict, the lines and record it renders to, what the history still stores, the branch it commits to and the arrival record it keeps.

pub mod arrival_decisions;
pub mod arrival_record;
mod arrivals_for_fix;
pub mod branches;
mod checkout_grade;
mod held;
mod record_files;
mod remediation_record;
mod verdict;
mod verdict_lines;

pub use arrivals_for_fix::{ArrivalAnswers, confirmed_versions, delivered_holds, settled_arrivals};
pub use checkout_grade::checkout_of;
pub use held::{ExactVersions, StoredJudge, history_holds, versions_held};
pub use remediation_record::remediation_record;
pub use verdict::{Arrivals, BaseFix, BaseState, Checkout, CheckoutDetail, FixVerdict, History, HistoryHold, HoldPlace, Remedy, TakenOut};
pub use verdict_lines::{KEPT_PACKAGES_SHOWN, checkout_clauses, checkout_sentence, render_fix_verdict};
