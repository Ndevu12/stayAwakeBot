//! What one `saw fix` run established for one repository: its verdict, the lines and record it renders to, what the history still stores, and the files added beside a payload.

mod arrivals_for_fix;
mod checkout_grade;
mod held;
mod remediation_record;
mod verdict;
mod verdict_lines;

pub use arrivals_for_fix::{ArrivalAnswers, confirmed_versions, delivered_holds, settled_arrivals};
pub use checkout_grade::checkout_of;
pub use held::{ExactVersions, StoredJudge, history_holds, versions_held};
pub use remediation_record::remediation_record;
pub use verdict::{Arrivals, BaseFix, BaseState, Checkout, CheckoutDetail, FixVerdict, History, HistoryHold, HoldPlace, Remedy, TakenOut};
pub use verdict_lines::{KEPT_PACKAGES_SHOWN, checkout_clauses, checkout_sentence, render_fix_verdict};
