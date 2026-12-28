//! Clears what a scan confirms from the checkout the operator is standing in, and says what was left.

mod behind_links;
mod checkout;
mod clean;
mod index_state;
mod inputs;
mod result;
mod scope;
mod staged_links;
mod stored_content;

pub use behind_links::InfectedBehindLinks;
pub use checkout::clean_checkout;
pub use inputs::{CheckoutChoices, CheckoutRead, CheckoutScan, ChooseDependencies, LiveCheckout};
pub use clean::clean;
pub use saw_git::working_tree::listed_entries::{Entries, Entry};
pub use index_state::{index_payloads, removed_committed_payloads, still_staged, tracked_as_committed, unstage_confirmed};
pub use result::{CheckoutResult, LiveResult};
pub use scope::{digests, kept_within, skipped_within, unread};
pub use stored_content::StoredContent;
