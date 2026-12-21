//! Removes an installed dependency tree, its generated outputs and its lockfiles from a checkout.

mod confirmed;
mod kept;
mod removal;
mod report;

pub use confirmed::{
    lockfile_stays, lockfiles_under, remove_confirmed, remove_installed, remove_lockfiles_of,
};
pub use kept::{holds_a_kept_path, kept_by_operator, kept_paths, unmatched_keep};
pub use removal::{build_output_dirs, derived_paths, remove_derived, remove_generated};
pub use report::Report;
