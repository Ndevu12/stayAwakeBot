//! Rewrites history for the operator: commits rebuilt without what they should not hold, and the
//! branches and checkouts moved onto them.

pub mod amend;
pub mod capture;
pub mod checkouts;
pub mod commit_signing;
pub mod rebuild;
pub mod replacement;
pub mod signing_decision;
