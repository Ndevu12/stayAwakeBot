//! The parts the dependency matchers share.
//!
//! The installed-package reading follows POSIX path rules, as main does on Unix; Windows path rules
//! are not ported yet, so it is built on Unix only.

#[cfg(unix)]
pub mod installed;
