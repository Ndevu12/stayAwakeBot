//! The step of `saw harden` still to be rebuilt, answering like a step that did nothing: saw's git
//! hooks, whose `saw hook install` is not rebuilt yet.

use saw_model::harden::HooksSettled;

/// Leave saw's git hooks as they are, which the run reports as clones left unscanned.
pub fn settle_hooks() -> Option<HooksSettled> {
    None
}

/// Report nothing about saw's git hooks beyond their not being settled.
pub fn hooks_altered() -> bool {
    false
}

/// Report nothing about the saw saw's git hooks call beyond their not being settled.
pub fn hooks_run_saw() -> bool {
    true
}
