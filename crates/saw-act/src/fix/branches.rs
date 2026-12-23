//! Which branch a fix is committed to: one name per base.

use saw_git::naming::{SEGMENT_FALLBACK, choose_branch, passed_over, ref_safe_segment};
use saw_model::fix_branch::{BASE_NAME_LIMIT, FIX_BRANCH};

/// Name the fix branch for a base, joined by `-`.
pub fn fix_branch_for(base: &str) -> String {
    format!("{FIX_BRANCH}-{}", ref_safe_segment(base, BASE_NAME_LIMIT, SEGMENT_FALLBACK))
}

/// Pick the fix branch for a base that is free to push.
pub fn choose_fix_branch(
    base: &str,
    exists: &mut dyn FnMut(&str) -> bool,
    fast_forwardable: &mut dyn FnMut(&str) -> bool,
    limit: usize,
) -> String {
    choose_branch(&fix_branch_for(base), exists, fast_forwardable, limit)
}

/// Name the fix branches for a base that were passed over to reach the one chosen.
pub fn passed_over_fix_branches(base: &str, chosen: &str, limit: usize) -> Vec<String> {
    passed_over(&fix_branch_for(base), chosen, limit)
}
