//! The names of the branches `saw fix` commits to.

/// The branch `saw fix` commits to, and the start of each fix branch named for a base.
pub const FIX_BRANCH: &str = "security/auto-clean";

/// Tell whether a branch carries one of saw's fix names: a base's fix branch, a numbered sibling of
/// one, or the first fix branch, local or fetched from origin. Takes the branch's short name. Returns
/// the answer.
pub fn is_fix_branch(name: &str) -> bool {
    let branch = name.strip_prefix("origin/").unwrap_or(name);
    branch == FIX_BRANCH || branch.strip_prefix(FIX_BRANCH).and_then(|rest| rest.strip_prefix('-')).is_some_and(is_one_safe_segment)
}

/// Tell whether text is already one ref-safe segment, as saw names a base in a fix branch: letters,
/// digits, `.`, `_` and `-` only, not empty, no `..` or `--`, and neither starting nor ending
/// with `.`, `_` or `-`. Takes the text. Returns the answer.
fn is_one_safe_segment(text: &str) -> bool {
    let edge = |ch: char| matches!(ch, '.' | '_' | '-');
    !text.is_empty()
        && text.chars().all(|ch| ch.is_ascii_alphanumeric() || edge(ch))
        && !text.contains("..")
        && !text.contains("--")
        && !text.starts_with(edge)
        && !text.ends_with(edge)
}
