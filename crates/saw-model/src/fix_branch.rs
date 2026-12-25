//! The names of the branches `saw fix` commits to.

/// The branch `saw fix` commits to, and the start of each fix branch named for a base.
pub const FIX_BRANCH: &str = "security/auto-clean";

/// The most characters of a base's name a fix branch carries.
pub const BASE_NAME_LIMIT: usize = 60;

/// Tell whether a branch carries one of saw's fix names, local or fetched from origin.
pub fn is_fix_branch(name: &str) -> bool {
    names_a_fix_branch(name.strip_prefix("origin/").unwrap_or(name))
}

/// Tell whether a branch's own name is one of saw's: a base's fix branch, a numbered sibling of one, or the first
/// fix branch.
pub fn names_a_fix_branch(branch: &str) -> bool {
    branch == FIX_BRANCH || branch.strip_prefix(FIX_BRANCH).and_then(|rest| rest.strip_prefix('-')).is_some_and(names_a_base)
}

/// Give the name a fix branch's numbered sibling was numbered from, None when it carries no number.
pub fn without_its_number(branch: &str) -> Option<&str> {
    let (name, number) = branch.rsplit_once('-')?;
    (!number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())).then_some(name)
}

/// Tell whether text is a base's name as saw writes it in a fix branch, with a number or without.
fn names_a_base(text: &str) -> bool {
    is_one_safe_segment(text) || is_cut_short(text) || without_its_number(text).is_some_and(is_cut_short)
}

/// Tell whether text is a safe segment that was cut at the limit, where it may end in `.`, `_` or `-`.
fn is_cut_short(text: &str) -> bool {
    text.chars().count() == BASE_NAME_LIMIT && !text.contains("--") && !text.contains("..") && is_one_safe_segment(text.trim_end_matches(is_edge))
}

/// Tell whether text is already one ref-safe segment: letters, digits and single `.`, `_` and `-` inside it.
fn is_one_safe_segment(text: &str) -> bool {
    !text.is_empty()
        && text.chars().all(|ch| ch.is_ascii_alphanumeric() || is_edge(ch))
        && !text.contains("..")
        && !text.contains("--")
        && !text.starts_with(is_edge)
        && !text.ends_with(is_edge)
}

fn is_edge(ch: char) -> bool {
    matches!(ch, '.' | '_' | '-')
}
