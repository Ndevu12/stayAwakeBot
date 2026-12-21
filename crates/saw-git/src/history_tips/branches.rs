//! The branches a history rewrite reads and moves: each local head and each fetched origin branch.

use super::refs::refs_in;
use crate::calls::REV_PARSE_QUIETLY;
use crate::own_view::OwnView;

pub const LOCAL_REF: &str = "refs/heads/";
pub const ORIGIN_REF: &str = "refs/remotes/origin/";
const NO_LOCAL_TIP: &str = "0000000000000000000000000000000000000000";

/// Name the branch a ref stands for, empty for a ref that is no such branch.
pub fn branch_name_of(name: &str) -> &str {
    if let Some(short) = name.strip_prefix(LOCAL_REF) {
        return short;
    }
    let short = name.strip_prefix(ORIGIN_REF).unwrap_or_default();
    if matches!(short, "HEAD" | "notes") || short.starts_with("notes/") || short.starts_with("replace/") { "" } else { short }
}

/// List each local head and fetched origin branch as (branch, ref, commit), sorted, keeping both where a name has one of each.
pub fn listed_branch_refs(view: &OwnView) -> Option<Vec<(String, String, String)>> {
    let tips = refs_in(view, &[LOCAL_REF, ORIGIN_REF], None, None)?;
    let mut listed: Vec<(String, String, String)> =
        tips.into_iter().map(|(name, tip)| (branch_name_of(&name).to_string(), name, tip)).filter(|(branch, _, _)| !branch.is_empty()).collect();
    listed.sort();
    Some(listed)
}

/// Find every branch that still reaches a commit, with its tip and its local tip or zeros.
/// A local head wins the tip.
pub fn branches_carrying(view: &OwnView, commit: &str) -> Option<Vec<(String, String, String)>> {
    let full = view.answer(REV_PARSE_QUIETLY.with(&[commit]))?;
    let full = full.trim();
    let full = if full.is_empty() { commit } else { full };
    let mut found: Vec<(String, String)> = Vec::new();
    let mut local_tips: Vec<(String, String)> = Vec::new();
    for scope in [ORIGIN_REF, LOCAL_REF] {
        for (reference, tip) in refs_in(view, &[scope], None, Some(full))? {
            let name = branch_name_of(&reference);
            if name.is_empty() {
                continue;
            }
            if reference.starts_with(LOCAL_REF) {
                local_tips.push((name.to_string(), tip.clone()));
            }
            match found.iter_mut().find(|(seen, _)| seen == name) {
                Some(known) => known.1 = tip,
                None => found.push((name.to_string(), tip)),
            }
        }
    }
    let local_tip = |name: &str| local_tips.iter().find(|(seen, _)| seen == name).map_or(NO_LOCAL_TIP.to_string(), |(_, tip)| tip.clone());
    Some(found.into_iter().map(|(name, tip)| (name.clone(), tip, local_tip(&name))).collect())
}
