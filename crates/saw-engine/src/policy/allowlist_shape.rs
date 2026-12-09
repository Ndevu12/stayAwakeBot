//! Checks that a config's allowlist is one saw can apply, for every command alike.

use saw_model::object_id::full_object_id;
use saw_utils::data_value::Value;

/// What a config's allowlist must be, as main says it.
pub const ALLOWLIST_SHAPE: &str = "config `allowlist` must be a list of {signature, path_glob} or {signature, commit} mappings, each commit named by its full id.";

/// Tell whether a config's allowlist can be applied. Takes the allowlist, None when the config
/// names none. Returns true for a list of rules saw applies.
pub(super) fn applicable(allowlist: Option<&Value>) -> bool {
    match allowlist.filter(|rules| rules.is_truthy()) {
        None => true,
        Some(rules) => rules.as_list().is_some_and(|rules| rules.iter().all(|rule| rule_applicable(&rule))),
    }
}

fn rule_applicable(rule: &Value) -> bool {
    if rule.as_map().is_none() {
        return false;
    }
    match rule.get("commit") {
        None => true,
        Some(commit) => rule.get("path_glob").is_none() && commit.as_text().and_then(full_object_id).is_some(),
    }
}
