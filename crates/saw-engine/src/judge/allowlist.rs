//! Applies the operator's allowlist: a rule accepts a finding by its signature, and by each path
//! pattern, commit and evidence the rule gives.

use saw_detect::matchers::base::path_matches;
use saw_model::finding::Finding;
use saw_model::object_id::full_object_id;
use saw_utils::data_value::Value;

const RULE_KEYS: [&str; 4] = ["signature", "path_glob", "commit", "evidence"];

/// Tell whether an allowlist rule accepts a finding. Takes the finding and the rules. Returns the
/// answer.
pub(super) fn allowed(finding: &Finding, allowlist: &[Value]) -> bool {
    allowlist.iter().any(|rule| accepts(rule, finding))
}

/// Write one note for each allowlist rule with an unknown key. Takes the rules. Returns the notes.
pub fn unread_rule_notes(allowlist: &[Value]) -> Vec<String> {
    allowlist
        .iter()
        .filter(|rule| rule.as_map().is_some() && !unknown_keys(rule).is_empty())
        .map(|rule| {
            let named = rule.get("signature").map_or_else(|| "no signature".to_string(), |signature| signature.display_text());
            format!(
                "An allowlist rule for {named} has an unknown key ({}) and accepts nothing. Correct the rule in your saw config.",
                unknown_keys(rule).join(", ")
            )
        })
        .collect()
}

fn accepts(rule: &Value, finding: &Finding) -> bool {
    if rule.as_map().is_none() || !unknown_keys(rule).is_empty() {
        return false;
    }
    let names_the_signature = rule.get("signature").is_some_and(|signature| signature.is_truthy() && signature.as_text() == Some(finding.signature_id.as_str()));
    if !names_the_signature {
        return false;
    }
    if let Some(glob) = rule.get("path_glob").filter(Value::is_truthy)
        && !glob.to_surrogate_text().is_some_and(|glob| path_matches(&finding.path, glob.view()))
    {
        return false;
    }
    if let Some(commit) = rule.get("commit")
        && !same_commit(&commit, finding.commit_sha.as_deref())
    {
        return false;
    }
    match rule.get("evidence") {
        None => true,
        Some(Value::Null) => finding.evidence.is_none(),
        Some(evidence) => finding.evidence.as_ref().is_some_and(|held| evidence.to_surrogate_text().is_some_and(|rule| rule.view().points().eq(held.view().points()))),
    }
}

fn unknown_keys(rule: &Value) -> Vec<String> {
    let mut unknown: Vec<String> = rule
        .as_map()
        .map(|entries| entries.iter().filter(|(key, _)| !key.as_text().is_some_and(|key| RULE_KEYS.contains(&key))).map(|(key, _)| key.display_text()).collect())
        .unwrap_or_default();
    unknown.sort();
    unknown
}

fn same_commit(named: &Value, found: Option<&str>) -> bool {
    let named = named.as_text().and_then(full_object_id);
    named.is_some() && named == found.and_then(full_object_id)
}
