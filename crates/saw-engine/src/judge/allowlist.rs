//! Applies the operator's allowlist: a rule accepts a finding by its signature, and by each path
//! pattern, commit and evidence the rule gives. A `reason` accepts nothing by itself.

use saw_detect::matchers::base::path_matches;
use saw_model::documents::scan::AllowlistRule;
use saw_model::finding::Finding;
use saw_model::object_id::full_object_id;
use saw_model::scan_report::ScanResult;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;

const RULE_KEYS: [&str; 5] = ["signature", "path_glob", "commit", "evidence", "reason"];

/// Find the allowlist rules that accept a finding: the place of each in the list, and the first reason one gives.
pub(super) fn accepting(finding: &Finding, allowlist: &[Value]) -> (Vec<usize>, Option<String>) {
    let rules: Vec<(usize, &Value)> = allowlist.iter().enumerate().filter(|(_, rule)| accepts(rule, finding)).collect();
    let reason = rules.iter().find_map(|(_, rule)| given(rule, "reason"));
    (rules.into_iter().map(|(place, _)| place).collect(), reason)
}

/// Tell whether an allowlist rule names a place in the repository that a path is in.
pub fn names_the_place(allowlist: &[Value], path: &SurrogateText) -> bool {
    allowlist.iter().filter(|rule| rule.as_map().is_some() && unknown_keys(rule).is_empty()).any(|rule| lies_where_named(rule, path) == Some(true))
}

/// Tell whether a path is where a rule's pattern says, None for a rule with no pattern.
fn lies_where_named(rule: &Value, path: &SurrogateText) -> Option<bool> {
    let glob = rule.get("path_glob").filter(Value::is_truthy)?;
    Some(glob.to_surrogate_text().is_some_and(|glob| path_matches(path, glob.view())))
}

/// List the allowlist rules that accepted nothing in any of some results, leaving out each one with an unknown key.
pub fn unused_rules(allowlist: &[Value], results: &[ScanResult]) -> Vec<AllowlistRule> {
    let used = |place: usize| results.iter().flat_map(|result| &result.accepted).any(|accepted| accepted.rules.contains(&place));
    let unused = allowlist.iter().enumerate().filter(|(place, rule)| rule.as_map().is_some() && unknown_keys(rule).is_empty() && !used(*place));
    unused.map(|(_, rule)| described(rule)).collect()
}

fn described(rule: &Value) -> AllowlistRule {
    AllowlistRule {
        signature: given(rule, "signature").unwrap_or_default(),
        path_glob: given(rule, "path_glob"),
        commit: given(rule, "commit"),
        evidence: given(rule, "evidence"),
        reason: given(rule, "reason"),
    }
}

/// Give the text a rule holds under a key, None for nothing.
fn given(rule: &Value, key: &str) -> Option<String> {
    rule.get(key).filter(Value::is_truthy).map(|value| value.display_text())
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
    if lies_where_named(rule, &finding.path) == Some(false) {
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
