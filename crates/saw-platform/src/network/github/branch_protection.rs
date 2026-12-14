//! Reads what GitHub enforces on a branch: its classic branch protection and the active rules of
//! every ruleset that applies to it, as main does.

use saw_utils::data_value::Value;

use super::{quoted_path, read_json, Fetch};

const RULES_PER_PAGE: usize = 100;
const MOST_RULE_PAGES: usize = 10;

/// Read a branch's classic branch protection. Takes the fetch, the owner, the repository, the
/// branch and the token. Returns the settings, or none. A branch with no protection reads as none,
/// like a failed read.
pub fn read_classic(fetch: Fetch<'_>, owner: &str, repo: &str, branch: &str, token: Option<&str>) -> Option<Value> {
    read_json(fetch, &format!("/repos/{owner}/{repo}/branches/{}/protection", quoted_path(branch)), token)
}

/// Read every active rule that applies to a branch, page by page. Takes the fetch, the owner, the
/// repository, the branch and the token. Returns the rules, or none when they could not all be read.
pub fn read_rules(fetch: Fetch<'_>, owner: &str, repo: &str, branch: &str, token: Option<&str>) -> Option<Value> {
    let path = format!("/repos/{owner}/{repo}/rules/branches/{}", quoted_path(branch));
    let mut rules = Vec::new();
    for page in 1..=MOST_RULE_PAGES {
        let read = read_json(fetch, &format!("{path}?per_page={RULES_PER_PAGE}&page={page}"), token)?;
        let items: Vec<Value> = read.as_list()?.iter().collect();
        let last = items.len() < RULES_PER_PAGE;
        rules.extend(items);
        if last {
            return Some(Value::list(rules));
        }
    }
    None
}
