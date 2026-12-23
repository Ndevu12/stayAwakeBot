//! Reads what one commit of a GitHub repository holds past another.

use saw_utils::data_value::Value;

use super::{Fetch, read_json};

/// Name a repository's default branch, none when GitHub did not say.
pub fn default_branch(fetch: Fetch<'_>, slug: &str, token: Option<&str>) -> Option<String> {
    read_json(fetch, &format!("/repos/{slug}"), token)?.get("default_branch")?.as_text().map(str::to_string)
}

/// List the commits `head` reaches and `base` does not, none when GitHub did not give every one.
pub fn commits_past(fetch: Fetch<'_>, slug: &str, base: &str, head: &str, token: Option<&str>) -> Option<Vec<Value>> {
    let compared = read_json(fetch, &format!("/repos/{slug}/compare/{base}...{head}"), token)?;
    let commits: Vec<Value> = compared.get("commits")?.as_list()?.iter().collect();
    let Value::Integer(every) = compared.get("total_commits")? else { return None };
    (usize::try_from(every) == Ok(commits.len())).then_some(commits)
}
