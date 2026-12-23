//! Reads what GitHub enforces on a branch: its classic branch protection and the active rules of
//! every ruleset that applies to it, as main does.

use saw_utils::data_value::Value;

use super::{quoted_path, read, Fetch, ReadCause, ReadFailure};

const RULES_PER_PAGE: usize = 100;
const MOST_RULE_PAGES: usize = 10;

/// What GitHub says of a setting the repository's plan does not have.
const NOT_IN_THE_PLAN: &str = "Upgrade to GitHub";
/// What GitHub says of a setting it hides from the sign-in.
const HIDDEN: &str = "Not Found";

/// Give none for a setting a branch does not have, or its repository's plan does not offer.
fn none_when_absent(read: Result<Value, ReadFailure>) -> Result<Option<Value>, ReadFailure> {
    match read {
        Ok(settings) => Ok(Some(settings)),
        Err(failure) if failure.cause == ReadCause::NotFound && failure.message().as_deref() == Some(HIDDEN) => Err(ReadFailure { cause: ReadCause::Forbidden, ..failure }),
        Err(failure) if failure.cause == ReadCause::NotFound || failure.detail.contains(NOT_IN_THE_PLAN) => Ok(None),
        Err(failure) => Err(failure),
    }
}

/// Read a branch's classic branch protection, none for a branch without it.
pub fn read_classic(fetch: Fetch<'_>, owner: &str, repo: &str, branch: &str, token: Option<&str>) -> Result<Option<Value>, ReadFailure> {
    let settings = none_when_absent(read(fetch, &format!("/repos/{owner}/{repo}/branches/{}/protection", quoted_path(branch)), token))?;
    match settings {
        Some(settings) if settings.as_map().is_none() => Err(ReadFailure::new(ReadCause::HttpError, "GitHub did not return the branch's protection")),
        settings => Ok(settings),
    }
}

/// Read every active rule that applies to a branch, page by page, none where no rules can apply.
pub fn read_rules(fetch: Fetch<'_>, owner: &str, repo: &str, branch: &str, token: Option<&str>) -> Result<Option<Value>, ReadFailure> {
    let unusable = |detail: &str| ReadFailure::new(ReadCause::HttpError, detail);
    let path = format!("/repos/{owner}/{repo}/rules/branches/{}", quoted_path(branch));
    let mut rules = Vec::new();
    for page in 1..=MOST_RULE_PAGES {
        let Some(read) = none_when_absent(read(fetch, &format!("{path}?per_page={RULES_PER_PAGE}&page={page}"), token))? else { return Ok(None) };
        let items: Vec<Value> = read.as_list().ok_or_else(|| unusable("GitHub did not return a list of rules"))?.iter().collect();
        let last = items.len() < RULES_PER_PAGE;
        rules.extend(items);
        if last {
            return Ok(Some(Value::list(rules)));
        }
    }
    Err(unusable("the branch has too many rules"))
}
