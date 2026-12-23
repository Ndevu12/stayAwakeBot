//! Grades what GitHub enforces on a branch: its classic branch protection and the active rules of
//! every ruleset that applies to it.

use std::collections::BTreeSet;

use saw_platform::network::github::branch_protection::{read_classic, read_rules};
use saw_platform::network::github::{Fetch, ReadCause};
use saw_utils::data_value::Value;

/// What protects a branch, and the status checks it requires before a change lands.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BranchProtection {
    pub by_classic: bool,
    pub by_ruleset: bool,
    pub required_checks: BTreeSet<String>,
    /// Why part of the branch's settings could not be read, none when all were.
    pub unread: Option<ReadCause>,
}

impl BranchProtection {
    /// Tell whether anything protects the branch. Returns the answer.
    pub fn protected(&self) -> bool {
        self.by_classic || self.by_ruleset
    }

    /// Name what protects the branch, as `protected <this>` reads. Returns the words.
    pub fn held_by(&self) -> &'static str {
        match (self.by_classic, self.by_ruleset) {
            (true, true) => "by branch protection and a ruleset",
            (_, true) => "by a ruleset",
            _ => "by branch protection",
        }
    }

    /// Name the settings that hold the branch's required status checks. Returns the words.
    pub fn settings_named(&self) -> &'static str {
        match (self.by_classic, self.by_ruleset) {
            (true, true) => "its branch protection or the ruleset that protects it",
            (_, true) => "the ruleset that protects it",
            _ => "its branch protection",
        }
    }
}

/// A field GitHub's API describes to be a list holds something else.
struct Malformed;

fn listed(value: Option<Value>) -> Result<Vec<Value>, Malformed> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::List(items)) => Ok(items.iter().collect()),
        Some(_) => Err(Malformed),
    }
}

fn text_of(value: &Value) -> Option<String> {
    value.as_text_replacing_surrogates()
}

fn contexts_of_checks(checks: Vec<Value>) -> impl Iterator<Item = String> {
    checks.into_iter().filter(|check| check.as_map().is_some()).filter_map(|check| check.get("context").as_ref().and_then(text_of))
}

fn classic_checks(classic: &Value) -> Result<BTreeSet<String>, Malformed> {
    let required = match classic.get("required_status_checks") {
        None | Some(Value::Null) => return Ok(BTreeSet::new()),
        Some(required) if required.as_map().is_some() => required,
        Some(_) => return Err(Malformed),
    };
    let mut contexts: BTreeSet<String> = listed(required.get("contexts"))?.iter().filter_map(text_of).collect();
    contexts.extend(contexts_of_checks(listed(required.get("checks"))?));
    Ok(contexts)
}

fn ruleset_checks(rules: &[Value]) -> Result<BTreeSet<String>, Malformed> {
    let mut contexts = BTreeSet::new();
    for rule in rules {
        let parameters = rule.get("parameters").filter(|parameters| parameters.as_map().is_some());
        let Some(parameters) = parameters.filter(|_| rule.get("type").and_then(|kind| text_of(&kind)).as_deref() == Some("required_status_checks")) else { continue };
        contexts.extend(contexts_of_checks(listed(parameters.get("required_status_checks"))?));
    }
    Ok(contexts)
}

/// Grade a branch's protection. Takes its classic branch protection (none when it has none or it
/// could not be read) and the active rules that apply to it (none when they could not be read).
/// Either one read in a shape GitHub's API does not describe counts as unread. Returns what
/// protects it and the checks it requires.
pub fn from_settings(classic: Option<&Value>, rules: Option<&Value>) -> BranchProtection {
    let mut classic = classic.filter(|classic| classic.as_map().is_some());
    let mut checks = match classic.filter(|classic| classic.is_truthy()).map(classic_checks) {
        Some(Ok(found)) => found,
        Some(Err(Malformed)) => {
            classic = None;
            BTreeSet::new()
        }
        None => BTreeSet::new(),
    };
    let mut active: Vec<Value> = rules
        .and_then(Value::as_list)
        .map(|items| items.iter().filter(|rule| rule.as_map().is_some() && rule.get("type").is_some_and(|kind| kind.to_surrogate_text().is_some())).collect())
        .unwrap_or_default();
    match ruleset_checks(&active) {
        Ok(found) => checks.extend(found),
        Err(Malformed) => active.clear(),
    }
    BranchProtection { by_classic: classic.is_some(), by_ruleset: !active.is_empty(), required_checks: checks, unread: None }
}

/// Read and grade a branch's protection from GitHub, naming why a part of it could not be read.
pub fn read(fetch: Fetch<'_>, owner: &str, repo: &str, branch: &str, token: Option<&str>) -> BranchProtection {
    let classic = read_classic(fetch, owner, repo, branch, token);
    let rules = read_rules(fetch, owner, repo, branch, token);
    let unread = [&classic, &rules].into_iter().find_map(|read| read.as_ref().err().map(|failure| failure.cause));
    BranchProtection { unread, ..from_settings(classic.ok().flatten().as_ref(), rules.ok().flatten().as_ref()) }
}
