//! Withdraws each risky standing approval and turns each missing approval step back on, every write read back and recorded.

use std::collections::BTreeSet;
use std::path::Path;

use saw_model::agent_approvals::{AgentOutcome, AgentState, AgentsCorrected};
use saw_platform::files::path_text;
use saw_platform::sandbox::write::{replace, AtALink};
use saw_utils::data_value::Value;

use super::edits::{set_scalar, was_scalar, without};
use super::{AgentHere, AgentRules, Grants, PassStopped};
use crate::change_record::remember;
use crate::config_file::{mode_kept, read_exactly};

const APPROVAL_KEYS: &[&str] = &["approvalmode", "approval_policy", "approval_mode", "defaultmode"];
const SANDBOX_KEYS: &[&str] = &["sandbox_mode", "sandbox"];

/// Give the value of a setting that makes an agent ask again, or work in its sandbox.
fn safer_value(key: &str) -> Option<&'static str> {
    match key {
        "approvalmode" => Some("allowlist"),
        "approval_policy" | "approval_mode" => Some("on-request"),
        "defaultmode" => Some("default"),
        "sandbox_mode" | "sandbox" => Some("workspace-write"),
        _ => None,
    }
}

fn quoted(word: &str) -> String {
    super::edits::literal(&Value::Text(word.into())).unwrap_or_default()
}

/// Withdraw and turn back on what each agent's grants call for, one outcome per agent.
pub fn settle(rules: &dyn AgentRules, record: &Path) -> Result<AgentsCorrected, PassStopped> {
    let mut out = AgentsCorrected::default();
    for grants in rules.standings()? {
        let (state, detail) = correct_one(rules, &grants, record)?;
        let agent = grants.agent;
        out.outcomes.push(AgentOutcome { name: agent.name, path: agent.config, state, detail });
    }
    Ok(out)
}

fn correct_one(rules: &dyn AgentRules, grants: &Grants, record: &Path) -> Result<(AgentState, String), PassStopped> {
    let agent = &grants.agent;
    let not_written = |detail: &str| Ok((AgentState::NotWritten, detail.to_string()));
    let Some(before) = read_exactly(&agent.config) else { return not_written("its configuration could not be read") };
    let mut gone = Vec::new();
    for rule in &grants.approved {
        if rules.withdraws(rule)? {
            gone.push(rule.clone());
        }
    }
    let mut wanted: Vec<&str> = if grants.asks_nothing { APPROVAL_KEYS.to_vec() } else { Vec::new() };
    if grants.unsandboxed && grants.asks_nothing {
        wanted.extend(SANDBOX_KEYS);
    }
    let mut set_to: Vec<(&str, &str)> = Vec::new();
    for key in wanted {
        if let Some(safer) = safer_value(key)
            && set_scalar(&before, key, &quoted(safer))?.is_some()
        {
            set_to.push((key, safer));
        }
    }
    if gone.is_empty() && set_to.is_empty() {
        return Ok((AgentState::AlreadySafe, String::new()));
    }
    let Some(text) = edited(&before, &gone, &set_to)? else { return not_written("the change could not be confirmed") };
    if !still_holds(rules, agent, &before, &text, &gone, &set_to) {
        return not_written("the change could not be confirmed");
    }
    if read_exactly(&agent.config).as_deref() != Some(before.as_str()) {
        return not_written("its configuration changed while this was reading it");
    }
    if replace(&agent.config, text.as_bytes(), mode_kept(&agent.config), AtALink::Refuse).is_err() {
        return not_written("the change could not be written");
    }
    let mut keys = Vec::new();
    for (key, _) in &set_to {
        keys.push((Value::Text((*key).into()), was_scalar(&before, key)?.map_or(Value::Null, Value::Text)));
    }
    let entry = Value::map(vec![
        (Value::Text("path".into()), Value::text(path_text(&agent.config))),
        (Value::Text("kind".into()), Value::Text(agent.format.name().into())),
        (Value::Text("rules".into()), Value::list(gone.iter().map(|rule| Value::Text(rule.clone())).collect())),
        (Value::Text("keys".into()), Value::map(keys)),
    ]);
    remember(record, vec![entry])?;
    let mut detail = gone;
    let mut set_keys: Vec<&str> = set_to.iter().map(|(key, _)| *key).collect();
    set_keys.sort_unstable();
    detail.extend(set_keys.into_iter().map(String::from));
    Ok((AgentState::Withdrawn, detail.join(", ")))
}

/// Apply each withdrawal, then each setting, to a copy of the text, none when one cannot be made.
fn edited(before: &str, gone: &[String], set_to: &[(&str, &str)]) -> Result<Option<String>, PassStopped> {
    let mut text = before.to_string();
    for rule in gone {
        let Some(stepped) = without(&text, rule)? else { return Ok(None) };
        text = stepped;
    }
    for (key, value) in set_to {
        let Some(stepped) = set_scalar(&text, key, &quoted(value))? else { return Ok(None) };
        text = stepped;
    }
    Ok(Some(text))
}

/// Tell whether the edited text lost exactly the withdrawn rules, gained none and holds each setting.
fn still_holds(rules: &dyn AgentRules, agent: &AgentHere, before: &str, after: &str, gone: &[String], set_to: &[(&str, &str)]) -> bool {
    let (Some(was), Some(now)) = (rules.approved_in(agent, before), rules.approved_in(agent, after)) else { return false };
    let (was, now): (BTreeSet<&String>, BTreeSet<&String>) = (was.iter().collect(), now.iter().collect());
    if was.difference(&now).copied().collect::<BTreeSet<_>>() != gone.iter().collect::<BTreeSet<_>>() || now.difference(&was).next().is_some() {
        return false;
    }
    set_to.iter().all(|(key, value)| {
        rules.values_of(agent, after, key).is_some_and(|held| held.iter().any(|held| held.to_lowercase() == value.to_lowercase()))
    })
}
