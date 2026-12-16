//! Grades one coding agent's configuration: what it may run without asking, and whether it asks at
//! all.

use std::sync::LazyLock;

use saw_utils::characters::lowercase_text;
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads_nested_at_most;
use saw_utils::patterns::{Pattern, PatternError};
use saw_utils::program_text::{split_lines, stripped};
use saw_utils::read_error::ReadErrorKind;

use super::{Agent, ConfigFormat};
use crate::host::outcome::CheckStopped;
use crate::host::risky_commands::named_in;

/// The approval and sandbox settings that mean an agent asks nothing.
const ASKS_NOTHING: &[&str] = &[
    "never", "none", "off", "false", "auto", "full-auto", "yolo", "danger-full-access", "bypasspermissions", "disabled",
];
const APPROVAL_KEYS: &[&str] = &["approvalmode", "approval_policy", "approval_mode", "defaultmode"];
const SANDBOX_KEYS: &[&str] = &["sandbox_mode", "sandbox"];
/// The allow rules that match any command.
const MATCHES_ANYTHING: &[&str] = &["*", "**", ":*", "bash", "bash(*)", "bash(*:*)", "all", ".*"];
/// The deepest nesting graded. Main walks a configuration with Python recursion, which stops near
/// here with a `RecursionError`.
const DEEPEST_NESTING: usize = 990;

static TOML_PAIR: LazyLock<Result<Pattern, PatternError>> =
    LazyLock::new(|| Pattern::new(r##"\s*([A-Za-z_][\w.]*)\s*=\s*"?([^"#]*)"?"##));

/// What one agent's configuration grants without asking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Standing {
    pub agent: Agent,
    pub approved: Vec<String>,
    pub asks_nothing: bool,
    pub unsandboxed: bool,
}

impl Standing {
    /// Name the risky commands this agent may run unasked, each once, in rule order. Returns them.
    pub fn risky(&self) -> Result<Vec<String>, CheckStopped> {
        let mut named: Vec<String> = Vec::new();
        for rule in &self.approved {
            for name in named_in(rule).map_err(pattern_stopped)? {
                if !named.contains(&name) {
                    named.push(name);
                }
            }
        }
        Ok(named)
    }

    /// Tell whether a standing rule matches any command. Returns the answer.
    pub fn approves_anything(&self) -> bool {
        self.approved.iter().any(|rule| matches_anything(rule))
    }
}

/// Tell whether a standing rule matches any command.
pub fn matches_anything(rule: &str) -> bool {
    MATCHES_ANYTHING.contains(&lowercase_text(stripped(rule)).as_str())
}

/// Name a pattern that could not answer by the stop it causes. Takes the error. Returns the stop.
pub fn pattern_stopped(error: PatternError) -> CheckStopped {
    CheckStopped { kind: "PatternError".to_string(), message: error.to_string() }
}

/// Visit every mapping entry and list item of a value, at any depth. Takes the value and the
/// visitor, which receives each entry's key and value. Returns nothing.
fn each_entry(data: &Value, visit: &mut dyn FnMut(&str, &Value)) {
    let mut pending = vec![data.clone()];
    while let Some(value) = pending.pop() {
        if let Some(entries) = value.as_map() {
            for (key, inner) in entries.iter() {
                visit(&lowercase_text(&key.display_text()), &inner);
                pending.push(inner);
            }
        } else if let Some(items) = value.as_list() {
            pending.extend(items.iter());
        }
    }
}

/// Collect every value any of some keys holds, at any depth, as lower-case text. Takes the value and
/// the keys. Returns the values.
pub fn values_under(data: &Value, keys: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    each_entry(data, &mut |key, value| {
        if keys.contains(&key) {
            let shown = value.as_map().map_or(value.clone(), |_| value.get("mode").unwrap_or_else(|| value.clone()));
            out.push(lowercase_text(&shown.display_text()));
        }
    });
    out
}

/// Collect every standing allow rule, at any depth. Takes the value. Returns the rules.
fn allow_rules(data: &Value) -> Vec<String> {
    let mut out = Vec::new();
    each_entry(data, &mut |key, value| {
        if key == "allow"
            && let Some(items) = value.as_list()
        {
            out.extend(items.iter().map(|item| item.display_text()));
        }
    });
    out
}

/// Read the top-level `key = value` pairs of a TOML file, each value kept in text. Takes the text.
/// Returns the pairs in a mapping, a later key replacing an earlier one.
fn toml_pairs(text: &str) -> Result<Value, PatternError> {
    let pattern = TOML_PAIR.as_ref().map_err(Clone::clone)?;
    let mut pairs: Vec<(Value, Value)> = Vec::new();
    for line in split_lines(text) {
        let Some(found) = pattern.match_at(line, 0)? else { continue };
        let key = Value::Text(found.group(1).unwrap_or_default().to_string());
        let value = Value::Text(stripped(found.group(2).unwrap_or_default()).to_string());
        match pairs.iter_mut().find(|(held, _)| *held == key) {
            Some(pair) => pair.1 = value,
            None => pairs.push((key, value)),
        }
    }
    Ok(Value::map(pairs))
}

/// Grade one agent's configuration text. Takes the agent and the text. Returns its standing, None
/// when the text is not a configuration main reads, or what stopped the grading.
pub fn standing_of(agent: &Agent, text: &str) -> Result<Option<Standing>, CheckStopped> {
    let Some(data) = parsed(agent, text)? else { return Ok(None) };
    let asks_nothing = |keys| values_under(&data, keys).iter().any(|value| ASKS_NOTHING.contains(&value.as_str()));
    Ok(Some(Standing {
        agent: agent.clone(),
        approved: allow_rules(&data),
        asks_nothing: asks_nothing(APPROVAL_KEYS),
        unsandboxed: asks_nothing(SANDBOX_KEYS),
    }))
}

/// Read one agent's configuration text for grading, none for JSON that does not parse.
pub fn parsed(agent: &Agent, text: &str) -> Result<Option<Value>, CheckStopped> {
    Ok(Some(match agent.format {
        ConfigFormat::Toml => toml_pairs(text).map_err(pattern_stopped)?,
        ConfigFormat::Json => match loads_nested_at_most(text, DEEPEST_NESTING) {
            Ok(data) => data,
            Err(error) if error.exception() == ReadErrorKind::RecursionError => {
                return Err(CheckStopped { kind: "RecursionError".into(), message: "maximum recursion depth exceeded".into() });
            }
            Err(_) => return Ok(None),
        },
    }))
}
