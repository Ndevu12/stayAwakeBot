//! The configuration keys whose value git executes, read from main's key list.

use std::path::Path;
use std::sync::OnceLock;

use saw_utils::characters::{is_space, lowercase_text};
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;

use super::surface::Runs;
use super::places::expanded_user;
use saw_platform::files::python_paths::starts_at_root;
use saw_platform::shell_pattern;

const KEY_LIST: &str = include_str!("../../../../src/stayawake/lib/data/git_exec_keys.json");
const BOOLEAN_WORDS: &[&str] = &["true", "false", "yes", "no", "on", "off", "1", "0", ""];
const EXT_PREFIX: &str = "ext::";

/// One entry of the key list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecKey {
    pub key: String,
    pub runs: Runs,
    pub bang: bool,
    pub fires_on_its_own: bool,
}

impl ExecKey {
    /// Tell whether a listed key is this entry. Takes the listed key. Returns the answer.
    pub fn matches(&self, key: &str) -> bool {
        shell_pattern::matches(&lowercase_text(key), &self.key)
    }

    /// Read the command line git runs for a key set to a value. Takes the listed key, its
    /// value (None for a bare key) and the home folder `~` names, or none. Returns the command, or None when
    /// this value runs nothing.
    pub fn command(&self, key: &str, value: Option<&str>, home: Option<&Path>) -> Option<String> {
        match self.runs {
            Runs::ExtTransport => return after_ext(subsection(key).unwrap_or("")),
            Runs::HooksDirectory | Runs::EnablesTransport => return None,
            _ => {}
        }
        let text = value.unwrap_or("").trim_matches(is_space);
        if text.is_empty() {
            return None;
        }
        match self.runs {
            Runs::UnlessBoolean if BOOLEAN_WORDS.contains(&lowercase_text(text).as_str()) => None,
            Runs::AfterBang if !text.starts_with('!') => None,
            Runs::ExtAddress => after_ext(text),
            Runs::AbsolutePath => starts_at_root(&expanded_user(Path::new(text), home)).then(|| text.to_string()),
            _ if self.bang && text.starts_with('!') => Some(text[1..].trim_start_matches(is_space).to_string()),
            _ => Some(text.to_string()),
        }
    }
}

/// Take the command after an `ext::` prefix. Takes the text. Returns what follows the prefix, or
/// None when the text does not start with it.
fn after_ext(text: &str) -> Option<String> {
    let prefix = text.get(..EXT_PREFIX.len())?;
    prefix.eq_ignore_ascii_case(EXT_PREFIX).then(|| text[EXT_PREFIX.len()..].to_string())
}

/// Find a key's subsection. Takes the listed key. Returns the subsection with its case
/// kept, or None when it has none.
pub fn subsection(key: &str) -> Option<&str> {
    let (first, last) = (key.find('.')?, key.rfind('.')?);
    (first < last).then(|| &key[first + 1..last])
}

/// Read one entry of the key list. Takes the entry. Returns it, or why it is malformed.
fn entry(raw: &Value) -> Result<ExecKey, String> {
    let key = raw.get("key").and_then(|key| key.as_text().map(String::from)).unwrap_or_default();
    if key.is_empty() || key != lowercase_text(&key) {
        return Err(format!("git exec key entry needs a lowercase `key`: {}", raw.repr_text()));
    }
    let runs_name = raw.get("runs").and_then(|runs| runs.as_text().map(String::from)).unwrap_or_else(|| "command".into());
    let runs = Runs::named(&runs_name).ok_or_else(|| format!("git exec key {key}: unknown `runs` {runs_name:?}"))?;
    let flag = |name: &str| raw.get(name).is_some_and(|value| value.is_truthy());
    Ok(ExecKey { bang: flag("bang"), fires_on_its_own: flag("fires_on_its_own"), key, runs })
}

/// Load the key list main ships. Returns its entries in file order.
pub fn exec_keys() -> &'static [ExecKey] {
    static KEYS: OnceLock<Vec<ExecKey>> = OnceLock::new();
    KEYS.get_or_init(|| {
        let data = loads(KEY_LIST).expect("the shipped git exec key list is JSON");
        let listed = data.get("keys").and_then(|keys| keys.as_list().map(|list| list.iter().collect::<Vec<_>>())).unwrap_or_default();
        listed.iter().map(entry).collect::<Result<_, _>>().expect("the shipped git exec key list is well formed")
    })
}

/// Look up a listed key. Takes the key. Returns its entry, or None for a key whose value git never
/// executes.
pub fn rule_for(key: &str) -> Option<&'static ExecKey> {
    exec_keys().iter().find(|rule| rule.matches(key))
}
