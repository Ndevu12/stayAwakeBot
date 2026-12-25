//! Reads the configuration keys whose value git executes from `saw_data::GIT_EXEC_KEYS`.

use std::sync::OnceLock;

use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;

const KEYS_FILE: &str = saw_data::GIT_EXEC_KEYS;

/// How a listed key's value is run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Runs {
    /// The value is a command line.
    Command,
    /// Only a value starting with `!` is a command line.
    AfterBang,
    /// A boolean value is a toggle, anything else a command line.
    UnlessBoolean,
    /// The value names the directory hooks run from.
    HooksDirectory,
    /// The subsection after `ext::` is a command line.
    ExtTransport,
    /// A value starting `ext::` is a command line.
    ExtAddress,
    /// The value switches a command-running transport on.
    EnablesTransport,
    /// A value that is an absolute path is a program.
    AbsolutePath,
}

/// How a folder's own value of a key is kept from running.
#[derive(Debug, Clone, Default)]
pub struct Override {
    /// The other key set to `value` in place of this one. `{subsection}` stands for this key's.
    pub setting: Option<String>,
    /// The environment variable set to `value` in place of this key.
    pub environment: Option<String>,
    /// The value `setting` or `environment` is set to.
    pub value: String,
    /// The key whose empty value clears the list this key adds to.
    pub reset: Option<String>,
    /// Nothing keeps this key from running.
    pub refuse: bool,
}

/// One entry of the key list.
#[derive(Debug, Clone)]
pub struct ExecKey {
    /// The key in git's listing, lowercased. `*` matches any text.
    pub key: String,
    /// How its value is run.
    pub runs: Runs,
    /// How a folder's own value is kept from running.
    pub replaced_by: Override,
    /// The value the key is set to when the operator has none, where an empty one would run something.
    pub runs_nothing_with: Option<String>,
}

impl ExecKey {
    /// Say whether a key from git's listing is this entry.
    pub fn matches(&self, key: &str) -> bool {
        wildcard_matches(self.key.as_bytes(), key.to_lowercase().as_bytes())
    }
}

struct Loaded {
    keys: Vec<ExecKey>,
    always_set: Vec<(String, String)>,
}

fn loaded() -> &'static Loaded {
    static LOADED: OnceLock<Loaded> = OnceLock::new();
    LOADED.get_or_init(|| {
        let file = loads(KEYS_FILE).expect("saw's git exec keys");
        let keys = listed(&file, "keys")
            .iter()
            .map(|listed| {
                let key = text(listed, "key").unwrap_or_default();
                let runs = match text(listed, "runs").as_deref() {
                    None | Some("command") => Runs::Command,
                    Some("after-bang") => Runs::AfterBang,
                    Some("unless-boolean") => Runs::UnlessBoolean,
                    Some("hooks-directory") => Runs::HooksDirectory,
                    Some("ext-transport") => Runs::ExtTransport,
                    Some("ext-address") => Runs::ExtAddress,
                    Some("enables-transport") => Runs::EnablesTransport,
                    Some("absolute-path") => Runs::AbsolutePath,
                    Some(other) => panic!("saw's git exec keys: {key} runs in an unknown way: {other}"),
                };
                let runs_nothing_with = text(&listed, "runs_nothing_with");
                ExecKey { key, runs, replaced_by: listed.get("override").map(|given| override_from(&given)).unwrap_or_default(), runs_nothing_with }
            })
            .collect();
        let always_set = listed(&file, "always_set").iter().map(|entry| (text(entry, "key").unwrap_or_default(), text(entry, "value").unwrap_or_default())).collect();
        Loaded { keys, always_set }
    })
}

/// Return the listed keys in file order.
pub fn exec_keys() -> &'static [ExecKey] {
    &loaded().keys
}

/// Return the settings every command saw does not check runs with, each key with its value.
pub fn always_set() -> &'static [(String, String)] {
    &loaded().always_set
}

/// Look up a key from git's listing, None for a key git does not execute.
pub fn rule_for(key: &str) -> Option<&'static ExecKey> {
    exec_keys().iter().find(|rule| rule.matches(key))
}

/// Find the subsection of a key from git's listing, with its case kept, or None.
pub fn subsection(key: &str) -> Option<&str> {
    let (first, last) = (key.find('.')?, key.rfind('.')?);
    (first < last).then(|| &key[first + 1..last])
}

/// Match a pattern whose `*` stands for any text against a text, byte by byte.
fn wildcard_matches(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0, 0);
    let mut resume: Option<(usize, usize)> = None;
    while t < text.len() {
        if p < pattern.len() && pattern[p] == b'*' {
            resume = Some((p, t));
            p += 1;
        } else if p < pattern.len() && pattern[p] == text[t] {
            p += 1;
            t += 1;
        } else if let Some((star, from)) = resume {
            p = star + 1;
            t = from + 1;
            resume = Some((star, from + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|byte| *byte == b'*')
}

/// List the entries under a name of the key list.
fn listed(file: &Value, name: &str) -> Vec<Value> {
    file.get(name).and_then(|entries| entries.as_list().map(|list| list.iter().collect())).unwrap_or_default()
}

/// Read the text under a name of an entry, None when it has none.
fn text(entry: &Value, name: &str) -> Option<String> {
    entry.get(name).and_then(|value| value.as_text().map(String::from))
}

/// Read how a key's own value is kept from running.
fn override_from(given: &Value) -> Override {
    Override {
        setting: text(given, "setting"),
        environment: text(given, "environment"),
        value: text(given, "value").unwrap_or_default(),
        reset: text(given, "reset"),
        refuse: given.get("refuse").is_some_and(|refuse| refuse.is_truthy()),
    }
}
