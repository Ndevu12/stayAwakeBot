//! The pull table: the setting each option of `git pull` sets, how pull reads it, the order each
//! step takes the settings in, and the git versions pull changed in.

use std::collections::HashMap;
use std::sync::OnceLock;

use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;

const TABLE: &str = include_str!("../../../../../src/stayawake/lib/data/git_pull_forwards.json");

/// A version of git: its major, minor and patch numbers.
pub type GitVersion = Vec<u64>;

/// How pull reads the options that set one setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reads {
    Verbosity,
    Last,
    Every,
    Count,
    Switch,
    Text,
    Rebase,
    Recursion,
}

/// One setting of git's pull: its name, how pull reads it, its options, and for a switch the word
/// handed on when it is on and when it is off, empty for none.
#[derive(Debug)]
pub struct PullSetting {
    pub name: String,
    pub reads: Reads,
    pub options: Vec<String>,
    pub when_on: String,
    pub when_off: String,
}

/// The whole pull table.
#[derive(Debug)]
pub struct PullTable {
    pub settings: Vec<PullSetting>,
    /// Each option with its setting's place, the long name pull spells it with, and whether it is the `--no-` form.
    pub options: HashMap<String, (usize, String, bool)>,
    pub fetch_takes: Vec<String>,
    pub merge_takes: Vec<String>,
    pub rebase_takes: Vec<String>,
    /// The settings that make a replay ask when on, with what each asks about, in the table's order.
    pub asks_when_on: Vec<(String, String)>,
    pub changed_in: HashMap<String, GitVersion>,
    pub taken_since: HashMap<String, GitVersion>,
}

impl PullTable {
    /// Find a setting by its name.
    pub fn setting(&self, name: &str) -> Option<&PullSetting> {
        self.settings.iter().find(|setting| setting.name == name)
    }
}

/// Read a dotted version such as "2.34.1" into its numbers, none for a part that is not a number.
pub fn version_of(text: &str) -> GitVersion {
    text.split('.').filter_map(|part| part.parse().ok()).collect()
}

/// Give the pull table saw ships. Panics when it cannot be read.
pub fn table() -> &'static PullTable {
    static READ: OnceLock<PullTable> = OnceLock::new();
    READ.get_or_init(|| {
        let table = loads(TABLE).expect("saw's git pull table");
        let entries = |key: &str| -> Vec<(String, Value)> {
            table.get(key).and_then(|found| found.as_map().map(|map| map.iter().map(|(name, value)| (name.as_text().unwrap_or_default().to_string(), value.clone())).collect())).unwrap_or_default()
        };
        let text = |entry: &Value, key: &str| entry.get(key).and_then(|found| found.as_text().map(String::from)).unwrap_or_default();
        let list = |entry: &Value, key: &str| -> Vec<String> {
            entry.get(key).and_then(|found| found.as_list().map(|items| items.iter().filter_map(|item| item.as_text().map(String::from)).collect())).unwrap_or_default()
        };
        let settings: Vec<PullSetting> = entries("settings").into_iter().map(|(name, entry)| PullSetting {
            name,
            reads: reads_named(&text(&entry, "reads")),
            options: list(&entry, "options"),
            when_on: text(&entry, "when_on"),
            when_off: text(&entry, "when_off"),
        }).collect();
        let long_names: HashMap<String, String> = entries("long_names").into_iter().map(|(short, long)| (short, long.as_text().unwrap_or_default().to_string())).collect();
        let mut options = HashMap::new();
        for (at, setting) in settings.iter().enumerate() {
            for option in &setting.options {
                options.insert(option.clone(), (at, long_names.get(option).cloned().unwrap_or_else(|| option.clone()), false));
                if let Some(name) = option.strip_prefix("--") {
                    options.insert(format!("--no-{name}"), (at, option.clone(), true));
                }
            }
        }
        let texts = |key: &str| entries(key).into_iter().map(|(name, value)| (name, value.as_text().unwrap_or_default().to_string())).collect::<Vec<_>>();
        let versions = |key: &str| texts(key).into_iter().map(|(name, version)| (name, version_of(&version))).collect();
        PullTable {
            settings,
            options,
            fetch_takes: list(&table, "fetch_takes"),
            merge_takes: list(&table, "merge_takes"),
            rebase_takes: list(&table, "rebase_takes"),
            asks_when_on: texts("asks_when_on"),
            changed_in: versions("changed_in"),
            taken_since: versions("pull_takes_it_since"),
        }
    })
}

/// Name how pull reads a setting from the table's word for it.
fn reads_named(word: &str) -> Reads {
    match word {
        "verbosity" => Reads::Verbosity,
        "last" => Reads::Last,
        "every" => Reads::Every,
        "count" => Reads::Count,
        "switch" => Reads::Switch,
        "text" => Reads::Text,
        "rebase" => Reads::Rebase,
        _ => Reads::Recursion,
    }
}
