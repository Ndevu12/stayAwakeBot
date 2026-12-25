//! A pull's arguments read the way git's pull reads them, and the words it hands its fetch, its
//! merge and its rebase.

use std::collections::HashMap;

use super::table::{GitVersion, PullSetting, Reads, table};
use super::values::{REBASE_FALSE, REBASE_INTERACTIVE, REBASE_MERGES, RECURSION_OFF, parse_rebase, parse_recursion};
use crate::command_typing::subcommand_options::{every_subcommand_takes, resolve};

pub const RUNS_A_PROGRAM: &str = "runs a program";
pub const UPDATES_SUBMODULES: &str = "updates submodules";
pub const SETS_THE_UPSTREAM: &str = "sets the upstream";
pub const NAMES_AN_OPTION_AS_A_REFSPEC: &str = "names an option as a repository or refspec";
const USAGE: &str = "usage: git pull [<options>] [<repository> [<refspec>...]]";

/// One step of a pull that takes settings from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PullStep {
    Fetch,
    Merge,
    Rebase,
}

/// A setting's value: a level or count, a word, every word given, or a switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingValue {
    Level(i64),
    Word(String),
    Words(Vec<String>),
    Switch(bool),
}

/// A pull's arguments read the way git's pull reads them: each setting's value, the repository and
/// refspecs, each option's long name, and what git says refusing the options, empty for none.
#[derive(Debug, Clone, Default)]
pub struct PullReading {
    pub values: HashMap<String, SettingValue>,
    pub words: Vec<String>,
    pub named: Vec<String>,
    pub refused: String,
}

impl PullReading {
    /// Give the repository the pull names, None when it names none.
    pub fn repository(&self) -> Option<&str> {
        self.words.first().map(String::as_str)
    }

    /// Give the refspecs the pull names.
    pub fn refspecs(&self) -> &[String] {
        self.words.get(1..).unwrap_or_default()
    }

    /// Give a setting's value, None for a setting no option set.
    pub fn value(&self, setting: &str) -> Option<&SettingValue> {
        self.values.get(setting)
    }

    /// Give a setting's word, None for a setting no option set to one.
    pub fn word(&self, setting: &str) -> Option<String> {
        match self.values.get(setting) {
            Some(SettingValue::Word(word)) => Some(word.clone()),
            _ => None,
        }
    }

    /// List the words git's pull hands one of its steps, each setting `resolved` names taking the
    /// value given there in place of the options'.
    pub fn handed_to(&self, step: PullStep, resolved: &[(&str, Option<SettingValue>)]) -> Vec<String> {
        let table = table();
        let takes = match step {
            PullStep::Fetch => &table.fetch_takes,
            PullStep::Merge => &table.merge_takes,
            PullStep::Rebase => &table.rebase_takes,
        };
        let mut words = Vec::new();
        for name in takes {
            let value = match resolved.iter().find(|(given, _)| given == name) {
                Some((_, value)) => value.clone(),
                None => self.values.get(name).cloned(),
            };
            if let Some(setting) = table.setting(name) {
                words.extend(words_of(setting, value.as_ref()));
            }
        }
        words
    }

    /// Name the first option given that git's pull takes only in a later version, empty when the
    /// version takes them all.
    pub fn taken_only_after(&self, version: &GitVersion) -> String {
        let since = &table().taken_since;
        self.named.iter().find(|name| since.get(*name).is_some_and(|first| first > version)).cloned().unwrap_or_default()
    }

    /// Say what a replay cannot honour in these options, empty when it honours them all.
    pub fn cannot_be_replayed(&self) -> &'static str {
        if self.words.iter().any(|word| word.starts_with('-')) {
            return NAMES_AN_OPTION_AS_A_REFSPEC;
        }
        let table = table();
        for (name, kind) in &table.asks_when_on {
            if table.setting(name).is_some_and(|setting| is_on(setting, self.values.get(name))) {
                return [RUNS_A_PROGRAM, UPDATES_SUBMODULES, SETS_THE_UPSTREAM].into_iter().find(|known| known == kind).unwrap_or(RUNS_A_PROGRAM);
            }
        }
        if self.word("rebase").as_deref() == Some(REBASE_INTERACTIVE) { RUNS_A_PROGRAM } else { "" }
    }
}

/// Read a pull's arguments the way git's pull does, None when they give an option the table does
/// not hold.
pub fn read(args: &[String]) -> Option<PullReading> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let resolved = resolve("pull", &words)?;
    let table = table();
    let mut reading = PullReading { words: resolved.words, ..PullReading::default() };
    for (name, value) in resolved.options {
        if every_subcommand_takes(&name) {
            reading.refused = USAGE.to_string();
            return Some(reading);
        }
        let (at, spelled, negated) = table.options.get(&name)?.clone();
        let setting = &table.settings[at];
        reading.named.push(spelled.clone());
        let before = reading.values.remove(&setting.name);
        match read_one(setting, &spelled, negated, value.as_deref(), before) {
            Some(read) => {
                reading.values.insert(setting.name.clone(), read);
            }
            None if setting.reads == Reads::Rebase => {
                reading.refused = format!("error: invalid value for '--rebase': '{}'", value.as_deref().unwrap_or("None"));
                return Some(reading);
            }
            None => {}
        }
    }
    Some(reading)
}

/// Set one setting from one option the way git's pull does, None for a value it leaves unset.
fn read_one(setting: &PullSetting, spelled: &str, negated: bool, value: Option<&str>, before: Option<SettingValue>) -> Option<SettingValue> {
    let level = |before: &Option<SettingValue>| if let Some(SettingValue::Level(level)) = before { *level } else { 0 };
    Some(match setting.reads {
        Reads::Verbosity => {
            let level = level(&before);
            SettingValue::Level(if negated {
                0
            } else if spelled == "--verbose" {
                if level >= 0 { level + 1 } else { 1 }
            } else if level <= 0 {
                level - 1
            } else {
                -1
            })
        }
        Reads::Last => SettingValue::Word(handed_on(spelled, negated, value)),
        Reads::Every => {
            let mut words = if let Some(SettingValue::Words(words)) = before { words } else { Vec::new() };
            words.push(handed_on(spelled, negated, value));
            SettingValue::Words(words)
        }
        Reads::Count => SettingValue::Level(if negated { 0 } else { level(&before) + 1 }),
        Reads::Switch => SettingValue::Switch(!negated),
        Reads::Text if negated => return None,
        Reads::Text => SettingValue::Word(value?.to_string()),
        Reads::Rebase => SettingValue::Word(if negated { REBASE_FALSE.to_string() } else { parse_rebase(value)?.to_string() }),
        Reads::Recursion => SettingValue::Word(if negated { RECURSION_OFF.to_string() } else { parse_recursion(value) }),
    })
}

/// Spell an option the way git's pull hands it on.
fn handed_on(spelled: &str, negated: bool, value: Option<&str>) -> String {
    if negated {
        return format!("--no-{}", &spelled[2..]);
    }
    match (spelled.starts_with("--"), value) {
        (true, None) => spelled.to_string(),
        (true, Some(value)) => format!("{spelled}={value}"),
        (false, value) => format!("{spelled}{}", value.unwrap_or_default()),
    }
}

/// Spell one setting the way git's pull hands it on, nothing when it is unset.
fn words_of(setting: &PullSetting, value: Option<&SettingValue>) -> Vec<String> {
    let Some(value) = value else { return Vec::new() };
    match (setting.reads, value) {
        (Reads::Verbosity, SettingValue::Level(level)) => vec![if *level > 0 { "-v" } else { "-q" }.to_string(); level.unsigned_abs() as usize],
        (Reads::Count, SettingValue::Level(count)) => {
            let short = setting.options.iter().find(|option| !option.starts_with("--")).cloned().unwrap_or_default();
            vec![short; usize::try_from(*count).unwrap_or(0)]
        }
        (Reads::Every, SettingValue::Words(words)) => words.clone(),
        (Reads::Switch, SettingValue::Switch(on)) => {
            let word = if *on { &setting.when_on } else { &setting.when_off };
            if word.is_empty() { Vec::new() } else { vec![word.clone()] }
        }
        (Reads::Text, SettingValue::Word(value)) => vec![format!("{}={value}", setting.options[0])],
        (Reads::Rebase, SettingValue::Word(mode)) if mode == REBASE_MERGES => vec!["--rebase-merges".to_string()],
        (Reads::Rebase, SettingValue::Word(mode)) if mode == REBASE_INTERACTIVE => vec!["--interactive".to_string()],
        (Reads::Rebase, _) => Vec::new(),
        (Reads::Recursion, SettingValue::Word(value)) => vec![format!("--recurse-submodules={value}")],
        (_, SettingValue::Word(word)) => vec![word.clone()],
        _ => Vec::new(),
    }
}

/// Tell whether a setting is on.
fn is_on(setting: &PullSetting, value: Option<&SettingValue>) -> bool {
    match (setting.reads, value) {
        (_, None) => false,
        (Reads::Last, Some(SettingValue::Word(word))) => !word.starts_with("--no-"),
        (Reads::Recursion, Some(SettingValue::Word(word))) => word != RECURSION_OFF,
        (_, Some(SettingValue::Level(level))) => *level != 0,
        (_, Some(SettingValue::Word(word))) => !word.is_empty(),
        (_, Some(SettingValue::Words(words))) => !words.is_empty(),
        (_, Some(SettingValue::Switch(on))) => *on,
    }
}
