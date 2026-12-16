//! Reads what the operator's git settings say about hooks: saw's own hook set there, the events
//! switched off, the folder git runs every repository's hooks from, and whether git runs settings hooks.

use std::path::Path;

use saw_platform::env::Environment;
use saw_platform::files::same_place;
use saw_utils::program_text::decoded_text;

use crate::calls::{
    CONFIG_HOOKS_PATH_EVERYWHERE, CONFIG_INCLUDED_BOOLEAN, CONFIG_INCLUDED_BOOLEANS_WITH_SCOPE, CONFIG_INCLUDED_VALUE,
    CONFIG_INCLUDED_VALUES, VERSION,
};
use crate::{Git, Request};

/// The first git that runs hooks set in its settings.
const FIRST_GIT_RUNNING_SETTINGS_HOOKS: (u64, u64) = (2, 54);

/// The most entries git's environment settings may hold.
const MOST_ENVIRONMENT_ENTRIES: i64 = 10_000;

/// saw's hook for one event in the global settings, each part None when unset.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SettingsHookState {
    pub command: Option<String>,
    pub events: Vec<String>,
    pub enabled: Option<String>,
}

/// Tell whether the operator's git runs hooks set in its settings: 2.54 and later.
pub fn git_runs_settings_hooks(git: &Git) -> bool {
    let answer = match git.run(&Request::new(None, VERSION.call())) {
        Ok(done) if done.succeeded() => decoded_text(&done.stdout),
        _ => return false,
    };
    first_version(&answer).is_some_and(|version| version >= FIRST_GIT_RUNNING_SETTINGS_HOOKS)
}

/// Read the first `major.minor` pair in a text, none when it holds none.
fn first_version(text: &str) -> Option<(u64, u64)> {
    let characters: Vec<char> = text.chars().collect();
    let digits_from = |start: usize| characters[start..].iter().take_while(|ch| ch.is_ascii_digit()).collect::<String>();
    for start in 0..characters.len() {
        if !characters[start].is_ascii_digit() || (start > 0 && characters[start - 1].is_ascii_digit()) {
            continue;
        }
        let major = digits_from(start);
        let dot = start + major.chars().count();
        if characters.get(dot) == Some(&'.') && characters.get(dot + 1).is_some_and(char::is_ascii_digit) {
            return Some((major.parse().ok()?, digits_from(dot + 1).parse().ok()?));
        }
    }
    None
}

/// Read saw's hook for an event from the settings, with the files they include. Gives None when git
/// could not read them.
pub fn settings_hook_state(git: &Git, event: &str) -> Option<SettingsHookState> {
    let name = format!("hook.saw-{event}");
    let command = included_lines(git, &CONFIG_INCLUDED_VALUE, &format!("{name}.command"))?;
    let events = included_lines(git, &CONFIG_INCLUDED_VALUES, &format!("{name}.event"))?;
    let enabled = included_lines(git, &CONFIG_INCLUDED_BOOLEAN, &format!("{name}.enabled"))?;
    Some(SettingsHookState {
        command: command.and_then(|lines| lines.into_iter().next()),
        events: events.unwrap_or_default(),
        enabled: enabled.and_then(|lines| lines.into_iter().next()),
    })
}

/// Run one settings read, giving its lines, None inside for an unset setting, or None for no answer.
fn included_lines(git: &Git, shape: &'static crate::calls::Shape, setting: &str) -> Option<Option<Vec<String>>> {
    let done = git.run(&Request::new(None, shape.with(&[setting]))).ok()?;
    match done.code {
        Some(0) => {
            let mut lines: Vec<String> = decoded_text(&done.stdout).split('\n').map(str::to_string).collect();
            lines.pop();
            Some(Some(lines))
        }
        Some(1) => Some(None),
        _ => None,
    }
}

/// Tell whether the settings switch off every hook for an event, or could not be read.
pub fn event_switched_off(git: &Git, event: &str) -> bool {
    let setting = format!("hook.{event}.enabled");
    let call = CONFIG_INCLUDED_BOOLEANS_WITH_SCOPE.with(&[&setting]);
    let done = match git.run(&Request::new(None, call)) {
        Ok(done) if matches!(done.code, Some(0 | 1)) => done,
        _ => return true,
    };
    let fields: Vec<String> = decoded_text(&done.stdout).split('\0').map(str::to_string).collect();
    let values: Vec<&String> = fields.chunks_exact(2).filter(|pair| pair[0] != "command").map(|pair| &pair[1]).collect();
    values.last().is_some_and(|value| value.as_str() == "false")
}

/// The folder git runs every repository's hooks from, read outside any repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HooksPathSetting {
    /// The setting could not be read.
    Unread,
    /// The setting is not set.
    Unset,
    /// The folder set, empty when it is set empty.
    Set(String),
}

/// Read the folder git runs every repository's hooks from: system and global settings, their includes,
/// and the operator's environment.
pub fn hooks_path_git_uses(git: &Git, environment: &Environment) -> HooksPathSetting {
    let done = match git.run(&Request::new(None, CONFIG_HOOKS_PATH_EVERYWHERE.call())) {
        Ok(done) if matches!(done.code, Some(0 | 1)) => done,
        _ => return HooksPathSetting::Unread,
    };
    let mut fields: Vec<String> = decoded_text(&done.stdout).split('\0').map(str::to_string).collect();
    if fields.last().is_some_and(String::is_empty) {
        fields.pop();
    }
    if fields.len() % 2 == 1 {
        return HooksPathSetting::Unread;
    }
    let empty_hooks = &git.folders.empty_hooks;
    let mut values: Vec<String> = fields
        .chunks_exact(2)
        .filter(|pair| !(pair[0] == "command" && same_place(Path::new(&pair[1]), empty_hooks)))
        .map(|pair| pair[1].clone())
        .collect();
    match hooks_path_from_environment(environment) {
        None => return HooksPathSetting::Unread,
        Some(Some(value)) => values.push(value),
        Some(None) => {}
    }
    values.pop().map_or(HooksPathSetting::Unset, HooksPathSetting::Set)
}

/// Read a hooks folder set through git's settings variables: the last one set, None inside when none
/// is, or None when they cannot be read.
fn hooks_path_from_environment(environment: &Environment) -> Option<Option<String>> {
    let mut value = None;
    if let Some(count) = environment.get("GIT_CONFIG_COUNT") {
        let entries: i64 = count.trim().parse().ok()?;
        if !(0..=MOST_ENVIRONMENT_ENTRIES).contains(&entries) {
            return None;
        }
        for entry in 0..entries {
            if environment.get(&format!("GIT_CONFIG_KEY_{entry}")).unwrap_or_default().to_lowercase() == "core.hookspath" {
                value = Some(environment.get(&format!("GIT_CONFIG_VALUE_{entry}")).unwrap_or_default());
            }
        }
    }
    if environment.get("GIT_CONFIG_PARAMETERS").unwrap_or_default().to_lowercase().contains("hookspath") {
        return None;
    }
    Some(value)
}
