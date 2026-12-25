//! Carries into the copy the remotes, branch tracking, pull settings and identity a replay needs,
//! each a value that names no program.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use super::super::command::ReplayedCommand;
use super::super::listings::{Setting, listed_settings};
use super::super::locate::Location;
use super::super::text_of;
use super::in_the_commands_repository;
use crate::calls::{CONFIG_INCLUDED_VALUE, CONFIG_TRACKING_SETTINGS};
use crate::{Git, Request};

const REMOTE_KEYS: [&str; 6] = ["url", "pushurl", "fetch", "tagopt", "prune", "gh-resolved"];
const BRANCH_KEYS: [&str; 3] = ["remote", "merge", "rebase"];
const PLAIN_KEYS: [&str; 2] = ["pull.rebase", "pull.ff"];
const IDENTITY_KEYS: [&str; 2] = ["user.name", "user.email"];

/// Append the carried settings of the command's repository, and the operator's identity where it
/// sets none, to the copy's settings file. Tells whether every one was written.
pub(super) fn carry_tracking(git: &Git, location: &Location, command: &ReplayedCommand, bare: &Path) -> bool {
    let listed = in_the_commands_repository(git, location, command, CONFIG_TRACKING_SETTINGS.call()).unwrap_or_default();
    let mut carried_settings: Vec<Setting> = listed_settings(&listed).into_iter().filter(|(key, _)| carried(key)).collect();
    if std::str::from_utf8(&listed).is_err() {
        return false;
    }
    let present: Vec<String> = carried_settings.iter().map(|(key, _)| key.to_ascii_lowercase()).collect();
    for key in IDENTITY_KEYS {
        if !present.iter().any(|found| found == key) {
            let value = text_of(git, &Request::new(None, CONFIG_INCLUDED_VALUE.with(&[key])));
            if !value.is_empty() {
                carried_settings.push((key.to_string(), Some(value)));
            }
        }
    }
    let written: String = carried_settings.iter().map(|(key, value)| config_lines(key, value.as_deref())).collect();
    OpenOptions::new().append(true).open(bare.join("config")).and_then(|mut config| config.write_all(written.as_bytes())).is_ok()
}

/// Write one setting the way git's settings file holds it.
pub fn config_lines(key: &str, value: Option<&str>) -> String {
    let (section, rest) = key.split_once('.').unwrap_or((key, ""));
    let (subsection, name) = rest.rsplit_once('.').unwrap_or(("", rest));
    let header = if subsection.is_empty() { format!("[{section}]") } else { format!("[{section} \"{}\"]", quoted(subsection, false)) };
    match value {
        None => format!("{header}\n\t{name}\n"),
        Some(value) => format!("{header}\n\t{name} = \"{}\"\n", quoted(value, true)),
    }
}

/// Escape text for a quoted settings string, newlines and tabs too when asked.
fn quoted(text: &str, controls_too: bool) -> String {
    let escaped = text.replace('\\', "\\\\").replace('"', "\\\"");
    if controls_too { escaped.replace('\n', "\\n").replace('\t', "\\t") } else { escaped }
}

/// Tell whether a setting is one a replay needs and that names no program.
fn carried(key: &str) -> bool {
    let lowered = key.to_ascii_lowercase();
    if PLAIN_KEYS.contains(&lowered.as_str()) || IDENTITY_KEYS.contains(&lowered.as_str()) {
        return true;
    }
    let (section, rest) = lowered.split_once('.').unwrap_or((&lowered, ""));
    let name = rest.rsplit_once('.').map_or(rest, |(_, name)| name);
    let keys: &[&str] = match section {
        "remote" => &REMOTE_KEYS,
        "branch" => &BRANCH_KEYS,
        _ => return false,
    };
    rest.contains('.') && keys.contains(&name)
}
