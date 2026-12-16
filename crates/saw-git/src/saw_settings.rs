//! Holds the settings saw gives one of its own git calls through the numbered variables git reads
//! settings from, each value hidden from every printed form.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;

/// The variable that counts the numbered settings.
pub const COUNT_VARIABLE: &str = "GIT_CONFIG_COUNT";
/// The start of each numbered setting's name variable.
pub const KEY_VARIABLE: &str = "GIT_CONFIG_KEY_";
/// The start of each numbered setting's value variable.
pub const VALUE_VARIABLE: &str = "GIT_CONFIG_VALUE_";
/// What a hidden value is written as.
const HIDDEN: &str = "<hidden>";

/// The settings saw gives a call that takes them, in the order git reads them. Only saw-git
/// builds them.
#[derive(Clone, PartialEq, Eq)]
pub struct SawSettings {
    entries: Vec<(String, String)>,
}

impl SawSettings {
    /// Hold settings, each a name and its value, in order.
    pub(crate) fn new(entries: Vec<(String, String)>) -> SawSettings {
        SawSettings { entries }
    }

    /// Name the settings, in order.
    pub fn names(&self) -> Vec<&str> {
        self.entries.iter().map(|(name, _)| name.as_str()).collect()
    }

    /// Write the settings into an environment after the numbered settings it already holds, and
    /// raise its count to cover them.
    pub fn append_to(&self, env: &mut BTreeMap<OsString, OsString>) {
        let held = env.get(&OsString::from(COUNT_VARIABLE)).and_then(|count| count.to_str()).and_then(|count| count.trim().parse::<u64>().ok()).unwrap_or(0);
        for (offset, (name, value)) in (0u64..).zip(&self.entries) {
            env.insert(format!("{KEY_VARIABLE}{}", held + offset).into(), name.into());
            env.insert(format!("{VALUE_VARIABLE}{}", held + offset).into(), value.into());
        }
        env.insert(COUNT_VARIABLE.into(), (held + self.entries.len() as u64).to_string().into());
    }
}

impl fmt::Debug for SawSettings {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_list().entries(self.entries.iter().map(|(name, _)| format!("{name}={HIDDEN}"))).finish()
    }
}
