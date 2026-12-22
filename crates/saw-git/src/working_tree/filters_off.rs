//! Switches off the filter programs a repository's settings name, for saw's own write of its index.

use std::collections::BTreeSet;
use std::path::Path;

use crate::calls::CONFIG_FILTER_SETTING_NAMES;
use crate::saw_settings::SawSettings;
use crate::{Git, Request};

/// What each filter is set to for saw's write: no program, and not required.
const SWITCHED_OFF: [(&str, &str); 4] = [("clean", ""), ("smudge", ""), ("process", ""), ("required", "false")];

/// The code `git config --get-regexp` ends with when no setting matches.
const NONE_MATCHED: i32 = 1;

/// Build the settings that switch off every filter the repository's settings name, None when those
/// settings cannot be read or a filter's name is not text.
pub(crate) fn filters_off(git: &Git, repo: &Path) -> Option<SawSettings> {
    let done = git.run(&Request::new(Some(repo), CONFIG_FILTER_SETTING_NAMES.call())).ok()?;
    if !done.succeeded() && done.code != Some(NONE_MATCHED) {
        return None;
    }
    let mut filters = BTreeSet::new();
    for name in done.stdout.split(|byte| *byte == 0).filter(|name| !name.is_empty()) {
        let name = std::str::from_utf8(name).ok()?;
        if let Some((filter, _)) = name.strip_prefix("filter.").and_then(|rest| rest.rsplit_once('.')) {
            filters.insert(filter.to_string());
        }
    }
    let settings = filters.iter().flat_map(|filter| SWITCHED_OFF.iter().map(move |(key, value)| (format!("filter.{filter}.{key}"), value.to_string())));
    Some(SawSettings::new(settings.collect()))
}
