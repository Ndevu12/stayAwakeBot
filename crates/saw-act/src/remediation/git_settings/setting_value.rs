//! Removes one setting's value from the file it is set in, when that value itself carries a known payload.

use std::path::{Path, PathBuf};

use saw_detect::matchers::git_exec_surface::ConfiguredCommand;
use saw_detect::matchers::MatcherError;
use saw_git::exec_surface::list_config_file;
use saw_git::operator_scopes::operator_settings_files;
use saw_git::repository_queries::filter_may_be_required;
use saw_git::settings_file_edits::remove_setting_value;

use super::keys::{editable_in_checkout, filter_driver};
use super::removal::{A_REQUIRED_FILTER, IN_A_SUBMODULE, IN_YOUR_OWN_SETTINGS, NOT_A_KNOWN_PAYLOAD, NOT_READ, NOT_READ_HERE, NOT_TAKEN_OUT, SettingsRemoval};
use super::Acting;

/// Tell whether a settings file holds a key with a value, or why it could not be read.
fn holds(acting: &Acting<'_>, file: &Path, key: &str, value: Option<&str>) -> Result<bool, String> {
    Ok(list_config_file(acting.git, file)?.iter().any(|(listed, held)| listed == key && held.as_deref() == value))
}

impl Acting<'_> {
    /// Remove one payload value of a setting from a file git reads for this repository alone, unless
    /// it is a command of a filter some view requires.
    pub(super) fn take_out_setting_value(&self, entry: &ConfiguredCommand, shown: &str, removal: &mut SettingsRemoval) -> Result<(), MatcherError> {
        if !self.carries_payload(entry.value.as_deref())? {
            removal.record_left(shown, &entry.key, NOT_A_KNOWN_PAYLOAD);
            return Ok(());
        }
        let own_settings_files = operator_settings_files(self.git);
        let (Some(read_by_git), Some(own_settings_files)) = (self.read_by_git, own_settings_files) else {
            removal.record_left(shown, &entry.key, NOT_READ);
            removal.unread.push(shown.to_string());
            return Ok(());
        };
        let identity = read_by_git.identity_of(&entry.source);
        if read_by_git.submodules.contains(&identity) {
            removal.record_left(shown, &entry.key, IN_A_SUBMODULE);
            return Ok(());
        }
        if !read_by_git.repository_ids.contains(&identity) {
            removal.record_left(shown, &entry.key, NOT_READ_HERE);
            return Ok(());
        }
        if let Some(driver) = filter_driver(&entry.key)
            && read_by_git.places.iter().any(|place| filter_may_be_required(self.git, place, driver))
        {
            removal.record_left(shown, &entry.key, A_REQUIRED_FILTER);
            return Ok(());
        }
        let source = entry.source.as_path();
        if !editable_in_checkout(self.root, source) {
            let why = format!("is set in {}, outside your checkout — remove it yourself", self.shown(source));
            removal.record_left(shown, &entry.key, &why);
            return Ok(());
        }
        if let Some(value) = &entry.value {
            remove_setting_value(self.git, source, &entry.key, value);
        }
        match holds(self, source, &entry.key, entry.value.as_deref()) {
            Ok(false) => {}
            still => {
                removal.record_left(shown, &entry.key, NOT_TAKEN_OUT);
                if still.is_err() {
                    removal.unread.push(self.shown(source));
                }
                return Ok(());
            }
        }
        removal.stripped.push(self.shown(source));
        for own in own_settings_files.iter().map(PathBuf::as_path) {
            match holds(self, own, &entry.key, entry.value.as_deref()) {
                Ok(false) => {}
                Ok(true) => removal.record_left(&self.shown(own), &entry.key, IN_YOUR_OWN_SETTINGS),
                Err(_) => removal.record_left(&self.shown(own), &entry.key, NOT_READ),
            }
        }
        Ok(())
    }
}
