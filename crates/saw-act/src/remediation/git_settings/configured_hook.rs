//! Removes a hook configured in git's settings key by key, events first, once every part of it is in
//! the checkout and every command it names carries a known payload and was reported.

use std::collections::BTreeSet;
use std::path::PathBuf;

use saw_detect::matchers::git_exec_surface::ConfiguredCommand;
use saw_detect::matchers::MatcherError;
use saw_git::contexts::HOOK_NAMES;
use saw_git::exec_surface::list_config_file;
use saw_git::exec_surface::places::file_identity;
use saw_git::operator_scopes::operator_settings_files;
use saw_git::settings_file_edits::remove_setting;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::keys::{configured_hook_name, editable_in_checkout, is_command_key, is_event_key, is_other_key};
use super::read_by_git::entries_in;
use super::removal::{IN_A_SUBMODULE, NAMED_AFTER_AN_EVENT, NOT_A_KNOWN_PAYLOAD, NOT_READ, NOT_READ_HERE, NOT_TAKEN_OUT, SettingsRemoval};
use super::Acting;

/// Each pass over a hook's keys, in the order they are taken out: events, then the rest, then commands.
const PASSES: [fn(&str) -> bool; 3] = [is_event_key, is_other_key, is_command_key];

impl Acting<'_> {
    /// Remove a configured hook key by key once all of it is in this checkout, out of every submodule's
    /// reach, and every command it names carries a known payload and was reported.
    pub(super) fn take_out_configured_hook(&self, surface_commands: &[ConfiguredCommand], judged: &ConfiguredCommand, shown: &str,
                                           removal: &mut SettingsRemoval) -> Result<(), MatcherError> {
        let hook = configured_hook_name(&judged.key).unwrap_or_default();
        let subject = format!("hook.{hook}");
        let already_left = removal.confirmed_hook_left;
        removal.confirmed_hook_left = true;
        if HOOK_NAMES.contains(&hook.to_lowercase().as_str()) {
            removal.record_left(shown, &subject, NAMED_AFTER_AN_EVENT);
            return Ok(());
        }
        let operator_files = operator_settings_files(self.git);
        let (Some(read_by_git), Some(operator_files)) = (self.read_by_git, operator_files) else {
            removal.record_left(shown, &subject, NOT_READ);
            removal.unread.push(shown.to_string());
            return Ok(());
        };
        let identity = read_by_git.identity_of(&judged.source);
        if !read_by_git.repository_ids.contains(&identity) {
            removal.record_left(shown, &subject, if read_by_git.submodules.contains(&identity) { IN_A_SUBMODULE } else { NOT_READ_HERE });
            return Ok(());
        }
        let mut files_read: Vec<PathBuf> = Vec::new();
        for file in read_by_git.repository.iter().chain(&operator_files) {
            if !files_read.contains(file) {
                files_read.push(file.clone());
            }
        }
        let (entries, unreadable) = entries_in(self.git, &files_read);
        if !unreadable.is_empty() {
            removal.record_left(shown, &subject, NOT_READ);
            removal.unread.push(shown.to_string());
            return Ok(());
        }
        let shown_as_reported = |source: &std::path::Path| -> String {
            let identity = file_identity(source);
            surface_commands.iter().rev().find(|command| file_identity(&command.source) == identity).map_or_else(|| self.shown(source), |command| self.shown(&command.source))
        };
        let definition: Vec<_> = entries.iter().filter(|entry| configured_hook_name(&entry.key) == Some(hook)).collect();
        let commands: Vec<_> = definition.iter().filter(|entry| is_command_key(&entry.key)).collect();
        if definition.iter().any(|entry| read_by_git.submodules.contains(&file_identity(&entry.source))) {
            removal.record_left(shown, &subject, IN_A_SUBMODULE);
            return Ok(());
        }
        let mut all_carry = !commands.is_empty();
        for entry in &commands {
            all_carry = all_carry && self.carries_payload(entry.value.as_deref())?;
        }
        if !all_carry {
            removal.record_left(shown, &subject, NOT_A_KNOWN_PAYLOAD);
            return Ok(());
        }
        let unreported: BTreeSet<String> = commands
            .iter()
            .map(|entry| (shown_as_reported(&entry.source), format!("{} = {}", entry.key, entry.value.as_deref().unwrap_or("None"))))
            .filter(|(path, evidence)| !self.reported.contains(&(SurrogateText::from(path.as_str()), Some(SurrogateText::from(evidence.as_str())))))
            .map(|(path, _)| path)
            .collect();
        if !unreported.is_empty() {
            let why = format!("also runs a command set in {} that this run did not report — review it", unreported.into_iter().collect::<Vec<_>>().join(", "));
            removal.record_left(shown, &subject, &why);
            return Ok(());
        }
        let outside: BTreeSet<String> = definition.iter().filter(|entry| !editable_in_checkout(self.root, &entry.source)).map(|entry| self.shown(&entry.source)).collect();
        if !outside.is_empty() {
            let why = format!("is also set in {}, outside your checkout — remove it yourself", outside.into_iter().collect::<Vec<_>>().join(", "));
            removal.record_left(shown, &subject, &why);
            return Ok(());
        }
        let mut files: Vec<PathBuf> = Vec::new();
        for entry in &definition {
            if !files.contains(&entry.source) {
                files.push(entry.source.clone());
            }
        }
        for in_this_pass in PASSES {
            for config in &files {
                let mut keys: Vec<&str> = Vec::new();
                for entry in definition.iter().filter(|entry| &entry.source == config && in_this_pass(&entry.key)) {
                    if !keys.contains(&entry.key.as_str()) {
                        keys.push(&entry.key);
                    }
                }
                for key in keys {
                    remove_setting(self.git, config, key);
                }
            }
            let (still_set, unreadable) = self.hook_keys_left(&files, hook, in_this_pass);
            if !still_set.is_empty() || !unreadable.is_empty() {
                let changed: Vec<String> = files.iter().filter(|file| !still_set.contains(file) && !unreadable.contains(file)).map(|file| self.shown(file)).collect();
                let in_full = if changed.is_empty() { String::new() } else { format!(" in full; saw changed {}", changed.join(", ")) };
                removal.record_left(shown, &subject, &format!("{NOT_TAKEN_OUT}{in_full}"));
                removal.unread.extend(unreadable.iter().map(|file| self.shown(file)));
                return Ok(());
            }
        }
        removal.confirmed_hook_left = already_left;
        removal.stripped.extend(files.iter().map(|file| self.shown(file)));
        Ok(())
    }

    /// Read files back for keys of a configured hook: the files still holding one and those that could not be read.
    fn hook_keys_left(&self, files: &[PathBuf], hook: &str, in_this_pass: fn(&str) -> bool) -> (Vec<PathBuf>, Vec<PathBuf>) {
        let (mut still_set, mut unreadable) = (Vec::new(), Vec::new());
        for config in files {
            match list_config_file(self.git, config) {
                Err(_) => unreadable.push(config.clone()),
                Ok(pairs) if pairs.iter().any(|(key, _)| configured_hook_name(key) == Some(hook) && in_this_pass(key)) => still_set.push(config.clone()),
                Ok(_) => {}
            }
        }
        (still_set, unreadable)
    }
}
