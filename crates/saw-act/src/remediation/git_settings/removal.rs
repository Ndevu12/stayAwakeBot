//! What a run took out of a checkout's git settings and what it left, with the sentences that say why.

pub(super) const NOT_A_KNOWN_PAYLOAD: &str = "is not a known payload on its own — review it";
pub(super) const NOT_READ: &str = "could not be read in full, so it was left";
pub(super) const NOT_TAKEN_OUT: &str = "could not be taken out";
pub(super) const IN_YOUR_OWN_SETTINGS: &str = "is also set in your own git settings, which saw fix does not change — remove it yourself";
pub(super) const A_HOOKS_DIRECTORY_FILE: &str = "is a file in the hooks directory, which saw fix does not remove — remove it yourself";
pub(super) const NAMED_AFTER_AN_EVENT: &str = "is named after a hook event, so saw fix does not change it — remove it yourself";
pub(super) const IN_A_SUBMODULE: &str = "is in a submodule's settings, which saw fix does not change — remove it yourself";
pub(super) const NOT_READ_HERE: &str = "is in a file git does not read for this repository, so saw fix leaves it — review it";
pub(super) const A_REQUIRED_FILTER: &str = "belongs to a filter git requires, so taking it out would stop git — remove the filter yourself";

/// What a run took out of a checkout's git settings, the files it could not find or read, and one
/// sentence and file for each confirmed setting or hook left in place.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SettingsRemoval {
    pub stripped: Vec<String>,
    pub absent: Vec<String>,
    pub unread: Vec<String>,
    pub left_reasons: Vec<String>,
    pub left_paths: Vec<String>,
    pub confirmed_hook_left: bool,
}

impl SettingsRemoval {
    /// Record a confirmed setting or hook left in place, with its file, what it is and why.
    pub(super) fn record_left(&mut self, path: &str, subject: &str, why: &str) {
        self.left_reasons.push(format!("{subject} in {path} {why}"));
        self.left_paths.push(path.to_string());
    }
}
