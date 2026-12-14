//! The editor settings the editor check grades, and the setting that answers each of its findings.

/// One editor setting the check grades, and how it is answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Setting {
    /// The setting's key in the settings file.
    pub key: &'static str,
    /// The one literal that answers it, written the way the settings file holds it.
    pub correct: Option<&'static str>,
    /// Whether it is a table of commands, answered by turning the dangerous ones off, not by one
    /// value.
    pub turns_off_entries: bool,
}

const fn answered_by(key: &'static str, correct: &'static str) -> Setting {
    Setting { key, correct: Some(correct), turns_off_entries: false }
}

/// Whether a folder may run its tasks when it is opened.
pub const AUTOMATIC_TASKS: Setting = answered_by("task.allowAutomaticTasks", "\"off\"");
/// Whether Workspace Trust is on.
pub const TRUST_ENABLED: Setting = answered_by("security.workspace.trust.enabled", "true");
/// What the editor does with a file from an untrusted folder.
pub const UNTRUSTED_FILES: Setting = answered_by("security.workspace.trust.untrustedFiles", "\"prompt\"");
/// When the editor asks whether to trust a folder.
pub const TRUST_STARTUP_PROMPT: Setting = answered_by("security.workspace.trust.startupPrompt", "\"always\"");
/// Whether a window with no folder open is trusted.
pub const EMPTY_WINDOW_TRUSTED: Setting = answered_by("security.workspace.trust.emptyWindow", "false");
/// The terminal commands chat and agent tools run without asking.
pub const AUTO_APPROVE: Setting = Setting { key: "chat.tools.terminal.autoApprove", correct: None, turns_off_entries: true };

/// Each editor finding's id and the setting that answers it, in main's order.
pub const SETTING_FOR: [(&str, Setting); 9] = [
    ("editor-autotasks-default", AUTOMATIC_TASKS),
    ("editor-autotasks-on", AUTOMATIC_TASKS),
    ("editor-workspace-trust-off", TRUST_ENABLED),
    ("editor-untrusted-files-open", UNTRUSTED_FILES),
    ("editor-autoapprove-all", AUTO_APPROVE),
    ("editor-autoapprove-risky", AUTO_APPROVE),
    ("editor-autoapprove-commands", AUTO_APPROVE),
    ("editor-trust-not-asked", TRUST_STARTUP_PROMPT),
    ("editor-empty-window-trusted", EMPTY_WINDOW_TRUSTED),
];

/// The finding raised when an editor on this machine has no check that covers its settings.
pub const EDITORS_NOT_EXAMINED_ID: &str = "editors-not-examined";

/// Find the setting that answers an editor finding. Takes the finding's id. Returns the setting, or
/// none for an id the editor check does not raise.
pub fn setting_for(issue_id: &str) -> Option<Setting> {
    SETTING_FOR.iter().find(|(id, _)| *id == issue_id).map(|(_, setting)| *setting)
}
