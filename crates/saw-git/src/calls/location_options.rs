//! The options an operator's command names its repository with, which a call may repeat before its
//! subcommand.

const NAMING_OPTIONS: [&str; 2] = ["--git-dir=", "--work-tree="];
const BARE: &str = "--bare";
const SETTING_OPTION: &str = "-c";
const LOCATION_SETTINGS: [&str; 2] = ["core.worktree=", "core.bare="];

/// Give the reason options are not ones an operator's command names its repository with, or None
/// for options that are each `--git-dir=`, `--work-tree=`, `--bare`, or `-c` with `core.worktree` or `core.bare`.
pub fn refusal(options: &[String]) -> Option<&'static str> {
    let mut given = options.iter();
    while let Some(option) = given.next() {
        if option == SETTING_OPTION {
            let Some(setting) = given.next() else { return Some("a setting the command gives is missing") };
            let lowered = setting.to_ascii_lowercase();
            if !LOCATION_SETTINGS.iter().any(|key| lowered.starts_with(key)) {
                return Some("a setting the command gives names no repository");
            }
            continue;
        }
        let names = NAMING_OPTIONS.iter().any(|prefix| option.strip_prefix(prefix).is_some_and(|value| !value.is_empty()));
        if !names && option != BARE {
            return Some("an option the command gives names no repository");
        }
    }
    None
}
