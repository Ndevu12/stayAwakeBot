//! The options before the subcommand that a replay of the operator's command gives git: settings,
//! git's own flags a replay keeps, and a namespace.

/// Setting keys no caller may give git, written lowercase.
pub const KEYS_A_CALLER_MAY_NOT_SET: &[&str] = &[
    "core.hookspath", "core.fsmonitor", "diff.external", "core.pager", "core.editor", "sequence.editor", "protocol.allow",
    "credential.helper", "core.askpass", "core.sshcommand", "gc.auto", "maintenance.auto", "submodule.recurse",
    "fetch.recursesubmodules",
];
/// Starts of setting keys no caller may give git, written lowercase.
pub const KEY_PREFIXES_A_CALLER_MAY_NOT_SET: &[&str] = &["protocol.", "hook.", "include.", "includeif."];
/// Git's own flags a replay keeps as typed.
pub const KEPT_FLAGS: &[&str] = &[
    "--no-replace-objects", "--no-lazy-fetch", "--no-optional-locks", "--no-advice", "--literal-pathspecs", "--no-literal-pathspecs",
    "--glob-pathspecs", "--noglob-pathspecs", "--icase-pathspecs",
];
const SETTING_OPTION: &str = "-c";
const NAMESPACE_OPTION: &str = "--namespace=";

/// Tell whether a caller may give git a setting key.
pub fn may_set(key: &str) -> bool {
    let lowered = key.to_ascii_lowercase();
    !KEYS_A_CALLER_MAY_NOT_SET.contains(&lowered.as_str()) && !KEY_PREFIXES_A_CALLER_MAY_NOT_SET.iter().any(|prefix| lowered.starts_with(prefix))
}

/// Give why options are not ones a replay gives git, or None when each is `-c` with a setting a
/// caller may give, a flag a replay keeps, or `--namespace=`.
pub fn refusal(options: &[String]) -> Option<String> {
    let mut given = options.iter();
    while let Some(option) = given.next() {
        if option == SETTING_OPTION {
            let Some(setting) = given.next() else { return Some("a setting the command gives is missing".into()) };
            let key = setting.split('=').next().unwrap_or_default();
            if key.is_empty() || setting.contains('\0') {
                return Some("a setting the command gives names no key".into());
            }
            if !may_set(key) {
                return Some(format!("a caller may not set `{}`", key.to_ascii_lowercase()));
            }
            continue;
        }
        let namespace = option.strip_prefix(NAMESPACE_OPTION).is_some_and(|name| !name.is_empty() && !name.contains('\0'));
        if !namespace && !KEPT_FLAGS.contains(&option.as_str()) {
            return Some("an option the command gives is not one a replay keeps".into());
        }
    }
    None
}
