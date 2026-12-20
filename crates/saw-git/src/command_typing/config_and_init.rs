//! Reads the setting a `git config` command writes and the template folder a `git init` copies from.

/// A `git config` command that changes settings in a way saw cannot read first.
pub const EDITS_BY_HAND: &str = "the command edits git's configuration in a way that cannot be checked first";
const OPTIONS_WITH_A_VALUE: [&str; 8] = ["-f", "--file", "--blob", "--type", "--default", "--comment", "--value", "--url"];
const FLAGS: [&str; 34] = [
    "--add", "--replace-all", "--unset", "--unset-all", "--remove-section", "--local", "--global", "--system", "--worktree", "--bool",
    "--int", "--bool-or-int", "--path", "--expiry-date", "--null", "-z", "--show-origin", "--show-scope", "--name-only", "--includes",
    "--no-includes", "--fixed-value", "--all", "--regexp", "--get", "--get-all", "--get-regexp", "--get-urlmatch", "--get-color",
    "--get-colorbool", "--list", "-l", "--no-type", "--no-value",
];
const EDITS: [&str; 3] = ["-e", "--edit", "--rename-section"];
const WORDS: [&str; 7] = ["set", "unset", "get", "list", "edit", "rename-section", "remove-section"];
const TEMPLATE_OPTION: &str = "--template";
const TEMPLATE_SETTING: &str = "init.templatedir";

/// Read the setting a `git config` command writes, as (key, value): none for one that only reads or
/// removes, or `EDITS_BY_HAND` for a change saw cannot read.
pub fn setting_a_config_command_writes(rest: &[String]) -> Result<Vec<(String, Option<String>)>, &'static str> {
    let mut words: Vec<&str> = Vec::new();
    let mut index = 0;
    while let Some(arg) = rest.get(index).map(String::as_str) {
        index += 1;
        if arg == "--" {
            words.extend(rest[index..].iter().map(String::as_str));
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            words.push(arg);
            continue;
        }
        let name = arg.split('=').next().unwrap_or_default();
        if EDITS.contains(&name) {
            return Err(EDITS_BY_HAND);
        }
        if OPTIONS_WITH_A_VALUE.contains(&name) {
            index += usize::from(!arg.contains('='));
            continue;
        }
        if !FLAGS.contains(&name) {
            return Err(EDITS_BY_HAND);
        }
    }
    if words.first().is_some_and(|word| WORDS.contains(word)) {
        if matches!(words[0], "edit" | "rename-section") {
            return Err(EDITS_BY_HAND);
        }
        words.remove(0);
    }
    Ok(if words.len() >= 2 { vec![(words[0].to_string(), Some(words[1].to_string()))] } else { Vec::new() })
}

/// Find the template folder a `git init` copies from when the command, its settings or the template
/// variable name one, else empty.
pub fn template_an_init_copies_from(rest: &[String], template_variable: &str, settings: &[(String, Option<String>)]) -> String {
    let mut named = template_variable.to_string();
    for (key, value) in settings {
        if let Some(value) = value.as_deref().filter(|value| key.eq_ignore_ascii_case(TEMPLATE_SETTING) && !value.is_empty()) {
            named = value.to_string();
        }
    }
    let mut index = 0;
    while let Some(arg) = rest.get(index) {
        index += 1;
        let (name, joined) = arg.split_once('=').map_or((arg.as_str(), None), |(name, value)| (name, Some(value)));
        if name.len() > 3 && TEMPLATE_OPTION.starts_with(name) {
            named = match joined {
                Some(value) => value.to_string(),
                None => {
                    index += 1;
                    rest.get(index - 1).cloned().unwrap_or_default()
                }
            };
        }
    }
    named
}
