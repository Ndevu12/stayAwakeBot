//! Reads what a settings key belongs to: a configured hook, a filter driver, and which part of a hook it sets.

use std::path::Path;

use saw_platform::files::presence::is_regular_file;
use saw_platform::files::is_safe_write_target;

/// Read the name of the configured hook a `hook.<name>.<variable>` key belongs to, or None for any other key.
pub(super) fn configured_hook_name(key: &str) -> Option<&str> {
    let rest = key.get(..5).filter(|start| start.eq_ignore_ascii_case("hook.")).map(|_| &key[5..])?;
    rest.rfind('.').map(|dot| &rest[..dot])
}

/// Read the filter driver a `filter.<driver>.clean|smudge|process` key belongs to, or None for any other key.
pub(super) fn filter_driver(key: &str) -> Option<&str> {
    let rest = key.get(..7).filter(|start| start.eq_ignore_ascii_case("filter.")).map(|_| &key[7..])?;
    let dot = rest.rfind('.')?;
    ["clean", "smudge", "process"].contains(&rest[dot + 1..].to_lowercase().as_str()).then(|| &rest[..dot])
}

/// Tell whether a configured hook's key names an event it runs on.
pub(super) fn is_event_key(key: &str) -> bool {
    key.to_lowercase().ends_with(".event")
}

/// Tell whether a configured hook's key names the command it runs.
pub(super) fn is_command_key(key: &str) -> bool {
    key.to_lowercase().ends_with(".command")
}

/// Tell whether a key is neither an event nor a command of a configured hook.
pub(super) fn is_other_key(key: &str) -> bool {
    !is_event_key(key) && !is_command_key(key)
}

/// Tell whether saw may change a file: a regular file inside the checkout, reached without a link.
pub(super) fn editable_in_checkout(root: &Path, path: &Path) -> bool {
    is_safe_write_target(path, root) && is_regular_file(path).unwrap_or(false)
}
