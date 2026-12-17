//! Writes the operator's global git settings: one value, one value in place of all, the template
//! folder for new repositories taken away, and one section removed.

use crate::calls::{CONFIG_GLOBAL_REMOVE_SECTION, CONFIG_GLOBAL_REPLACE_ALL, CONFIG_GLOBAL_SET, CONFIG_GLOBAL_UNSET_TEMPLATE_DIR};
use crate::{Call, Git, Request};

/// Run one write to the global settings. Tells whether git did it.
fn written(git: &Git, call: Call) -> bool {
    git.run(&Request::new(None, call)).is_ok_and(|done| done.succeeded())
}

/// Set one global setting. Tells whether git set it.
pub fn set_global(git: &Git, setting: &str, value: &str) -> bool {
    written(git, CONFIG_GLOBAL_SET.with(&[setting, value]))
}

/// Set one global setting to one value, in place of every value it had. Tells whether git set it.
pub fn replace_all_global(git: &Git, setting: &str, value: &str) -> bool {
    written(git, CONFIG_GLOBAL_REPLACE_ALL.with(&[setting, value]))
}

/// Stop naming a template folder for new repositories. Tells whether git removed the setting.
pub fn unset_global_template_folder(git: &Git) -> bool {
    written(git, CONFIG_GLOBAL_UNSET_TEMPLATE_DIR.call())
}

/// Remove one section of the global settings. Tells whether git removed it.
pub fn remove_global_section(git: &Git, section: &str) -> bool {
    written(git, CONFIG_GLOBAL_REMOVE_SECTION.with(&[section]))
}
