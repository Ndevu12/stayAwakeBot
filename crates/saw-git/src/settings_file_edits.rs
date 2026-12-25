//! Removes settings from one settings file with git's own writer.

use std::path::Path;

use crate::calls::{Call, SETTINGS_FILE_UNSET_KEY, SETTINGS_FILE_UNSET_VALUE};
use crate::{Git, Request};

/// Run one write to a settings file. Tells whether git did it.
fn written(git: &Git, file: &Path, call: Call) -> bool {
    let mut request = Request::new(None, call);
    request.settings_file = Some(file);
    git.run(&request).is_ok_and(|done| done.succeeded())
}

/// Take one value of a setting out of a settings file. Tells whether git took it out.
pub fn remove_setting_value(git: &Git, file: &Path, key: &str, value: &str) -> bool {
    written(git, file, SETTINGS_FILE_UNSET_VALUE.with(&[key, value]))
}

/// Take every value of a setting out of a settings file. Tells whether git took them out.
pub fn remove_setting(git: &Git, file: &Path, key: &str) -> bool {
    written(git, file, SETTINGS_FILE_UNSET_KEY.with(&[key]))
}
