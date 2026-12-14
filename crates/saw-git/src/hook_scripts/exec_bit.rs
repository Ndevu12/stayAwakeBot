//! Asks git whether the filesystem holding a hooks folder keeps an executable bit.

use std::path::Path;

use saw_utils::program_text::{decoded_text, stripped};

use crate::{Context, Git, Request};

/// Tell whether a hooks folder's executable bits mean anything: false where git records that
/// the filesystem holding it cannot keep one. Takes the git handle and the folder. Returns the
/// answer, true when git does not say.
pub fn honours_exec_bit(git: &Git, hooks: &Path) -> bool {
    let request = Request::new(Context::Untrusted, Some(hooks), &["config", "--type=bool", "--get", "core.fileMode"]);
    let answer = match git.run(&request) {
        Ok(done) if done.succeeded() => decoded_text(&done.stdout),
        _ => String::new(),
    };
    stripped(&answer).to_lowercase() != "false"
}
