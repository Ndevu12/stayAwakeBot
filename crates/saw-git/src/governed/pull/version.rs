//! Reads the version of the git saw runs.

use super::super::text_of;
use super::table::GitVersion;
use crate::calls::VERSION;
use crate::{Git, Request};

/// Read the version `git version` names, such as "git version 2.39.3 (Apple Git-145)": its major,
/// minor and patch numbers, None when it names none.
pub fn read_version(said: &str) -> Option<GitVersion> {
    let named = said.strip_prefix("git version ")?.split_whitespace().next()?;
    let mut numbers: GitVersion = Vec::new();
    for part in named.split('.').take(3) {
        if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            break;
        }
        numbers.push(part.parse().ok()?);
    }
    if numbers.len() < 2 {
        return None;
    }
    numbers.resize(3, 0);
    Some(numbers)
}

/// Read the version of the git saw runs, None when git does not say.
pub fn running_version(git: &Git) -> Option<GitVersion> {
    read_version(&text_of(git, &Request::new(None, VERSION.call())))
}
