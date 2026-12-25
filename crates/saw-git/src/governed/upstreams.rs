//! Reads the upstream a replayed command gave each branch it created in its copy, and writes it
//! into the open folder when the folder already has the remote it names.

use std::path::Path;

use super::listings::{Setting, listed_settings};
use super::result::RefChange;
use super::{output_of, succeeded};
use crate::calls::{CONFIG_BRANCH_SETTING, CONFIG_TRACKING_SETTINGS};
use crate::{Git, Request};

const HEADS: &str = "refs/heads/";
const REFS: &str = "refs/";
const REFUSED_IN_A_REF: [char; 7] = ['~', '^', ':', '?', '*', '[', '\\'];
const THIS_REPOSITORY: &str = ".";
const UPSTREAM_KEYS: [&str; 2] = ["remote", "merge"];

/// A branch's upstream: the remote it follows and the branch there it merges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    pub branch: String,
    pub remote: String,
    pub merge: String,
}

/// Read the upstream of each branch a replay created in its copy.
pub fn upstreams_of_new_branches(git: &Git, bare: &Path, refs: &[RefChange]) -> Vec<Upstream> {
    let created: Vec<&str> = refs.iter()
        .filter(|change| change.old.is_empty() && !change.new.is_empty())
        .filter_map(|change| std::str::from_utf8(&change.name).ok()?.strip_prefix(HEADS))
        .collect();
    if created.is_empty() {
        return Vec::new();
    }
    let settings = settings_of(git, bare);
    created.into_iter().filter_map(|branch| {
        let remote = last_value(&settings, &format!("branch.{branch}.remote"))?;
        let merge = last_value(&settings, &format!("branch.{branch}.merge"))?;
        Some(Upstream { branch: branch.to_string(), remote, merge })
    }).collect()
}

/// Write into the open folder each upstream it may carry. Tells whether each one tried was written.
pub fn write_upstreams(git: &Git, top: &Path, upstreams: &[Upstream]) -> bool {
    if upstreams.is_empty() {
        return true;
    }
    let settings = settings_of(git, top);
    upstreams.iter().filter(|upstream| may_carry(&settings, upstream)).all(|upstream| {
        let values = [&upstream.remote, &upstream.merge];
        UPSTREAM_KEYS.iter().zip(values).all(|(name, value)| {
            let key = format!("branch.{}.{name}", upstream.branch);
            succeeded(git, &Request::new(Some(top), CONFIG_BRANCH_SETTING.with(&[&key, value])))
        })
    })
}

/// Tell whether an upstream names this repository or a remote the folder already has, merges a
/// ref, and belongs to a branch that follows nothing yet.
fn may_carry(settings: &[Setting], upstream: &Upstream) -> bool {
    let Upstream { branch, remote, merge } = upstream;
    let known_remote = remote == THIS_REPOSITORY || last_value(settings, &format!("remote.{remote}.url")).is_some_and(|url| !url.is_empty());
    let follows_nothing = UPSTREAM_KEYS.iter().all(|name| !settings.iter().any(|(key, _)| *key == format!("branch.{branch}.{name}")));
    plain(branch) && plain(remote) && names_a_ref(merge) && known_remote && follows_nothing
}

/// Tell whether text is a full ref name with no step up and no character a ref name refuses.
fn names_a_ref(merge: &str) -> bool {
    merge.strip_prefix(REFS).is_some_and(|name| {
        plain(name) && !name.contains("..") && !name.contains("@{") && !name.contains(REFUSED_IN_A_REF) && !name.ends_with(['/', '.'])
    })
}

/// Tell whether a name holds text and no space or control character.
fn plain(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|character| !character.is_control() && !character.is_whitespace())
}

/// Give the last value of a key, None for a key with no value or none at all.
fn last_value(settings: &[Setting], key: &str) -> Option<String> {
    settings.iter().rev().find(|(found, _)| found == key).and_then(|(_, value)| value.clone())
}

/// List a repository's own remote and branch settings, none when git could not list them.
fn settings_of(git: &Git, folder: &Path) -> Vec<Setting> {
    output_of(git, &Request::new(Some(folder), CONFIG_TRACKING_SETTINGS.call())).map(|listed| listed_settings(&listed)).unwrap_or_default()
}
