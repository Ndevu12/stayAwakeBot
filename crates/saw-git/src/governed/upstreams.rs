//! Reads the upstream a replayed command gave each branch it created in its copy, and writes it
//! into the open folder when the folder already has the remote it names.

use std::path::Path;

use super::listings::{Setting, listed_settings};
use super::output_of;
use super::result::RefChange;
use crate::calls::{CONFIG_BRANCH_SETTING, CONFIG_BRANCH_SETTING_UNSET, CONFIG_REMOTE_AND_BRANCH_SETTINGS_EVERYWHERE, CONFIG_TRACKING_SETTINGS};
use crate::{Git, Request};

const HEADS: &str = "refs/heads/";
const REFS: &str = "refs/";
const REFUSED_IN_A_REF: [char; 7] = ['~', '^', ':', '?', '*', '[', '\\'];
const THIS_REPOSITORY: &str = ".";
/// The code `git config --get-regexp` ends with when no setting matches.
const NOTHING_MATCHED: i32 = 1;

/// A branch's upstream: the remote it follows and the branch there it merges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    pub branch: String,
    pub remote: String,
    pub merge: String,
}

/// Read the upstream of each branch a replay created in its copy, leaving out one with more than
/// one remote or merged ref.
pub fn upstreams_of_new_branches(git: &Git, bare: &Path, refs: &[RefChange]) -> Vec<Upstream> {
    let created: Vec<&str> = refs.iter()
        .filter(|change| change.old.is_empty() && !change.new.is_empty())
        .filter_map(|change| std::str::from_utf8(&change.name).ok()?.strip_prefix(HEADS))
        .collect();
    if created.is_empty() {
        return Vec::new();
    }
    let settings = output_of(git, &Request::new(Some(bare), CONFIG_TRACKING_SETTINGS.call())).map(|listed| listed_settings(&listed)).unwrap_or_default();
    created.into_iter().filter_map(|branch| {
        let remote = only_value(&settings, &format!("branch.{branch}.remote"))?;
        let merge = only_value(&settings, &format!("branch.{branch}.merge"))?;
        Some(Upstream { branch: branch.to_string(), remote, merge })
    }).collect()
}

/// Write into the open folder each upstream it may carry, taking back a remote whose merged ref
/// could not be written. Tells whether every one tried was written.
pub fn write_upstreams(git: &Git, top: &Path, upstreams: &[Upstream]) -> bool {
    if upstreams.is_empty() {
        return true;
    }
    let Some(settings) = settings_everywhere(git, top) else { return false };
    upstreams.iter().filter(|upstream| may_carry(&settings, upstream)).fold(true, |all, upstream| written(git, top, upstream) && all)
}

/// Write one upstream's remote and then its merged ref, taking the remote back when the ref fails.
fn written(git: &Git, top: &Path, upstream: &Upstream) -> bool {
    let set = |name: &str, value: &str| {
        let key = format!("branch.{}.{name}", upstream.branch);
        output_of(git, &Request::new(Some(top), CONFIG_BRANCH_SETTING.with(&[&key, value]))).is_some()
    };
    if !set("remote", &upstream.remote) {
        return false;
    }
    if !set("merge", &upstream.merge) {
        let key = format!("branch.{}.remote", upstream.branch);
        output_of(git, &Request::new(Some(top), CONFIG_BRANCH_SETTING_UNSET.with(&[&key])));
        return false;
    }
    true
}

/// Tell whether an upstream names this repository or a remote the folder already has, merges a
/// ref, and belongs to a branch that follows nothing yet in any settings file git reads.
fn may_carry(settings: &[Setting], upstream: &Upstream) -> bool {
    let Upstream { branch, remote, merge } = upstream;
    let has = |key: String| settings.iter().any(|(found, _)| *found == key);
    let known_remote = remote == THIS_REPOSITORY || settings.iter().any(|(key, value)| *key == format!("remote.{remote}.url") && value.as_deref().is_some_and(|url| !url.is_empty()));
    let follows_nothing = !has(format!("branch.{branch}.remote")) && !has(format!("branch.{branch}.merge"));
    a_name(branch) && a_name(remote) && names_a_ref(merge) && known_remote && follows_nothing
}

/// Tell whether text is a full ref name with no step up and no character a ref name refuses.
fn names_a_ref(merge: &str) -> bool {
    merge.strip_prefix(REFS).is_some_and(|name| {
        a_name(name) && !name.contains("..") && !name.contains("@{") && !name.contains(REFUSED_IN_A_REF) && !name.ends_with(['/', '.'])
    })
}

/// Tell whether a name holds text, starts with no dash, and holds no space or control character
/// git refuses in a name.
fn a_name(name: &str) -> bool {
    !name.is_empty() && !name.starts_with('-') && name.chars().all(|character| !character.is_ascii_control() && character != ' ')
}

/// Give the one value of a key, None for a key unset, set with no value or set twice.
fn only_value(settings: &[Setting], key: &str) -> Option<String> {
    let mut values = settings.iter().filter(|(found, _)| found == key).map(|(_, value)| value.clone());
    match (values.next(), values.next()) {
        (Some(value), None) => value,
        _ => None,
    }
}

/// List the remote and branch settings of every file git reads in a folder, included ones too,
/// None when git could not list them.
fn settings_everywhere(git: &Git, folder: &Path) -> Option<Vec<Setting>> {
    let done = git.run(&Request::new(Some(folder), CONFIG_REMOTE_AND_BRANCH_SETTINGS_EVERYWHERE.call())).ok()?;
    match done.code {
        Some(0) => Some(listed_settings(&done.stdout)),
        Some(NOTHING_MATCHED) if done.stdout.is_empty() => Some(Vec::new()),
        _ => None,
    }
}
