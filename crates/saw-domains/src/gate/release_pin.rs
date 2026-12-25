//! Resolves the release a gate is pinned to: the latest SAW Guard release or the one the operator
//! names, its commit, and the saw version that commit installs.

use saw_git::naming::is_branch_name;
use saw_platform::network::github::contents::read_dir_at;
use saw_platform::network::github::releases::{latest_release, names_no_commit, ref_commit, ref_commit_sha};
use saw_platform::network::github::{Fetch, ReadCause};
use saw_utils::characters::first_characters;
use saw_utils::data_value::Value;

use super::constants::{SAW_GUARD_OWNER, SAW_GUARD_REPO};
use super::freshness::{is_version, older};
use super::refs::{classify_pin, Pin};

const COMMIT_LENGTH: usize = 40;

/// The folder of SAW Guard that holds a hash lock for each saw version it installs.
const LOCKS_FOLDER: &str = "locks";

/// The commit a gate is pinned to, the release tag it came from, and the newest saw it installs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleasePin {
    pub commit: String,
    pub tag: Option<String>,
    pub scanner: String,
}

/// Why no release was resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unresolved {
    /// GitHub did not name the latest release or its commit.
    NotFound,
    /// SAW Guard has no release by the name the operator gave.
    NoSuchRelease(String),
    /// GitHub gave no commit for the release the operator named, and did not say it has none.
    NamedUnanswered(String),
    /// GitHub did not list the saw versions the release installs.
    ScannerUnread,
    /// The release named holds no hash lock.
    WithoutLock(String),
}

/// Resolve a commit or tag the operator names, else the latest release.
pub fn resolve_pin(fetch: Fetch<'_>, token: Option<&str>, named: Option<&str>) -> Result<ReleasePin, Unresolved> {
    let (commit, tag) = match named.filter(|named| !named.is_empty()) {
        Some(commit) if classify_pin(commit) == Pin::Sha => (commit.to_string(), None),
        Some(tag) => named_commit(fetch, token, tag)?,
        None => latest_commit(fetch, token).ok_or(Unresolved::NotFound)?,
    };
    let scanner = locked_scanner(fetch, token, &commit)?.ok_or_else(|| Unresolved::WithoutLock(tag.clone().unwrap_or_else(|| first_characters(&commit, 12).to_string())))?;
    Ok(ReleasePin { commit, tag, scanner })
}

/// Find the commit of the latest release and its tag.
fn latest_commit(fetch: Fetch<'_>, token: Option<&str>) -> Option<(String, Option<String>)> {
    let tag = latest_release(fetch, SAW_GUARD_OWNER, SAW_GUARD_REPO, token)?.get("tag_name").filter(Value::is_truthy)?.display_text();
    let tag = Some(tag).filter(|tag| is_branch_name(tag))?;
    let commit = ref_commit_sha(fetch, SAW_GUARD_OWNER, SAW_GUARD_REPO, &format!("refs/tags/{tag}"), token).filter(|commit| is_full_commit(commit))?;
    Some((commit, Some(tag)))
}

/// Find the commit of the release the operator named, or say that SAW Guard has no such release.
fn named_commit(fetch: Fetch<'_>, token: Option<&str>, tag: &str) -> Result<(String, Option<String>), Unresolved> {
    if !is_branch_name(tag) {
        return Err(Unresolved::NoSuchRelease(tag.to_string()));
    }
    match ref_commit(fetch, SAW_GUARD_OWNER, SAW_GUARD_REPO, &format!("refs/tags/{tag}"), token) {
        Ok(Some(commit)) if is_full_commit(&commit) => Ok((commit, Some(tag.to_string()))),
        Err(failure) if names_no_commit(&failure) => Err(Unresolved::NoSuchRelease(tag.to_string())),
        _ => Err(Unresolved::NamedUnanswered(tag.to_string())),
    }
}

/// Whether a text is a whole commit name.
fn is_full_commit(commit: &str) -> bool {
    commit.len() == COMMIT_LENGTH && classify_pin(commit) == Pin::Sha
}

/// Read the newest saw version a SAW Guard commit holds a hash lock for, none when it holds no lock.
fn locked_scanner(fetch: Fetch<'_>, token: Option<&str>, commit: &str) -> Result<Option<String>, Unresolved> {
    let listed = |token| read_dir_at(fetch, SAW_GUARD_OWNER, SAW_GUARD_REPO, LOCKS_FOLDER, commit, token);
    let signed_in = token.is_some_and(|token| !token.is_empty());
    let entries = match listed(token).or_else(|failure| if signed_in { listed(None) } else { Err(failure) }) {
        Ok(entries) => entries,
        Err(failure) if failure.cause == ReadCause::NotFound => return Ok(None),
        Err(_) => return Err(Unresolved::ScannerUnread),
    };
    let locked = entries.iter().filter_map(|entry| locked_version(&entry.get("name")?.display_text()));
    Ok(locked.reduce(|newest, version| if older(&newest, &version) { version } else { newest }))
}

/// Read the saw version a lock's file name carries.
fn locked_version(name: &str) -> Option<String> {
    let version = name.strip_prefix("stayawakebot-")?.strip_suffix(".txt")?;
    is_version(version).then(|| version.to_string())
}
