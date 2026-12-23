//! Asks git where a command that reaches a remote goes, for telling whether it reaches this machine.

use std::path::Path;

use super::git_reads::{AnswersReads, Call};
use super::runs_directly::Place;
use super::subcommand_options::Resolved;

const PUSH_REWRITES: &str = r"^url\..*\.pushinsteadof$";
const PUSH: &str = "push";

/// Tell whether a push or ls-remote may reach a repository on this machine or a program: a word
/// that is a folder here, or any address git names for it that is not a network address.
pub fn reaches_this_machine(sub: &str, resolved: &Resolved, place: &Place) -> bool {
    if resolved.words.first().is_some_and(|word| place.here.join(word).is_dir()) {
        return true;
    }
    destinations(sub, resolved, place.target, place.git).is_none_or(|addresses| !addresses.iter().all(|address| is_network_address(address)))
}

/// List the addresses git names in `target` for each repository a push or ls-remote names, or for
/// the remote it would use. None when git names none or gives no answer.
pub fn destinations(sub: &str, resolved: &Resolved, target: &Path, git: &dyn AnswersReads) -> Option<Vec<String>> {
    let named = repositories_named(sub, resolved, target, git)?;
    addresses_of(&named, sub == PUSH, Some(target), git)
}

/// Name the repositories a command names in `target`: each `--repo` of a push and its first word,
/// else the remote its branch pushes to or fetches from. None when git names none.
pub fn repositories_named(sub: &str, resolved: &Resolved, target: &Path, git: &dyn AnswersReads) -> Option<Vec<String>> {
    let pushes = sub == PUSH;
    let repo_values = resolved.options.iter().filter(|(name, _)| pushes && name == "--repo").filter_map(|(_, value)| value.clone());
    let named: Vec<String> = repo_values.chain(resolved.words.first().cloned()).collect();
    if !named.is_empty() {
        return Some(named);
    }
    let branch = git_lines(git, Some(target), &["symbolic-ref", "--short", "-q", "HEAD"])?;
    let asked = if pushes { "--format=%(push:remotename)" } else { "--format=%(upstream:remotename)" };
    git_lines(git, Some(target), &["for-each-ref", asked, &format!("refs/heads/{}", branch[0])])
}

/// List the addresses git names for repositories, asked at a place or outside every repository, a
/// push's own addresses given too. None when git gives no answer.
pub fn addresses_of(named: &[String], pushes: bool, place: Option<&Path>, git: &dyn AnswersReads) -> Option<Vec<String>> {
    let asked_lines = |args: &[&str]| git_lines(git, place, args);
    let mut addresses = Vec::new();
    for repository in named {
        if pushes {
            if let Some(configured) = asked_lines(&["remote", "get-url", "--push", "--all", repository]) {
                addresses.extend(configured);
                continue;
            }
            if asked_lines(&["config", "--get-regexp", PUSH_REWRITES]).is_some() {
                return None;
            }
        }
        addresses.extend(asked_lines(&["ls-remote", "--get-url", repository])?);
        if pushes {
            addresses.push(repository.clone());
        }
    }
    Some(addresses)
}

/// Ask git a question in the folder the command acts on, or outside every repository, and read the
/// lines of its answer. None when git fails or answers nothing.
fn git_lines(git: &dyn AnswersReads, place: Option<&Path>, args: &[&str]) -> Option<Vec<String>> {
    let call = match place {
        Some(place) => Call::repository(place, args),
        None => Call::settings(None, args),
    };
    let answered = git.answer_read(&call);
    let lines: Vec<String> = String::from_utf8_lossy(answered.succeeded()?).lines().filter(|line| !line.trim().is_empty()).map(String::from).collect();
    (!lines.is_empty()).then_some(lines)
}

/// Give the path on this machine an address names: the address itself or what follows `file://` or
/// `file:`, none for an address with a scheme or a remote helper.
pub fn path_in_address(address: &str) -> Option<&str> {
    if let Some(path) = address.strip_prefix("file://").or_else(|| address.strip_prefix("file:")) {
        return Some(path);
    }
    (!(address.contains("::") || address.contains("://") || is_network_address(address))).then_some(address)
}

/// Tell whether git reaches an address over the network: `http://`, `https://`, `ssh://`, `git://`,
/// or `[user@]host:path` with no `::`, no `://`, no drive letter and no `/` or `\\` before its first `:`.
pub fn is_network_address(address: &str) -> bool {
    if ["http://", "https://", "ssh://", "git://"].iter().any(|scheme| address.starts_with(scheme)) {
        return !address.contains("::");
    }
    let Some(colon) = address.find(':') else { return false };
    let host = &address[..colon];
    let drive = host.len() == 1 && host.as_bytes()[0].is_ascii_alphabetic();
    !address.contains("::") && !address.contains("://") && !host.is_empty() && !drive && !host.starts_with('-')
        && !host.contains(['/', '\\'])
}
