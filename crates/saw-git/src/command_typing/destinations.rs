//! Asks git where a push or ls-remote goes, for telling whether it reaches this machine.

use super::git_reads::Call;
use super::runs_directly::Place;
use super::subcommand_options::Resolved;

const PUSH_REWRITES: &str = r"^url\..*\.pushinsteadof$";

/// Tell whether a push or ls-remote may reach a repository on this machine or a program: a word
/// that is a folder here, or any address git names for it that is not a network address.
pub fn reaches_this_machine(sub: &str, resolved: &Resolved, place: &Place) -> bool {
    if resolved.words.first().is_some_and(|word| place.here.join(word).is_dir()) {
        return true;
    }
    destinations(sub, resolved, place).is_none_or(|addresses| !addresses.iter().all(|address| is_network_address(address)))
}

/// List the addresses git names for each repository a push or ls-remote names, or for the remote it
/// would use. None when git names none or gives no answer.
fn destinations(sub: &str, resolved: &Resolved, place: &Place) -> Option<Vec<String>> {
    let pushes = sub == "push";
    let repo_values = resolved.options.iter().filter(|(name, _)| pushes && name == "--repo").filter_map(|(_, value)| value.clone());
    let mut named: Vec<String> = repo_values.chain(resolved.words.first().cloned()).collect();
    if named.is_empty() {
        let branch = git_lines(place, &["symbolic-ref", "--short", "-q", "HEAD"])?;
        let asked = if pushes { "--format=%(push:remotename)" } else { "--format=%(upstream:remotename)" };
        named = git_lines(place, &["for-each-ref", asked, &format!("refs/heads/{}", branch[0])])?;
    }
    let mut addresses = Vec::new();
    for repository in named {
        if pushes {
            if let Some(configured) = git_lines(place, &["remote", "get-url", "--push", "--all", &repository]) {
                addresses.extend(configured);
                continue;
            }
            if git_lines(place, &["config", "--get-regexp", PUSH_REWRITES]).is_some() {
                return None;
            }
        }
        addresses.extend(git_lines(place, &["ls-remote", "--get-url", &repository])?);
        if pushes {
            addresses.push(repository);
        }
    }
    Some(addresses)
}

/// Ask git a question in the folder the command acts on and read the lines of its answer. None
/// when git fails or answers nothing.
fn git_lines(place: &Place, args: &[&str]) -> Option<Vec<String>> {
    let answered = place.git.answer(&Call::repository(place.target, args));
    let lines: Vec<String> = String::from_utf8_lossy(answered.succeeded()?).lines().filter(|line| !line.trim().is_empty()).map(String::from).collect();
    (!lines.is_empty()).then_some(lines)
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
