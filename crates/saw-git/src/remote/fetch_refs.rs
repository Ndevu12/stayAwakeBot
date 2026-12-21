//! Refreshes every `refs/remotes/origin/*` from the remote through a bare repository saw owns that
//! borrows the operator's objects and refs, carrying what changed back in one ref transaction.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::Path;

use saw_platform::programs::Finished;
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::program_text::decoded_text;

use super::lease_push::PUSH_TIME_LIMIT;
use super::{GithubCloner, GithubToken, HTTPS_VARIABLES, Reach, checked_url, https_settings};
use crate::calls::{CONFIG_ORIGIN_URL, FETCH_EVERY_BRANCH, FOR_EACH_REF_TIPS};
use crate::governed::apply::after_the_index::update_refs;
use crate::governed::{output_of, text_of};
use crate::history::{Borrowed, GitRepo};
use crate::origin::origin_slug;
use crate::transfer::{Carry, adopt_objects};
use crate::{Git, Request};

const MIRRORED_REFS: [&str; 3] = ["refs/heads/", "refs/remotes/", "refs/tags/"];

/// Refresh the origin's remote-tracking refs over the GitHub transports or the origin's own address,
/// giving nothing or why not, with the token hidden.
pub fn fetch_refs(git: &Git, scratch: &Scratch, cloner: &GithubCloner<'_>, repo: &Path, token: Option<&GithubToken>) -> Result<(), String> {
    let slug = token.and_then(|_| origin_slug(git, repo));
    let fetched = match slug {
        Some(slug) => fetched_through(git, scratch, repo, &mut |run_fetch| cloner.reach(&slug, run_fetch)),
        None => {
            let url = text_of(git, &Request::new(Some(repo), CONFIG_ORIGIN_URL.call()));
            if checked_url(&url).is_none() {
                return Err("origin has no address git may fetch from".to_string());
            }
            let settings = https_settings(&url, token);
            let mut env = git.inherited.clone();
            env.extend(HTTPS_VARIABLES.iter().map(|(key, value)| (OsString::from(key), OsString::from(value))));
            fetched_through(git, scratch, repo, &mut |run_fetch| run_fetch(&Reach { url: url.clone(), env: &env, settings: Some(&settings) }))
        }
    };
    fetched.map_err(|reason| match token {
        Some(token) if !token.text().is_empty() => reason.replace(token.text(), "***"),
        _ => reason,
    })
}

/// A way to run a fetch over each address it may reach, giving the answer that counts.
type Reaching<'f> = dyn FnMut(&mut dyn FnMut(&Reach<'_>) -> Option<Finished>) -> Option<Finished> + 'f;

/// Fetch into a borrowed copy of the repository, then carry every changed ref outside
/// `refs/heads` back with the objects it needs.
fn fetched_through(git: &Git, scratch: &Scratch, repo: &Path, reaching: &mut Reaching<'_>) -> Result<(), String> {
    let before = refs_under(git, repo);
    let operator = GitRepo::new(repo, git, None);
    let borrowed = Borrowed::borrow(&operator, scratch, None, None).ok().filter(Borrowed::lend_in_place).ok_or_else(|| "the repository's objects could not be borrowed to fetch with".to_string())?;
    let copy = borrowed.repository();
    let created: Vec<(String, String, String)> = before.iter().map(|(name, id)| (name.clone(), id.clone(), String::new())).collect();
    if !update_refs(git, copy, &created) {
        return Err("the repository's refs could not be copied to fetch with".to_string());
    }
    let mut run_fetch = |reach: &Reach<'_>| {
        checked_url(&reach.url)?;
        let request = Request { env: Some(reach.env), saw_settings: reach.settings, timeout: PUSH_TIME_LIMIT, ..Request::new(Some(copy), FETCH_EVERY_BRANCH.with(&[&reach.url])) };
        git.run(&request).ok()
    };
    let done = reaching(&mut run_fetch).ok_or_else(|| "git fetch could not run, was refused the remote's address, or exceeded the network timeout".to_string())?;
    if !done.succeeded() {
        let said = if done.stderr.is_empty() { &done.stdout } else { &done.stderr };
        let said = decoded_text(said).trim().to_string();
        return Err(if said.is_empty() { format!("git fetch exited {}", done.code.unwrap_or(-1)) } else { said });
    }
    let after = refs_under(git, copy);
    let names: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    let changes: Vec<(String, String, String)> = names.into_iter().filter(|name| !name.starts_with("refs/heads/") && after.get(*name) != before.get(*name))
        .map(|name| (name.clone(), after.get(name).cloned().unwrap_or_default(), before.get(name).cloned().unwrap_or_default())).collect();
    let tips: Vec<String> = changes.iter().map(|(_, new, _)| new.clone()).filter(|new| !new.is_empty()).collect::<BTreeSet<_>>().into_iter().collect();
    if !tips.is_empty() {
        let known: Vec<String> = before.values().cloned().collect::<BTreeSet<_>>().into_iter().collect();
        adopt_objects(git, scratch, &Carry { into: repo, from: copy, tips: &tips, staged: &[], known: &known })?;
    }
    drop(borrowed);
    if !update_refs(git, repo, &changes) {
        return Err("the remote-tracking refs changed while they were fetched".to_string());
    }
    Ok(())
}

/// Map each branch, remote-tracking ref and tag to the object it names, leaving out symbolic refs.
fn refs_under(git: &Git, repo: &Path) -> BTreeMap<String, String> {
    let listed = output_of(git, &Request::new(Some(repo), FOR_EACH_REF_TIPS.with(&MIRRORED_REFS))).unwrap_or_default();
    decoded_text(&listed).lines().filter_map(|line| {
        let mut parts = line.split('\0');
        let (name, id, target) = (parts.next()?, parts.next()?, parts.next().unwrap_or_default());
        (!name.is_empty() && !id.is_empty() && target.is_empty()).then(|| (name.to_string(), id.to_string()))
    }).collect()
}
