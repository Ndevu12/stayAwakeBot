//! Reads the branches and tags a GitHub repository holds, from no local repository.

use saw_utils::program_text::decoded_text;

use super::lease_push::PUSH_TIME_LIMIT;
use super::{GithubCloner, Reach};
use crate::calls::{LS_REMOTE_GITHUB_HEADS, LS_REMOTE_GITHUB_TAGS};
use crate::{Call, Request};

const TAGS: &str = "refs/tags/";
const PEELED: &str = "^{}";

/// Read the commit a remote branch is at: `Some(None)` when the remote has no such branch, none when
/// the remote could not be asked or named something that is not an object id.
pub fn remote_head(cloner: &GithubCloner<'_>, slug: &str, branch: &str) -> Option<Option<String>> {
    let wanted = format!("refs/heads/{branch}");
    let listed = listed(cloner, slug, &|url| LS_REMOTE_GITHUB_HEADS.with(&[url, &wanted]))?;
    // Only the line naming the whole ref counts.
    for line in listed.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        if words.len() < 2 || words[1] != wanted {
            continue;
        }
        return is_object_id(words[0]).then(|| Some(words[0].to_string()));
    }
    Some(None)
}

/// List the tag names the remote holds at any of `commits`, an annotated tag by the commit it names;
/// none when the remote could not be asked.
pub fn remote_tags_at(cloner: &GithubCloner<'_>, slug: &str, commits: &[String]) -> Option<Vec<String>> {
    let listed = listed(cloner, slug, &|url| LS_REMOTE_GITHUB_TAGS.with(&[url]))?;
    let mut names: Vec<String> = listed.lines().filter_map(|line| {
        let words: Vec<&str> = line.split_whitespace().collect();
        let [object, name] = words[..] else { return None };
        let tag = name.strip_prefix(TAGS)?;
        commits.iter().any(|commit| commit == object).then(|| tag.strip_suffix(PEELED).unwrap_or(tag).to_string())
    }).collect();
    names.sort();
    names.dedup();
    Some(names)
}

/// Run one listing over each transport until one answers, giving what it printed.
fn listed(cloner: &GithubCloner<'_>, slug: &str, listing_call: &dyn Fn(&str) -> Call) -> Option<String> {
    let mut attempt = |reach: &Reach<'_>| {
        let request = Request { env: Some(reach.env), saw_settings: reach.settings, timeout: PUSH_TIME_LIMIT, ..Request::new(None, listing_call(&reach.url)) };
        cloner.runner().run(&request).ok()
    };
    cloner.reach(slug, &mut attempt).filter(|done| done.succeeded()).map(|done| decoded_text(&done.stdout))
}

/// Tell whether text is a whole object id in lowercase hex.
fn is_object_id(text: &str) -> bool {
    text.len() == 40 && text.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}
