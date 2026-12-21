//! Names the remote a push goes to, and decides whether its tracking refs stand for what it was
//! last seen to hold.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::{PushUpdate, is_absent};
use crate::calls::{CONFIG_MATCHING, FOR_EACH_REF_NAMES_AND_IDS_UNDER};
use crate::own_view::OwnView;
use crate::{Git, Pass};

const REMOTE_URL_SETTINGS: &str = r"^remote\..*\.(url|pushurl)$";
const MOST_REMOTE_NAME_CHARACTERS: usize = 255;

/// Name the configured remote a URL belongs to. Gives None when no remote, or more than one, uses it.
pub fn remote_for_url(git: &Git, pass: Option<&Pass>, repo: &Path, url: &str) -> Option<String> {
    let view = OwnView::new(git, pass, repo);
    let done = view.untrusted_in(None, CONFIG_MATCHING.with(&[REMOTE_URL_SETTINGS]), None)?;
    if !matches!(done.code, Some(0 | 1)) {
        return None;
    }
    let wanted = same_url(url);
    let text = String::from_utf8_lossy(&done.stdout);
    let mut names = BTreeSet::new();
    for line in text.lines() {
        let (key, value) = line.split_once(' ').unwrap_or((line, ""));
        if same_url(value) == wanted && key.starts_with("remote.") && key.matches('.').count() >= 2 {
            names.insert(key["remote.".len()..key.rfind('.').unwrap_or(key.len())].to_string());
        }
    }
    if names.len() == 1 { names.pop_first() } else { None }
}

/// Spell a remote URL one way: no `file://` prefix, trailing slashes or trailing `.git`.
fn same_url(url: &str) -> &str {
    let url = url.trim();
    let url = url.strip_prefix("file://").unwrap_or(url).trim_end_matches('/');
    url.strip_suffix(".git").unwrap_or(url)
}

/// Give the remote whose tracking refs may stand for what it was last seen to hold, or None when
/// it is unnamed or a pushed branch it holds does not match its tracking ref.
pub(super) fn believed(view: &OwnView, remote: Option<&str>, live: &[&PushUpdate]) -> Option<String> {
    let remote = remote.filter(|name| is_remote_name(name))?;
    let prefix = format!("refs/remotes/{remote}/");
    let out = view.fed(FOR_EACH_REF_NAMES_AND_IDS_UNDER.with(&[&prefix]), Vec::new())?;
    let text = String::from_utf8_lossy(&out);
    let tracked: BTreeMap<&str, &str> = text.lines().filter_map(|line| line.split_once(' ')).collect();
    if tracked.is_empty() {
        return None;
    }
    for update in live {
        let Some(branch) = update.remote_ref.strip_prefix("refs/heads/") else { continue };
        if is_absent(&update.remote_oid) {
            continue;
        }
        if tracked.get(format!("{prefix}{branch}").as_str()) != Some(&update.remote_oid.as_str()) {
            return None;
        }
    }
    Some(remote.to_string())
}

fn is_remote_name(name: &str) -> bool {
    (1..=MOST_REMOTE_NAME_CHARACTERS).contains(&name.chars().count())
        && name.chars().all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '/' | '-'))
}
