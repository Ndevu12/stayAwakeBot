//! Lists the refs, stash entries and checkouts that keep a repository's history reachable.

mod counted;
mod refs;
pub mod branches;
pub mod whole_history;

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use saw_platform::files::path_text;
use saw_utils::program_text::{split_lines, stripped, words};

use crate::calls::{REV_LIST_STASH, REV_PARSE_COMMON_DIR, WORKTREE_LIST};
use crate::own_view::OwnView;

pub use counted::{commit_count, refs_under};
pub use refs::{EveryBranch, every_branch, refs_containing, refs_in};

/// A ref or checkout that keeps history reachable: its name and the object it points at.
pub type Tip = (String, String);

const PER_CHECKOUT: [&str; 3] = ["refs/bisect/", "refs/worktree/", "refs/rewritten/"];

/// List the refs and checkouts that can still reach a commit. Takes the view. Returns each as its
/// name and tip, and what could not be listed.
pub fn history_tips(view: &OwnView) -> (Vec<Tip>, Vec<String>) {
    let mut out: Vec<Tip> = Vec::new();
    let mut unsure: Vec<String> = Vec::new();
    match refs::refs_in(view, &["refs/"], None, None) {
        None => unsure.push("the tags, stashes and other refs".into()),
        Some(shared) => out.extend(shared.into_iter().filter(|(name, _)| !PER_CHECKOUT.iter().any(|prefix| name.starts_with(prefix)))),
    }
    let checkouts = checkout_dirs(view);
    if checkouts.is_none() {
        unsure.push("the other checkouts' own refs".into());
    }
    for (label, gitdir) in checkouts.unwrap_or_default() {
        let own = refs::refs_in(view, &PER_CHECKOUT, Some(&gitdir), None);
        let pseudo = refs::pseudo_refs_in(view, &gitdir);
        if own.is_none() || pseudo.is_none() {
            unsure.push(format!("the refs of {label}"));
        }
        let kept = own.unwrap_or_default().into_iter().chain(pseudo.unwrap_or_default());
        out.extend(kept.map(|(name, tip)| (format!("{label}/{name}"), tip)));
    }
    if out.iter().any(|(name, _)| name == "refs/stash") {
        match view.answer(REV_LIST_STASH.call()) {
            None => unsure.push("the stash entries".into()),
            Some(entries) => {
                let stashed: Vec<&str> = words(&entries);
                out.retain(|(name, tip)| name != "refs/stash" || !stashed.contains(&tip.as_str()));
                out.extend(stashed.iter().enumerate().map(|(at, sha)| (format!("stash@{{{at}}}"), sha.to_string())));
            }
        }
    }
    let heads = checkout_heads(view);
    if heads.is_none() {
        unsure.push("the other checkouts".into());
    }
    out.extend(heads.unwrap_or_default());
    (out, unsure)
}

/// Find the folder git keeps each checkout's own refs in. Takes the view. Returns each checkout's
/// label, written the way git addresses another checkout's refs, with its folder, or None when they
/// could not be found.
fn checkout_dirs(view: &OwnView) -> Option<Vec<(String, PathBuf)>> {
    let common = view.answer(REV_PARSE_COMMON_DIR.call())?;
    let root = PathBuf::from(stripped(&common));
    if root.as_os_str().is_empty() {
        return None;
    }
    let mut dirs = vec![("main-worktree".to_string(), root.clone())];
    let listed = match fs::read_dir(root.join("worktrees")) {
        Ok(listed) => listed,
        Err(error) if error.kind() == ErrorKind::NotFound => return Some(dirs),
        Err(_) => return None,
    };
    let mut linked: Vec<PathBuf> = Vec::new();
    for entry in listed {
        let path = entry.ok()?.path();
        if path.is_dir() {
            linked.push(path);
        }
    }
    linked.sort_by_key(|path| path_text(path).code_points());
    for path in linked {
        let name = path.file_name().map(|name| path_text(Path::new(name)).with_surrogates_replaced()).unwrap_or_default();
        dirs.push((format!("worktrees/{name}"), path));
    }
    Some(dirs)
}

/// List the commit each checkout of the repository is on. Takes the view. Returns the label and
/// commit of each checkout on a commit, or None when git could not list them.
fn checkout_heads(view: &OwnView) -> Option<Vec<Tip>> {
    let worktrees = view.answer(WORKTREE_LIST.call())?;
    let mut heads = Vec::new();
    let mut path = "";
    for line in split_lines(&worktrees) {
        if let Some(named) = line.strip_prefix("worktree ") {
            path = named;
        } else if let Some(head) = line.strip_prefix("HEAD ") {
            let commit = stripped(head);
            if !commit.trim_matches('0').is_empty() {
                heads.push((format!("worktree {path}"), commit.to_string()));
            }
        }
    }
    Some(heads)
}
