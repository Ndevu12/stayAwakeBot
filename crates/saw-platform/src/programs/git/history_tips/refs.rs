//! Lists refs with the objects they point at: every ref, one checkout's own refs and pseudo-refs,
//! and the branches and tags holding a commit.

use std::collections::BTreeSet;
use std::path::Path;

use saw_utils::program_text::{decoded_text, split_lines, words};

use crate::programs::git::own_view::OwnView;
use crate::programs::git::history_tips::Tip;

const BRANCHES_AND_TAGS: [&str; 3] = ["refs/heads/", "refs/remotes/", "refs/tags/"];
const PSEUDO_REFS: [&str; 8] =
    ["ORIG_HEAD", "FETCH_HEAD", "MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "REBASE_HEAD", "BISECT_HEAD", "AUTO_MERGE"];
const REF_FORMAT: &str = "--format=%(refname)%00%(objectname)%00%(symref)";

/// Write the option that points git at one checkout's own folder. Takes the folder. Returns the
/// option.
fn git_dir_option(gitdir: &Path) -> String {
    format!("--git-dir={}", gitdir.display())
}

/// List the pseudo-refs one checkout holds, such as `ORIG_HEAD`, with what they point at. Takes the
/// view and the folder git keeps that checkout's refs in. Returns each one present, or None when
/// git could not answer.
pub fn pseudo_refs_in(view: &OwnView, gitdir: &Path) -> Option<Vec<Tip>> {
    let git_dir = git_dir_option(gitdir);
    let names: String = PSEUDO_REFS.iter().map(|name| format!("{name}\n")).collect();
    let done = view.untrusted(&[&git_dir, "cat-file", "--batch-check"], Some(names.into_bytes()))?;
    if !done.succeeded() {
        return None;
    }
    let text = decoded_text(&done.stdout);
    let lines = split_lines(&text);
    if lines.len() != PSEUDO_REFS.len() {
        return None;
    }
    let mut out = Vec::new();
    for (name, line) in PSEUDO_REFS.iter().zip(lines) {
        let parts = words(line);
        if parts.len() == 3 {
            out.push((name.to_string(), parts[0].to_string()));
        } else if parts.last() != Some(&"missing") {
            return None;
        }
    }
    Some(out)
}

/// List refs with their tips, leaving out a symbolic ref whose target is listed in its own right.
/// Takes the view, the ref patterns, the folder git keeps one checkout's refs in when those are
/// the ones asked for, and a commit every listed ref must reach, None for every ref. Returns each
/// ref's name and tip, or None when git could not list them.
pub fn refs_in(view: &OwnView, patterns: &[&str], gitdir: Option<&Path>, contains: Option<&str>) -> Option<Vec<Tip>> {
    let git_dir = gitdir.map(git_dir_option);
    let mut args: Vec<&str> = git_dir.iter().map(String::as_str).collect();
    args.push("for-each-ref");
    if let Some(commit) = contains {
        args.extend(["--contains", commit]);
    }
    args.push(REF_FORMAT);
    args.extend(patterns);
    let named = view.answer(&args)?;
    let rows: Vec<Vec<&str>> =
        split_lines(&named).into_iter().map(|line| line.split('\0').collect::<Vec<_>>()).filter(|parts| parts.len() == 3 && !parts[1].is_empty()).collect();
    let listed: BTreeSet<&str> = rows.iter().map(|parts| parts[0]).collect();
    Some(rows.iter().filter(|parts| !listed.contains(parts[2])).map(|parts| (parts[0].to_string(), parts[1].to_string())).collect())
}

/// Shorten a ref's name the way a person names it. Takes the full name. Returns `main` for a
/// branch, `origin/main` for a fetched branch and `tags/v1` for a tag.
fn short_name(name: &str) -> String {
    for prefix in &BRANCHES_AND_TAGS[..2] {
        if let Some(short) = name.strip_prefix(prefix) {
            return short.to_string();
        }
    }
    name.strip_prefix("refs/").unwrap_or(name).to_string()
}

/// Name the branches, fetched branches and tags whose history holds a commit. Takes the view and the
/// commit. Returns each one's short name, or None when git could not answer.
pub fn refs_containing(view: &OwnView, commit: &str) -> Option<Vec<String>> {
    let held = refs_in(view, &BRANCHES_AND_TAGS, None, Some(commit))?;
    Some(held.iter().map(|(name, _)| short_name(name)).collect())
}
