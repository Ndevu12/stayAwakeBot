//! Lists refs with the objects they point at: every ref, one checkout's own refs and pseudo-refs,
//! and the branches and tags holding a commit.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::files::presence::is_link;
use saw_platform::files::walk;
use saw_utils::program_text::{decoded_text, split_lines, words};

use crate::calls::{CAT_FILE_BATCH_CHECK, FOR_EACH_REF_TIPS, FOR_EACH_REF_TIPS_CONTAINING};
use crate::exec_surface::git_folders;
use crate::own_view::OwnView;
use crate::history_tips::Tip;

const BRANCHES_AND_TAGS: [&str; 3] = ["refs/heads/", "refs/remotes/", "refs/tags/"];
const PSEUDO_REFS: [&str; 8] =
    ["ORIG_HEAD", "FETCH_HEAD", "MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "REBASE_HEAD", "BISECT_HEAD", "AUTO_MERGE"];

/// List the pseudo-refs one checkout holds, such as `ORIG_HEAD`, with what they point at. Takes the
/// view and the folder git keeps that checkout's refs in. Returns each one present, or None when
/// git could not answer.
pub fn pseudo_refs_in(view: &OwnView, gitdir: &Path) -> Option<Vec<Tip>> {
    let names: String = PSEUDO_REFS.iter().map(|name| format!("{name}\n")).collect();
    let done = view.untrusted_in(Some(gitdir), CAT_FILE_BATCH_CHECK.call(), Some(names.into_bytes()))?;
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
    let call = match contains {
        Some(commit) => FOR_EACH_REF_TIPS_CONTAINING.with(&[&[commit], patterns].concat()),
        None => FOR_EACH_REF_TIPS.with(patterns),
    };
    let named = view.answer_in(gitdir, call)?;
    let rows: Vec<[&str; 3]> = named.split('\n').filter(|line| !line.is_empty()).map(|line| line.split('\0').collect::<Vec<_>>().try_into().ok()).collect::<Option<_>>()?;
    let listed: BTreeSet<&str> = rows.iter().map(|[name, ..]| *name).collect();
    Some(rows.iter().filter(|[_, _, target]| target.is_empty() || !listed.contains(target)).map(|[name, tip, _]| (name.to_string(), tip.to_string())).collect())
}

/// Shorten a ref's name the way a person names it. Takes the full name. Returns `main` for a
/// branch, `origin/main` for a fetched branch and `tags/v1` for a tag.
fn short_name(name: &str) -> &str {
    BRANCHES_AND_TAGS[..2].iter().find_map(|prefix| name.strip_prefix(prefix)).unwrap_or_else(|| under_refs(name))
}

fn under_refs(name: &str) -> &str {
    name.strip_prefix("refs/").unwrap_or(name)
}

/// Every branch and fetched branch, by short name: those git lists, each with its tip, and those it keeps a file for and does not list.
pub struct EveryBranch {
    pub listed: Vec<Tip>,
    pub unread: Vec<String>,
}

/// List every branch and fetched branch, None when git could not list them. A short name two of them share is given with `heads/` or `remotes/`.
pub fn every_branch(view: &OwnView) -> Option<EveryBranch> {
    let listed = refs_in(view, &BRANCHES_AND_TAGS[..2], None, None)?;
    let (_, common) = git_folders(view.git, view.repo);
    let unread = kept_and_not_listed(&common, &listed.iter().map(|(name, _)| name.as_str()).collect());
    let mut names: Vec<&str> = listed.iter().map(|(name, _)| name.as_str()).chain(unread.iter().map(String::as_str)).map(short_name).collect();
    names.sort_unstable();
    let shared: BTreeSet<&str> = names.windows(2).filter(|pair| pair[0] == pair[1]).map(|pair| pair[0]).collect();
    let told = |name: &str| if shared.contains(short_name(name)) { under_refs(name) } else { short_name(name) }.to_string();
    Some(EveryBranch { listed: listed.iter().map(|(name, tip)| (told(name), tip.clone())).collect(), unread: unread.iter().map(|name| told(name)).collect() })
}

/// Name each branch git keeps a file for and did not list, and each folder of them that cannot be opened. A symbolic one is left out: what it names is listed, or is gone.
fn kept_and_not_listed(common: &Path, listed: &BTreeSet<&str>) -> Vec<String> {
    let mut found = Vec::new();
    for folder in ["refs/heads", "refs/remotes"].map(|folder| common.join(folder)).iter().filter(|folder| folder.is_dir()) {
        let met = walk(common, folder, &|_| false);
        let is_symbolic = |path: &Path| is_link(&common.join(path)) || fs::read(common.join(path)).is_ok_and(|text| text.starts_with(b"ref:"));
        let kept = met.files.iter().filter(|path| path.extension().is_none_or(|extension| extension != "lock") && !is_symbolic(path)).map(PathBuf::as_path);
        let closed = met.unwalkable.iter().map(|(path, _)| path.as_path());
        found.extend(kept.chain(closed).map(ref_name).filter(|name| !listed.contains(name.as_str())));
    }
    found
}

/// Write the path of a ref's file as the ref's name.
fn ref_name(path: &Path) -> String {
    path.iter().map(|part| part.to_string_lossy()).collect::<Vec<_>>().join("/")
}

/// Name the branches, fetched branches and tags whose history holds a commit. Takes the view and the
/// commit. Returns each one's short name, or None when git could not answer.
pub fn refs_containing(view: &OwnView, commit: &str) -> Option<Vec<String>> {
    let held = refs_in(view, &BRANCHES_AND_TAGS, None, Some(commit))?;
    Some(held.iter().map(|(name, _)| short_name(name).to_string()).collect())
}
