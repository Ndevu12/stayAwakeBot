//! Reads what a replayed command changed in its copy: each written file, the index, the refs, HEAD,
//! the operation state and the stash's log.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::listings::{IndexEntry, index_entries, refs_listed};
use super::reproduce::{BRANCH_NOT_TEXT, Holding, tree_of_files};
use super::upstreams::{Upstream, upstreams_of_new_branches};
use super::{PSEUDO_REFS, STATE_FILES, STATE_FOLDERS, output_of, small_text, small_utf8_text, state_bytes};
use crate::calls::{COMMIT_TREE_FILES_IN_A_COPY, DIFF_TREE_FILES_IN_A_COPY, FOR_EACH_REF_IDS_NAMES_AND_TARGETS_IN_A_COPY, LS_FILES_ENTRIES_IN_A_COPY};
use crate::{Git, Request};
use saw_platform::files::presence::anything_at;

const GITLINK: &[u8] = b"160000";
const SAID_CHARACTERS: usize = 600;
const STASH_LOG: [&str; 3] = ["logs", "refs", "stash"];
const SAW_IDENTITY: [(&str, &str); 6] = [
    ("GIT_AUTHOR_NAME", "saw"), ("GIT_AUTHOR_EMAIL", "saw@localhost"), ("GIT_AUTHOR_DATE", "0 +0000"),
    ("GIT_COMMITTER_NAME", "saw"), ("GIT_COMMITTER_EMAIL", "saw@localhost"), ("GIT_COMMITTER_DATE", "0 +0000"),
];

/// One working-tree path whose bytes change: its path, and its new mode and blob, both empty for a
/// removed file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileChange {
    pub path: Vec<u8>,
    pub mode: String,
    pub blob: String,
}

/// One index path whose entries change: its entries before and after, each by stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexChange {
    pub path: Vec<u8>,
    pub before: Vec<IndexEntry>,
    pub after: Vec<IndexEntry>,
}

/// One ref that moves: its name in git's bytes, where it points after and before, empty for none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefChange {
    pub name: Vec<u8>,
    pub new: String,
    pub old: String,
}

/// What a replayed command changes in its copy.
#[derive(Debug, Clone)]
pub struct Replayed {
    pub holding: Holding,
    /// Whether git finished the command.
    pub finished: bool,
    /// The end of what git said, its errors first.
    pub said: String,
    pub files: Vec<FileChange>,
    /// The commit that holds the written files.
    pub files_after: String,
    pub index: Vec<IndexChange>,
    pub refs: Vec<RefChange>,
    /// The upstream the command gave each branch it created.
    pub upstreams: Vec<Upstream>,
    /// What the copy's HEAD file holds after, trimmed.
    pub head: String,
    /// The operation state files and folders the command left or changed.
    pub state_left: Vec<String>,
    /// The operation state files and folders the command removed.
    pub state_removed: Vec<String>,
    /// The stash's log after, when the command changed it.
    pub stash_log: Option<Vec<u8>>,
    /// Each pseudo-ref the command changed, with what it names after.
    pub pseudo_refs: Vec<(String, String)>,
    /// What git wrote to its output and to its errors.
    pub output: (String, String),
    /// What a fetch wrote to `FETCH_HEAD`, when it changed.
    pub fetch_head: Option<Vec<u8>>,
    /// The code git ended with, for a command run as typed.
    pub exit_code: Option<i32>,
}

impl Replayed {
    /// Tell whether the command changes no file, no index entry and no operation state.
    pub fn changes_nothing_but_refs(&self) -> bool {
        self.files.is_empty() && self.index.is_empty() && self.state_left.is_empty() && self.state_removed.is_empty()
    }

    /// Tell whether the command changes nothing at all, HEAD included.
    pub fn unchanged(&self) -> bool {
        self.changes_nothing_but_refs() && self.refs.is_empty() && self.stash_log.is_none() && self.fetch_head.is_none() && self.head == self.holding.head.trim()
    }
}

/// How a replayed command ended: whether git finished it, what it wrote, and its exit code.
#[derive(Debug, Clone, Default)]
pub struct Ending {
    pub finished: bool,
    pub output: (String, String),
    pub fetch_head: Option<Vec<u8>>,
    pub exit_code: Option<i32>,
}

/// Read what a replay changed in its copy.
pub fn read_result(git: &Git, holding: &Holding, ending: Ending) -> Replayed {
    let (bare, work) = (holding.bare.as_path(), holding.work.as_path());
    let after_entries = output_of(git, &Request::new(Some(work), LS_FILES_ENTRIES_IN_A_COPY.call())).and_then(|listed| index_entries(&listed)).unwrap_or_default();
    let paths: BTreeSet<&Vec<u8>> = holding.index.keys().chain(after_entries.keys()).collect();
    let index = paths.into_iter().filter_map(|path| {
        let (before, after) = (holding.index.get(path).cloned().unwrap_or_default(), after_entries.get(path).cloned().unwrap_or_default());
        (before != after).then(|| IndexChange { path: path.clone(), before, after })
    }).collect();
    let after_tree = tree_of_files(git, work, &holding.files_index, &bare.join("after.index")).unwrap_or_else(|| holding.files_before.clone());
    let files_after = commit(git, bare, &after_tree);
    let listed = output_of(git, &Request::new(Some(bare), DIFF_TREE_FILES_IN_A_COPY.with(&[&holding.files_before, &after_tree]))).unwrap_or_default();
    let files = files_changed(&listed);
    let (refs_after, _) = refs_listed(&output_of(git, &Request::new(Some(bare), FOR_EACH_REF_IDS_NAMES_AND_TARGETS_IN_A_COPY.call())).unwrap_or_default());
    let refs = changed_refs(&holding.refs, &refs_after);
    let upstreams = upstreams_of_new_branches(git, bare, &refs);
    let head = small_utf8_text(&bare.join("HEAD"));
    let pseudo_refs = PSEUDO_REFS.iter().filter_map(|name| {
        let held = String::from_utf8_lossy(holding.state_of(name).unwrap_or_default()).into_owned();
        let now = small_text(&bare.join(name));
        (now != held).then(|| (name.to_string(), now.trim().to_string()))
    }).collect();
    let mut present: Vec<(String, Option<Vec<u8>>)> = STATE_FILES.iter().filter(|name| anything_at(&bare.join(name))).map(|name| (name.to_string(), state_bytes(&bare.join(name)))).collect();
    present.extend(STATE_FOLDERS.iter().filter(|name| anything_at(&bare.join(name))).map(|name| (name.to_string(), None)));
    let held = |name: &str| holding.state.iter().find(|(found, _)| found == name).map(|(_, data)| data);
    let state_left = present.iter().filter(|(name, data)| held(name).is_none_or(|before| before != data)).map(|(name, _)| name.clone()).collect();
    let state_removed = holding.state.iter().map(|(name, _)| name).filter(|name| !present.iter().any(|(found, _)| found == *name) && !PSEUDO_REFS.contains(&name.as_str())).cloned().collect();
    let stash_log = state_bytes(&STASH_LOG.iter().fold(bare.to_path_buf(), |path, part| path.join(part)));
    let stash_before = state_bytes(&STASH_LOG.iter().fold(holding.location.common_dir.clone(), |path, part| path.join(part)));
    let ending = if head.is_some() { ending } else { Ending { output: (String::new(), BRANCH_NOT_TEXT.to_string()), ..Ending::default() } };
    let head = head.unwrap_or_default().trim().to_string();
    let Ending { finished, output, fetch_head, exit_code } = ending;
    let said = last_characters(if output.1.is_empty() { &output.0 } else { &output.1 });
    Replayed {
        holding: holding.clone(), finished, said, files, files_after, index, refs, upstreams, head, state_left, state_removed,
        stash_log: if stash_log != stash_before { stash_log } else { None }, pseudo_refs, output, fetch_head, exit_code,
    }
}

/// Read `diff-tree -r -z` output into each file whose bytes change, submodules left out.
fn files_changed(listed: &[u8]) -> Vec<FileChange> {
    let fields: Vec<&[u8]> = listed.split(|byte| *byte == 0).collect();
    let mut files = Vec::new();
    for pair in fields.chunks_exact(2) {
        let parts: Vec<&[u8]> = pair[0].split(|byte| *byte == b' ').collect();
        if parts.len() < 5 {
            continue;
        }
        let (old_mode, new_mode, new_id, status) = (parts[0].strip_prefix(b":").unwrap_or(parts[0]), parts[1], parts[3], parts[4]);
        if old_mode == GITLINK || new_mode == GITLINK {
            continue;
        }
        let removed = status.starts_with(b"D");
        let text = |bytes: &[u8]| if removed { String::new() } else { String::from_utf8_lossy(bytes).into_owned() };
        files.push(FileChange { path: pair[1].to_vec(), mode: text(new_mode), blob: text(new_id) });
    }
    files
}

fn changed_refs(before: &BTreeMap<Vec<u8>, String>, after: &BTreeMap<Vec<u8>, String>) -> Vec<RefChange> {
    let names: BTreeSet<&Vec<u8>> = before.keys().chain(after.keys()).collect();
    names.into_iter().filter_map(|name| {
        let (new, old) = (after.get(name).cloned().unwrap_or_default(), before.get(name).cloned().unwrap_or_default());
        (new != old).then(|| RefChange { name: name.clone(), new, old })
    }).collect()
}

/// Make the one commit that holds a tree, the tree itself when git could not.
fn commit(git: &Git, bare: &Path, tree: &str) -> String {
    let mut request = Request::new(Some(bare), COMMIT_TREE_FILES_IN_A_COPY.with(&[tree]));
    request.identity = SAW_IDENTITY.iter().map(|(name, value)| (*name, (*value).into())).collect();
    output_of(git, &request).map(|made| String::from_utf8_lossy(&made).trim().to_string()).unwrap_or_else(|| tree.to_string())
}

fn last_characters(text: &str) -> String {
    let trimmed = text.trim();
    let count = trimmed.chars().count();
    trimmed.chars().skip(count.saturating_sub(SAID_CHARACTERS)).collect()
}
