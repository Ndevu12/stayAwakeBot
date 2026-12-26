//! The git questions a push check asks: what commits add, what a tree holds, which commits lie
//! between tips, what pushed objects name and which objects the repository holds.

use std::collections::btree_map::Entry as MapEntry;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use saw_utils::encodings::surrogate_escape::decoded;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::{Collected, CommitWithParents, Introduced, Role};
use crate::calls::{CAT_FILE_BATCH_CHECK, DIFF_TREE_INTRODUCED, LS_TREE_ALL, REV_LIST_PARENTS_BETWEEN, REV_LIST_PARENTS_PAST_A_REMOTE};
use crate::own_view::OwnView;

pub(super) const FILE_MODE: &[u8] = b"100644";
pub(super) const LINK_MODE: &[u8] = b"120000";
const EXECUTABLE_MODE: &[u8] = b"100755";
const SUBMODULE_MODE: &[u8] = b"160000";
pub(super) const INTRODUCING: [u8; 3] = [b'A', b'M', b'T'];

/// One entry of a raw listing: the commit it was listed under, the new mode, id and status, and the path.
pub(super) struct Listed {
    pub commit: String,
    pub mode: Vec<u8>,
    pub oid: String,
    pub status: u8,
    pub path: SurrogateText,
}

/// Ask git what each commit adds against its first parent. Gives the raw listing, or None when git could not answer.
pub(super) fn introduced_by(view: &OwnView, commits: &[CommitWithParents]) -> Option<Vec<u8>> {
    if commits.is_empty() {
        return Some(Vec::new());
    }
    let feed: String = commits
        .iter()
        .map(|(commit, parents)| match parents.first() {
            Some(parent) => format!("{commit} {parent}\n"),
            None => format!("{commit}\n"),
        })
        .collect();
    view.fed(DIFF_TREE_INTRODUCED.call(), feed.into_bytes())
}

/// Read a `diff-tree -z --raw` stream, each entry under the commit named before it.
pub(super) fn diff_entries(raw: &[u8]) -> Vec<Listed> {
    let fields: Vec<&[u8]> = raw.split(|byte| *byte == 0).collect();
    let mut commit = String::new();
    let mut listed = Vec::new();
    let mut at = 0;
    while at < fields.len() {
        let token = fields[at];
        if token.starts_with(b":") && at + 1 < fields.len() {
            let meta: Vec<&[u8]> = token[1..].split(|byte| *byte == b' ').collect();
            if meta.len() == 5 {
                listed.push(Listed {
                    commit: commit.clone(),
                    mode: meta[1].to_vec(),
                    oid: String::from_utf8_lossy(meta[3]).into_owned(),
                    status: meta[4].first().copied().unwrap_or_default(),
                    path: decoded(fields[at + 1]),
                });
            }
            at += 2;
            continue;
        }
        if let Some(first) = token.split(u8::is_ascii_whitespace).find(|word| !word.is_empty()) {
            commit = String::from_utf8_lossy(first).into_owned();
        }
        at += 1;
    }
    listed
}

/// Keep each file version once, in order, and count submodule commits, up to a bound.
pub(super) fn collect(found: impl IntoIterator<Item = (Listed, Role)>, limit: usize) -> Collected {
    let mut seen: BTreeMap<(Vec<u32>, String), Option<usize>> = BTreeMap::new();
    let mut collected = Collected { complete: true, ..Collected::default() };
    for (entry, role) in found {
        if !INTRODUCING.contains(&entry.status) {
            continue;
        }
        let is_a_file = [FILE_MODE, EXECUTABLE_MODE].contains(&entry.mode.as_slice());
        match seen.entry((entry.path.code_points(), entry.oid.clone())) {
            MapEntry::Vacant(place) => _ = place.insert((entry.mode == LINK_MODE).then_some(collected.entries.len())),
            MapEntry::Occupied(known) => {
                if let Some(link) = known.get().and_then(|at| collected.entries.get_mut(at)).filter(|_| is_a_file) {
                    link.link = false;
                }
                continue;
            }
        }
        if entry.mode == SUBMODULE_MODE {
            collected.submodules += 1;
        } else if [FILE_MODE, EXECUTABLE_MODE, LINK_MODE].contains(&entry.mode.as_slice()) {
            collected.entries.push(Introduced {
                link: entry.mode == LINK_MODE,
                executable: entry.mode == EXECUTABLE_MODE,
                path: entry.path,
                oid: entry.oid,
                commit: entry.commit,
                role,
            });
            if collected.entries.len() > limit {
                collected.complete = false;
                return collected;
            }
        }
    }
    collected
}

/// List every entry a tree holds, or those of one mode, each one added. Gives None when git could not answer.
pub(super) fn whole_tree(view: &OwnView, tree_ish: &str, only: Option<&[u8]>) -> Option<Vec<Listed>> {
    let raw = view.fed(LS_TREE_ALL.with(&[tree_ish]), Vec::new())?;
    let mut entries = Vec::new();
    for record in raw.split(|byte| *byte == 0) {
        let Some(tab) = record.iter().position(|byte| *byte == b'\t') else { continue };
        let parts: Vec<&[u8]> = record[..tab].split(|byte| *byte == b' ').collect();
        if parts.len() == 3 && only.is_none_or(|mode| mode == parts[0]) {
            entries.push(Listed {
                commit: String::new(),
                mode: parts[0].to_vec(),
                oid: String::from_utf8_lossy(parts[2]).into_owned(),
                status: b'A',
                path: decoded(&record[tab + 1..]),
            });
        }
    }
    Some(entries)
}

/// List the commits the tips reach and neither the excluded ids nor, when named, a remote's
/// tracking refs reach, each with its parents. Gives None when git could not answer.
pub(super) fn commits_between(view: &OwnView, tips: &[String], exclude: &[String], past_remote: Option<&str>) -> Option<Vec<CommitWithParents>> {
    let feed: String = tips.iter().map(|tip| format!("{tip}\n")).chain(exclude.iter().map(|id| format!("^{id}\n"))).collect();
    let call = match past_remote {
        Some(remote) => REV_LIST_PARENTS_PAST_A_REMOTE.with(&[remote]),
        None => REV_LIST_PARENTS_BETWEEN.call(),
    };
    let out = view.fed(call, feed.into_bytes())?;
    Some(
        String::from_utf8_lossy(&out)
            .lines()
            .filter_map(|line| {
                let mut ids = line.split_whitespace().map(String::from);
                Some((ids.next()?, ids.collect()))
            })
            .collect(),
    )
}

/// Peel each pushed object to what it names, as its id and type. Gives None when git could not answer for all of them.
pub(super) fn peeled(view: &OwnView, oids: &[String]) -> Option<HashMap<String, (String, String)>> {
    let wanted = in_order_once(oids);
    let feed: String = wanted.iter().map(|oid| format!("{oid}^{{}}\n")).collect();
    let out = view.fed(CAT_FILE_BATCH_CHECK.call(), feed.into_bytes())?;
    let text = String::from_utf8_lossy(&out);
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() != wanted.len() {
        return None;
    }
    let mut found = HashMap::new();
    for (oid, line) in wanted.iter().zip(lines) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() != 3 || !["commit", "tree", "blob"].contains(&parts[1]) {
            return None;
        }
        found.insert(oid.clone(), (parts[0].to_string(), parts[1].to_string()));
    }
    Some(found)
}

/// Ask which objects the repository holds. Gives the ones held, or None when git could not answer.
pub(super) fn held(view: &OwnView, oids: &[String]) -> Option<BTreeSet<String>> {
    let wanted = in_order_once(oids);
    if wanted.is_empty() {
        return Some(BTreeSet::new());
    }
    let out = view.fed(CAT_FILE_BATCH_CHECK.call(), wanted.join("\n").into_bytes())?;
    let text = String::from_utf8_lossy(&out);
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() != wanted.len() {
        return None;
    }
    Some(
        wanted
            .iter()
            .zip(lines)
            .filter(|(oid, line)| {
                let parts: Vec<&str> = line.split_whitespace().collect();
                parts.len() == 3 && parts[0] == oid.as_str()
            })
            .map(|(oid, _)| oid.clone())
            .collect(),
    )
}

fn in_order_once(oids: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    oids.iter().filter(|oid| seen.insert(oid.as_str())).cloned().collect()
}
