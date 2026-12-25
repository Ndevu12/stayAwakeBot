//! Reads what several stored folders hold directly, in one pass.

use std::collections::{BTreeMap, BTreeSet};

use saw_utils::encodings::surrogate_escape::decoded;
use saw_utils::encodings::surrogate_text::{SurrogateText, joined};
use saw_utils::git_paths::composed_path;

use super::GitRepo;
use super::reads::{Entry, TREE_MODE};
use crate::calls::CAT_FILE_BATCH;
use crate::object_batch::batch_objects;

/// What each stored folder holds directly, by its id: each name with its entry.
pub type FolderEntries = BTreeMap<String, Vec<(SurrogateText, Entry)>>;

/// A stored folder: its path in a commit, and its id.
pub type FolderAt = (SurrogateText, String);

/// How many folders one question to git names.
const FOLDERS_ASKED: usize = 100;

impl GitRepo<'_> {
    /// Name, for each commit and each path, every folder the commit holds there in any letter case. None when git could not answer for every one.
    pub fn folders_in_any_case(&self, commits: &[String], paths: &[SurrogateText]) -> Option<Vec<Vec<Vec<FolderAt>>>> {
        let roots: Vec<Option<String>> = self.held_at(commits, &[SurrogateText::from("")])?.into_iter().map(|held| held.into_iter().next().flatten()).collect();
        let names: Vec<Vec<String>> = paths.iter().map(|path| path.view().split_where(|point| point == u32::from('/')).into_iter().map(|name| folded(&name.to_text())).filter(|name| !name.is_empty()).collect()).collect();
        let distinct: BTreeSet<&String> = roots.iter().flatten().collect();
        let mut found: BTreeMap<(&String, usize), Vec<FolderAt>> =
            distinct.iter().flat_map(|root| (0..paths.len()).map(|at| ((*root, at), vec![(SurrogateText::from(""), (*root).clone())]))).collect();
        for depth in 0..names.iter().map(Vec::len).max().unwrap_or_default() {
            let deeper = |at: usize| names[at].get(depth);
            let wanted: BTreeSet<&String> = (0..paths.len()).filter_map(deeper).collect();
            let ids: BTreeSet<String> = found.iter().filter(|((_, at), _)| deeper(*at).is_some()).flat_map(|(_, folders)| folders).map(|(_, id)| id.clone()).collect();
            let below = self.folders_named(&ids, &wanted)?;
            for ((_, at), folders) in &mut found {
                let Some(name) = deeper(*at) else { continue };
                let inside = |(path, id): &FolderAt| below[id].iter().filter(|(entry, _)| folded(entry) == *name).map(|(entry, id)| (place_below(path, entry), id.clone())).collect::<Vec<_>>();
                *folders = folders.iter().flat_map(inside).collect();
            }
        }
        Some(roots.iter().map(|root| (0..paths.len()).map(|at| root.as_ref().map(|root| found[&(root, at)].clone()).unwrap_or_default()).collect()).collect())
    }

    /// List the folders of some names, in any letter case, directly in each stored folder. None when git could not answer for every one.
    fn folders_named(&self, ids: &BTreeSet<String>, names: &BTreeSet<&String>) -> Option<BTreeMap<String, Vec<FolderAt>>> {
        let every: Vec<&String> = ids.iter().collect();
        let mut listed = BTreeMap::new();
        for asked in every.chunks(FOLDERS_ASKED) {
            for (id, entries) in &self.folder_entries(&asked.iter().map(|id| (*id).clone()).collect())? {
                let named = entries.iter().filter(|(name, entry)| entry.mode == TREE_MODE && names.contains(&folded(name)));
                listed.insert(id.clone(), named.map(|(name, entry)| (name.clone(), entry.oid.clone())).collect());
            }
        }
        Some(listed)
    }

    /// List what each folder holds directly, given their ids, nothing for an id of a file. None when git could not answer for every one.
    pub fn folder_entries(&self, ids: &BTreeSet<String>) -> Option<FolderEntries> {
        if ids.is_empty() {
            return Some(FolderEntries::new());
        }
        let asked: Vec<&str> = ids.iter().map(String::as_str).collect();
        let objects = batch_objects(&self.bytes_fed(CAT_FILE_BATCH.call(), asked.join("\n").into_bytes())?);
        let listed = objects.into_iter().map(|(id, kind, body, whole)| {
            let entries = if kind == "tree" { entries_in(&body, id.len() / 2)? } else { Vec::new() };
            (whole && !id.is_empty()).then_some((id, entries))
        });
        listed.collect::<Option<FolderEntries>>().filter(|entries| entries.len() == ids.len())
    }
}

/// Read a stored folder: for each entry the mode, the name and the bytes of its id.
fn entries_in(mut body: &[u8], id_bytes: usize) -> Option<Vec<(SurrogateText, Entry)>> {
    let mut entries = Vec::new();
    while !body.is_empty() {
        let space = body.iter().position(|byte| *byte == b' ')?;
        let end = space + body[space..].iter().position(|byte| *byte == 0)?;
        let id = body.get(end + 1..end + 1 + id_bytes)?;
        let entry = Entry { mode: format!("{:0>6}", String::from_utf8_lossy(&body[..space])), oid: id.iter().map(|byte| format!("{byte:02x}")).collect() };
        entries.push((decoded(&body[space + 1..end]), entry));
        body = &body[end + 1 + id_bytes..];
    }
    Some(entries)
}

/// Name an entry of a stored folder by its path in the commit.
pub fn place_below(folder: &SurrogateText, entry: &SurrogateText) -> SurrogateText {
    if folder.view().points().next().is_none() { entry.clone() } else { joined([folder.view(), entry.view()], "/") }
}

fn folded(name: &SurrogateText) -> String {
    composed_path(&name.with_surrogates_replaced(), true)
}
