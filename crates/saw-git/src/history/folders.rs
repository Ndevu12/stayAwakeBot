//! Reads what several stored folders hold directly, in one pass.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use saw_utils::encodings::surrogate_escape::decoded;
use saw_utils::encodings::surrogate_text::{SurrogateText, joined};
use saw_utils::git_paths::composed_path;

use super::GitRepo;
use super::links_followed::LedTo;
use super::reads::{EXECUTABLE_MODE, Entry, FILE_MODE, GITLINK_MODE, SYMLINK_MODE, TREE_MODE};
use crate::calls::CAT_FILE_BATCH;
use crate::object_batch::batch_objects;

/// What each stored folder holds directly, by its id: each name with its entry.
pub type FolderEntries = BTreeMap<String, Vec<(SurrogateText, Entry)>>;

/// A stored folder: its path in a commit, a link's name kept in it, and its id.
pub type FolderAt = (SurrogateText, String);

/// How many folders one question to git names.
const FOLDERS_ASKED: usize = 100;

impl GitRepo<'_> {
    /// Name, for each commit and each path, every folder the commit holds there in any letter case, and each folder a link there leads
    /// to where the repository holds the link's text. None when git could not answer.
    pub fn folders_in_any_case(&self, commits: &[String], paths: &[SurrogateText]) -> Option<Vec<Vec<Vec<FolderAt>>>> {
        let every: Vec<(String, SurrogateText)> = commits.iter().flat_map(|commit| paths.iter().map(move |path| (commit.clone(), path.clone()))).collect();
        let mut found = self.folders_in_any_case_at(&every)?.into_iter();
        Some(commits.iter().map(|_| found.by_ref().take(paths.len()).collect()).collect())
    }

    /// Name, for each commit and path asked, every folder the commit holds at the path in any letter case, and each folder a link there
    /// leads to where the repository holds the link's text. None when git could not answer.
    pub fn folders_in_any_case_at(&self, asked: &[(String, SurrogateText)]) -> Option<Vec<Vec<FolderAt>>> {
        let commits: Vec<String> = asked.iter().map(|(commit, _)| commit.clone()).collect::<BTreeSet<_>>().into_iter().collect();
        let roots: BTreeMap<&String, String> =
            commits.iter().zip(self.held_at(&commits, &[SurrogateText::from("")])?).filter_map(|(commit, held)| Some((commit, held.into_iter().next().flatten()?))).collect();
        let places: BTreeSet<(&String, &SurrogateText)> = asked.iter().filter_map(|(commit, path)| Some((roots.get(commit)?, path))).collect();
        let names: BTreeMap<&SurrogateText, Vec<String>> = places.iter().map(|(_, path)| (*path, folded_names(path))).collect();
        let mut found: BTreeMap<(&String, &SurrogateText), Vec<FolderAt>> = places.iter().map(|place| (*place, vec![(SurrogateText::from(""), place.0.clone())])).collect();
        for depth in 0..names.values().map(Vec::len).max().unwrap_or_default() {
            let deeper = |path: &SurrogateText| names[path].get(depth);
            let wanted: BTreeSet<&String> = names.values().filter_map(|names| names.get(depth)).collect();
            let ids: BTreeSet<String> = found.iter().filter(|((_, path), _)| deeper(path).is_some()).flat_map(|(_, folders)| folders).map(|(_, id)| id.clone()).collect();
            let below = by_folded_name(self.folders_and_links_named(&ids, &wanted)?);
            let mut through_links: Vec<((&String, &SurrogateText), SurrogateText)> = Vec::new();
            for (&(root, path), folders) in &mut found {
                let Some(name) = deeper(path) else { continue };
                let inside = |(at, id): &FolderAt| below[id].get(name).into_iter().flatten().map(|(stored, entry)| (place_below(at, stored), entry.clone())).collect::<Vec<_>>();
                let (links, real): (Vec<_>, Vec<_>) = folders.iter().flat_map(inside).partition(|(_, entry)| entry.mode == SYMLINK_MODE);
                *folders = real.into_iter().map(|(at, entry)| (at, entry.oid)).collect();
                through_links.extend(links.into_iter().map(|(at, _)| ((root, path), at)));
            }
            let led_to = self.led_to_where_held(&through_links.iter().map(|((root, _), at)| ((*root).clone(), at.clone())).collect::<Vec<_>>())?;
            for ((place, at), led_to) in through_links.into_iter().zip(led_to) {
                if let Ok(LedTo::Folder(_, id)) = led_to {
                    found.entry(place).or_default().push((at, id));
                }
            }
        }
        Some(asked.iter().map(|(commit, path)| roots.get(commit).map(|root| found[&(root, path)].clone()).unwrap_or_default()).collect())
    }

    /// List the folders and links of some names, in any letter case, directly in each stored folder. None when git could not answer for every one.
    pub(super) fn folders_and_links_named(&self, ids: &BTreeSet<String>, names: &BTreeSet<&String>) -> Option<FolderEntries> {
        let every: Vec<&str> = ids.iter().map(String::as_str).collect();
        let mut listed = FolderEntries::new();
        for asked in every.chunks(FOLDERS_ASKED) {
            for (id, kind, body, whole) in batch_objects(&self.bytes_fed(CAT_FILE_BATCH.call(), asked.join("\n").into_bytes())?) {
                let named = if kind == "tree" { folders_and_links_in(&body, id.len() / 2, names)? } else { Vec::new() };
                (whole && !id.is_empty()).then(|| listed.insert(id, named))?;
            }
        }
        (listed.len() == ids.len()).then_some(listed)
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
fn entries_in(body: &[u8], id_bytes: usize) -> Option<Vec<(SurrogateText, Entry)>> {
    let entry = |(mode, name, id): StoredEntry<'_>| (decoded(name), Entry { mode: mode.to_string(), oid: id.iter().map(|byte| format!("{byte:02x}")).collect() });
    stored_entries_of(body, id_bytes).map(|read| read.map(entry)).collect()
}

/// Read the folders and links of a stored folder whose names fold to one of some names, None where the folder is cut off.
fn folders_and_links_in(body: &[u8], id_bytes: usize, names: &BTreeSet<&String>) -> Option<Vec<(SurrogateText, Entry)>> {
    let mut named = Vec::new();
    for entry in stored_entries_of(body, id_bytes) {
        let (mode, name, id) = entry?;
        if [TREE_MODE, SYMLINK_MODE].contains(&mode) && names.contains(&folded(&decoded(name))) {
            named.push((decoded(name), Entry { mode: mode.to_string(), oid: id.iter().map(|byte| format!("{byte:02x}")).collect() }));
        }
    }
    Some(named)
}

/// One entry of a stored folder: the mode git reads it by, the name and the bytes of its id.
pub(super) type StoredEntry<'b> = (&'static str, &'b [u8], &'b [u8]);

/// Read the entries of a stored folder one after another, None last where one is cut off.
pub(super) fn stored_entries_of(body: &[u8], id_bytes: usize) -> impl Iterator<Item = Option<StoredEntry<'_>>> {
    let mut rest = Some(body);
    std::iter::from_fn(move || {
        let body = rest.take().filter(|body| !body.is_empty())?;
        let Some((entry, after)) = first_entry(body, id_bytes) else { return Some(None) };
        rest = Some(after);
        Some(Some(entry))
    })
}

fn first_entry(body: &[u8], id_bytes: usize) -> Option<(StoredEntry<'_>, &[u8])> {
    let space = body.iter().position(|byte| *byte == b' ')?;
    let end = space + body[space..].iter().position(|byte| *byte == 0)?;
    let id = body.get(end + 1..end + 1 + id_bytes)?;
    Some(((mode_read(&body[..space])?, &body[space + 1..end], id), &body[end + 1 + id_bytes..]))
}

/// Give the mode git reads an entry by, whatever else its stored mode says, its digits read the way git reads them. None for one that
/// is no octal number.
fn mode_read(stored: &[u8]) -> Option<&'static str> {
    if stored.is_empty() || !stored.iter().all(|digit| (b'0'..=b'7').contains(digit)) {
        return None;
    }
    let mode = stored.iter().fold(0_u32, |mode, digit| (mode << 3) | u32::from(digit - b'0'));
    Some(match mode & 0o170000 {
        0o120000 => SYMLINK_MODE,
        0o040000 => TREE_MODE,
        0o100000 if mode & 0o100 != 0 => EXECUTABLE_MODE,
        0o100000 => FILE_MODE,
        _ => GITLINK_MODE,
    })
}

/// Name an entry of a stored folder by its path in the commit.
pub fn place_below(folder: &SurrogateText, entry: &SurrogateText) -> SurrogateText {
    if folder.view().points().next().is_none() { entry.clone() } else { joined([folder.view(), entry.view()], "/") }
}

/// Write a name in the one letter case names are compared in.
/// Give the names of a path, each folded, without empty ones.
fn folded_names(path: &SurrogateText) -> Vec<String> {
    path.view().split_where(|point| point == u32::from('/')).into_iter().map(|name| folded(&name.to_text())).filter(|name| !name.is_empty()).collect()
}

/// Group what each folder holds by the folded name of each entry, in the order it is stored.
fn by_folded_name(listed: FolderEntries) -> BTreeMap<String, HashMap<String, Vec<(SurrogateText, Entry)>>> {
    let grouped = |entries: Vec<(SurrogateText, Entry)>| {
        let mut by_name: HashMap<String, Vec<(SurrogateText, Entry)>> = HashMap::new();
        entries.into_iter().for_each(|(name, entry)| by_name.entry(folded(&name)).or_default().push((name, entry)));
        by_name
    };
    listed.into_iter().map(|(id, entries)| (id, grouped(entries))).collect()
}

/// Tell whether a stored name may be spelled in other letters on a disk: one of valid UTF-8, never one of other bytes.
pub(crate) fn may_be_spelled_otherwise(name: &[u8]) -> bool {
    std::str::from_utf8(name).is_ok()
}

pub(crate) fn folded(name: &SurrogateText) -> String {
    composed_path(&name.with_surrogates_replaced(), true)
}
