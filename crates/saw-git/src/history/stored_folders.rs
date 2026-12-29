//! The folders a repository stores, looked up by name, and the links it stores, read by their ids.

use std::collections::{BTreeSet, HashMap};

use saw_utils::encodings::surrogate_escape::decoded;

use super::GitRepo;
use super::blob_places::fits_a_question;
use super::folders::{StoredEntry, folded, stored_entries_of};
use super::links_followed::{FoldersWalked, Held, HeldByName, LinkTexts, Name, NameIn, NamesWanted};
use super::reads::{ObjectReads, TREE_MODE};
use super::spellings::{Spelled, SpellingsWanted};
use crate::calls::{CAT_FILE_BATCH, CAT_FILE_BATCH_CHECK};
use crate::object_batch::{batch_header, batch_objects};

/// The longest path a link holds on a disk.
const LONGEST_TARGET: usize = 4096;
/// The largest stored link read, its path ending at the first NUL.
const LARGEST_LINK: u64 = 10_000_000;
/// How many folders one question to git names.
const FOLDERS_ASKED: usize = 200;

impl GitRepo<'_> {
    /// Read where some links lead by their ids, None when git could not answer or a link is too large to read.
    pub fn link_texts(&self, ids: Vec<String>) -> Option<LinkTexts> {
        let (mut texts, unread) = self.read_before.texts_unread(ids);
        let read = self.texts_read(unread)?;
        self.read_before.keep_texts(&read);
        texts.extend(read);
        Some(texts)
    }

    /// Read where some links lead by their ids from git, None when git could not answer or a link is too large to read.
    fn texts_read(&self, ids: Vec<String>) -> Option<LinkTexts> {
        if ids.is_empty() {
            return Some(LinkTexts::new());
        }
        let sizes = self.blob_sizes(&ids)?;
        if sizes.values().any(|size| *size > LARGEST_LINK) {
            return None;
        }
        let read = self.read_blobs(&ids, LARGEST_LINK, u64::MAX);
        let path_in = |text: Vec<u8>| text.split(|byte| *byte == 0).next().filter(|path| path.len() <= LONGEST_TARGET).map(<[u8]>::to_vec);
        (read.len() == sizes.len()).then(|| read.into_iter().map(|(id, text)| (id, path_in(text))).collect())
    }

    /// Pick the names that are folders in the stored folders they are asked of, each with its id, None when git could not answer.
    fn folders_named(&self, wanted: &NamesWanted) -> Option<Vec<(NameIn, String)>> {
        let asked: Vec<NameIn> = wanted.iter().flat_map(|(folder, names)| names.iter().map(move |name| (folder.clone(), name.clone()))).filter(|(_, (name, _))| fits_a_question(name)).collect();
        if asked.is_empty() {
            return Some(Vec::new());
        }
        let lines: Vec<Vec<u8>> = asked.iter().map(|(folder, (name, _))| [folder.as_bytes(), b":", name].concat()).collect();
        let answered = self.bytes_fed(CAT_FILE_BATCH_CHECK.call(), lines.join(&b'\n'))?;
        let ids: Vec<Option<String>> = answered.strip_suffix(b"\n")?.split(|byte| *byte == b'\n').map(folder_answered).collect();
        (ids.len() == asked.len()).then(|| asked.into_iter().zip(ids).filter_map(|(key, id)| Some((key, id?))).collect())
    }

    /// Look some names up in the stored folders they are asked of, reading git: a folder by its id alone, anything else read where it
    /// is stored.
    fn names_read(&self, mut wanted: NamesWanted, held: &mut HeldByName) -> Option<()> {
        for (key, id) in self.folders_named(&wanted)? {
            wanted.get_mut(&key.0)?.remove(&key.1);
            let folder = Held { name: key.1.0.clone(), mode: TREE_MODE.to_string(), id };
            held.insert(key, vec![folder]);
        }
        wanted.retain(|_, names| !names.is_empty());
        let folders: Vec<&str> = wanted.keys().map(String::as_str).collect();
        for asked in folders.chunks(FOLDERS_ASKED) {
            let objects = batch_objects(&self.bytes_fed(CAT_FILE_BATCH.call(), asked.join("\n").into_bytes())?);
            if objects.len() != asked.len() {
                return None;
            }
            for (id, kind, body, whole) in objects {
                let names = wanted.get(&id).filter(|_| whole && kind == "tree")?;
                let found = names_held(&body, id.len() / 2, names)?;
                held.extend(names.iter().zip(found).map(|(name, found)| ((id.clone(), name.clone()), found.into_iter().collect())));
            }
        }
        Some(())
    }
}

impl FoldersWalked for GitRepo<'_> {
    /// Look some names up in the stored folders they are asked of: a folder by its id alone, anything else read where it is stored.
    fn read_names(&self, wanted: NamesWanted, held: &mut HeldByName) -> Option<()> {
        let mut read = HeldByName::new();
        self.names_read(self.read_before.names_unread(wanted, held), &mut read)?;
        self.read_before.keep_names(&read);
        held.extend(read);
        Some(())
    }

    fn read_spellings(&self, wanted: SpellingsWanted, spelled: &mut Spelled) -> Option<()> {
        let mut read = Spelled::new();
        self.stored_spellings(self.read_before.spellings_unread(wanted, spelled), &mut read)?;
        self.read_before.keep_spellings(&read);
        spelled.extend(read);
        Some(())
    }
}

/// Read the id of a folder from git's line on an object, None for anything else.
fn folder_answered(line: &[u8]) -> Option<String> {
    batch_header(line).filter(|(id, kind, _)| kind == "tree" && !id.contains(':')).map(|(id, _, _)| id)
}

/// Find each name in a stored folder, one a link gives in other letter case where none is the same. None where the folder is cut off.
fn names_held(body: &[u8], id_bytes: usize, names: &BTreeSet<Name>) -> Option<Vec<Option<Held>>> {
    let wanted: BTreeSet<&[u8]> = names.iter().map(|(name, _)| name.as_slice()).collect();
    let mut same: HashMap<&[u8], Held> = HashMap::new();
    for entry in stored_entries_of(body, id_bytes) {
        let (_, name, _) = entry?;
        if wanted.contains(name) {
            same.insert(name, held_entry(entry?));
        }
    }
    let missing: BTreeSet<String> = names.iter().filter(|(name, in_any_case)| *in_any_case && !same.contains_key(name.as_slice())).map(|(name, _)| folded(&decoded(name))).collect();
    let mut other: HashMap<String, Held> = HashMap::new();
    if !missing.is_empty() {
        for entry in stored_entries_of(body, id_bytes).flatten() {
            let name = folded(&decoded(entry.1));
            if missing.contains(&name) {
                other.entry(name).or_insert_with(|| held_entry(entry));
            }
        }
    }
    let found = |(name, in_any_case): &Name| same.get(name.as_slice()).cloned().or_else(|| other.get(&folded(&decoded(name))).filter(|_| *in_any_case).cloned());
    Some(names.iter().map(found).collect())
}

fn held_entry((mode, name, id): StoredEntry<'_>) -> Held {
    Held { name: name.to_vec(), mode: mode.to_string(), id: id.iter().map(|byte| format!("{byte:02x}")).collect() }
}
