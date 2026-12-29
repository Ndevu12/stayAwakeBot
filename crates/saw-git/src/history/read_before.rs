//! Keeps what the walks of one question read from git, for each view of the folders the question is asked in.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::Hash;

use super::links_followed::{HeldByName, LinkTexts, NamesWanted};
use super::spellings::{Spelled, SpellingsWanted};

/// What the walks of one question read from git: the names stored folders hold, the folders they hold in any letter case, and the
/// texts of links, each by the ids of what was read.
#[derive(Default)]
pub(super) struct ReadBefore {
    held: RefCell<HeldByName>,
    spelled: RefCell<Spelled>,
    texts: RefCell<LinkTexts>,
}

impl ReadBefore {
    /// Move each name read before into the names held. Gives the names still to read.
    pub(super) fn names_unread(&self, wanted: NamesWanted, held: &mut HeldByName) -> NamesWanted {
        unread(&self.held.borrow(), wanted, held)
    }

    /// Keep the names read.
    pub(super) fn keep_names(&self, read: &HeldByName) {
        self.held.borrow_mut().extend(read.iter().map(|(name, held)| (name.clone(), held.clone())));
    }

    /// Move each spelling read before into the spellings found. Gives the spellings still to read.
    pub(super) fn spellings_unread(&self, wanted: SpellingsWanted, spelled: &mut Spelled) -> SpellingsWanted {
        unread(&self.spelled.borrow(), wanted, spelled)
    }

    /// Keep the spellings read.
    pub(super) fn keep_spellings(&self, read: &Spelled) {
        self.spelled.borrow_mut().extend(read.iter().map(|(name, folders)| (name.clone(), folders.clone())));
    }

    /// Give the texts of the links read before, and the ids of the links still to read.
    pub(super) fn texts_unread(&self, ids: Vec<String>) -> (LinkTexts, Vec<String>) {
        let before = self.texts.borrow();
        let (read, unread): (Vec<String>, Vec<String>) = ids.into_iter().partition(|id| before.contains_key(id));
        (read.into_iter().map(|id| (id.clone(), before[&id].clone())).collect(), unread)
    }

    /// Keep the texts of the links read.
    pub(super) fn keep_texts(&self, read: &LinkTexts) {
        self.texts.borrow_mut().extend(read.iter().map(|(id, text)| (id.clone(), text.clone())));
    }
}

/// Move each name of a folder found before into the names found. Gives the names still to read.
fn unread<N: Ord + Hash + Clone, T: Clone>(before: &HashMap<(String, N), T>, mut wanted: BTreeMap<String, BTreeSet<N>>, found: &mut HashMap<(String, N), T>) -> BTreeMap<String, BTreeSet<N>> {
    for (folder, names) in &mut wanted {
        names.retain(|name| {
            let key = (folder.clone(), name.clone());
            let Some(read) = before.get(&key) else { return true };
            found.insert(key, read.clone());
            false
        });
    }
    wanted.retain(|_, names| !names.is_empty());
    wanted
}
