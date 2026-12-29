//! Finds the other spellings of a folder a path stands in: the folders a disk that ignores letter case shows as that one folder.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use saw_utils::encodings::surrogate_escape::{decoded, encoded};

use super::GitRepo;
use super::folders::{folded, may_be_spelled_otherwise};
use super::reads::TREE_MODE;

/// The most folders one place is followed in, in all its spellings.
const MOST_SPELLINGS: usize = 4_096;

/// The names to find in some folders in any letter case, each folded, by the id of each folder.
pub(super) type SpellingsWanted = BTreeMap<String, BTreeSet<String>>;

/// The folders a folder holds under a folded name, each by its stored name and id, keyed by the folder's id and the folded name.
pub(super) type Spelled = HashMap<(String, String), Vec<(Vec<u8>, String)>>;

/// The folders on the way down to a place, each by its stored name and id.
pub(super) type FoldersAbove = Vec<(Vec<u8>, String)>;

/// The other spellings of a place, or what is still to be read to find them.
pub(super) enum Spellings {
    /// Each other folder the place is spelled as, given by the folders down to it.
    Found(Vec<FoldersAbove>),
    Needs(SpellingsWanted),
    /// More spellings than are followed: no answer is given.
    TooMany,
}

/// Find each other spelling of the place below a root among the folders already read.
pub(super) fn other_spellings(root: &str, above: &[(Vec<u8>, String)], spelled: &Spelled) -> Spellings {
    let mut level: BTreeMap<String, FoldersAbove> = BTreeMap::from([(root.to_string(), Vec::new())]);
    for (at, (name, _)) in above.iter().enumerate() {
        if !may_be_spelled_otherwise(name) {
            level = BTreeMap::from([(above[at].1.clone(), above[..=at].to_vec())]);
            continue;
        }
        let name = folded(&decoded(name));
        let wanted: SpellingsWanted = level.keys().filter(|id| !spelled.contains_key(&((*id).clone(), name.clone()))).map(|id| (id.clone(), BTreeSet::from([name.clone()]))).collect();
        if !wanted.is_empty() {
            return Spellings::Needs(wanted);
        }
        let mut below: BTreeMap<String, FoldersAbove> = BTreeMap::new();
        for (id, down_to) in &level {
            for (stored, folder) in &spelled[&(id.clone(), name.clone())] {
                let reached = [down_to.as_slice(), &[(stored.clone(), folder.clone())]].concat();
                let kept = below.entry(folder.clone()).or_default();
                if kept.is_empty() || path_of(&reached) > path_of(kept) {
                    *kept = reached;
                }
            }
        }
        if below.len() > MOST_SPELLINGS {
            return Spellings::TooMany;
        }
        level = below;
    }
    let own = above.last().map(|(_, id)| id);
    Spellings::Found(level.into_iter().filter(|(id, _)| Some(id) != own).map(|(_, down_to)| down_to).collect())
}

/// Give the path the folders down to a place spell, the one a checkout writes last among those of one stored folder.
fn path_of(folders: &[(Vec<u8>, String)]) -> Vec<u8> {
    folders.iter().map(|(name, _)| name.as_slice()).collect::<Vec<_>>().join(&b'/')
}

impl GitRepo<'_> {
    /// Find the folders that some stored folders hold under each folded name wanted of them, None when git could not answer.
    pub(super) fn stored_spellings(&self, wanted: SpellingsWanted, spelled: &mut Spelled) -> Option<()> {
        let ids: BTreeSet<String> = wanted.keys().cloned().collect();
        let names: BTreeSet<&String> = wanted.values().flatten().collect();
        let listed = self.folders_and_links_named(&ids, &names)?;
        for (id, names) in wanted {
            let held = listed.get(&id)?;
            for name in names {
                let folders = held.iter().filter(|(stored, entry)| entry.mode == TREE_MODE && folded(stored) == name);
                let folders = folders.map(|(stored, entry)| Some((encoded(stored)?, entry.oid.clone()))).collect::<Option<Vec<_>>>()?;
                let folders = folders.into_iter().filter(|(stored, _)| may_be_spelled_otherwise(stored)).collect();
                spelled.insert((id.clone(), name), folders);
            }
        }
        Some(())
    }
}
