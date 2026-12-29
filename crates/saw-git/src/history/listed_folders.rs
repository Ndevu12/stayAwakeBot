//! The folders that the files of a listing lie in, looked up by name. git's index is such a listing.

use std::collections::BTreeMap;

use saw_utils::encodings::surrogate_escape::{decoded, encoded};

use super::folders::folded;
use super::links_followed::{FoldersWalked, Held, HeldByName, Name, NamesWanted};
use super::spellings::{Spelled, SpellingsWanted};
use super::reads::TREE_MODE;
use crate::working_tree::listed_entries::Entries;

/// What a folder holds, each name with every version a conflict keeps of it.
type Folder = BTreeMap<Vec<u8>, Vec<Held>>;

/// What the folders of a listing hold, by a made-up id for each, the root's first.
pub(super) struct ListedFolders(Vec<Folder>);

impl ListedFolders {
    /// Build the folders of some listed files. None for a path git cannot write.
    pub(super) fn of(listed: &Entries) -> Option<ListedFolders> {
        let mut folders = ListedFolders(vec![Folder::new()]);
        for (path, versions) in listed {
            let path = encoded(path)?;
            let mut names: Vec<&[u8]> = path.split(|byte| *byte == b'/').collect();
            let name = names.pop()?;
            let holder = names.into_iter().fold(0, |folder, name| folders.folder_in(folder, name));
            let held = versions.iter().map(|(mode, id)| Held { name: name.to_vec(), mode: mode.clone(), id: id.clone() });
            folders.0[holder].entry(name.to_vec()).or_default().extend(held);
        }
        Some(folders)
    }

    /// Name the folder all others lie in.
    pub(super) fn root() -> String {
        0.to_string()
    }

    /// Give the place of a folder in another, made where it is new.
    fn folder_in(&mut self, holder: usize, name: &[u8]) -> usize {
        let there = self.0[holder].get(name).into_iter().flatten().find(|held| held.mode == TREE_MODE);
        if let Some(there) = there.and_then(|held| held.id.parse().ok()) {
            return there;
        }
        let new = self.0.len();
        self.0.push(Folder::new());
        self.0[holder].entry(name.to_vec()).or_default().push(Held { name: name.to_vec(), mode: TREE_MODE.to_string(), id: new.to_string() });
        new
    }

}

impl FoldersWalked for ListedFolders {
    /// Look some names up in the folders they are asked of, None for a folder that is not of this listing.
    fn read_names(&self, wanted: NamesWanted, held: &mut HeldByName) -> Option<()> {
        for (folder, names) in wanted {
            let holds = self.0.get(folder.parse::<usize>().ok()?)?;
            held.extend(names.into_iter().map(|name| ((folder.clone(), name.clone()), named(holds, &name))));
        }
        Some(())
    }

    /// Find the folders that some folders hold under each folded name wanted of them, None for a folder that is not of this listing.
    fn read_spellings(&self, wanted: SpellingsWanted, spelled: &mut Spelled) -> Option<()> {
        for (folder, names) in wanted {
            let holds = self.0.get(folder.parse::<usize>().ok()?)?;
            for name in names {
                let folders = holds.iter().filter(|(held, _)| folded(&decoded(held)) == name).flat_map(|(_, versions)| versions).filter(|held| held.mode == TREE_MODE);
                let folders = folders.map(|held| (held.name.clone(), held.id.clone())).collect();
                spelled.insert((folder.clone(), name), folders);
            }
        }
        Some(())
    }
}

/// Find every version of a name in a folder, one a link gives in other letter case where none is the same.
fn named(holds: &Folder, (name, in_any_case): &Name) -> Vec<Held> {
    let in_other_letters = || holds.iter().find(|(held, _)| folded(&decoded(held)) == folded(&decoded(name))).map(|(_, versions)| versions);
    holds.get(name).or_else(|| if *in_any_case { in_other_letters() } else { None }).cloned().unwrap_or_default()
}
